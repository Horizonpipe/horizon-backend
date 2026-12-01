'use strict';

const { normalizeRelPath, mapCompanyGrantToPortalGrant } = require('./company-permissions.service');
const { relPathMatchesGrant } = require('./portal-files.routes');
const { canAccessAdminPanel, canManagePortalExtras } = require('./capabilities');
const { canGrantPathAccess } = require('./lib/account-admin');
const { resolveActorTenantScope } = require('./lib/saas-tenant-scope');
const {
  normalizeFolderAccessMode,
  initUserGrantsSchema,
  clearanceToGrantRows,
  loadAccessClearanceForUser,
  saveAccessClearanceForUser,
  serializeUserFolderGrantRow,
  loadUserFolderGrantsForScope,
  saveUserFolderGrantsForScope,
  syncPsrScopeForUserGrant,
  listFolderGrantsForUser,
  listFolderGrantsForJob,
  listPsrScopeHolders,
  listPipesyncGrantsForClient,
  listRoleBasedViewers,
  listShareAccounts,
  addFolderGrantForUser,
  removeFolderGrantForUser,
  removePsrScopeForUser
} = require('./user-grants.service');

function cleanString(v) {
  return String(v ?? '').trim();
}

function normalizeAppKey(raw) {
  const key = cleanString(raw).toLowerCase();
  return key === 'pipesync' ? 'pipesync' : 'pipeshare';
}

function normalizePsrScopeLevel(raw) {
  const key = cleanString(raw).toLowerCase();
  const allowed = ['client', 'city', 'jobsite', 'storm', 'sanitary'];
  return allowed.includes(key) ? key : '';
}

function parseScopeFromQuery(query) {
  return {
    app: normalizeAppKey(query?.app),
    clientId: cleanString(query?.clientId ?? query?.client_id),
    jobId: cleanString(query?.jobId ?? query?.job_id),
    pathPrefix: normalizeRelPath(query?.pathPrefix ?? query?.path ?? ''),
    psrScopeLevel: normalizePsrScopeLevel(query?.psrScopeLevel ?? query?.psr_scope_level),
    psrCity: cleanString(query?.psrCity ?? query?.psr_city)
  };
}

function parseScopeFromBody(body) {
  return {
    app: normalizeAppKey(body?.app),
    clientId: cleanString(body?.clientId ?? body?.client_id),
    jobId: cleanString(body?.jobId ?? body?.job_id),
    pathPrefix: normalizeRelPath(body?.pathPrefix ?? body?.path ?? ''),
    psrScopeLevel: normalizePsrScopeLevel(body?.psrScopeLevel ?? body?.psr_scope_level),
    psrCity: cleanString(body?.psrCity ?? body?.psr_city),
    recursive: body?.recursive !== false
  };
}

/** Same wording the desktop right-click Add user window offers. */
const ACCESS_LABELS = {
  view: 'View only',
  view_download: 'View and download only',
  full: 'Full access'
};

/** One person, shaped for the Check access window. */
function personFromUserRow(row, userId) {
  const id = String(userId ?? row?.user_id ?? '');
  const username = String(row?.username || '');
  return {
    userId: id,
    username,
    name: String(row?.display_name || '').trim() || username || id,
    accountType: String(row?.account_type || '').toLowerCase() === 'customer' ? 'customer' : 'employee'
  };
}

/** The user shape `canManagePortalExtras` expects, built from a raw `users` row. */
function userLikeFromRow(row) {
  return {
    id: String(row?.user_id || ''),
    username: row?.username || '',
    displayName: row?.display_name || '',
    email: row?.email || '',
    isAdmin: row?.is_admin === true,
    accountType: row?.account_type || '',
    employeeRole: row?.employee_role || '',
    selfSignup: row?.self_signup === true,
    saasTenantOwner: row?.saas_tenant_owner === true,
    portalFilesClientId: row?.portal_files_client_id || ''
  };
}

function registerUserGrantsRoutes(app, { pool, requireAuth, requireAdminPanelAccess, requireAdminPanelOrTenantUserManagement, assertUserIdInTenantScope }) {
  function jsonError(res, status, message) {
    return res.status(status).json({ success: false, error: message });
  }

  let schemaReady = false;
  async function ensureSchema() {
    if (schemaReady) return;
    await initUserGrantsSchema(pool);
    schemaReady = true;
  }

  app.get('/user-folder-grants', requireAuth, requireAdminPanelAccess, async (req, res) => {
    try {
      const scope = parseScopeFromQuery(req.query || {});
      if (!scope.clientId) return jsonError(res, 400, 'clientId is required');
      if (scope.app === 'pipeshare' && !scope.jobId) {
        return jsonError(res, 400, 'jobId is required for PipeShare grants');
      }
      const grants = await loadUserFolderGrantsForScope(pool, scope);
      return res.json({ success: true, scope, grants });
    } catch (error) {
      console.error('[user-folder-grants] get error:', error);
      return jsonError(res, 500, error.message);
    }
  });

  app.put('/user-folder-grants', requireAuth, requireAdminPanelAccess, async (req, res) => {
    try {
      const scope = parseScopeFromBody(req.body || {});
      const grants = Array.isArray(req.body?.grants) ? req.body.grants : [];
      if (!scope.clientId) return jsonError(res, 400, 'clientId is required');
      if (scope.app === 'pipeshare' && !scope.jobId) {
        return jsonError(res, 400, 'jobId is required for PipeShare grants');
      }
      if (scope.app === 'pipesync' && !scope.psrScopeLevel) {
        return jsonError(res, 400, 'psrScopeLevel is required for PipeSync grants');
      }
      const saved = await saveUserFolderGrantsForScope(pool, scope, grants);
      for (const row of saved) {
        if (row.enabled !== false && row.canView !== false) {
          await syncPsrScopeForUserGrant(pool, scope, row);
        }
      }
      return res.json({ success: true, scope, grants: saved.map(serializeUserFolderGrantRow) });
    } catch (error) {
      console.error('[user-folder-grants] put error:', error);
      return jsonError(res, 500, error.message);
    }
  });

  const requireUserAdmin = requireAdminPanelOrTenantUserManagement || requireAdminPanelAccess;

  function requestHost(req) {
    return String(req.headers['x-forwarded-host'] || req.headers.host || '').trim();
  }

  function actorIsCustomer(user) {
    return cleanString(user?.accountType || user?.account_type).toLowerCase() === 'customer';
  }

  async function requireFolderShareActor(req, res, next) {
    try {
      if (!req.user) return jsonError(res, 401, 'Authentication required');
      if (actorIsCustomer(req.user)) return jsonError(res, 403, 'A customer cannot grant access.');
      if (!canGrantPathAccess(req.user)) return requireUserAdmin(req, res, next);
      if (!req.tenantScope) {
        const scope = await resolveActorTenantScope(pool, req.user, { requestHost: requestHost(req) });
        req.tenantScope = scope && scope.mode === 'tenant' ? scope : { mode: 'platform' };
      }
      req.folderShareCompanyOnly = canAccessAdminPanel(req.user) !== true;
      return next();
    } catch (error) {
      console.error('[user-folder-grants] share auth error:', error);
      return jsonError(res, 500, error.message || 'Could not check who can share.');
    }
  }

  function grantScopeAllowed(req, clientId, jobId) {
    const scope = req.tenantScope;
    if (!scope || scope.mode !== 'tenant') return true;
    if (String(clientId) !== String(scope.portalClientId || '')) return false;
    const tenantJob = String(scope.portalJobId || '').trim();
    if (tenantJob && String(jobId) !== tenantJob) return false;
    return true;
  }

  app.get('/users/:id/folder-grants', requireAuth, requireUserAdmin, async (req, res) => {
    try {
      const userId = cleanString(req.params.id);
      const clientId = cleanString(req.query?.clientId ?? req.query?.client_id);
      const jobId = cleanString(req.query?.jobId ?? req.query?.job_id);
      if (!userId) return jsonError(res, 400, 'User id is required');
      if (!clientId || !jobId) return jsonError(res, 400, 'Choose a client workspace before sharing folders.');
      if (!grantScopeAllowed(req, clientId, jobId)) {
        return jsonError(res, 403, 'That folder is outside your workspace.');
      }
      if (typeof assertUserIdInTenantScope === 'function') {
        const allowed = await assertUserIdInTenantScope(pool, userId, req.tenantScope);
        if (!allowed) return jsonError(res, 403, 'That user is outside your workspace.');
      }
      const grants = await listFolderGrantsForUser(pool, userId, clientId, jobId);
      return res.json({ success: true, grants });
    } catch (error) {
      console.error('[user-folder-grants] list user error:', error);
      return jsonError(res, error.status || 500, error.message || 'Could not load folder shares.');
    }
  });

  app.get('/company/share-accounts', requireAuth, requireFolderShareActor, async (req, res) => {
    try {
      const accounts = await listShareAccounts(pool, req.user.id, req.tenantScope);
      return res.json({ success: true, accounts });
    } catch (error) {
      console.error('[user-folder-grants] share accounts error:', error);
      return jsonError(res, 500, error.message || 'Could not load people for this company.');
    }
  });

  app.post('/users/:id/folder-grants', requireAuth, requireFolderShareActor, async (req, res) => {
    try {
      const userId = cleanString(req.params.id);
      const clientId = cleanString(req.body?.clientId ?? req.body?.client_id);
      const jobId = cleanString(req.body?.jobId ?? req.body?.job_id);
      const pathPrefix = normalizeRelPath(req.body?.pathPrefix ?? req.body?.path ?? '');
      const accessMode = cleanString(req.body?.accessMode ?? req.body?.access_mode).toLowerCase();
      const recursive = !(req.body?.recursive === false || req.body?.recursive === 'false' || req.body?.recursive === 0);
      if (!userId) return jsonError(res, 400, 'User id is required');
      if (!clientId || !jobId) return jsonError(res, 400, 'Choose a client workspace before sharing folders.');
      if (!pathPrefix) return jsonError(res, 400, 'Pick a folder to share.');
      if (accessMode && accessMode !== 'view' && accessMode !== 'view_download' && accessMode !== 'full') {
        return jsonError(res, 400, 'Choose view only, view and download, or full access.');
      }
      if (!grantScopeAllowed(req, clientId, jobId)) {
        return jsonError(res, 403, 'That folder is outside your workspace.');
      }
      if (typeof assertUserIdInTenantScope === 'function') {
        const allowed = await assertUserIdInTenantScope(pool, userId, req.tenantScope);
        if (!allowed) return jsonError(res, 403, 'That user is outside your workspace.');
      }
      if (req.folderShareCompanyOnly === true) {
        const companyAccounts = await listShareAccounts(pool, req.user.id, req.tenantScope);
        if (!companyAccounts.some((account) => account.id === userId)) {
          return jsonError(res, 403, 'That person is not in this company.');
        }
      }
      const grantOptions = {};
      if (accessMode) grantOptions.accessMode = accessMode;
      if (req.body && Object.prototype.hasOwnProperty.call(req.body, 'recursive')) grantOptions.recursive = recursive;
      const grant = await addFolderGrantForUser(pool, userId, clientId, jobId, pathPrefix, grantOptions);
      const leveled = Boolean(accessMode);
      const fileGrant = grant.recursive === false;
      let message = 'Folder shared. They can see that folder and everything inside it.';
      if (leveled && fileGrant) message = 'File shared. They can open that file at the access you chose.';
      else if (leveled) message = 'Folder shared. They can open that folder, and the files inside it, at the access you chose.';
      return res.status(201).json({
        success: true,
        grant,
        message
      });
    } catch (error) {
      console.error('[user-folder-grants] add user error:', error);
      return jsonError(res, error.status || 500, error.message || 'Could not share that folder.');
    }
  });

  app.delete('/users/:id/folder-grants/:grantId', requireAuth, requireUserAdmin, async (req, res) => {
    try {
      const userId = cleanString(req.params.id);
      const grantId = cleanString(req.params.grantId);
      if (!userId || !grantId) return jsonError(res, 400, 'Folder share id is required');
      if (typeof assertUserIdInTenantScope === 'function') {
        const allowed = await assertUserIdInTenantScope(pool, userId, req.tenantScope);
        if (!allowed) return jsonError(res, 403, 'That user is outside your workspace.');
      }
      const existing = await pool.query(
        `SELECT client_id, job_id FROM user_folder_grants WHERE id = $1 AND user_id = $2 AND app = 'pipeshare' LIMIT 1`,
        [grantId, userId]
      );
      if (!existing.rowCount) return jsonError(res, 404, 'That folder share is already gone.');
      if (!grantScopeAllowed(req, existing.rows[0].client_id, existing.rows[0].job_id)) {
        return jsonError(res, 403, 'That folder is outside your workspace.');
      }
      await removeFolderGrantForUser(pool, userId, grantId);
      return res.json({ success: true, message: 'Folder share removed.' });
    } catch (error) {
      console.error('[user-folder-grants] delete user error:', error);
      return jsonError(res, error.status || 500, error.message || 'Could not remove that folder share.');
    }
  });

  /** The Admin panel's saved job / file / folder access and Jobsite Data Access badges. */
  app.get('/users/:id/access', requireAuth, requireUserAdmin, async (req, res) => {
    try {
      await ensureSchema();
      const userId = cleanString(req.params.id);
      if (!userId) return jsonError(res, 400, 'User id is required');
      if (typeof assertUserIdInTenantScope === 'function') {
        const allowed = await assertUserIdInTenantScope(pool, userId, req.tenantScope);
        if (!allowed) return jsonError(res, 403, 'That user is outside your workspace.');
      }
      const loaded = await loadAccessClearanceForUser(pool, userId);
      return res.json({ success: true, userId, ...loaded });
    } catch (error) {
      console.error('[user-folder-grants] access get error:', error);
      return jsonError(res, error.status || 500, error.message || 'Could not read their access.');
    }
  });

  /**
   * Save that access. The screen state is stored exactly as given so it comes back unchanged,
   * and the picked files and folders become the path grants the ACL reads on every request.
   */
  app.put('/users/:id/access', requireAuth, requireUserAdmin, async (req, res) => {
    try {
      await ensureSchema();
      const userId = cleanString(req.params.id);
      if (!userId) return jsonError(res, 400, 'User id is required');
      const clearance = req.body?.clearance;
      if (!clearance || typeof clearance !== 'object') {
        return jsonError(res, 400, 'No access to save.');
      }
      if (typeof assertUserIdInTenantScope === 'function') {
        const allowed = await assertUserIdInTenantScope(pool, userId, req.tenantScope);
        if (!allowed) return jsonError(res, 403, 'That user is outside your workspace.');
      }
      const grantRows = clearanceToGrantRows(clearance);
      for (const row of grantRows) {
        if (!grantScopeAllowed(req, row.clientId, row.jobId)) {
          return jsonError(res, 403, 'That folder is outside your workspace.');
        }
      }
      const saved = await saveAccessClearanceForUser(
        pool,
        userId,
        clearance,
        grantRows,
        req.user?.id
      );
      return res.json({
        success: true,
        userId,
        clearance: saved.clearance,
        grantsWritten: saved.materialized,
        message: saved.materialized
          ? `Access saved — ${saved.materialized} file or folder ${saved.materialized === 1 ? 'rule' : 'rules'} in force.`
          : 'Access saved.'
      });
    } catch (error) {
      console.error('[user-folder-grants] access put error:', error);
      return jsonError(res, error.status || 500, error.message || 'Could not save their access.');
    }
  });

  /**
   * Check access — who can open one PipeShare path, or one PipeSync client / city / jobsite, and why.
   * Reads the same rows the ACL reads on every request; it never relaxes them.
   */
  app.get('/user-folder-grants/who', requireAuth, requireUserAdmin, async (req, res) => {
    try {
      const appKey = normalizeAppKey(req.query?.app);
      const inTenantScope = (userId) =>
        typeof assertUserIdInTenantScope === 'function'
          ? assertUserIdInTenantScope(pool, String(userId), req.tenantScope)
          : Promise.resolve(true);

      // Role first: these accounts reach everything whatever was shared, so they can never be revoked here.
      const roleViewers = [];
      for (const row of await listRoleBasedViewers(pool)) {
        const userLike = userLikeFromRow(row);
        if (!canManagePortalExtras(userLike)) continue;
        if (!(await inTenantScope(userLike.id))) continue;
        roleViewers.push({
          ...personFromUserRow(row, userLike.id),
          kind: 'role',
          accessLabel: 'Full access',
          reason: userLike.saasTenantOwner
            ? 'Workspace owner — opens everything in this workspace.'
            : 'Admin — opens every client and job.',
          revoke: null,
          revokeNote: 'Role-based. Change it on their account in Admin, not here.'
        });
      }
      const roleIds = new Set(roleViewers.map((row) => row.userId));

      if (appKey === 'pipesync') {
        // PipeSync tidies several stored spellings into one client bubble; every one is asked for.
        const raw = req.query?.client ?? req.query?.clientId ?? req.query?.client_id;
        const clients = (Array.isArray(raw) ? raw : [raw]).map(cleanString).filter(Boolean);
        const client = clients[0] || '';
        const city = cleanString(req.query?.city ?? req.query?.psrCity);
        const jobsite = cleanString(req.query?.jobsite ?? req.query?.jobId ?? req.query?.job_id);
        if (!clients.length) return jsonError(res, 400, 'Pick a client first.');

        const grantRows = await listPipesyncGrantsForClient(pool, clients);
        const same = (a, b) => String(a || '').trim().toLowerCase() === String(b || '').trim().toLowerCase();
        const levelFor = (userId, holderCity, holderJobsite) => {
          const mine = grantRows.filter((row) => String(row.user_id) === String(userId));
          if (mine.some((row) => row.psr_scope_level === 'jobsite' && same(row.job_id, holderJobsite))) return 'jobsite';
          if (mine.some((row) => row.psr_scope_level === 'city' && same(row.psr_city, holderCity))) return 'city';
          if (mine.some((row) => row.psr_scope_level === 'client')) return 'client';
          return '';
        };

        const people = [];
        for (const row of await listPsrScopeHolders(pool, { clients, city, jobsite })) {
          const userId = String(row.user_id || '');
          if (!userId || roleIds.has(userId)) continue;
          if (!(await inTenantScope(userId))) continue;
          const holderCity = String(row.city || '');
          const holderJobsite = String(row.jobsite || '');
          const level = levelFor(userId, holderCity, holderJobsite);
          const inherited = level === 'city' || level === 'client';
          const parentLabel = level === 'city' ? holderCity : level === 'client' ? client : '';
          people.push({
            ...personFromUserRow(row, userId),
            kind: inherited ? 'inherited' : 'direct',
            accessLabel: 'Full access',
            scopeLabel: [holderCity, holderJobsite].filter(Boolean).join(' · '),
            parentLabel,
            reason: inherited
              ? `Given the whole ${parentLabel} ${level === 'city' ? 'city' : 'client'} in Admin. This jobsite came with it.`
              : 'Given this jobsite directly.',
            revoke: { kind: 'psr-scope', userId, client: row.client || client, city: holderCity, jobsite: holderJobsite },
            revokeWarning: inherited
              ? `This takes away ${holderJobsite || 'this jobsite'} only. The whole-${level === 'city' ? 'city' : 'client'} setting on their account in Admin stays, and it can put this jobsite back.`
              : '',
            revokeNote: ''
          });
        }

        return res.json({
          success: true,
          app: 'pipesync',
          scope: { client, clients, city, jobsite },
          defaultRule: 'closed',
          people: [...people, ...roleViewers]
        });
      }

      const clientId = cleanString(req.query?.clientId ?? req.query?.client_id);
      const jobId = cleanString(req.query?.jobId ?? req.query?.job_id);
      const path = normalizeRelPath(req.query?.path ?? req.query?.pathPrefix ?? '');
      if (!clientId || !jobId) return jsonError(res, 400, 'Open a job workspace first.');
      if (!path) return jsonError(res, 400, 'Pick a file or folder.');
      if (!grantScopeAllowed(req, clientId, jobId)) {
        return jsonError(res, 403, 'That folder is outside your workspace.');
      }

      const rows = await listFolderGrantsForJob(pool, clientId, jobId);
      /** A share only narrows someone once they hold at least one. Count before filtering. */
      const liveByUser = new Map();
      for (const row of rows) {
        if (mapCompanyGrantToPortalGrant(row).access_mode === 'off') continue;
        const userId = String(row.user_id || '');
        liveByUser.set(userId, (liveByUser.get(userId) || 0) + 1);
      }

      const people = [];
      let narrowedOut = 0;
      for (const row of rows) {
        const grant = mapCompanyGrantToPortalGrant(row);
        if (grant.access_mode === 'off') continue;
        const userId = String(row.user_id || '');
        if (!userId || roleIds.has(userId)) continue;
        if (!(await inTenantScope(userId))) continue;
        const prefix = normalizeRelPath(row.path_prefix || '');
        if (!relPathMatchesGrant(path, prefix, row.recursive)) {
          narrowedOut += 1;
          continue;
        }
        const direct = prefix === path;
        const parentLabel = prefix ? prefix.split('/').pop() : 'the whole job';
        const onlyShare = (liveByUser.get(userId) || 0) <= 1;
        const widensBack = onlyShare
          ? ' Removing their last share stops narrowing them, so they go back to seeing the whole job.'
          : '';
        people.push({
          ...personFromUserRow(row, userId),
          kind: direct ? 'direct' : 'inherited',
          accessLabel: ACCESS_LABELS[grant.access_mode] || 'Full access',
          parentPath: direct ? '' : prefix,
          parentLabel: direct ? '' : parentLabel,
          reason: direct ? 'Shared on this exact item.' : `Shared on ${parentLabel}, which this sits inside.`,
          revoke: { kind: 'folder-grant', userId, grantId: String(row.id), pathPrefix: prefix },
          revokeWarning: direct
            ? widensBack.trim()
            : `This removes the share on ${parentLabel}, not just this item — they lose ${parentLabel} and everything inside it.${widensBack}`,
          revokeNote: ''
        });
      }

      return res.json({
        success: true,
        app: 'pipeshare',
        scope: { clientId, jobId, path },
        defaultRule: 'open',
        anyGrantsOnJob: liveByUser.size > 0,
        narrowedOut,
        people: [...people, ...roleViewers]
      });
    } catch (error) {
      console.error('[user-folder-grants] who error:', error);
      return jsonError(res, error.status || 500, error.message || 'Could not read who has access.');
    }
  });

  /** Revoke one PipeSync jobsite. Drops the scope row the planner filters on, not just the record of it. */
  app.delete('/users/:id/psr-scope', requireAuth, requireUserAdmin, async (req, res) => {
    try {
      const userId = cleanString(req.params.id);
      const client = cleanString(req.query?.client);
      const city = cleanString(req.query?.city);
      const jobsite = cleanString(req.query?.jobsite);
      if (!userId) return jsonError(res, 400, 'User id is required');
      if (!client || !jobsite) return jsonError(res, 400, 'Pick the jobsite to take away.');
      if (typeof assertUserIdInTenantScope === 'function') {
        const allowed = await assertUserIdInTenantScope(pool, userId, req.tenantScope);
        if (!allowed) return jsonError(res, 403, 'That user is outside your workspace.');
      }
      const removed = await removePsrScopeForUser(pool, userId, { client, city, jobsite });
      if (!removed.scopesRemoved && !removed.grantsRemoved) {
        return jsonError(res, 404, 'They no longer have that jobsite.');
      }
      return res.json({ success: true, ...removed, message: 'Jobsite access removed.' });
    } catch (error) {
      console.error('[user-folder-grants] psr-scope delete error:', error);
      return jsonError(res, error.status || 500, error.message || 'Could not remove that jobsite.');
    }
  });

  console.log('[user-grants] /user-folder-grants, /company/share-accounts and /users/:id/access routes mounted');
}

module.exports = { registerUserGrantsRoutes };
