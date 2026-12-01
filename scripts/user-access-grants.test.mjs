/**
 * The access-granting routes, exercised end to end against an in-memory stand-in for the
 * pool: share with the Add user window's body, read it back, check what each level permits,
 * save and re-read the Admin panel's Jobsite Data Access, then take it all away again.
 */
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { registerUserGrantsRoutes } = require('../user-grants.routes.js');
const { clearanceToGrantRows } = require('../user-grants.service.js');
const {
  relPathMatchesGrant,
  bestPathGrantForRelPath,
  grantModeAllows
} = require('../portal-files.routes.js');
const { mapCompanyGrantToPortalGrant } = require('../company-permissions.service.js');

const lower = (v) => String(v ?? '').trim().toLowerCase();
const text = (v) => String(v ?? '');

/* ------------------------------------------------------------------ stub pool */

function createStubPool(seed = {}) {
  const db = {
    users: seed.users || [],
    membership: seed.membership || [],
    tenantOwners: seed.tenantOwners || [],
    folderGrants: [],
    clearance: new Map()
  };
  let nextId = 1;

  function userRow(userId) {
    return db.users.find((u) => text(u.id) === text(userId)) || null;
  }

  function grantColumns(row) {
    return {
      id: row.id,
      user_id: row.user_id,
      app: row.app,
      client_id: row.client_id,
      job_id: row.job_id,
      path_prefix: row.path_prefix,
      psr_scope_level: row.psr_scope_level,
      psr_city: row.psr_city,
      recursive: row.recursive,
      enabled: row.enabled,
      can_view: row.can_view,
      can_edit: row.can_edit,
      can_delete: row.can_delete,
      can_upload: row.can_upload,
      can_download: row.can_download
    };
  }

  function upsertGrant(params, source) {
    const [
      user_id,
      client_id,
      job_id,
      path_prefix,
      recursive,
      can_view,
      can_edit,
      can_delete,
      can_upload,
      can_download
    ] = params;
    const key = (row) =>
      [row.user_id, row.app, row.client_id, row.job_id, row.path_prefix, row.psr_scope_level, row.psr_city].join('\u0000');
    const candidate = {
      id: `g${nextId++}`,
      user_id: text(user_id),
      app: 'pipeshare',
      client_id: text(client_id),
      job_id: text(job_id),
      path_prefix: text(path_prefix),
      psr_scope_level: '',
      psr_city: '',
      recursive: recursive !== false,
      enabled: true,
      can_view: can_view === true,
      can_edit: can_edit === true,
      can_delete: can_delete === true,
      can_upload: can_upload === true,
      can_download: can_download === true,
      source: source || 'share'
    };
    const existing = db.folderGrants.find((row) => key(row) === key(candidate));
    if (existing) {
      // Matches the route's ON CONFLICT: flags are replaced, the original source is kept.
      Object.assign(existing, { ...candidate, id: existing.id, source: existing.source });
      return [grantColumns(existing)];
    }
    db.folderGrants.push(candidate);
    return [grantColumns(candidate)];
  }

  function inTenant(user, portalClientId, companyId) {
    const pci = text(user.portal_files_client_id);
    const owned =
      db.membership.some((m) => text(m.user_id) === text(user.id) && text(m.company_id) === text(companyId)) ||
      db.tenantOwners.some((o) => text(o.user_id) === text(user.id) && text(o.company_id) === text(companyId));
    const member = pci === text(portalClientId) || owned;
    const pinned = !pci || pci === text(portalClientId) || lower(pci) === 'portal-users';
    return member && pinned;
  }

  async function query(sql, params = []) {
    const q = String(sql).replace(/\s+/g, ' ').trim();

    if (/^(CREATE TABLE|ALTER TABLE|CREATE INDEX|BEGIN|COMMIT|ROLLBACK)/i.test(q)) {
      return { rows: [], rowCount: 0 };
    }

    if (/FROM users WHERE LOWER\(BTRIM\(COALESCE\(username/i.test(q)) {
      const tenantScoped = q.includes('user_company_membership');
      const rows = db.users
        .filter((u) => lower(u.username) !== 'portal-users')
        .filter((u) =>
          tenantScoped
            ? inTenant(u, params[0], params[1])
            : !text(u.portal_files_client_id).startsWith('tenant-')
        )
        .map((u) => ({
          user_id: text(u.id),
          username: u.username,
          display_name: u.display_name,
          email: u.email,
          is_admin: u.is_admin === true,
          account_type: u.account_type,
          employee_role: u.employee_role
        }))
        .sort((a, b) =>
          lower(a.display_name || a.username).localeCompare(lower(b.display_name || b.username)) ||
          lower(a.username).localeCompare(lower(b.username))
        );
      return { rows, rowCount: rows.length };
    }

    if (/SELECT clearance, updated_at FROM user_access_clearance/i.test(q)) {
      const row = db.clearance.get(text(params[0]));
      return row ? { rows: [row], rowCount: 1 } : { rows: [], rowCount: 0 };
    }

    if (/INSERT INTO user_access_clearance/i.test(q)) {
      db.clearance.set(text(params[0]), {
        clearance: JSON.parse(params[1]),
        updated_at: new Date('2026-01-01T00:00:00Z'),
        updated_by_user_id: params[2]
      });
      return { rows: [], rowCount: 1 };
    }

    if (/SELECT username, display_name FROM users/i.test(q)) {
      const u = userRow(params[0]);
      return u ? { rows: [u], rowCount: 1 } : { rows: [], rowCount: 0 };
    }

    // No SaaS instance is seeded here: these fixtures are the private-server side, so every
    // tenant lookup comes back empty and the actor resolves to the platform scope.
    if (/FROM saas_tenant_instances/i.test(q) || /JOIN saas_tenant_instances/i.test(q)) {
      return { rows: [], rowCount: 0 };
    }

    // requireFolderShareActor resolves the actor's own tenant before it lets a share through.
    if (/SELECT portal_files_client_id, portal_files_job_id FROM users/i.test(q)) {
      const u = userRow(params[0]);
      if (!u) return { rows: [], rowCount: 0 };
      const row = {
        portal_files_client_id: text(u.portal_files_client_id),
        portal_files_job_id: text(u.portal_files_job_id)
      };
      return { rows: [row], rowCount: 1 };
    }

    if (/^INSERT INTO user_folder_grants/i.test(q)) {
      const source = q.includes('source') ? params[10] : 'share';
      const rows = upsertGrant(params, source);
      return { rows, rowCount: rows.length };
    }

    if (/^DELETE FROM user_folder_grants/i.test(q) && /source = \$2/i.test(q)) {
      const before = db.folderGrants.length;
      db.folderGrants = db.folderGrants.filter(
        (row) => !(text(row.user_id) === text(params[0]) && row.app === 'pipeshare' && row.source === params[1])
      );
      return { rows: [], rowCount: before - db.folderGrants.length };
    }

    if (/^DELETE FROM user_folder_grants/i.test(q) && /WHERE id = \$1 AND user_id = \$2/i.test(q)) {
      const hit = db.folderGrants.find(
        (row) => row.id === text(params[0]) && text(row.user_id) === text(params[1]) && row.app === 'pipeshare'
      );
      if (!hit) return { rows: [], rowCount: 0 };
      db.folderGrants = db.folderGrants.filter((row) => row !== hit);
      return { rows: [{ id: hit.id }], rowCount: 1 };
    }

    if (/SELECT client_id, job_id FROM user_folder_grants/i.test(q)) {
      const hit = db.folderGrants.find(
        (row) => row.id === text(params[0]) && text(row.user_id) === text(params[1]) && row.app === 'pipeshare'
      );
      return hit
        ? { rows: [{ client_id: hit.client_id, job_id: hit.job_id }], rowCount: 1 }
        : { rows: [], rowCount: 0 };
    }

    // loadAccessClearanceForUser's rebuild-from-grants fallback.
    if (/SELECT client_id, job_id, path_prefix/i.test(q)) {
      const rows = db.folderGrants
        .filter((row) => text(row.user_id) === text(params[0]) && row.app === 'pipeshare' && row.psr_scope_level === '')
        .map(grantColumns);
      return { rows, rowCount: rows.length };
    }

    // listFolderGrantsForUser — the Folders list in Admin and the desktop's grant cache.
    if (/FROM user_folder_grants g/i.test(q) && /g\.user_id = \$1/i.test(q)) {
      const rows = db.folderGrants
        .filter(
          (row) =>
            text(row.user_id) === text(params[0]) &&
            row.app === 'pipeshare' &&
            row.client_id === text(params[1]) &&
            (text(params[2]) === '' || row.job_id === text(params[2])) &&
            row.psr_scope_level === ''
        )
        .map((row) => {
          const u = userRow(row.user_id) || {};
          return { ...grantColumns(row), username: u.username, display_name: u.display_name };
        });
      return { rows, rowCount: rows.length };
    }

    throw new Error(`stub pool has no handler for: ${q.slice(0, 120)}`);
  }

  return {
    db,
    query,
    async connect() {
      return { query, release() {} };
    }
  };
}

/* ------------------------------------------------------------------ stub express */

function createStubApp() {
  const routes = new Map();
  const add = (method) => (path, ...handlers) => routes.set(`${method} ${path}`, handlers);
  return {
    app: { get: add('GET'), put: add('PUT'), post: add('POST'), delete: add('DELETE') },
    routes
  };
}

async function callRoute(routes, key, req) {
  const handlers = routes.get(key);
  assert.ok(handlers, `route not registered: ${key}`);
  // Express always gives a handler a headers bag; requireFolderShareActor reads it.
  const request = { params: {}, query: {}, body: {}, headers: {}, ...req };
  const res = {
    statusCode: 200,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(payload) {
      this.body = payload;
      return this;
    }
  };
  for (const handler of handlers) {
    let advanced = false;
    await handler(request, res, () => {
      advanced = true;
    });
    if (!advanced) return res;
  }
  return res;
}

/* ------------------------------------------------------------------ fixtures */

const USERS = [
  { id: '1', username: 'mike', display_name: 'Mike Owner', email: 'mike@base.test', is_admin: true, account_type: 'employee', employee_role: 'admin', portal_files_client_id: '' },
  { id: '2', username: 'dana', display_name: 'Dana Foreman', email: 'dana@base.test', is_admin: false, account_type: 'employee', employee_role: 'foreman', portal_files_client_id: 'portal-users' },
  { id: '3', username: 'cust', display_name: 'City Of Springfield', email: 'city@base.test', is_admin: false, account_type: 'customer', employee_role: '', portal_files_client_id: 'portal-users' },
  { id: '4', username: 'tenantboss', display_name: 'Acme Owner', email: 'boss@acme.test', is_admin: false, account_type: 'employee', employee_role: 'owner', portal_files_client_id: 'tenant-acme' },
  { id: '5', username: 'tenanthand', display_name: 'Acme Hand', email: 'hand@acme.test', is_admin: false, account_type: 'employee', employee_role: 'foreman', portal_files_client_id: 'tenant-acme' },
  { id: '6', username: 'portal-users', display_name: 'portal-users', email: '', is_admin: false, account_type: 'employee', employee_role: '', portal_files_client_id: 'portal-users' }
];

function build(scopeMode = 'platform', tenantScope = null) {
  const pool = createStubPool({
    users: USERS,
    tenantOwners: [{ user_id: '4', company_id: 'co-acme' }],
    membership: [{ user_id: '5', company_id: 'co-acme' }]
  });
  const { app, routes } = createStubApp();
  const scope = scopeMode === 'tenant' ? tenantScope : { mode: 'platform' };
  registerUserGrantsRoutes(app, {
    pool,
    requireAuth: (req, _res, next) => next(),
    requireAdminPanelAccess: (req, _res, next) => next(),
    requireAdminPanelOrTenantUserManagement: (req, _res, next) => {
      req.tenantScope = scope;
      next();
    },
    assertUserIdInTenantScope: async (p, userId, s) => {
      if (!s || s.mode !== 'tenant') return true;
      const user = USERS.find((u) => u.id === String(userId));
      if (!user) return false;
      return String(user.portal_files_client_id) === String(s.portalClientId) || ['4', '5'].includes(user.id);
    }
  });
  return { pool, routes };
}

/* ------------------------------------------------- A. GET /company/share-accounts */

/*
 * The listing itself belongs to `listShareAccounts`, which reads live company membership.
 * What matters here is the gate: this route and the share route must both sit behind
 * `requireFolderShareActor`, which refuses customers and narrows a non-admin to their own
 * company. An earlier draft of this work mounted a second, admin-only copy of this route;
 * registering one per path is what keeps the weaker gate from winning.
 */
{
  const { routes } = build();
  const keys = [...routes.keys()].filter((k) => k === 'GET /company/share-accounts');
  assert.equal(keys.length, 1, 'exactly one /company/share-accounts handler is registered');

  for (const key of ['GET /company/share-accounts', 'POST /users/:id/folder-grants']) {
    const res = await callRoute(routes, key, {
      params: { id: '2' },
      user: USERS[2],
      body: { clientId: 'portal-users', jobId: '1', pathPrefix: 'Springfield/Main St' }
    });
    assert.equal(res.statusCode, 403, `${key} refuses a customer`);
    assert.equal(res.body.error, 'A customer cannot grant access.');
  }
}

/* ---------------------------- C. POST /users/:id/folder-grants honours accessMode */

const MODE_FLAGS = {
  view: { canView: true, canEdit: false, canDelete: false, canUpload: false, canDownload: false },
  view_download: { canView: true, canEdit: false, canDelete: false, canUpload: false, canDownload: true },
  full: { canView: true, canEdit: true, canDelete: true, canUpload: true, canDownload: true }
};

for (const mode of ['view', 'view_download', 'full']) {
  const { pool, routes } = build();
  // Exactly the body src/share-grant.js sends on Confirm.
  const res = await callRoute(routes, 'POST /users/:id/folder-grants', {
    params: { id: '2' },
    user: USERS[0],
    body: { clientId: 'portal-users', jobId: '1', pathPrefix: 'Springfield/Main St', recursive: true, accessMode: mode }
  });
  assert.equal(res.statusCode, 201, `share at ${mode} should be created`);
  assert.equal(res.body.grant.accessMode, mode);
  for (const [key, want] of Object.entries(MODE_FLAGS[mode])) {
    assert.equal(res.body.grant[key], want, `${mode} → ${key}`);
  }

  // Read it back the way the desktop does.
  const list = await callRoute(routes, 'GET /users/:id/folder-grants', {
    params: { id: '2' },
    user: USERS[0],
    query: { clientId: 'portal-users', jobId: '1' }
  });
  assert.equal(list.statusCode, 200);
  assert.equal(list.body.grants.length, 1);
  assert.equal(list.body.grants[0].accessMode, mode);
  assert.equal(list.body.grants[0].pathPrefix, 'Springfield/Main St');

  // What the ACL makes of that stored row, through the real enforcement predicates.
  const stored = pool.db.folderGrants[0];
  const portalGrant = mapCompanyGrantToPortalGrant(stored);
  assert.equal(portalGrant.access_mode, mode);
  const grants = [portalGrant];
  const inside = 'Springfield/Main St/report.pdf';
  const best = bestPathGrantForRelPath(grants, inside);
  assert.ok(best, 'the share covers everything inside the folder');
  assert.equal(grantModeAllows(best.access_mode, 'view'), true, `${mode} can view`);
  assert.equal(grantModeAllows(best.access_mode, 'download'), mode !== 'view', `${mode} download`);
  assert.equal(grantModeAllows(best.access_mode, 'edit'), mode === 'full', `${mode} edit`);
  assert.equal(grantModeAllows(best.access_mode, 'full'), mode === 'full', `${mode} delete/rename`);

  // A nested share reveals the path down to it and nothing beside it.
  assert.equal(relPathMatchesGrant('Springfield', 'Springfield/Main St', true), false);
  assert.equal(relPathMatchesGrant('Springfield/Oak Ave', 'Springfield/Main St', true), false);

  // Revoke, and it is gone.
  const gone = await callRoute(routes, 'DELETE /users/:id/folder-grants/:grantId', {
    params: { id: '2', grantId: stored.id },
    user: USERS[0]
  });
  assert.equal(gone.statusCode, 200);
  assert.equal(pool.db.folderGrants.length, 0);
  const afterList = await callRoute(routes, 'GET /users/:id/folder-grants', {
    params: { id: '2' },
    user: USERS[0],
    query: { clientId: 'portal-users', jobId: '1' }
  });
  assert.equal(afterList.body.grants.length, 0);
}

{
  // No level sent at all keeps the old behaviour; a level nobody offers is refused.
  const { routes } = build();
  const legacy = await callRoute(routes, 'POST /users/:id/folder-grants', {
    params: { id: '2' },
    user: USERS[0],
    body: { clientId: 'portal-users', jobId: '1', pathPrefix: 'Springfield' }
  });
  assert.equal(legacy.statusCode, 201);
  assert.equal(legacy.body.grant.accessMode, 'full');

  const bogus = await callRoute(routes, 'POST /users/:id/folder-grants', {
    params: { id: '2' },
    user: USERS[0],
    body: { clientId: 'portal-users', jobId: '1', pathPrefix: 'Springfield', accessMode: 'everything' }
  });
  assert.equal(bogus.statusCode, 400);
  assert.match(bogus.body.error, /view only, view and download, or full access/i);
}

{
  // A file share stays on that one file.
  const { pool, routes } = build();
  await callRoute(routes, 'POST /users/:id/folder-grants', {
    params: { id: '2' },
    user: USERS[0],
    body: {
      clientId: 'portal-users',
      jobId: '1',
      pathPrefix: 'Springfield/Main St/report.pdf',
      recursive: false,
      accessMode: 'view_download'
    }
  });
  const row = pool.db.folderGrants[0];
  assert.equal(row.recursive, false);
  const grants = [mapCompanyGrantToPortalGrant(row)];
  assert.ok(bestPathGrantForRelPath(grants, 'Springfield/Main St/report.pdf'));
  assert.equal(bestPathGrantForRelPath(grants, 'Springfield/Main St/other.pdf'), null);
}

/* ------------------------------ B. GET + PUT /users/:id/access round-trip */

/**
 * Exactly what src/admin-pane.js holds on the clearance: Jobsite Data Access badges in
 * job-schedule ids, and picked files and folders in PipeShare client / job ids.
 */
const CLEARANCE = {
  jobs: 'select',
  files: 'select',
  folders: 'select',
  jobIds: ['sched-job-1'],
  clientGrants: [{ clientId: 'sched-client-a', mode: 'view_download' }],
  cityGrants: [{ clientId: 'sched-client-a', city: 'Springfield', mode: 'view' }],
  jobGrants: [{ jobId: 'sched-job-1', clientId: 'sched-client-a', city: 'Springfield', mode: 'full' }],
  folderRefs: [
    { jobId: '1', clientId: 'portal-users', path: 'Reports/2026', name: '2026', fileId: '', mode: 'view_download' }
  ],
  fileRefs: [
    { jobId: '1', clientId: 'portal-users', path: 'Reports/summary.pdf', name: 'summary.pdf', fileId: 'f9', mode: 'view' }
  ]
};

{
  const { pool, routes } = build();

  const empty = await callRoute(routes, 'GET /users/:id/access', { params: { id: '2' }, user: USERS[0] });
  assert.equal(empty.statusCode, 200);
  assert.equal(empty.body.derived, true, 'nothing saved yet, so it is rebuilt from their grants');
  assert.deepEqual(empty.body.clearance.jobGrants, []);

  const saved = await callRoute(routes, 'PUT /users/:id/access', {
    params: { id: '2' },
    user: USERS[0],
    body: { clearance: CLEARANCE }
  });
  assert.equal(saved.statusCode, 200);
  assert.equal(saved.body.success, true);
  assert.equal(saved.body.grantsWritten, 2, 'one picked folder and one picked file');
  assert.deepEqual(saved.body.clearance.clientGrants, [
    { clientId: 'sched-client-a', mode: 'view_download' }
  ]);
  assert.deepEqual(saved.body.clearance.cityGrants, [
    { clientId: 'sched-client-a', city: 'Springfield', mode: 'view' }
  ]);
  assert.deepEqual(saved.body.clearance.jobIds, ['sched-job-1']);

  // Survives a re-read, which is what a sign-in does.
  const reread = await callRoute(routes, 'GET /users/:id/access', { params: { id: '2' }, user: USERS[0] });
  assert.equal(reread.body.derived, false);
  assert.deepEqual(reread.body.clearance.clientGrants, CLEARANCE.clientGrants);
  assert.deepEqual(reread.body.clearance.cityGrants, CLEARANCE.cityGrants);
  assert.deepEqual(reread.body.clearance.jobGrants, CLEARANCE.jobGrants);
  assert.deepEqual(reread.body.clearance.folderRefs, CLEARANCE.folderRefs);
  assert.deepEqual(reread.body.clearance.fileRefs, CLEARANCE.fileRefs);
  assert.equal(reread.body.clearance.folders, 'select');

  // Each picked item is what the ACL now reads, at the level that was chosen for it.
  const folderRow = pool.db.folderGrants.find((r) => r.path_prefix === 'Reports/2026');
  const fileRow = pool.db.folderGrants.find((r) => r.path_prefix === 'Reports/summary.pdf');
  assert.equal(folderRow.recursive, true);
  assert.equal(fileRow.recursive, false);
  const folderMode = mapCompanyGrantToPortalGrant(folderRow).access_mode;
  const fileMode = mapCompanyGrantToPortalGrant(fileRow).access_mode;
  assert.equal(folderMode, 'view_download');
  assert.equal(fileMode, 'view');
  assert.equal(grantModeAllows(folderMode, 'download'), true);
  assert.equal(grantModeAllows(folderMode, 'edit'), false);
  assert.equal(grantModeAllows(fileMode, 'download'), false, 'view only cannot download');
  // The picked folder covers what is inside it; the picked file is only itself.
  assert.equal(relPathMatchesGrant('Reports/2026/march.pdf', folderRow.path_prefix, folderRow.recursive), true);
  assert.equal(relPathMatchesGrant('Reports/2025/march.pdf', folderRow.path_prefix, folderRow.recursive), false);

  // Saving again replaces this screen's rules rather than piling them up.
  const again = await callRoute(routes, 'PUT /users/:id/access', {
    params: { id: '2' },
    user: USERS[0],
    body: { clearance: { ...CLEARANCE, fileRefs: [] } }
  });
  assert.equal(again.body.grantsWritten, 1);
  assert.equal(pool.db.folderGrants.length, 1);

  // Back to Full Access on the blocks un-narrows them: no path rules at all.
  const wholeList = await callRoute(routes, 'PUT /users/:id/access', {
    params: { id: '2' },
    user: USERS[0],
    body: { clearance: { ...CLEARANCE, folders: 'full', files: 'full' } }
  });
  assert.equal(wholeList.body.grantsWritten, 0);
  assert.equal(pool.db.folderGrants.length, 0);

  // Badges still round-trip even though they are not path rules.
  const afterWhole = await callRoute(routes, 'GET /users/:id/access', { params: { id: '2' }, user: USERS[0] });
  assert.deepEqual(afterWhole.body.clearance.jobGrants, CLEARANCE.jobGrants);
  assert.equal(afterWhole.body.clearance.folders, 'full');

  // Clearing everything leaves nothing behind.
  const cleared = await callRoute(routes, 'PUT /users/:id/access', {
    params: { id: '2' },
    user: USERS[0],
    body: { clearance: { jobs: 'none', files: 'none', folders: 'none' } }
  });
  assert.equal(cleared.body.grantsWritten, 0);
  const afterClear = await callRoute(routes, 'GET /users/:id/access', { params: { id: '2' }, user: USERS[0] });
  assert.deepEqual(afterClear.body.clearance.jobGrants, []);
  assert.deepEqual(afterClear.body.clearance.clientGrants, []);
}

{
  // Someone who already holds shares opens the panel with those shares listed, not blank.
  const { pool, routes } = build();
  await callRoute(routes, 'POST /users/:id/folder-grants', {
    params: { id: '2' },
    user: USERS[0],
    body: { clientId: 'portal-users', jobId: '1', pathPrefix: 'Reports/2026', accessMode: 'view_download' }
  });
  // A whole-job row, which the web portal's scope editor can write.
  pool.db.folderGrants.push({
    id: 'g-whole',
    user_id: '2',
    app: 'pipeshare',
    client_id: 'portal-users',
    job_id: '1',
    path_prefix: '',
    psr_scope_level: '',
    psr_city: '',
    recursive: true,
    enabled: true,
    can_view: true,
    can_edit: false,
    can_delete: false,
    can_upload: false,
    can_download: true,
    source: 'share'
  });

  const derived = await callRoute(routes, 'GET /users/:id/access', { params: { id: '2' }, user: USERS[0] });
  assert.equal(derived.body.derived, true);
  assert.equal(derived.body.clearance.folders, 'select');
  assert.deepEqual(
    derived.body.clearance.folderRefs.map((r) => [r.path, r.mode]),
    [['Reports/2026', 'view_download']]
  );
  // The whole-job row is not turned into a badge it could never be drawn as.
  assert.deepEqual(derived.body.clearance.jobGrants, []);
  assert.deepEqual(derived.body.clearance.jobIds, []);

  // Saving what was just shown leaves the whole-job row in force.
  await callRoute(routes, 'PUT /users/:id/access', {
    params: { id: '2' },
    user: USERS[0],
    body: { clearance: derived.body.clearance }
  });
  assert.ok(pool.db.folderGrants.find((r) => r.id === 'g-whole'), 'the whole-job row is untouched');
}

{
  // Re-saving the Admin screen must never quietly undo a right-click share.
  const { pool, routes } = build();
  await callRoute(routes, 'POST /users/:id/folder-grants', {
    params: { id: '2' },
    user: USERS[0],
    body: { clientId: 'portal-users', jobId: '1', pathPrefix: 'Shared/Handover', accessMode: 'view_download' }
  });
  assert.equal(pool.db.folderGrants.length, 1);
  await callRoute(routes, 'PUT /users/:id/access', {
    params: { id: '2' },
    user: USERS[0],
    body: { clearance: CLEARANCE }
  });
  const share = pool.db.folderGrants.find((r) => r.path_prefix === 'Shared/Handover');
  assert.ok(share, 'the right-click share is still there');
  assert.equal(share.source, 'share');
  assert.equal(mapCompanyGrantToPortalGrant(share).access_mode, 'view_download');

  // And clearing the Admin screen leaves it alone too.
  await callRoute(routes, 'PUT /users/:id/access', {
    params: { id: '2' },
    user: USERS[0],
    body: { clearance: { jobs: 'none', files: 'none', folders: 'none' } }
  });
  assert.deepEqual(
    pool.db.folderGrants.map((r) => r.path_prefix),
    ['Shared/Handover']
  );
}

{
  // Picking the same path in Admin that was shared by right-click updates the one row and
  // keeps it a share, so it still survives the next clearance save.
  const { pool, routes } = build();
  await callRoute(routes, 'POST /users/:id/folder-grants', {
    params: { id: '2' },
    user: USERS[0],
    body: { clientId: 'portal-users', jobId: '1', pathPrefix: 'Reports/2026', accessMode: 'view' }
  });
  await callRoute(routes, 'PUT /users/:id/access', {
    params: { id: '2' },
    user: USERS[0],
    body: { clearance: { ...CLEARANCE, fileRefs: [] } }
  });
  assert.equal(pool.db.folderGrants.length, 1);
  assert.equal(pool.db.folderGrants[0].source, 'share');
  assert.equal(mapCompanyGrantToPortalGrant(pool.db.folderGrants[0]).access_mode, 'view_download');
}

{
  // A tenant owner cannot reach outside their virtualbox, in either direction.
  const tenantScope = { mode: 'tenant', portalClientId: 'tenant-acme', companyId: 'co-acme', portalJobId: '1' };
  const { routes } = build('tenant', tenantScope);
  const otherUser = await callRoute(routes, 'PUT /users/:id/access', {
    params: { id: '2' },
    user: USERS[3],
    body: { clearance: CLEARANCE }
  });
  assert.equal(otherUser.statusCode, 403, 'that account is in another workspace');

  const otherClient = await callRoute(routes, 'PUT /users/:id/access', {
    params: { id: '5' },
    user: USERS[3],
    body: { clearance: CLEARANCE }
  });
  assert.equal(otherClient.statusCode, 403, 'portal-users is not this tenant\'s client');

  const own = await callRoute(routes, 'PUT /users/:id/access', {
    params: { id: '5' },
    user: USERS[3],
    body: {
      clearance: {
        jobs: 'select',
        files: 'none',
        folders: 'select',
        folderRefs: [{ jobId: '1', clientId: 'tenant-acme', path: 'Reports', mode: 'view' }]
      }
    }
  });
  assert.equal(own.statusCode, 200);
  assert.equal(own.body.grantsWritten, 1);
}

/* ------------------------------------------------ clearanceToGrantRows directly */

{
  // Jobsite badges name job-schedule ids, so they never become path rules.
  const badgesOnly = clearanceToGrantRows({
    ...CLEARANCE,
    folderRefs: [],
    fileRefs: []
  });
  assert.deepEqual(badgesOnly, []);

  // `none` is how a never-saved account starts, and the panel draws it as the pick list,
  // so picked items still count.
  const neverSaved = clearanceToGrantRows({ ...CLEARANCE, folders: 'none', files: 'none' });
  assert.deepEqual(
    neverSaved.map((r) => r.pathPrefix),
    ['Reports/2026', 'Reports/summary.pdf']
  );

  // A whole-list block writes nothing, which is what un-narrowed access already is.
  assert.deepEqual(clearanceToGrantRows({ ...CLEARANCE, folders: 'full', files: 'view' }), []);

  // An item picked before levels existed gets view only, never more.
  const legacyRef = clearanceToGrantRows({
    folders: 'select',
    folderRefs: [{ jobId: '1', clientId: 'portal-users', path: 'A/B' }]
  });
  assert.equal(legacyRef.length, 1);
  assert.equal(legacyRef[0].mode, 'view');

  // Junk levels fall back to view only rather than widening.
  const junk = clearanceToGrantRows({
    folders: 'select',
    folderRefs: [{ jobId: '1', clientId: 'portal-users', path: 'A/B', mode: 'administrator' }]
  });
  assert.equal(junk[0].mode, 'view');

  // Half-written refs are dropped.
  assert.deepEqual(
    clearanceToGrantRows({ folders: 'select', folderRefs: [{ path: 'A/B' }, { jobId: '1', clientId: 'c' }] }),
    []
  );
}

console.log('user-access-grants.test.mjs: ok');
