'use strict';

const {
  normalizeRelPath,
  mapCompanyGrantToPortalGrant,
  accessModeToCompanyFlags,
  loadUserCompanyMembership
} = require('./company-permissions.service');

const FULL_SHARE_FLAGS = {
  canView: true,
  canEdit: true,
  canDelete: true,
  canUpload: true,
  canDownload: true
};

function cleanString(v) {
  return String(v ?? '').trim();
}

/** The three levels the right-click Add user window and the Admin badges offer. */
const FOLDER_ACCESS_MODES = ['view', 'view_download', 'full'];

/**
 * One of the three offered levels, or '' when nothing was chosen.
 * Anything unrecognized is rejected rather than widened to full access.
 */
function normalizeFolderAccessMode(raw) {
  const mode = cleanString(raw).toLowerCase();
  return FOLDER_ACCESS_MODES.includes(mode) ? mode : '';
}

/**
 * Rows the Admin panel's Jobsite Data Access save owns. Right-click shares are
 * `'share'` and are never deleted when a clearance is re-saved.
 */
const CLEARANCE_SOURCE = 'clearance';

function serializeUserFolderGrantRow(row) {
  return {
    id: row.id,
    userId: row.user_id,
    username: row.username || '',
    displayName: row.display_name || '',
    app: row.app,
    clientId: row.client_id,
    jobId: row.job_id || '',
    pathPrefix: row.path_prefix || '',
    psrScopeLevel: row.psr_scope_level || '',
    psrCity: row.psr_city || '',
    recursive: row.recursive !== false,
    enabled: row.enabled !== false,
    canView: row.can_view !== false,
    canEdit: row.can_edit === true,
    canDelete: row.can_delete === true,
    canUpload: row.can_upload === true,
    canDownload: row.can_download === true,
    /** The level the share windows show, folded back out of the five flags. */
    accessMode: mapCompanyGrantToPortalGrant(row).access_mode
  };
}

function scopeWhereClause(scope, alias = '') {
  const p = alias ? `${alias}.` : '';
  return {
    sql: `${p}app = $1 AND ${p}client_id = $2 AND ${p}job_id = $3 AND ${p}path_prefix = $4 AND ${p}psr_scope_level = $5 AND ${p}psr_city = $6`,
    params: [
      scope.app,
      scope.clientId,
      scope.jobId || '',
      scope.pathPrefix || '',
      scope.psrScopeLevel || '',
      scope.psrCity || ''
    ]
  };
}

async function loadUserFolderGrantsForScope(pool, scope) {
  const where = scopeWhereClause(scope, 'g');
  const r = await pool.query(
    `SELECT g.id, g.user_id, g.app, g.client_id, g.job_id, g.path_prefix, g.psr_scope_level, g.psr_city,
            g.recursive, g.enabled, g.can_view, g.can_edit, g.can_delete, g.can_upload, g.can_download,
            u.username, u.display_name
     FROM user_folder_grants g
     LEFT JOIN users u ON CAST(u.id AS text) = g.user_id
     WHERE ${where.sql}
     ORDER BY lower(coalesce(u.display_name, u.username, g.user_id)), g.user_id`,
    where.params
  );
  return r.rows.map(serializeUserFolderGrantRow);
}

async function loadDirectUserFolderGrantsForUser(pool, userId, clientId, jobId) {
  if (!userId) return [];
  const r = await pool.query(
    `SELECT path_prefix, recursive, enabled, can_view, can_edit, can_delete, can_upload, can_download
     FROM user_folder_grants
     WHERE user_id = $1 AND app = 'pipeshare' AND client_id = $2 AND job_id = $3 AND psr_scope_level = ''
     ORDER BY length(path_prefix) DESC, path_prefix ASC`,
    [String(userId), String(clientId), String(jobId)]
  );
  return r.rows
    .map((row) =>
      mapCompanyGrantToPortalGrant({
        path_prefix: row.path_prefix,
        enabled: row.enabled,
        can_view: row.can_view,
        can_edit: row.can_edit,
        can_delete: row.can_delete,
        can_upload: row.can_upload,
        can_download: row.can_download,
        recursive: row.recursive !== false
      })
    )
    .filter((g) => g.access_mode !== 'off');
}

async function listFolderGrantsForUser(pool, userId, clientId, jobId) {
  const r = await pool.query(
    `SELECT g.id, g.user_id, g.app, g.client_id, g.job_id, g.path_prefix, g.psr_scope_level, g.psr_city,
            g.recursive, g.enabled, g.can_view, g.can_edit, g.can_delete, g.can_upload, g.can_download,
            u.username, u.display_name
     FROM user_folder_grants g
     LEFT JOIN users u ON CAST(u.id AS text) = g.user_id
     WHERE g.user_id = $1 AND g.app = 'pipeshare' AND g.client_id = $2
       AND ($3 = '' OR g.job_id = $3)
       AND g.psr_scope_level = ''
     ORDER BY g.path_prefix ASC`,
    [String(userId), String(clientId), String(jobId || '')]
  );
  return r.rows.map(serializeUserFolderGrantRow);
}

function flagsForShareAccessMode(raw) {
  const mode = String(raw || '').trim().toLowerCase();
  if (mode !== 'view' && mode !== 'view_download' && mode !== 'full') {
    const err = new Error('Choose view only, view and download, or full access.');
    err.status = 400;
    throw err;
  }
  return accessModeToCompanyFlags(mode);
}

function flagsForGrantOptions(options) {
  const mode = String(options?.accessMode || '').trim();
  if (!mode) return { ...FULL_SHARE_FLAGS };
  return flagsForShareAccessMode(mode);
}

function looksLikeInternalShareLabel(value) {
  const label = String(value || '').trim();
  if (!label) return true;
  if (/^portal-users$/i.test(label)) return true;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(label)) return true;
  if (/^\d{6,}$/.test(label)) return true;
  return false;
}

function presentShareAccount(row) {
  const username = String(row.username || '').trim();
  if (!username || looksLikeInternalShareLabel(username)) return null;
  const composed = [row.first_name, row.last_name]
    .map((part) => String(part || '').trim())
    .filter(Boolean)
    .join(' ');
  const display = String(row.display_name || '').trim();
  let name = '';
  if (display && !looksLikeInternalShareLabel(display)) name = display;
  else if (composed && !looksLikeInternalShareLabel(composed)) name = composed;
  else name = username;
  const accountType = String(row.account_type || 'employee').toLowerCase() === 'customer' ? 'customer' : 'employee';
  return {
    id: String(row.id),
    name,
    username,
    accountType
  };
}

async function listShareAccounts(pool, actorId, tenantScope) {
  const id = String(actorId || '').trim();
  if (!id) return [];
  let result;
  if (tenantScope?.mode === 'tenant' && tenantScope.companyId && tenantScope.portalClientId) {
    const { tenantUsersWhereSql } = require('./lib/saas-tenant-scope');
    const where = tenantUsersWhereSql(1);
    result = await pool.query(
      `SELECT u.id, u.username, u.display_name, u.first_name, u.last_name, u.account_type
       FROM users u
       WHERE CAST(u.id AS text) <> $3
         AND LOWER(COALESCE(u.account_type, 'employee')) IN ('employee', 'customer')
         AND ${where}
       ORDER BY LOWER(COALESCE(NULLIF(BTRIM(u.display_name), ''), u.username)), LOWER(u.username)`,
      [String(tenantScope.portalClientId), String(tenantScope.companyId), id]
    );
  } else {
    const membership = await loadUserCompanyMembership(pool, id);
    const companyId = String(membership?.companyId || '').trim();
    if (companyId) {
      result = await pool.query(
        `SELECT u.id, u.username, u.display_name, u.first_name, u.last_name, u.account_type
         FROM users u
         WHERE CAST(u.id AS text) <> $2
           AND LOWER(COALESCE(u.account_type, 'employee')) IN ('employee', 'customer')
           AND (
             EXISTS (
               SELECT 1 FROM user_company_membership m
               WHERE CAST(m.user_id AS text) = CAST(u.id AS text)
                 AND m.company_id = $1::uuid
             )
             OR (
               LOWER(COALESCE(u.account_type, '')) = 'customer'
               AND NOT EXISTS (
                 SELECT 1 FROM user_company_membership m
                 WHERE CAST(m.user_id AS text) = CAST(u.id AS text)
                   AND m.company_id <> $1::uuid
               )
               AND (
                 u.portal_files_client_id IS NULL
                 OR BTRIM(u.portal_files_client_id) = ''
                 OR LOWER(BTRIM(u.portal_files_client_id)) = 'portal-users'
               )
             )
           )
         ORDER BY LOWER(COALESCE(NULLIF(BTRIM(u.display_name), ''), u.username)), LOWER(u.username)`,
        [companyId, id]
      );
    } else {
      result = await pool.query(
        `SELECT id, username, display_name, first_name, last_name, account_type
         FROM users
         WHERE CAST(id AS text) <> $1
           AND LOWER(COALESCE(account_type, 'employee')) IN ('employee', 'customer')
         ORDER BY LOWER(COALESCE(NULLIF(BTRIM(display_name), ''), username)), LOWER(username)`,
        [id]
      );
    }
  }
  return result.rows.map(presentShareAccount).filter(Boolean);
}

/**
 * Share one path with one person at the level the Add user window offered.
 * @param {{ accessMode?: string, recursive?: boolean }} [options]
 */
async function addFolderGrantForUser(pool, userId, clientId, jobId, pathPrefix, options = {}) {
  const path = normalizeRelPath(pathPrefix);
  if (!path) {
    const err = new Error('Pick a folder to share.');
    err.status = 400;
    throw err;
  }
  const flags = flagsForGrantOptions(options);
  const recursive = options?.recursive === false ? false : true;
  const r = await pool.query(
    `INSERT INTO user_folder_grants
      (user_id, app, client_id, job_id, path_prefix, psr_scope_level, psr_city, recursive,
       enabled, can_view, can_edit, can_delete, can_upload, can_download)
     VALUES ($1, 'pipeshare', $2, $3, $4, '', '', $5, true, $6, $7, $8, $9, $10)
     ON CONFLICT (user_id, app, client_id, job_id, path_prefix, psr_scope_level, psr_city)
     DO UPDATE SET
       recursive = EXCLUDED.recursive,
       enabled = true,
       can_view = EXCLUDED.can_view,
       can_edit = EXCLUDED.can_edit,
       can_delete = EXCLUDED.can_delete,
       can_upload = EXCLUDED.can_upload,
       can_download = EXCLUDED.can_download,
       updated_at = NOW()
     RETURNING id, user_id, app, client_id, job_id, path_prefix, psr_scope_level, psr_city,
               recursive, enabled, can_view, can_edit, can_delete, can_upload, can_download`,
    [
      String(userId),
      String(clientId),
      String(jobId),
      path,
      recursive,
      flags.canView,
      flags.canEdit,
      flags.canDelete,
      flags.canUpload,
      flags.canDownload
    ]
  );
  const row = r.rows[0];
  const userRes = await pool.query(
    `SELECT username, display_name FROM users WHERE CAST(id AS text) = $1 LIMIT 1`,
    [String(userId)]
  );
  return serializeUserFolderGrantRow({
    ...row,
    username: userRes.rows[0]?.username,
    display_name: userRes.rows[0]?.display_name
  });
}

async function removeFolderGrantForUser(pool, userId, grantId) {
  const r = await pool.query(
    `DELETE FROM user_folder_grants
     WHERE id = $1 AND user_id = $2 AND app = 'pipeshare'
     RETURNING id`,
    [String(grantId), String(userId)]
  );
  return r.rowCount > 0;
}

/**
 * Every PipeShare folder share on one job, with the person attached.
 * Check access classifies these into "on this exact path" and "from a folder above it".
 */
async function listFolderGrantsForJob(pool, clientId, jobId) {
  const r = await pool.query(
    `SELECT g.id, g.user_id, g.path_prefix, g.recursive, g.enabled,
            g.can_view, g.can_edit, g.can_delete, g.can_upload, g.can_download,
            u.username, u.display_name, u.email, u.is_admin, u.account_type, u.employee_role, u.self_signup
     FROM user_folder_grants g
     LEFT JOIN users u ON CAST(u.id AS text) = g.user_id
     WHERE g.app = 'pipeshare' AND g.client_id = $1 AND g.job_id = $2 AND g.psr_scope_level = ''
     ORDER BY length(g.path_prefix) DESC, lower(coalesce(u.display_name, u.username, g.user_id))`,
    [String(clientId), String(jobId)]
  );
  return r.rows;
}

/** PipeSync groups several client spellings under one name, so every spelling has to be asked for. */
function clientKeyList(clients) {
  const list = Array.isArray(clients) ? clients : [clients];
  return [...new Set(list.map((name) => String(name || '').trim().toLowerCase()).filter(Boolean))];
}

/**
 * PipeSync is scoped by the client / city / jobsite triple in `user_psr_scopes` —
 * the same rows `buildPsrScopeWhere` filters planner records with.
 * Leave `city` or `jobsite` blank to list everyone under the wider level.
 */
async function listPsrScopeHolders(pool, { clients, city, jobsite }) {
  const keys = clientKeyList(clients);
  if (!keys.length) return [];
  const params = [keys];
  let where = 'LOWER(BTRIM(s.client)) = ANY($1::text[])';
  if (city) {
    params.push(String(city));
    where += ` AND LOWER(BTRIM(s.city)) = LOWER(BTRIM($${params.length}))`;
  }
  if (jobsite) {
    params.push(String(jobsite));
    where += ` AND LOWER(BTRIM(s.jobsite)) = LOWER(BTRIM($${params.length}))`;
  }
  const r = await pool.query(
    `SELECT s.user_id, s.client, s.city, s.jobsite, s.psr_record_id,
            u.username, u.display_name, u.email, u.is_admin, u.account_type, u.employee_role, u.self_signup
     FROM user_psr_scopes s
     LEFT JOIN users u ON CAST(u.id AS text) = s.user_id
     WHERE ${where}
     ORDER BY lower(coalesce(u.display_name, u.username, s.user_id)), s.city, s.jobsite`,
    params
  );
  return r.rows;
}

/** The PipeSync shares an admin saved for one client — the "why" behind a psr scope row. */
async function listPipesyncGrantsForClient(pool, clients) {
  const keys = clientKeyList(clients);
  if (!keys.length) return [];
  const r = await pool.query(
    `SELECT user_id, job_id, psr_scope_level, psr_city
     FROM user_folder_grants
     WHERE app = 'pipesync' AND LOWER(BTRIM(client_id)) = ANY($1::text[])
       AND enabled = true AND can_view = true`,
    [keys]
  );
  return r.rows;
}

/**
 * Drop one PipeSync jobsite from a person. Mirrors {@link syncPsrScopeForUserGrant}:
 * the scope row is what the planner filters on, the grant row is the admin's record of it.
 */
async function removePsrScopeForUser(pool, userId, { client, city, jobsite }) {
  const scopeRes = await pool.query(
    `DELETE FROM user_psr_scopes
     WHERE user_id = $1
       AND LOWER(BTRIM(client)) = LOWER(BTRIM($2))
       AND LOWER(BTRIM(city)) = LOWER(BTRIM($3))
       AND LOWER(BTRIM(jobsite)) = LOWER(BTRIM($4))
     RETURNING id`,
    [String(userId), String(client || ''), String(city || ''), String(jobsite || '')]
  );
  const grantRes = await pool.query(
    `DELETE FROM user_folder_grants
     WHERE user_id = $1 AND app = 'pipesync'
       AND LOWER(BTRIM(client_id)) = LOWER(BTRIM($2))
       AND LOWER(BTRIM(psr_city)) = LOWER(BTRIM($3))
       AND LOWER(BTRIM(job_id)) = LOWER(BTRIM($4))
     RETURNING id`,
    [String(userId), String(client || ''), String(city || ''), String(jobsite || '')]
  );
  return { scopesRemoved: scopeRes.rowCount, grantsRemoved: grantRes.rowCount };
}

/**
 * Accounts that reach every client and job because of what they are, not what was shared.
 * The caller narrows these with `canManagePortalExtras` — the same test `userIsPortalAdmin` uses.
 */
async function listRoleBasedViewers(pool) {
  const r = await pool.query(
    `SELECT CAST(u.id AS text) AS user_id, u.username, u.display_name, u.email,
            u.is_admin, u.account_type, u.employee_role, u.self_signup, u.portal_files_client_id,
            (t.owner_user_id IS NOT NULL) AS saas_tenant_owner
     FROM users u
     LEFT JOIN saas_tenant_instances t ON t.owner_user_id = CAST(u.id AS text)
     WHERE u.is_admin = true
        OR LOWER(COALESCE(u.employee_role, '')) IN ('admin', 'superadmin')
        OR t.owner_user_id IS NOT NULL
     ORDER BY lower(coalesce(u.display_name, u.username))`
  );
  return r.rows;
}

async function jobHasDirectUserFolderGrants(pool, clientId, jobId) {
  const r = await pool.query(
    `SELECT 1 FROM user_folder_grants
     WHERE app = 'pipeshare' AND client_id = $1 AND job_id = $2 AND enabled = true AND can_view = true
     LIMIT 1`,
    [String(clientId), String(jobId)]
  );
  return r.rows.length > 0;
}

async function saveUserFolderGrantsForScope(pool, scope, grants) {
  const where = scopeWhereClause(scope);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`DELETE FROM user_folder_grants WHERE ${where.sql}`, where.params);
    const saved = [];
    for (const grant of grants) {
      const userId = cleanString(grant?.userId ?? grant?.user_id);
      if (!userId) continue;
      const enabled = grant?.enabled !== false;
      const canView = enabled && grant?.canView !== false;
      const canEdit = enabled && !!grant?.canEdit;
      const canDelete = enabled && !!grant?.canDelete;
      const canUpload = enabled && !!grant?.canUpload;
      const canDownload = enabled && !!grant?.canDownload;
      if (!canView && !canEdit && !canDelete && !canUpload && !canDownload) continue;
      const r = await client.query(
        `INSERT INTO user_folder_grants
          (user_id, app, client_id, job_id, path_prefix, psr_scope_level, psr_city, recursive,
           enabled, can_view, can_edit, can_delete, can_upload, can_download)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
         RETURNING id, user_id, app, client_id, job_id, path_prefix, psr_scope_level, psr_city,
                   recursive, enabled, can_view, can_edit, can_delete, can_upload, can_download`,
        [
          userId,
          scope.app,
          scope.clientId,
          scope.jobId || '',
          scope.pathPrefix || '',
          scope.psrScopeLevel || '',
          scope.psrCity || '',
          scope.recursive !== false,
          enabled,
          canView,
          canEdit,
          canDelete,
          canUpload,
          canDownload
        ]
      );
      const row = r.rows[0];
      const userRes = await client.query(
        `SELECT username, display_name FROM users WHERE CAST(id AS text) = $1 LIMIT 1`,
        [userId]
      );
      saved.push({ ...row, username: userRes.rows[0]?.username, display_name: userRes.rows[0]?.display_name });
    }
    await client.query('COMMIT');
    return saved;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

async function syncPsrScopeForUserGrant(pool, scope, grantRow) {
  if (scope.app !== 'pipesync') return;
  const userId = cleanString(grantRow?.user_id ?? grantRow?.userId);
  if (!userId) return;
  const client = cleanString(scope.clientId);
  const city = cleanString(scope.psrCity);
  const jobsite = cleanString(scope.jobId);
  const recordId = jobsite;
  if (!client) return;
  let targetCity = city;
  let targetJobsite = jobsite || 'NOT SET';
  if (scope.psrScopeLevel === 'client') {
    targetCity = city || 'NOT SET';
    targetJobsite = jobsite || 'NOT SET';
  } else if (scope.psrScopeLevel === 'city') {
    targetJobsite = jobsite || 'NOT SET';
  }
  if (!targetCity && scope.psrScopeLevel !== 'client') return;
  await pool.query(
    `INSERT INTO user_psr_scopes (user_id, client, city, jobsite, psr_record_id)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (user_id, client, city, jobsite)
     DO UPDATE SET psr_record_id = COALESCE(NULLIF(EXCLUDED.psr_record_id, ''), user_psr_scopes.psr_record_id)`,
    [userId, client, targetCity || 'NOT SET', targetJobsite, recordId || null]
  );
}

/**
 * Tables this module owns. `user_folder_grants` itself is created with the rest of the
 * schema on boot; the `source` column here marks which rows a clearance save may replace.
 */
async function initUserGrantsSchema(pool) {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS user_access_clearance (
      user_id TEXT PRIMARY KEY,
      clearance JSONB NOT NULL DEFAULT '{}'::jsonb,
      updated_by_user_id TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query(
    `ALTER TABLE user_folder_grants ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'share'`
  );
  await pool.query(
    `CREATE INDEX IF NOT EXISTS idx_user_folder_grants_source ON user_folder_grants (user_id, app, source)`
  );
}

function blankClearance() {
  return {
    jobs: 'none',
    files: 'none',
    folders: 'none',
    jobIds: [],
    clientGrants: [],
    cityGrants: [],
    jobGrants: [],
    fileRefs: [],
    folderRefs: []
  };
}

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

/**
 * How a Files or Folders block is set: the whole list at one level, or picked items.
 * Anything else — including the `none` a never-saved account starts on — reads as `select`,
 * which is how the Admin panel itself draws it.
 */
function pickMode(raw) {
  const v = cleanString(raw).toLowerCase();
  return v === 'view' || v === 'full' || v === 'select' ? v : 'select';
}

/**
 * Keep only the keys the Admin panel renders, so a stored clearance cannot smuggle
 * in fields the UI would then echo back.
 */
function normalizeClearance(raw) {
  const input = raw && typeof raw === 'object' ? raw : {};
  const clearance = blankClearance();
  clearance.jobs = pickMode(input.jobs);
  clearance.files = pickMode(input.files);
  clearance.folders = pickMode(input.folders);
  clearance.clientGrants = asArray(input.clientGrants)
    .map((row) => ({ clientId: cleanString(row?.clientId), mode: normalizeFolderAccessMode(row?.mode) }))
    .filter((row) => row.clientId && row.mode);
  clearance.cityGrants = asArray(input.cityGrants)
    .map((row) => ({
      clientId: cleanString(row?.clientId),
      city: cleanString(row?.city),
      mode: normalizeFolderAccessMode(row?.mode)
    }))
    .filter((row) => row.clientId && row.mode);
  clearance.jobGrants = asArray(input.jobGrants)
    .map((row) => ({
      jobId: cleanString(row?.jobId),
      clientId: cleanString(row?.clientId),
      city: cleanString(row?.city),
      mode: normalizeFolderAccessMode(row?.mode)
    }))
    .filter((row) => row.jobId && row.mode);
  clearance.jobIds = [...new Set(clearance.jobGrants.map((row) => row.jobId))];
  const ref = (row) => ({
    jobId: cleanString(row?.jobId),
    clientId: cleanString(row?.clientId),
    path: normalizeRelPath(row?.path),
    name: cleanString(row?.name) || normalizeRelPath(row?.path).split('/').pop() || '',
    fileId: cleanString(row?.fileId),
    // Picked before this field existed: view only, never more than was chosen.
    mode: normalizeFolderAccessMode(row?.mode) || 'view'
  });
  clearance.folderRefs = asArray(input.folderRefs)
    .map(ref)
    .filter((row) => row.jobId && row.path);
  clearance.fileRefs = asArray(input.fileRefs)
    .map(ref)
    .filter((row) => row.jobId && row.path);
  return clearance;
}

/**
 * The Admin panel's saved job / file / folder access. Rebuilt from the grants a person
 * already holds when nothing has been saved for them yet, so the panel is never blank
 * for someone who was given folders before this screen existed.
 */
async function loadAccessClearanceForUser(pool, userId) {
  const stored = await pool.query(
    `SELECT clearance, updated_at FROM user_access_clearance WHERE user_id = $1 LIMIT 1`,
    [String(userId)]
  );
  if (stored.rowCount) {
    return {
      clearance: normalizeClearance(stored.rows[0].clearance),
      savedAt: stored.rows[0].updated_at,
      derived: false
    };
  }
  const grants = await pool.query(
    `SELECT client_id, job_id, path_prefix, recursive, enabled,
            can_view, can_edit, can_delete, can_upload, can_download
     FROM user_folder_grants
     WHERE user_id = $1 AND app = 'pipeshare' AND psr_scope_level = ''
     ORDER BY path_prefix ASC`,
    [String(userId)]
  );
  const clearance = blankClearance();
  for (const row of grants.rows) {
    const mode = mapCompanyGrantToPortalGrant(row).access_mode;
    if (mode === 'off') continue;
    const path = normalizeRelPath(row.path_prefix);
    const jobId = cleanString(row.job_id);
    const clientId = cleanString(row.client_id);
    // A whole-job row says "the whole job", which no Jobsite Data Access badge can stand for:
    // the badges name job-schedule clients and jobs, not PipeShare ones. Left alone, and left
    // in force — only rows this screen wrote are ever replaced.
    if (!path) continue;
    const entry = { jobId, clientId, path, name: path.split('/').pop() || path, fileId: '', mode };
    if (row.recursive === false) clearance.fileRefs.push(entry);
    else clearance.folderRefs.push(entry);
  }
  if (clearance.folderRefs.length) clearance.folders = 'select';
  if (clearance.fileRefs.length) clearance.files = 'select';
  return { clearance, savedAt: null, derived: true };
}

/**
 * The picked files and folders as real path grants.
 *
 * Only the Files and Folders blocks are turned into grants. The Jobsite Data Access badges
 * name job-schedule clients and jobs, whose ids are not the PipeShare `client_id` / `job_id`
 * a path grant is keyed by, so writing them here would make rows the ACL could never match.
 * Those badges are kept on the clearance only.
 *
 * `full` or `view` on a block means the whole workspace, which is already what someone with
 * no path grants gets, so it writes nothing: a block set back to full un-narrows them.
 *
 * @returns {Array<{ clientId: string, jobId: string, pathPrefix: string, recursive: boolean, mode: string }>}
 */
function clearanceToGrantRows(rawClearance) {
  // Read the same shape that gets stored, so what is saved and what is enforced agree.
  const clearance = normalizeClearance(rawClearance);
  const rows = [];
  const addRefs = (refs, recursive) => {
    for (const refRow of asArray(refs)) {
      const jobId = cleanString(refRow?.jobId);
      const clientId = cleanString(refRow?.clientId);
      const path = normalizeRelPath(refRow?.path);
      if (!jobId || !clientId || !path) continue;
      rows.push({
        clientId,
        jobId,
        pathPrefix: path,
        recursive,
        mode: normalizeFolderAccessMode(refRow?.mode) || 'view'
      });
    }
  };
  if (clearance?.folders === 'select') addRefs(clearance?.folderRefs, true);
  if (clearance?.files === 'select') addRefs(clearance?.fileRefs, false);
  return rows;
}

/**
 * Save the Admin panel's access for one person: the exact screen state as JSON, plus the
 * path grants the ACL reads on every request.
 *
 * Only rows this screen created (`source = 'clearance'`) are replaced. A row that came from
 * a right-click share keeps that source, so re-saving here can never silently un-share it.
 *
 * @param {Array|null} grantRows result of {@link clearanceToGrantRows}, or null to leave grants alone
 */
async function saveAccessClearanceForUser(pool, userId, rawClearance, grantRows, savedByUserId) {
  const clearance = normalizeClearance(rawClearance);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      `INSERT INTO user_access_clearance (user_id, clearance, updated_by_user_id, updated_at)
       VALUES ($1, $2::jsonb, $3, NOW())
       ON CONFLICT (user_id)
       DO UPDATE SET clearance = EXCLUDED.clearance,
                     updated_by_user_id = EXCLUDED.updated_by_user_id,
                     updated_at = NOW()`,
      [String(userId), JSON.stringify(clearance), cleanString(savedByUserId) || null]
    );
    let materialized = null;
    if (Array.isArray(grantRows)) {
      await client.query(
        `DELETE FROM user_folder_grants
         WHERE user_id = $1 AND app = 'pipeshare' AND psr_scope_level = '' AND source = $2`,
        [String(userId), CLEARANCE_SOURCE]
      );
      materialized = 0;
      for (const row of grantRows) {
        const flags = accessModeToCompanyFlags(row.mode);
        await client.query(
          `INSERT INTO user_folder_grants
            (user_id, app, client_id, job_id, path_prefix, psr_scope_level, psr_city, recursive,
             enabled, can_view, can_edit, can_delete, can_upload, can_download, source)
           VALUES ($1, 'pipeshare', $2, $3, $4, '', '', $5, true, $6, $7, $8, $9, $10, $11)
           ON CONFLICT (user_id, app, client_id, job_id, path_prefix, psr_scope_level, psr_city)
           DO UPDATE SET
             recursive = EXCLUDED.recursive,
             enabled = true,
             can_view = EXCLUDED.can_view,
             can_edit = EXCLUDED.can_edit,
             can_delete = EXCLUDED.can_delete,
             can_upload = EXCLUDED.can_upload,
             can_download = EXCLUDED.can_download,
             source = user_folder_grants.source,
             updated_at = NOW()`,
          [
            String(userId),
            row.clientId,
            row.jobId,
            row.pathPrefix,
            row.recursive !== false,
            flags.canView,
            flags.canEdit,
            flags.canDelete,
            flags.canUpload,
            flags.canDownload,
            CLEARANCE_SOURCE
          ]
        );
        materialized += 1;
      }
    }
    await client.query('COMMIT');
    return { clearance, materialized };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

module.exports = {
  FOLDER_ACCESS_MODES,
  normalizeFolderAccessMode,
  initUserGrantsSchema,
  blankClearance,
  normalizeClearance,
  clearanceToGrantRows,
  loadAccessClearanceForUser,
  saveAccessClearanceForUser,
  serializeUserFolderGrantRow,
  loadUserFolderGrantsForScope,
  loadDirectUserFolderGrantsForUser,
  listFolderGrantsForUser,
  listFolderGrantsForJob,
  listPsrScopeHolders,
  listPipesyncGrantsForClient,
  listRoleBasedViewers,
  listShareAccounts,
  addFolderGrantForUser,
  removeFolderGrantForUser,
  removePsrScopeForUser,
  jobHasDirectUserFolderGrants,
  saveUserFolderGrantsForScope,
  syncPsrScopeForUserGrant,
  flagsForShareAccessMode
};
