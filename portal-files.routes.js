'use strict';

/**
 * Client portal Wasabi proxy — same auth as the rest of horizon-backend.
 * Env (Render): WASABI_ACCESS_KEY_ID, WASABI_SECRET_ACCESS_KEY, WASABI_BUCKET,
 * WASABI_REGION, WASABI_ENDPOINT (also accepts WASABI_ACCESS_KEY / WASABI_SECRET_KEY).
 *
 * Heavy GET traffic (video, large downloads) should use `/api/files/presign/:id`,
 * `/api/files/share-view/:token/presign/:id`, or `/api/guest/share/:token/presign/:id`
 * so browsers fetch object bytes directly from Wasabi (configure bucket CORS for your portal origins, including GET/HEAD with Range for progressive video).
 * Multipart resumable chunks still POST through this service unless extended with presigned part URLs.
 * Folder ZIP: use `GET /folders/zip-manifest` + `POST /presign-batch` + browser zip (bytes: Wasabi → browser only).
 */

const { AsyncLocalStorage } = require('async_hooks');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const {
  filterTreeForSharePayload,
  sharePayloadAllowsFile,
  isValidEmail
} = require('./share-helpers.js');
const multer = require('multer');
const {
  AbortMultipartUploadCommand,
  CompleteMultipartUploadCommand,
  CreateMultipartUploadCommand,
  S3Client,
  CopyObjectCommand,
  DeleteObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  UploadPartCommand
} = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');
const { Upload } = require('@aws-sdk/lib-storage');
const { NodeHttpHandler } = require('@smithy/node-http-handler');
const { withWasabiSlot, WasabiBusyError } = require('./lib/wasabi-call-gate');
const { canManagePortalExtras, looksLikeMike } = require('./capabilities');
const {
  resolveStorageBackend,
  resolveStorageBackendForProcess
} = require('./lib/portal-storage-backend');
const { isValidPipesyncPlanPageStorageKey } = require('./admin-attachments-wasabi');
const { mergeWincanProblems, tenantKey: jobScheduleTenantKey } = require('./lib/job-schedule-store');
const {
  resolveTenantStorageContext,
  fullJobPrefix,
  fullObjectKey,
  parseJobFromPrefixedObjectKey,
  isPortalClientsObjectKey,
  assertKeyWithinTenantRoot,
  assertTenantPortalScope,
  resolveStorageRootForJob
} = require('./lib/tenant-storage-context');
const {
  isTenantPortalClientId,
  isHiddenPortalTreeRelPath,
  filterHiddenPortalTreeForTenantClient
} = require('./lib/portal-hidden-tree-paths');
const {
  isDailyReportProblemsRelPath,
  omitDailyReportProblemsTree
} = require('./lib/daily-report-problem-videos');
const {
  isPortalHlsSidecarRelPath,
  schedulePortalVideoHls,
  getPortalVideoHlsStatus,
  loadRewrittenHlsPlaylist,
  scheduleDeletePortalVideoHls,
  isHlsPlaylistName
} = require('./lib/portal-video-hls');
const {
  loadEffectivePathGrantsForUser,
  jobHasAnyEffectivePathGrants,
  listPrefixAllowedByGrants,
  migrateLegacyScopeAuthorityForUserJob,
  recordTrashBinEntry,
  loadUserCompanyMembership,
  companyJobHasFolderGrants,
  buildSkeletonPath
} = require('./company-permissions.service');

const CATEGORIES = new Set(['videos', 'db3', 'pdf', 'photos']);
const FOLDER_MARKER = '.hp-folder';
const DATA_AUTO_SYNC_MODE = 'dataautosync';
/** Shared Base folder for AutoSync Option 2 (crew share one tree; not per-user path prefixes). */
const DATA_AUTO_SYNC_SHARED_BASE = String(process.env.DATA_AUTO_SYNC_SHARED_BASE || 'Jobs').trim() || 'Jobs';
/** Client / non-employee AUTOSYNC accounts default to this job folder (default 8; override with DATA_AUTO_SYNC_CLIENT_JOB_ID). */
const DATA_AUTO_SYNC_JOB_ID = String(process.env.DATA_AUTO_SYNC_CLIENT_JOB_ID || '8').trim() || '8';
/** `roles.dataAutoSyncEmployee` users who are not portal admins are pinned to this folder (default 2). */
const DATA_AUTO_SYNC_EMPLOYEE_JOB_ID = String(process.env.DATA_AUTO_SYNC_EMPLOYEE_JOB_ID || '2').trim() || '2';
/** When no explicit jobId is provided, portal admins start on this folder. */
const DATA_AUTO_SYNC_ADMIN_DEFAULT_JOB_ID =
  String(process.env.DATA_AUTO_SYNC_ADMIN_DEFAULT_JOB_ID || '8').trim() || '8';
/** Job ids under portal-users that are infra (system-state, sql-mirror) — hide from Folder view picker. */
const PORTAL_NON_BROWSABLE_JOB_IDS = new Set(
  String(process.env.PORTAL_NON_BROWSABLE_JOB_IDS || '3,1,4')
    .split(/[,;\s]+/)
    .map((x) => x.trim())
    .filter(Boolean)
);
const PORTAL_FOLDER_DELETE_CONCURRENCY = clampIntEnv('PORTAL_FOLDER_DELETE_CONCURRENCY', 8, 1, 32);
/** Parallel Wasabi CopyObject calls for folder clone/move (billable package / bridge). */
const PORTAL_FOLDER_COPY_CONCURRENCY = clampIntEnv('PORTAL_FOLDER_COPY_CONCURRENCY', 16, 1, 48);
/** Max items per {@code POST /check-paths} (JSON body stays well under express 4mb). */
const PORTAL_CHECK_PATHS_MAX = clampIntEnv('PORTAL_CHECK_PATHS_MAX', 800, 50, 2000);
/** Parallel S3 HeadObject calls per check-paths request. Shares the process Wasabi gate. */
const PORTAL_CHECK_PATHS_HEAD_CONCURRENCY = clampIntEnv('PORTAL_CHECK_PATHS_HEAD_CONCURRENCY', 8, 1, 24);
/** Max SHA-256 digests per {@code POST /find-hashes-paths} (Data Auto Sync bulk dedupe; JSON body limit). */
const PORTAL_FIND_HASHES_BULK_MAX = clampIntEnv('PORTAL_FIND_HASHES_BULK_MAX', 120, 8, 200);

/**
 * When the job has path grants, users with **no** matching `portal_path_grants` rows see an empty tree (strict).
 * Set `PORTAL_LENIENT_PATH_GRANTS=1` to allow portal clients with zero personal grants to see the full job
 * (legacy escape hatch only).
 */
function portalLenientPathGrantsEnabled() {
  const raw = process.env.PORTAL_LENIENT_PATH_GRANTS;
  if (raw === undefined || String(raw).trim() === '') return false;
  const v = String(raw).trim().toLowerCase();
  if (v === '1' || v === 'true' || v === 'yes' || v === 'on') return true;
  return false;
}

/** PipeShare + Data Auto Sync file APIs; Auto Sync Master is an admin-granted privilege separate from full portal files. */
function userHasPortalFilesOrAutosyncMaster(user) {
  return user?.portalFilesAccessGranted === true || user?.autosyncMasterGranted === true;
}

/**
 * @param {import('express').Request['user'] | null | undefined} user
 * @param {Array<{ path_prefix: string, recursive: boolean, access_mode: string }>} userGrants
 */
function bypassPathGrantsForLenientPortalClient(user, userGrants) {
  if (!portalLenientPathGrantsEnabled()) return false;
  if (!user || !userHasPortalFilesOrAutosyncMaster(user)) return false;
  if (userCanManagePortalExtras(user)) return false;
  return !userGrants.length;
}

function clampIntEnv(name, fallback, min, max) {
  const raw = Number(process.env[name]);
  if (!Number.isFinite(raw)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(raw)));
}

/**
 * @template T, R
 * @param {T[]} items
 * @param {number} concurrency
 * @param {(item: T) => Promise<R>} fn
 * @returns {Promise<R[]>}
 */
async function mapWithConcurrency(items, concurrency, fn) {
  if (!items.length) return [];
  const results = new Array(items.length);
  let next = 0;
  const n = items.length;
  const workers = Math.min(Math.max(1, Math.floor(concurrency)), n);
  const worker = async () => {
    for (;;) {
      const i = next++;
      if (i >= n) return;
      results[i] = await fn(items[i]);
    }
  };
  await Promise.all(Array.from({ length: workers }, () => worker()));
  return results;
}

/**
 * Portal ACL / path grants (aligned with `capabilities.canManagePortalExtras`: global admin or env whitelist).
 * @param {import('express').Request['user']} user
 */
function userCanManagePortalExtras(user) {
  return canManagePortalExtras(user);
}

/** @param {import('express').Request['user']} user */
function userIsPortalAdmin(user) {
  if (userCanManagePortalExtras(user)) return true;
  if (user?.capabilities?.canManagePortalExtras === true) return true;
  if (user?.isAdmin === true && looksLikeMike(user)) return true;
  return false;
}

/**
 * Fine-grained non-admin portal capabilities.
 * @param {import('express').Request['user']} user
 * @param {'upload'|'download'|'edit'|'delete'} capability
 */
function userCanPortalCapability(user, capability) {
  if (!user) return false;
  if (userIsPortalAdmin(user)) return true;
  const roles = user.roles && typeof user.roles === 'object' ? user.roles : {};
  if (capability === 'upload') return roles.portalUpload === true;
  if (capability === 'download') return roles.portalDownload === true;
  if (capability === 'edit') return roles.portalEdit === true;
  if (capability === 'delete') return roles.portalDelete === true;
  return false;
}

/**
 * @param {import('express').Request['user']} user
 */
function userCanDataAutoSync(user) {
  if (!user) return false;
  if (userIsPortalAdmin(user)) return true;
  const roles = user.roles && typeof user.roles === 'object' ? user.roles : {};
  return roles.dataAutoSyncEmployee === true;
}

/** AUTOSYNC line employee: `dataAutoSyncEmployee` role without portal-admin extras (folder 2 only). */
function isDataAutoSyncLineEmployee(user) {
  return userCanDataAutoSync(user) && !userIsPortalAdmin(user);
}

function pickUserDefaultClientId(user) {
  if (!user) return '';
  const scoped = Array.isArray(user.portalScopes) ? user.portalScopes : [];
  const firstScopedClient = String(scoped[0]?.clientId || '').trim();
  if (firstScopedClient) return firstScopedClient;
  return String(user.portalFilesClientId || '').trim();
}

/**
 * Explicit DataAutoSync job assignment from user/session fields.
 * Uses legacy `(portalFilesClientId, portalFilesJobId)` when compatible with active client,
 * otherwise falls back to the first scoped portal job for that client.
 * @param {import('express').Request['user']} user
 * @param {string} clientId
 */
function pickExplicitDataAutoSyncJobId(user, clientId) {
  if (!user) return '';
  const activeClient = String(clientId || '').trim();
  const legacyClient = String(user.portalFilesClientId || '').trim();
  const legacyJob = String(user.portalFilesJobId || '').trim();
  if (legacyJob && (!activeClient || !legacyClient || legacyClient === activeClient)) return legacyJob;
  const scopes = Array.isArray(user.portalScopes) ? user.portalScopes : [];
  let firstAny = '';
  for (const scope of scopes) {
    const scopeClient = String(scope?.clientId || '').trim();
    const scopeJob = String(scope?.jobId || '').trim();
    if (!scopeClient || !scopeJob) continue;
    if (!firstAny) firstAny = scopeJob;
    if (activeClient && scopeClient === activeClient) return scopeJob;
  }
  return firstAny;
}

function readPortalMode(req, source) {
  const bodyMode =
    source && typeof source === 'object'
      ? String(source.portalMode || source.mode || source.appMode || '').trim().toLowerCase()
      : '';
  const queryMode = String(req?.query?.portalMode || req?.query?.mode || '').trim().toLowerCase();
  const headerMode = String(req?.headers?.['x-hp-portal-mode'] || '').trim().toLowerCase();
  return bodyMode || queryMode || headerMode;
}

/**
 * Resolve effective client/job for regular portal or DataAutoSync mode.
 * DataAutoSync mode defaults non-admins to a fixed client folder (job id),
 * while admins may pick any folder via explicit jobId override.
 */
function resolvePortalScope(req, source, options = {}) {
  const mode = readPortalMode(req, source);
  const isDataAutoSync = mode === DATA_AUTO_SYNC_MODE;
  if (isDataAutoSync) {
    const u = req?.user;
    const dasOk = userCanDataAutoSync(u) || userIsPortalAdmin(u) || userHasPortalFilesOrAutosyncMaster(u);
    if (!dasOk) {
      return { error: 'DataAutoSync access is not enabled for this account' };
    }
  }
  const rawClient =
    source && typeof source === 'object'
      ? String(source.clientId || source.client_id || '').trim()
      : '';
  const rawJob =
    source && typeof source === 'object' ? String(source.jobId || source.job_id || '').trim() : '';
  const clientId = rawClient || (isDataAutoSync ? pickUserDefaultClientId(req?.user) : '');
  const requireJob = options.requireJob !== false;
  const adminCanOverrideDataAutoSyncJob = isDataAutoSync && userIsPortalAdmin(req?.user);
  const explicitDataAutoSyncJobId = isDataAutoSync ? pickExplicitDataAutoSyncJobId(req?.user, clientId) : '';
  const jobId = isDataAutoSync
    ? adminCanOverrideDataAutoSyncJob && rawJob
      ? rawJob
      : adminCanOverrideDataAutoSyncJob
        ? DATA_AUTO_SYNC_ADMIN_DEFAULT_JOB_ID
        : explicitDataAutoSyncJobId || (isDataAutoSyncLineEmployee(req?.user) ? DATA_AUTO_SYNC_EMPLOYEE_JOB_ID : DATA_AUTO_SYNC_JOB_ID)
    : rawJob;
  if (!clientId || (requireJob && !jobId)) {
    return { error: 'clientId and jobId are required' };
  }
  return { clientId, jobId, isDataAutoSync };
}

const portalUpload = multer({
  dest: os.tmpdir(),
  limits: { fileSize: 25 * 1024 * 1024 * 1024 }
});

const portalBatchUpload = multer({
  dest: os.tmpdir(),
  limits: { fileSize: 25 * 1024 * 1024 * 1024, files: 100 }
});

/**
 * Resumable chunk endpoint benefits from in-memory buffers:
 * avoids temp-disk write + re-read before hashing/uploading.
 */
const portalChunkUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 80 * 1024 * 1024 }
});

/**
 * Multipart upload to Wasabi (S3 API): parallel part uploads over multiple connections.
 * queueSize = concurrent UploadPart calls; partSize must be ≥5MB (S3 rules, except last part).
 */
const S3_UPLOAD_PARALLEL = { queueSize: 10, partSize: 16 * 1024 * 1024 };

/**
 * @param {import('@aws-sdk/client-s3').S3Client} s3Client
 * @param {string} bucketName
 * @param {string} Key
 * @param {string} tempPath
 * @param {string} contentType
 */
async function s3UploadFromTempPath(s3Client, bucketName, Key, tempPath, contentType) {
  const stream = fs.createReadStream(tempPath);
  const uploadTask = new Upload({
    client: s3Client,
    queueSize: S3_UPLOAD_PARALLEL.queueSize,
    partSize: S3_UPLOAD_PARALLEL.partSize,
    params: {
      Bucket: bucketName,
      Key,
      Body: stream,
      ContentType: contentType || 'application/octet-stream'
    }
  });
  try {
    await uploadTask.done();
  } finally {
    fs.unlink(tempPath, () => {});
  }
}

function portalUploadKey(clientId, jobId, folderPathRel, originalName, explicitCategory, root = '') {
  const fp = normalizeRelPath(folderPathRel || '');
  const pref = jobPrefix(String(clientId), String(jobId), root);
  const safeName = sanitizeFilename(originalName);
  if (fp) {
    return `${pref}${fp}/${safeName}`;
  }
  /** SaaS tenants build their own folder tree — root uploads land at job root, not type buckets. */
  if (isTenantPortalClientId(clientId)) {
    return `${pref}${safeName}`;
  }
  const cat = explicitCategory || inferCategoryFromFilename(originalName);
  return objectKey(String(clientId), String(jobId), String(cat), originalName, root);
}

/**
 * @template T
 * @param {T[]} array
 * @param {number} concurrency
 * @param {(item: T, index: number) => Promise<void>} fn
 */
async function runPool(array, concurrency, fn) {
  let i = 0;
  const n = Math.max(1, Math.min(concurrency, array.length || 1));
  const workers = Array.from({ length: n }, async () => {
    while (true) {
      const idx = i++;
      if (idx >= array.length) return;
      await fn(array[idx], idx);
    }
  });
  await Promise.all(workers);
}

/**
 * @template T
 * @param {T[]} array
 * @param {number} concurrency
 * @param {(item: T, index: number) => Promise<void>} fn
 * @returns {Promise<Array<{ index: number, error: unknown }>>}
 */
async function runPoolCollectErrors(array, concurrency, fn) {
  const errors = [];
  await runPool(array, concurrency, async (item, index) => {
    try {
      await fn(item, index);
    } catch (error) {
      errors.push({ index, error });
    }
  });
  return errors;
}

function summarizePoolErrors(phase, errors, mapping) {
  if (!errors || errors.length === 0) return null;
  const first = errors[0];
  const firstMsg =
    first && first.error instanceof Error
      ? first.error.message
      : String(first && first.error ? first.error : 'Unknown error');
  const firstFrom = mapping?.[first.index]?.from || '';
  const firstTo = mapping?.[first.index]?.to || '';
  return `${phase} failed (${errors.length} items). firstIndex=${first.index} firstFrom=${firstFrom} firstTo=${firstTo} firstError=${firstMsg}`;
}

let portalResumeSchemaReady = null;

/**
 * Server-side state for resumable multipart uploads.
 * Keeps progress across tab close / browser restart / transient network outages.
 */
async function ensurePortalResumeSchema(pool) {
  if (!portalResumeSchemaReady) {
    portalResumeSchemaReady = (async () => {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS portal_upload_sessions (
          id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
          user_id TEXT NOT NULL,
          client_id TEXT NOT NULL,
          job_id TEXT NOT NULL,
          folder_path TEXT NOT NULL DEFAULT '',
          file_name TEXT NOT NULL,
          file_size BIGINT NOT NULL,
          mime_type TEXT NOT NULL DEFAULT '',
          object_key TEXT NOT NULL,
          multipart_upload_id TEXT NOT NULL,
          chunk_size INTEGER NOT NULL,
          sha256 TEXT,
          status TEXT NOT NULL DEFAULT 'uploading',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          completed_at TIMESTAMPTZ
        )
      `);
      await pool.query(
        `CREATE INDEX IF NOT EXISTS idx_portal_upload_sessions_user_status
         ON portal_upload_sessions (user_id, status, updated_at DESC)`
      );
      await pool.query(
        `CREATE INDEX IF NOT EXISTS idx_portal_upload_sessions_scope
         ON portal_upload_sessions (client_id, job_id, status, updated_at DESC)`
      );
      await pool.query(
        `CREATE INDEX IF NOT EXISTS idx_portal_upload_sessions_sha
         ON portal_upload_sessions (client_id, job_id, lower(btrim(sha256)))
         WHERE status = 'completed' AND sha256 IS NOT NULL`
      );
      await pool.query(`
        CREATE TABLE IF NOT EXISTS portal_upload_session_parts (
          session_id UUID NOT NULL REFERENCES portal_upload_sessions(id) ON DELETE CASCADE,
          part_number INTEGER NOT NULL,
          etag TEXT NOT NULL,
          sha256 TEXT,
          size BIGINT NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          PRIMARY KEY (session_id, part_number)
        )
      `);
      await pool.query(
        `ALTER TABLE portal_upload_session_parts
         ADD COLUMN IF NOT EXISTS sha256 TEXT`
      );
    })().catch((e) => {
      portalResumeSchemaReady = null;
      throw e;
    });
  }
  return portalResumeSchemaReady;
}

let portalObjectSha256SchemaReady = null;

/** SHA-256 for presigned PUT / browser-agnostic multipart (no `portal_upload_sessions` row). */
async function ensurePortalObjectSha256Schema(pool) {
  if (!portalObjectSha256SchemaReady) {
    portalObjectSha256SchemaReady = (async () => {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS portal_object_sha256 (
          object_key TEXT PRIMARY KEY,
          client_id TEXT NOT NULL,
          job_id TEXT NOT NULL,
          sha256 TEXT NOT NULL,
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      await pool.query(
        `CREATE INDEX IF NOT EXISTS idx_portal_object_sha256_scope ON portal_object_sha256 (client_id, job_id)`
      );
      await pool.query(
        `CREATE INDEX IF NOT EXISTS idx_portal_object_sha256_hash
         ON portal_object_sha256 (client_id, job_id, lower(sha256))`
      );
    })().catch((e) => {
      portalObjectSha256SchemaReady = null;
      throw e;
    });
  }
  return portalObjectSha256SchemaReady;
}

let portalObjectUploadedBySchemaReady = null;

/** Who uploaded each object (AutoSync Shared Base — filterable in PipeShare). */
async function ensurePortalObjectUploadedBySchema(pool) {
  if (!portalObjectUploadedBySchemaReady) {
    portalObjectUploadedBySchemaReady = (async () => {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS portal_object_uploaded_by (
          object_key TEXT PRIMARY KEY,
          client_id TEXT NOT NULL,
          job_id TEXT NOT NULL,
          username TEXT NOT NULL DEFAULT '',
          display_name TEXT NOT NULL DEFAULT '',
          user_id TEXT NOT NULL DEFAULT '',
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      await pool.query(
        `CREATE INDEX IF NOT EXISTS idx_portal_object_uploaded_by_scope ON portal_object_uploaded_by (client_id, job_id)`
      );
    })().catch((e) => {
      portalObjectUploadedBySchemaReady = null;
      throw e;
    });
  }
  return portalObjectUploadedBySchemaReady;
}

let portalObjectActivitySchemaReady = null;

/**
 * Last edit and last view per object — the other two facts on the PipeShare file info badge.
 * One row per object holds the most recent editor and the most recent viewer.
 */
async function ensurePortalObjectActivitySchema(pool) {
  if (!portalObjectActivitySchemaReady) {
    portalObjectActivitySchemaReady = (async () => {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS portal_object_activity (
          object_key TEXT PRIMARY KEY,
          client_id TEXT NOT NULL,
          job_id TEXT NOT NULL,
          edited_username TEXT NOT NULL DEFAULT '',
          edited_display_name TEXT NOT NULL DEFAULT '',
          edited_user_id TEXT NOT NULL DEFAULT '',
          edited_action TEXT NOT NULL DEFAULT '',
          edited_at TIMESTAMPTZ,
          viewed_username TEXT NOT NULL DEFAULT '',
          viewed_display_name TEXT NOT NULL DEFAULT '',
          viewed_user_id TEXT NOT NULL DEFAULT '',
          viewed_at TIMESTAMPTZ
        )
      `);
      await pool.query(
        `CREATE INDEX IF NOT EXISTS idx_portal_object_activity_scope ON portal_object_activity (client_id, job_id)`
      );
    })().catch((e) => {
      portalObjectActivitySchemaReady = null;
      throw e;
    });
  }
  return portalObjectActivitySchemaReady;
}

function resumableChunkSize(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return 8 * 1024 * 1024;
  return Math.max(5 * 1024 * 1024, Math.min(64 * 1024 * 1024, Math.floor(n)));
}

function isUploadSessionOpen(row) {
  return row && row.status === 'uploading' && row.multipart_upload_id;
}

function contiguousUploadedBytes(parts) {
  let expect = 1;
  let bytes = 0;
  for (const p of parts) {
    const pn = Number(p.part_number);
    if (!Number.isFinite(pn) || pn !== expect) break;
    bytes += Number(p.size || 0);
    expect += 1;
  }
  return bytes;
}

function normalizeSha256Hex(input) {
  return String(input || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-f0-9]/g, '');
}

/**
 * @param {string} filePath
 * @returns {Promise<string>}
 */
function sha256HexForBuffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/**
 * @param {NodeJS.ReadableStream} stream
 * @returns {Promise<string>}
 */
async function sha256HexForReadable(stream) {
  const h = crypto.createHash('sha256');
  return await new Promise((resolve, reject) => {
    stream.on('data', (chunk) => h.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve(h.digest('hex')));
  });
}

function segment(s) {
  const t = String(s ?? '').trim();
  if (!t || t.includes('..') || t.includes('/') || t.includes('\\')) {
    throw new Error('Invalid clientId or jobId');
  }
  return t;
}

function sanitizeFilename(name) {
  const base = String(name ?? '').split(/[/\\]/).pop() || 'file';
  const cleaned = base.replace(/[^\w.\- ()\[\]]+/g, '_').slice(0, 240);
  if (!cleaned) throw new Error('Invalid filename');
  return cleaned;
}

function sanitizeFolderSegment(name) {
  const t = String(name ?? '').trim();
  if (!t || t === '.' || t === '..') throw new Error('Invalid folder name');
  /** Slashes only — do not reject `..` as substring (e.g. `A..J.J` job folder names). Traversal is blocked in {@link normalizeRelPath}. */
  if (t.includes('/') || t.includes('\\')) throw new Error('Invalid folder name');
  const cleaned = t.replace(/[^\w.\- ()\[\]]+/g, '_').slice(0, 120);
  if (!cleaned) throw new Error('Invalid folder name');
  if (cleaned === FOLDER_MARKER) throw new Error('Reserved folder name');
  return cleaned;
}

function assertCategory(cat) {
  if (!CATEGORIES.has(cat)) {
    throw new Error(`Invalid category. Use one of: ${[...CATEGORIES].join(', ')}`);
  }
}

/** When folderPath is empty and category omitted (portal root upload), pick a bucket folder from the filename. */
function inferCategoryFromFilename(name) {
  const n = String(name || '').toLowerCase();
  if (n.endsWith('.pdf')) return 'pdf';
  if (n.endsWith('.db3')) return 'db3';
  if (/\.(mp4|webm|ogg|mov|m4v|avi|mkv)$/i.test(n)) return 'videos';
  if (/\.(jpg|jpeg|png|gif|webp|bmp|tif|tiff)$/i.test(n)) return 'photos';
  return 'videos';
}

function objectKey(clientId, jobId, category, filename, root = '') {
  assertCategory(category);
  return fullObjectKey(root, clientId, jobId, category, filename);
}

function jobPrefix(clientId, jobId, root = '') {
  return fullJobPrefix(root, clientId, jobId);
}

function parseJobFromObjectKey(key) {
  return parseJobFromPrefixedObjectKey(key);
}

const portalWasabiAls = new AsyncLocalStorage();

function requestHostFromReq(req) {
  return String(req?.headers?.['x-forwarded-host'] || req?.headers?.host || '').trim();
}

function portalWasabiMiddleware(req, res, next) {
  req.portalWasabi = resolveStorageBackend(req);
  portalWasabiAls.run(req, () => next());
}

function portalWasabiCtx() {
  const req = portalWasabiAls.getStore();
  if (req?.portalWasabi) return req.portalWasabi;
  return resolveStorageBackend(req || { headers: {} });
}

function portalS3() {
  return portalWasabiCtx().s3;
}

function portalBucket() {
  return portalWasabiCtx().bucket;
}

function storageRoot(req) {
  return resolveStorageBackend(req).rootPrefix;
}


function tenantStorageMiddleware(pool) {
  return async (req, res, next) => {
    try {
      const requestHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').trim();
      req.tenantStorage = await resolveTenantStorageContext(pool, req.user?.id, { requestHost });
      next();
    } catch (e) {
      next(e);
    }
  };
}

/** Guess Content-Type when S3 returns application/octet-stream so browsers decode video/PDF blobs correctly. */
function contentTypeFromFilename(name) {
  const n = String(name || '').toLowerCase();
  if (n.endsWith('.mp4')) return 'video/mp4';
  if (n.endsWith('.webm')) return 'video/webm';
  if (n.endsWith('.ogg') || n.endsWith('.ogv')) return 'video/ogg';
  if (n.endsWith('.mov') || n.endsWith('.m4v')) return 'video/quicktime';
  if (n.endsWith('.mkv')) return 'video/x-matroska';
  if (n.endsWith('.avi')) return 'video/x-msvideo';
  if (n.endsWith('.pdf')) return 'application/pdf';
  if (n.endsWith('.db3')) return 'application/octet-stream';
  if (/\.(jpg|jpeg)$/i.test(n)) return 'image/jpeg';
  if (n.endsWith('.png')) return 'image/png';
  if (n.endsWith('.gif')) return 'image/gif';
  if (n.endsWith('.webp')) return 'image/webp';
  return null;
}

/**
 * Presigned GET that tells the browser the real media type.
 * Many uploads are stored as application/octet-stream; without an override the
 * video element will not issue Range requests and buffers the whole object.
 * Range stays unsigned, so seeking still returns 206 from Wasabi.
 * @param {string} bucket
 * @param {string} key
 */
function presignedPortalGetCommand(bucket, key) {
  const filename = path.basename(key);
  const guessed = contentTypeFromFilename(filename);
  /** @type {import('@aws-sdk/client-s3').GetObjectCommandInput} */
  const input = { Bucket: bucket, Key: key };
  if (guessed && guessed !== 'application/octet-stream') {
    input.ResponseContentType = guessed;
    const playable =
      /^video\//i.test(guessed) || guessed === 'application/pdf' || guessed.startsWith('image/');
    if (playable) {
      const safe = String(filename || 'file').replace(/["\\\r\n]/g, '_');
      input.ResponseContentDisposition = `inline; filename="${safe}"`;
      input.ResponseCacheControl = 'private, max-age=3600';
    }
  }
  return new GetObjectCommand(input);
}

/**
 * @param {import('@aws-sdk/client-s3').S3Client} s3
 * @param {string} bucket
 * @param {string} key
 * @param {number} expiresIn
 */
function presignPortalGetUrl(s3, bucket, key, expiresIn) {
  return getSignedUrl(s3, presignedPortalGetCommand(bucket, key), { expiresIn });
}

/**
 * Parse Range: bytes=… for progressive video/audio (browser sends many ranged GETs).
 * @param {string | undefined} rangeHeader
 * @param {number} fileSize
 * @returns {{ start: number, end: number } | null}
 */
function parseBytesRange(rangeHeader, fileSize) {
  if (!rangeHeader || typeof rangeHeader !== 'string') return null;
  const m = /^bytes=(\d*)-(\d*)$/i.exec(String(rangeHeader).trim());
  if (!m) return null;
  const size = Number(fileSize);
  if (!Number.isFinite(size) || size <= 0) return null;
  let start;
  let end;
  if (m[1] === '' && m[2] !== '') {
    const suffixLen = parseInt(m[2], 10);
    if (!Number.isFinite(suffixLen) || suffixLen <= 0) return null;
    start = Math.max(0, size - suffixLen);
    end = size - 1;
  } else if (m[1] !== '' && m[2] === '') {
    start = parseInt(m[1], 10);
    if (!Number.isFinite(start)) return null;
    end = size - 1;
  } else if (m[1] !== '' && m[2] !== '') {
    start = parseInt(m[1], 10);
    end = parseInt(m[2], 10);
    if (!Number.isFinite(start) || !Number.isFinite(end)) return null;
  } else {
    return null;
  }
  if (start < 0 || start >= size) return null;
  end = Math.min(end, size - 1);
  if (start > end) return null;
  return { start, end };
}

/**
 * Cap how many bytes one Range GET may serve (browsers reopen ranges while scrubbing; without a cap,
 * `bytes=0-` can pull an entire large MP4 in one connection).
 * @param {{ start: number, end: number }} pr
 * @param {number} fileSize
 * @param {number} maxChunk
 */
function clampBytesRangeToMaxChunk(pr, fileSize, maxChunk) {
  if (!pr || !Number.isFinite(maxChunk) || maxChunk <= 0) return pr;
  const chunk = pr.end - pr.start + 1;
  if (chunk <= maxChunk) return pr;
  const end = Math.min(pr.start + maxChunk - 1, fileSize - 1);
  if (pr.start > end) return pr;
  return { start: pr.start, end };
}

/**
 * When the browser aborts a video range (scrub), destroy the S3 stream so sockets do not pile up.
 * @param {import('express').Request} req
 * @param {import('express').Response} res
 * @param {import('stream').Readable} body
 */
function pipeS3BodyWithAbortSupport(req, res, body) {
  if (!body || typeof body.pipe !== 'function') return false;
  const stream = body;
  const detach = () => {
    req.removeListener('close', onClientGone);
    req.removeListener('aborted', onClientGone);
  };
  const onClientGone = () => {
    detach();
    if (!res.writableEnded) {
      try {
        res.destroy();
      } catch {
        /* ignore */
      }
      try {
        stream.destroy();
      } catch {
        /* ignore */
      }
    }
  };
  req.on('close', onClientGone);
  req.on('aborted', onClientGone);
  res.once('finish', detach);
  res.once('close', detach);
  stream.on('error', (err) => {
    detach();
    if (!res.headersSent) res.status(500).end();
    else res.destroy(err);
  });
  stream.pipe(res);
  return true;
}

function keyToId(key) {
  return Buffer.from(key, 'utf8').toString('base64url');
}

function idToKey(id) {
  return Buffer.from(String(id), 'base64url').toString('utf8');
}

/**
 * Normalize relative path under job root (no leading/trailing slash).
 */
function normalizeRelPath(p) {
  const raw = String(p ?? '').trim().replace(/\\/g, '/');
  if (!raw) return '';
  const segments = raw.split('/').filter(Boolean);
  if (segments.some((x) => x === '.' || x === '..')) throw new Error('Invalid path');
  for (const seg of segments) {
    sanitizeFolderSegment(seg);
  }
  return segments.join('/');
}

function joinRel(parentPath, name) {
  const p = normalizeRelPath(parentPath);
  const n = sanitizeFolderSegment(name);
  return p ? `${p}/${n}` : n;
}

function parentRelPath(rel) {
  const n = normalizeRelPath(rel);
  if (!n) return '';
  const i = n.lastIndexOf('/');
  return i === -1 ? '' : n.slice(0, i);
}

function basenameRel(rel) {
  const n = normalizeRelPath(rel);
  if (!n) return '';
  const i = n.lastIndexOf('/');
  return i === -1 ? n : n.slice(i + 1);
}

/**
 * AutoSync nests WinCan DB3 under `…/DB/{user}/file.db3`. Older uploads may still live at flat
 * `…/DB/file.db3`. When HeadObject misses the nested key, check-paths retries the flat twin so
 * other PCs do not treat existing DB3s as missing.
 * @param {string} pathRel
 * @returns {string|null}
 */
function legacyFlatWinCanDb3RelPath(pathRel) {
  let n;
  try {
    n = normalizeRelPath(pathRel || '');
  } catch {
    return null;
  }
  if (!n || !/\.db3$/i.test(n)) return null;
  const parts = n.split('/');
  if (parts.length < 3) return null;
  const fileName = parts[parts.length - 1];
  const userSeg = parts[parts.length - 2];
  const dbSeg = parts[parts.length - 3];
  if (!dbSeg || dbSeg.toUpperCase() !== 'DB') return null;
  if (!userSeg || /\.db3$/i.test(userSeg)) return null;
  return [...parts.slice(0, -2), fileName].join('/');
}

/** Safe single path segment / zip archive entry (client-side ZIP manifest). */
function safeZipSegment(seg) {
  return String(seg || '')
    .replace(/\\/g, '/')
    .replace(/[<>:"|?*\u0000-\u001F]/g, '_')
    .trim();
}

/** Safe relative path inside a zip tree. */
function safeZipEntryPath(relPath) {
  const bits = String(relPath || '')
    .replace(/\\/g, '/')
    .split('/')
    .filter(Boolean)
    .map((seg) => safeZipSegment(seg).replace(/^\.+$/, '_'))
    .filter(Boolean);
  return bits.join('/');
}

function copySourceHeader(bucket, key) {
  return `${bucket}/${key.split('/').map(encodeURIComponent).join('/')}`;
}

/**
 * @param {import('@aws-sdk/client-s3').S3Client} s3
 * @param {string} bucket
 * @param {string} prefix
 * @param {number} [maxKeys] When finite, stop listing after this many objects (still one in-flight page may exceed slightly).
 * @returns {Promise<{ keys: Array<{ Key: string, Size: number, LastModified?: Date, ETag?: string }>, truncated: boolean }>}
 */
async function listAllKeysCapped(s3, bucket, prefix, maxKeys = Number.POSITIVE_INFINITY) {
  const keys = [];
  let pageToken;
  let truncated = false;
  const cap = Number(maxKeys);
  const hasCap = Number.isFinite(cap) && cap >= 1 && cap < 1e12;
  do {
    const resp = await s3.send(
      new ListObjectsV2Command({
        Bucket: bucket,
        Prefix: prefix,
        ContinuationToken: pageToken
      })
    );
    for (const obj of resp.Contents || []) {
      if (!obj.Key) continue;
      const rawEtag = obj.ETag != null ? String(obj.ETag).replace(/^"+|"+$/g, '') : '';
      keys.push({
        Key: obj.Key,
        Size: obj.Size ?? 0,
        LastModified: obj.LastModified,
        ...(rawEtag ? { ETag: rawEtag } : {})
      });
      if (hasCap && keys.length >= cap) {
        truncated = true;
        pageToken = undefined;
        break;
      }
    }
    if (truncated) break;
    pageToken = resp.IsTruncated ? resp.NextContinuationToken : undefined;
  } while (pageToken);
  return { keys, truncated };
}

async function listAllKeys(s3, bucket, prefix) {
  const { keys } = await listAllKeysCapped(s3, bucket, prefix, Number.POSITIVE_INFINITY);
  return keys;
}

/** Short shared listing cache (unfiltered). Grant checks still run per user on the way out. */
const SHALLOW_TREE_CACHE_MS = clampIntEnv('PORTAL_SHALLOW_TREE_CACHE_MS', 20000, 0, 120000);
const SHALLOW_TREE_CACHE_MAX = 240;
/** @type {Map<string, { exp: number, value: { folders: unknown[], files: unknown[], truncated: boolean, cursor: string } }>} */
const shallowTreeCache = new Map();

function shallowTreeCacheKey(bucket, listPrefix, limit, cursor) {
  return `${bucket}\0${listPrefix}\0${limit || 0}\0${cursor || ''}`;
}

function cloneShallowListing(value) {
  return {
    folders: Array.isArray(value?.folders) ? value.folders.slice() : [],
    files: Array.isArray(value?.files) ? value.files.map((f) => ({ ...f })) : [],
    truncated: value?.truncated === true,
    cursor: typeof value?.cursor === 'string' ? value.cursor : ''
  };
}

function readShallowTreeCache(key) {
  if (SHALLOW_TREE_CACHE_MS <= 0) return null;
  const hit = shallowTreeCache.get(key);
  if (!hit) return null;
  if (hit.exp <= Date.now()) {
    shallowTreeCache.delete(key);
    return null;
  }
  return cloneShallowListing(hit.value);
}

function writeShallowTreeCache(key, value) {
  if (SHALLOW_TREE_CACHE_MS <= 0) return;
  if (shallowTreeCache.size >= SHALLOW_TREE_CACHE_MAX) {
    const first = shallowTreeCache.keys().next().value;
    if (first) shallowTreeCache.delete(first);
  }
  shallowTreeCache.set(key, { exp: Date.now() + SHALLOW_TREE_CACHE_MS, value });
}

/**
 * Fast one-level listing (ShareFile-style Children): Delimiter '/' so Wasabi returns
 * immediate child folders + files only — not the whole subtree.
 * When maxItems is set, return after one page so the explorer can paint, then continue with cursor.
 * @param {{ maxItems?: number, cursor?: string }} [opts]
 * @returns {Promise<{ folders: Array<Record<string, unknown>>, files: Array<Record<string, unknown>>, truncated: boolean, cursor: string }>}
 */
async function listShallowTreeUnderPrefix(s3, bucket, jobPref, listPrefix, opts = {}) {
  const jobP = String(jobPref || '');
  const listP = String(listPrefix || jobP);
  const maxItems = Number(opts.maxItems);
  const hasLimit = Number.isFinite(maxItems) && maxItems >= 1;
  const pageSize = hasLimit ? Math.max(1, Math.min(1000, Math.floor(maxItems))) : 1000;
  /** @type {Map<string, { path: string, parentPath: string, name: string, lastModified: string | null }>} */
  const folderByPath = new Map();
  /** @type {Map<string, Record<string, unknown>>} */
  const fileById = new Map();
  let pageToken = opts.cursor ? String(opts.cursor) : undefined;
  let truncated = false;
  let cursorOut = '';
  do {
    const resp = await s3.send(
      new ListObjectsV2Command({
        Bucket: bucket,
        Prefix: listP,
        Delimiter: '/',
        MaxKeys: pageSize,
        ContinuationToken: pageToken
      })
    );
    for (const cp of resp.CommonPrefixes || []) {
      const full = String(cp.Prefix || '');
      if (!full.startsWith(jobP)) continue;
      let rel = full.slice(jobP.length).replace(/\/+$/, '');
      if (!rel || isPortalHlsSidecarRelPath(rel)) continue;
      const parentPath = parentRelPath(rel);
      folderByPath.set(rel, {
        path: rel,
        parentPath,
        name: basenameRel(rel),
        lastModified: null
      });
    }
    for (const obj of resp.Contents || []) {
      const key = String(obj.Key || '');
      if (!key.startsWith(jobP)) continue;
      const r = key.slice(jobP.length);
      if (!r || isFolderMarkerKey(r)) {
        if (r && isFolderMarkerKey(r)) {
          const folderRel = markerRelToFolderRel(r);
          if (folderRel && !isPortalHlsSidecarRelPath(folderRel)) {
            const iso = obj.LastModified ? obj.LastModified.toISOString() : null;
            const prev = folderByPath.get(folderRel);
            if (!prev) {
              folderByPath.set(folderRel, {
                path: folderRel,
                parentPath: parentRelPath(folderRel),
                name: basenameRel(folderRel),
                lastModified: iso
              });
            } else if (iso && (!prev.lastModified || iso > prev.lastModified)) {
              prev.lastModified = iso;
            }
          }
        }
        continue;
      }
      // Only direct children (Delimiter already excludes nested keys from Contents).
      if (isPortalHlsSidecarRelPath(r)) continue;
      const slash = r.lastIndexOf('/');
      const parentPath = slash === -1 ? '' : r.slice(0, slash);
      const name = slash === -1 ? r : r.slice(slash + 1);
      const rawEtag = obj.ETag != null ? String(obj.ETag).replace(/^"+|"+$/g, '') : '';
      const id = keyToId(key);
      fileById.set(id, {
        id,
        key,
        path: r,
        parentPath,
        name,
        size: obj.Size ?? 0,
        lastModified: obj.LastModified ? obj.LastModified.toISOString() : null,
        ...(rawEtag ? { etag: rawEtag } : {})
      });
    }
    pageToken = resp.IsTruncated ? resp.NextContinuationToken : undefined;
    if (hasLimit) {
      truncated = Boolean(pageToken);
      cursorOut = pageToken || '';
      break;
    }
  } while (pageToken);

  const folders = [...folderByPath.values()].sort((a, b) =>
    String(a.path).localeCompare(String(b.path), undefined, { sensitivity: 'base' })
  );
  const files = [...fileById.values()].sort((a, b) =>
    String(a.name || '').localeCompare(String(b.name || ''), undefined, { sensitivity: 'base' })
  );
  return { folders, files, truncated, cursor: cursorOut };
}

/**
 * Distinct job ids that have at least one object under {@code clients/{clientId}/jobs/{jobId}/}.
 * Uses {@code Delimiter: '/'} so Wasabi returns one common prefix per job folder (fast), not every object key.
 * @param {import('@aws-sdk/client-s3').S3Client} s3
 * @param {string} bucket
 * @param {string} jobsPrefix e.g. {@code clients/acme/jobs/}
 * @returns {Promise<Set<string>>}
 */
async function listJobIdsUnderClientJobsPrefix(s3, bucket, jobsPrefix) {
  const p = String(jobsPrefix || '').replace(/\\/g, '/');
  const base = p.endsWith('/') ? p : `${p}/`;
  const jobIds = new Set();
  let pageToken;
  do {
    const resp = await s3.send(
      new ListObjectsV2Command({
        Bucket: bucket,
        Prefix: base,
        Delimiter: '/',
        ContinuationToken: pageToken
      })
    );
    for (const cp of resp.CommonPrefixes || []) {
      const full = String(cp.Prefix || '');
      if (!full.startsWith(base)) continue;
      let rest = full.slice(base.length).replace(/\/+$/, '');
      const slash = rest.indexOf('/');
      if (slash >= 0) rest = rest.slice(0, slash);
      const jobId = rest.trim();
      if (jobId) jobIds.add(jobId);
    }
    pageToken = resp.IsTruncated ? resp.NextContinuationToken : undefined;
  } while (pageToken);
  return jobIds;
}

function isFolderMarkerKey(relKey) {
  return relKey.endsWith(`/${FOLDER_MARKER}`) || relKey === FOLDER_MARKER;
}

function markerRelToFolderRel(markerRel) {
  if (markerRel === FOLDER_MARKER) return '';
  if (markerRel.endsWith(`/${FOLDER_MARKER}`)) {
    return markerRel.slice(0, -(FOLDER_MARKER.length + 1));
  }
  return null;
}

/**
 * Build nested catalog from flat keys under job prefix.
 */
function buildTreeFromKeys(jobPref, entries) {
  const rel = (key) => key.slice(jobPref.length);
  const folderSet = new Set();
  const folderMeta = new Map();

  const files = [];

  for (const { Key: key, Size: size, LastModified: lm, ETag: etag } of entries) {
    if (!key.startsWith(jobPref)) continue;
    const r = rel(key);
    if (!r || isPortalHlsSidecarRelPath(r)) continue;

    if (isFolderMarkerKey(r)) {
      const folderRel = markerRelToFolderRel(r);
      if (folderRel !== null && folderRel !== '' && !isPortalHlsSidecarRelPath(folderRel)) {
        folderSet.add(folderRel);
        const iso = lm ? lm.toISOString() : null;
        const prev = folderMeta.get(folderRel);
        if (!prev || (iso && (!prev.lastModified || iso > prev.lastModified))) {
          folderMeta.set(folderRel, { lastModified: iso });
        }
      }
      continue;
    }

    const slash = r.lastIndexOf('/');
    const parentPath = slash === -1 ? '' : r.slice(0, slash);
    const name = slash === -1 ? r : r.slice(slash + 1);
    let p = parentPath;
    while (p !== '') {
      folderSet.add(p);
      const ix = p.lastIndexOf('/');
      p = ix === -1 ? '' : p.slice(0, ix);
    }

    files.push({
      id: keyToId(key),
      key,
      path: r,
      parentPath,
      name,
      size,
      lastModified: lm ? lm.toISOString() : null,
      ...(etag ? { etag: String(etag) } : {})
    });
  }

  const folders = [...folderSet].sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));
  const folderRows = folders.map((fp) => ({
    path: fp,
    parentPath: parentRelPath(fp),
    name: basenameRel(fp),
    lastModified: folderMeta.get(fp)?.lastModified ?? null
  }));

  return { folders: folderRows, files };
}

function portalForceJobScope() {
  const fc = (process.env.PORTAL_FORCE_CLIENT_ID || '').trim();
  const fj = (process.env.PORTAL_FORCE_JOB_ID || '').trim();
  return fc && fj ? { clientId: fc, jobId: fj } : null;
}

function portalSharedDefaultScope() {
  const fc = (process.env.PORTAL_SHARED_DEFAULT_CLIENT_ID || 'portal-users').trim();
  const fj = (process.env.PORTAL_SHARED_DEFAULT_JOB_ID || '8').trim();
  return fc && fj ? { clientId: fc, jobId: fj } : null;
}

/** Set `PORTAL_PORTAL_USERS_PEER_READ=1` so any signed-in user may list/read `portal-users/{userId}` when that user id exists (optional; prefer PORTAL_FORCE_* for one shared folder). */
function portalUsersPeerReadEnabled() {
  const v = String(process.env.PORTAL_PORTAL_USERS_PEER_READ || '').trim().toLowerCase();
  return v === '1' || v === 'true' || v === 'yes' || v === 'on';
}

/** Aligns with `normalizePsrScopeEntry` in server.js (portal-files cannot import server — avoid circular require). */
function portalPsrClean(s) {
  return String(s || '').trim();
}
function portalPsrUpper(s) {
  return portalPsrClean(s).toUpperCase();
}
function portalNormalizeJobsiteLabel(jobsite, street) {
  const j = portalPsrUpper(jobsite);
  const st = portalPsrUpper(street);
  if (!j) return '';
  if (st && j.toLowerCase() === st.toLowerCase()) return '';
  return j;
}
function portalNormalizePsrScopeEntry(value) {
  if (!value || typeof value !== 'object') return null;
  const recordId = portalPsrClean(value.recordId || value.record_id || value.jobsiteId || value.record || '');
  const client = portalPsrUpper(value.client);
  const city = portalPsrUpper(value.city);
  const jobsite = portalNormalizeJobsiteLabel(value.jobsite, value.street);
  if (!client || !city || !jobsite) return null;
  return { recordId: recordId || null, client, city, jobsite };
}
/**
 * Portal `(clientId, jobId)` pairs are keyed like planner rows: `job_id` is often the planner UUID or the jobsite label.
 * PSR-only accounts may lack `user.portalScopes[]` rows even when `user.psrScopes[]` grants the same job folder.
 */
function portalJobAllowedByPsrScopes(user, clientId, jobId) {
  if (!user || !userHasPortalFilesOrAutosyncMaster(user)) return false;
  const c = portalPsrClean(clientId);
  const j = portalPsrClean(jobId);
  if (!c || !j) return false;
  const list = Array.isArray(user.psrScopes) ? user.psrScopes : [];
  for (const raw of list) {
    const entry = portalNormalizePsrScopeEntry(raw);
    if (!entry) continue;
    if (entry.client !== portalPsrUpper(c)) continue;
    if (entry.recordId && entry.recordId === j) return true;
    if (entry.jobsite && entry.jobsite.toLowerCase() === j.toLowerCase()) return true;
  }
  return false;
}

function portalPsrScopesTouchClient(user, clientId) {
  const want = portalPsrUpper(clientId);
  if (!want) return false;
  const list = Array.isArray(user?.psrScopes) ? user.psrScopes : [];
  for (const raw of list) {
    const entry = portalNormalizePsrScopeEntry(raw);
    if (entry && entry.client === want) return true;
  }
  return false;
}

/** Planner UUID and jobsite label for the same PSR row refer to one storage job. */
function portalPsrJobIdsEquivalent(user, clientId, jobA, jobB) {
  const a = String(jobA || '').trim();
  const b = String(jobB || '').trim();
  if (!a || !b) return false;
  if (a === b) return true;
  const wantClient = portalPsrUpper(clientId);
  const list = Array.isArray(user?.psrScopes) ? user.psrScopes : [];
  for (const raw of list) {
    const entry = portalNormalizePsrScopeEntry(raw);
    if (!entry || entry.client !== wantClient) continue;
    const ids = new Set([entry.recordId, entry.jobsite].filter(Boolean).map(String));
    if (ids.has(a) && ids.has(b)) return true;
  }
  return false;
}

/**
 * Resolve Wasabi `(clientId, jobId)` for a DB3 binding when the UI scope label differs
 * from the object key (PSR jobsite vs UUID, or company folder prefix under a shared storage job).
 * @returns {Promise<{ ok: true, clientId: string, jobId: string } | { ok: false, error: string }>}
 */
async function resolveDb3FileScopeForBinding(pool, user, reqClientId, reqJobId, key, root = '') {
  const parsed = parseJobFromObjectKey(key);
  if (!parsed) return { ok: false, error: 'Invalid db3FileId' };

  const reqClient = String(reqClientId || '').trim();
  const reqJob = String(reqJobId || '').trim();
  const fileClient = String(parsed.clientId || '').trim();
  const fileJob = String(parsed.jobId || '').trim();
  if (!reqClient || !reqJob) return { ok: false, error: 'clientId and jobId are required' };

  if (fileClient === reqClient && fileJob === reqJob) {
    return { ok: true, clientId: fileClient, jobId: fileJob };
  }

  if (!(await assertPortalJobAccess(pool, user, fileClient, fileJob))) {
    return { ok: false, error: 'db3FileId must belong to the same client/job scope' };
  }
  if (!(await assertPortalJobAccess(pool, user, reqClient, reqJob))) {
    return { ok: false, error: 'Forbidden' };
  }

  const reqPref = jobPrefix(reqClient, reqJob, root);
  if (key.startsWith(reqPref)) {
    return { ok: true, clientId: reqClient, jobId: reqJob };
  }

  if (fileClient === reqClient && portalPsrJobIdsEquivalent(user, reqClient, reqJob, fileJob)) {
    return { ok: true, clientId: fileClient, jobId: fileJob };
  }

  const filePref = jobPrefix(fileClient, fileJob, root);
  let fileRel = '';
  try {
    fileRel = normalizeRelPath(key.slice(filePref.length));
  } catch {
    return { ok: false, error: 'db3FileId must belong to the same client/job scope' };
  }

  const firstSeg = fileRel.split('/').filter(Boolean)[0] || '';
  const reqClientLabel = portalPsrUpper(reqClient);
  if (firstSeg && reqClientLabel && portalPsrUpper(firstSeg) === reqClientLabel) {
    if (fileJob === reqJob || portalPsrJobIdsEquivalent(user, reqClient, reqJob, fileJob)) {
      return { ok: true, clientId: fileClient, jobId: fileJob };
    }
    const rest = fileRel.slice(firstSeg.length).replace(/^\//, '');
    const reqJobNorm = normalizeRelPath(reqJob);
    if (reqJobNorm && (rest === reqJobNorm || rest.startsWith(`${reqJobNorm}/`))) {
      return { ok: true, clientId: fileClient, jobId: fileJob };
    }
  }

  // Billable package: link an Employee-folder .db3 onto a Customer package folder.
  // Same client, different job — admins with access to both may bind across jobs.
  if (fileClient === reqClient && fileJob !== reqJob && userIsPortalAdmin(user)) {
    return { ok: true, clientId: fileClient, jobId: fileJob };
  }

  return { ok: false, error: 'db3FileId must belong to the same client/job scope' };
}

/**
 * Session / legacy scope for `(clientId, jobId)` — aligned with `GET /api/files/jobs` client checks.
 * Portal files users with assigned scope may load the explorer (empty tree when folder ACL applies).
 * @param {import('express').Request['user'] | null | undefined} user
 */
function userMatchesPortalJobScope(user, clientId, jobId) {
  if (!user || !userHasPortalFilesOrAutosyncMaster(user)) return false;
  const c = String(clientId || '').trim();
  const j = String(jobId || '').trim();
  if (!c || !j) return false;

  const scopes = Array.isArray(user.portalScopes) ? user.portalScopes : [];
  for (const s of scopes) {
    const sc = String(s?.clientId || s?.client_id || '').trim();
    const sj = String(s?.jobId || s?.job_id || '').trim();
    if (!sc || !sj) continue;
    if (sc === c && (sj === j || portalPsrJobIdsEquivalent(user, c, sj, j))) return true;
  }

  const legacyClient = String(user.portalFilesClientId || '').trim();
  const legacyJob = String(user.portalFilesJobId || '').trim();
  if (legacyClient === c && legacyJob && (legacyJob === j || portalPsrJobIdsEquivalent(user, c, legacyJob, j))) {
    return true;
  }

  return portalJobAllowedByPsrScopes(user, c, j);
}

async function userHasCompanyRoleJobScope(pool, user, clientId, jobId) {
  if (!user?.id) return false;
  const membership = await loadUserCompanyMembership(pool, user.id);
  if (!membership) return false;
  const c = String(clientId || '').trim();
  const j = String(jobId || '').trim();
  if (!c || !j) return false;
  if (await companyJobHasFolderGrants(pool, membership.companyId, c, j, membership.roleKey)) return true;
  const wantClient = c.toLowerCase();
  const wantJob = j.toLowerCase();
  return (membership.overrideFolderGrants || []).some((entry) => {
    const entryClient = String(entry?.clientId || entry?.client_id || '').trim().toLowerCase();
    const entryJob = String(entry?.jobId || entry?.job_id || '').trim().toLowerCase();
    return entryClient === wantClient && entryJob === wantJob;
  });
}

/**
 * @returns {Promise<{ error: string, code: string }>}
 */
async function explainPortalJobAccessDenial(pool, user, clientId, jobId) {
  if (!user) return { error: 'Sign in required', code: 'AUTH_REQUIRED' };
  if (!userHasPortalFilesOrAutosyncMaster(user)) {
    return {
      error: 'Portal file access is not enabled for this account. Ask your admin to enable Portal Files.',
      code: 'PORTAL_FILES_DISABLED'
    };
  }
  const c = String(clientId || '').trim();
  const j = String(jobId || '').trim();
  if (!c || !j) {
    return { error: 'clientId and jobId are required', code: 'SCOPE_REQUIRED' };
  }
  if (!userMatchesPortalJobScope(user, c, j)) {
    const membership = user?.id ? await loadUserCompanyMembership(pool, user.id) : null;
    if (!membership) {
      return {
        error: 'This client/job is not assigned to your account.',
        code: 'PORTAL_SCOPE_DENIED'
      };
    }
    const roleHasGrants = await companyJobHasFolderGrants(pool, membership.companyId, c, j, membership.roleKey);
    if (!roleHasGrants) {
      return {
        error: 'Your company role has no folder access configured for this job yet.',
        code: 'COMPANY_GRANTS_EMPTY'
      };
    }
    return {
      error: 'You do not have folder permissions for this job. Contact your admin.',
      code: 'FOLDER_GRANTS_EMPTY'
    };
  }
  return { error: 'Forbidden', code: 'FORBIDDEN' };
}

async function assertPortalJobAccess(pool, user, clientId, jobId, options = {}) {
  if (userIsPortalAdmin(user)) return true;
  if (!user || !userHasPortalFilesOrAutosyncMaster(user)) return false;
  const c = String(clientId || '').trim();
  const j = String(jobId || '').trim();
  if (!c || !j) return false;

  void options;

  const canonicalGrants = await loadEffectivePathGrantsForUser(pool, user, c, j);
  if (canonicalGrants.length) return true;

  // One-way compatibility bridge: lift legacy scope/path rows into canonical overrides.
  const migrated = await migrateLegacyScopeAuthorityForUserJob(pool, user, c, j);
  if (migrated) {
    const migratedGrants = await loadEffectivePathGrantsForUser(pool, user, c, j);
    if (migratedGrants.length) return true;
  }

  // Assigned portal scope or company role job — empty tree OK, not HTTP 403.
  if (userMatchesPortalJobScope(user, c, j)) return true;
  if (await userHasCompanyRoleJobScope(pool, user, c, j)) return true;

  return false;
}

async function assertPortalJobAccessForRequest(aclPool, req, clientId, jobId) {
  if (!userIsPortalAdmin(req?.user)) {
    try {
      assertTenantPortalScope(req?.tenantStorage, clientId, jobId);
    } catch {
      return false;
    }
  }
  const isDataAutoSync = readPortalMode(req) === DATA_AUTO_SYNC_MODE;
  return assertPortalJobAccess(aclPool, req.user, clientId, jobId, {
    allowClientWideDataAutoSync: isDataAutoSync
  });
}

async function portalJobHasPathGrants(grantPool, clientId, jobId) {
  const r = await grantPool.query(
    `SELECT 1 FROM portal_path_grants WHERE client_id = $1 AND job_id = $2 LIMIT 1`,
    [String(clientId), String(jobId)]
  );
  return r.rows.length > 0;
}

/**
 * Grants for the signed-in user. Match DB `username` column to session username or email (some admins store email in grants).
 * @param {import('express').Request['user'] | null | undefined} user
 */
async function loadUserPathGrants(grantPool, clientId, jobId, user) {
  const u = String(user?.username || '').trim();
  const em = String(user?.email || '').trim();
  const r = await grantPool.query(
    `SELECT path_prefix, COALESCE(recursive, true) AS recursive, COALESCE(access_mode, 'full') AS access_mode
     FROM portal_path_grants
     WHERE client_id = $1 AND job_id = $2
       AND (
         LOWER(TRIM(username)) = LOWER(TRIM($3))
         OR ($4 <> '' AND LOWER(TRIM(username)) = LOWER(TRIM($4)))
       )`,
    [String(clientId), String(jobId), u, em]
  );
  return r.rows;
}

async function loadCombinedUserPathGrants(grantPool, clientId, jobId, user) {
  return loadEffectivePathGrantsForUser(grantPool, user, clientId, jobId, loadUserPathGrants);
}

async function portalOrCompanyJobHasPathGrants(grantPool, user, clientId, jobId) {
  return jobHasAnyEffectivePathGrants(grantPool, user, clientId, jobId, portalJobHasPathGrants);
}

async function recordPortalTrashDelete(grantPool, user, clientId, jobId, itemType, relPath, itemId, metadata) {
  try {
    const membership = user?.id ? await loadUserCompanyMembership(grantPool, user.id) : null;
    const parentPath = parentRelPath(normalizeRelPath(relPath));
    await recordTrashBinEntry(grantPool, {
      companyId: membership?.companyId || null,
      clientId,
      jobId,
      itemType,
      itemId,
      relPath,
      originalParentPath: parentPath,
      skeletonPath: buildSkeletonPath(clientId, jobId, relPath),
      metadata: metadata || {},
      deletedByUserId: user?.id || null
    });
  } catch (err) {
    console.warn('[portal-files] trash bin record failed:', err instanceof Error ? err.message : err);
  }
}

/** When true, `GET /api/files` and `/tree` skip path-grant filtering so permission editors see the full job tree. */
function readPermissionsEditorQuery(req) {
  const v = String(req.query?.permissionsEditor || req.query?.permEditor || '')
    .trim()
    .toLowerCase();
  return v === '1' || v === 'true' || v === 'yes';
}

async function remapPortalPathGrantPrefixes(grantPool, clientId, jobId, fromRelPath, toRelPath) {
  const from = normalizeRelPath(fromRelPath || '');
  const to = normalizeRelPath(toRelPath || '');
  if (!from || !to || from === to) return;
  const rows = await grantPool.query(
    `SELECT id, path_prefix
     FROM portal_path_grants
     WHERE client_id = $1 AND job_id = $2`,
    [String(clientId), String(jobId)]
  );
  for (const row of rows.rows) {
    const current = normalizeRelPath(row.path_prefix || '');
    if (current === from) {
      await grantPool.query(`UPDATE portal_path_grants SET path_prefix = $1 WHERE id = $2`, [to, row.id]);
      continue;
    }
    if (current.startsWith(`${from}/`)) {
      const suffix = current.slice(from.length);
      await grantPool.query(`UPDATE portal_path_grants SET path_prefix = $1 WHERE id = $2`, [`${to}${suffix}`, row.id]);
    }
  }
}

async function removePortalPathGrantPrefixes(grantPool, clientId, jobId, rootRelPath) {
  const root = normalizeRelPath(rootRelPath || '');
  if (!root) return;
  await grantPool.query(
    `DELETE FROM portal_path_grants
     WHERE client_id = $1 AND job_id = $2
       AND (path_prefix = $3 OR path_prefix LIKE $4)`,
    [String(clientId), String(jobId), root, `${root}/%`]
  );
}

function relPathMatchesGrant(relPath, pathPrefix, recursive) {
  const rp = normalizeRelPath(relPath);
  const p = normalizeRelPath(pathPrefix ?? '');
  if (p === '') return true;
  const rec = recursive !== false;
  if (rec) return rp === p || rp.startsWith(`${p}/`);
  if (rp === p) return true;
  if (rp.startsWith(`${p}/`)) {
    const rest = rp.slice(p.length + 1);
    return !rest.includes('/');
  }
  return false;
}

/**
 * Longest matching path_prefix wins; ties prefer non-recursive (file-scoped) rows.
 * @param {Array<{ path_prefix: string, recursive: boolean, access_mode?: string }>} grants
 * @param {string} relPath
 * @returns {{ path_prefix: string, recursive: boolean, access_mode: string } | null}
 */
function bestPathGrantForRelPath(grants, relPath) {
  const rp = normalizeRelPath(relPath || '');
  if (!rp) return null;
  let best = null;
  let bestScore = -1;
  for (const g of grants) {
    if (!relPathMatchesGrant(rp, g.path_prefix, g.recursive)) continue;
    const p = normalizeRelPath(g.path_prefix ?? '');
    const score = p.length * 10 + (g.recursive === false ? 2 : 1);
    if (score > bestScore) {
      bestScore = score;
      best = g;
    }
  }
  return best;
}

function normalizeGrantAccessMode(mode) {
  const m = String(mode || '')
    .trim()
    .toLowerCase();
  if (m === 'view') return 'view';
  if (m === 'view_download') return 'view_download';
  if (m === 'off' || m === 'none') return 'off';
  return 'full';
}

function isValidGrantAccessMode(mode) {
  const m = String(mode || '')
    .trim()
    .toLowerCase();
  return m === 'full' || m === 'view' || m === 'view_download' || m === 'off' || m === 'none';
}

function grantModeAllows(mode, required) {
  const m = normalizeGrantAccessMode(mode);
  if (m === 'off') return false;
  if (required === 'view') return true;
  if (required === 'download') return m === 'full' || m === 'view_download';
  return m === 'full';
}

async function assertPortalPathRel(grantPool, user, clientId, jobId, relPath, required = 'view') {
  if (!user) return false;
  if (userIsPortalAdmin(user)) return true;
  const jobOk = await assertPortalJobAccess(grantPool, user, String(clientId), String(jobId));
  if (!jobOk) return false;
  const rp = normalizeRelPath(relPath);
  // AutoSync Shared Base (Jobs/…): any job member with DAS/portal files access may read/write here.
  if (
    isDataAutosyncSharedBaseRel(rp) &&
    (userCanDataAutoSync(user) || userHasPortalFilesOrAutosyncMaster(user))
  ) {
    return true;
  }
  const anyGrants = await portalOrCompanyJobHasPathGrants(grantPool, user, clientId, jobId);
  if (!anyGrants) return true;
  const grants = await loadCombinedUserPathGrants(grantPool, clientId, jobId, user);
  if (!grants.length) {
    return bypassPathGrantsForLenientPortalClient(user, grants);
  }
  const best = bestPathGrantForRelPath(grants, rp);
  if (!best) return false;
  return grantModeAllows(best.access_mode, required);
}

/**
 * Whether {@code relPath} would appear in {@code GET /api/files/tree} for this user (path grants, DAS user folder, PSR).
 * Used by lightweight POST helpers so they cannot probe keys outside the visible tree.
 */
async function assertRelPathMatchesPortalTreeVisibility(grantPool, req, clientId, jobId, treePortalMode, relPath) {
  if (userIsPortalAdmin(req.user)) return true;
  const rp = normalizeRelPath(relPath || '');
  if (!rp) return false;
  const isDas = treePortalMode === DATA_AUTO_SYNC_MODE;
  const jobHasPathGrants = await portalOrCompanyJobHasPathGrants(grantPool, req.user, clientId, jobId);
  const permEditorTree = readPermissionsEditorQuery(req) && userCanManagePortalExtras(req.user);
  if (!jobHasPathGrants || permEditorTree) {
    if (isDas) {
      if (!isDataAutosyncVisibleRel(req.user, rp)) return false;
    }
    return true;
  }
  const treeUserGrants = await loadCombinedUserPathGrants(grantPool, clientId, jobId, req.user);
  if (bypassPathGrantsForLenientPortalClient(req.user, treeUserGrants)) return true;
  if (treeUserGrants.length) {
    const best = bestPathGrantForRelPath(treeUserGrants, rp);
    if (best && normalizeGrantAccessMode(best.access_mode) !== 'off') return true;
    if (
      isDataAutosyncSharedBaseRel(rp) &&
      (userCanDataAutoSync(req.user) || userHasPortalFilesOrAutosyncMaster(req.user))
    ) {
      return true;
    }
    return false;
  }
  if (isDas) {
    return isDataAutosyncVisibleRel(req.user, rp);
  }
  return false;
}

/**
 * Same rules as {@link assertRelPathMatchesPortalTreeVisibility} but loads grants once per request.
 * Used by {@code POST /check-paths} so large batches do not re-hit the DB for every path.
 */
async function createPortalPathVisibilityChecker(grantPool, req, clientId, jobId, treePortalMode) {
  if (userIsPortalAdmin(req.user)) {
    return { check: () => true };
  }
  const isDas = treePortalMode === DATA_AUTO_SYNC_MODE;
  if (isDas && req.user?.autosyncMasterGranted === true) {
    return { check: () => true };
  }
  const jobHasPathGrants = await portalOrCompanyJobHasPathGrants(grantPool, req.user, clientId, jobId);
  const permEditorTree = readPermissionsEditorQuery(req) && userCanManagePortalExtras(req.user);
  if (!jobHasPathGrants || permEditorTree) {
    return {
      check(relPath) {
        const rp = normalizeRelPath(relPath || '');
        if (!rp) return false;
        if (isDas && !isDataAutosyncVisibleRel(req.user, rp)) return false;
        return true;
      }
    };
  }
  const treeUserGrants = await loadCombinedUserPathGrants(grantPool, clientId, jobId, req.user);
  if (bypassPathGrantsForLenientPortalClient(req.user, treeUserGrants)) {
    return { check: () => true };
  }
  if (treeUserGrants.length) {
    return {
      check(relPath) {
        const rp = normalizeRelPath(relPath || '');
        if (!rp) return false;
        if (
          isDataAutosyncSharedBaseRel(rp) &&
          (userCanDataAutoSync(req.user) || userHasPortalFilesOrAutosyncMaster(req.user))
        ) {
          return true;
        }
        const best = bestPathGrantForRelPath(treeUserGrants, rp);
        return Boolean(best && normalizeGrantAccessMode(best.access_mode) !== 'off');
      }
    };
  }
  if (isDas) {
    return {
      check(relPath) {
        return isDataAutosyncVisibleRel(req.user, relPath);
      }
    };
  }
  return { check: () => false };
}

/** Union two tree listings (path-keyed). */
function mergeTreeUnion(a, b) {
  const folderMap = new Map();
  const fileMap = new Map();
  for (const fol of [...(a?.folders || []), ...(b?.folders || [])]) {
    const p = normalizeRelPath(fol?.path || '');
    if (p) folderMap.set(p, fol);
  }
  for (const f of [...(a?.files || []), ...(b?.files || [])]) {
    const id = String(f?.id || f?.key || f?.path || '');
    if (id) fileMap.set(id, f);
  }
  return {
    folders: [...folderMap.values()].sort((x, y) =>
      String(x.path || '').localeCompare(String(y.path || ''), undefined, { sensitivity: 'base' })
    ),
    files: [...fileMap.values()]
  };
}

/** Keep files under Shared Base and/or the legacy user folder for Data Auto Sync visibility. */
function filterTreeToDasVisiblePrefixes(tree, userRoot) {
  const ur = normalizeRelPath(userRoot || '');
  const base = normalizeRelPath(DATA_AUTO_SYNC_SHARED_BASE);
  const files = (tree.files || []).filter((f) => {
    const rp = normalizeRelPath(f.path || '');
    if (base && (rp === base || rp.startsWith(`${base}/`))) return true;
    if (ur && (rp === ur || rp.startsWith(`${ur}/`))) return true;
    return false;
  });
  const keepFolders = new Set();
  const seedPrefixes = [];
  if (base) seedPrefixes.push(base);
  if (ur) seedPrefixes.push(ur);
  for (const p of seedPrefixes) {
    let up = p;
    while (up) {
      keepFolders.add(up);
      up = parentRelPath(up);
    }
  }
  for (const f of files) {
    let cur = f.parentPath || '';
    while (cur) {
      keepFolders.add(normalizeRelPath(cur));
      cur = parentRelPath(cur);
    }
  }
  // Also keep empty Shared Base / user folder markers when present in the listing.
  for (const fol of tree.folders || []) {
    const fp = normalizeRelPath(fol.path || '');
    if (!fp) continue;
    if (base && (fp === base || fp.startsWith(`${base}/`))) keepFolders.add(fp);
    if (ur && (fp === ur || fp.startsWith(`${ur}/`))) keepFolders.add(fp);
  }
  const folders = (tree.folders || []).filter((fol) => keepFolders.has(normalizeRelPath(fol.path || '')));
  return { folders, files };
}

/** Keep only files (and ancestor folders) under a relative path prefix — used for Data Auto Sync tree when job has grants but the user has no explicit grant rows yet. */
function filterTreeToDescendantPrefix(tree, prefixRel) {
  const p = normalizeRelPath(prefixRel || '');
  if (!p) return { folders: tree.folders || [], files: tree.files || [] };
  const files = (tree.files || []).filter((f) => {
    const rp = normalizeRelPath(f.path || '');
    return rp === p || rp.startsWith(`${p}/`);
  });
  const keepFolders = new Set();
  for (const f of files) {
    let cur = f.parentPath || '';
    while (cur) {
      keepFolders.add(normalizeRelPath(cur));
      cur = parentRelPath(cur);
    }
    keepFolders.add(p);
    let up = p;
    while (up) {
      keepFolders.add(up);
      up = parentRelPath(up);
    }
  }
  const folders = (tree.folders || []).filter((fol) => keepFolders.has(normalizeRelPath(fol.path || '')));
  return { folders, files };
}

/** Match Java {@code FileRelativizer.sanitizeUserFolder} for per-user portal folders. */
function dataAutosyncPortalUserFolderPrefix(user) {
  const raw = String(user?.displayName || user?.username || '').trim();
  if (!raw) return '';
  const safe = raw.replace(/[^A-Za-z0-9 _-]/g, '').trim();
  if (!safe) return '';
  return safe.length > 72 ? safe.slice(0, 72) : safe;
}

/** Shared Base (`Jobs/…`) is visible/writable for Data Auto Sync alongside the legacy user folder. */
function isDataAutosyncSharedBaseRel(relPath) {
  const rp = normalizeRelPath(relPath || '');
  const base = normalizeRelPath(DATA_AUTO_SYNC_SHARED_BASE);
  if (!base) return false;
  return rp === base || rp.startsWith(`${base}/`);
}

function isDataAutosyncVisibleRel(user, relPath) {
  const rp = normalizeRelPath(relPath || '');
  if (!rp) return false;
  if (isDataAutosyncSharedBaseRel(rp)) return true;
  const ur = normalizeRelPath(dataAutosyncPortalUserFolderPrefix(user));
  if (ur && (rp === ur || rp.startsWith(`${ur}/`))) return true;
  return false;
}

function filterTreeByPathGrants(tree, grants, jobHasAnyGrant) {
  if (!jobHasAnyGrant) return tree;
  if (!grants.length) return { folders: [], files: [] };
  const allows = (rp) => {
    const best = bestPathGrantForRelPath(grants, normalizeRelPath(rp));
    return Boolean(best && normalizeGrantAccessMode(best.access_mode) !== 'off');
  };
  const files = (tree.files || []).filter((f) => allows(f.path));
  const keepFolders = new Set();
  for (const f of files) {
    let p = f.parentPath || '';
    while (p !== '') {
      keepFolders.add(p);
      p = parentRelPath(p);
    }
  }
  for (const g of grants) {
    const p = normalizeRelPath(g.path_prefix || '');
    if (!p) {
      return tree;
    }
    if (normalizeGrantAccessMode(g.access_mode) === 'off') continue;
    keepFolders.add(p);
    let cur = p;
    while (cur) {
      keepFolders.add(cur);
      cur = parentRelPath(cur);
    }
  }
  for (const fol of tree.folders || []) {
    const fp = normalizeRelPath(fol.path || '');
    if (!fp) continue;
    if (keepFolders.has(fp)) continue;
    for (const g of grants) {
      if (normalizeGrantAccessMode(g.access_mode) === 'off') continue;
      if (relPathMatchesGrant(fp, g.path_prefix, g.recursive)) {
        keepFolders.add(fp);
        break;
      }
    }
  }
  const folders = (tree.folders || []).filter((fol) => keepFolders.has(normalizeRelPath(fol.path || '')));
  return { folders, files };
}

/**
 * DB-only share link creation + access log. Mounted before Wasabi check so POST /api/files/shares
 * works whenever Postgres is configured (even if object storage env is missing).
 */
function registerPortalShareLinkRoutes(app, { pool: poolOption, query, requireAuth, requireAdmin }) {
  const dbQuery =
    typeof query === 'function'
      ? query
      : (poolOption && typeof poolOption.query === 'function' ? poolOption.query.bind(poolOption) : null);
  if (typeof dbQuery !== 'function') {
    throw new Error('registerPortalShareLinkRoutes requires either pool.query or options.query.');
  }
  const pool = { query: dbQuery };
  /** Job access checks must read live Postgres permission tables (see portalPermissionsLivePostgresSql). */
  const aclPool =
    poolOption && typeof poolOption.query === 'function'
      ? { query: (text, params) => poolOption.query(text, params) }
      : pool;
  /** Tenant Wasabi scope reads users + saas_tenant_instances from live Postgres (not Wasabi portal-data adapter). */
  const tenantContextPool =
    poolOption && typeof poolOption.query === 'function'
      ? { query: (text, params) => poolOption.query(text, params) }
      : pool;
  const PORTAL_SHARE_LINK_TTL_DAYS = clampIntEnv('PORTAL_SHARE_LINK_TTL_DAYS', 7, 1, 90);
  const PORTAL_SHARE_META_MAX_BYTES = clampIntEnv('PORTAL_SHARE_META_MAX_BYTES', 512 * 1024, 8 * 1024, 2 * 1024 * 1024);
  /**
   * Optional metadata snapshot carried by a share token.
   * Supports Plan View share overlays/edits while preserving existing payload shape.
   */
  function sanitizeShareMeta(rawMeta) {
    if (rawMeta == null) return null;
    if (typeof rawMeta !== 'object' || Array.isArray(rawMeta)) {
      throw new Error('shareMeta must be an object');
    }
    let json = '';
    try {
      json = JSON.stringify(rawMeta);
    } catch {
      throw new Error('shareMeta must be JSON-serializable');
    }
    if (!json || json === '{}') return null;
    if (Buffer.byteLength(json, 'utf8') > PORTAL_SHARE_META_MAX_BYTES) {
      throw new Error(`shareMeta exceeds ${PORTAL_SHARE_META_MAX_BYTES} bytes`);
    }
    return JSON.parse(json);
  }
  const PLAN_SHARE_SENTINEL_CLIENT = '__pipesync_plan__';
  const PLAN_SHARE_SENTINEL_JOB = '__plan_view__';
  const PLAN_SHARE_VIRTUAL_ID_PREFIX = 'planmeta_';
  function emitDebugLog(payload) {
    try {
      const post =
        typeof globalThis === 'object' &&
        globalThis &&
        typeof globalThis.fetch === 'function'
          ? globalThis.fetch.bind(globalThis)
          : null;
      if (!post) return;
      post('http://127.0.0.1:7642/ingest/6f95c29d-5bab-4b09-8206-ff9dd9c19317', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Debug-Session-Id': 'bf0e49' },
        body: JSON.stringify(payload)
      }).catch(() => {});
    } catch {
      /* no-op */
    }
  }
  function isPlanPdfShareMeta(meta) {
    return !!(meta && typeof meta === 'object' && !Array.isArray(meta) && String(meta.kind || '').toLowerCase() === 'plan-pdf-share-v1');
  }
  function planShareFallbackFromRequestBody(body) {
    const src = body && typeof body === 'object' && !Array.isArray(body) ? body : {};
    const selectedDocStorageKey = String(
      src.selectedDocStorageKey || src.selectedPdfStorageKey || src.selectedPdfKey || src.storageKey || ''
    ).trim();
    const selectedDocId = String(src.selectedDocId || src.selectedPdfDocId || src.docId || '').trim();
    const selectedDocName = String(src.selectedDocName || src.fileName || src.name || '').trim();
    return {
      selectedDocStorageKey: isValidPipesyncPlanPageStorageKey(selectedDocStorageKey) ? selectedDocStorageKey : '',
      selectedDocId: selectedDocId.slice(0, 80),
      selectedDocName: selectedDocName.slice(0, 260)
    };
  }
  function normalizePlanShareMetaForCreate(rawShareMeta, requestBody) {
    const baseMeta = rawShareMeta && typeof rawShareMeta === 'object' && !Array.isArray(rawShareMeta) ? rawShareMeta : null;
    const fallback = planShareFallbackFromRequestBody(requestBody);
    const baseKind = String(baseMeta?.kind || '')
      .trim()
      .toLowerCase();
    const baseStorageKey = String(baseMeta?.selectedPdf?.storageKey || baseMeta?.selectedPdf?.storage_key || '').trim();
    const selectedDocStorageKey = isValidPipesyncPlanPageStorageKey(baseStorageKey)
      ? baseStorageKey
      : fallback.selectedDocStorageKey;
    const planShareRequested = baseKind === 'plan-pdf-share-v1' || (!baseKind && !!fallback.selectedDocStorageKey);
    if (!planShareRequested) {
      return { planShare: false, shareMeta: baseMeta, selectedDocStorageKey: '' };
    }
    if (!selectedDocStorageKey) {
      return { planShare: true, shareMeta: baseMeta, selectedDocStorageKey: '' };
    }
    const selectedPdfBase =
      baseMeta && baseMeta.selectedPdf && typeof baseMeta.selectedPdf === 'object' && !Array.isArray(baseMeta.selectedPdf)
        ? baseMeta.selectedPdf
        : {};
    const normalizedMeta = {
      ...(baseMeta || {}),
      kind: 'plan-pdf-share-v1',
      selectedPdf: {
        ...selectedPdfBase,
        docId: String(selectedPdfBase.docId || fallback.selectedDocId || '').slice(0, 80),
        name: String(selectedPdfBase.name || fallback.selectedDocName || 'Plan.pdf').slice(0, 260),
        storageKey: selectedDocStorageKey
      }
    };
    return { planShare: true, shareMeta: normalizedMeta, selectedDocStorageKey };
  }
  function isPlanPdfSharePayload(payload) {
    return !!(
      payload &&
      typeof payload === 'object' &&
      !Array.isArray(payload) &&
      isPlanPdfShareMeta(payload.shareMeta)
    );
  }
  function shareRowIsPlanPdfVirtual(row) {
    return (
      String(row?.client_id || '') === PLAN_SHARE_SENTINEL_CLIENT &&
      String(row?.job_id || '') === PLAN_SHARE_SENTINEL_JOB &&
      isPlanPdfSharePayload(row?.payload || {})
    );
  }
  function planShareVirtualIdFromStorageKey(key) {
    return `${PLAN_SHARE_VIRTUAL_ID_PREFIX}${Buffer.from(String(key || ''), 'utf8').toString('base64url')}`;
  }
  function planShareStorageKeyFromVirtualId(id) {
    const raw = String(id || '').trim();
    if (!raw.startsWith(PLAN_SHARE_VIRTUAL_ID_PREFIX)) return '';
    const enc = raw.slice(PLAN_SHARE_VIRTUAL_ID_PREFIX.length);
    if (!enc) return '';
    try {
      return Buffer.from(enc, 'base64url').toString('utf8');
    } catch {
      return '';
    }
  }
  function collectPlanShareVirtualFiles(payload) {
    const shareMeta = payload?.shareMeta;
    if (!isPlanPdfShareMeta(shareMeta)) return [];
    const selectedName = String(shareMeta?.selectedPdf?.name || '').trim();
    const pages = Array.isArray(shareMeta?.snapshot?.pages) ? shareMeta.snapshot.pages : [];
    const out = [];
    const seen = new Set();
    let i = 0;
    const addKey = (rawKey, rawPageName = '') => {
      const key = String(rawKey || '').trim();
      if (!isValidPipesyncPlanPageStorageKey(key) || seen.has(key)) return false;
      seen.add(key);
      const pageName = String(rawPageName || '').trim();
      const fallback = selectedName || 'Plan.pdf';
      const name = (pageName || fallback || `Sheet-${i + 1}.pdf`).slice(0, 260);
      out.push({
        id: planShareVirtualIdFromStorageKey(key),
        key,
        name: /\.pdf$/i.test(name) ? name : `${name}.pdf`,
        path: `plans/${/\.pdf$/i.test(name) ? name : `${name}.pdf`}`
      });
      i += 1;
      return true;
    };
    for (const page of pages) {
      if (!page || typeof page !== 'object') continue;
      addKey(page.storageKey || page.storage_key, page.name);
    }
    // Some assigned/foldered docs can carry only selectedPdf storage metadata.
    addKey(shareMeta?.selectedPdf?.storageKey || shareMeta?.selectedPdf?.storage_key, shareMeta?.selectedPdf?.name);
    return out;
  }
  function planShareVirtualTree(payload) {
    const files = collectPlanShareVirtualFiles(payload).map((f) => ({
      id: f.id,
      name: f.name,
      path: f.path
    }));
    return { folders: [], files };
  }
  function planShareAllowsVirtualKey(payload, storageKey) {
    const key = String(storageKey || '').trim();
    if (!isValidPipesyncPlanPageStorageKey(key)) return false;
    return collectPlanShareVirtualFiles(payload).some((f) => f.key === key);
  }
  const r = express.Router();
  r.use(requireAuth);
  r.use(tenantStorageMiddleware(tenantContextPool));
  r.use(portalWasabiMiddleware);
  r.use((req, res, next) => {
    if (
      readPortalMode(req) === DATA_AUTO_SYNC_MODE &&
      !userCanDataAutoSync(req.user) &&
      !userHasPortalFilesOrAutosyncMaster(req.user)
    ) {
      return res.status(403).json({ error: 'DataAutoSync employee access is not enabled for this account' });
    }
    return next();
  });

  r.post('/shares', express.json({ limit: '512kb' }), async (req, res) => {
    try {
      const { clientId, jobId, kind: kindRaw, folderPaths, fileIds, shareMeta: shareMetaRaw } = req.body || {};
      const kind = String(kindRaw ?? '')
        .trim()
        .toLowerCase();
      if (kind !== 'public' && kind !== 'interactive' && kind !== 'signin') {
        return res.status(400).json({ error: 'kind must be public, interactive, or signin' });
      }
      const sanitizedShareMeta = sanitizeShareMeta(shareMetaRaw);
      const normalizedPlan = normalizePlanShareMetaForCreate(sanitizedShareMeta, req.body || {});
      const shareMeta = normalizedPlan.shareMeta;
      const planShare = normalizedPlan.planShare;
      const resolvedClientId = planShare ? PLAN_SHARE_SENTINEL_CLIENT : String(clientId || '');
      const resolvedJobId = planShare ? PLAN_SHARE_SENTINEL_JOB : String(jobId || '');
      if (!resolvedClientId || !resolvedJobId) {
        return res.status(400).json({
          error: 'clientId and jobId are required unless plan-pdf-share-v1 metadata includes a valid selected PDF storage key'
        });
      }
      if (planShare) {
        if (!normalizedPlan.selectedDocStorageKey) {
          return res.status(400).json({
            error:
              'Plan share validation failed: include shareMeta.kind="plan-pdf-share-v1" plus selectedPdf.storageKey (or selectedDocStorageKey) with a valid synced plan key'
          });
        }
        if (!collectPlanShareVirtualFiles({ shareMeta }).length) {
          return res.status(400).json({
            error:
              'Plan share validation failed: selected plan key was not accepted. Ensure selectedPdf.storageKey points to a synced plan page key.'
          });
        }
      } else if (!(await assertPortalJobAccess(aclPool, req.user, resolvedClientId, resolvedJobId))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const fp = Array.isArray(folderPaths) ? folderPaths : [];
      const fi = Array.isArray(fileIds) ? fileIds : [];
      if (!planShare && fp.length === 0 && fi.length === 0) {
        return res.status(400).json({ error: 'Select at least one folder or file' });
      }
      const token = crypto.randomBytes(24).toString('base64url');
      const createdBy = String(req.user?.username || '');
      const payload = {
        folderPaths: fp.map(String),
        fileIds: fi.map(String),
        ...(shareMeta ? { shareMeta } : {})
      };
      const id = crypto.randomUUID();
      const expiresAt = new Date(Date.now() + PORTAL_SHARE_LINK_TTL_DAYS * 24 * 60 * 60 * 1000).toISOString();
      await pool.query(
        `INSERT INTO portal_share_links (id, token, client_id, job_id, kind, created_by_username, payload, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::timestamptz)`,
        [id, token, resolvedClientId, resolvedJobId, kind, createdBy, JSON.stringify(payload), expiresAt]
      );
      return res
        .status(201)
        .json({ token, id, kind, clientId: resolvedClientId, jobId: resolvedJobId, expiresAt, ttlDays: PORTAL_SHARE_LINK_TTL_DAYS });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(400).json({ error: msg });
    }
  });

  r.get('/share-access', async (req, res) => {
    try {
      if (!userCanManagePortalExtras(req.user)) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const { clientId, jobId } = req.query;
      if (!clientId || !jobId) {
        return res.status(400).json({ error: 'clientId and jobId query params are required' });
      }
      if (!(await assertPortalJobAccess(aclPool, req.user, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const r2 = await pool.query(
        `SELECT a.id, a.email, a.first_name AS "firstName", a.last_name AS "lastName", a.role, a.company,
                a.accessed_at AS "accessedAt", l.kind, l.token, l.created_at AS "linkCreatedAt"
         FROM portal_share_access_log a
         JOIN portal_share_links l ON l.id = a.share_link_id
         WHERE l.client_id = $1 AND l.job_id = $2
         ORDER BY a.accessed_at DESC
         LIMIT 500`,
        [String(clientId), String(jobId)]
      );
      return res.json({ rows: r2.rows });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.delete('/shares/:token', async (req, res) => {
    try {
      const token = String(req.params?.token || '').trim();
      if (!token) return res.status(400).json({ error: 'token is required' });
      const found = await pool.query(`SELECT * FROM portal_share_links WHERE token = $1`, [token]);
      const row = found.rows[0] || null;
      if (!row) return res.status(404).json({ error: 'Link not found (expired, revoked, or invalid)' });
      if (!(await assertPortalJobAccess(aclPool, req.user, String(row.client_id), String(row.job_id)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (row.revoked_at) {
        return res.json({ ok: true, revokedAt: row.revoked_at, alreadyRevoked: true });
      }
      const by = String(req.user?.username || '').trim() || null;
      const out = await pool.query(
        `UPDATE portal_share_links
            SET revoked_at = NOW(), revoked_by_username = $2
          WHERE token = $1
        RETURNING revoked_at`,
        [token, by]
      );
      return res.json({ ok: true, revokedAt: out.rows?.[0]?.revoked_at || null });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  app.use('/api/files', r);
}

function registerPortalFilesRoutes(app, { pool: poolOption, query, requireAuth, requireAdmin, onPortalObjectUploaded }) {
  const dbQuery =
    typeof query === 'function'
      ? query
      : (poolOption && typeof poolOption.query === 'function' ? poolOption.query.bind(poolOption) : null);
  if (typeof dbQuery !== 'function') {
    throw new Error('registerPortalFilesRoutes requires either pool.query or options.query.');
  }
  const pool = { query: dbQuery };
  const PLAN_SHARE_SENTINEL_CLIENT = '__pipesync_plan__';
  const PLAN_SHARE_SENTINEL_JOB = '__plan_view__';
  const PLAN_SHARE_VIRTUAL_ID_PREFIX = 'planmeta_';
  function emitDebugLog(payload) {
    try {
      const post =
        typeof globalThis === 'object' &&
        globalThis &&
        typeof globalThis.fetch === 'function'
          ? globalThis.fetch.bind(globalThis)
          : null;
      if (!post) return;
      post('http://127.0.0.1:7642/ingest/6f95c29d-5bab-4b09-8206-ff9dd9c19317', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Debug-Session-Id': 'bf0e49' },
        body: JSON.stringify(payload)
      }).catch(() => {});
    } catch {
      /* no-op */
    }
  }
  function isPlanPdfShareMeta(meta) {
    return !!(meta && typeof meta === 'object' && !Array.isArray(meta) && String(meta.kind || '').toLowerCase() === 'plan-pdf-share-v1');
  }
  function isPlanPdfSharePayload(payload) {
    return !!(
      payload &&
      typeof payload === 'object' &&
      !Array.isArray(payload) &&
      isPlanPdfShareMeta(payload.shareMeta)
    );
  }
  function shareRowIsPlanPdfVirtual(row) {
    return (
      String(row?.client_id || '') === PLAN_SHARE_SENTINEL_CLIENT &&
      String(row?.job_id || '') === PLAN_SHARE_SENTINEL_JOB &&
      isPlanPdfSharePayload(row?.payload || {})
    );
  }
  function planShareStorageKeyFromVirtualId(id) {
    const raw = String(id || '').trim();
    if (!raw.startsWith(PLAN_SHARE_VIRTUAL_ID_PREFIX)) return '';
    const enc = raw.slice(PLAN_SHARE_VIRTUAL_ID_PREFIX.length);
    if (!enc) return '';
    try {
      return Buffer.from(enc, 'base64url').toString('utf8');
    } catch {
      return '';
    }
  }
  function collectPlanShareVirtualFiles(payload) {
    const shareMeta = payload?.shareMeta;
    if (!isPlanPdfShareMeta(shareMeta)) return [];
    const selectedName = String(shareMeta?.selectedPdf?.name || '').trim();
    const pages = Array.isArray(shareMeta?.snapshot?.pages) ? shareMeta.snapshot.pages : [];
    const out = [];
    const seen = new Set();
    let i = 0;
    const addKey = (rawKey, rawPageName = '') => {
      const key = String(rawKey || '').trim();
      if (!isValidPipesyncPlanPageStorageKey(key) || seen.has(key)) return false;
      seen.add(key);
      const pageName = String(rawPageName || '').trim();
      const fallback = selectedName || 'Plan.pdf';
      const name = (pageName || fallback || `Sheet-${i + 1}.pdf`).slice(0, 260);
      out.push({
        id: `${PLAN_SHARE_VIRTUAL_ID_PREFIX}${Buffer.from(key, 'utf8').toString('base64url')}`,
        key,
        name: /\.pdf$/i.test(name) ? name : `${name}.pdf`,
        size: null,
        modifiedAt: null
      });
      i += 1;
      return true;
    };
    addKey(shareMeta?.selectedPdf?.storageKey, shareMeta?.selectedPdf?.name);
    for (const p of pages) {
      if (!p || typeof p !== 'object') continue;
      addKey(p.storageKey || p.storage_key, p.name || p.pageName || p.fileName);
    }
    return out;
  }
  function planShareVirtualTree(payload) {
    const files = collectPlanShareVirtualFiles(payload).map((f) => ({
      id: f.id,
      name: f.name,
      path: f.name,
      parentPath: '',
      size: f.size,
      modifiedAt: f.modifiedAt
    }));
    return { folders: [], files };
  }
  function planShareAllowsVirtualKey(payload, storageKey) {
    const target = String(storageKey || '').trim();
    if (!target) return false;
    return collectPlanShareVirtualFiles(payload).some((f) => f.key === target);
  }
  /** Path grants must match `GET /permissions/tree` portal path rows (live Postgres in all modes). Wasabi portal-data-primary must not shadow them. */
  const aclPool =
    poolOption && typeof poolOption.query === 'function'
      ? { query: (text, params) => poolOption.query(text, params) }
      : pool;
  /** Resumable upload metadata must always use live Postgres (never `queryPortalDataWithWasabiFallback`). */
  const uploadMetaPool =
    poolOption && typeof poolOption.query === 'function'
      ? { query: (text, params) => poolOption.query(text, params) }
      : pool;
  /** Tenant Wasabi scope reads users + saas_tenant_instances from live Postgres (not Wasabi portal-data adapter). */
  const tenantContextPool =
    poolOption && typeof poolOption.query === 'function'
      ? { query: (text, params) => poolOption.query(text, params) }
      : pool;
  registerPortalShareLinkRoutes(app, { pool: poolOption, query: dbQuery, requireAuth, requireAdmin });

  const baseHost = process.env.HP_PRIVATE_BASE_DOMAIN || 'pipeshare.live';
  const saasHost = process.env.SAAS_PIPESHARE_BASE_DOMAIN || 'pipeshare.net';
  const baseStorage = resolveStorageBackend({ headers: { host: baseHost } });
  const saasStorage = resolveStorageBackend({ headers: { host: saasHost } });
  const storageReady =
    (baseStorage.s3 && baseStorage.bucket) || (saasStorage.s3 && saasStorage.bucket);

  if (!storageReady) {
    console.warn(
      '[portal-files] Wasabi not configured — set WASABI_ACCESS_KEY_ID, WASABI_SECRET_ACCESS_KEY, WASABI_BUCKET (and optional WASABI_REGION / WASABI_ENDPOINT)'
    );
    app.use('/api/files', (req, res) => {
      res.status(503).json({ error: 'File storage not configured on server' });
    });
    return;
  }

  /** Browser → Wasabi direct GET (video/blob). Match portal-api / horizon-frontend `PORTAL_PRESIGN_TTL_SECONDS`. */
  const PORTAL_PRESIGN_TTL_SECONDS = Math.max(60, Math.min(604800, Number(process.env.PORTAL_PRESIGN_TTL_SECONDS || 3600)));
  const PORTAL_PRESIGN_DISABLED = String(process.env.PORTAL_PRESIGN_DISABLED || '0').trim() === '1';
  /** Client-built folder ZIP: manifest entry cap (browser memory). */
  const PORTAL_FOLDER_ZIP_MANIFEST_MAX_FILES = Math.max(
    1,
    Math.min(5000, Number(process.env.PORTAL_FOLDER_ZIP_MANIFEST_MAX_FILES || 400))
  );
  const PORTAL_FOLDER_ZIP_MANIFEST_MAX_BYTES = Math.max(
    1024 * 1024,
    Math.min(
      8 * 1024 * 1024 * 1024,
      Number(process.env.PORTAL_FOLDER_ZIP_MANIFEST_MAX_BYTES || 3 * 1024 * 1024 * 1024)
    )
  );
  const PORTAL_PRESIGN_BATCH_MAX = Math.max(1, Math.min(100, Number(process.env.PORTAL_PRESIGN_BATCH_MAX || 40)));
  const PORTAL_FOLDER_ZIP_CLIENT_ENABLED =
    String(process.env.PORTAL_FOLDER_ZIP_CLIENT_ENABLED ?? '1').trim().toLowerCase() !== '0';
  /**
   * When `PORTAL_PROXY_FILE_DOWNLOAD=0`, `GET|HEAD …/download/:id` proxy streaming (Wasabi→Render→client) is disabled.
   * Default `1` keeps legacy behavior. Set `0` on Render to force presigned GET (`/presign/:id`, share/guest presign routes).
   */
  const PORTAL_PROXY_FILE_DOWNLOAD =
    String(process.env.PORTAL_PROXY_FILE_DOWNLOAD ?? '0').trim().toLowerCase() !== '0';

  function portalProxyDownloadAllowedOrJson(res) {
    if (PORTAL_PROXY_FILE_DOWNLOAD) return true;
    res.status(410).json({
      error: 'Proxy download disabled',
      code: 'USE_PRESIGN',
      hint:
        'Use GET /api/files/presign/:id, /api/files/share-view/:token/presign/:id, or /api/guest/share/:token/presign/:id so bytes stream directly from Wasabi.'
    });
    return false;
  }

  /**
   * When `PORTAL_RESUMABLE_PROXY_CHUNK=0`, `POST …/upload/resumable/chunk` (multipart body through Render) is disabled.
   * Default `1` keeps legacy behavior. Set `0` on Render and use `POST …/upload/resumable/sign-part` + direct PUT to Wasabi.
   */
  const PORTAL_RESUMABLE_PROXY_CHUNK =
    String(process.env.PORTAL_RESUMABLE_PROXY_CHUNK ?? '0').trim().toLowerCase() !== '0';

  /**
   * Optional: resumable `/upload/resumable/complete` re-downloads the full object from Wasabi to verify SHA-256.
   * **Off by default** (no full-object read through Render). Enabling is deliberate: you must set **both**
   * `PORTAL_RESUMABLE_COMPLETE_STREAM_VERIFY=1` and `PORTAL_RESUMABLE_COMPLETE_STREAM_VERIFY_CONFIRM=1`.
   * A lone `PORTAL_RESUMABLE_COMPLETE_STREAM_VERIFY=1` does nothing — avoids accidental dashboard toggles.
   * When off: trust the client-provided digest (already required) and only `HeadObject` for size.
   */
  const PORTAL_RESUMABLE_COMPLETE_STREAM_VERIFY =
    String(process.env.PORTAL_RESUMABLE_COMPLETE_STREAM_VERIFY || '0').trim() === '1' &&
    String(process.env.PORTAL_RESUMABLE_COMPLETE_STREAM_VERIFY_CONFIRM || '0').trim() === '1';
  /**
   * When stream-verify is off: after `CompleteMultipartUpload`, skip `HeadObject` and trust `portal_upload_sessions.file_size`.
   * Default on — avoids an extra service-initiated Wasabi read per resumable finalize.
   */
  const PORTAL_RESUMABLE_COMPLETE_SKIP_HEAD_VERIFY =
    String(process.env.PORTAL_RESUMABLE_COMPLETE_SKIP_HEAD_VERIFY ?? '1').trim().toLowerCase() !== '0';

  /**
   * `GET /tree` and `GET /` list S3 keys under a prefix. Hard caps avoid multi-minute listings and multi‑hundred‑MB JSON
   * responses that exhaust Node memory and Render egress. Root listing (no `pathPrefix`) uses the lower root cap.
   */
  const PORTAL_TREE_MAX_OBJECTS = clampIntEnv('PORTAL_TREE_MAX_OBJECTS', 250000, 2000, 2_000_000);
  const PORTAL_TREE_MAX_OBJECTS_ROOT = clampIntEnv(
    'PORTAL_TREE_MAX_OBJECTS_ROOT',
    25000,
    500,
    PORTAL_TREE_MAX_OBJECTS
  );
  /** Skip Postgres hash merge into tree when raw object count exceeds this (0 = never skip). */
  const PORTAL_TREE_MERGE_HASH_MAX_FILES = clampIntEnv('PORTAL_TREE_MERGE_HASH_MAX_FILES', 5000, 0, 2_000_000);

  /** Browser → Wasabi direct PUT / multipart parts. Set `PORTAL_UPLOAD_PRESIGN=0` to disable (client uses proxy upload). */
  const PORTAL_UPLOAD_PRESIGN_ENABLED = String(process.env.PORTAL_UPLOAD_PRESIGN || '1').trim().toLowerCase() !== '0';
  /**
   * After presigned `POST …/upload/multipart/complete`, use integer `fileSize` from the JSON body when present instead of `HeadObject`.
   * Desktop autosync sends this; browsers that omit it still get a Head for size. Default on.
   */
  const PORTAL_PRESIGN_MULTIPART_TRUST_CLIENT_FILE_SIZE =
    String(process.env.PORTAL_PRESIGN_MULTIPART_TRUST_CLIENT_FILE_SIZE ?? '1').trim().toLowerCase() !== '0';
  const PORTAL_UPLOAD_PRESIGN_MAX_BYTES = Math.max(
    1024 * 1024,
    Math.min(5368709120, Number(process.env.PORTAL_UPLOAD_PRESIGN_MAX_BYTES || 5368709120))
  );
  const S3_MAX_PARTS_HORIZON = 10000;
  const S3_MIN_PART_BYTES_HORIZON = 5 * 1024 * 1024;
  const MULTIPART_TARGET_PART_BYTES_HORIZON = Math.max(
    S3_MIN_PART_BYTES_HORIZON,
    Math.min(128 * 1024 * 1024, Number(process.env.PORTAL_MULTIPART_PART_BYTES || 8 * 1024 * 1024))
  );

  /**
   * @param {number} fileSize
   * @returns {{ partSize: number, partCount: number }}
   */
  function multipartUploadLayoutHorizon(fileSize) {
    const n = Number(fileSize);
    if (!Number.isFinite(n) || n < 0) throw new Error('Invalid fileSize');
    if (n === 0) return { partSize: 0, partCount: 0 };
    let partSize = MULTIPART_TARGET_PART_BYTES_HORIZON;
    let partCount = Math.ceil(n / partSize);
    if (partCount > S3_MAX_PARTS_HORIZON) {
      partSize = Math.ceil(n / S3_MAX_PARTS_HORIZON);
      const align = 64 * 1024;
      partSize = Math.max(S3_MIN_PART_BYTES_HORIZON, Math.ceil(partSize / align) * align);
      partCount = Math.ceil(n / partSize);
      if (partCount > S3_MAX_PARTS_HORIZON) {
        throw new Error('File too large for multipart upload part limit');
      }
    }
    return { partSize, partCount };
  }

  const wincanIndexAt = new Map();

  function isWincanProblemsPath(rel) {
    return /(?:^|\/)Misc\/Docu\/Problems\/problems\.json$/i.test(String(rel || '').replace(/\\/g, '/'));
  }

  function projectRootFromProblemsPath(rel) {
    return String(rel || '')
      .replace(/\\/g, '/')
      .replace(/\/?Misc\/Docu\/Problems\/problems\.json$/i, '')
      .replace(/\/+$/, '');
  }

  async function readPortalObjectText(key) {
    const obj = await portalS3().send(new GetObjectCommand({ Bucket: portalBucket(), Key: key }));
    if (!obj?.Body) return '';
    if (typeof obj.Body.transformToString === 'function') return obj.Body.transformToString();
    const chunks = [];
    for await (const chunk of obj.Body) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    return Buffer.concat(chunks).toString('utf8');
  }

  function scheduleWincanProblemIndex({ key, path: relPath, user, req, files }) {
    const rel = String(relPath || '').replace(/\\/g, '/');
    if (!key || !isWincanProblemsPath(rel)) return;
    const now = Date.now();
    if (now - (wincanIndexAt.get(key) || 0) < 60000) return;
    wincanIndexAt.set(key, now);
    const fileIndex = new Map();
    for (const file of Array.isArray(files) ? files : []) {
      const filePath = String(file?.path || '').replace(/\\/g, '/');
      if (file?.id && filePath) fileIndex.set(filePath.toLowerCase(), String(file.id));
    }
    void (async () => {
      try {
        const text = await readPortalObjectText(key);
        const doc = JSON.parse(text);
        await mergeWincanProblems(pool, jobScheduleTenantKey(user, req), doc, {
          projectRoot: projectRootFromProblemsPath(rel),
          fileIndex
        });
      } catch (error) {
        wincanIndexAt.delete(key);
        console.warn('[portal-files] WinCan problems index:', error?.message || error);
      }
    })();
  }

  function notifyPortalObjectUploaded(payload) {
    scheduleWincanProblemIndex({
      key: payload?.key,
      path: payload?.path || '',
      user: payload?.user,
      req: null,
      files: []
    });
    if (payload && payload.s3 && payload.bucket && payload.key) {
      // Does not queue ffmpeg. The player uses the presigned original.
      void schedulePortalVideoHls({
        s3: payload.s3,
        bucket: payload.bucket,
        key: payload.key
      }).catch((error) => {
        console.warn('[portal-hls] schedule failed:', error?.message || error);
      });
    }
    if (typeof onPortalObjectUploaded !== 'function') return;
    try {
      onPortalObjectUploaded(payload);
    } catch (error) {
      console.warn('[portal-files] onPortalObjectUploaded failed:', error?.message || error);
    }
  }

  const r = express.Router();
  r.use(requireAuth);
  r.use(tenantStorageMiddleware(tenantContextPool));
  r.use(portalWasabiMiddleware);

  /**
   * Persist client-reported full-object SHA-256 (presigned uploads; trusted like resumable flow).
   */
  async function upsertPortalObjectSha256FromClient(key, clientId, jobId, rawSha256) {
    const bodySha256 = normalizeSha256Hex(rawSha256);
    if (bodySha256.length !== 64) return;
    await ensurePortalObjectSha256Schema(uploadMetaPool);
    await uploadMetaPool.query(
      `INSERT INTO portal_object_sha256 (object_key, client_id, job_id, sha256, updated_at)
       VALUES ($1, $2, $3, $4, NOW())
       ON CONFLICT (object_key) DO UPDATE SET
         sha256 = EXCLUDED.sha256,
         client_id = EXCLUDED.client_id,
         job_id = EXCLUDED.job_id,
         updated_at = NOW()`,
      [String(key), String(clientId), String(jobId), bodySha256]
    );
  }

  function uploadedByFromRequestUser(user) {
    const username = String(user?.username || '').trim();
    const displayName = String(user?.displayName || username || '').trim();
    const userId = String(user?.id ?? '').trim();
    return {
      username: username.slice(0, 120),
      displayName: displayName.slice(0, 160),
      userId: userId.slice(0, 80)
    };
  }

  /** @returns {Promise<boolean>} true when this upload replaced an object that was already tracked. */
  async function upsertPortalObjectUploadedBy(key, clientId, jobId, user) {
    const meta = uploadedByFromRequestUser(user);
    if (!meta.username && !meta.displayName && !meta.userId) return false;
    await ensurePortalObjectUploadedBySchema(uploadMetaPool);
    const r = await uploadMetaPool.query(
      `INSERT INTO portal_object_uploaded_by
         (object_key, client_id, job_id, username, display_name, user_id, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, NOW())
       ON CONFLICT (object_key) DO UPDATE SET
         username = EXCLUDED.username,
         display_name = EXCLUDED.display_name,
         user_id = EXCLUDED.user_id,
         client_id = EXCLUDED.client_id,
         job_id = EXCLUDED.job_id,
         updated_at = NOW()
       RETURNING (xmax = 0) AS inserted`,
      [
        String(key),
        String(clientId),
        String(jobId),
        meta.username,
        meta.displayName,
        meta.userId
      ]
    );
    // Postgres sets xmax on the conflicting row, so a false here means the key was already tracked.
    return r.rows?.[0]?.inserted === false;
  }

  /**
   * Stamp the uploader and, when the upload lands on a key that was already tracked,
   * also stamp "last edited" so the badge says who replaced the file.
   */
  async function stampPortalUpload(key, clientId, jobId, user) {
    const replaced = await upsertPortalObjectUploadedBy(key, clientId, jobId, user);
    if (replaced) await recordPortalObjectEdit(key, clientId, jobId, user, 'replaced');
  }

  async function recordPortalObjectEdit(key, clientId, jobId, user, action) {
    const meta = uploadedByFromRequestUser(user);
    if (!meta.username && !meta.displayName && !meta.userId) return;
    await ensurePortalObjectActivitySchema(uploadMetaPool);
    await uploadMetaPool.query(
      `INSERT INTO portal_object_activity
         (object_key, client_id, job_id, edited_username, edited_display_name, edited_user_id, edited_action, edited_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
       ON CONFLICT (object_key) DO UPDATE SET
         client_id = EXCLUDED.client_id,
         job_id = EXCLUDED.job_id,
         edited_username = EXCLUDED.edited_username,
         edited_display_name = EXCLUDED.edited_display_name,
         edited_user_id = EXCLUDED.edited_user_id,
         edited_action = EXCLUDED.edited_action,
         edited_at = NOW()`,
      [
        String(key),
        String(clientId),
        String(jobId),
        meta.username,
        meta.displayName,
        meta.userId,
        String(action || '').slice(0, 40)
      ]
    );
  }

  /**
   * Scrubbing a video re-presigns the same key many times a minute. Without this window the
   * view table would take a write per seek, so only the first open inside it reaches Postgres.
   */
  const PORTAL_VIEW_STAMP_TTL_MS = 5 * 60 * 1000;
  const PORTAL_VIEW_STAMP_MAX = 4000;
  const portalViewStampCache = new Map();

  function portalViewStampSeen(stampKey) {
    const now = Date.now();
    const seen = portalViewStampCache.get(stampKey);
    if (seen && now - seen < PORTAL_VIEW_STAMP_TTL_MS) return true;
    if (portalViewStampCache.size >= PORTAL_VIEW_STAMP_MAX) {
      for (const [k, at] of portalViewStampCache) {
        if (now - at >= PORTAL_VIEW_STAMP_TTL_MS) portalViewStampCache.delete(k);
      }
      if (portalViewStampCache.size >= PORTAL_VIEW_STAMP_MAX) portalViewStampCache.clear();
    }
    portalViewStampCache.set(stampKey, now);
    return false;
  }

  /** Call only where a signed-in user actually opens the object (preview, playback, download). */
  async function recordPortalObjectView(key, clientId, jobId, user) {
    const meta = uploadedByFromRequestUser(user);
    if (!meta.username && !meta.displayName && !meta.userId) return;
    const objectKey = String(key || '');
    if (!objectKey) return;
    if (portalViewStampSeen(`${meta.userId || meta.username || meta.displayName}|${objectKey}`)) return;
    await ensurePortalObjectActivitySchema(uploadMetaPool);
    await uploadMetaPool.query(
      `INSERT INTO portal_object_activity
         (object_key, client_id, job_id, viewed_username, viewed_display_name, viewed_user_id, viewed_at)
       VALUES ($1, $2, $3, $4, $5, $6, NOW())
       ON CONFLICT (object_key) DO UPDATE SET
         client_id = EXCLUDED.client_id,
         job_id = EXCLUDED.job_id,
         viewed_username = EXCLUDED.viewed_username,
         viewed_display_name = EXCLUDED.viewed_display_name,
         viewed_user_id = EXCLUDED.viewed_user_id,
         viewed_at = NOW()`,
      [String(objectKey), String(clientId), String(jobId), meta.username, meta.displayName, meta.userId]
    );
  }

  /** Fire-and-forget view stamp: opening a file must never fail because the audit write did. */
  function notePortalObjectView(key, clientId, jobId, user) {
    void recordPortalObjectView(key, clientId, jobId, user).catch((e) => {
      console.warn('[portal-files] recordPortalObjectView:', e?.message || e);
    });
  }

  /**
   * Keep the badge facts with the file when it is renamed or moved. Without this the row stays
   * on the old key and the explorer shows a blank uploader for a file that was only renamed.
   */
  async function carryPortalObjectMeta(oldKey, newKey, clientId, jobId, { keepSource = false } = {}) {
    const from = String(oldKey || '');
    const to = String(newKey || '');
    if (!from || !to || from === to) return;
    await ensurePortalObjectUploadedBySchema(uploadMetaPool);
    await ensurePortalObjectActivitySchema(uploadMetaPool);
    await uploadMetaPool.query(
      `INSERT INTO portal_object_uploaded_by
         (object_key, client_id, job_id, username, display_name, user_id, updated_at)
       SELECT $2, $3, $4, username, display_name, user_id, updated_at
         FROM portal_object_uploaded_by WHERE object_key = $1
       ON CONFLICT (object_key) DO UPDATE SET
         client_id = EXCLUDED.client_id,
         job_id = EXCLUDED.job_id,
         username = EXCLUDED.username,
         display_name = EXCLUDED.display_name,
         user_id = EXCLUDED.user_id,
         updated_at = EXCLUDED.updated_at`,
      [from, to, String(clientId), String(jobId)]
    );
    await uploadMetaPool.query(
      `INSERT INTO portal_object_activity
         (object_key, client_id, job_id,
          edited_username, edited_display_name, edited_user_id, edited_action, edited_at,
          viewed_username, viewed_display_name, viewed_user_id, viewed_at)
       SELECT $2, $3, $4,
              edited_username, edited_display_name, edited_user_id, edited_action, edited_at,
              viewed_username, viewed_display_name, viewed_user_id, viewed_at
         FROM portal_object_activity WHERE object_key = $1
       ON CONFLICT (object_key) DO UPDATE SET
         client_id = EXCLUDED.client_id,
         job_id = EXCLUDED.job_id,
         edited_username = EXCLUDED.edited_username,
         edited_display_name = EXCLUDED.edited_display_name,
         edited_user_id = EXCLUDED.edited_user_id,
         edited_action = EXCLUDED.edited_action,
         edited_at = EXCLUDED.edited_at,
         viewed_username = EXCLUDED.viewed_username,
         viewed_display_name = EXCLUDED.viewed_display_name,
         viewed_user_id = EXCLUDED.viewed_user_id,
         viewed_at = EXCLUDED.viewed_at`,
      [from, to, String(clientId), String(jobId)]
    );
    if (keepSource) return;
    await uploadMetaPool.query(`DELETE FROM portal_object_uploaded_by WHERE object_key = $1`, [from]);
    await uploadMetaPool.query(`DELETE FROM portal_object_activity WHERE object_key = $1`, [from]);
  }

  /** Fire-and-forget edit stamp for file operations (rename / move / copy). */
  function notePortalObjectEdit(oldKey, newKey, clientId, jobId, user, action, { keepSource = false } = {}) {
    void (async () => {
      await carryPortalObjectMeta(oldKey, newKey, clientId, jobId, { keepSource });
      await recordPortalObjectEdit(newKey, clientId, jobId, user, action);
    })().catch((e) => {
      console.warn(`[portal-files] notePortalObjectEdit (${action}):`, e?.message || e);
    });
  }

  /**
   * Track copy/cut lineage so Pipe chart / billable tools can find the source job folder + DB3.
   * Table already exists in production (`portal_ufid_copy_lineage`).
   */
  async function upsertPortalCopyLineage(copyKey, sourceKey) {
    const copyObjectKey = String(copyKey || '').trim();
    const sourceObjectKey = String(sourceKey || '').trim();
    if (!copyObjectKey || !sourceObjectKey || copyObjectKey === sourceObjectKey) return;
    try {
      await uploadMetaPool.query(
        `INSERT INTO portal_ufid_copy_lineage
           (copy_object_key, source_object_key, source_ufid, copy_ufid, copy_prefix, created_at)
         VALUES ($1, $2, '', '', '', NOW())
         ON CONFLICT (copy_object_key) DO UPDATE SET
           source_object_key = EXCLUDED.source_object_key,
           created_at = NOW()`,
        [copyObjectKey, sourceObjectKey]
      );
    } catch (e) {
      console.warn('[portal-files] copy lineage upsert failed', e instanceof Error ? e.message : e);
    }
  }

  /**
   * Attach SHA-256 from `portal_upload_sessions` (resumable) and `portal_object_sha256` (presigned)
   * onto tree file nodes for client-side hash dedupe.
   */
  async function mergeCompletedUploadSha256IntoTree(clientId, jobId, tree) {
    const files = tree && Array.isArray(tree.files) ? tree.files : [];
    const keys = files.map((f) => String(f.key || '')).filter(Boolean);
    if (!keys.length) return;
    try {
      await ensurePortalResumeSchema(uploadMetaPool);
      await ensurePortalObjectSha256Schema(uploadMetaPool);
      const byKey = new Map();
      const chunkSize = 1500;
      for (let i = 0; i < keys.length; i += chunkSize) {
        const slice = keys.slice(i, i + chunkSize);
        const r = await uploadMetaPool.query(
          `SELECT DISTINCT ON (object_key) object_key, sha256
           FROM portal_upload_sessions
           WHERE client_id = $1 AND job_id = $2 AND status = 'completed'
             AND object_key = ANY($3::text[])
             AND sha256 IS NOT NULL AND btrim(sha256) <> ''
           ORDER BY object_key, completed_at DESC NULLS LAST, updated_at DESC`,
          [String(clientId), String(jobId), slice]
        );
        for (const row of r.rows || []) {
          const k = String(row.object_key || '');
          const h = normalizeSha256Hex(row.sha256);
          if (k && h.length === 64) byKey.set(k, h);
        }
        const rObj = await uploadMetaPool.query(
          `SELECT object_key, sha256 FROM portal_object_sha256 WHERE object_key = ANY($1::text[])`,
          [slice]
        );
        for (const row of rObj.rows || []) {
          const k = String(row.object_key || '');
          const h = normalizeSha256Hex(row.sha256);
          if (k && h.length === 64) byKey.set(k, h);
        }
      }
      for (const f of files) {
        const key = String(f.key || '');
        const h = byKey.get(key);
        if (h) {
          f.sha256 = h;
        }
      }
    } catch (e) {
      console.warn('[portal-files] mergeCompletedUploadSha256IntoTree:', e?.message || e);
    }
  }

  /**
   * Attach the file info badge facts onto tree file nodes: who uploaded it and when, who last
   * edited it and when, who last viewed it and when. Both tables are keyed by object_key, so one
   * joined query per tree request covers every file — the explorer never asks per file.
   */
  async function mergeFileAuditIntoTree(clientId, jobId, tree) {
    const files = tree && Array.isArray(tree.files) ? tree.files : [];
    if (!files.length) return;
    const keys = files.map((f) => String(f.key || '')).filter(Boolean);
    if (!keys.length) return;
    const iso = (value) => {
      if (!value) return '';
      const d = value instanceof Date ? value : new Date(String(value));
      return Number.isNaN(d.getTime()) ? '' : d.toISOString();
    };
    try {
      await ensurePortalObjectUploadedBySchema(uploadMetaPool);
      await ensurePortalObjectActivitySchema(uploadMetaPool);
      const byKey = new Map();
      const chunkSize = 1500;
      for (let i = 0; i < keys.length; i += chunkSize) {
        const slice = keys.slice(i, i + chunkSize);
        const r = await uploadMetaPool.query(
          `SELECT k.object_key,
                  u.username, u.display_name, u.user_id, u.updated_at,
                  a.edited_username, a.edited_display_name, a.edited_action, a.edited_at,
                  a.viewed_username, a.viewed_display_name, a.viewed_at
           FROM unnest($3::text[]) AS k(object_key)
           LEFT JOIN portal_object_uploaded_by u
             ON u.object_key = k.object_key AND u.client_id = $1 AND u.job_id = $2
           LEFT JOIN portal_object_activity a
             ON a.object_key = k.object_key AND a.client_id = $1 AND a.job_id = $2
           WHERE u.object_key IS NOT NULL OR a.object_key IS NOT NULL`,
          [String(clientId), String(jobId), slice]
        );
        for (const row of r.rows || []) {
          const k = String(row.object_key || '');
          if (!k) continue;
          byKey.set(k, {
            username: String(row.username || '').trim(),
            displayName: String(row.display_name || '').trim(),
            userId: String(row.user_id || '').trim(),
            uploadedAt: iso(row.updated_at),
            editedBy: String(row.edited_display_name || row.edited_username || '').trim(),
            editedUsername: String(row.edited_username || '').trim(),
            editedAction: String(row.edited_action || '').trim(),
            editedAt: iso(row.edited_at),
            viewedBy: String(row.viewed_display_name || row.viewed_username || '').trim(),
            viewedUsername: String(row.viewed_username || '').trim(),
            viewedAt: iso(row.viewed_at)
          });
        }
      }
      for (const f of files) {
        const key = String(f.key || '');
        const meta = byKey.get(key);
        if (!meta) continue;
        const label = meta.displayName || meta.username || '';
        if (label) f.uploadedBy = label;
        if (meta.username) f.uploadedByUsername = meta.username;
        if (meta.displayName) f.uploadedByDisplayName = meta.displayName;
        if (meta.userId) f.uploadedByUserId = meta.userId;
        if (meta.uploadedAt) f.uploadedAt = meta.uploadedAt;
        if (meta.editedAt) {
          f.lastEditedAt = meta.editedAt;
          if (meta.editedBy) f.lastEditedBy = meta.editedBy;
          if (meta.editedUsername) f.lastEditedByUsername = meta.editedUsername;
          if (meta.editedAction) f.lastEditedAction = meta.editedAction;
        }
        if (meta.viewedAt) {
          f.lastViewedAt = meta.viewedAt;
          if (meta.viewedBy) f.lastViewedBy = meta.viewedBy;
          if (meta.viewedUsername) f.lastViewedByUsername = meta.viewedUsername;
        }
      }
    } catch (e) {
      console.warn('[portal-files] mergeFileAuditIntoTree:', e?.message || e);
    }
  }

  function normalizeInspectionBindingType(raw) {
    const t = String(raw || '')
      .trim()
      .toLowerCase();
    if (t === 'primary' || t === 'override' || t === 'meta') return t;
    return '';
  }

  function isMetaDb3FileName(name) {
    const n = String(name || '').trim();
    if (!/\.db3$/i.test(n)) return false;
    return /(?:^|[._\-\s])meta\.db3$/i.test(n);
  }

  function normalizeInspectionBindingFolderPath(raw) {
    const input = raw == null ? '' : String(raw);
    if (!input.trim()) return '';
    return normalizeRelPath(input);
  }

  async function ensurePortalInspectionBindingsSchema(dbPool) {
    await dbPool.query(`
      CREATE TABLE IF NOT EXISTS portal_inspection_bindings (
        client_id TEXT NOT NULL,
        job_id TEXT NOT NULL,
        folder_path TEXT NOT NULL DEFAULT '',
        binding_type TEXT NOT NULL,
        db3_file_id TEXT NOT NULL,
        updated_by_username TEXT NOT NULL DEFAULT '',
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (client_id, job_id, folder_path, binding_type),
        CHECK (binding_type IN ('primary', 'override', 'meta'))
      )
    `);
    // Existing installs may still have the older CHECK (primary|override only).
    await dbPool.query(`
      DO $$
      BEGIN
        ALTER TABLE portal_inspection_bindings DROP CONSTRAINT IF EXISTS portal_inspection_bindings_binding_type_check;
      EXCEPTION WHEN undefined_table THEN
        NULL;
      END $$;
    `);
    await dbPool.query(`
      DO $$
      BEGIN
        ALTER TABLE portal_inspection_bindings
          ADD CONSTRAINT portal_inspection_bindings_binding_type_check
          CHECK (binding_type IN ('primary', 'override', 'meta'));
      EXCEPTION
        WHEN duplicate_object THEN NULL;
        WHEN undefined_table THEN NULL;
      END $$;
    `);
    await dbPool.query(
      `CREATE INDEX IF NOT EXISTS idx_portal_inspection_bindings_scope
       ON portal_inspection_bindings (client_id, job_id, updated_at DESC)`
    );
  }

  async function listPortalInspectionBindings(dbPool, clientId, jobId) {
    await ensurePortalInspectionBindingsSchema(dbPool);
    const r = await dbPool.query(
      `SELECT folder_path, binding_type, db3_file_id
       FROM portal_inspection_bindings
       WHERE client_id = $1 AND job_id = $2`,
      [String(clientId), String(jobId)]
    );
    return Array.isArray(r.rows) ? r.rows : [];
  }

  /**
   * True when this .db3 object is linked from a folder the user can view
   * (billable package: Customer folder → Employee DB3).
   */
  async function userCanDownloadDb3ViaInspectionBinding(req, fileId, fileClientId, fileJobId, fileRelPath) {
    if (!/\.db3$/i.test(path.basename(String(fileRelPath || '')))) return false;
    await ensurePortalInspectionBindingsSchema(uploadMetaPool);
    const r = await uploadMetaPool.query(
      `SELECT client_id, job_id, folder_path
       FROM portal_inspection_bindings
       WHERE db3_file_id = $1
       LIMIT 40`,
      [String(fileId)]
    );
    const rows = Array.isArray(r.rows) ? r.rows : [];
    for (const row of rows) {
      const bindClient = String(row.client_id || '').trim();
      const bindJob = String(row.job_id || '').trim();
      const folderPath = String(row.folder_path || '').trim();
      if (!bindClient || !bindJob) continue;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, bindClient, bindJob))) continue;
      if (folderPath) {
        const canViewFolder = await assertPortalPathRel(
          aclPool,
          req.user,
          bindClient,
          bindJob,
          folderPath,
          'view'
        );
        if (!canViewFolder) continue;
      } else if (!(await assertPortalJobAccess(aclPool, req.user, bindClient, bindJob))) {
        continue;
      }
      // Still require the user can view the DB3 object itself when it lives in the same job,
      // or that they already passed folder access on a linked package (cross-job link).
      if (bindClient === String(fileClientId) && bindJob === String(fileJobId)) {
        if (await assertPortalPathRel(aclPool, req.user, fileClientId, fileJobId, fileRelPath, 'download')) {
          return true;
        }
      } else {
        // Cross-job link (Customer package → Employee DB3): package folder access is enough.
        return true;
      }
    }
    return false;
  }

  async function savePortalInspectionBinding(
    dbPool,
    clientId,
    jobId,
    folderPath,
    bindingType,
    db3FileId,
    updatedByUsername
  ) {
    await ensurePortalInspectionBindingsSchema(dbPool);
    if (!db3FileId) {
      await dbPool.query(
        `DELETE FROM portal_inspection_bindings
         WHERE client_id = $1 AND job_id = $2 AND folder_path = $3 AND binding_type = $4`,
        [String(clientId), String(jobId), String(folderPath || ''), String(bindingType)]
      );
      return;
    }
    await dbPool.query(
      `INSERT INTO portal_inspection_bindings
        (client_id, job_id, folder_path, binding_type, db3_file_id, updated_by_username, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,NOW())
       ON CONFLICT (client_id, job_id, folder_path, binding_type)
       DO UPDATE SET
         db3_file_id = EXCLUDED.db3_file_id,
         updated_by_username = EXCLUDED.updated_by_username,
         updated_at = NOW()`,
      [
        String(clientId),
        String(jobId),
        String(folderPath || ''),
        String(bindingType),
        String(db3FileId),
        String(updatedByUsername || '')
      ]
    );
  }

  r.get('/storage-health', async (req, res) => {
    try {
      if (!userIsPortalAdmin(req.user)) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const endpoint = String(process.env.WASABI_ENDPOINT || '').trim() || null;
      const region = String(process.env.WASABI_REGION || '').trim() || 'us-east-1';
      const startedAt = Date.now();
      const probe = await portalS3().send(
        new ListObjectsV2Command({
          Bucket: portalBucket(),
          MaxKeys: 1
        })
      );
      return res.json({
        provider: 'wasabi-s3-compatible',
        bucket: portalBucket(),
        endpoint,
        region,
        objectCountSample: Number(probe.KeyCount || 0),
        listProbeMs: Date.now() - startedAt,
        message: 'Wasabi bucket probe succeeded'
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg, provider: 'wasabi-s3-compatible', bucket: portalBucket() });
    }
  });

  r.get('/', async (req, res) => {
    try {
      const scope = resolvePortalScope(req, req.query);
      if (scope.error) {
        return res.status(400).json({ error: 'clientId and jobId query params are required' });
      }
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        const detail = await explainPortalJobAccessDenial(aclPool, req.user, clientId, jobId);
        return res.status(403).json(detail);
      }
      const prefix = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      const jobHasPathGrants = await portalOrCompanyJobHasPathGrants(aclPool, req.user, clientId, jobId);
      const permEditorList =
        readPermissionsEditorQuery(req) && userCanManagePortalExtras(req.user);
      let userGrants = null;
      if (jobHasPathGrants && !permEditorList && !userIsPortalAdmin(req.user)) {
        const loaded = await loadCombinedUserPathGrants(aclPool, clientId, jobId, req.user);
        if (!bypassPathGrantsForLenientPortalClient(req.user, loaded)) {
          if (loaded.length) {
            userGrants = loaded;
          } else {
            userGrants = loaded;
          }
        }
      }
      const out = [];
      const maxListFlat =
        permEditorList ? PORTAL_TREE_MAX_OBJECTS : Math.min(PORTAL_TREE_MAX_OBJECTS, PORTAL_TREE_MAX_OBJECTS_ROOT);
      const { keys: keysFlat, truncated: truncatedFlat } = await listAllKeysCapped(portalS3(), portalBucket(), prefix, maxListFlat);
      if (truncatedFlat) {
        return res.status(413).json({
          error: 'File catalog exceeds the configured maximum object count for this request',
          code: 'PORTAL_FILE_LIST_TOO_LARGE',
          maxObjects: maxListFlat,
          hint:
            'Use GET /api/files/tree?pathPrefix=… for a subtree, raise PORTAL_TREE_MAX_OBJECTS_ROOT, or use the permissions editor scope when listing the full job.'
        });
      }
      for (const obj of keysFlat) {
        const rel = obj.Key.slice(prefix.length);
        if (!rel || isFolderMarkerKey(rel)) continue;
        if (isTenantPortalClientId(clientId) && !permEditorList && isHiddenPortalTreeRelPath(rel)) continue;
        if (!userIsPortalAdmin(req.user) && isDailyReportProblemsRelPath(rel)) continue;
        if (userGrants) {
          const best = bestPathGrantForRelPath(userGrants, rel);
          if (!best || normalizeGrantAccessMode(best.access_mode) === 'off') continue;
        }
        out.push({
          id: keyToId(obj.Key),
          key: obj.Key,
          name: path.basename(obj.Key),
          size: obj.Size ?? 0,
          lastModified: obj.LastModified ? obj.LastModified.toISOString() : null
        });
      }
      return res.json({ files: out });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(400).json({ error: msg });
    }
  });

  r.get('/tree', async (req, res) => {
    try {
      const scope = resolvePortalScope(req, req.query);
      if (scope.error) {
        return res.status(400).json({ error: 'clientId and jobId query params are required' });
      }
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        const detail = await explainPortalJobAccessDenial(aclPool, req.user, clientId, jobId);
        return res.status(403).json(detail);
      }
      const prefix = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      let listPrefix = prefix;
      const subtreeRaw = String(req.query.pathPrefix ?? req.query.prefix ?? '').trim();
      let subtreeRel = '';
      if (subtreeRaw) {
        let rel;
        try {
          rel = normalizeRelPath(subtreeRaw);
        } catch (err) {
          const m = err instanceof Error ? err.message : String(err);
          return res.status(400).json({ error: m });
        }
        subtreeRel = rel;
        if (rel) listPrefix = `${prefix}${rel}/`;
      }
      const permEditorTreeEarly =
        readPermissionsEditorQuery(req) && userCanManagePortalExtras(req.user);
      if (subtreeRel && !permEditorTreeEarly && !userIsPortalAdmin(req.user)) {
        const jobHasGrants = await portalOrCompanyJobHasPathGrants(aclPool, req.user, clientId, jobId);
        if (jobHasGrants) {
          const prefixGrants = await loadCombinedUserPathGrants(aclPool, clientId, jobId, req.user);
          if (
            prefixGrants.length &&
            !bypassPathGrantsForLenientPortalClient(req.user, prefixGrants) &&
            !listPrefixAllowedByGrants(subtreeRel, prefixGrants)
          ) {
            return res.json({ folders: [], files: [], truncated: false });
          }
        }
      }
      const hasPathScope = Boolean(subtreeRaw);
      const shallowRaw = String(req.query.shallow ?? '').trim().toLowerCase();
      const shallow =
        shallowRaw === '1' || shallowRaw === 'true' || shallowRaw === 'yes' || shallowRaw === 'on';
      const permEditorTree =
        readPermissionsEditorQuery(req) && userCanManagePortalExtras(req.user);
      const freshRaw = String(req.query.fresh ?? '').trim().toLowerCase();
      const freshList =
        freshRaw === '1' || freshRaw === 'true' || freshRaw === 'yes' || freshRaw === 'on';
      const limitRaw = Number(req.query.limit);
      const shallowLimit =
        shallow && !permEditorTree && Number.isFinite(limitRaw) && limitRaw > 0
          ? Math.max(1, Math.min(1000, Math.floor(limitRaw)))
          : 0;
      const shallowCursor =
        shallow && !permEditorTree ? String(req.query.cursor || '').trim() : '';
      const listStarted = Date.now();
      /** @type {{ folders: unknown[], files: unknown[] }} */
      let tree;
      /** @type {unknown[]} */
      let keys = [];
      let listingTruncated = false;
      let listingCursor = '';
      const listTask = (async () => {
        if (shallow && !permEditorTree) {
          const cacheKey = shallowTreeCacheKey(portalBucket(), listPrefix, shallowLimit, shallowCursor);
          if (!freshList) {
            const cached = readShallowTreeCache(cacheKey);
            if (cached) return cached;
          }
          const listedTree = await listShallowTreeUnderPrefix(
            portalS3(),
            portalBucket(),
            prefix,
            listPrefix,
            { maxItems: shallowLimit, cursor: shallowCursor }
          );
          writeShallowTreeCache(cacheKey, listedTree);
          return cloneShallowListing(listedTree);
        }
        const maxList =
          permEditorTree || hasPathScope
            ? PORTAL_TREE_MAX_OBJECTS
            : Math.min(PORTAL_TREE_MAX_OBJECTS, PORTAL_TREE_MAX_OBJECTS_ROOT);
        const listed = await listAllKeysCapped(portalS3(), portalBucket(), listPrefix, maxList);
        if (listed.truncated) {
          const err = new Error('File catalog for this folder exceeds the configured maximum object count');
          err.code = 'TREE_LISTING_TOO_LARGE';
          err.maxList = maxList;
          throw err;
        }
        return {
          tree: buildTreeFromKeys(prefix, listed.keys),
          keys: listed.keys,
          truncated: false,
          cursor: ''
        };
      })();
      let jobHasPathGrantsTree = false;
      try {
        const [listedResult, hasGrants] = await Promise.all([
          listTask,
          portalOrCompanyJobHasPathGrants(aclPool, req.user, clientId, jobId)
        ]);
        jobHasPathGrantsTree = hasGrants;
        if (listedResult.tree) {
          tree = listedResult.tree;
          keys = listedResult.keys;
          listingTruncated = false;
          listingCursor = '';
        } else {
          tree = listedResult;
          keys = Array.isArray(listedResult.files) ? listedResult.files : [];
          listingTruncated = listedResult.truncated === true;
          listingCursor = typeof listedResult.cursor === 'string' ? listedResult.cursor : '';
        }
      } catch (listErr) {
        if (listErr && listErr.code === 'TREE_LISTING_TOO_LARGE') {
          const maxList = listErr.maxList;
          return res.status(413).json({
            error: 'File catalog for this folder exceeds the configured maximum object count',
            code: 'TREE_LISTING_TOO_LARGE',
            maxObjects: maxList,
            pathPrefix: hasPathScope ? String(subtreeRaw || '') : '',
            hint: hasPathScope
              ? `Raise PORTAL_TREE_MAX_OBJECTS (scoped cap is ${maxList}), split the folder in storage, or narrow pathPrefix.`
              : 'Add ?pathPrefix=<portal-relative-folder> to list one subtree (Horizon File Explorer sends this when you open a folder), or raise PORTAL_TREE_MAX_OBJECTS_ROOT / PORTAL_TREE_MAX_OBJECTS.'
          });
        }
        throw listErr;
      }
      const listMs = Date.now() - listStarted;
      const treePortalMode = readPortalMode(req, req.query);
      const isDataAutoSyncTreeList = treePortalMode === DATA_AUTO_SYNC_MODE;
      /** @type {Array<{ path_prefix: string, recursive: boolean, access_mode: string }>} */
      let treeUserGrants = [];
      if (jobHasPathGrantsTree && !permEditorTree && !userIsPortalAdmin(req.user)) {
        treeUserGrants = await loadCombinedUserPathGrants(aclPool, clientId, jobId, req.user);
        if (!bypassPathGrantsForLenientPortalClient(req.user, treeUserGrants)) {
          if (treeUserGrants.length) {
            const unfilteredTree = tree;
            tree = filterTreeByPathGrants(tree, treeUserGrants, true);
            // Also keep Shared Base for DAS-capable users (Option 2).
            if (
              isDataAutoSyncTreeList &&
              (userCanDataAutoSync(req.user) || userHasPortalFilesOrAutosyncMaster(req.user))
            ) {
              const sharedOnly = filterTreeToDasVisiblePrefixes(unfilteredTree, '');
              tree = mergeTreeUnion(tree, sharedOnly);
            }
          } else if (isDataAutoSyncTreeList) {
            const userRoot = dataAutosyncPortalUserFolderPrefix(req.user);
            tree = filterTreeToDasVisiblePrefixes(tree, userRoot);
          } else {
            tree = filterTreeByPathGrants(tree, treeUserGrants, true);
          }
        }
      } else if (
        isDataAutoSyncTreeList &&
        !permEditorTree &&
        !userIsPortalAdmin(req.user) &&
        req.user?.autosyncMasterGranted !== true
      ) {
        // No path-grant rows: still limit DAS explorers to Shared Base + legacy user folder.
        const userRoot = dataAutosyncPortalUserFolderPrefix(req.user);
        tree = filterTreeToDasVisiblePrefixes(tree, userRoot);
      }
      const forceHashes = String(req.query.includeHashes ?? '').trim() === '1';
      // Shallow folder browsing does not need full-job SHA merge (2 PG queries) — skip unless asked.
      const skipHashMerge =
        (shallow && !forceHashes && !permEditorTree) ||
        (!forceHashes && PORTAL_TREE_MERGE_HASH_MAX_FILES > 0 && keys.length > PORTAL_TREE_MERGE_HASH_MAX_FILES);
      if (!skipHashMerge) {
        await mergeCompletedUploadSha256IntoTree(clientId, jobId, tree);
      }
      await mergeFileAuditIntoTree(clientId, jobId, tree);
      if (!permEditorTree) {
        tree = filterHiddenPortalTreeForTenantClient(tree, clientId);
      }
      if (!userIsPortalAdmin(req.user)) {
        tree = omitDailyReportProblemsTree(tree);
      }
      res.set('Cache-Control', 'private, max-age=20, stale-while-revalidate=40');
      res.set('Server-Timing', `list;dur=${listMs}`);
      for (const file of Array.isArray(tree?.files) ? tree.files : []) {
        if (!isWincanProblemsPath(file?.path)) continue;
        scheduleWincanProblemIndex({
          key: file.key || (file.id ? idToKey(file.id) : ''),
          path: file.path,
          user: req.user,
          req,
          files: tree.files
        });
      }
      return res.json({
        folders: Array.isArray(tree?.folders) ? tree.folders : [],
        files: Array.isArray(tree?.files) ? tree.files : [],
        truncated: listingTruncated,
        ...(listingTruncated && listingCursor ? { cursor: listingCursor } : {})
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(400).json({ error: msg });
    }
  });

  r.get('/inspection-bindings', async (req, res) => {
    try {
      const scope = resolvePortalScope(req, req.query);
      if (scope.error) return res.status(400).json({ error: scope.error });
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const treePortalMode = readPortalMode(req, req.query);
      const pathGate = await createPortalPathVisibilityChecker(aclPool, req, clientId, jobId, treePortalMode);
      const rows = await listPortalInspectionBindings(uploadMetaPool, clientId, jobId);
      const primary = {};
      const override = {};
      const meta = {};
      const adminBindings = userIsPortalAdmin(req.user);
      for (const row of rows) {
        const folderPath = String(row.folder_path || '').trim();
        // Admins see all job bindings (billable Customer packages). Others: folder or any ancestor.
        if (folderPath && !adminBindings) {
          let visible = pathGate.check(folderPath);
          if (!visible) {
            let p = folderPath;
            while (p && !visible) {
              const i = p.lastIndexOf('/');
              p = i === -1 ? '' : p.slice(0, i);
              if (p && pathGate.check(p)) visible = true;
            }
          }
          if (!visible) continue;
        }
        const type = normalizeInspectionBindingType(row.binding_type);
        const db3FileId = String(row.db3_file_id || '').trim();
        if (!type || !db3FileId) continue;
        if (type === 'primary') primary[folderPath] = db3FileId;
        else if (type === 'override') override[folderPath] = db3FileId;
        else if (type === 'meta') meta[folderPath] = db3FileId;
      }
      return res.json({ primary, override, meta });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.put('/inspection-bindings', express.json({ limit: '64kb' }), async (req, res) => {
    try {
      if (!userCanPortalCapability(req.user, 'edit')) {
        return res.status(403).json({ error: 'Portal edit is not enabled for this account' });
      }
      const body = req.body || {};
      const scope = resolvePortalScope(req, body);
      if (scope.error) return res.status(400).json({ error: scope.error });
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const bindingType = normalizeInspectionBindingType(body.bindingType || body.type || '');
      if (!bindingType) {
        return res.status(400).json({ error: 'bindingType must be primary, override, or meta' });
      }
      let folderPath = '';
      try {
        folderPath = normalizeInspectionBindingFolderPath(body.folderPath || body.path || '');
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return res.status(400).json({ error: msg });
      }
      const db3FileIdRaw = body.db3FileId ?? body.value ?? null;
      const db3FileId = db3FileIdRaw == null ? '' : String(db3FileIdRaw).trim();
      /** Folder binding is always stored under the requested destination job (e.g. Customer package). */
      const bindingClientId = String(clientId);
      const bindingJobId = String(jobId);
      /** @type {{ clientId: string, jobId: string } | null} */
      let db3StorageScope = null;
      if (db3FileId) {
        const key = idToKey(db3FileId);
        if (!isPortalClientsObjectKey(key)) return res.status(400).json({ error: 'Invalid db3FileId' });
        try {
          assertKeyWithinTenantRoot(key, storageRoot(req));
        } catch {
          return res.status(403).json({ error: 'Forbidden' });
        }
        const scopeResolved = await resolveDb3FileScopeForBinding(
          uploadMetaPool,
          req.user,
          clientId,
          jobId,
          key,
          storageRoot(req)
        );
        if (!scopeResolved.ok) {
          return res.status(400).json({ error: scopeResolved.error });
        }
        db3StorageScope = { clientId: scopeResolved.clientId, jobId: scopeResolved.jobId };
      }
      if (folderPath) {
        const treePortalMode = readPortalMode(req, body);
        const visible = await assertRelPathMatchesPortalTreeVisibility(
          aclPool,
          req,
          bindingClientId,
          bindingJobId,
          treePortalMode,
          folderPath
        );
        if (!visible) return res.status(403).json({ error: 'Forbidden' });
        const canEditPath = await assertPortalPathRel(
          aclPool,
          req.user,
          bindingClientId,
          bindingJobId,
          folderPath,
          'full'
        );
        if (!canEditPath) return res.status(403).json({ error: 'Forbidden' });
      }
      if (db3FileId) {
        const key = idToKey(db3FileId);
        const storageClientId = db3StorageScope?.clientId || bindingClientId;
        const storageJobId = db3StorageScope?.jobId || bindingJobId;
        const pref = jobPrefix(String(storageClientId), String(storageJobId), storageRoot(req));
        const relPath = key.slice(pref.length);
        if (!/\.db3$/i.test(path.basename(relPath))) {
          return res.status(400).json({ error: 'db3FileId must reference a .db3 file' });
        }
        const crossJobDb3Link =
          String(storageClientId) === String(bindingClientId) &&
          String(storageJobId) !== String(bindingJobId);
        // Cross-job billable link: admin already passed resolveDb3FileScopeForBinding; do not
        // require view on the Employee DB3 path (Customer users never have that grant).
        const canViewDb3 = crossJobDb3Link
          ? userIsPortalAdmin(req.user) ||
            (await assertPortalPathRel(aclPool, req.user, bindingClientId, bindingJobId, folderPath || '', 'view'))
          : await assertPortalPathRel(aclPool, req.user, storageClientId, storageJobId, relPath, 'view');
        if (!canViewDb3) return res.status(403).json({ error: 'Forbidden' });
        try {
          await portalS3().send(new HeadObjectCommand({ Bucket: portalBucket(), Key: key }));
        } catch (he) {
          const hn = he && typeof he === 'object' && 'name' in he ? he.name : '';
          if (hn === 'NotFound' || hn === 'NoSuchKey' || he?.$metadata?.httpStatusCode === 404) {
            return res.status(404).json({ error: 'DB3 file not found' });
          }
          throw he;
        }
        // Persist under the package/destination job so Customer pipe chart loads the link.
        // db3FileId may still point at an Employee-folder object (link, not a second copy).
        await savePortalInspectionBinding(
          uploadMetaPool,
          bindingClientId,
          bindingJobId,
          folderPath,
          bindingType,
          db3FileId,
          req.user?.username || ''
        );
        return res.json({
          success: true,
          folderPath,
          bindingType,
          db3FileId: db3FileId || null,
          clientId: bindingClientId,
          jobId: bindingJobId
        });
      }
      await savePortalInspectionBinding(
        uploadMetaPool,
        clientId,
        jobId,
        folderPath,
        bindingType,
        db3FileId || null,
        req.user?.username || ''
      );
      return res.json({
        success: true,
        folderPath,
        bindingType,
        db3FileId: db3FileId || null,
        clientId,
        jobId
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  /**
   * Lightweight existence + size check for Data Auto Sync / desktop (avoids downloading the full `/tree` JSON).
   * Body: `{ clientId, jobId, portalMode?: "dataautosync", items: [{ path, size }] }` — path is portal-relative
   * (same as tree `path`). Uses S3 HeadObject per item; batch size capped by PORTAL_CHECK_PATHS_MAX (default 800),
   * parallel heads by PORTAL_CHECK_PATHS_HEAD_CONCURRENCY (default 16). Tune via env on Render if needed.
   */
  r.post('/check-paths', express.json({ limit: '4mb' }), async (req, res) => {
    try {
      const body = req.body || {};
      const scope = resolvePortalScope(req, body);
      if (scope.error) return res.status(400).json({ error: scope.error });
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const treePortalMode = readPortalMode(req, body);
      const rawItems = Array.isArray(body.items) ? body.items : [];
      const max = PORTAL_CHECK_PATHS_MAX;
      if (rawItems.length > max) {
        return res.status(400).json({ error: `At most ${max} paths per request.` });
      }
      const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      const pathGate = await createPortalPathVisibilityChecker(aclPool, req, clientId, jobId, treePortalMode);
      /** @type {{ pathRel: string, key: string, expected: number }[]} */
      const work = [];
      for (const raw of rawItems) {
        let pathRel;
        try {
          pathRel = normalizeRelPath(raw?.path ?? raw?.remotePath ?? '');
        } catch (err) {
          const m = err instanceof Error ? err.message : String(err);
          return res.status(400).json({ error: m });
        }
        if (!pathRel) continue;
        if (!userIsPortalAdmin(req.user) && isDailyReportProblemsRelPath(pathRel)) {
          work.push({ pathRel, key: '', expected: NaN, hiddenProblem: true });
          continue;
        }
        if (!pathGate.check(pathRel)) {
          return res.status(403).json({ error: 'Forbidden' });
        }
        const key = pref + pathRel;
        const expected = raw?.size != null ? Number(raw.size) : NaN;
        work.push({ pathRel, key, expected });
      }

      const headObjectMeta = async (key) => {
        const head = await withWasabiSlot(() =>
          portalS3().send(new HeadObjectCommand({ Bucket: portalBucket(), Key: key }))
        );
        const cl = Number(head.ContentLength ?? 0);
        const lm = head.LastModified ? new Date(head.LastModified).getTime() : null;
        const lastModified =
          head.LastModified instanceof Date
            ? head.LastModified.toISOString()
            : head.LastModified
              ? new Date(head.LastModified).toISOString()
              : null;
        return { cl, lm, lastModified };
      };

      const headOne = async (w) => {
        if (w.hiddenProblem) {
          return {
            kind: 'missing',
            pathRel: w.pathRel,
            expectedSize: Number.isFinite(w.expected) ? w.expected : null
          };
        }
        const finish = (meta) => {
          if (Number.isFinite(w.expected) && w.expected >= 0 && meta.cl !== w.expected) {
            return {
              kind: 'mismatch',
              pathRel: w.pathRel,
              expectedSize: w.expected,
              actualSize: meta.cl,
              lastModifiedMs: Number.isFinite(meta.lm) ? meta.lm : null,
              lastModified: meta.lastModified
            };
          }
          return {
            kind: 'present',
            pathRel: w.pathRel,
            size: meta.cl,
            lastModifiedMs: Number.isFinite(meta.lm) ? meta.lm : null,
            lastModified: meta.lastModified
          };
        };
        try {
          return finish(await headObjectMeta(w.key));
        } catch (e) {
          const code = e?.$metadata?.httpStatusCode;
          const name = String(e?.name || '');
          const is404 = code === 404 || name === 'NotFound' || String(e?.Code || '') === '404';
          if (!is404) throw e;
          const flatRel = legacyFlatWinCanDb3RelPath(w.pathRel);
          if (flatRel && flatRel !== w.pathRel) {
            try {
              if (!pathGate.check(flatRel)) {
                return {
                  kind: 'missing',
                  pathRel: w.pathRel,
                  expectedSize: Number.isFinite(w.expected) ? w.expected : null
                };
              }
              return finish(await headObjectMeta(pref + flatRel));
            } catch (e2) {
              const code2 = e2?.$metadata?.httpStatusCode;
              const name2 = String(e2?.name || '');
              if (code2 === 404 || name2 === 'NotFound' || String(e2?.Code || '') === '404') {
                return {
                  kind: 'missing',
                  pathRel: w.pathRel,
                  expectedSize: Number.isFinite(w.expected) ? w.expected : null
                };
              }
              throw e2;
            }
          }
          return {
            kind: 'missing',
            pathRel: w.pathRel,
            expectedSize: Number.isFinite(w.expected) ? w.expected : null
          };
        }
      };

      const rowResults = await mapWithConcurrency(work, PORTAL_CHECK_PATHS_HEAD_CONCURRENCY, headOne);
      const present = [];
      const missing = [];
      const sizeMismatch = [];
      for (const r of rowResults) {
        if (r.kind === 'present') {
          present.push({
            path: r.pathRel,
            size: r.size,
            lastModifiedMs: r.lastModifiedMs ?? null,
            lastModified: r.lastModified ?? null
          });
        } else if (r.kind === 'missing') {
          missing.push({ path: r.pathRel, expectedSize: r.expectedSize });
        } else {
          sizeMismatch.push({
            path: r.pathRel,
            expectedSize: r.expectedSize,
            actualSize: r.actualSize,
            lastModifiedMs: r.lastModifiedMs ?? null,
            lastModified: r.lastModified ?? null
          });
        }
      }
      return res.json({ success: true, present, missing, sizeMismatch });
    } catch (e) {
      if (e instanceof WasabiBusyError || e?.code === 'WASABI_BUSY') {
        res.set('Retry-After', String(e.retryAfterSec || 2));
        return res.status(503).json({ error: e.message || 'Storage is busy. Retry shortly.' });
      }
      const msg = e instanceof Error ? e.message : String(e);
      const transient =
        /timeout|ETIMEDOUT|ECONNRESET|EAI_AGAIN|ENOTFOUND|Throttl|SlowDown|Service Unavailable|TooManyRequests/i.test(
          msg
        );
      if (transient) {
        res.set('Retry-After', '2');
        return res.status(503).json({ error: msg });
      }
      return res.status(500).json({ error: msg });
    }
  });

  /**
   * AutoSync Shared Base resolver (Option 2).
   * Body: `{ clientId, jobId, portalMode?: "dataautosync", projectFolder: "Creekview 24B" }`
   * Returns `{ basePrefix }` —
   *   - `Jobs/{project}` when Shared Base already has objects or nothing matches
   *   - `{user}/{project}` when only a legacy user-prefixed folder exists (continuity)
   */
  r.post('/resolve-autosync-base', express.json({ limit: '32kb' }), async (req, res) => {
    try {
      const body = req.body || {};
      const scope = resolvePortalScope(req, body);
      if (scope.error) return res.status(400).json({ error: scope.error });
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      let projectFolder;
      try {
        projectFolder = normalizeRelPath(body.projectFolder || body.project || body.folder || '');
      } catch (err) {
        const m = err instanceof Error ? err.message : String(err);
        return res.status(400).json({ error: m });
      }
      if (!projectFolder || projectFolder.includes('/')) {
        return res.status(400).json({ error: 'projectFolder must be a single top-level folder name' });
      }
      const sharedBase = normalizeRelPath(DATA_AUTO_SYNC_SHARED_BASE);
      const sharedPrefix = `${sharedBase}/${projectFolder}`;
      const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      const treePortalMode = readPortalMode(req, body);
      const pathGate = await createPortalPathVisibilityChecker(aclPool, req, clientId, jobId, treePortalMode);

      const hasAnyUnder = async (relPrefix) => {
        const listP = `${pref}${relPrefix}/`;
        try {
          const resp = await portalS3().send(
            new ListObjectsV2Command({
              Bucket: portalBucket(),
              Prefix: listP,
              MaxKeys: 1
            })
          );
          return Array.isArray(resp.Contents) && resp.Contents.length > 0;
        } catch {
          return false;
        }
      };

      if (await hasAnyUnder(sharedPrefix)) {
        if (!pathGate.check(sharedPrefix) && !pathGate.check(sharedBase)) {
          return res.status(403).json({ error: 'Forbidden' });
        }
        return res.json({
          success: true,
          basePrefix: sharedPrefix,
          source: 'shared'
        });
      }

      // Legacy continuity: any top-level `{Someone}/{projectFolder}`
      const legacyCandidates = [];
      try {
        let pageToken;
        do {
          const resp = await portalS3().send(
            new ListObjectsV2Command({
              Bucket: portalBucket(),
              Prefix: pref,
              Delimiter: '/',
              ContinuationToken: pageToken
            })
          );
          for (const cp of resp.CommonPrefixes || []) {
            const full = String(cp.Prefix || '');
            if (!full.startsWith(pref)) continue;
            const top = full.slice(pref.length).replace(/\/+$/, '');
            if (!top || top === sharedBase) continue;
            if (await hasAnyUnder(`${top}/${projectFolder}`)) {
              legacyCandidates.push(`${top}/${projectFolder}`);
            }
          }
          pageToken = resp.IsTruncated ? resp.NextContinuationToken : undefined;
        } while (pageToken);
      } catch (e) {
        console.warn('[portal-files] resolve-autosync-base legacy scan:', e?.message || e);
      }

      legacyCandidates.sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));
      for (const cand of legacyCandidates) {
        if (pathGate.check(cand)) {
          return res.json({
            success: true,
            basePrefix: cand,
            source: 'legacy'
          });
        }
      }

      // Prefer Shared Base going forward for brand-new jobs.
      if (!pathGate.check(sharedPrefix) && !pathGate.check(sharedBase)) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      return res.json({
        success: true,
        basePrefix: sharedPrefix,
        source: 'shared-new'
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  /**
   * DB-only: list portal-relative paths registered with the given SHA-256 (global dedupe without loading `/tree`).
   * Body: `{ clientId, jobId, portalMode?: "dataautosync", sha256 }`.
   */
  r.post('/find-hash-paths', express.json({ limit: '32kb' }), async (req, res) => {
    try {
      const body = req.body || {};
      const scope = resolvePortalScope(req, body);
      if (scope.error) return res.status(400).json({ error: scope.error });
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const hash = normalizeSha256Hex(String(body.sha256 ?? body.hash ?? ''));
      if (hash.length !== 64) {
        return res.status(400).json({ error: 'sha256 must be 64 hex characters.' });
      }
      const treePortalMode = readPortalMode(req, body);
      const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      await ensurePortalObjectSha256Schema(uploadMetaPool);
      await ensurePortalResumeSchema(uploadMetaPool);
      const keys = new Set();
      const q1 = await uploadMetaPool.query(
        `SELECT object_key FROM portal_object_sha256
         WHERE client_id = $1 AND job_id = $2 AND lower(sha256) = lower($3)
         LIMIT 80`,
        [String(clientId), String(jobId), hash]
      );
      for (const row of q1.rows || []) {
        const k = String(row.object_key || '');
        if (k.startsWith(pref)) keys.add(k.slice(pref.length));
      }
      const q2 = await uploadMetaPool.query(
        `SELECT object_key FROM portal_upload_sessions
         WHERE client_id = $1 AND job_id = $2 AND status = 'completed'
           AND sha256 IS NOT NULL AND lower(btrim(sha256)) = lower($3)
         ORDER BY completed_at DESC NULLS LAST
         LIMIT 80`,
        [String(clientId), String(jobId), hash]
      );
      for (const row of q2.rows || []) {
        const k = String(row.object_key || '');
        if (k.startsWith(pref)) keys.add(k.slice(pref.length));
      }
      const allowed = [];
      for (const rel of keys) {
        if (await assertRelPathMatchesPortalTreeVisibility(aclPool, req, clientId, jobId, treePortalMode, rel)) {
          allowed.push(rel);
        }
      }
      return res.json({ success: true, paths: allowed });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  /**
   * DB-only: resolve many SHA-256 digests in one request (Data Auto Sync — fewer HTTP round-trips than N×
   * {@code POST /find-hash-paths}). Body: `{ clientId, jobId, portalMode?, hashes: string[] }` (max
   * PORTAL_FIND_HASHES_BULK_MAX). Response: `{ success, results: [{ hash, paths: string[] }] }` — only
   * digests that have at least one visible portal-relative path.
   */
  r.post('/find-hashes-paths', express.json({ limit: '512kb' }), async (req, res) => {
    try {
      const body = req.body || {};
      const scope = resolvePortalScope(req, body);
      if (scope.error) return res.status(400).json({ error: scope.error });
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const treePortalMode = readPortalMode(req, body);
      const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      const rawHashes = Array.isArray(body.hashes) ? body.hashes : [];
      const max = PORTAL_FIND_HASHES_BULK_MAX;
      if (rawHashes.length > max) {
        return res.status(400).json({ error: `At most ${max} hashes per request.` });
      }
      const uniq = [];
      const seen = new Set();
      for (const r of rawHashes) {
        const h = normalizeSha256Hex(String(r ?? ''));
        if (h.length !== 64) continue;
        const hl = h.toLowerCase();
        if (seen.has(hl)) continue;
        seen.add(hl);
        uniq.push(hl);
      }
      if (uniq.length === 0) {
        return res.json({ success: true, results: [] });
      }
      await ensurePortalObjectSha256Schema(uploadMetaPool);
      await ensurePortalResumeSchema(uploadMetaPool);

      /** @type {Map<string, Set<string>>} */
      const byHash = new Map();
      for (const hl of uniq) {
        byHash.set(hl, new Set());
      }
      const keyToRel = (fullKey) => {
        const k = String(fullKey || '');
        if (!k.startsWith(pref)) return null;
        return k.slice(pref.length);
      };
      const q1 = await uploadMetaPool.query(
        `SELECT lower(sha256) AS hx, object_key FROM portal_object_sha256
         WHERE client_id = $1 AND job_id = $2 AND lower(sha256) = ANY($3::text[])`,
        [String(clientId), String(jobId), uniq]
      );
      for (const row of q1.rows || []) {
        const hx = String(row.hx || '').toLowerCase();
        const rel = keyToRel(row.object_key);
        if (!rel || !byHash.has(hx)) continue;
        byHash.get(hx).add(rel);
      }
      const q2 = await uploadMetaPool.query(
        `SELECT lower(btrim(sha256)) AS hx, object_key FROM portal_upload_sessions
         WHERE client_id = $1 AND job_id = $2 AND status = 'completed'
           AND sha256 IS NOT NULL AND lower(btrim(sha256)) = ANY($3::text[])`,
        [String(clientId), String(jobId), uniq]
      );
      for (const row of q2.rows || []) {
        const hx = String(row.hx || '').toLowerCase();
        const rel = keyToRel(row.object_key);
        if (!rel || !byHash.has(hx)) continue;
        byHash.get(hx).add(rel);
      }

      const results = [];
      for (const hl of uniq) {
        const rels = byHash.get(hl);
        if (!rels || rels.size === 0) continue;
        const allowed = [];
        for (const rel of rels) {
          if (await assertRelPathMatchesPortalTreeVisibility(aclPool, req, clientId, jobId, treePortalMode, rel)) {
            allowed.push(rel);
          }
        }
        if (allowed.length > 0) {
          results.push({ hash: hl, paths: allowed });
        }
      }
      return res.json({ success: true, results });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.get('/jobs', async (req, res) => {
    try {
      const scope = resolvePortalScope(req, req.query, { requireJob: false });
      if (scope.error) {
        return res.status(400).json({ error: 'clientId query param is required' });
      }
      const clientId = String(scope.clientId || '').trim();
      if (!clientId) {
        return res.status(400).json({ error: 'clientId query param is required' });
      }
      const admin = userIsPortalAdmin(req.user);
      const portalClientOk =
        userHasPortalFilesOrAutosyncMaster(req.user) &&
        Array.isArray(req.user.portalScopes) &&
        req.user.portalScopes.some((s) => String(s?.clientId || '').trim() === clientId);
      const psrClientOk =
        userHasPortalFilesOrAutosyncMaster(req.user) && portalPsrScopesTouchClient(req.user, clientId);
      const legacyClientOk =
        userHasPortalFilesOrAutosyncMaster(req.user) &&
        String(req.user?.portalFilesClientId || '').trim() === clientId;
      if (!admin && !portalClientOk && !psrClientOk && !legacyClientOk) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const probePrefix = jobPrefix(clientId, '__hp_jobs_probe__', storageRoot(req));
      const prefix = probePrefix.replace(/__hp_jobs_probe__\/$/, '');
      const set = await listJobIdsUnderClientJobsPrefix(portalS3(), portalBucket(), prefix);
      const scoped = Array.isArray(req.user?.portalScopes) ? req.user.portalScopes : [];
      for (const s of scoped) {
        if (String(s?.clientId || '').trim() !== clientId) continue;
        const jid = String(s?.jobId || '').trim();
        if (jid) set.add(jid);
      }
      const legacyJob = String(req.user?.portalFilesJobId || '').trim();
      const legacyClient = String(req.user?.portalFilesClientId || '').trim();
      if (legacyJob && legacyClient === clientId) set.add(legacyJob);
      const psrList = Array.isArray(req.user?.psrScopes) ? req.user.psrScopes : [];
      for (const raw of psrList) {
        const e = portalNormalizePsrScopeEntry(raw);
        if (!e || e.client !== portalPsrUpper(clientId)) continue;
        if (e.recordId) set.add(e.recordId);
        if (e.jobsite) set.add(e.jobsite);
      }
      const jobs = [...set]
        .filter((id) => !PORTAL_NON_BROWSABLE_JOB_IDS.has(String(id)))
        .sort((a, b) => {
        const an = Number(a);
        const bn = Number(b);
        if (Number.isFinite(an) && Number.isFinite(bn)) return an - bn;
        return a.localeCompare(b, undefined, { sensitivity: 'base', numeric: true });
      });
      return res.json({ clientId, jobs });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.get('/permissions', async (req, res) => {
    try {
      const scope = resolvePortalScope(req, req.query);
      if (scope.error) {
        return res.status(400).json({ error: 'clientId and jobId query params are required' });
      }
      const { clientId, jobId } = scope;
      if (!userCanManagePortalExtras(req.user)) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const r2 = await aclPool.query(
        `SELECT id, username, path_prefix AS "pathPrefix", recursive, COALESCE(access_mode, 'full') AS "accessMode", created_at AS "createdAt"
         FROM portal_path_grants
         WHERE client_id = $1 AND job_id = $2
         ORDER BY LOWER(username), path_prefix`,
        [String(clientId), String(jobId)]
      );
      return res.json({ grants: r2.rows });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.put('/permissions', express.json({ limit: '512kb' }), async (req, res) => {
    return res.status(410).json({
      success: false,
      code: 'LEGACY_SCOPE_PATHS_DISABLED',
      error: 'Legacy scope path grant mutation is disabled. Use company role/folder grants in Unified Permissions.'
    });
  });

  /**
   * Upsert one path grant row for a specific user/path target.
   * Uses the same `portal_path_grants` schema and access_mode semantics as PUT /permissions.
   * Horizon admins only.
   */
  r.post('/permissions/grant', express.json({ limit: '64kb' }), async (req, res) => {
    return res.status(410).json({
      success: false,
      code: 'LEGACY_SCOPE_PATHS_DISABLED',
      error: 'Legacy scope path grant mutation is disabled. Use company role/folder grants in Unified Permissions.'
    });
  });

  async function loadShareLinkRowForToken(tkn) {
    const q = await aclPool.query(
      `SELECT * FROM portal_share_links
       WHERE token = $1
         AND revoked_at IS NULL
         AND expires_at > NOW()`,
      [String(tkn)]
    );
    return q.rows[0] || null;
  }

  /** @param {{ kind?: unknown, Kind?: unknown } | null | undefined} row */
  function portalShareLinkKind(row) {
    if (!row) return '';
    const raw = row.kind != null ? row.kind : row.Kind;
    return String(raw ?? '')
      .trim()
      .toLowerCase();
  }

  /**
   * @returns {Promise<{ ok: true, Key: string } | { ok: false, status: number, body: Record<string, unknown> }>}
   */
  async function shareViewAuthObjectKey(req, token, idParam) {
    const row = await loadShareLinkRowForToken(token);
    if (!row) return { ok: false, status: 404, body: { error: 'Not found' } };
    const payload = row.payload || {};
    if (shareRowIsPlanPdfVirtual(row)) {
      const storageKey = planShareStorageKeyFromVirtualId(idParam);
      if (!storageKey) return { ok: false, status: 400, body: { error: 'Invalid id' } };
      if (!planShareAllowsVirtualKey(payload, storageKey)) {
        return { ok: false, status: 403, body: { error: 'Not included in this share' } };
      }
      return { ok: true, Key: storageKey };
    }
    const Key = idToKey(idParam);
    if (!isPortalClientsObjectKey(Key)) {
      return { ok: false, status: 400, body: { error: 'Invalid id' } };
    }
    const parsed = parseJobFromObjectKey(Key);
    if (!parsed || parsed.clientId !== String(row.client_id) || parsed.jobId !== String(row.job_id)) {
      return { ok: false, status: 403, body: { error: 'Forbidden' } };
    }
    const jobRoot = await resolveStorageRootForJob(aclPool, row.client_id, row.job_id, req);
    const pref = jobPrefix(String(row.client_id), String(row.job_id), jobRoot);
    const rel = Key.slice(pref.length);
    if (!sharePayloadAllowsFile(rel, keyToId(Key), payload)) {
      return { ok: false, status: 403, body: { error: 'Not included in this share' } };
    }
    return { ok: true, Key };
  }

  /** Authenticated share tree; token payload remains the explicit access boundary. */
  r.get('/share-view/:token/tree', async (req, res) => {
    try {
      // #region agent log
      emitDebugLog({
        sessionId: 'bf0e49',
        runId: 'share-tree-runtime',
        hypothesisId: 'H1',
        location: 'portal-files.routes.js:/share-view/:token/tree:entry',
        message: 'Entered authenticated share tree route',
        data: {
          tokenLen: String(req.params?.token || '').length,
          fnType: typeof shareRowIsPlanPdfVirtual
        },
        timestamp: Date.now()
      });
      // #endregion
      const row = await loadShareLinkRowForToken(req.params.token);
      if (!row) return res.status(404).json({ error: 'Not found' });
      const payload = row.payload || {};
      if (shareRowIsPlanPdfVirtual(row)) {
        const virtualTree = planShareVirtualTree(payload);
        return res.json({
          ...virtualTree,
          shareMeta: payload && typeof payload === 'object' ? payload.shareMeta || null : null
        });
      }
      const jobRoot = await resolveStorageRootForJob(aclPool, row.client_id, row.job_id, req);
      const prefix = jobPrefix(String(row.client_id), String(row.job_id), jobRoot);
      let listPrefix = prefix;
      const subtreeRaw = String(req.query.pathPrefix ?? req.query.prefix ?? '').trim();
      if (subtreeRaw) {
        let rel;
        try {
          rel = normalizeRelPath(subtreeRaw);
        } catch (err) {
          const m = err instanceof Error ? err.message : String(err);
          return res.status(400).json({ error: m });
        }
        if (rel) listPrefix = `${prefix}${rel}/`;
      }
      const keys = await listAllKeys(portalS3(), portalBucket(), listPrefix);
      const full = buildTreeFromKeys(prefix, keys);
      let filtered = filterTreeForSharePayload(full, payload);
      filtered = filterHiddenPortalTreeForTenantClient(filtered, String(row.client_id));
      filtered = omitDailyReportProblemsTree(filtered);
      await mergeCompletedUploadSha256IntoTree(String(row.client_id), String(row.job_id), filtered);
      return res.json({
        ...filtered,
        shareMeta: payload && typeof payload === 'object' ? payload.shareMeta || null : null
      });
    } catch (e) {
      // #region agent log
      emitDebugLog({
        sessionId: 'bf0e49',
        runId: 'share-tree-runtime',
        hypothesisId: 'H2',
        location: 'portal-files.routes.js:/share-view/:token/tree:catch',
        message: 'Authenticated share tree failed',
        data: {
          name: e && typeof e === 'object' && 'name' in e ? e.name : '',
          message: e instanceof Error ? e.message : String(e)
        },
        timestamp: Date.now()
      });
      // #endregion
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  /** Sign-in share: download one file (Bearer or ?access_token= for video tags). */
  r.get('/share-view/:token/download/:id', async (req, res) => {
    try {
      if (!portalProxyDownloadAllowedOrJson(res)) return;
      const auth = await shareViewAuthObjectKey(req, req.params.token, req.params.id);
      if (!auth.ok) return res.status(auth.status).json(auth.body);
      return await sendPortalS3ObjectWithRanges(req, res, auth.Key, 'share');
    } catch (e) {
      const name = e && typeof e === 'object' && 'name' in e ? e.name : '';
      if (name === 'NoSuchKey' || (e instanceof Error && e.message && e.message.includes('NoSuchKey'))) {
        return res.status(404).json({ error: 'Not found' });
      }
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.head('/share-view/:token/download/:id', async (req, res) => {
    try {
      if (!portalProxyDownloadAllowedOrJson(res)) return;
      const auth = await shareViewAuthObjectKey(req, req.params.token, req.params.id);
      if (!auth.ok) return res.status(auth.status).json(auth.body);
      return await sendPortalS3ObjectWithRanges(req, res, auth.Key, 'share');
    } catch (e) {
      const name = e && typeof e === 'object' && 'name' in e ? e.name : '';
      if (name === 'NoSuchKey' || (e instanceof Error && e.message && e.message.includes('NoSuchKey'))) {
        return res.status(404).json({ error: 'Not found' });
      }
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  /** Sign-in share: presigned Wasabi GET so bytes do not proxy through Render. */
  r.get('/share-view/:token/presign/:id', async (req, res) => {
    try {
      if (PORTAL_PRESIGN_DISABLED) {
        return res.status(404).json({ error: 'Presigned playback disabled' });
      }
      const auth = await shareViewAuthObjectKey(req, req.params.token, req.params.id);
      if (!auth.ok) return res.status(auth.status).json(auth.body);
      try {
        await portalS3().send(new HeadObjectCommand({ Bucket: portalBucket(), Key: auth.Key }));
      } catch (he) {
        const hn = he && typeof he === 'object' && 'name' in he ? he.name : '';
        if (hn === 'NotFound' || hn === 'NoSuchKey' || he?.$metadata?.httpStatusCode === 404) {
          return res.status(404).json({ error: 'Not found' });
        }
        throw he;
      }
      const url = await presignPortalGetUrl(portalS3(), portalBucket(), auth.Key, PORTAL_PRESIGN_TTL_SECONDS);
      return res.json({ url, expiresIn: PORTAL_PRESIGN_TTL_SECONDS });
    } catch (e) {
      const name = e && typeof e === 'object' && 'name' in e ? e.name : '';
      if (name === 'NoSuchKey' || (e instanceof Error && e.message && e.message.includes('NoSuchKey'))) {
        return res.status(404).json({ error: 'Not found' });
      }
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.post('/folders', express.json(), async (req, res) => {
    try {
      const body = req.body || {};
      const scope = resolvePortalScope(req, body);
      const { parentPath, name } = body;
      if (scope.error || !name) {
        return res.status(400).json({ error: 'clientId, jobId, and name are required' });
      }
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const rel = joinRel(parentPath || '', name);
      const parentRel = parentRelPath(rel);
      if (!(await assertPortalPathRel(aclPool, req.user, clientId, jobId, parentRel, 'edit'))) {
        return res.status(403).json({ error: 'Forbidden for this path' });
      }
      const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      const markerKey = rel ? `${pref}${rel}/${FOLDER_MARKER}` : `${pref}${FOLDER_MARKER}`;

      const probeP = `${pref}${rel}`;
      const under = await listAllKeys(portalS3(), portalBucket(), `${probeP}/`);
      if (under.length > 0) {
        return res.status(409).json({ error: 'A file or folder already exists at this path' });
      }
      try {
        await portalS3().send(new HeadObjectCommand({ Bucket: portalBucket(), Key: probeP }));
        return res.status(409).json({ error: 'A file or folder already exists at this path' });
      } catch (he) {
        const hn = he && typeof he === 'object' && 'name' in he ? he.name : '';
        if (hn !== 'NotFound' && he?.$metadata?.httpStatusCode !== 404) throw he;
      }

      await portalS3().send(
        new PutObjectCommand({
          Bucket: portalBucket(),
          Key: markerKey,
          Body: Buffer.from('', 'utf8'),
          ContentType: 'application/octet-stream'
        })
      );
      return res.status(201).json({
        path: rel,
        parentPath: parentRelPath(rel),
        name: basenameRel(rel) || name,
        markerKey
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(400).json({ error: msg });
    }
  });

  r.patch('/rename', express.json(), async (req, res) => {
    try {
      const body = req.body || {};
      const scope = resolvePortalScope(req, body);
      const { newName } = body;
      if (scope.error || !newName) {
        return res.status(400).json({ error: 'clientId, jobId, and newName are required' });
      }
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (!userCanPortalCapability(req.user, 'edit')) {
        return res.status(403).json({ error: 'Portal edit is not enabled for this account' });
      }
      const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));

      if (body.fileId) {
        const oldKey = idToKey(String(body.fileId));
        if (!oldKey.startsWith(pref) || isFolderMarkerKey(oldKey.slice(pref.length))) {
          return res.status(400).json({ error: 'Invalid file id' });
        }
        const oldRel = oldKey.slice(pref.length);
        const par = parentRelPath(oldRel);
        const sanitized = sanitizeFilename(newName);
        const newRel = par ? `${par}/${sanitized}` : sanitized;
        const newKey = `${pref}${newRel}`;
        if (oldKey === newKey) {
          return res.json({ id: keyToId(newKey), key: newKey, path: newRel });
        }
        if (!(await assertPortalPathRel(aclPool, req.user, clientId, jobId, oldRel, 'full'))) {
          return res.status(403).json({ error: 'Forbidden' });
        }
        if (!(await assertPortalPathRel(aclPool, req.user, clientId, jobId, newRel, 'full'))) {
          return res.status(403).json({ error: 'Forbidden' });
        }
        try {
          await portalS3().send(new HeadObjectCommand({ Bucket: portalBucket(), Key: newKey }));
          return res.status(409).json({ error: 'Destination already exists' });
        } catch (he) {
          const hn = he && typeof he === 'object' && 'name' in he ? he.name : '';
          if (hn !== 'NotFound' && he?.$metadata?.httpStatusCode !== 404) {
            throw he;
          }
        }
        await portalS3().send(
          new CopyObjectCommand({
            Bucket: portalBucket(),
            Key: newKey,
            CopySource: copySourceHeader(portalBucket(), oldKey),
            MetadataDirective: 'COPY'
          })
        );
        await portalS3().send(new DeleteObjectCommand({ Bucket: portalBucket(), Key: oldKey }));
        await remapPortalPathGrantPrefixes(aclPool, clientId, jobId, oldRel, newRel);
        notePortalObjectEdit(oldKey, newKey, clientId, jobId, req.user, 'renamed');
        return res.json({ id: keyToId(newKey), key: newKey, path: newRel, name: sanitized });
      }

      if (body.path !== undefined) {
        const transferStartedAt = Date.now();
        const oldFolderRel = normalizeRelPath(body.path);
        if (!oldFolderRel) {
          return res.status(400).json({ error: 'Cannot rename the job root folder' });
        }
        const parent = parentRelPath(oldFolderRel);
        const seg = sanitizeFolderSegment(newName);
        const newRel = parent ? `${parent}/${seg}` : seg;
        if (oldFolderRel === newRel) {
          return res.json({ path: newRel });
        }
        if (!(await assertPortalPathRel(aclPool, req.user, clientId, jobId, oldFolderRel, 'full'))) {
          return res.status(403).json({ error: 'Forbidden' });
        }
        if (!(await assertPortalPathRel(aclPool, req.user, clientId, jobId, newRel, 'full'))) {
          return res.status(403).json({ error: 'Forbidden' });
        }

        const oldPrefix = `${pref}${oldFolderRel}/`;
        const listStartedAt = Date.now();
        const keys = await listAllKeys(portalS3(), portalBucket(), oldPrefix);
        if (keys.length === 0) {
          return res.status(404).json({ error: 'Folder not found' });
        }

        const destProbe = await listAllKeys(portalS3(), portalBucket(), `${pref}${newRel}`);
        const destTaken = destProbe.some(
          (o) => o.Key === `${pref}${newRel}` || o.Key.startsWith(`${pref}${newRel}/`)
        );
        if (destTaken) {
          return res.status(409).json({ error: 'Destination path is occupied' });
        }

        const newPrefix = `${pref}${newRel}/`;
        const mapping = keys.map((o) => ({
          from: o.Key,
          to: `${newPrefix}${o.Key.slice(oldPrefix.length)}`
        }));
        const copyStartedAt = Date.now();
        const copyErrors = await runPoolCollectErrors(mapping, PORTAL_FOLDER_COPY_CONCURRENCY, async ({ from, to }) => {
          await portalS3().send(
            new CopyObjectCommand({
              Bucket: portalBucket(),
              Key: to,
              CopySource: copySourceHeader(portalBucket(), from),
              MetadataDirective: 'COPY'
            })
          );
        });
        if (copyErrors.length > 0) {
          const summary = summarizePoolErrors('copy', copyErrors, mapping);
          console.warn('[portal-files] folder rename copy error', {
            clientId: String(clientId),
            jobId: String(jobId),
            oldFolderRel,
            newRel,
            itemCount: mapping.length,
            summary
          });
          return res.status(502).json({ error: summary || 'Folder copy failed' });
        }
        const deleteStartedAt = Date.now();
        const deleteErrors = await runPoolCollectErrors(
          mapping,
          PORTAL_FOLDER_DELETE_CONCURRENCY,
          async ({ from }) => {
            await portalS3().send(new DeleteObjectCommand({ Bucket: portalBucket(), Key: from }));
          }
        );
        if (deleteErrors.length > 0) {
          const summary = summarizePoolErrors('delete', deleteErrors, mapping);
          console.warn('[portal-files] folder rename delete error', {
            clientId: String(clientId),
            jobId: String(jobId),
            oldFolderRel,
            newRel,
            itemCount: mapping.length,
            summary
          });
          return res.status(502).json({ error: summary || 'Folder delete failed after copy' });
        }
        const grantsStartedAt = Date.now();
        await remapPortalPathGrantPrefixes(aclPool, clientId, jobId, oldFolderRel, newRel);
        console.info('[portal-files] folder-rename stats', {
          clientId: String(clientId),
          jobId: String(jobId),
          oldFolderRel,
          newRel,
          itemCount: mapping.length,
          listMs: copyStartedAt - listStartedAt,
          copyMs: deleteStartedAt - copyStartedAt,
          deleteMs: grantsStartedAt - deleteStartedAt,
          grantsMs: Date.now() - grantsStartedAt,
          totalMs: Date.now() - transferStartedAt,
          copyConcurrency: PORTAL_FOLDER_COPY_CONCURRENCY,
          deleteConcurrency: PORTAL_FOLDER_DELETE_CONCURRENCY
        });
        return res.json({ path: newRel, parentPath: parentRelPath(newRel), name: seg });
      }

      return res.status(400).json({ error: 'Provide fileId or path for folder rename' });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.patch('/move', express.json(), async (req, res) => {
    try {
      const body = req.body || {};
      const scope = resolvePortalScope(req, body);
      const { fileId, folderPath, toParentPath, toClientId: toClientIdRaw, toJobId: toJobIdRaw } = body;
      const copyOnly = body.copyOnly === true || body.copyOnly === 'true' || body.copyOnly === 1;
      if (scope.error || toParentPath === undefined) {
        return res.status(400).json({ error: 'clientId, jobId, and toParentPath are required' });
      }
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (!userCanPortalCapability(req.user, 'edit')) {
        return res.status(403).json({ error: 'Portal edit is not enabled for this account' });
      }
      const targetClientId = String(toClientIdRaw || clientId || '').trim();
      const targetJobId = String(toJobIdRaw || jobId || '').trim();
      if (!targetClientId || !targetJobId) {
        return res.status(400).json({ error: 'Destination client/job is required' });
      }
      const crossScope = String(targetClientId) !== String(clientId) || String(targetJobId) !== String(jobId);
      if (crossScope && !userIsPortalAdmin(req.user)) {
        return res.status(403).json({ error: 'Only admins can move across folder roots/jobs' });
      }
      const mode = readPortalMode(req, body);
      const allowClientWideDataAutoSync = mode === DATA_AUTO_SYNC_MODE;
      if (
        !(await assertPortalJobAccess(aclPool, req.user, String(targetClientId), String(targetJobId), {
          allowClientWideDataAutoSync
        }))
      ) {
        return res.status(403).json({ error: 'Forbidden destination scope' });
      }
      const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      const targetPref = jobPrefix(String(targetClientId), String(targetJobId), storageRoot(req));
      const destParent = normalizeRelPath(toParentPath);

      if (fileId) {
        const oldKey = idToKey(String(fileId));
        if (!oldKey.startsWith(pref) || isFolderMarkerKey(oldKey.slice(pref.length))) {
          return res.status(400).json({ error: 'Invalid file id' });
        }
        const oldRel = oldKey.slice(pref.length);
        const name = basenameRel(oldRel);
        const newRel = destParent ? `${destParent}/${name}` : name;
        if (!(await assertPortalPathRel(aclPool, req.user, clientId, jobId, oldRel, 'full'))) {
          return res.status(403).json({ error: 'Forbidden' });
        }
        if (!(await assertPortalPathRel(aclPool, req.user, targetClientId, targetJobId, newRel, 'full'))) {
          return res.status(403).json({ error: 'Forbidden' });
        }
        const newKey = `${targetPref}${newRel}`;
        if (oldKey === newKey) {
          return res.json({ id: keyToId(newKey), key: newKey, path: newRel });
        }
        // copyOnly (billable package / clone): skip HeadObject — one less Wasabi RTT per file.
        // Move still checks so we do not silently overwrite.
        if (!copyOnly) {
          try {
            await portalS3().send(new HeadObjectCommand({ Bucket: portalBucket(), Key: newKey }));
            return res.status(409).json({ error: 'Destination already exists' });
          } catch (he) {
            const hn = he && typeof he === 'object' && 'name' in he ? he.name : '';
            if (hn !== 'NotFound' && he?.$metadata?.httpStatusCode !== 404) throw he;
          }
        }
        await portalS3().send(
          new CopyObjectCommand({
            Bucket: portalBucket(),
            Key: newKey,
            CopySource: copySourceHeader(portalBucket(), oldKey),
            MetadataDirective: 'COPY'
          })
        );
        if (copyOnly || crossScope) {
          await upsertPortalCopyLineage(newKey, oldKey);
        }
        if (!copyOnly) {
          await portalS3().send(new DeleteObjectCommand({ Bucket: portalBucket(), Key: oldKey }));
          if (crossScope) {
            await removePortalPathGrantPrefixes(aclPool, clientId, jobId, oldRel);
          } else {
            await remapPortalPathGrantPrefixes(aclPool, clientId, jobId, oldRel, newRel);
          }
        }
        notePortalObjectEdit(
          oldKey,
          newKey,
          targetClientId,
          targetJobId,
          req.user,
          copyOnly ? 'copied' : 'moved',
          { keepSource: copyOnly }
        );
        return res.json({
          id: keyToId(newKey),
          key: newKey,
          path: newRel,
          name,
          clientId: targetClientId,
          jobId: targetJobId,
          copied: copyOnly
        });
      }

      if (folderPath !== undefined && String(folderPath).trim() !== '') {
        const transferStartedAt = Date.now();
        const oldFolderRel = normalizeRelPath(folderPath);
        if (!oldFolderRel) {
          return res.status(400).json({ error: 'Invalid folder path' });
        }
        const seg = sanitizeFolderSegment(basenameRel(oldFolderRel));
        const newRel = destParent ? `${destParent}/${seg}` : seg;
        if (oldFolderRel === newRel) {
          return res.json({ path: newRel });
        }
        if (!(await assertPortalPathRel(aclPool, req.user, clientId, jobId, oldFolderRel, 'full'))) {
          return res.status(403).json({ error: 'Forbidden' });
        }
        if (!(await assertPortalPathRel(aclPool, req.user, targetClientId, targetJobId, newRel, 'full'))) {
          return res.status(403).json({ error: 'Forbidden' });
        }
        const oldPrefix = `${pref}${oldFolderRel}/`;
        const listStartedAt = Date.now();
        const keys = await listAllKeys(portalS3(), portalBucket(), oldPrefix);
        if (keys.length === 0) {
          return res.status(404).json({ error: 'Folder not found' });
        }
        const destProbe = await listAllKeys(portalS3(), portalBucket(), `${targetPref}${newRel}`);
        const destTaken = destProbe.some(
          (o) => o.Key === `${targetPref}${newRel}` || o.Key.startsWith(`${targetPref}${newRel}/`)
        );
        if (destTaken) {
          return res.status(409).json({ error: 'Destination path is occupied' });
        }
        const newPrefix = `${targetPref}${newRel}/`;
        const mapping = keys.map((o) => ({
          from: o.Key,
          to: `${newPrefix}${o.Key.slice(oldPrefix.length)}`
        }));
        const copyStartedAt = Date.now();
        const copyErrors = await runPoolCollectErrors(mapping, PORTAL_FOLDER_COPY_CONCURRENCY, async ({ from, to }) => {
          await portalS3().send(
            new CopyObjectCommand({
              Bucket: portalBucket(),
              Key: to,
              CopySource: copySourceHeader(portalBucket(), from),
              MetadataDirective: 'COPY'
            })
          );
        });
        if (copyErrors.length > 0) {
          const summary = summarizePoolErrors('copy', copyErrors, mapping);
          console.warn('[portal-files] folder move copy error', {
            clientId: String(clientId),
            jobId: String(jobId),
            targetClientId: String(targetClientId),
            targetJobId: String(targetJobId),
            oldFolderRel,
            newRel,
            itemCount: mapping.length,
            copyOnly,
            summary
          });
          return res.status(502).json({ error: summary || 'Folder copy failed' });
        }
        const deleteStartedAt = Date.now();
        if (!copyOnly) {
          const deleteErrors = await runPoolCollectErrors(
            mapping,
            PORTAL_FOLDER_DELETE_CONCURRENCY,
            async ({ from }) => {
              await portalS3().send(new DeleteObjectCommand({ Bucket: portalBucket(), Key: from }));
            }
          );
          if (deleteErrors.length > 0) {
            const summary = summarizePoolErrors('delete', deleteErrors, mapping);
            console.warn('[portal-files] folder move delete error', {
              clientId: String(clientId),
              jobId: String(jobId),
              targetClientId: String(targetClientId),
              targetJobId: String(targetJobId),
              oldFolderRel,
              newRel,
              itemCount: mapping.length,
              summary
            });
            return res.status(502).json({ error: summary || 'Folder delete failed after copy' });
          }
        }
        const grantsStartedAt = Date.now();
        if (!copyOnly) {
          if (crossScope) {
            await removePortalPathGrantPrefixes(aclPool, clientId, jobId, oldFolderRel);
          } else {
            await remapPortalPathGrantPrefixes(aclPool, clientId, jobId, oldFolderRel, newRel);
          }
        }
        console.info('[portal-files] folder-move stats', {
          clientId: String(clientId),
          jobId: String(jobId),
          targetClientId: String(targetClientId),
          targetJobId: String(targetJobId),
          oldFolderRel,
          newRel,
          crossScope,
          itemCount: mapping.length,
          listMs: copyStartedAt - listStartedAt,
          copyMs: deleteStartedAt - copyStartedAt,
          deleteMs: grantsStartedAt - deleteStartedAt,
          grantsMs: Date.now() - grantsStartedAt,
          totalMs: Date.now() - transferStartedAt,
          copyConcurrency: PORTAL_FOLDER_COPY_CONCURRENCY,
          deleteConcurrency: PORTAL_FOLDER_DELETE_CONCURRENCY
        });
        return res.json({
          path: newRel,
          parentPath: parentRelPath(newRel),
          name: seg,
          clientId: targetClientId,
          jobId: targetJobId
        });
      }

      return res.status(400).json({ error: 'Provide fileId or folderPath' });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.delete('/folders', async (req, res) => {
    try {
      const scope = resolvePortalScope(req, req.query);
      const pathParam = req.query?.path;
      if (scope.error || pathParam === undefined || pathParam === '') {
        return res.status(400).json({ error: 'clientId, jobId, and non-empty path query params are required' });
      }
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (!userCanPortalCapability(req.user, 'delete')) {
        return res.status(403).json({ error: 'Portal delete is not enabled for this account' });
      }
      const folderRel = normalizeRelPath(pathParam);
      if (!folderRel) {
        return res.status(400).json({ error: 'path must name a folder under the job (not the job root)' });
      }
      if (!(await assertPortalPathRel(aclPool, req.user, clientId, jobId, folderRel, 'full'))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      await recordPortalTrashDelete(aclPool, req.user, clientId, jobId, 'folder', folderRel, null, {
        name: path.basename(folderRel) || folderRel
      });
      const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      const prefix = `${pref}${folderRel}/`;
      const keys = await listAllKeys(portalS3(), portalBucket(), prefix);
      const markerKey = `${pref}${folderRel}/${FOLDER_MARKER}`;
      const toDelete = new Set(keys.map((k) => k.Key));
      toDelete.add(markerKey);
      for (const Key of toDelete) {
        try {
          await portalS3().send(new DeleteObjectCommand({ Bucket: portalBucket(), Key }));
        } catch (err) {
          if (err && err.name !== 'NoSuchKey') throw err;
        }
      }
      await removePortalPathGrantPrefixes(aclPool, clientId, jobId, folderRel);
      return res.status(204).send();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  async function assertWritablePresignPath(req, clientId, jobId, objectKey) {
    if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) return false;
    if (!userCanPortalCapability(req.user, 'upload')) return false;
    const k = String(objectKey || '');
    try {
      assertKeyWithinTenantRoot(k, storageRoot(req));
    } catch {
      return false;
    }
    const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
    if (!k.startsWith(pref)) return false;
    const rel = k.slice(pref.length);
    // Crew can store a problem clip here. The folder stays out of non-admin listings.
    if (isDailyReportProblemsRelPath(rel)) return true;
    return assertPortalPathRel(aclPool, req.user, clientId, jobId, rel, 'full');
  }

  function buildPresignedUploadObjectKey(req, clientId, jobId, body) {
    const fileName = String(body?.fileName || '').trim();
    if (!fileName) return { error: { status: 400, body: { error: 'fileName is required' } } };
    const folderPath = normalizeRelPath(body?.folderPath || '');
    const categoryRaw = String(body?.category || '').trim().toLowerCase();
    const root = storageRoot(req);
    if (folderPath) {
      const key = portalUploadKey(clientId, jobId, folderPath, fileName, null, root);
      return { key };
    }
    if (isTenantPortalClientId(clientId)) {
      const key = portalUploadKey(clientId, jobId, '', fileName, null, root);
      return { key };
    }
    if (!categoryRaw || !CATEGORIES.has(categoryRaw)) {
      return {
        error: {
          status: 400,
          body: { error: 'category must be one of videos|db3|pdf|photos when folderPath is empty' }
        }
      };
    }
    const key = portalUploadKey(clientId, jobId, '', fileName, categoryRaw, root);
    return { key };
  }

  function expectedResumablePartBytes(sessionRow, partNumber) {
    const fileSize = Math.floor(Number(sessionRow.file_size || 0));
    const cs = Number(sessionRow.chunk_size || 0);
    if (!fileSize || !cs || partNumber < 1) return 0;
    const start = (partNumber - 1) * cs;
    if (start >= fileSize) return 0;
    return Math.min(cs, fileSize - start);
  }

  /** JSON: { clientId, jobId, folderPath?, category?, fileName, contentType?, fileSize? } → presigned PUT to Wasabi. */
  r.post('/upload/presign', express.json({ limit: '64kb' }), async (req, res) => {
    if (!PORTAL_UPLOAD_PRESIGN_ENABLED) {
      return res.status(404).json({ error: 'Direct upload presign is disabled' });
    }
    try {
      const body = req.body || {};
      const scope = resolvePortalScope(req, body);
      if (scope.error) return res.status(400).json({ error: 'clientId and jobId are required' });
      const { clientId, jobId } = scope;
      const built = buildPresignedUploadObjectKey(req, clientId, jobId, body);
      if (built.error) return res.status(built.error.status).json(built.error.body);
      if (!(await assertWritablePresignPath(req, clientId, jobId, built.key))) {
        return res.status(403).json({ error: 'Forbidden for this path' });
      }
      const rawSize = body.fileSize != null ? Number(body.fileSize) : NaN;
      if (Number.isFinite(rawSize) && rawSize > PORTAL_UPLOAD_PRESIGN_MAX_BYTES) {
        return res.status(400).json({
          error: `File exceeds direct upload limit (${PORTAL_UPLOAD_PRESIGN_MAX_BYTES} bytes); use multipart upload`
        });
      }
      const ct =
        body.contentType != null && String(body.contentType).trim() !== ''
          ? String(body.contentType).trim().slice(0, 256)
          : 'application/octet-stream';
      const url = await getSignedUrl(portalS3(),
        new PutObjectCommand({
          Bucket: portalBucket(),
          Key: built.key,
          ContentType: ct
        }),
        { expiresIn: PORTAL_PRESIGN_TTL_SECONDS }
      );
      const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      const rel = built.key.slice(pref.length);
      // Do not hold the presign response on metadata upsert — under 20 Desktop workers this
      // stampeded Postgres and prolonged worker time while nginx saw premature upstream closes.
      void stampPortalUpload(built.key, clientId, jobId, req.user).catch((metaErr) => {
        console.warn('[portal-files] upload/presign uploadedBy:', metaErr?.message || metaErr);
      });
      return res.json({
        url,
        expiresIn: PORTAL_PRESIGN_TTL_SECONDS,
        headers: { 'Content-Type': ct },
        id: keyToId(built.key),
        key: built.key,
        name: path.basename(built.key),
        path: rel,
        parentPath: parentRelPath(rel)
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      const transient =
        /timeout|ETIMEDOUT|ECONNRESET|EAI_AGAIN|ENOTFOUND|Throttl|SlowDown|Service Unavailable|503|502|TooManyRequests/i.test(
          msg
        );
      console.warn('[portal-files] upload/presign:', msg);
      if (transient) res.set('Retry-After', '2');
      // 503 so Desktop gateway retry/backoff treats Wasabi/signing blips as retryable (not hard 400).
      return res.status(transient ? 503 : 500).json({ error: msg });
    }
  });

  /** JSON: { clientId, jobId, folderPath?, category?, fileName, contentType?, fileSize } — start S3 multipart (no DB). */
  r.post('/upload/multipart/init', express.json({ limit: '64kb' }), async (req, res) => {
    if (!PORTAL_UPLOAD_PRESIGN_ENABLED) {
      return res.status(404).json({ error: 'Direct upload presign is disabled' });
    }
    try {
      const body = req.body || {};
      const scope = resolvePortalScope(req, body);
      if (scope.error) return res.status(400).json({ error: 'clientId and jobId are required' });
      const { clientId, jobId } = scope;
      const fileSize = Number(body.fileSize);
      if (!Number.isFinite(fileSize) || fileSize <= 0) {
        return res.status(400).json({ error: 'fileSize must be a positive number' });
      }
      const built = buildPresignedUploadObjectKey(req, clientId, jobId, body);
      if (built.error) return res.status(built.error.status).json(built.error.body);
      if (!(await assertWritablePresignPath(req, clientId, jobId, built.key))) {
        return res.status(403).json({ error: 'Forbidden for this path' });
      }
      const ct =
        body.contentType != null && String(body.contentType).trim() !== ''
          ? String(body.contentType).trim().slice(0, 256)
          : 'application/octet-stream';
      const { partSize, partCount } = multipartUploadLayoutHorizon(fileSize);
      const created = await withWasabiSlot(() =>
        portalS3().send(
          new CreateMultipartUploadCommand({
            Bucket: portalBucket(),
            Key: built.key,
            ContentType: ct
          })
        )
      );
      const uploadId = created.UploadId;
      if (!uploadId) return res.status(500).json({ error: 'Failed to start multipart upload' });
      const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      const rel = built.key.slice(pref.length);
      void stampPortalUpload(built.key, clientId, jobId, req.user).catch((metaErr) => {
        console.warn('[portal-files] multipart/init uploadedBy:', metaErr?.message || metaErr);
      });
      return res.json({
        uploadId,
        key: built.key,
        partSize,
        partCount,
        fileSize,
        contentType: ct,
        expiresIn: PORTAL_PRESIGN_TTL_SECONDS,
        id: keyToId(built.key),
        name: path.basename(built.key),
        path: rel,
        parentPath: parentRelPath(rel)
      });
    } catch (e) {
      if (e instanceof WasabiBusyError || e?.code === 'WASABI_BUSY') {
        res.set('Retry-After', String(e.retryAfterSec || 2));
        return res.status(503).json({ error: e.message || 'Storage is busy. Retry shortly.' });
      }
      const msg = e instanceof Error ? e.message : String(e);
      const transient =
        /timeout|ETIMEDOUT|ECONNRESET|EAI_AGAIN|ENOTFOUND|Throttl|SlowDown|Service Unavailable|TooManyRequests/i.test(
          msg
        );
      if (transient) {
        res.set('Retry-After', '2');
        return res.status(503).json({ error: msg });
      }
      return res.status(400).json({ error: msg });
    }
  });

  /** JSON: { key, uploadId, partNumbers: number[] } */
  r.post('/upload/multipart/sign-parts', express.json({ limit: '512kb' }), async (req, res) => {
    if (!PORTAL_UPLOAD_PRESIGN_ENABLED) {
      return res.status(404).json({ error: 'Direct upload presign is disabled' });
    }
    try {
      const { key: rawKey, uploadId, partNumbers } = req.body || {};
      const key = String(rawKey || '');
      const uid = String(uploadId || '');
      if (!key || !uid || !Array.isArray(partNumbers) || partNumbers.length === 0) {
        return res.status(400).json({ error: 'key, uploadId, and partNumbers are required' });
      }
      if (partNumbers.length > 2000) {
        return res.status(400).json({ error: 'Too many part numbers in one request (max 2000)' });
      }
      if (!isPortalClientsObjectKey(key)) return res.status(400).json({ error: 'Invalid key' });
      const parsed = parseJobFromObjectKey(key);
      if (!parsed || !(await assertWritablePresignPath(req, parsed.clientId, parsed.jobId, key))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const seen = new Set();
      const nums = [];
      for (const p of partNumbers) {
        const n = Number(p);
        if (!Number.isInteger(n) || n < 1 || n > 10000 || seen.has(n)) continue;
        seen.add(n);
        nums.push(n);
      }
      nums.sort((a, b) => a - b);
      if (nums.length === 0) return res.status(400).json({ error: 'No valid part numbers' });
      const parts = [];
      for (let i = 0; i < nums.length; i += 1) {
        if (i > 0 && i % 32 === 0) {
          await new Promise((resolve) => setImmediate(resolve));
        }
        const pn = nums[i];
        const url = await getSignedUrl(portalS3(),
          new UploadPartCommand({
            Bucket: portalBucket(),
            Key: key,
            UploadId: uid,
            PartNumber: pn
          }),
          { expiresIn: PORTAL_PRESIGN_TTL_SECONDS }
        );
        parts.push({ partNumber: pn, url });
      }
      return res.json({ parts, expiresIn: PORTAL_PRESIGN_TTL_SECONDS });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(400).json({ error: msg });
    }
  });

  /** JSON: { key, uploadId, parts: [{ partNumber, etag }] } */
  r.post('/upload/multipart/complete', express.json({ limit: '8mb' }), async (req, res) => {
    if (!PORTAL_UPLOAD_PRESIGN_ENABLED) {
      return res.status(404).json({ error: 'Direct upload presign is disabled' });
    }
    try {
      const { key: rawKey, uploadId, parts: rawParts } = req.body || {};
      const key = String(rawKey || '');
      const uid = String(uploadId || '');
      if (!key || !uid || !Array.isArray(rawParts) || rawParts.length === 0) {
        return res.status(400).json({ error: 'key, uploadId, and parts are required' });
      }
      if (!isPortalClientsObjectKey(key)) return res.status(400).json({ error: 'Invalid key' });
      const parsed = parseJobFromObjectKey(key);
      if (!parsed || !(await assertWritablePresignPath(req, parsed.clientId, parsed.jobId, key))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const s3Parts = rawParts
        .map((p) => {
          const pn = Number(p?.partNumber ?? p?.PartNumber);
          const etagRaw = p?.etag ?? p?.ETag ?? '';
          const etag = String(etagRaw).trim();
          return { PartNumber: pn, ETag: etag };
        })
        .filter((p) => Number.isInteger(p.PartNumber) && p.PartNumber >= 1 && p.ETag.length > 0)
        .sort((a, b) => a.PartNumber - b.PartNumber);
      if (s3Parts.length === 0 || s3Parts.length !== rawParts.length) {
        return res.status(400).json({ error: 'Each part must include partNumber and etag' });
      }
      try {
        await withWasabiSlot(() =>
          portalS3().send(
            new CompleteMultipartUploadCommand({
              Bucket: portalBucket(),
              Key: key,
              UploadId: uid,
              MultipartUpload: { Parts: s3Parts }
            })
          )
        );
      } catch (completeErr) {
        const headProbe = await withWasabiSlot(() =>
          portalS3().send(new HeadObjectCommand({ Bucket: portalBucket(), Key: key })).catch(() => null)
        );
        const len = headProbe ? Number(headProbe.ContentLength || 0) : 0;
        if (!headProbe || !Number.isFinite(len) || len <= 0) {
          throw completeErr;
        }
        /* Idempotent retry: object already finalized from a prior successful CompleteMultipartUpload. */
      }
      void upsertPortalObjectSha256FromClient(key, parsed.clientId, parsed.jobId, req.body?.sha256).catch((e) => {
        console.warn('[portal-files] upsertPortalObjectSha256FromClient (multipart complete):', e?.message || e);
      });
      void upsertPortalObjectUploadedBy(key, parsed.clientId, parsed.jobId, req.user).catch((e) => {
        console.warn('[portal-files] upsertPortalObjectUploadedBy (multipart complete):', e?.message || e);
      });
      let size = 0;
      const clientSize = Number(req.body?.fileSize);
      if (
        PORTAL_PRESIGN_MULTIPART_TRUST_CLIENT_FILE_SIZE &&
        Number.isFinite(clientSize) &&
        clientSize >= 0 &&
        clientSize <= Number.MAX_SAFE_INTEGER &&
        Math.floor(clientSize) === clientSize
      ) {
        size = clientSize;
      } else {
        try {
          const head = await withWasabiSlot(() =>
            portalS3().send(new HeadObjectCommand({ Bucket: portalBucket(), Key: key }))
          );
          size = Number(head.ContentLength || 0);
        } catch {
          /* ignore */
        }
      }
      const pref = jobPrefix(parsed.clientId, parsed.jobId, storageRoot(req));
      const rel = key.slice(pref.length);
      notifyPortalObjectUploaded({
        key,
        name: path.basename(key),
        clientId: parsed.clientId,
        jobId: parsed.jobId,
        size,
        path: rel,
        user: req.user,
        s3: portalS3(),
        bucket: portalBucket()
      });
      return res.status(201).json({
        id: keyToId(key),
        key,
        name: path.basename(key),
        size,
        path: rel,
        parentPath: parentRelPath(rel)
      });
    } catch (e) {
      if (e instanceof WasabiBusyError || e?.code === 'WASABI_BUSY') {
        res.set('Retry-After', String(e.retryAfterSec || 2));
        return res.status(503).json({ error: e.message || 'Storage is busy. Retry shortly.' });
      }
      const msg = e instanceof Error ? e.message : String(e);
      const transient =
        /timeout|ETIMEDOUT|ECONNRESET|EAI_AGAIN|ENOTFOUND|Throttl|SlowDown|Service Unavailable|TooManyRequests/i.test(
          msg
        );
      if (transient) {
        res.set('Retry-After', '2');
        return res.status(503).json({ error: msg });
      }
      return res.status(400).json({ error: msg });
    }
  });

  /** JSON: { key, sha256 } — after presigned PUT so tree merge can expose `sha256` (multipart sends digest on complete). */
  r.post('/upload/register-sha256', express.json({ limit: '64kb' }), async (req, res) => {
    try {
      const body = req.body || {};
      const key = String(body.key || '').trim();
      const h = normalizeSha256Hex(body.sha256 || '');
      if (!isPortalClientsObjectKey(key)) {
        return res.status(400).json({ error: 'key is required' });
      }
      if (h.length !== 64) {
        return res.status(400).json({ error: 'sha256 must be a 64-char hex digest' });
      }
      const parsed = parseJobFromObjectKey(key);
      if (!parsed) return res.status(400).json({ error: 'Invalid key' });
      if (!(await assertPortalJobAccessForRequest(aclPool, req, parsed.clientId, parsed.jobId))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (!(await assertWritablePresignPath(req, parsed.clientId, parsed.jobId, key))) {
        return res.status(403).json({ error: 'Forbidden for this path' });
      }
      await upsertPortalObjectSha256FromClient(key, parsed.clientId, parsed.jobId, h);
      try {
        await upsertPortalObjectUploadedBy(key, parsed.clientId, parsed.jobId, req.user);
      } catch (e) {
        console.warn('[portal-files] upsertPortalObjectUploadedBy (register-sha256):', e?.message || e);
      }
      // Single-part presigned PUT never hits multipart/complete — still fire post-upload hooks (DB3 PSR ingest).
      const pref = jobPrefix(parsed.clientId, parsed.jobId, storageRoot(req));
      const rel = key.startsWith(pref) ? key.slice(pref.length) : path.basename(key);
      notifyPortalObjectUploaded({
        key,
        name: path.basename(key),
        clientId: parsed.clientId,
        jobId: parsed.jobId,
        size: 0,
        path: rel,
        user: req.user,
        s3: portalS3(),
        bucket: portalBucket()
      });
      return res.status(204).end();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(400).json({ error: msg });
    }
  });

  /**
   * JSON: { key } — after a successful single-part presigned PUT (no multipart/complete).
   * Fires the same post-upload hook used by multipart/resumable complete (AutoSync DB3 → PSR ingest).
   */
  r.post('/upload/object-landed', express.json({ limit: '64kb' }), async (req, res) => {
    try {
      const key = String(req.body?.key || '').trim();
      if (!isPortalClientsObjectKey(key)) {
        return res.status(400).json({ error: 'key is required' });
      }
      const parsed = parseJobFromObjectKey(key);
      if (!parsed) return res.status(400).json({ error: 'Invalid key' });
      if (!(await assertPortalJobAccessForRequest(aclPool, req, parsed.clientId, parsed.jobId))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (!(await assertWritablePresignPath(req, parsed.clientId, parsed.jobId, key))) {
        return res.status(403).json({ error: 'Forbidden for this path' });
      }
      void upsertPortalObjectUploadedBy(key, parsed.clientId, parsed.jobId, req.user).catch((e) => {
        console.warn('[portal-files] upsertPortalObjectUploadedBy (object-landed):', e?.message || e);
      });
      const pref = jobPrefix(parsed.clientId, parsed.jobId, storageRoot(req));
      const rel = key.startsWith(pref) ? key.slice(pref.length) : path.basename(key);
      let size = 0;
      const clientSize = Number(req.body?.fileSize);
      if (Number.isFinite(clientSize) && clientSize >= 0) {
        size = Math.floor(clientSize);
      }
      notifyPortalObjectUploaded({
        key,
        name: path.basename(key),
        clientId: parsed.clientId,
        jobId: parsed.jobId,
        size,
        path: rel,
        user: req.user,
        s3: portalS3(),
        bucket: portalBucket()
      });
      return res.status(204).end();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(400).json({ error: msg });
    }
  });

  /** JSON: { key, uploadId } */
  r.post('/upload/multipart/abort', express.json({ limit: '64kb' }), async (req, res) => {
    if (!PORTAL_UPLOAD_PRESIGN_ENABLED) {
      return res.status(404).end();
    }
    try {
      const { key: rawKey, uploadId } = req.body || {};
      const key = String(rawKey || '');
      const uid = String(uploadId || '');
      if (!key || !uid || !isPortalClientsObjectKey(key)) {
        return res.status(400).json({ error: 'key and uploadId are required' });
      }
      const parsed = parseJobFromObjectKey(key);
      if (!parsed || !(await assertWritablePresignPath(req, parsed.clientId, parsed.jobId, key))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      await portalS3().send(new AbortMultipartUploadCommand({ Bucket: portalBucket(), Key: key, UploadId: uid }));
      return res.status(204).end();
    } catch {
      return res.status(204).end();
    }
  });

  /** JSON: { sessionId, partNumber } — presigned UploadPart URL (bytes go browser → Wasabi). */
  r.post('/upload/resumable/sign-part', express.json({ limit: '64kb' }), async (req, res) => {
    if (!PORTAL_UPLOAD_PRESIGN_ENABLED) {
      return res.status(404).json({ error: 'Direct upload presign is disabled' });
    }
    try {
      await ensurePortalResumeSchema(uploadMetaPool);
      const sessionId = String(req.body?.sessionId || '').trim();
      const partNumber = Number(req.body?.partNumber);
      if (!sessionId || !Number.isInteger(partNumber) || partNumber < 1) {
        return res.status(400).json({ error: 'sessionId and integer partNumber are required' });
      }
      const sRes = await uploadMetaPool.query(
        `SELECT * FROM portal_upload_sessions WHERE id = $1 AND user_id = $2 LIMIT 1`,
        [sessionId, String(req.user?.id ?? req.user?.username ?? '')]
      );
      const sessionRow = sRes.rows[0];
      if (!isUploadSessionOpen(sessionRow)) {
        return res.status(404).json({ error: 'Upload session not found or closed' });
      }
      if (!(await assertPortalJobAccessForRequest(aclPool, req, sessionRow.client_id, sessionRow.job_id))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (!userCanPortalCapability(req.user, 'upload')) {
        return res.status(403).json({ error: 'Portal upload is not enabled for this account' });
      }
      const pref = jobPrefix(String(sessionRow.client_id), String(sessionRow.job_id), storageRoot(req));
      const relForAcl = String(sessionRow.object_key || '').slice(pref.length);
      if (!(await assertPortalPathRel(aclPool, req.user, sessionRow.client_id, sessionRow.job_id, relForAcl, 'full'))) {
        return res.status(403).json({ error: 'Forbidden for this path' });
      }
      const expBytes = expectedResumablePartBytes(sessionRow, partNumber);
      if (expBytes <= 0) {
        return res.status(400).json({ error: 'Invalid part number for this session' });
      }
      const url = await getSignedUrl(portalS3(),
        new UploadPartCommand({
          Bucket: portalBucket(),
          Key: sessionRow.object_key,
          UploadId: sessionRow.multipart_upload_id,
          PartNumber: partNumber
        }),
        { expiresIn: PORTAL_PRESIGN_TTL_SECONDS }
      );
      return res.json({ url, expiresIn: PORTAL_PRESIGN_TTL_SECONDS, expectedBytes: expBytes });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  /** JSON: { sessionId, partNumber, etag, size, chunkSha256? } — record part after direct PUT to presigned URL. */
  r.post('/upload/resumable/part-complete', express.json({ limit: '64kb' }), async (req, res) => {
    if (!PORTAL_UPLOAD_PRESIGN_ENABLED) {
      return res.status(404).json({ error: 'Direct upload presign is disabled' });
    }
    try {
      await ensurePortalResumeSchema(uploadMetaPool);
      const sessionId = String(req.body?.sessionId || '').trim();
      const partNumber = Number(req.body?.partNumber);
      const etagIn = String(req.body?.etag || '').replace(/^"+|"+$/g, '');
      const sizeIn = Math.floor(Number(req.body?.size));
      const chunkSha256 = normalizeSha256Hex(req.body?.chunkSha256 || '');
      if (!sessionId || !Number.isInteger(partNumber) || partNumber < 1) {
        return res.status(400).json({ error: 'sessionId and integer partNumber are required' });
      }
      if (!etagIn) return res.status(400).json({ error: 'etag is required' });
      if (!Number.isFinite(sizeIn) || sizeIn <= 0) {
        return res.status(400).json({ error: 'size must be a positive integer' });
      }
      if (chunkSha256 && chunkSha256.length !== 64) {
        return res.status(400).json({ error: 'chunkSha256 must be a 64-char hex digest when provided' });
      }
      const sRes = await uploadMetaPool.query(
        `SELECT * FROM portal_upload_sessions WHERE id = $1 AND user_id = $2 LIMIT 1`,
        [sessionId, String(req.user?.id ?? req.user?.username ?? '')]
      );
      const sessionRow = sRes.rows[0];
      if (!isUploadSessionOpen(sessionRow)) {
        return res.status(404).json({ error: 'Upload session not found or closed' });
      }
      if (!(await assertPortalJobAccessForRequest(aclPool, req, sessionRow.client_id, sessionRow.job_id))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (!userCanPortalCapability(req.user, 'upload')) {
        return res.status(403).json({ error: 'Portal upload is not enabled for this account' });
      }
      const pref = jobPrefix(String(sessionRow.client_id), String(sessionRow.job_id), storageRoot(req));
      const relForAcl = String(sessionRow.object_key || '').slice(pref.length);
      if (!(await assertPortalPathRel(aclPool, req.user, sessionRow.client_id, sessionRow.job_id, relForAcl, 'full'))) {
        return res.status(403).json({ error: 'Forbidden for this path' });
      }
      const expected = expectedResumablePartBytes(sessionRow, partNumber);
      if (expected !== sizeIn) {
        return res.status(409).json({ error: `Part size mismatch (expected ${expected}, got ${sizeIn})` });
      }
      const shaStored = chunkSha256 && chunkSha256.length === 64 ? chunkSha256 : null;
      await uploadMetaPool.query(
        `INSERT INTO portal_upload_session_parts (session_id, part_number, etag, sha256, size)
         VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (session_id, part_number)
         DO UPDATE SET etag = EXCLUDED.etag, sha256 = EXCLUDED.sha256, size = EXCLUDED.size, created_at = NOW()`,
        [sessionId, partNumber, etagIn, shaStored, sizeIn]
      );
      await uploadMetaPool.query(`UPDATE portal_upload_sessions SET updated_at = NOW() WHERE id = $1`, [sessionId]);
      const parts = await uploadMetaPool.query(
        `SELECT part_number, size FROM portal_upload_session_parts WHERE session_id = $1 ORDER BY part_number`,
        [sessionId]
      );
      const uploadedBytes = contiguousUploadedBytes(parts.rows);
      return res.json({
        sessionId,
        partNumber,
        uploadedBytes,
        nextPartNumber: parts.rows.length + 1
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.post('/upload', portalUpload.single('file'), async (req, res) => {
    const f = req.file;
    if (!f) {
      return res.status(400).json({ error: 'Missing file field "file"' });
    }
    try {
      const body = req.body || {};
      const scope = resolvePortalScope(req, body);
      const { folderPath } = body;
      if (scope.error) {
        fs.unlink(f.path, () => {});
        return res.status(400).json({ error: 'clientId and jobId are required' });
      }
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        fs.unlink(f.path, () => {});
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (!userCanPortalCapability(req.user, 'upload')) {
        fs.unlink(f.path, () => {});
        return res.status(403).json({ error: 'Portal upload is not enabled for this account' });
      }
      const original = req.body.filename || f.originalname || 'upload';
      const fp = normalizeRelPath(folderPath || '');
      const catExplicit = fp ? null : body.category || null;
      const Key = portalUploadKey(clientId, jobId, fp || '', original, catExplicit, storageRoot(req));
      const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      const relForAcl = Key.slice(pref.length);
      if (!(await assertPortalPathRel(aclPool, req.user, clientId, jobId, relForAcl, 'full'))) {
        fs.unlink(f.path, () => {});
        return res.status(403).json({ error: 'Forbidden for this path' });
      }
      await s3UploadFromTempPath(portalS3(), portalBucket(), Key, f.path, f.mimetype || 'application/octet-stream');
      void stampPortalUpload(Key, clientId, jobId, req.user).catch((metaErr) => {
        console.warn('[portal-files] upload uploadedBy:', metaErr?.message || metaErr);
      });
      return res.status(201).json({
        id: keyToId(Key),
        key: Key,
        name: path.basename(Key),
        size: f.size,
        path: Key.slice(pref.length),
        parentPath: parentRelPath(Key.slice(pref.length))
      });
    } catch (e) {
      try {
        fs.unlink(f.path, () => {});
      } catch (_) {
        /* ignore */
      }
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.post('/upload/batch', portalBatchUpload.array('file', 100), async (req, res) => {
    const files = req.files;
    if (!Array.isArray(files) || files.length === 0) {
      return res.status(400).json({ error: 'Missing file field(s) "file"' });
    }
    const body = req.body || {};
    const scope = resolvePortalScope(req, body);
    const { folderPath, folderPaths: folderPathsRaw } = body;
    if (scope.error) {
      for (const f of files) fs.unlink(f.path, () => {});
      return res.status(400).json({ error: 'clientId and jobId are required' });
    }
    const { clientId, jobId } = scope;
    if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
      for (const f of files) fs.unlink(f.path, () => {});
      return res.status(403).json({ error: 'Forbidden' });
    }
    if (!userCanPortalCapability(req.user, 'upload')) {
      for (const f of files) {
        try {
          fs.unlink(f.path, () => {});
        } catch {
          /* ignore */
        }
      }
      return res.status(403).json({ error: 'Portal upload is not enabled for this account' });
    }

    /** @type {string[]} */
    let pathsList;
    if (folderPathsRaw != null && String(folderPathsRaw).trim()) {
      try {
        const parsed = JSON.parse(String(folderPathsRaw));
        if (!Array.isArray(parsed) || parsed.length !== files.length) {
          for (const f of files) fs.unlink(f.path, () => {});
          return res.status(400).json({
            error: 'folderPaths must be a JSON array with the same length as the number of files'
          });
        }
        pathsList = parsed.map((p) => {
          try {
            return normalizeRelPath(p ?? '');
          } catch (err) {
            throw err;
          }
        });
      } catch (e) {
        for (const f of files) fs.unlink(f.path, () => {});
        const msg = e instanceof Error ? e.message : String(e);
        return res.status(400).json({ error: `Invalid folderPaths: ${msg}` });
      }
    } else {
      const fp = normalizeRelPath(folderPath || '');
      pathsList = files.map(() => fp);
    }

    const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
    /** @type {Array<{ id: string, key: string, name: string, size: number, path: string, parentPath: string } | null>} */
    const okSlot = new Array(files.length).fill(null);
    /** @type {Array<{ index: number, name: string, error: string } | null>} */
    const errSlot = new Array(files.length).fill(null);
    const concurrency = Math.min(8, Math.max(1, files.length));

    await runPool(files, concurrency, async (f, idx) => {
      const original = f.originalname || 'upload';
      try {
        const Key = portalUploadKey(clientId, jobId, pathsList[idx], original, null, storageRoot(req));
        const relForAcl = Key.slice(pref.length);
        if (!(await assertPortalPathRel(aclPool, req.user, clientId, jobId, relForAcl, 'full'))) {
          try {
            fs.unlink(f.path, () => {});
          } catch (_) {
            /* ignore */
          }
          errSlot[idx] = {
            index: idx,
            name: original,
            error: 'Forbidden for this path'
          };
          return;
        }
        await s3UploadFromTempPath(portalS3(), portalBucket(), Key, f.path, f.mimetype || 'application/octet-stream');
        void stampPortalUpload(Key, clientId, jobId, req.user).catch((metaErr) => {
          console.warn('[portal-files] upload/batch uploadedBy:', metaErr?.message || metaErr);
        });
        okSlot[idx] = {
          id: keyToId(Key),
          key: Key,
          name: path.basename(Key),
          size: f.size,
          path: Key.slice(pref.length),
          parentPath: parentRelPath(Key.slice(pref.length))
        };
      } catch (e) {
        try {
          fs.unlink(f.path, () => {});
        } catch (_) {
          /* ignore */
        }
        errSlot[idx] = {
          index: idx,
          name: original,
          error: e instanceof Error ? e.message : String(e)
        };
      }
    });

    const items = okSlot.filter(Boolean);
    const errors = errSlot.filter(Boolean);
    const status = errors.length === 0 ? 201 : items.length > 0 ? 207 : 500;
    return res.status(status).json({
      items,
      ...(errors.length ? { errors } : {})
    });
  });

  r.get('/upload/resumable/active', async (req, res) => {
    try {
      await ensurePortalResumeSchema(uploadMetaPool);
      const scope = resolvePortalScope(req, req.query, { requireJob: false });
      const clientId = scope.error ? '' : scope.clientId;
      const jobId = scope.error ? '' : scope.jobId;
      const where = ['user_id = $1', "status = 'uploading'"];
      const vals = [String(req.user?.id ?? req.user?.username ?? '')];
      if (clientId) {
        vals.push(String(clientId));
        where.push(`client_id = $${vals.length}`);
      }
      if (jobId) {
        vals.push(String(jobId));
        where.push(`job_id = $${vals.length}`);
      }
      const out = await uploadMetaPool.query(
        `SELECT id, client_id, job_id, folder_path, file_name, file_size, mime_type, object_key, chunk_size, updated_at
         FROM portal_upload_sessions
         WHERE ${where.join(' AND ')}
         ORDER BY updated_at DESC
         LIMIT 500`,
        vals
      );
      const rows = [];
      for (const s of out.rows) {
        const p = await uploadMetaPool.query(
          `SELECT part_number, size FROM portal_upload_session_parts WHERE session_id = $1 ORDER BY part_number`,
          [s.id]
        );
        const uploadedBytes = contiguousUploadedBytes(p.rows);
        const nextPartNumber = p.rows.length + 1;
        rows.push({
          sessionId: s.id,
          clientId: s.client_id,
          jobId: s.job_id,
          folderPath: s.folder_path || '',
          fileName: s.file_name,
          fileSize: Number(s.file_size || 0),
          mimeType: s.mime_type || '',
          objectKey: s.object_key,
          chunkSize: Number(s.chunk_size || 0),
          uploadedBytes,
          nextPartNumber,
          updatedAt: s.updated_at
        });
      }
      return res.json({ sessions: rows });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.post('/upload/resumable/init', express.json({ limit: '256kb' }), async (req, res) => {
    try {
      await ensurePortalResumeSchema(uploadMetaPool);
      const body = req.body || {};
      const scope = resolvePortalScope(req, body);
      const { folderPath, fileName, fileSize, mimeType, chunkSize, sha256 } = body;
      if (scope.error) {
        return res.status(400).json({ error: 'clientId and jobId are required' });
      }
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (!userCanPortalCapability(req.user, 'upload')) {
        return res.status(403).json({ error: 'Portal upload is not enabled for this account' });
      }
      const original = String(fileName || '').trim();
      if (!original) return res.status(400).json({ error: 'fileName is required' });
      const expectedFileSha256 = normalizeSha256Hex(sha256);
      if (expectedFileSha256 && expectedFileSha256.length !== 64) {
        return res.status(400).json({ error: 'sha256 must be a 64-char hex digest' });
      }
      const sizeNum = Number(fileSize);
      if (!Number.isFinite(sizeNum) || sizeNum <= 0) {
        return res.status(400).json({ error: 'fileSize must be a positive number' });
      }
      const fp = normalizeRelPath(folderPath || '');
      const key = portalUploadKey(String(clientId), String(jobId), fp, original, fp ? null : null, storageRoot(req));
      const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      const relForAcl = key.slice(pref.length);
      if (!(await assertPortalPathRel(aclPool, req.user, clientId, jobId, relForAcl, 'full'))) {
        return res.status(403).json({ error: 'Forbidden for this path' });
      }

      const userId = String(req.user?.id ?? req.user?.username ?? '');
      const existing = await uploadMetaPool.query(
        `SELECT id, multipart_upload_id, chunk_size, object_key, file_size, file_name, mime_type, sha256
         FROM portal_upload_sessions
         WHERE user_id = $1 AND client_id = $2 AND job_id = $3
           AND folder_path = $4 AND file_name = $5 AND file_size = $6
           AND status = 'uploading'
         ORDER BY updated_at DESC
         LIMIT 1`,
        [userId, String(clientId), String(jobId), fp, original, Math.floor(sizeNum)]
      );
      if (existing.rows.length) {
        const s = existing.rows[0];
        const sessionSha256 = normalizeSha256Hex(s.sha256 || '');
        if (sessionSha256 && expectedFileSha256 && sessionSha256 !== expectedFileSha256) {
          return res.status(409).json({ error: 'Existing resumable session hash mismatch for this file' });
        }
        const p = await uploadMetaPool.query(
          `SELECT part_number, size FROM portal_upload_session_parts WHERE session_id = $1 ORDER BY part_number`,
          [s.id]
        );
        return res.status(200).json({
          sessionId: s.id,
          objectKey: s.object_key,
          chunkSize: Number(s.chunk_size || 0),
          uploadedBytes: contiguousUploadedBytes(p.rows),
          nextPartNumber: p.rows.length + 1,
          resumed: true
        });
      }

      const effectiveChunkSize = resumableChunkSize(chunkSize);
      const start = await portalS3().send(
        new CreateMultipartUploadCommand({
          Bucket: portalBucket(),
          Key: key,
          ContentType: String(mimeType || '').trim() || 'application/octet-stream'
        })
      );
      const uploadId = start.UploadId;
      if (!uploadId) {
        throw new Error('Failed to start multipart upload');
      }
      const created = await uploadMetaPool.query(
        `INSERT INTO portal_upload_sessions
         (user_id, client_id, job_id, folder_path, file_name, file_size, mime_type, object_key, multipart_upload_id, chunk_size, sha256, status)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'uploading')
         RETURNING id`,
        [
          userId,
          String(clientId),
          String(jobId),
          fp,
          original,
          Math.floor(sizeNum),
          String(mimeType || '').trim() || '',
          key,
          uploadId,
          effectiveChunkSize,
          expectedFileSha256 || null
        ]
      );
      return res.status(201).json({
        sessionId: created.rows[0].id,
        objectKey: key,
        chunkSize: effectiveChunkSize,
        uploadedBytes: 0,
        nextPartNumber: 1,
        resumed: false
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.post(
    '/upload/resumable/chunk',
    (req, res, next) => {
      if (PORTAL_RESUMABLE_PROXY_CHUNK) return next();
      res.status(410).json({
        error: 'Proxy resumable chunk upload disabled',
        code: 'USE_PRESIGN',
        hint:
          'Use POST /api/files/upload/resumable/sign-part with a JSON body { sessionId, partNumber }, PUT bytes to the returned URL, then POST /api/files/upload/resumable/part-complete.'
      });
    },
    portalChunkUpload.single('chunk'),
    async (req, res) => {
    const f = req.file;
    if (!f) return res.status(400).json({ error: 'Missing file field "chunk"' });
    try {
      await ensurePortalResumeSchema(uploadMetaPool);
      const sessionId = String(req.body?.sessionId || '').trim();
      const partNumber = Number(req.body?.partNumber);
      const chunkSha256 = normalizeSha256Hex(req.body?.chunkSha256 || '');
      if (!sessionId || !Number.isFinite(partNumber) || partNumber < 1 || !Number.isInteger(partNumber)) {
        return res.status(400).json({ error: 'sessionId and integer partNumber are required' });
      }
      if (chunkSha256.length !== 64) {
        return res.status(400).json({ error: 'chunkSha256 is required and must be a 64-char hex digest' });
      }
      if (!f.buffer || !Number.isFinite(Number(f.size || 0)) || Number(f.size || 0) <= 0) {
        return res.status(400).json({ error: 'Uploaded chunk body is empty' });
      }
      const sRes = await uploadMetaPool.query(
        `SELECT * FROM portal_upload_sessions WHERE id = $1 AND user_id = $2 LIMIT 1`,
        [sessionId, String(req.user?.id ?? req.user?.username ?? '')]
      );
      const sessionRow = sRes.rows[0];
      if (!isUploadSessionOpen(sessionRow)) {
        return res.status(404).json({ error: 'Upload session not found or closed' });
      }
      if (!(await assertPortalJobAccessForRequest(aclPool, req, sessionRow.client_id, sessionRow.job_id))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (!userCanPortalCapability(req.user, 'upload')) {
        return res.status(403).json({ error: 'Portal upload is not enabled for this account' });
      }
      const pref = jobPrefix(String(sessionRow.client_id), String(sessionRow.job_id), storageRoot(req));
      const relForAcl = String(sessionRow.object_key || '').slice(pref.length);
      if (!(await assertPortalPathRel(aclPool, req.user, sessionRow.client_id, sessionRow.job_id, relForAcl, 'full'))) {
        return res.status(403).json({ error: 'Forbidden for this path' });
      }

      const actualChunkSha256 = normalizeSha256Hex(sha256HexForBuffer(f.buffer));
      if (actualChunkSha256 !== chunkSha256) {
        return res.status(409).json({ error: 'Chunk hash mismatch', expected: chunkSha256, actual: actualChunkSha256 });
      }

      const partResp = await portalS3().send(
        new UploadPartCommand({
          Bucket: portalBucket(),
          Key: sessionRow.object_key,
          UploadId: sessionRow.multipart_upload_id,
          PartNumber: partNumber,
          Body: f.buffer,
          ContentLength: f.size
        })
      );
      const etag = String(partResp.ETag || '').replace(/^"+|"+$/g, '');
      if (!etag) throw new Error('Missing ETag for uploaded part');
      await uploadMetaPool.query(
        `INSERT INTO portal_upload_session_parts (session_id, part_number, etag, sha256, size)
         VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (session_id, part_number)
         DO UPDATE SET etag = EXCLUDED.etag, sha256 = EXCLUDED.sha256, size = EXCLUDED.size, created_at = NOW()`,
        [sessionId, partNumber, etag, actualChunkSha256, Math.floor(Number(f.size || 0))]
      );
      await uploadMetaPool.query(`UPDATE portal_upload_sessions SET updated_at = NOW() WHERE id = $1`, [sessionId]);
      const parts = await uploadMetaPool.query(
        `SELECT part_number, size FROM portal_upload_session_parts WHERE session_id = $1 ORDER BY part_number`,
        [sessionId]
      );
      const uploadedBytes = contiguousUploadedBytes(parts.rows);
      return res.json({
        sessionId,
        partNumber,
        uploadedBytes,
        nextPartNumber: parts.rows.length + 1
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  }
  );

  r.post('/upload/resumable/complete', express.json({ limit: '128kb' }), async (req, res) => {
    try {
      await ensurePortalResumeSchema(uploadMetaPool);
      const sessionId = String(req.body?.sessionId || '').trim();
      const totalParts = Number(req.body?.totalParts);
      const bodySha256 = normalizeSha256Hex(req.body?.sha256 || '');
      if (!sessionId || !Number.isFinite(totalParts) || totalParts < 1 || !Number.isInteger(totalParts)) {
        return res.status(400).json({ error: 'sessionId and integer totalParts are required' });
      }
      if (bodySha256 && bodySha256.length !== 64) {
        return res.status(400).json({ error: 'sha256 must be a 64-char hex digest' });
      }
      const sRes = await uploadMetaPool.query(
        `SELECT * FROM portal_upload_sessions WHERE id = $1 AND user_id = $2 LIMIT 1`,
        [sessionId, String(req.user?.id ?? req.user?.username ?? '')]
      );
      const sessionRow = sRes.rows[0];
      if (!isUploadSessionOpen(sessionRow)) {
        return res.status(404).json({ error: 'Upload session not found or closed' });
      }
      if (!(await assertPortalJobAccessForRequest(aclPool, req, sessionRow.client_id, sessionRow.job_id))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      if (!userCanPortalCapability(req.user, 'upload')) {
        return res.status(403).json({ error: 'Portal upload is not enabled for this account' });
      }
      const sessionSha256 = normalizeSha256Hex(sessionRow.sha256 || '');
      if (sessionSha256 && bodySha256 && sessionSha256 !== bodySha256) {
        return res.status(409).json({ error: 'Provided file hash does not match session hash' });
      }
      const expectedFileSha256 = bodySha256 || sessionSha256;
      if (expectedFileSha256.length !== 64) {
        return res.status(400).json({ error: 'sha256 is required to finalize resumable uploads' });
      }
      const parts = await uploadMetaPool.query(
        `SELECT part_number, etag, size FROM portal_upload_session_parts WHERE session_id = $1 ORDER BY part_number`,
        [sessionId]
      );
      if (parts.rows.length < totalParts) {
        return res.status(409).json({
          error: `Missing parts: have ${parts.rows.length}, need ${totalParts}`
        });
      }
      const use = [];
      for (let i = 1; i <= totalParts; i++) {
        const p = parts.rows[i - 1];
        if (!p || Number(p.part_number) !== i || !p.etag) {
          return res.status(409).json({ error: `Missing part ${i}` });
        }
        use.push({ ETag: String(p.etag), PartNumber: i });
      }
      await portalS3().send(
        new CompleteMultipartUploadCommand({
          Bucket: portalBucket(),
          Key: sessionRow.object_key,
          UploadId: sessionRow.multipart_upload_id,
          MultipartUpload: { Parts: use }
        })
      );
      let actualFileSha256 = expectedFileSha256;
      if (PORTAL_RESUMABLE_COMPLETE_STREAM_VERIFY) {
        const finalObj = await portalS3().send(new GetObjectCommand({ Bucket: portalBucket(), Key: sessionRow.object_key }));
        if (!finalObj.Body || typeof finalObj.Body.pipe !== 'function') {
          throw new Error('Missing completed object body for hash verification');
        }
        actualFileSha256 = normalizeSha256Hex(await sha256HexForReadable(finalObj.Body));
        if (actualFileSha256 !== expectedFileSha256) {
          try {
            await portalS3().send(new DeleteObjectCommand({ Bucket: portalBucket(), Key: sessionRow.object_key }));
          } catch (_) {
            /* ignore delete failure after hash mismatch */
          }
          await uploadMetaPool.query(
            `UPDATE portal_upload_sessions
             SET status = 'failed', sha256 = $2, updated_at = NOW()
             WHERE id = $1`,
            [sessionId, actualFileSha256]
          );
          return res.status(409).json({
            error: 'Final file hash mismatch',
            expected: expectedFileSha256,
            actual: actualFileSha256
          });
        }
      } else {
        const expectedSize = Math.floor(Number(sessionRow.file_size || 0));
        if (!Number.isFinite(expectedSize) || expectedSize <= 0) {
          throw new Error('Invalid session file_size for finalize');
        }
        if (!PORTAL_RESUMABLE_COMPLETE_SKIP_HEAD_VERIFY) {
          const head = await portalS3().send(new HeadObjectCommand({ Bucket: portalBucket(), Key: sessionRow.object_key }));
          const contentLen = Number(head.ContentLength);
          if (!Number.isFinite(contentLen) || contentLen !== expectedSize) {
            try {
              await portalS3().send(new DeleteObjectCommand({ Bucket: portalBucket(), Key: sessionRow.object_key }));
            } catch (_) {
              /* ignore */
            }
            await uploadMetaPool.query(
              `UPDATE portal_upload_sessions SET status = 'failed', updated_at = NOW() WHERE id = $1`,
              [sessionId]
            );
            return res.status(409).json({
              error: 'Completed object size mismatch',
              expectedBytes: expectedSize,
              actualBytes: Number.isFinite(contentLen) ? contentLen : null
            });
          }
        }
      }
      await uploadMetaPool.query(
        `UPDATE portal_upload_sessions
         SET status = 'completed', sha256 = $2, completed_at = NOW(), updated_at = NOW()
         WHERE id = $1`,
        [sessionId, actualFileSha256]
      );
      const pref = jobPrefix(String(sessionRow.client_id), String(sessionRow.job_id), storageRoot(req));
      const relPath = String(sessionRow.object_key).slice(pref.length);
      notifyPortalObjectUploaded({
        key: sessionRow.object_key,
        name: path.basename(sessionRow.object_key),
        clientId: sessionRow.client_id,
        jobId: sessionRow.job_id,
        size: Number(sessionRow.file_size || 0),
        path: relPath,
        user: req.user,
        s3: portalS3(),
        bucket: portalBucket()
      });
      return res.status(201).json({
        id: keyToId(sessionRow.object_key),
        key: sessionRow.object_key,
        name: path.basename(sessionRow.object_key),
        size: Number(sessionRow.file_size || 0),
        path: relPath,
        parentPath: parentRelPath(relPath)
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  r.post('/upload/resumable/abort', express.json({ limit: '64kb' }), async (req, res) => {
    try {
      await ensurePortalResumeSchema(uploadMetaPool);
      const sessionId = String(req.body?.sessionId || '').trim();
      if (!sessionId) return res.status(400).json({ error: 'sessionId is required' });
      const sRes = await uploadMetaPool.query(
        `SELECT * FROM portal_upload_sessions WHERE id = $1 AND user_id = $2 LIMIT 1`,
        [sessionId, String(req.user?.id ?? req.user?.username ?? '')]
      );
      const sessionRow = sRes.rows[0];
      if (!sessionRow) return res.status(404).json({ error: 'Upload session not found' });
      if (!userCanPortalCapability(req.user, 'upload')) {
        return res.status(403).json({ error: 'Portal upload is not enabled for this account' });
      }
      if (isUploadSessionOpen(sessionRow)) {
        try {
          await portalS3().send(
            new AbortMultipartUploadCommand({
              Bucket: portalBucket(),
              Key: sessionRow.object_key,
              UploadId: sessionRow.multipart_upload_id
            })
          );
        } catch (_) {
          /* ignore provider-side missing upload */
        }
      }
      await uploadMetaPool.query(`UPDATE portal_upload_sessions SET status = 'aborted', updated_at = NOW() WHERE id = $1`, [
        sessionId
      ]);
      return res.status(204).send();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  /**
   * Browsers send a burst of Range GETs while scrubbing video. Each request used to run several SQL
   * checks plus HeadObject — enough to starve the pg pool (default max 10) and look like a backend crash.
   */
  const PORTAL_DL_AUTH_TTL_MS = 60 * 1000;
  const PORTAL_DL_AUTH_DENY_TTL_MS = 12 * 1000;
  const PORTAL_DL_META_TTL_MS = 5 * 60 * 1000;
  const portalDlAuthCache = new Map();
  const portalDlObjectMetaCache = new Map();

  /** One Range GET cannot exceed this many bytes (limits work per scrub seek). */
  const PORTAL_DL_MAX_RANGE_BYTES = Math.max(
    256 * 1024,
    Math.min(64 * 1024 * 1024, Number(process.env.PORTAL_DL_MAX_RANGE_BYTES || 8 * 1024 * 1024))
  );
  /** Per-IP concurrent GET streams to S3 (scrubbing opens many; cap avoids Render OOM / socket exhaustion). */
  const PORTAL_DL_MAX_CONCURRENT_PER_IP = Math.max(
    4,
    Math.min(120, Number(process.env.PORTAL_DL_MAX_CONCURRENT_PER_IP || 24))
  );
  const portalDlActiveByIp = new Map();

  function portalDlClientIp(req) {
    const raw = String(req.ip || req.socket?.remoteAddress || 'unknown')
      .split(',')[0]
      .trim();
    return raw || 'unknown';
  }

  /**
   * @returns {boolean} false if this IP already has too many open download streams
   */
  function portalDlTryAcquireStreamSlot(req, res) {
    if (req.method !== 'GET') return true;
    const ip = portalDlClientIp(req);
    const n = (portalDlActiveByIp.get(ip) || 0) + 1;
    if (n > PORTAL_DL_MAX_CONCURRENT_PER_IP) {
      return false;
    }
    portalDlActiveByIp.set(ip, n);
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      const c = (portalDlActiveByIp.get(ip) || 1) - 1;
      if (c <= 0) portalDlActiveByIp.delete(ip);
      else portalDlActiveByIp.set(ip, c);
    };
    res.once('finish', release);
    res.once('close', release);
    return true;
  }

  function portalDlAuthCacheKey(user, fileId) {
    if (userIsPortalAdmin(user)) return `admin::${fileId}`;
    const uid = user && user.id != null ? `id:${user.id}` : '';
    const un = user && user.username ? `u:${user.username}` : '';
    return `${uid || un || 'anon'}::${fileId}`;
  }

  function trimPortalDlMap(map, maxEntries = 3000) {
    if (map.size <= maxEntries) return;
    const n = Math.floor(map.size / 2);
    let k = 0;
    for (const key of map.keys()) {
      map.delete(key);
      if (++k >= n) break;
    }
  }

  function invalidatePortalDlCachesForFile(fileId, objectKey) {
    portalDlObjectMetaCache.delete(`${portalBucket()}::${objectKey}`);
    const suffix = `::${fileId}`;
    for (const key of portalDlAuthCache.keys()) {
      if (key.endsWith(suffix)) portalDlAuthCache.delete(key);
    }
  }

  async function resolvePortalDownloadObjectMeta(objectKey) {
    const mk = `${portalBucket()}::${objectKey}`;
    const now = Date.now();
    const hit = portalDlObjectMetaCache.get(mk);
    if (hit && hit.exp > now) return hit;
    const meta = await portalS3().send(new HeadObjectCommand({ Bucket: portalBucket(), Key: objectKey }));
    const total = Number(meta.ContentLength);
    if (!Number.isFinite(total) || total < 0) {
      throw new Error('Missing object size');
    }
    const s3Type = (meta.ContentType || '').split(';')[0].trim().toLowerCase();
    const entry = {
      total,
      s3Type,
      rawContentType: meta.ContentType || '',
      exp: now + PORTAL_DL_META_TTL_MS
    };
    portalDlObjectMetaCache.set(mk, entry);
    trimPortalDlMap(portalDlObjectMetaCache);
    return entry;
  }

  /**
   * Stream one object from Wasabi with Range + HEAD metadata (video scrubbing). Caller enforces ACL.
   * @param {'portal'|'share'} dispositionMode share/guest links always inline; portal uses video/PDF rules.
   */
  async function sendPortalS3ObjectWithRanges(req, res, Key, dispositionMode) {
    const filename = path.basename(Key);
    const fromKey = contentTypeFromFilename(filename);
    let om;
    try {
      om = await resolvePortalDownloadObjectMeta(Key);
    } catch (headErr) {
      const hn = headErr && typeof headErr === 'object' && 'name' in headErr ? headErr.name : '';
      if (
        hn === 'NoSuchKey' ||
        (headErr instanceof Error && headErr.message && headErr.message.includes('NoSuchKey'))
      ) {
        return res.status(404).json({ error: 'Not found' });
      }
      throw headErr;
    }
    const total = om.total;

    const s3Type = om.s3Type;
    const useGuess =
      fromKey && (!s3Type || s3Type === 'application/octet-stream' || s3Type === 'binary/octet-stream');
    const contentType = useGuess ? fromKey : om.rawContentType || 'application/octet-stream';
    const inline =
      dispositionMode === 'share'
        ? true
        : /^video\//i.test(contentType) ||
          contentType === 'application/pdf' ||
          String(req.query?.inline || '') === '1';
    res.setHeader(
      'Content-Disposition',
      inline
        ? `inline; filename="${encodeURIComponent(filename)}"`
        : `attachment; filename="${encodeURIComponent(filename)}"`
    );
    res.setHeader('Content-Type', contentType);
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('Cache-Control', 'private, max-age=300');

    const rangeHdr = req.headers.range;
    const isHead = req.method === 'HEAD';

    if (isHead) {
      if (rangeHdr) {
        let pr = parseBytesRange(rangeHdr, total);
        if (!pr) {
          res.setHeader('Content-Range', `bytes */${total}`);
          return res.status(416).end();
        }
        pr = clampBytesRangeToMaxChunk(pr, total, PORTAL_DL_MAX_RANGE_BYTES);
        const chunk = pr.end - pr.start + 1;
        res.status(206);
        res.setHeader('Content-Range', `bytes ${pr.start}-${pr.end}/${total}`);
        res.setHeader('Content-Length', String(chunk));
        return res.end();
      }
      res.setHeader('Content-Length', String(total));
      return res.status(200).end();
    }

    if (rangeHdr) {
      let pr = parseBytesRange(rangeHdr, total);
      if (!pr) {
        res.setHeader('Content-Range', `bytes */${total}`);
        return res.status(416).end();
      }
      pr = clampBytesRangeToMaxChunk(pr, total, PORTAL_DL_MAX_RANGE_BYTES);
      if (!portalDlTryAcquireStreamSlot(req, res)) {
        return res
          .status(429)
          .setHeader('Retry-After', '2')
          .json({
            error:
              'Too many simultaneous video/download requests from this connection. Wait a second or avoid rapid scrubbing.'
          });
      }
      const obj = await portalS3().send(
        new GetObjectCommand({
          Bucket: portalBucket(),
          Key,
          Range: `bytes=${pr.start}-${pr.end}`
        })
      );
      const chunk = pr.end - pr.start + 1;
      res.status(206);
      res.setHeader('Content-Range', `bytes ${pr.start}-${pr.end}/${total}`);
      res.setHeader('Content-Length', String(chunk));
      if (!obj.Body || typeof obj.Body.pipe !== 'function') {
        return res.status(500).json({ error: 'Empty body' });
      }
      if (!pipeS3BodyWithAbortSupport(req, res, /** @type {import('stream').Readable} */ (obj.Body))) {
        return res.status(500).json({ error: 'Empty body' });
      }
      return;
    }

    if (!portalDlTryAcquireStreamSlot(req, res)) {
      return res
        .status(429)
        .setHeader('Retry-After', '2')
        .json({
          error:
            'Too many simultaneous video/download requests from this connection. Wait a second or avoid rapid scrubbing.'
        });
    }

    const obj = await portalS3().send(new GetObjectCommand({ Bucket: portalBucket(), Key }));
    if (obj.ContentLength != null) {
      res.setHeader('Content-Length', String(obj.ContentLength));
    }
    if (!obj.Body || typeof obj.Body.pipe !== 'function') {
      return res.status(500).json({ error: 'Empty body' });
    }
    res.status(200);
    if (!pipeS3BodyWithAbortSupport(req, res, /** @type {import('stream').Readable} */ (obj.Body))) {
      return res.status(500).json({ error: 'Empty body' });
    }
  }

  /**
   * @returns {Promise<{ ok: true, Key: string } | { ok: false, status: number, body: Record<string, unknown> }>}
   */
  async function portalAuthDownloadKey(req, fileId) {
    const Key = idToKey(fileId);
    if (!isPortalClientsObjectKey(Key)) {
      return { ok: false, status: 400, body: { error: 'Invalid id' } };
    }
    if (Key.endsWith(`/${FOLDER_MARKER}`) || path.basename(Key) === FOLDER_MARKER) {
      return { ok: false, status: 400, body: { error: 'Not a downloadable file' } };
    }
    const parsed = parseJobFromObjectKey(Key);
    if (!parsed) {
      return { ok: false, status: 403, body: { error: 'Forbidden' } };
    }
    const jobRoot = await resolveStorageRootForJob(aclPool, parsed.clientId, parsed.jobId, req);
    try {
      assertKeyWithinTenantRoot(Key, jobRoot || storageRoot(req));
    } catch {
      return { ok: false, status: 403, body: { error: 'Forbidden' } };
    }
    const prefDl = jobPrefix(parsed.clientId, parsed.jobId, jobRoot);
    const relPathDl = Key.slice(prefDl.length);
    const problemClip = isDailyReportProblemsRelPath(relPathDl);
    if (!problemClip && !userCanPortalCapability(req.user, 'download')) {
      return { ok: false, status: 403, body: { error: 'Portal download is not enabled for this account' } };
    }
    let pathOk = false;
    const now = Date.now();
    const authK = portalDlAuthCacheKey(req.user, fileId);
    const authHit = portalDlAuthCache.get(authK);
    if (authHit && authHit.exp > now) {
      pathOk = authHit.allowed;
    } else if (problemClip) {
      pathOk =
        userIsPortalAdmin(req.user) ||
        (await assertPortalJobAccess(aclPool, req.user, parsed.clientId, parsed.jobId));
    } else {
      pathOk = await assertPortalPathRel(aclPool, req.user, parsed.clientId, parsed.jobId, relPathDl, 'download');
      // Customer package → Employee DB3: path grants on the file job fail; binding is the grant.
      if (!pathOk) {
        pathOk = await userCanDownloadDb3ViaInspectionBinding(
          req,
          fileId,
          parsed.clientId,
          parsed.jobId,
          relPathDl
        );
      }
    }
    if (!authHit || authHit.exp <= now) {
      // Cache the FINAL decision (including binding fallback) so deny is not sticky across retries.
      portalDlAuthCache.set(authK, {
        allowed: pathOk,
        exp: now + (pathOk ? PORTAL_DL_AUTH_TTL_MS : PORTAL_DL_AUTH_DENY_TTL_MS)
      });
      trimPortalDlMap(portalDlAuthCache);
    }
    if (!pathOk) {
      return { ok: false, status: 403, body: { error: 'Forbidden' } };
    }
    return { ok: true, Key, clientId: parsed.clientId, jobId: parsed.jobId };
  }

  async function handlePortalFileDownload(req, res) {
    try {
      if (!portalProxyDownloadAllowedOrJson(res)) return;
      const auth = await portalAuthDownloadKey(req, req.params.id);
      if (!auth.ok) return res.status(auth.status).json(auth.body);
      notePortalObjectView(auth.Key, auth.clientId, auth.jobId, req.user);
      return await sendPortalS3ObjectWithRanges(req, res, auth.Key, 'portal');
    } catch (e) {
      const name = e && typeof e === 'object' && 'name' in e ? e.name : '';
      if (name === 'NoSuchKey' || (e instanceof Error && e.message && e.message.includes('NoSuchKey'))) {
        return res.status(404).json({ error: 'Not found' });
      }
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  }

  /** HeadObject metadata for parallel ranged downloads (small JSON; no object body through Render). */
  r.get('/meta/:id', async (req, res) => {
    try {
      const auth = await portalAuthDownloadKey(req, req.params.id);
      if (!auth.ok) return res.status(auth.status).json(auth.body);
      const head = await portalS3().send(new HeadObjectCommand({ Bucket: portalBucket(), Key: auth.Key }));
      res.set('Cache-Control', 'private, max-age=120');
      return res.json({
        size: Number(head.ContentLength || 0),
        contentType: head.ContentType || 'application/octet-stream',
        ...(head.LastModified ? { lastModified: head.LastModified.toISOString() } : {})
      });
    } catch (e) {
      const hn = e && typeof e === 'object' && 'name' in e ? /** @type {{ name?: string }} */ (e).name : '';
      if (hn === 'NotFound' || hn === 'NoSuchKey' || (e instanceof Error && e.message?.includes('NoSuchKey'))) {
        return res.status(404).json({ error: 'Not found' });
      }
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  /** Presigned Wasabi GET — browser fetches bytes directly (video + large blobs). */
  r.get('/presign/:id', async (req, res) => {
    try {
      if (PORTAL_PRESIGN_DISABLED) {
        return res.status(404).json({ error: 'Presigned playback disabled' });
      }
      const auth = await portalAuthDownloadKey(req, req.params.id);
      if (!auth.ok) return res.status(auth.status).json(auth.body);
      notePortalObjectView(auth.Key, auth.clientId, auth.jobId, req.user);
      // Skip HeadObject — auth already validated the key; browser 404s if missing.
      // Saves one Wasabi RTT on every video open / scrub-presign refresh.
      const url = await presignPortalGetUrl(portalS3(), portalBucket(), auth.Key, PORTAL_PRESIGN_TTL_SECONDS);
      res.set('Cache-Control', 'private, max-age=300');
      return res.json({ url, expiresIn: PORTAL_PRESIGN_TTL_SECONDS });
    } catch (e) {
      const name = e && typeof e === 'object' && 'name' in e ? e.name : '';
      if (name === 'NoSuchKey' || (e instanceof Error && e.message && e.message.includes('NoSuchKey'))) {
        return res.status(404).json({ error: 'Not found' });
      }
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  function portalPublicOrigin(req) {
    const proto = String(req.get('x-forwarded-proto') || req.protocol || 'https')
      .split(',')[0]
      .trim() || 'https';
    const host = String(req.get('x-forwarded-host') || req.get('host') || '')
      .split(',')[0]
      .trim();
    return host ? `${proto}://${host}` : '';
  }

  /** Ladder status. `preparing` means the original MP4 range URL should play until this is `ready`. */
  r.get('/hls-status/:id', async (req, res) => {
    try {
      const auth = await portalAuthDownloadKey(req, req.params.id);
      if (!auth.ok) return res.status(auth.status).json(auth.body);
      const status = await getPortalVideoHlsStatus({
        s3: portalS3(),
        bucket: portalBucket(),
        key: auth.Key,
        fileId: String(req.params.id || '')
      });
      res.set('Cache-Control', 'no-store');
      return res.json(status);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  /**
   * HLS playlist only (tiny). Segment bytes are presigned Wasabi URLs inside the playlist.
   * master.m3u8 variant links stay on this API so each playlist can be signed again.
   */
  r.get('/hls/:id/:name', async (req, res) => {
    try {
      const name = String(req.params.name || '');
      if (!isHlsPlaylistName(name)) return res.status(404).json({ error: 'Not found' });
      const auth = await portalAuthDownloadKey(req, req.params.id);
      if (!auth.ok) return res.status(auth.status).json(auth.body);
      const origin = portalPublicOrigin(req);
      const fileId = encodeURIComponent(String(req.params.id || ''));
      const token = String(req.query.access_token || '').trim();
      const body = await loadRewrittenHlsPlaylist({
        s3: portalS3(),
        bucket: portalBucket(),
        sourceKey: auth.Key,
        name,
        variantBaseUrl: `${origin}/api/files/hls/${fileId}`,
        accessToken: token,
        expiresIn: PORTAL_PRESIGN_TTL_SECONDS
      });
      res.set('Content-Type', 'application/vnd.apple.mpegurl; charset=utf-8');
      res.set('Cache-Control', 'no-store');
      return res.send(body);
    } catch (e) {
      const status = e && e.status ? e.status : 0;
      const name = e && typeof e === 'object' && 'name' in e ? e.name : '';
      if (status === 404 || name === 'NoSuchKey' || name === 'NotFound' || e?.$metadata?.httpStatusCode === 404) {
        return res.status(404).json({ error: 'Preview is not ready' });
      }
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  /**
   * JSON manifest for browser-built folder ZIPs: each file is downloaded with `GET /presign/:id`
   * or `POST /presign-batch` (bytes go Wasabi → browser only; this route returns metadata + sizes only).
   */
  r.get('/folders/zip-manifest', async (req, res) => {
    try {
      if (!PORTAL_FOLDER_ZIP_CLIENT_ENABLED) {
        return res.status(404).json({ error: 'Client folder ZIP manifest is disabled' });
      }
      if (PORTAL_PRESIGN_DISABLED) {
        return res.status(503).json({
          error: 'Presigned GET is disabled; enable GET /api/files/presign for client-side folder ZIP.'
        });
      }
      if (!userCanPortalCapability(req.user, 'download')) {
        return res.status(403).json({ error: 'Portal download is not enabled for this account' });
      }
      const scope = resolvePortalScope(req, req.query || {});
      const pathParam = req.query?.path;
      if (scope.error || pathParam == null || String(pathParam).trim() === '') {
        return res.status(400).json({ error: 'clientId, jobId, and folder path are required' });
      }
      const { clientId, jobId } = scope;
      if (!(await assertPortalJobAccessForRequest(aclPool, req, String(clientId), String(jobId)))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const folderRel = normalizeRelPath(pathParam);
      if (!folderRel) {
        return res.status(400).json({ error: 'Folder path must be non-empty' });
      }
      if (!(await assertPortalPathRel(aclPool, req.user, clientId, jobId, folderRel, 'download'))) {
        return res.status(403).json({ error: 'Forbidden' });
      }

      const pref = jobPrefix(String(clientId), String(jobId), storageRoot(req));
      const prefix = `${pref}${folderRel}/`;
      const rootName = safeZipSegment(basenameRel(folderRel) || 'folder') || 'folder';

      /** @type {Array<{ id: string, entry: string, size: number }>} */
      const files = [];
      let totalBytes = 0;
      let pageToken;
      do {
        const resp = await portalS3().send(
          new ListObjectsV2Command({
            Bucket: portalBucket(),
            Prefix: prefix,
            ContinuationToken: pageToken,
            MaxKeys: 1000
          })
        );
        for (const obj of resp.Contents || []) {
          if (!obj.Key) continue;
          const rel = obj.Key.slice(pref.length);
          if (!rel || isFolderMarkerKey(rel)) continue;
          if (!(await assertPortalPathRel(aclPool, req.user, clientId, jobId, rel, 'download'))) continue;
          const subRel = rel.slice(folderRel.length + 1);
          const zipRel = safeZipEntryPath(subRel);
          if (!zipRel) continue;
          const size = Number(obj.Size || 0);
          totalBytes += size;
          if (totalBytes > PORTAL_FOLDER_ZIP_MANIFEST_MAX_BYTES) {
            return res.status(413).json({
              code: 'FOLDER_ZIP_TOO_LARGE',
              error: 'Folder exceeds the size limit for browser ZIP download.',
              maxBytes: PORTAL_FOLDER_ZIP_MANIFEST_MAX_BYTES
            });
          }
          files.push({
            id: keyToId(obj.Key),
            entry: `${rootName}/${zipRel}`,
            size
          });
          if (files.length > PORTAL_FOLDER_ZIP_MANIFEST_MAX_FILES) {
            return res.status(413).json({
              code: 'FOLDER_ZIP_TOO_MANY_FILES',
              error: 'Folder has too many files for browser ZIP download.',
              maxFiles: PORTAL_FOLDER_ZIP_MANIFEST_MAX_FILES
            });
          }
        }
        pageToken = resp.IsTruncated ? resp.NextContinuationToken : undefined;
      } while (pageToken);

      return res.json({
        rootName,
        folderRel,
        totalBytes,
        fileCount: files.length,
        presignBatchMax: PORTAL_PRESIGN_BATCH_MAX,
        files
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  /**
   * Batch presigned Wasabi GET URLs (small JSON only). Used with `/folders/zip-manifest` so the
   * browser can fetch object bytes directly from storage.
   */
  r.post('/presign-batch', express.json({ limit: '512kb' }), async (req, res) => {
    try {
      if (PORTAL_PRESIGN_DISABLED) {
        return res.status(404).json({ error: 'Presigned playback disabled' });
      }
      const raw = req.body && typeof req.body === 'object' && Array.isArray(req.body.ids) ? req.body.ids : [];
      const ids = [];
      const seen = new Set();
      for (const x of raw) {
        const id = String(x || '').trim();
        if (!id || seen.has(id)) continue;
        seen.add(id);
        ids.push(id);
        if (ids.length > PORTAL_PRESIGN_BATCH_MAX) {
          return res.status(400).json({ error: `At most ${PORTAL_PRESIGN_BATCH_MAX} ids per request` });
        }
      }
      if (!ids.length) {
        return res.status(400).json({ error: 'Non-empty ids array required' });
      }

      /** @type {Array<{ id: string, url: string, expiresIn: number }>} */
      const items = [];
      /** @type {Array<{ id: string, status: number, error: string }>} */
      const failures = [];
      for (const fileId of ids) {
        try {
          const auth = await portalAuthDownloadKey(req, fileId);
          if (!auth.ok) {
            failures.push({
              id: fileId,
              status: auth.status,
              error: String(auth.body?.error || 'Forbidden')
            });
            continue;
          }
          const url = await presignPortalGetUrl(portalS3(), portalBucket(), auth.Key, PORTAL_PRESIGN_TTL_SECONDS);
          notePortalObjectView(auth.Key, auth.clientId, auth.jobId, req.user);
          items.push({ id: fileId, url, expiresIn: PORTAL_PRESIGN_TTL_SECONDS });
        } catch (e) {
          failures.push({
            id: fileId,
            status: 500,
            error: e instanceof Error ? e.message : String(e)
          });
        }
      }
      return res.json({ items, failures, expiresIn: PORTAL_PRESIGN_TTL_SECONDS });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  /**
   * Legacy folder ZIP (streamed via this host). Removed — use zip-manifest + presign-batch in the browser.
   */
  r.get('/folders/download', (req, res) => {
    return res.status(410).json({
      code: 'FOLDER_ZIP_DISABLED',
      error:
        'Server-streamed folder ZIP is disabled. Use the portal folder download (browser ZIP via /folders/zip-manifest + presign), or download individual files / desktop sync.'
    });
  });

  r.get('/download/:id', handlePortalFileDownload);
  r.head('/download/:id', handlePortalFileDownload);

  r.delete('/:id', async (req, res) => {
    try {
      if (!userCanPortalCapability(req.user, 'delete')) {
        return res.status(403).json({ error: 'Portal delete is not enabled for this account' });
      }
      const Key = idToKey(req.params.id);
      if (!isPortalClientsObjectKey(Key)) {
        return res.status(400).json({ error: 'Invalid id' });
      }
      if (Key.endsWith(`/${FOLDER_MARKER}`)) {
        return res.status(400).json({ error: 'Use DELETE /api/files/folders to remove folders' });
      }
      const parsed = parseJobFromObjectKey(Key);
      if (!parsed || !(await assertPortalJobAccessForRequest(aclPool, req, parsed.clientId, parsed.jobId))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const jobRoot = await resolveStorageRootForJob(aclPool, parsed.clientId, parsed.jobId, req);
      try {
        assertKeyWithinTenantRoot(Key, jobRoot || storageRoot(req));
      } catch {
        return res.status(403).json({ error: 'Forbidden' });
      }
      const prefDel = jobPrefix(parsed.clientId, parsed.jobId, jobRoot);
      const relPathDel = Key.slice(prefDel.length);
      if (!(await assertPortalPathRel(aclPool, req.user, parsed.clientId, parsed.jobId, relPathDel, 'full'))) {
        return res.status(403).json({ error: 'Forbidden' });
      }
      await recordPortalTrashDelete(aclPool, req.user, parsed.clientId, parsed.jobId, 'file', relPathDel, req.params.id, {
        name: path.basename(Key)
      });
      await portalS3().send(new DeleteObjectCommand({ Bucket: portalBucket(), Key }));
      scheduleDeletePortalVideoHls(portalS3(), portalBucket(), Key);
      invalidatePortalDlCachesForFile(req.params.id, Key);
      return res.status(204).send();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  app.use('/api/files', r);

  const guest = express.Router();
  guest.use(portalWasabiMiddleware);

  async function loadGuestShareRow(tkn) {
    const q = await aclPool.query(
      `SELECT * FROM portal_share_links
       WHERE token = $1
         AND revoked_at IS NULL
         AND expires_at > NOW()`,
      [String(tkn)]
    );
    return q.rows[0] || null;
  }

  async function validateGuestSession(guestToken, shareLinkId) {
    const q = await aclPool.query(
      `SELECT 1 FROM portal_share_guest_sessions WHERE guest_token = $1 AND share_link_id = $2`,
      [String(guestToken), String(shareLinkId)]
    );
    return q.rows.length > 0;
  }

  function readGuestTokenFromReq(req) {
    const q = req.query.s || req.query.session;
    return typeof q === 'string' ? q.trim() : '';
  }

  guest.get('/share/:token/meta', async (req, res) => {
    try {
      const row = await loadGuestShareRow(req.params.token);
      if (!row) return res.status(404).json({ error: 'Link not found (expired, revoked, or invalid)' });
      const linkKind = portalShareLinkKind(row);
      if (linkKind === 'signin') {
        return res.json({
          kind: 'signin',
          requiresSignIn: true,
          clientId: row.client_id,
          jobId: row.job_id,
          expiresAt: row.expires_at || null
        });
      }
      const interactive = linkKind === 'interactive';
      const gt = readGuestTokenFromReq(req);
      const unlocked = !interactive || (gt && (await validateGuestSession(gt, row.id)));
      return res.json({
        kind: linkKind || 'public',
        needsRegistration: interactive && !unlocked,
        clientId: row.client_id,
        jobId: row.job_id,
        expiresAt: row.expires_at || null
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  guest.post('/share/:token/register', express.json({ limit: '64kb' }), async (req, res) => {
    try {
      const row = await loadGuestShareRow(req.params.token);
      if (!row) return res.status(404).json({ error: 'Link not found (expired, revoked, or invalid)' });
      if (portalShareLinkKind(row) !== 'interactive') {
        return res.status(400).json({ error: 'This link does not require registration' });
      }
      const { email, firstName, lastName, role, company } = req.body || {};
      const em = String(email ?? '').trim();
      const fn = String(firstName ?? '').trim();
      const ln = String(lastName ?? '').trim();
      const roleStr = String(role ?? '')
        .trim()
        .slice(0, 160);
      const companyStr = String(company ?? '')
        .trim()
        .slice(0, 160);
      if (!isValidEmail(em)) return res.status(400).json({ error: 'Valid email is required' });
      if (fn.length < 1 || fn.length > 120) return res.status(400).json({ error: 'First name is required' });
      if (ln.length < 1 || ln.length > 120) return res.status(400).json({ error: 'Last name is required' });

      const guestToken = crypto.randomBytes(32).toString('base64url');
      const ip =
        String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '')
          .split(',')[0]
          .trim() || null;
      const ua = String(req.headers['user-agent'] || '').slice(0, 512) || null;

      await pool.query('BEGIN');
      try {
        await pool.query(
          `INSERT INTO portal_share_access_log (share_link_id, email, first_name, last_name, role, company, ip_inet, user_agent)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
          [row.id, em, fn, ln, roleStr, companyStr, ip, ua]
        );
        await pool.query(
          `INSERT INTO portal_share_guest_sessions (guest_token, share_link_id, email, first_name, last_name, role, company)
           VALUES ($1,$2,$3,$4,$5,$6,$7)`,
          [guestToken, row.id, em, fn, ln, roleStr, companyStr]
        );
        await pool.query('COMMIT');
      } catch (e) {
        await pool.query('ROLLBACK');
        throw e;
      }

      return res.json({ guestToken, ok: true });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(400).json({ error: msg });
    }
  });

  async function ensureGuestTreeAccess(req, shareRow) {
    if (portalShareLinkKind(shareRow) !== 'interactive') return true;
    const gt = readGuestTokenFromReq(req);
    if (!gt) return false;
    return validateGuestSession(gt, shareRow.id);
  }

  /**
   * @returns {Promise<{ ok: true, Key: string } | { ok: false, status: number, body: Record<string, unknown> }>}
   */
  async function guestShareAuthObjectKey(req, token, idParam) {
    const row = await loadGuestShareRow(token);
    if (!row) return { ok: false, status: 404, body: { error: 'Link not found (expired, revoked, or invalid)' } };
    if (portalShareLinkKind(row) === 'signin') {
      return { ok: false, status: 401, body: { error: 'Sign in required', requiresSignIn: true, kind: 'signin' } };
    }
    if (!(await ensureGuestTreeAccess(req, row))) {
      return { ok: false, status: 401, body: { error: 'Registration required', needsRegistration: true } };
    }
    const payload = row.payload || {};
    if (shareRowIsPlanPdfVirtual(row)) {
      const storageKey = planShareStorageKeyFromVirtualId(idParam);
      if (!storageKey) return { ok: false, status: 400, body: { error: 'Invalid id' } };
      if (!planShareAllowsVirtualKey(payload, storageKey)) {
        return { ok: false, status: 403, body: { error: 'Not included in this share' } };
      }
      return { ok: true, Key: storageKey };
    }
    const Key = idToKey(idParam);
    if (!isPortalClientsObjectKey(Key)) {
      return { ok: false, status: 400, body: { error: 'Invalid id' } };
    }
    const parsed = parseJobFromObjectKey(Key);
    if (!parsed || parsed.clientId !== String(row.client_id) || parsed.jobId !== String(row.job_id)) {
      return { ok: false, status: 403, body: { error: 'Forbidden' } };
    }
    const jobRoot = await resolveStorageRootForJob(aclPool, row.client_id, row.job_id, req);
    const pref = jobPrefix(String(row.client_id), String(row.job_id), jobRoot);
    const rel = Key.slice(pref.length);
    if (!sharePayloadAllowsFile(rel, keyToId(Key), payload)) {
      return { ok: false, status: 403, body: { error: 'Not included in this share' } };
    }
    return { ok: true, Key };
  }

  /** Guest/public share: presigned Wasabi GET (bytes bypass Render). */
  guest.get('/share/:token/presign/:id', async (req, res) => {
    try {
      if (PORTAL_PRESIGN_DISABLED) {
        return res.status(404).json({ error: 'Presigned playback disabled' });
      }
      const auth = await guestShareAuthObjectKey(req, req.params.token, req.params.id);
      if (!auth.ok) return res.status(auth.status).json(auth.body);
      try {
        await portalS3().send(new HeadObjectCommand({ Bucket: portalBucket(), Key: auth.Key }));
      } catch (he) {
        const hn = he && typeof he === 'object' && 'name' in he ? he.name : '';
        if (hn === 'NotFound' || hn === 'NoSuchKey' || he?.$metadata?.httpStatusCode === 404) {
          return res.status(404).json({ error: 'Not found' });
        }
        throw he;
      }
      const url = await presignPortalGetUrl(portalS3(), portalBucket(), auth.Key, PORTAL_PRESIGN_TTL_SECONDS);
      return res.json({ url, expiresIn: PORTAL_PRESIGN_TTL_SECONDS });
    } catch (e) {
      const name = e && typeof e === 'object' && 'name' in e ? e.name : '';
      if (name === 'NoSuchKey' || (e instanceof Error && e.message && e.message.includes('NoSuchKey'))) {
        return res.status(404).json({ error: 'Not found' });
      }
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  guest.get('/share/:token/tree', async (req, res) => {
    try {
      // #region agent log
      emitDebugLog({
        sessionId: 'bf0e49',
        runId: 'share-tree-runtime',
        hypothesisId: 'H3',
        location: 'portal-files.routes.js:/guest/share/:token/tree:entry',
        message: 'Entered guest share tree route',
        data: {
          tokenLen: String(req.params?.token || '').length,
          fnType: typeof shareRowIsPlanPdfVirtual
        },
        timestamp: Date.now()
      });
      // #endregion
      const row = await loadGuestShareRow(req.params.token);
      if (!row) return res.status(404).json({ error: 'Link not found (expired, revoked, or invalid)' });
      if (portalShareLinkKind(row) === 'signin') {
        return res.status(401).json({ error: 'Sign in required', requiresSignIn: true, kind: 'signin' });
      }
      if (!(await ensureGuestTreeAccess(req, row))) {
        return res.status(401).json({ error: 'Registration required', needsRegistration: true });
      }
      const payload = row.payload || {};
      if (shareRowIsPlanPdfVirtual(row)) {
        const virtualTree = planShareVirtualTree(payload);
        return res.json({
          ...virtualTree,
          shareMeta: payload && typeof payload === 'object' ? payload.shareMeta || null : null
        });
      }
      const jobRoot = await resolveStorageRootForJob(aclPool, row.client_id, row.job_id, req);
      const prefix = jobPrefix(String(row.client_id), String(row.job_id), jobRoot);
      let listPrefix = prefix;
      const subtreeRaw = String(req.query.pathPrefix ?? req.query.prefix ?? '').trim();
      if (subtreeRaw) {
        let rel;
        try {
          rel = normalizeRelPath(subtreeRaw);
        } catch (err) {
          const m = err instanceof Error ? err.message : String(err);
          return res.status(400).json({ error: m });
        }
        if (rel) listPrefix = `${prefix}${rel}/`;
      }
      const keys = await listAllKeys(portalS3(), portalBucket(), listPrefix);
      const full = buildTreeFromKeys(prefix, keys);
      let filtered = filterTreeForSharePayload(full, payload);
      filtered = filterHiddenPortalTreeForTenantClient(filtered, String(row.client_id));
      filtered = omitDailyReportProblemsTree(filtered);
      await mergeCompletedUploadSha256IntoTree(String(row.client_id), String(row.job_id), filtered);
      return res.json({
        ...filtered,
        shareMeta: payload && typeof payload === 'object' ? payload.shareMeta || null : null
      });
    } catch (e) {
      // #region agent log
      emitDebugLog({
        sessionId: 'bf0e49',
        runId: 'share-tree-runtime',
        hypothesisId: 'H4',
        location: 'portal-files.routes.js:/guest/share/:token/tree:catch',
        message: 'Guest share tree failed',
        data: {
          name: e && typeof e === 'object' && 'name' in e ? e.name : '',
          message: e instanceof Error ? e.message : String(e)
        },
        timestamp: Date.now()
      });
      // #endregion
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  guest.get('/share/:token/download/:id', async (req, res) => {
    try {
      if (!portalProxyDownloadAllowedOrJson(res)) return;
      const auth = await guestShareAuthObjectKey(req, req.params.token, req.params.id);
      if (!auth.ok) return res.status(auth.status).json(auth.body);
      return await sendPortalS3ObjectWithRanges(req, res, auth.Key, 'share');
    } catch (e) {
      const name = e && typeof e === 'object' && 'name' in e ? e.name : '';
      if (name === 'NoSuchKey' || (e instanceof Error && e.message && e.message.includes('NoSuchKey'))) {
        return res.status(404).json({ error: 'Not found' });
      }
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  guest.head('/share/:token/download/:id', async (req, res) => {
    try {
      if (!portalProxyDownloadAllowedOrJson(res)) return;
      const auth = await guestShareAuthObjectKey(req, req.params.token, req.params.id);
      if (!auth.ok) return res.status(auth.status).json(auth.body);
      return await sendPortalS3ObjectWithRanges(req, res, auth.Key, 'share');
    } catch (e) {
      const name = e && typeof e === 'object' && 'name' in e ? e.name : '';
      if (name === 'NoSuchKey' || (e instanceof Error && e.message && e.message.includes('NoSuchKey'))) {
        return res.status(404).json({ error: 'Not found' });
      }
      const msg = e instanceof Error ? e.message : String(e);
      return res.status(500).json({ error: msg });
    }
  });

  app.use('/api/guest', guest);
  console.log(
    '[portal-files] /api/files + /api/guest mounted (hybrid Wasabi: base + SaaS buckets via request host)'
  );
}

module.exports = {
  registerPortalFilesRoutes,
  relPathMatchesGrant,
  bestPathGrantForRelPath,
  normalizeGrantAccessMode,
  grantModeAllows
};
