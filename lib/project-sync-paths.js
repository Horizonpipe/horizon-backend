'use strict';

/**
 * PROJECT SYNC — the hidden Wasabi area, server side.
 *
 * Mirrors pipeshare-desktop/lib/project-sync-paths.mjs. Keep the two aligned;
 * scripts/project-sync-paths.test.mjs checks the shared rules.
 *
 * The whole feature lives under one top-level bucket prefix, `project-sync/`.
 * That placement is itself the protection: every wipe and cleanup tool on this
 * platform enumerates `clients/...`, `app-data/...`, `chat-uploads/...` or a
 * tenant root, so nothing under `project-sync/` is reachable from them. Portal
 * keys always start `clients/{clientId}/jobs/{jobId}/`, so the explorer cannot
 * see it either.
 *
 * `assertWipeSafeKeys` is the other half: any bulk delete must pipe its
 * candidate keys through it and will throw rather than remove one of these.
 */

const PROJECT_SYNC_ROOT = 'project-sync';
const PROJECT_SYNC_PROJECTS_FOLDER = 'projects';
const PROJECT_SYNC_BACKUPS_FOLDER = 'backups';
const HANDOFF_FOLDER = 'HANDOFF DOCUMENTS';
const CROSS_PLATFORM_FOLDER = 'Cross Platform Handoff';

const HANDOFF_AREAS = Object.freeze([
  'Android Builds',
  'Windows PC Builds',
  'iOS Builds - iPhone',
  'iOS Builds - iPad',
  'CORE WEBSITE',
  'Misc'
]);

/** Prefixes no bulk delete may ever enumerate. */
const PROJECT_SYNC_PROTECTED_PREFIXES = Object.freeze([PROJECT_SYNC_ROOT + '/']);

function normalizeKey(key) {
  return String(key === null || key === undefined ? '' : key)
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\/+/, '');
}

function isProtectedProjectSyncKey(key) {
  const normalized = normalizeKey(key).toLowerCase();
  if (!normalized) return false;
  if (normalized === PROJECT_SYNC_ROOT) return true;
  return PROJECT_SYNC_PROTECTED_PREFIXES.some((prefix) => normalized.startsWith(prefix.toLowerCase()));
}

/** Throws when a key inside the protected area reached a delete path. */
function assertWipeSafeKey(key) {
  if (isProtectedProjectSyncKey(key)) {
    throw new Error('PROJECT SYNC is protected from bulk deletion: ' + normalizeKey(key));
  }
  return key;
}

/** Same guard for a whole batch, reporting every offending key at once. */
function assertWipeSafeKeys(keys) {
  const blocked = [];
  for (const entry of keys || []) {
    const key = typeof entry === 'string' ? entry : entry && (entry.Key || entry.key);
    if (isProtectedProjectSyncKey(key)) blocked.push(normalizeKey(key));
  }
  if (blocked.length) {
    const shown = blocked.slice(0, 10).join(', ');
    const more = blocked.length > 10 ? ' (+' + (blocked.length - 10) + ' more)' : '';
    throw new Error('PROJECT SYNC is protected from bulk deletion: ' + shown + more);
  }
  return true;
}

/** Strip the protected area out of any listing that somehow reached it. */
function omitProjectSyncTree(tree) {
  if (!tree || typeof tree !== 'object') return tree;
  const keep = (row) => !isProtectedProjectSyncKey(row && row.path);
  return Object.assign({}, tree, {
    folders: (Array.isArray(tree.folders) ? tree.folders : []).filter(keep),
    files: (Array.isArray(tree.files) ? tree.files : []).filter(keep)
  });
}

function sanitizeSegment(value, fallback) {
  const cleaned = String(value === null || value === undefined ? '' : value)
    .trim()
    .replace(/[\\/]+/g, '_')
    .replace(/[^\w.\- ()[\]]+/g, '_')
    .replace(/[. ]+$/g, '')
    .slice(0, 120)
    .trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') return fallback || 'Unknown';
  return cleaned;
}

/**
 * A key the client asked us to write or read. Returns '' when it is not inside
 * the protected area or tries to traverse out of it.
 */
function sanitizeProjectSyncKey(key) {
  const raw = normalizeKey(key);
  if (!raw) return '';
  if (!isProtectedProjectSyncKey(raw)) return '';
  const parts = [];
  for (const part of raw.split('/')) {
    const segment = part.trim();
    if (!segment || segment === '.') continue;
    if (segment === '..') return '';
    parts.push(segment);
  }
  const joined = parts.join('/');
  if (!isProtectedProjectSyncKey(joined)) return '';
  return raw.endsWith('/') ? joined + '/' : joined;
}

function projectsPrefix() {
  return PROJECT_SYNC_ROOT + '/' + PROJECT_SYNC_PROJECTS_FOLDER + '/';
}

function backupsPrefix() {
  return PROJECT_SYNC_ROOT + '/' + PROJECT_SYNC_BACKUPS_FOLDER + '/';
}

function handoffPrefix() {
  return PROJECT_SYNC_ROOT + '/' + HANDOFF_FOLDER + '/';
}

function crossPlatformPrefix() {
  return handoffPrefix() + CROSS_PLATFORM_FOLDER + '/';
}

function handoffAreaPrefix(area) {
  const wanted = String(area || '').trim().toLowerCase();
  const match = HANDOFF_AREAS.find((name) => name.toLowerCase() === wanted) || 'Misc';
  return crossPlatformPrefix() + match + '/';
}

/** Every folder the hidden area must contain, in creation order. */
function projectSyncScaffoldPrefixes() {
  return [
    PROJECT_SYNC_ROOT + '/',
    projectsPrefix(),
    backupsPrefix(),
    handoffPrefix(),
    crossPlatformPrefix()
  ].concat(HANDOFF_AREAS.map((area) => handoffAreaPrefix(area)));
}

module.exports = {
  PROJECT_SYNC_ROOT,
  PROJECT_SYNC_PROJECTS_FOLDER,
  PROJECT_SYNC_BACKUPS_FOLDER,
  PROJECT_SYNC_PROTECTED_PREFIXES,
  HANDOFF_FOLDER,
  CROSS_PLATFORM_FOLDER,
  HANDOFF_AREAS,
  isProtectedProjectSyncKey,
  assertWipeSafeKey,
  assertWipeSafeKeys,
  omitProjectSyncTree,
  sanitizeSegment,
  sanitizeProjectSyncKey,
  projectsPrefix,
  backupsPrefix,
  handoffPrefix,
  crossPlatformPrefix,
  handoffAreaPrefix,
  projectSyncScaffoldPrefixes
};
