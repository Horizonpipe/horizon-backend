import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  HANDOFF_AREAS,
  PROJECT_SYNC_ROOT,
  assertWipeSafeKey,
  assertWipeSafeKeys,
  crossPlatformPrefix,
  handoffAreaPrefix,
  handoffPrefix,
  isProtectedProjectSyncKey,
  omitProjectSyncTree,
  projectSyncScaffoldPrefixes,
  sanitizeProjectSyncKey
} = require('../lib/project-sync-paths.js');
const {
  assertBulkDeleteIsSafe,
  requireMikeOnly
} = require('../project-sync.routes.js');

/* ------------------------------------------------- the protected prefix --- */

assert.equal(PROJECT_SYNC_ROOT, 'project-sync');
assert.equal(isProtectedProjectSyncKey('project-sync/projects/a/b.txt'), true);
assert.equal(isProtectedProjectSyncKey('project-sync/HANDOFF DOCUMENTS/INDEX.json'), true);
assert.equal(isProtectedProjectSyncKey('/project-sync/x'), true);
assert.equal(isProtectedProjectSyncKey('PROJECT-SYNC/x'), true);
assert.equal(isProtectedProjectSyncKey('project-sync'), true);
// A prefix that merely starts with the same letters is not protected.
assert.equal(isProtectedProjectSyncKey('project-syncthing/x'), false);
// Nothing the portal or the wipe tooling addresses is protected.
assert.equal(isProtectedProjectSyncKey('clients/portal-users/jobs/2/a.mp4'), false);
assert.equal(isProtectedProjectSyncKey('app-data/x.json'), false);
assert.equal(isProtectedProjectSyncKey('chat-uploads/abc/x'), false);
assert.equal(isProtectedProjectSyncKey('tenants/acme/x'), false);
assert.equal(isProtectedProjectSyncKey(''), false);

/* ---------------------------------------------------- the wipe guard ------ */

assert.throws(() => assertWipeSafeKey('project-sync/a'), /protected from bulk deletion/);
assert.equal(assertWipeSafeKey('clients/portal-users/a'), 'clients/portal-users/a');

// The whole batch is refused when any one key is protected: a wipe that reached
// one of these has a wrong filter and an unknown blast radius.
assert.throws(
  () => assertWipeSafeKeys(['clients/portal-users/a', { Key: 'project-sync/b' }]),
  /project-sync\/b/
);
assert.equal(assertWipeSafeKeys(['clients/portal-users/a', 'app-data/b']), true);
assert.equal(assertWipeSafeKeys([]), true);
assert.throws(() => assertBulkDeleteIsSafe(['project-sync/HANDOFF DOCUMENTS/INDEX.json']), /protected/);

/* ------------------------------------------- keys the client may address -- */

assert.equal(sanitizeProjectSyncKey('project-sync/projects/a/b.txt'), 'project-sync/projects/a/b.txt');
assert.equal(sanitizeProjectSyncKey('project-sync/projects/'), 'project-sync/projects/');
// Outside the hidden folder is refused outright.
assert.equal(sanitizeProjectSyncKey('clients/portal-users/a'), '');
assert.equal(sanitizeProjectSyncKey('../../etc/passwd'), '');
// Traversal that would climb out of the hidden folder is refused.
assert.equal(sanitizeProjectSyncKey('project-sync/../clients/a'), '');
assert.equal(sanitizeProjectSyncKey('project-sync/projects/../../app-data/x'), '');
assert.equal(sanitizeProjectSyncKey(''), '');

/* ------------------------------------------------------- the folder tree -- */

assert.equal(handoffPrefix(), 'project-sync/HANDOFF DOCUMENTS/');
assert.equal(crossPlatformPrefix(), 'project-sync/HANDOFF DOCUMENTS/Cross Platform Handoff/');
assert.deepEqual(HANDOFF_AREAS, [
  'Android Builds',
  'Windows PC Builds',
  'iOS Builds - iPhone',
  'iOS Builds - iPad',
  'CORE WEBSITE',
  'Misc'
]);
assert.equal(
  handoffAreaPrefix('CORE WEBSITE'),
  'project-sync/HANDOFF DOCUMENTS/Cross Platform Handoff/CORE WEBSITE/'
);
assert.equal(
  handoffAreaPrefix('nonsense'),
  'project-sync/HANDOFF DOCUMENTS/Cross Platform Handoff/Misc/'
);

const scaffold = projectSyncScaffoldPrefixes();
assert.equal(scaffold.length, 5 + HANDOFF_AREAS.length);
for (const prefix of scaffold) {
  assert.equal(isProtectedProjectSyncKey(prefix), true, `${prefix} must be protected`);
}

/* --------------------------------------------- hidden from any listing ---- */

const filtered = omitProjectSyncTree({
  folders: [{ path: 'project-sync' }, { path: 'Jobs/Creek' }],
  files: [{ path: 'project-sync/projects/a/b.txt' }, { path: 'Jobs/Creek/v.mp4' }]
});
assert.deepEqual(filtered.folders.map((row) => row.path), ['Jobs/Creek']);
assert.deepEqual(filtered.files.map((row) => row.path), ['Jobs/Creek/v.mp4']);

/* ------------------------------------------------- the server-side gate --- */

function denies(user) {
  let status = 0;
  let body = null;
  let passed = false;
  requireMikeOnly(
    { user },
    {
      status(code) {
        status = code;
        return this;
      },
      json(payload) {
        body = payload;
        return this;
      }
    },
    () => {
      passed = true;
    }
  );
  return { status, body, passed };
}

// Mike, by any of the identifiers the platform already recognises.
assert.equal(denies({ username: 'mik' }).passed, true);
assert.equal(denies({ displayName: 'Mike Strickland' }).passed, true);
assert.equal(denies({ email: 'mike@horizonpipe.com' }).passed, true);

// Nobody else — including other admins and SaaS owners.
for (const user of [
  null,
  { username: 'someone' },
  { username: 'someone', isAdmin: true },
  { username: 'admin2', employeeRole: 'superadmin', isAdmin: true },
  { username: 'owner', saasTenantOwner: true },
  { username: 'owner', capabilities: { canManagePortalExtras: true, canAccessAdminPanel: true } }
]) {
  const result = denies(user);
  assert.equal(result.passed, false, `${JSON.stringify(user)} must not reach PROJECT SYNC`);
  // 404, not 403: a user who may not see this folder should not learn it exists.
  assert.equal(result.status, 404);
  assert.equal(result.body.error, 'Not found');
}

console.log('project-sync-paths.test.mjs: all assertions passed');
