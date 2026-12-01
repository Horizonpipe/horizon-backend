/**
 * Registration of a published platform release: the payload the API is sent, and the
 * guarantee that the short-lived admin session minted to send it is always handed back.
 */
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { buildReleasePayload, registerPlatformRelease, parseArgs } = require(
  './register-platform-release.cjs'
);

const DRAFT = {
  title: 'Draft title',
  description: 'Draft description',
  changeLog: ['first thing', '  spaced thing  ', '', 'third thing']
};

/* ------------------------------------------------------------------ payload */

{
  assert.throws(() => buildReleasePayload({ version: '' }), /version is required/);
  assert.throws(() => buildReleasePayload({}), /version is required/);
}

{
  // The notes Mike wrote in the draft are what gets registered.
  const p = buildReleasePayload({ version: '1.2.3', draft: DRAFT });
  assert.equal(p.version, '1.2.3');
  assert.equal(p.title, 'Draft title');
  assert.equal(p.description, 'Draft description');
  assert.deepEqual(p.changeLog, ['first thing', 'spaced thing', 'third thing'], 'blank bullets dropped, rest trimmed');
  assert.equal(p.artifactKeys.frontend, 'platform/releases/1.2.3/artifacts/frontend.tar.gz');
  assert.equal(p.artifactKeys.backend, 'platform/releases/1.2.3/artifacts/backend.tar.gz');
}

{
  // An explicit title or description on the command line wins over the draft.
  const p = buildReleasePayload({
    version: '1.2.3',
    draft: DRAFT,
    title: 'Explicit',
    description: 'Explicit body',
    frontendKey: 'fe/key.tar.gz',
    backendKey: 'be/key.tar.gz',
    gitSha: 'abc1234',
    gitBranch: 'main'
  });
  assert.equal(p.title, 'Explicit');
  assert.equal(p.description, 'Explicit body');
  assert.equal(p.artifactKeys.frontend, 'fe/key.tar.gz');
  assert.equal(p.artifactKeys.backend, 'be/key.tar.gz');
  assert.equal(p.gitSha, 'abc1234');
  assert.equal(p.gitBranch, 'main');
}

{
  // A draft that is missing or malformed must not stop a release being registered.
  const p = buildReleasePayload({ version: '0.0.1', draft: {} });
  assert.equal(p.title, '');
  assert.deepEqual(p.changeLog, []);
}

/* ------------------------------------------------------------------ session */

function fakeSession() {
  const calls = { minted: [], revoked: [] };
  let n = 0;
  return {
    calls,
    mint: async () => {
      const t = `token-${(n += 1)}`;
      calls.minted.push(t);
      return t;
    },
    revoke: async (t) => {
      calls.revoked.push(t);
    }
  };
}

{
  // Happy path: the bearer token is the minted session, and it is removed afterwards.
  const session = fakeSession();
  let seen = null;
  const res = await registerPlatformRelease({
    payload: { version: '1.0.0' },
    apiBase: 'http://127.0.0.1:3000/',
    host: 'pipeshare.live',
    session,
    fetchImpl: async (url, init) => {
      seen = { url, init };
      return { status: 200, text: async () => JSON.stringify({ success: true, release: { version: '1.0.0' } }) };
    }
  });
  assert.equal(res.status, 200);
  assert.equal(res.body.success, true);
  assert.equal(seen.url, 'http://127.0.0.1:3000/saas/platform/releases/publish', 'trailing slash trimmed');
  assert.equal(seen.init.headers.Authorization, 'Bearer token-1');
  assert.equal(seen.init.headers.Host, 'pipeshare.live');
  assert.equal(seen.init.headers['X-Forwarded-Host'], 'pipeshare.live', 'publish is refused unless it looks non-SaaS');
  assert.deepEqual(JSON.parse(seen.init.body), { version: '1.0.0' });
  assert.deepEqual(session.calls.revoked, ['token-1'], 'session handed back on success');
}

{
  // A rejected publish still hands the session back.
  const session = fakeSession();
  const res = await registerPlatformRelease({
    payload: { version: '1.0.0' },
    apiBase: 'http://127.0.0.1:3000',
    host: 'pipeshare.live',
    session,
    fetchImpl: async () => ({ status: 400, text: async () => JSON.stringify({ error: 'Version 1.0.0 already exists' }) })
  });
  assert.equal(res.status, 400);
  assert.match(res.body.error, /already exists/);
  assert.deepEqual(session.calls.revoked, ['token-1'], 'session handed back on a 4xx');
}

{
  // The one that matters: a thrown request must never leave a usable admin session behind.
  const session = fakeSession();
  await assert.rejects(
    registerPlatformRelease({
      payload: { version: '1.0.0' },
      apiBase: 'http://127.0.0.1:3000',
      host: 'pipeshare.live',
      session,
      fetchImpl: async () => {
        throw new Error('connection refused');
      }
    }),
    /connection refused/
  );
  assert.deepEqual(session.calls.revoked, ['token-1'], 'session handed back even when the request throws');
}

{
  // A non-JSON reply (an nginx error page, say) is reported rather than crashing.
  const session = fakeSession();
  const res = await registerPlatformRelease({
    payload: { version: '1.0.0' },
    apiBase: 'http://127.0.0.1:3000',
    host: 'pipeshare.live',
    session,
    fetchImpl: async () => ({ status: 502, text: async () => '<html>502 Bad Gateway</html>' })
  });
  assert.equal(res.status, 502);
  assert.match(res.body.raw, /502 Bad Gateway/);
  assert.deepEqual(session.calls.revoked, ['token-1']);
}

{
  const session = fakeSession();
  await assert.rejects(
    registerPlatformRelease({ payload: null, session }),
    /payload is required/
  );
  assert.deepEqual(session.calls.minted, [], 'nothing is minted when the call is malformed');

  await assert.rejects(
    registerPlatformRelease({ payload: { version: '1.0.0' }, session: {} }),
    /mint\(\) and revoke\(\)/
  );
}

/* ------------------------------------------------------------------ arg parsing */

{
  const a = parseArgs(['--version', '0.0.9', '--draft', '/tmp/d.json', '--title', '', '--dry']);
  assert.equal(a.version, '0.0.9');
  assert.equal(a.draft, '/tmp/d.json');
  assert.equal(a.dry, true, 'a flag with no value reads as true');
  assert.equal(a.title, '', 'an explicitly empty value is kept, not swallowed');
}

console.log('platform-release-register.test.mjs: ok');
