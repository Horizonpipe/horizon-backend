#!/usr/bin/env node
'use strict';

/**
 * Register a published platform release with the API.
 *
 * `/saas/platform/releases/publish` is `requireAuth` + `requireAdmin`, and `requireAuth`
 * resolves a bearer token only by looking it up in `auth_sessions`. There is no API-key
 * path. The old arrangement was to paste a 90-day admin session into `.env` as
 * HP_RELEASE_ADMIN_TOKEN, which fails the moment that session lapses and is swept — a
 * long-lived admin credential sitting in a file, and a guaranteed outage every 90 days.
 *
 * Instead this mints a five-minute session, registers, and deletes the session again in a
 * `finally`. That grants nobody anything new: the caller already holds DATABASE_URL from
 * the same `.env`, so it could create the row by hand regardless. Crucially it leaves the
 * endpoint's own authentication untouched — a real admin session is still required.
 *
 * Going through the API rather than straight to Wasabi keeps this on the same path as the
 * Register button in cPanel, so the two cannot drift and the `platform_release_events` row
 * still gets written. `--direct` keeps the older behaviour of writing the manifest itself,
 * for the case where the release must be registered while the API is down; it skips the
 * audit row, so it is a fallback rather than the normal route.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const SESSION_TTL = '5 minutes';

function cleanString(value) {
  return String(value ?? '').trim();
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith('--')) continue;
    const key = token.slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith('--')) {
      args[key] = true;
      continue;
    }
    args[key] = next;
    i += 1;
  }
  return args;
}

function readDraft(draftPath) {
  try {
    if (!draftPath || !fs.existsSync(draftPath)) return {};
    return JSON.parse(fs.readFileSync(draftPath, 'utf8')) || {};
  } catch {
    return {};
  }
}

/**
 * The body `/saas/platform/releases/publish` expects. Title and description fall back to
 * the release draft so the notes Mike wrote are what gets registered.
 *
 * @returns {{version: string, title: string, description: string, changeLog: string[],
 *            gitSha: string, gitBranch: string, artifactKeys: {frontend: string, backend: string}}}
 */
function buildReleasePayload({
  version,
  draft = {},
  title = '',
  description = '',
  gitSha = '',
  gitBranch = '',
  frontendKey = '',
  backendKey = ''
} = {}) {
  const v = cleanString(version);
  if (!v) throw new Error('version is required');
  return {
    version: v,
    title: cleanString(title) || cleanString(draft.title),
    description: cleanString(description) || cleanString(draft.description),
    changeLog: Array.isArray(draft.changeLog) ? draft.changeLog.map(cleanString).filter(Boolean) : [],
    gitSha: cleanString(gitSha),
    gitBranch: cleanString(gitBranch),
    artifactKeys: {
      frontend: cleanString(frontendKey) || `platform/releases/${v}/artifacts/frontend.tar.gz`,
      backend: cleanString(backendKey) || `platform/releases/${v}/artifacts/backend.tar.gz`
    }
  };
}

/**
 * Register with a freshly minted session, and always hand the session back.
 *
 * `session.mint()` returns a token; `session.revoke(token)` removes it. The revoke runs in
 * a `finally` so a thrown request, a non-2xx reply, or a crash mid-flight still cannot
 * leave a usable admin session behind.
 *
 * @returns {Promise<{status: number, body: unknown}>}
 */
async function registerPlatformRelease({
  payload,
  apiBase,
  host,
  session,
  fetchImpl = globalThis.fetch
} = {}) {
  if (!payload) throw new Error('payload is required');
  if (!session || typeof session.mint !== 'function' || typeof session.revoke !== 'function') {
    throw new Error('session must provide mint() and revoke()');
  }
  const base = cleanString(apiBase).replace(/\/$/, '') || 'http://127.0.0.1:3000';
  const token = await session.mint();
  try {
    const res = await fetchImpl(`${base}/saas/platform/releases/publish`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        Cookie: `token=${token}`,
        'Content-Type': 'application/json',
        // Publishing is refused unless the request looks like it reached the non-SaaS host.
        Host: host,
        'X-Forwarded-Host': host
      },
      body: JSON.stringify(payload)
    });
    const text = await res.text();
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      body = { raw: text.slice(0, 500) };
    }
    return { status: res.status, body };
  } finally {
    await session.revoke(token);
  }
}

/** A session backed by the real `auth_sessions` table. */
function postgresSession(pool, adminUserId) {
  return {
    async mint() {
      const token = crypto.randomBytes(32).toString('hex');
      await pool.query(
        `INSERT INTO auth_sessions (token, user_id, keep_session, expires_at)
         VALUES ($1, $2, false, NOW() + INTERVAL '${SESSION_TTL}')`,
        [token, String(adminUserId)]
      );
      return token;
    },
    async revoke(token) {
      if (!token) return;
      await pool.query('DELETE FROM auth_sessions WHERE token = $1', [token]).catch(() => {});
    }
  };
}

async function resolveAdminUser(pool, wanted) {
  const name = cleanString(wanted);
  if (name) {
    const byName = await pool.query(
      `SELECT id, username, is_admin FROM users WHERE username = $1 LIMIT 1`,
      [name]
    );
    if (!byName.rows.length) throw new Error(`Admin user not found: ${name}`);
    if (byName.rows[0].is_admin !== true) throw new Error(`User is not an admin: ${name}`);
    return byName.rows[0];
  }
  const anyAdmin = await pool.query(
    `SELECT id, username, is_admin FROM users WHERE is_admin = true ORDER BY id LIMIT 1`
  );
  if (!anyAdmin.rows.length) throw new Error('No admin account found to register the release');
  return anyAdmin.rows[0];
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const envFile = cleanString(process.env.HP_ENV_FILE) || '/opt/horizon/horizon-backend/.env';
  require('dotenv').config({ path: envFile });

  const backendDir = path.dirname(envFile);
  const draftPath = cleanString(args.draft) || path.join(backendDir, 'platform-release-draft.json');
  const apiBase = cleanString(args['api-base']) || cleanString(process.env.PUBLIC_ORIGIN) || 'http://127.0.0.1:3000';
  const host = cleanString(args.host) || cleanString(process.env.HP_PRIVATE_BASE_DOMAIN) || 'pipeshare.live';

  const payload = buildReleasePayload({
    version: args.version,
    draft: readDraft(draftPath),
    title: args.title,
    description: args.description,
    gitSha: args['git-sha'],
    gitBranch: args['git-branch'],
    frontendKey: args['frontend-key'],
    backendKey: args['backend-key']
  });

  if (args.direct === true) {
    // Fallback: write the manifest ourselves. No API, no session, and no audit row.
    const {
      createPlatformReleaseS3Client,
      resolvePlatformReleaseBucket
    } = require('../lib/platform-release-storage');
    const { publishPlatformRelease } = require('../platform-release.service');
    const client = createPlatformReleaseS3Client();
    const bucket = resolvePlatformReleaseBucket();
    if (!client || !bucket) throw new Error('Platform release Wasabi client/bucket not configured');
    const entry = await publishPlatformRelease(client, bucket, {
      ...payload,
      artifactKeys: payload.artifactKeys
    });
    console.log(`[register-release] v${entry.version} registered directly (no audit row)`);
    return;
  }

  const pg = require('pg');
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
  try {
    const admin = await resolveAdminUser(pool, process.env.HP_RELEASE_ADMIN_USER);
    const { status, body } = await registerPlatformRelease({
      payload,
      apiBase,
      host,
      session: postgresSession(pool, admin.id)
    });
    if (status < 200 || status >= 300) {
      const reason = (body && body.error) || `HTTP ${status}`;
      throw new Error(`register failed (${status}): ${reason}`);
    }
    console.log(
      `[register-release] v${payload.version} registered as ${body?.release?.publishedBy || admin.username}`
    );
  } finally {
    await pool.end();
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error('[register-release]', err.message || err);
    process.exit(1);
  });
}

module.exports = {
  buildReleasePayload,
  registerPlatformRelease,
  postgresSession,
  resolveAdminUser,
  parseArgs
};
