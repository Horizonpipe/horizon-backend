'use strict';

/**
 * PROJECT SYNC — Mike-only routes over the hidden Wasabi folder.
 *
 * Every route here is gated twice:
 *   1. `requireAuth` — a real session
 *   2. `requireMikeOnly` — `looksLikeMike`, the same identity check the rest of
 *      the platform uses. Not "admins": this specific user. Hiding the tab in
 *      the UI is cosmetic; this is the enforcement.
 *
 * Keys are confined to the `project-sync/` prefix by `sanitizeProjectSyncKey`,
 * which rejects anything outside it and anything containing `..`. There is
 * deliberately no delete route: the hidden folder is the backup, and the same
 * prefix is refused by `assertWipeSafeKeys` in every bulk tool.
 */

const express = require('express');
const multer = require('multer');
const {
  DeleteObjectsCommand,
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand
} = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');
const { looksLikeMike } = require('./capabilities');
const { resolveStorageBackend } = require('./lib/portal-storage-backend');
const {
  HANDOFF_AREAS,
  PROJECT_SYNC_ROOT,
  assertWipeSafeKeys,
  isProtectedProjectSyncKey,
  projectSyncScaffoldPrefixes,
  sanitizeProjectSyncKey
} = require('./lib/project-sync-paths');

const FOLDER_MARKER = '.hp-folder';
/** Matches the desktop's PROXY_UPLOAD_MAX; anything larger uses a presigned PUT. */
const PROXY_UPLOAD_MAX = 24 * 1024 * 1024;
const PRESIGN_TTL_SECONDS = 15 * 60;
/** Cap the metadata back-fill so a huge listing cannot turn into 100k HEAD calls. */
const HEAD_BACKFILL_MAX = 2000;

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: PROXY_UPLOAD_MAX } });

/**
 * The one identity allowed anywhere near this folder.
 * Answers 404 rather than 403 so a user who may not see this folder does not
 * learn that it exists.
 */
function requireMikeOnly(req, res, next) {
  if (!looksLikeMike(req.user)) {
    return res.status(404).json({ success: false, error: 'Not found' });
  }
  return next();
}

function metaNumber(value) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function readMeta(metadata) {
  const meta = metadata && typeof metadata === 'object' ? metadata : {};
  return {
    hash: String(meta['content-hash'] || meta.contenthash || ''),
    sourceMtimeMs: metaNumber(meta['source-mtime-ms'] || meta.sourcemtimems),
    machineId: String(meta['machine-id'] || meta.machineid || '')
  };
}

/**
 * @param {import('express').Express} app
 * @param {{ requireAuth: Function }} deps
 */
function registerProjectSyncRoutes(app, deps) {
  const router = express.Router();
  const backendFor = (req) => resolveStorageBackend(req);

  router.use(deps.requireAuth, requireMikeOnly);

  /** Is the hidden folder there? */
  router.get('/status', async (req, res) => {
    const { s3, bucket } = backendFor(req);
    try {
      const page = await s3.send(
        new ListObjectsV2Command({ Bucket: bucket, Prefix: PROJECT_SYNC_ROOT + '/', MaxKeys: 1 })
      );
      return res.json({
        success: true,
        root: PROJECT_SYNC_ROOT + '/',
        bucket,
        exists: (page.KeyCount || 0) > 0,
        areas: HANDOFF_AREAS,
        protectedFromWipe: true
      });
    } catch (e) {
      return res.status(500).json({ success: false, error: e.message });
    }
  });

  /** Create the folder tree. Idempotent — markers are overwritten in place. */
  router.post('/scaffold', async (req, res) => {
    const { s3, bucket } = backendFor(req);
    try {
      const created = [];
      for (const prefix of projectSyncScaffoldPrefixes()) {
        await s3.send(
          new PutObjectCommand({
            Bucket: bucket,
            Key: prefix + FOLDER_MARKER,
            Body: '',
            ContentType: 'application/octet-stream'
          })
        );
        created.push(prefix);
      }
      return res.json({ success: true, created });
    } catch (e) {
      return res.status(500).json({ success: false, error: e.message });
    }
  });

  /**
   * Objects under one prefix, with the metadata the desktop's newer-file rule
   * needs: the content hash and the mtime the file had on the machine that
   * uploaded it.
   */
  router.get('/list', async (req, res) => {
    const { s3, bucket } = backendFor(req);
    const prefix = sanitizeProjectSyncKey(req.query.prefix || PROJECT_SYNC_ROOT + '/');
    if (!prefix) {
      return res.status(400).json({ success: false, error: 'prefix must be inside the hidden folder' });
    }
    const listPrefix = prefix.endsWith('/') ? prefix : prefix + '/';
    try {
      const objects = [];
      let token;
      do {
        const page = await s3.send(
          new ListObjectsV2Command({
            Bucket: bucket,
            Prefix: listPrefix,
            ContinuationToken: token,
            MaxKeys: 1000
          })
        );
        for (const row of page.Contents || []) {
          const key = String(row.Key || '');
          const relPath = key.slice(listPrefix.length);
          if (!relPath || relPath.endsWith(FOLDER_MARKER)) continue;
          objects.push({
            key,
            relPath,
            size: Number(row.Size) || 0,
            lastModifiedMs: row.LastModified ? new Date(row.LastModified).getTime() : 0,
            etag: String(row.ETag || '').replace(/"/g, ''),
            hash: '',
            sourceMtimeMs: 0,
            machineId: ''
          });
        }
        token = page.IsTruncated ? page.NextContinuationToken : undefined;
      } while (token);

      // ListObjectsV2 never returns user metadata, so the hash and source mtime
      // come from a HEAD per object. Without them the desktop would fall back to
      // upload time for every comparison.
      const needHead = objects.slice(0, HEAD_BACKFILL_MAX);
      const workers = 12;
      let next = 0;
      await Promise.all(
        Array.from({ length: Math.min(workers, needHead.length) }, async () => {
          for (;;) {
            const i = next++;
            if (i >= needHead.length) return;
            const row = needHead[i];
            try {
              const head = await s3.send(new HeadObjectCommand({ Bucket: bucket, Key: row.key }));
              Object.assign(row, readMeta(head.Metadata));
            } catch {
              /* a missing head just means the rule falls back to upload time */
            }
          }
        })
      );

      return res.json({
        success: true,
        prefix: listPrefix,
        count: objects.length,
        truncatedMetadata: objects.length > HEAD_BACKFILL_MAX,
        objects
      });
    } catch (e) {
      return res.status(500).json({ success: false, error: e.message });
    }
  });

  /** Proxied upload for ordinary project files. Overwrites the key in place. */
  router.post('/upload', upload.single('file'), async (req, res) => {
    const { s3, bucket } = backendFor(req);
    const key = sanitizeProjectSyncKey(req.body && req.body.key);
    if (!key || key.endsWith('/')) {
      return res.status(400).json({ success: false, error: 'key must be a file inside the hidden folder' });
    }
    if (!req.file || !req.file.buffer) {
      return res.status(400).json({ success: false, error: 'no file' });
    }
    try {
      await s3.send(
        new PutObjectCommand({
          Bucket: bucket,
          Key: key,
          Body: req.file.buffer,
          ContentType: req.file.mimetype || 'application/octet-stream',
          Metadata: {
            'content-hash': String((req.body && req.body.contentHash) || ''),
            'source-mtime-ms': String((req.body && req.body.sourceMtimeMs) || '0'),
            'machine-id': String((req.body && req.body.machineId) || '')
          }
        })
      );
      return res.json({ success: true, key, size: req.file.buffer.length });
    } catch (e) {
      return res.status(500).json({ success: false, error: e.message });
    }
  });

  /**
   * Presigned PUT for anything over the proxy limit — mainly SEND TO BACKUP
   * zips. The metadata headers are part of the signature, so the client must
   * send back exactly the headers returned here.
   */
  router.post('/presign-put', async (req, res) => {
    const { s3, bucket } = backendFor(req);
    const key = sanitizeProjectSyncKey(req.body && req.body.key);
    if (!key || key.endsWith('/')) {
      return res.status(400).json({ success: false, error: 'key must be a file inside the hidden folder' });
    }
    const metadata = {
      'content-hash': String((req.body && req.body.contentHash) || ''),
      'source-mtime-ms': String((req.body && req.body.sourceMtimeMs) || '0'),
      'machine-id': String((req.body && req.body.machineId) || '')
    };
    try {
      const url = await getSignedUrl(
        s3,
        new PutObjectCommand({
          Bucket: bucket,
          Key: key,
          ContentType: 'application/octet-stream',
          Metadata: metadata
        }),
        { expiresIn: PRESIGN_TTL_SECONDS }
      );
      return res.json({
        success: true,
        key,
        url,
        headers: {
          'Content-Type': 'application/octet-stream',
          'x-amz-meta-content-hash': metadata['content-hash'],
          'x-amz-meta-source-mtime-ms': metadata['source-mtime-ms'],
          'x-amz-meta-machine-id': metadata['machine-id']
        },
        expiresIn: PRESIGN_TTL_SECONDS
      });
    } catch (e) {
      return res.status(500).json({ success: false, error: e.message });
    }
  });

  /** Stream one object back to the desktop. */
  router.get('/download', async (req, res) => {
    const { s3, bucket } = backendFor(req);
    const key = sanitizeProjectSyncKey(req.query.key);
    if (!key || key.endsWith('/')) {
      return res.status(400).json({ success: false, error: 'key must be a file inside the hidden folder' });
    }
    try {
      const object = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
      const meta = readMeta(object.Metadata);
      res.setHeader('Content-Type', object.ContentType || 'application/octet-stream');
      if (object.ContentLength) res.setHeader('Content-Length', String(object.ContentLength));
      if (meta.hash) res.setHeader('X-Content-Hash', meta.hash);
      if (meta.sourceMtimeMs) res.setHeader('X-Source-Mtime-Ms', String(meta.sourceMtimeMs));
      return object.Body.pipe(res);
    } catch (e) {
      const status = e && e.$metadata && e.$metadata.httpStatusCode;
      const code = e && (e.name === 'NoSuchKey' || status === 404) ? 404 : 500;
      return res.status(code).json({ success: false, error: e.message });
    }
  });

  /** A time-limited link, for opening a backup zip from a browser. */
  router.get('/presign-get', async (req, res) => {
    const { s3, bucket } = backendFor(req);
    const key = sanitizeProjectSyncKey(req.query.key);
    if (!key || key.endsWith('/')) {
      return res.status(400).json({ success: false, error: 'key must be a file inside the hidden folder' });
    }
    try {
      const url = await getSignedUrl(s3, new GetObjectCommand({ Bucket: bucket, Key: key }), {
        expiresIn: PRESIGN_TTL_SECONDS
      });
      return res.json({ success: true, key, url, expiresIn: PRESIGN_TTL_SECONDS });
    } catch (e) {
      return res.status(500).json({ success: false, error: e.message });
    }
  });

  app.use('/api/project-sync', router);
  app.use('/project-sync', router);
}

/**
 * The guard every bulk delete must call before sending a DeleteObjects batch.
 * Exported so wipe and cleanup scripts import it rather than reimplementing a
 * prefix list that can drift.
 */
function assertBulkDeleteIsSafe(keys) {
  return assertWipeSafeKeys(keys);
}

/**
 * Drop-in replacement for a raw DeleteObjects send. Refuses the whole batch if
 * any key is inside the hidden folder, which is the behaviour we want: a wipe
 * that reached one protected key has a wrong filter and an unknown blast radius.
 */
async function deleteObjectsGuarded(s3, bucket, keys) {
  const list = (Array.isArray(keys) ? keys : [])
    .map((entry) => (typeof entry === 'string' ? entry : entry && (entry.Key || entry.key)))
    .filter(Boolean);
  assertWipeSafeKeys(list);
  if (!list.length) return { Deleted: [], Errors: [] };
  return s3.send(
    new DeleteObjectsCommand({
      Bucket: bucket,
      Delete: { Objects: list.map((Key) => ({ Key })), Quiet: true }
    })
  );
}

module.exports = {
  registerProjectSyncRoutes,
  requireMikeOnly,
  assertBulkDeleteIsSafe,
  deleteObjectsGuarded,
  isProtectedProjectSyncKey
};
