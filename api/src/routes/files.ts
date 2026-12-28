import { Router, Request, Response } from 'express';
import { Readable } from 'stream';
import { requireAuth, requirePermission } from '../auth/middleware';
import {
  FileRepoError,
  MAX_FILE_NAME_LEN,
  RepoFileBulkOp,
  addRepoFile,
  bulkRepoFiles,
  deleteRepoFile,
  getRepoFile,
  listRepoFiles,
  listRepoFileTags,
  listRepoFileUses,
  openRepoFile,
  recordRepoFileUse,
  sanitizeCategory,
  setRepoFileTags,
  updateRepoFileMeta,
} from '../fileRepo';
import { defaultFileRepoProviderId, listFileRepoProviders } from '../fileRepoBroker';
import {
  RetentionError,
  applyPolicyToMatching,
  createRetentionPolicy,
  deleteRetentionPolicy,
  listRetentionPolicies,
  resolveUploadPolicyId,
  setFileRetentionPolicy,
  sweepFileRepoRetention,
  updateRetentionPolicy,
} from '../fileRepoRetention';

/**
 * Central file repository routes.
 *
 * TWO routers:
 *   - filesRouter (PUBLIC, mounted after the OpenAPI validator): JWT + page
 *     permissions. The webapp's Files page lists/uploads/downloads/deletes repo
 *     files here. Uploads are RAW octet-stream bodies with `x-file-name` /
 *     `x-file-category` / `x-file-tags` headers — no multipart parser needed and
 *     multi-GB ISOs stream straight through (express.json only touches
 *     application/json). Tags are FLAT metadata for grouping/filtering by the
 *     feature that produced a file — never part of the storage path, so they
 *     stay portable across filesystem/S3/cloud file-repo backends.
 *   - internalFileRepoRouter (INTERNAL, mounted BEFORE the OpenAPI validator):
 *     gated by the shared x-plugin-api-key. Plugins do repo CRUD here (SDK
 *     createFileRepoClient) — they NEVER touch the volume or the database.
 *
 * The API is the ONLY component that reads/writes the repo volume + metadata;
 * plugins push files onto devices via their own native transport after fetching
 * them through /plugin/files/:id/content.
 */

/** The bulk ops accepted by POST /files/bulk (validated before hitting the service). */
const BULK_OPS: readonly RepoFileBulkOp[] = ['add-tags', 'remove-tags', 'set-category', 'delete'];

function readNameHeader(req: Request): string {
  const raw = req.headers['x-file-name'];
  const name = Array.isArray(raw) ? (raw[0] ?? '') : (raw ?? '');
  return String(name).trim();
}

function readCategoryHeader(req: Request): string | undefined {
  const raw = req.headers['x-file-category'];
  const cat = Array.isArray(raw) ? (raw[0] ?? '') : (raw ?? '');
  const c = String(cat).trim();
  return c.length > 0 ? c.slice(0, 40) : undefined;
}

/** Optional comma-separated flat tag list from an upload request (`x-file-tags`). */
function readTagsHeader(req: Request): string[] | undefined {
  const raw = req.headers['x-file-tags'];
  const s = Array.isArray(raw) ? String(raw[0] ?? '') : String(raw ?? '');
  const parts = s.split(',').map((p) => p.trim()).filter(Boolean);
  return parts.length > 0 ? parts.slice(0, 20) : undefined;
}

/** Optional explicit file-repo provider id (multi-segment repos). Omitted = default. */
function readProviderHeader(req: Request): string | null {
  const raw = req.headers['x-file-provider'];
  const p = Array.isArray(raw) ? (raw[0] ?? '') : String(raw ?? '').trim();
  return p.length > 0 ? p.slice(0, 128) : null;
}

/** Optional explicit retention policy id (x-file-retention-policy). Omitted = system default. */
function readRetentionPolicyHeader(req: Request): string | null {
  const raw = req.headers['x-file-retention-policy'];
  const p = Array.isArray(raw) ? (raw[0] ?? '') : String(raw ?? '').trim();
  return p.length > 0 ? p.slice(0, 128) : null;
}

function isJsonBody(req: Request): boolean {
  const ct = String(req.headers['content-type'] ?? '');
  return ct.includes('application/json');
}

/** Maps a retention-module error to its HTTP status (same shape as FileRepoError). */
function sendRetentionError(res: Response, err: unknown): void {
  if (err instanceof RetentionError) res.status(err.status).json({ error: err.message });
  else throw err;
}

// ---------------------------------------------------------------------------
// PUBLIC — /files (webapp Files page)
// ---------------------------------------------------------------------------

export const filesRouter = Router();

// GET /files — list repo files, newest first. Optional ?category= and/or ?tag= filter.
filesRouter.get('/files', requireAuth, requirePermission('files:read'), async (req: Request, res: Response) => {
  try {
    const category = typeof req.query.category === 'string' && req.query.category !== '' ? req.query.category : undefined;
    const tag = typeof req.query.tag === 'string' && req.query.tag !== '' ? req.query.tag : undefined;
    const files = await listRepoFiles(category, tag);
    res.status(200).json({ files });
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// GET /files/providers — the registered file-repo backends + online state, plus
// the effective default (what new uploads go to when no repo is picked). Feeds
// the Files page's upload-into picker AND the webapp action-form/rule-builder
// pickers, which render for users holding plugins:read but NOT files:read — so
// this route is requireAuth only. The payload is plugin-registration metadata
// (id/name/endpoint/online/default — no file names, sizes or paths), the same
// visibility class GET /plugins already returns under plugins:read.
filesRouter.get('/files/providers', requireAuth, async (_req: Request, res: Response) => {
  try {
    const [providers, defaultProviderId] = await Promise.all([listFileRepoProviders(), defaultFileRepoProviderId()]);
    res.status(200).json({ providers, defaultProviderId });
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// GET /files/tags — distinct tags across all repo files (filter chips for the
// Files page). MUST be registered before /files/:id so 'tags' is not captured
// as a file id. Read-only, files:read only.
filesRouter.get('/files/tags', requireAuth, requirePermission('files:read'), async (_req: Request, res: Response) => {
  try {
    const tags = await listRepoFileTags();
    res.status(200).json({ tags });
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// POST /files — upload a file. RAW octet-stream body + x-file-name header
// (+ optional x-file-category). Identical content is deduped (existing row
// returned, `deduplicated: true`); same name + different content gets a suffix.
filesRouter.post('/files', requireAuth, requirePermission('files:write'), async (req: Request, res: Response) => {
  if (isJsonBody(req)) {
    res.status(400).json({ error: 'Uploads must be sent as application/octet-stream with an x-file-name header' });
    return;
  }
  const name = readNameHeader(req);
  if (!name) {
    res.status(400).json({ error: 'Missing x-file-name header (the original file name)' });
    return;
  }
  if (name.length > MAX_FILE_NAME_LEN) {
    res.status(400).json({ error: `File name must be at most ${MAX_FILE_NAME_LEN} characters` });
    return;
  }
  try {
    const uploadedBy = typeof req.user?.sub === 'string' ? req.user.sub : null;
    // Stream the request body straight into storage (no in-memory buffering).
    // An optional x-file-provider header targets a specific file-repo instance.
    const { entry, deduplicated } = await addRepoFile({
      data: req as unknown as Readable,
      name,
      category: readCategoryHeader(req),
      tags: readTagsHeader(req),
      uploadedBy,
      providerId: readProviderHeader(req),
    });
    res.status(201).json({ file: entry, deduplicated });
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// ---------------------------------------------------------------------------
// PUBLIC — /files/retention* (retention lifecycle templates; MUST be registered
// before the /files/:id routes so 'retention-policies' is not captured as :id)
// ---------------------------------------------------------------------------

// GET /files/retention-policies — all retention policies + assigned file counts.
// Also feeds the webapp's action-form/rule-builder retention pickers, which render
// for users holding plugins:read but NOT files:read — so this route is requireAuth
// only, mirroring the GET /files/providers relaxation above. The payload is template
// metadata + aggregate file counts (no file names, sizes or paths).
filesRouter.get('/files/retention-policies', requireAuth, async (_req: Request, res: Response) => {
  try {
    const policies = await listRetentionPolicies();
    res.status(200).json({ policies });
  } catch (err) {
    sendRetentionError(res, err);
  }
});

// POST /files/retention-policies — create a policy template.
filesRouter.post('/files/retention-policies', requireAuth, requirePermission('files:write'), async (req: Request, res: Response) => {
  try {
    const policy = await createRetentionPolicy(req.body ?? {});
    res.status(201).json({ policy });
  } catch (err) {
    sendRetentionError(res, err);
  }
});

// PATCH /files/retention-policies/:id — update a policy (partial).
filesRouter.patch('/files/retention-policies/:id', requireAuth, requirePermission('files:write'), async (req: Request, res: Response) => {
  try {
    const policy = await updateRetentionPolicy(String(req.params.id ?? ''), req.body ?? {});
    res.status(200).json({ policy });
  } catch (err) {
    sendRetentionError(res, err);
  }
});

// DELETE /files/retention-policies/:id — delete a policy. Its files are UNASSIGNED
// (kept forever), never deleted; the default pointer is cleared if it referenced it.
filesRouter.delete('/files/retention-policies/:id', requireAuth, requirePermission('files:write'), async (req: Request, res: Response) => {
  try {
    await deleteRetentionPolicy(String(req.params.id ?? ''));
    res.status(204).end();
  } catch (err) {
    sendRetentionError(res, err);
  }
});

// POST /files/retention-policies/:id/apply — bulk-assign the policy to currently
// UNASSIGNED files matching its matchers (body may override category/namePattern).
filesRouter.post('/files/retention-policies/:id/apply', requireAuth, requirePermission('files:write'), async (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as { category?: string | null; namePattern?: string | null };
    const result = await applyPolicyToMatching(String(req.params.id ?? ''), body);
    res.status(200).json(result);
  } catch (err) {
    sendRetentionError(res, err);
  }
});

// POST /files/retention/sweep — run the retention sweep NOW (same code path as
// the hourly worker; also reachable from automations via internal kind 'retentionSweep').
filesRouter.post('/files/retention/sweep', requireAuth, requirePermission('files:write'), async (_req: Request, res: Response) => {
  try {
    const result = await sweepFileRepoRetention();
    res.status(200).json(result);
  } catch (err) {
    sendRetentionError(res, err);
  }
});

// PATCH /files/:id/retention — assign (or clear with null) the retention policy of one file.
filesRouter.patch('/files/:id/retention', requireAuth, requirePermission('files:write'), async (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as { policyId?: string | null };
    await setFileRetentionPolicy(String(req.params.id ?? ''), body.policyId ?? null);
    const file = await getRepoFile(String(req.params.id ?? ''));
    if (!file) return void res.status(404).json({ error: 'File not found' });
    res.status(200).json({ file });
  } catch (err) {
    sendRetentionError(res, err);
  }
});

// PATCH /files/:id/tags — replace the flat tag list of one file
// (body { tags: string[] } — sanitized server-side; [] clears all).
filesRouter.patch('/files/:id/tags', requireAuth, requirePermission('files:write'), async (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as { tags?: unknown };
    const tags = Array.isArray(body.tags) ? body.tags.map((t) => String(t)) : [];
    const file = await setRepoFileTags(String(req.params.id ?? ''), tags);
    res.status(200).json({ file });
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// POST /files/bulk — bulk operations on selected files (Files page selection
// bar). Body: { ids: string[], op, tags?: string[], category?: string } with
// op one of 'add-tags' | 'remove-tags' | 'set-category' | 'delete'. Returns
// { affected } — how many files were actually changed/deleted.
filesRouter.post('/files/bulk', requireAuth, requirePermission('files:write'), async (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as { ids?: unknown; op?: unknown; tags?: unknown; category?: unknown };
    const ids = Array.isArray(body.ids) ? body.ids.map((i) => String(i)) : [];
    const op = typeof body.op === 'string' ? body.op : '';
    if (!BULK_OPS.includes(op as RepoFileBulkOp)) {
      res.status(400).json({ error: `op must be one of: ${BULK_OPS.join(', ')}` });
      return;
    }
    const tags = Array.isArray(body.tags) ? body.tags.map((t) => String(t)) : undefined;
    const category = typeof body.category === 'string' ? body.category : undefined;
    const result = await bulkRepoFiles(ids, op as RepoFileBulkOp, { tags, category });
    res.status(200).json(result);
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// PATCH /files/:id — rename and/or recategorize one file. METADATA ONLY — the
// stored bytes are never touched (provider blobs are content-addressed by
// sha256, local files resolve via storagePath). Body { name?, category? }.
filesRouter.patch('/files/:id', requireAuth, requirePermission('files:write'), async (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as { name?: unknown; category?: unknown };
    const file = await updateRepoFileMeta(String(req.params.id ?? ''), {
      name: typeof body.name === 'string' ? body.name : undefined,
      category: typeof body.category === 'string' ? body.category : undefined,
    });
    res.status(200).json({ file });
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// GET /files/:id — download a repo file (raw bytes, Content-Disposition
// attachment). Records a usage row for the audit trail.
filesRouter.get('/files/:id', requireAuth, requirePermission('files:read'), async (req: Request, res: Response) => {
  try {
    const opened = await openRepoFile(String(req.params.id ?? ''));
    if (!opened) {
      res.status(404).json({ error: 'File not found or its content is missing from the repo volume' });
      return;
    }
    void recordRepoFileUse(opened.entry.id, { usedBy: req.user?.sub ?? null }).catch(() => undefined); // audit only
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="${opened.entry.name.replace(/"/g, '')}"`
    );
    if (opened.entry.sizeBytes > 0) res.setHeader('Content-Length', String(opened.entry.sizeBytes));
    opened.stream.pipe(res);
    opened.stream.on('error', () => {
      if (!res.headersSent) res.status(502).json({ error: 'Failed to stream the file' });
      else res.destroy();
    });
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// GET /files/:id/uses — the usage audit trail for one file (newest first).
filesRouter.get('/files/:id/uses', requireAuth, requirePermission('files:read'), async (req: Request, res: Response) => {
  try {
    const entry = await getRepoFile(String(req.params.id ?? ''));
    if (!entry) {
      res.status(404).json({ error: 'File not found' });
      return;
    }
    const uses = await listRepoFileUses(entry.id);
    res.status(200).json({ fileId: entry.id, uses });
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// DELETE /files/:id — remove a file (content + metadata). Usage rows are kept.
filesRouter.delete('/files/:id', requireAuth, requirePermission('files:write'), async (req: Request, res: Response) => {
  try {
    await deleteRepoFile(String(req.params.id ?? ''));
    res.status(204).end();
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// ---------------------------------------------------------------------------
// INTERNAL — /plugin/files/* (plugins, x-plugin-api-key)
// ---------------------------------------------------------------------------

export const internalFileRepoRouter = Router();

const pluginAuth = (req: Request, res: Response, next: () => void): void => {
  if (req.headers['x-plugin-api-key'] !== process.env.PLUGIN_API_KEY) {
    res.status(403).json({ error: 'Forbidden: Invalid plugin API key' });
    return;
  }
  next();
};

// GET /plugin/files — list repo files for a plugin (optional ?category= and/or ?tag=).
internalFileRepoRouter.get('/plugin/files', pluginAuth, async (req: Request, res: Response) => {
  try {
    const category = typeof req.query.category === 'string' && req.query.category !== '' ? req.query.category : undefined;
    const tag = typeof req.query.tag === 'string' && req.query.tag !== '' ? req.query.tag : undefined;
    const files = await listRepoFiles(category, tag);
    res.status(200).json({ files });
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// POST /plugin/files — a plugin adds a file to the repo (raw octet-stream +
// x-file-name header, same contract as the public upload). E.g. a firmware
// image the plugin downloaded from a vendor feed on behalf of a device.
/**
 * The internal upload handler — exported so route-level tests can pin the
 * x-file-provider → providerId wiring without HTTP (house pattern: the
 * diagnostics routes export their handler seams the same way).
 */
export async function pluginFileUploadHandler(req: Request, res: Response): Promise<void> {
  if (isJsonBody(req)) {
    res.status(400).json({ error: 'Uploads must be sent as application/octet-stream with an x-file-name header' });
    return;
  }
  const name = readNameHeader(req);
  if (!name) {
    res.status(400).json({ error: 'Missing x-file-name header (the original file name)' });
    return;
  }
  try {
    // Retention policy resolution — an explicit x-file-retention-policy header
    // BEATS the global default: the policy is assigned as-is (matchers
    // bypassed; enabled or disabled) and an unknown id is a hard 400 (never a
    // silent fallback). Absent = the configured default policy is assigned
    // automatically when its matchers fit. Webapp uploads deliberately get
    // NEITHER automatically: manual files stay "no policy → kept forever"
    // unless a policy is assigned explicitly.
    const category = readCategoryHeader(req);
    const retentionPolicyId = await resolveUploadPolicyId({
      name,
      category: sanitizeCategory(category),
      explicitPolicyId: readRetentionPolicyHeader(req),
    });
    const { entry, deduplicated } = await addRepoFile({
      data: req as unknown as Readable,
      name,
      category,
      tags: readTagsHeader(req),
      uploadedBy: null, // plugin upload — no user context on this hop
      providerId: readProviderHeader(req),
      retentionPolicyId,
    });
    res.status(201).json(entry);
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    if (err instanceof RetentionError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
}

internalFileRepoRouter.post('/plugin/files', pluginAuth, pluginFileUploadHandler);

// GET /plugin/files/:id — metadata for one repo file (name/category/size/sha256).
internalFileRepoRouter.get('/plugin/files/:id', pluginAuth, async (req: Request, res: Response) => {
  try {
    const entry = await getRepoFile(String(req.params.id ?? ''));
    if (!entry) {
      res.status(404).json({ error: 'File not found' });
      return;
    }
    res.status(200).json(entry);
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// GET /plugin/files/:id/content — fetch a repo file's raw bytes. This is the
// "use" path: the plugin streams the content into its OWN native device
// transport (TrueNAS filesystem.put over /_upload, an OPNsense config upload…).
internalFileRepoRouter.get('/plugin/files/:id/content', pluginAuth, async (req: Request, res: Response) => {
  try {
    const opened = await openRepoFile(String(req.params.id ?? ''));
    if (!opened) {
      res.status(404).json({ error: 'File not found or its content is missing from the repo volume' });
      return;
    }
    void recordRepoFileUse(opened.entry.id, { usedBy: 'plugin', note: 'fetched by plugin for device use' }).catch(() => undefined);
    res.setHeader('Content-Type', 'application/octet-stream');
    if (opened.entry.sizeBytes > 0) res.setHeader('Content-Length', String(opened.entry.sizeBytes));
    opened.stream.pipe(res);
    opened.stream.on('error', () => {
      if (!res.headersSent) res.status(502).json({ error: 'Failed to stream the file' });
      else res.destroy();
    });
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// DELETE /plugin/files/:id — a plugin removes a repo file.
internalFileRepoRouter.delete('/plugin/files/:id', pluginAuth, async (req: Request, res: Response) => {
  try {
    await deleteRepoFile(String(req.params.id ?? ''));
    res.status(204).end();
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});

// POST /plugin/files/:id/use — record that a plugin USED a repo file on a
// device (audit trail: which file, for what device, when). Body: { deviceId?, note? }.
internalFileRepoRouter.post('/plugin/files/:id/use', pluginAuth, async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  try {
    const use = await recordRepoFileUse(String(req.params.id ?? ''), {
      deviceId: typeof body.deviceId === 'string' && body.deviceId !== '' ? body.deviceId : null,
      note: typeof body.note === 'string' && body.note !== '' ? body.note.slice(0, 500) : null,
      usedBy: 'plugin',
    });
    res.status(200).json({ ok: true, use });
  } catch (err) {
    if (err instanceof FileRepoError) return void res.status(err.status).json({ error: err.message });
    throw err;
  }
});
