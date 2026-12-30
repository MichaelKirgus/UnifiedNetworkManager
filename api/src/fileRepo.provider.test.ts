/**
 * Task 2 — file-repo instance targeting (API side). Pins the server half of
 * `x-file-provider` end-to-end at the seams:
 *
 *   1. an explicit providerId that resolves to NO registered fileRepo plugin
 *      is a hard FileRepoError(400) — never a silent fallback to the local
 *      volume (both upload routes share this choke point in addRepoFile);
 *   2. an explicit providerId that resolves takes the provider upload path and
 *      the inserted row carries the provider id;
 *   3. sha256 dedupe wins across providers: identical content already stored
 *      under a DIFFERENT provider returns the existing row (deduplicated),
 *      no insert, no 400 — the result reports the row's ACTUAL providerId;
 *   4. no explicit provider + no online provider → the local-fallback path is
 *      unchanged (row inserted with providerId null);
 *   5. the internal POST /plugin/files handler forwards the x-file-provider
 *      header to addRepoFile as providerId;
 *   6. GET /files/providers is registered with requireAuth ONLY (no
 *      files:read) so the webapp action-form/rule-builder pickers work for
 *      plugins:read-level users.
 *
 * House pattern (routes/diagnostics.runs.test.ts): no supertest — exported
 * handler seams + fake req/res, jest.mock of db/broker, router-stack
 * registration pins. This file sits at the src ROOT, so module mocks use
 * './'-relative paths (same as deviceDiagnostics.capture.test.ts).
 */

jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('./db', () => ({
  pool: { query: jest.fn() },
  db: {
    query: {
      repoFiles: { findFirst: jest.fn(), findMany: jest.fn() },
      systemSettings: { findMany: jest.fn() },
    },
    insert: jest.fn(),
    update: jest.fn(),
  },
}));

jest.mock('./fileRepoBroker', () => ({
  FILE_REPO_PLUGIN_UUID: '00000000-0000-4000-8000-000000000011',
  resolveFileRepoProvider: jest.fn(),
  storeBlobViaProvider: jest.fn(),
  openBlobFromProvider: jest.fn(),
  deleteBlobViaProvider: jest.fn(),
  listFileRepoProviders: jest.fn(),
  defaultFileRepoProviderId: jest.fn(),
}));

import { createHash } from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { Request, Response } from 'express';
import { requireAuth } from './auth/middleware';
import { db } from './db';
import * as fileRepoModule from './fileRepo';
import { addRepoFile, FileRepoError } from './fileRepo';
import {
  defaultFileRepoProviderId,
  listFileRepoProviders,
  resolveFileRepoProvider,
  storeBlobViaProvider,
} from './fileRepoBroker';
import { filesRouter, pluginFileUploadHandler } from './routes/files';

const findFirst = db.query.repoFiles.findFirst as unknown as jest.Mock;
const insertMock = db.insert as unknown as jest.Mock;
const updateMock = db.update as unknown as jest.Mock;
const insertValues = jest.fn();
const resolveProvider = resolveFileRepoProvider as unknown as jest.Mock;
const storeBlob = storeBlobViaProvider as unknown as jest.Mock;
const listProviders = listFileRepoProviders as unknown as jest.Mock;
const defaultProvider = defaultFileRepoProviderId as unknown as jest.Mock;

/** A registered fileRepo provider the broker would resolve 'p-ok' to. */
const PROVIDER_OK = {
  id: 'p-ok',
  name: 'Secondary Repo',
  endpoint: 'http://file-repo-plugin.invalid:9100',
  capabilities: ['fileRepo'],
  lastSeenAt: null,
};

const SHA_PROVIDER = 'a'.repeat(64);
const SHA_OTHER = 'c'.repeat(64);
const SHA_LOCAL = createHash('sha256').update('local bytes').digest('hex');

/** Production-shaped repo_files row ($inferSelect) for the mocked reads. */
function row(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: 'file-1',
    name: 'firmware.bin',
    category: 'firmware',
    tags: [],
    sizeBytes: 5,
    sha256: SHA_PROVIDER,
    storagePath: 'firmware/2026-12-18/firmware.bin',
    uploadedBy: null,
    createdAt: '2026-12-18T00:00:00.000Z',
    providerId: 'p-ok',
    retentionPolicyId: null,
    ...overrides,
  };
}

/** The entry shape addRepoFile resolves to (spied away in the route test). */
const ENTRY = {
  id: 'file-1',
  name: 'firmware.bin',
  category: 'firmware',
  tags: [],
  sizeBytes: 5,
  sha256: SHA_PROVIDER,
  uploadedBy: null,
  createdAt: '2026-12-18T00:00:00.000Z',
  providerId: 'p-ok',
  retentionPolicyId: null,
};

function makeReq(headers: Record<string, string>): Request {
  return { headers } as unknown as Request;
}

function makeRes(): Response & { statusCode: number; body: unknown } {
  const res = {
    statusCode: 0,
    body: undefined as unknown,
    status(code: number) {
      res.statusCode = code;
      return res;
    },
    json(body: unknown) {
      res.body = body;
      return res;
    },
    setHeader: jest.fn(),
  };
  return res as unknown as Response & { statusCode: number; body: unknown };
}

let repoDir: string;
let prevRepoPath: string | undefined;

beforeAll(() => {
  prevRepoPath = process.env.FILE_REPO_PATH;
});

afterAll(() => {
  if (prevRepoPath === undefined) delete process.env.FILE_REPO_PATH;
  else process.env.FILE_REPO_PATH = prevRepoPath;
});

beforeEach(() => {
  jest.resetAllMocks();
  // Sandbox for any local-volume write (case 4) — never the real repo volume.
  repoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-frepo-provider-test-'));
  process.env.FILE_REPO_PATH = repoDir;
  // db.insert(table).values(payload) chain; the payload lands on insertValues.
  insertMock.mockReturnValue({ values: insertValues });
  updateMock.mockReturnValue({ set: () => ({ where: () => Promise.resolve(undefined) }) });
  findFirst.mockResolvedValue(undefined); // default: dedupe miss / no re-read row
  (db.query.systemSettings.findMany as unknown as jest.Mock).mockResolvedValue([]);
});

afterEach(() => {
  fs.rmSync(repoDir, { recursive: true, force: true });
});

describe('addRepoFile — explicit provider targeting', () => {
  it('rejects an explicit providerId that resolves to no registered plugin: hard 400, no insert, no local write', async () => {
    resolveProvider.mockResolvedValue(null);

    const err = await addRepoFile({
      data: Buffer.from('payload bytes'),
      name: 'missing.bin',
      providerId: 'p-missing',
    }).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(FileRepoError);
    expect((err as FileRepoError).status).toBe(400);
    expect((err as FileRepoError).message).toContain('p-missing');
    // Nothing stored anywhere: no provider call, no row insert, no local write.
    expect(storeBlob).not.toHaveBeenCalled();
    expect(insertValues).not.toHaveBeenCalled();
    expect(fs.readdirSync(repoDir)).toEqual([]);
  });

  it('stores via the resolved provider and records the providerId on the inserted row', async () => {
    resolveProvider.mockResolvedValue(PROVIDER_OK);
    storeBlob.mockResolvedValue({ sha256: SHA_PROVIDER, sizeBytes: 5 });
    // Dedupe miss → the post-insert re-read returns the stored row.
    findFirst.mockResolvedValueOnce(undefined).mockResolvedValueOnce(row());
    const data = Buffer.from('firmware bytes');

    const result = await addRepoFile({ data, name: 'firmware.bin', category: 'firmware', providerId: 'p-ok' });

    expect(resolveProvider).toHaveBeenCalledWith('p-ok');
    expect(storeBlob).toHaveBeenCalledWith(PROVIDER_OK, data);
    expect(insertValues).toHaveBeenCalledWith(expect.objectContaining({ providerId: 'p-ok', sha256: SHA_PROVIDER }));
    expect(result.deduplicated).toBe(false);
    expect(result.entry.providerId).toBe('p-ok');
  });

  it('dedupes identical content already stored under a DIFFERENT provider: existing row wins, no insert, no 400', async () => {
    resolveProvider.mockResolvedValue(PROVIDER_OK);
    storeBlob.mockResolvedValue({ sha256: SHA_OTHER, sizeBytes: 7 });
    findFirst.mockResolvedValueOnce(
      row({ id: 'file-existing', name: 'other.bin', sha256: SHA_OTHER, sizeBytes: 7, providerId: 'p-other' }),
    );

    const result = await addRepoFile({
      data: Buffer.from('already stored elsewhere'),
      name: 'other.bin',
      providerId: 'p-ok',
    });

    expect(result.deduplicated).toBe(true);
    expect(result.entry.id).toBe('file-existing');
    expect(result.entry.providerId).toBe('p-other'); // the row's ACTUAL provider wins
    expect(insertValues).not.toHaveBeenCalled();
  });

  it('falls back to the local volume when no provider is explicit or online: row inserted with providerId null', async () => {
    resolveProvider.mockResolvedValue(null); // default resolution found nothing online
    findFirst
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(
        row({
          id: 'file-local',
          name: 'local.bin',
          sha256: SHA_LOCAL,
          sizeBytes: 11,
          storagePath: `firmware/${new Date().toISOString().slice(0, 10)}/local.bin`,
          providerId: null,
        }),
      );

    const result = await addRepoFile({ data: Buffer.from('local bytes'), name: 'local.bin', category: 'firmware' });

    expect(storeBlob).not.toHaveBeenCalled();
    expect(insertValues).toHaveBeenCalledWith(expect.objectContaining({ providerId: null, sha256: SHA_LOCAL }));
    expect(result.deduplicated).toBe(false);
    expect(result.entry.providerId).toBeNull();
    // The bytes really landed on the (sandboxed) local volume.
    const dateDir = new Date().toISOString().slice(0, 10);
    expect(fs.existsSync(path.join(repoDir, 'firmware', dateDir, 'local.bin'))).toBe(true);
  });

  it('local volume: an explicit retentionPolicyId reaches the INSERTED ROW — assignment is provider-independent', async () => {
    resolveProvider.mockResolvedValue(null); // default resolution found nothing online
    findFirst
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(
        row({
          id: 'file-local-pol',
          name: 'local-pol.bin',
          sha256: SHA_LOCAL,
          sizeBytes: 11,
          storagePath: `firmware/${new Date().toISOString().slice(0, 10)}/local-pol.bin`,
          providerId: null,
        }),
      );

    const result = await addRepoFile({ data: Buffer.from('local bytes'), name: 'local-pol.bin', category: 'firmware', retentionPolicyId: 'pol-1' });

    expect(storeBlob).not.toHaveBeenCalled();
    // The persistence hop: the resolved policy lands on the db.insert payload
    // alongside providerId null — assignment is provider-independent
    // (addRepoFile is the dumb persister; resolveUploadPolicyId owns semantics).
    expect(insertValues).toHaveBeenCalledWith(expect.objectContaining({ providerId: null, retentionPolicyId: 'pol-1', sha256: SHA_LOCAL }));
    expect(result.deduplicated).toBe(false);
  });
});

describe('internal POST /plugin/files — x-file-provider wiring', () => {
  it('forwards the x-file-provider header to addRepoFile as providerId', async () => {
    const spy = jest.spyOn(fileRepoModule, 'addRepoFile').mockResolvedValue({ entry: ENTRY, deduplicated: false });
    try {
      const res = makeRes();
      await pluginFileUploadHandler(
        makeReq({ 'content-type': 'application/octet-stream', 'x-file-name': 'firmware.bin', 'x-file-provider': 'p-ok' }),
        res,
      );

      expect(spy).toHaveBeenCalledTimes(1);
      expect(spy).toHaveBeenCalledWith(expect.objectContaining({ name: 'firmware.bin', providerId: 'p-ok' }));
      expect(res.statusCode).toBe(201);
      expect(res.body).toEqual(ENTRY);
    } finally {
      spy.mockRestore();
    }
  });
});

describe('GET /files/providers — permission gate', () => {
  it('is registered with requireAuth only — the files:read gate is gone', async () => {
    type StackLayer = { handle?: unknown };
    type RouteLike = { path?: string; stack?: StackLayer[] };
    const routes = (filesRouter.stack as unknown as Array<{ route?: RouteLike }>)
      .map((l) => l.route)
      .filter((r): r is RouteLike => Boolean(r) && typeof r?.path === 'string');
    const providers = routes.find((r) => r.path === '/files/providers');
    expect(providers).toBeDefined();

    const handles = (providers?.stack ?? []).map((l) => l.handle);
    // First middleware is the real requireAuth — pinned by identity...
    expect(handles[0]).toBe(requireAuth);
    // ...and the route carries exactly two layers: requireAuth + handler. It
    // used to be three with the requirePermission('files:read') gate — the
    // action-form/rule-builder picker needs this route for plugins:read users.
    expect(handles).toHaveLength(2);

    // The second layer is the handler itself: with the broker stubbed it serves
    // the picker payload (a permission gate would short-circuit with 403).
    const payload = [
      { id: 'p-ok', name: 'Secondary Repo', endpoint: 'http://file-repo-plugin.invalid:9100', online: true },
    ];
    listProviders.mockResolvedValue(payload);
    defaultProvider.mockResolvedValue('p-ok');
    const res = makeRes();
    await (handles[1] as (req: unknown, res: unknown, next: unknown) => Promise<void>)(makeReq({}), res, () => undefined);
    expect(res.statusCode).toBe(200);
    expect(res.body).toEqual({ providers: payload, defaultProviderId: 'p-ok' });
  });
});