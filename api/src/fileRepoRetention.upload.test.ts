/**
 * Task 2 — retention-policy targeting for plugin uploads (API side). Pins the
 * server half of `x-file-retention-policy` at the seams:
 *
 *   1. resolveUploadPolicyId — an explicit known policy (enabled OR disabled)
 *      returns its id with matchers bypassed; an explicit UNKNOWN policy is a
 *      hard RetentionError(400) naming the id; explicit empty/absent falls
 *      through to resolveDefaultPolicyId UNCHANGED (default set + matchers
 *      fit → default id; no default → null; matchers don't fit → null);
 *   2. the internal POST /plugin/files handler forwards the header to
 *      addRepoFile as retentionPolicyId; an unknown policy id is a 400 and
 *      addRepoFile is NOT called; a deduped upload's response reports the
 *      EXISTING row's policy (the actual outcome, not the request's);
 *   3. GET /files/retention-policies is registered with requireAuth ONLY (no
 *      files:read) so the webapp action-form/rule-builder pickers work for
 *      plugins:read-level users (mirrors the GET /files/providers relaxation).
 *
 * House pattern (fileRepo.provider.test.ts): no supertest — exported handler
 * seam + fake req/res, jest.mock of db/broker, router-stack registration
 * pins. This file sits at the src ROOT, so module mocks use './'-relative
 * paths (same as deviceDiagnostics.capture.test.ts).
 */

jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('./db', () => ({
  pool: { query: jest.fn() },
  db: {
    query: {
      repoFiles: { findFirst: jest.fn(), findMany: jest.fn() },
      repoRetentionPolicies: { findFirst: jest.fn(), findMany: jest.fn() },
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

import type { Request, Response } from 'express';
import { requireAuth } from './auth/middleware';
import { db } from './db';
import * as fileRepoModule from './fileRepo';
import { RetentionError, resolveUploadPolicyId } from './fileRepoRetention';
import { invalidateSystemSettingsCache } from './systemSettings';
import { filesRouter, pluginFileUploadHandler } from './routes/files';

const retentionFindFirst = db.query.repoRetentionPolicies.findFirst as unknown as jest.Mock;
const retentionFindMany = db.query.repoRetentionPolicies.findMany as unknown as jest.Mock;
const settingsFindMany = db.query.systemSettings.findMany as unknown as jest.Mock;

/** A production-shaped repoRetentionPolicies row ($inferSelect) for the mocks. */
function policyRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: 'pol-1',
    name: 'Keep 30 days',
    description: null,
    category: null,
    namePattern: null,
    maxAgeDays: 30,
    keepLatestPerDevice: null,
    enabled: true,
    createdAt: '2026-12-01T00:00:00.000Z',
    updatedAt: '2026-12-01T00:00:00.000Z',
    ...overrides,
  };
}

/** The entry shape the addRepoFile spy resolves to in the handler tests. */
const ENTRY = {
  id: 'file-1',
  name: 'router__config-backup-2026-12-28.cfg',
  category: 'config-backup',
  tags: [],
  sizeBytes: 5,
  sha256: 'a'.repeat(64),
  uploadedBy: null,
  createdAt: '2026-12-28T00:00:00.000Z',
  providerId: null,
  retentionPolicyId: 'pol-1',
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

beforeEach(() => {
  jest.resetAllMocks();
  // Default stub state: no policy stored, no setting rows stored.
  retentionFindFirst.mockResolvedValue(undefined);
  retentionFindMany.mockResolvedValue([]);
  settingsFindMany.mockResolvedValue([]);
  // The default-policy pointer can come from the env fallback (envDefault) —
  // clear it and drop the 5s settings cache so every test starts clean.
  delete process.env.FILE_REPO_DEFAULT_RETENTION_POLICY_ID;
  invalidateSystemSettingsCache();
});

afterEach(() => {
  delete process.env.FILE_REPO_DEFAULT_RETENTION_POLICY_ID;
  invalidateSystemSettingsCache();
});

describe('resolveUploadPolicyId — explicit policy targeting', () => {
  it('returns an explicit known + enabled policy id, matchers bypassed', async () => {
    // The policy is scoped to 'firmware' but the file is a config backup —
    // an explicit choice must bypass the matchers entirely.
    retentionFindFirst.mockResolvedValue(policyRow({ id: 'pol-1', category: 'firmware' }));

    const id = await resolveUploadPolicyId({
      name: 'router__config-backup-2026-12-28.cfg',
      category: 'config-backup',
      explicitPolicyId: 'pol-1',
    });

    expect(id).toBe('pol-1');
  });

  it('returns an explicit known + DISABLED policy id (no enabled check)', async () => {
    retentionFindFirst.mockResolvedValue(policyRow({ id: 'pol-off', enabled: false }));

    const id = await resolveUploadPolicyId({ name: 'n.cfg', category: 'config-backup', explicitPolicyId: 'pol-off' });

    expect(id).toBe('pol-off');
  });

  it('rejects an explicit unknown policy with RetentionError 400 naming the id', async () => {
    retentionFindFirst.mockResolvedValue(undefined);

    const err = await resolveUploadPolicyId({ name: 'n.cfg', category: 'config-backup', explicitPolicyId: 'pol-gone' }).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(RetentionError);
    expect((err as RetentionError).status).toBe(400);
    expect((err as RetentionError).message).toContain('pol-gone');
  });

  it('explicit "" + default setting set + matchers fit → the default id', async () => {
    process.env.FILE_REPO_DEFAULT_RETENTION_POLICY_ID = 'pol-1';
    invalidateSystemSettingsCache();
    retentionFindFirst.mockResolvedValue(policyRow({ id: 'pol-1', category: 'config-backup', enabled: true }));

    const id = await resolveUploadPolicyId({ name: 'router__config-backup.cfg', category: 'config-backup', explicitPolicyId: '' });

    expect(id).toBe('pol-1');
  });

  it('explicit "" + no default setting → null (today\'s behavior, unchanged)', async () => {
    // beforeEach cleared the env fallback + stored rows → the default is ''.
    const id = await resolveUploadPolicyId({ name: 'n.cfg', category: 'config-backup', explicitPolicyId: '' });

    expect(id).toBeNull();
  });

  it('explicit "" + default set but matchers do NOT fit → null', async () => {
    process.env.FILE_REPO_DEFAULT_RETENTION_POLICY_ID = 'pol-1';
    invalidateSystemSettingsCache();
    // Default policy is scoped to 'firmware'; the file is a config backup.
    retentionFindFirst.mockResolvedValue(policyRow({ id: 'pol-1', category: 'firmware', enabled: true }));

    const id = await resolveUploadPolicyId({ name: 'router__config-backup.cfg', category: 'config-backup', explicitPolicyId: '' });

    expect(id).toBeNull();
  });
});

describe('internal POST /plugin/files — x-file-retention-policy wiring', () => {
  it('forwards an explicit policy header to addRepoFile as retentionPolicyId', async () => {
    retentionFindFirst.mockResolvedValue(policyRow({ id: 'pol-1' }));
    const spy = jest.spyOn(fileRepoModule, 'addRepoFile').mockResolvedValue({ entry: ENTRY, deduplicated: false });
    try {
      const res = makeRes();
      await pluginFileUploadHandler(
        makeReq({ 'content-type': 'application/octet-stream', 'x-file-name': 'router__config-backup.cfg', 'x-file-retention-policy': 'pol-1' }),
        res,
      );

      expect(spy).toHaveBeenCalledTimes(1);
      expect(spy).toHaveBeenCalledWith(expect.objectContaining({ name: 'router__config-backup.cfg', retentionPolicyId: 'pol-1' }));
      expect(res.statusCode).toBe(201);
      expect(res.body).toEqual(ENTRY);
    } finally {
      spy.mockRestore();
    }
  });

  it('an unknown explicit policy is a hard 400 naming the id; addRepoFile NOT called', async () => {
    retentionFindFirst.mockResolvedValue(undefined);
    const spy = jest.spyOn(fileRepoModule, 'addRepoFile').mockResolvedValue({ entry: ENTRY, deduplicated: false });
    try {
      const res = makeRes();
      await pluginFileUploadHandler(
        makeReq({ 'content-type': 'application/octet-stream', 'x-file-name': 'n.cfg', 'x-file-retention-policy': 'pol-gone' }),
        res,
      );

      expect(res.statusCode).toBe(400);
      expect((res.body as { error: string }).error).toContain('pol-gone');
      expect(spy).not.toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
  });

  it('a deduped upload reports the EXISTING row policy (actual outcome, not the request)', async () => {
    retentionFindFirst.mockResolvedValue(policyRow({ id: 'pol-1' }));
    const spy = jest
      .spyOn(fileRepoModule, 'addRepoFile')
      .mockResolvedValue({ entry: { ...ENTRY, retentionPolicyId: 'pol-old' }, deduplicated: true });
    try {
      const res = makeRes();
      await pluginFileUploadHandler(
        makeReq({ 'content-type': 'application/octet-stream', 'x-file-name': 'n.cfg', 'x-file-retention-policy': 'pol-1' }),
        res,
      );

      expect(res.statusCode).toBe(201);
      expect((res.body as { retentionPolicyId: string }).retentionPolicyId).toBe('pol-old');
    } finally {
      spy.mockRestore();
    }
  });

  it('local path: the policy reaches addRepoFile with NO provider header (assignment is provider-independent)', async () => {
    retentionFindFirst.mockResolvedValue(policyRow({ id: 'pol-1' }));
    const spy = jest.spyOn(fileRepoModule, 'addRepoFile').mockResolvedValue({ entry: ENTRY, deduplicated: false });
    try {
      const res = makeRes();
      await pluginFileUploadHandler(
        makeReq({ 'content-type': 'application/octet-stream', 'x-file-name': 'n.cfg', 'x-file-retention-policy': 'pol-1' }),
        res,
      );

      expect(spy).toHaveBeenCalledWith(expect.objectContaining({ retentionPolicyId: 'pol-1', providerId: null }));
    } finally {
      spy.mockRestore();
    }
  });

  it('regression: NO header + default setting set → addRepoFile receives the default-resolved id', async () => {
    process.env.FILE_REPO_DEFAULT_RETENTION_POLICY_ID = 'pol-1';
    invalidateSystemSettingsCache();
    retentionFindFirst.mockResolvedValue(policyRow({ id: 'pol-1', category: 'config-backup', enabled: true }));
    const spy = jest.spyOn(fileRepoModule, 'addRepoFile').mockResolvedValue({ entry: ENTRY, deduplicated: false });
    try {
      const res = makeRes();
      await pluginFileUploadHandler(
        makeReq({ 'content-type': 'application/octet-stream', 'x-file-name': 'router__config-backup.cfg', 'x-file-category': 'config-backup' }),
        res,
      );

      expect(spy).toHaveBeenCalledWith(expect.objectContaining({ retentionPolicyId: 'pol-1' }));
      expect(res.statusCode).toBe(201);
    } finally {
      spy.mockRestore();
    }
  });
});

describe('GET /files/retention-policies — permission gate', () => {
  it('is registered with requireAuth only — the files:read gate is gone', async () => {
    type StackLayer = { handle?: unknown };
    type RouteLike = { path?: string; stack?: StackLayer[] };
    const routes = (filesRouter.stack as unknown as Array<{ route?: RouteLike }>)
      .map((l) => l.route)
      .filter((r): r is RouteLike => Boolean(r) && typeof r?.path === 'string');
    const route = routes.find((r) => r.path === '/files/retention-policies');
    expect(route).toBeDefined();

    const handles = (route?.stack ?? []).map((l) => l.handle);
    // First middleware is the real requireAuth — pinned by identity...
    expect(handles[0]).toBe(requireAuth);
    // ...and the route carries exactly two layers: requireAuth + handler. It
    // used to be three with the requirePermission('files:read') gate — the
    // action-form/rule-builder picker needs this route for plugins:read users.
    expect(handles).toHaveLength(2);

    // The second layer is the handler itself: with the db stubbed it serves
    // the picker payload (a permission gate would short-circuit with 403).
    retentionFindMany.mockResolvedValue([]); // no policies → listRetentionPolicies returns early
    const res = makeRes();
    await (handles[1] as (req: unknown, res: unknown, next: unknown) => Promise<void>)(makeReq({}), res, () => undefined);
    expect(res.statusCode).toBe(200);
    expect(res.body).toEqual({ policies: [] });
  });
});
