/**
 * Unit tests for config.backup.download's file-repo instance selection — the
 * optional `providerId` input contract:
 *
 *  - explicit providerId → forwarded to the repo upload (SDK meta.providerId →
 *    x-file-provider header); the entry's ACTUAL hosting instance is reported
 *    back as details.repoProviderId; when the upload REJECTS (e.g. the API
 *    hard-400s an unknown explicit instance) the action FAILS naming the
 *    instance — never success-with-warning, never silent degradation.
 *  - absent/empty providerId → today's behavior byte-for-byte: default
 *    resolution, and on repo failure the success-with-warning + base64
 *    fallback branch stays exactly as it was.
 *
 * The same contract extends to the optional `retentionPolicyId` input
 * (Task 4): explicit → forwarded as meta.retentionPolicyId (x-file-retention-
 * policy header) and reported back as details.repoRetentionPolicyId (the
 * row's ACTUAL policy); an explicitly selected policy rejecting the upload
 * FAILS the action naming the policy (the provider branch still fires first
 * when both are set); absent/empty → default resolution untouched.
 *
 * The appliance side is a recording axios stand-in serving the 26.x MVC
 * backup routes; the file repo is a stub injected by mocking the SDK's
 * createFileRepoClient factory (the action builds it lazily on first upload).
 */
import type { AxiosInstance } from 'axios';
import { configBackupActions } from './configBackup';
import type { ActionContext } from './types';
import type { FileRepoClient, FileRepoEntry } from '@unm/plugin-sdk';

// Mock ONLY the client factory — everything else (configBackupFileName, …)
// stays the real SDK. The action caches its repo client at MODULE level (one
// lazy instance per process), so the factory returns a stable proxy that
// delegates every call to the stub currently installed on globalThis — that
// way each test can install a fresh stub without a module-registry reset.
jest.mock('@unm/plugin-sdk', () => {
  const actual = jest.requireActual('@unm/plugin-sdk');
  return {
    ...actual,
    createFileRepoClient: () =>
      new Proxy({} as FileRepoClient, {
        get(_target, prop) {
          const stub = (globalThis as Record<string, unknown>).__configBackupRepoStub as FileRepoClient;
          const value = stub[prop as keyof FileRepoClient];
          return typeof value === 'function' ? value.bind(stub) : value;
        },
      }),
  };
});

/** One captured upload call. */
interface UploadCall {
  data: Buffer;
  meta: { name: string; category?: string; tags?: string[]; providerId?: string; retentionPolicyId?: string };
}

/** Stub file-repo client: records uploads; optionally rejects them all, or reports
 *  a DIFFERENT policy on the entry (simulating the global sha256 dedupe). */
function makeStubRepo(opts: { failUpload?: string; entryRetentionPolicyId?: string } = {}): { stub: FileRepoClient; uploads: UploadCall[] } {
  const uploads: UploadCall[] = [];
  let nextId = 0;
  const stub = {
    async upload(data: Buffer | Uint8Array, meta: { name: string; category?: string; tags?: string[]; providerId?: string; retentionPolicyId?: string }): Promise<FileRepoEntry> {
      uploads.push({ data: Buffer.from(data), meta });
      if (opts.failUpload) throw new Error(opts.failUpload);
      // The API reports the instance ACTUALLY hosting the bytes (dedupe may
      // land them elsewhere) — the stub echoes the request, else the default.
      return {
        id: `stub-file-${++nextId}`,
        name: meta.name,
        category: meta.category ?? 'other',
        tags: [],
        sizeBytes: Buffer.byteLength(data),
        sha256: 'stub',
        uploadedBy: null,
        createdAt: new Date().toISOString(),
        providerId: meta.providerId ?? null,
        // entryRetentionPolicyId simulates the API's global sha256 dedupe:
        // identical content already stored under a DIFFERENT policy — the
        // returned entry reports the EXISTING row's policy, not the request.
        retentionPolicyId: opts.entryRetentionPolicyId ?? (meta.retentionPolicyId ?? null),
      };
    },
    async list(): Promise<FileRepoEntry[]> { return []; },
    async getMeta(): Promise<FileRepoEntry | null> { return null; },
    async get(): Promise<Buffer> { throw new Error('get() not used by config.backup.download'); },
    async getStream(): Promise<never> { throw new Error('getStream() not used'); },
    async remove(): Promise<void> { /* not used */ },
    async recordUse(): Promise<{ ok: boolean }> { return { ok: true }; },
  } as unknown as FileRepoClient;
  return { stub, uploads };
}

/** Minimal valid OPNsense config document (passes the isOpnsenseConfig gate). */
const CONFIG_XML = Buffer.from('<?xml version="1.0"?><opnsense><system><hostname>fw-test</hostname></system></opnsense>', 'utf8');

function toArrayBuffer(buf: Buffer): ArrayBuffer {
  const out = new ArrayBuffer(buf.length);
  new Uint8Array(out).set(buf);
  return out;
}

/** Recording axios stand-in serving the 26.x MVC backup routes only. */
function fakeApplianceClient(): AxiosInstance {
  const gets: string[] = [];
  return {
    get: async (path: string): Promise<{ status: number; data: unknown }> => {
      gets.push(path);
      if (path === '/api/core/backup/providers') {
        return { status: 200, data: { items: { this: { description: 'local' } } } };
      }
      if (/^\/api\/core\/backup\/backups\//.test(path)) {
        return { status: 200, data: { items: [{ time: '2026-12-18T00:00:00', id: 'config-1799999999.000.xml' }] } };
      }
      if (/^\/api\/core\/backup\/download\//.test(path)) {
        return { status: 200, data: toArrayBuffer(CONFIG_XML) };
      }
      return { status: 404, data: {} };
    },
    post: async (): Promise<never> => { throw new Error('unexpected POST in config.backup.download test'); },
  } as unknown as AxiosInstance;
}

function ctxFor(): ActionContext {
  return {
    client: fakeApplianceClient(),
    host: '10.0.0.1',
    deviceId: 'dev-1',
    deviceName: 'fw-test',
    credentials: {} as ActionContext['credentials'],
    edition: 'ce',
    dnsBackend: 'unbound',
    dhcpBackend: 'kea',
  };
}

const downloadAction = configBackupActions.find((a) => a.id === 'config.backup.download')!;
const restoreAction = configBackupActions.find((a) => a.id === 'config.restore')!;

describe('config.backup.download — file-repo instance selection (providerId)', () => {
  beforeEach(() => {
    (globalThis as Record<string, unknown>).__configBackupRepoStub = null;
  });

  it('declares the shared providerId input on the backup action — and NOT on config.restore', () => {
    expect(downloadAction.inputSchema['providerId']).toBeDefined();
    expect((downloadAction.inputSchema['providerId'] as { dynamicOptions?: string }).dynamicOptions).toBe('fileRepoProviders');
    // Restore reads auto-route through the repo — it must never grow the input.
    expect('providerId' in restoreAction.inputSchema).toBe(false);
  });

  it('forwards an explicit providerId to the repo upload and reports the hosting instance', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__configBackupRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), { providerId: 'p-site-b' });
    expect(r.success).toBe(true);
    expect(uploads).toHaveLength(1);
    expect(uploads[0].meta.providerId).toBe('p-site-b');
    expect((r.details as Record<string, unknown>).repoProviderId).toBe('p-site-b');
    expect((r.details as Record<string, unknown>).repoFileId).toMatch(/^stub-file-/);
  });

  it('omits providerId when the input is absent — default resolution untouched', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__configBackupRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), {});
    expect(r.success).toBe(true);
    expect(uploads).toHaveLength(1);
    expect(uploads[0].meta.providerId).toBeUndefined();
    // Default provider → the row carries no explicit instance → null.
    expect((r.details as Record<string, unknown>).repoProviderId).toBe(null);
  });

  it('trims an explicit providerId and treats a blank one as absent', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__configBackupRepoStub = stub;
    const trimmed = await downloadAction.execute(ctxFor(), { providerId: '  p-site-b  ' });
    expect(trimmed.success).toBe(true);
    expect(uploads[0].meta.providerId).toBe('p-site-b');
    const blank = await downloadAction.execute(ctxFor(), { providerId: '   ' });
    expect(blank.success).toBe(true);
    expect(uploads[1].meta.providerId).toBeUndefined();
    expect((blank.details as Record<string, unknown>).repoProviderId).toBe(null);
  });

  it('FAILS naming the instance when an explicitly selected provider rejects the upload', async () => {
    const { stub } = makeStubRepo({ failUpload: 'HTTP 400: unknown file-repo provider' });
    (globalThis as Record<string, unknown>).__configBackupRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), { providerId: 'p-gone' });
    // Explicit selection must never degrade to success-with-warning.
    expect(r.success).toBe(false);
    expect(r.error).toBe('Could not store the backup in file-repo instance "p-gone": HTTP 400: unknown file-repo provider');
  });

  it("preserves today's success-with-warning fallback when no instance is selected and the repo rejects", async () => {
    const { stub } = makeStubRepo({ failUpload: 'repo is down' });
    (globalThis as Record<string, unknown>).__configBackupRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), {});
    expect(r.success).toBe(true);
    const d = r.details as Record<string, unknown>;
    expect(d.warning).toBe('Backup downloaded but could NOT be stored in the UNM file repository: repo is down');
    expect(typeof d.backupBase64).toBe('string');
    expect(d.repoFileId).toBeUndefined();
  });
});

describe('config.backup.download — retention policy selection (retentionPolicyId)', () => {
  beforeEach(() => {
    (globalThis as Record<string, unknown>).__configBackupRepoStub = null;
  });

  it('declares the shared retentionPolicyId input on the backup action — and NOT on config.restore', () => {
    expect(downloadAction.inputSchema['retentionPolicyId']).toBeDefined();
    expect((downloadAction.inputSchema['retentionPolicyId'] as { dynamicOptions?: string }).dynamicOptions).toBe('retentionPolicies');
    // Restore reads are unaffected by assignment — it must never grow the input.
    expect('retentionPolicyId' in restoreAction.inputSchema).toBe(false);
  });

  it('forwards an explicit retentionPolicyId to the repo upload and reports the assigned policy', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__configBackupRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), { retentionPolicyId: 'pol-1' });
    expect(r.success).toBe(true);
    expect(uploads).toHaveLength(1);
    expect(uploads[0].meta.retentionPolicyId).toBe('pol-1');
    expect((r.details as Record<string, unknown>).repoRetentionPolicyId).toBe('pol-1');
  });

  it('reports the EXISTING row policy when dedupe returns a different one (actual outcome, not the request)', async () => {
    // The API's global sha256 dedupe: identical content already stored under
    // another policy — no new row, the EXISTING row's policy wins. The action
    // must surface what the repo REPORTED, never what was requested.
    const { stub, uploads } = makeStubRepo({ entryRetentionPolicyId: 'pol-existing' });
    (globalThis as Record<string, unknown>).__configBackupRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), { retentionPolicyId: 'pol-1' });
    expect(r.success).toBe(true);
    expect(uploads[0].meta.retentionPolicyId).toBe('pol-1');
    expect((r.details as Record<string, unknown>).repoRetentionPolicyId).toBe('pol-existing');
  });

  it('omits retentionPolicyId when the input is absent — default resolution untouched', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__configBackupRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), {});
    expect(r.success).toBe(true);
    expect(uploads[0].meta.retentionPolicyId).toBeUndefined();
    // No policy assigned → the row carries null (kept forever).
    expect((r.details as Record<string, unknown>).repoRetentionPolicyId).toBe(null);
  });

  it('trims an explicit retentionPolicyId and treats a blank one as absent', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__configBackupRepoStub = stub;
    const trimmed = await downloadAction.execute(ctxFor(), { retentionPolicyId: '  pol-1  ' });
    expect(trimmed.success).toBe(true);
    expect(uploads[0].meta.retentionPolicyId).toBe('pol-1');
    const blank = await downloadAction.execute(ctxFor(), { retentionPolicyId: '   ' });
    expect(blank.success).toBe(true);
    expect(uploads[1].meta.retentionPolicyId).toBeUndefined();
  });

  it('FAILS naming the policy when an explicitly selected policy rejects the upload', async () => {
    const { stub } = makeStubRepo({ failUpload: 'HTTP 400: Retention policy "pol-gone" not found' });
    (globalThis as Record<string, unknown>).__configBackupRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), { retentionPolicyId: 'pol-gone' });
    // Explicit selection must never degrade to success-with-warning.
    expect(r.success).toBe(false);
    expect(r.error).toBe('Could not store the backup with retention policy "pol-gone": HTTP 400: Retention policy "pol-gone" not found');
  });

  it('the PROVIDER branch fires first when both an instance and a policy are selected and the upload rejects', async () => {
    const { stub } = makeStubRepo({ failUpload: 'HTTP 400: unknown file-repo provider' });
    (globalThis as Record<string, unknown>).__configBackupRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), { providerId: 'p-gone', retentionPolicyId: 'pol-1' });
    expect(r.success).toBe(false);
    // Review Focus 5: error attribution — the instance error wins.
    expect(r.error).toBe('Could not store the backup in file-repo instance "p-gone": HTTP 400: unknown file-repo provider');
  });
});