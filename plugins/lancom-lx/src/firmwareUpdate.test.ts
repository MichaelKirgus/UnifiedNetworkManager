/**
 * Unit tests for firmware.update's file-repo instance selection (providerId) —
 * the URL-source FLEET CACHE upload contract (Task 5):
 *
 *  - explicit providerId → the cache-upload meta targets it; the entry's ACTUAL
 *    hosting instance is reported back as details.repoProviderId; when the
 *    upload REJECTS, the flash STILL SUCCEEDS — the fleet-cache store is
 *    best-effort ALWAYS (Global Constraints exception) — and details carry
 *    repoStoreWarning naming the instance.
 *  - absent/empty providerId → today's behavior byte-for-byte: default
 *    resolution, silent on rejection (no warning key), repoProviderId reports
 *    the default (null) exactly like the config-backup actions (Task 4).
 *  - providerId is inert when no cache upload happens (repoFileId source).
 *
 * The same best-effort contract extends to the optional `retentionPolicyId`
 * input (Task 4): explicit → cache-upload meta targets it, the assigned
 * policy is reported as details.repoRetentionPolicyId, and a rejecting
 * upload STILL flashes — details carry repoStoreWarning naming the policy
 * (the provider warning fires first when both are set); absent/empty →
 * default resolution, silent on rejection; inert for repoFileId sources.
 *
 * The AP side is a stub LcosWebClient (version read → stage → upgrade →
 * reboot-poll); the file repo is a stub injected by mocking the SDK's
 * createFileRepoClient factory (the action builds it lazily on first use,
 * then caches it at module level — hence the proxy). The brokered download
 * is a mocked webFetchViaApi.
 */
import { createHash } from 'node:crypto';
import { webFetchViaApi } from '@unm/plugin-sdk';
import type { FileRepoClient, FileRepoEntry } from '@unm/plugin-sdk';
import type { LxActionContext } from './actions';

jest.mock('@unm/plugin-sdk', () => {
  const actual = jest.requireActual('@unm/plugin-sdk');
  return {
    ...actual,
    createFileRepoClient: () =>
      new Proxy({} as FileRepoClient, {
        get(_target, prop) {
          const stub = (globalThis as Record<string, unknown>).__lxRepoStub as FileRepoClient;
          const value = stub[prop as keyof FileRepoClient];
          return typeof value === 'function' ? value.bind(stub) : value;
        },
      }),
    webFetchViaApi: jest.fn(),
  };
});

jest.mock('./webapi', () => {
  const actual = jest.requireActual('./webapi');
  return {
    ...actual,
    LcosWebClient: class {
      async getScalar(): Promise<string | null> {
        const g = globalThis as Record<string, unknown>;
        return g.__lxFwUpgraded === true ? (g.__lxFwNewVersion as string) : (g.__lxFwOldVersion as string);
      }
      async uploadFirmware(data: Buffer, fileName: string): Promise<{ stagedPath: string; sha256sum: string; size: number }> {
        const g = globalThis as Record<string, unknown>;
        const calls = (g.__lxStagedCalls as Array<{ fileName: string; bytes: number }>) ?? [];
        calls.push({ fileName, bytes: data.length });
        g.__lxStagedCalls = calls;
        // The real AP echoes the sha256sum of what it received — mirror that
        // integrity contract (the action compares it against its local hash).
        return { stagedPath: '/var/tmp/lx-staged.upx', sha256sum: createHash('sha256').update(data).digest('hex'), size: data.length };
      }
      async firmwareUpgrade(): Promise<void> {
        // The device validates, installs and REBOOTS — flip the version the
        // next getScalar poll sees.
        (globalThis as Record<string, unknown>).__lxFwUpgraded = true;
      }
      async destroy(): Promise<void> { /* nothing to tear down in the stub */ }
    },
  };
});

// The reboot-wait loop sleeps FW_REBOOT_POLL_MS before its first poll; the
// default (10 s) would blow the per-test timeout. Lower it via the action's
// own env knob BEFORE actions.ts evaluates the constants — hence require()
// instead of a hoisted import.
process.env.LX_FW_REBOOT_POLL_MS = '2001'; // the knob only accepts values > 2000
process.env.LX_FW_REBOOT_WAIT_MS = '4000';
/* eslint-disable-next-line @typescript-eslint/no-var-requires */
const { registry } = require('./actions') as typeof import('./actions');

const mockFetch = webFetchViaApi as jest.MockedFunction<typeof webFetchViaApi>;
const fwAction = registry.getAction('firmware.update')!;

/** Benign placeholder image bytes (never leaves the stubs — webFetch is mocked). */
const FW_IMAGE = Buffer.from('stub-upx-image-bytes');
/** Benign placeholder URL (.test TLD is reserved; the broker call is mocked). */
const FW_URL = 'https://fw.example.test/LC-LX-6500-7.20.0192.upx';
const FW_OLD_RAW = '7.20.0087 / 31.10.2026';
const FW_NEW = '7.20.0192';

/** One captured cache-upload call. */
interface UploadCall {
  data: Buffer;
  meta: { name: string; category?: string; tags?: string[]; providerId?: string; retentionPolicyId?: string };
}

/** Stub file-repo client: records cache uploads; optionally rejects them. */
function makeStubRepo(opts: { failUpload?: string } = {}): { stub: FileRepoClient; uploads: UploadCall[] } {
  const uploads: UploadCall[] = [];
  let nextId = 0;
  const stub = {
    async upload(data: Buffer | Uint8Array, meta: { name: string; category?: string; tags?: string[]; providerId?: string; retentionPolicyId?: string }): Promise<FileRepoEntry> {
      uploads.push({ data: Buffer.from(data), meta });
      if (opts.failUpload) throw new Error(opts.failUpload);
      // The API reports the instance ACTUALLY hosting the bytes (dedupe may
      // land them elsewhere) — the stub echoes the request, else the default.
      return {
        id: `stub-fw-${++nextId}`,
        name: meta.name,
        category: meta.category ?? 'other',
        tags: [],
        sizeBytes: Buffer.byteLength(data),
        // The action verifies the repo-reported sha256 against the downloaded
        // bytes — the stub must report the REAL hash, not a placeholder.
        sha256: createHash('sha256').update(data).digest('hex'),
        uploadedBy: null,
        createdAt: new Date().toISOString(),
        providerId: meta.providerId ?? null,
        retentionPolicyId: meta.retentionPolicyId ?? null,
      };
    },
    async list(): Promise<FileRepoEntry[]> { return []; }, // no repo hit → the URL source downloads
    async getMeta(): Promise<FileRepoEntry | null> { return null; },
    async get(): Promise<Buffer> { throw new Error('get() not used by the URL-source flow'); },
    async getStream(): Promise<never> { throw new Error('getStream() not used'); },
    async remove(): Promise<void> { /* not used */ },
    async recordUse(): Promise<{ ok: boolean }> { return { ok: true }; },
  } as unknown as FileRepoClient;
  return { stub, uploads };
}

function ctxFor(): LxActionContext {
  return {
    host: '10.0.0.1',
    address: 'https://10.0.0.1',
    deviceId: 'dev-1',
    deviceName: 'lx-test',
    selectedModel: 'LC-LX-6500',
    web: { username: 'admin', password: 'stub' },
    timeoutMs: 5_000,
  };
}

// Each flashing test runs the action's real reboot-wait loop (~2 s at the
// lowered poll interval above).
jest.setTimeout(30_000);

describe('firmware.update — file-repo instance selection (providerId) on the URL fleet cache', () => {
  beforeEach(() => {
    const g = globalThis as Record<string, unknown>;
    g.__lxRepoStub = null;
    g.__lxFwUpgraded = false;
    g.__lxFwOldVersion = FW_OLD_RAW;
    g.__lxFwNewVersion = FW_NEW;
    g.__lxStagedCalls = [];
    mockFetch.mockReset();
    mockFetch.mockResolvedValue({ status: 200, bytes: FW_IMAGE, contentType: 'application/octet-stream' });
  });

  it('declares the shared providerId input on the action', () => {
    expect(fwAction.inputSchema['providerId']).toBeDefined();
    expect((fwAction.inputSchema['providerId'] as { dynamicOptions?: string }).dynamicOptions).toBe('fileRepoProviders');
  });

  it('targets an explicit providerId in the fleet-cache upload and reports the hosting instance', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { url: FW_URL, providerId: 'p-site-b' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect(uploads).toHaveLength(1);
    expect(uploads[0].meta.providerId).toBe('p-site-b');
    expect(uploads[0].meta.category).toBe('firmware');
    const d = r.details as Record<string, unknown>;
    expect(d.repoProviderId).toBe('p-site-b');
    expect(d.repoStoreWarning).toBeUndefined();
    expect(d.from).toBe(FW_OLD_RAW);
    expect(d.to).toBe(FW_NEW);
  });

  it('keeps the flash BEST-EFFORT when an explicit providerId rejects the cache upload — details carry repoStoreWarning', async () => {
    const { stub, uploads } = makeStubRepo({ failUpload: 'HTTP 400: unknown file-repo provider' });
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { url: FW_URL, providerId: 'p-site-b' });
    // The best-effort exception: the flash NEVER fails because of the fleet
    // cache — not even with an explicit instance selection.
    expect(r.success).toBe(true);
    expect(uploads).toHaveLength(1);
    const d = r.details as Record<string, unknown>;
    expect(d.repoStoreWarning).toBe('Could not cache the firmware in file-repo instance "p-site-b": HTTP 400: unknown file-repo provider');
    expect(d.repoProviderId).toBeUndefined();
    expect(d.to).toBe(FW_NEW); // the device flashed and rebooted anyway
  });

  it('absent providerId → default resolution; the hosting instance is reported as null (Task 4 shape)', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { url: FW_URL });
    expect(r.success).toBe(true);
    expect(uploads).toHaveLength(1);
    expect(uploads[0].meta.providerId).toBeUndefined();
    const d = r.details as Record<string, unknown>;
    expect(d.repoStoreWarning).toBeUndefined();
    expect(d.repoProviderId).toBe(null); // default provider → no explicit instance
  });

  it("absent providerId + rejected cache upload → today's silent behavior (no warning key)", async () => {
    const { stub } = makeStubRepo({ failUpload: 'repo is down' });
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { url: FW_URL });
    expect(r.success).toBe(true);
    const d = r.details as Record<string, unknown>;
    expect(d.repoStoreWarning).toBeUndefined();
    expect(d.repoProviderId).toBeUndefined();
    expect(d.to).toBe(FW_NEW);
  });

  it('trims an explicit providerId', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { url: FW_URL, providerId: '  p-site-b  ' });
    expect(r.success).toBe(true);
    expect(uploads[0].meta.providerId).toBe('p-site-b');
  });

  it('treats a blank providerId as absent', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { url: FW_URL, providerId: '   ' });
    expect(r.success).toBe(true);
    expect(uploads[0].meta.providerId).toBeUndefined();
    const d = r.details as Record<string, unknown>;
    expect(d.repoStoreWarning).toBeUndefined();
    expect(d.repoProviderId).toBe(null);
  });

  it('repoFileId source: providerId is inert — no cache upload happens, details unchanged', async () => {
    const sha = createHash('sha256').update(FW_IMAGE).digest('hex');
    const stub = {
      async upload(): Promise<FileRepoEntry> { throw new Error('upload() must NOT run for a repoFileId source'); },
      async list(): Promise<FileRepoEntry[]> { return []; },
      async getMeta(id: string): Promise<FileRepoEntry | null> {
        return { id, name: 'LC-LX-6500-7.20.0192.upx', category: 'firmware', tags: [], sizeBytes: FW_IMAGE.length, sha256: sha, uploadedBy: null, createdAt: new Date().toISOString(), providerId: 'p-elsewhere', retentionPolicyId: null };
      },
      async get(): Promise<Buffer> { return FW_IMAGE; },
      async getStream(): Promise<never> { throw new Error('getStream() not used'); },
      async remove(): Promise<void> { /* not used */ },
      async recordUse(): Promise<{ ok: boolean }> { return { ok: true }; },
    } as unknown as FileRepoClient;
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { repoFileId: 'stub-fw-existing', providerId: 'p-site-b' });
    expect(r.success).toBe(true);
    const d = r.details as Record<string, unknown>;
    expect(d.repoProviderId).toBeUndefined();
    expect(d.repoStoreWarning).toBeUndefined();
  });
});

describe('firmware.update — retention-policy selection (retentionPolicyId) on the URL fleet cache', () => {
  beforeEach(() => {
    const g = globalThis as Record<string, unknown>;
    g.__lxRepoStub = null;
    g.__lxFwUpgraded = false;
    g.__lxFwOldVersion = FW_OLD_RAW;
    g.__lxFwNewVersion = FW_NEW;
    g.__lxStagedCalls = [];
    mockFetch.mockReset();
    mockFetch.mockResolvedValue({ status: 200, bytes: FW_IMAGE, contentType: 'application/octet-stream' });
  });

  it('declares the shared retentionPolicyId input on the action', () => {
    expect(fwAction.inputSchema['retentionPolicyId']).toBeDefined();
    expect((fwAction.inputSchema['retentionPolicyId'] as { dynamicOptions?: string }).dynamicOptions).toBe('retentionPolicies');
  });

  it('targets an explicit retentionPolicyId in the fleet-cache upload and reports the assigned policy', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { url: FW_URL, retentionPolicyId: 'pol-1' });
    expect(r.success).toBe(true);
    expect(uploads).toHaveLength(1);
    expect(uploads[0].meta.retentionPolicyId).toBe('pol-1');
    const d = r.details as Record<string, unknown>;
    expect(d.repoRetentionPolicyId).toBe('pol-1');
    expect(d.repoStoreWarning).toBeUndefined();
    expect(d.to).toBe(FW_NEW);
  });

  it('keeps the flash BEST-EFFORT when an explicit retentionPolicyId rejects the cache upload — details carry repoStoreWarning', async () => {
    const { stub, uploads } = makeStubRepo({ failUpload: 'HTTP 400: Retention policy "pol-gone" not found' });
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { url: FW_URL, retentionPolicyId: 'pol-gone' });
    // The best-effort exception: the flash NEVER fails because of the fleet
    // cache — not even with an explicit policy selection.
    expect(r.success).toBe(true);
    expect(uploads).toHaveLength(1);
    const d = r.details as Record<string, unknown>;
    expect(d.repoStoreWarning).toBe('Could not cache the firmware with retention policy "pol-gone": HTTP 400: Retention policy "pol-gone" not found');
    expect(d.repoRetentionPolicyId).toBeUndefined();
    expect(d.to).toBe(FW_NEW); // the device flashed and rebooted anyway
  });

  it('absent retentionPolicyId → default resolution; the assigned policy is reported as null', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { url: FW_URL });
    expect(r.success).toBe(true);
    expect(uploads[0].meta.retentionPolicyId).toBeUndefined();
    const d = r.details as Record<string, unknown>;
    expect(d.repoStoreWarning).toBeUndefined();
    expect(d.repoRetentionPolicyId).toBe(null); // no explicit policy → default row
  });

  it("absent retentionPolicyId + rejected cache upload → today's silent behavior (no warning key)", async () => {
    const { stub } = makeStubRepo({ failUpload: 'repo is down' });
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { url: FW_URL });
    expect(r.success).toBe(true);
    const d = r.details as Record<string, unknown>;
    expect(d.repoStoreWarning).toBeUndefined();
    expect(d.repoRetentionPolicyId).toBeUndefined();
    expect(d.to).toBe(FW_NEW);
  });

  it('trims an explicit retentionPolicyId', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { url: FW_URL, retentionPolicyId: '  pol-1  ' });
    expect(r.success).toBe(true);
    expect(uploads).toHaveLength(1);
    expect(uploads[0].meta.retentionPolicyId).toBe('pol-1');
    const d = r.details as Record<string, unknown>;
    expect(d.repoRetentionPolicyId).toBe('pol-1');
  });

  it('treats a blank retentionPolicyId as absent — default resolution on the fleet cache', async () => {
    // One execute per test: after a successful flash the stub reports the
    // device already on the target version and the action no-ops (cmp === 0),
    // so a second execute in the same test would never reach the cache upload.
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { url: FW_URL, retentionPolicyId: '   ' });
    expect(r.success).toBe(true);
    expect(uploads[0].meta.retentionPolicyId).toBeUndefined();
    const d = r.details as Record<string, unknown>;
    expect(d.repoRetentionPolicyId).toBe(null); // no explicit policy → default row
  });

  it('the PROVIDER warning fires first when both an instance and a policy are selected and the cache upload rejects', async () => {
    const { stub } = makeStubRepo({ failUpload: 'HTTP 400: unknown file-repo provider' });
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { url: FW_URL, providerId: 'p-gone', retentionPolicyId: 'pol-1' });
    expect(r.success).toBe(true);
    const d = r.details as Record<string, unknown>;
    // Error attribution: the instance warning wins (provider branch first).
    expect(d.repoStoreWarning).toBe('Could not cache the firmware in file-repo instance "p-gone": HTTP 400: unknown file-repo provider');
  });

  it('repoFileId source: retentionPolicyId is inert — no cache upload happens, details unchanged', async () => {
    const sha = createHash('sha256').update(FW_IMAGE).digest('hex');
    const stub = {
      async upload(): Promise<FileRepoEntry> { throw new Error('upload() must NOT run for a repoFileId source'); },
      async list(): Promise<FileRepoEntry[]> { return []; },
      async getMeta(id: string): Promise<FileRepoEntry | null> {
        return { id, name: 'LC-LX-6500-7.20.0192.upx', category: 'firmware', tags: [], sizeBytes: FW_IMAGE.length, sha256: sha, uploadedBy: null, createdAt: new Date().toISOString(), providerId: 'p-elsewhere', retentionPolicyId: null };
      },
      async get(): Promise<Buffer> { return FW_IMAGE; },
      async getStream(): Promise<never> { throw new Error('getStream() not used'); },
      async remove(): Promise<void> { /* not used */ },
      async recordUse(): Promise<{ ok: boolean }> { return { ok: true }; },
    } as unknown as FileRepoClient;
    (globalThis as Record<string, unknown>).__lxRepoStub = stub;
    const r = await fwAction.execute(ctxFor(), { repoFileId: 'stub-fw-existing', retentionPolicyId: 'pol-1' });
    expect(r.success).toBe(true);
    const d = r.details as Record<string, unknown>;
    expect(d.repoRetentionPolicyId).toBeUndefined();
    expect(d.repoStoreWarning).toBeUndefined();
  });
});