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
 * The appliance side is a stub TruenasClient serving the core.download /
 * core.get_jobs / downloadAtPath calls; the file repo is a stub injected by
 * mocking the SDK's createFileRepoClient factory (the action builds it lazily
 * on first upload, then caches it at module level — hence the proxy).
 * src/index is mocked so importing the action registry never starts the
 * plugin's HTTP server.
 */
import { registry } from '../src/actions';
import type { TruenasActionContext } from '../src/actions';
import type { TruenasClient, TruenasCredentials } from '../src/client/truenasClient';
import type { FileRepoClient, FileRepoEntry } from '@unm/plugin-sdk';

jest.mock('../src/index', () => ({
  fsSftpPool: { closeAll: () => undefined },
}));

jest.mock('@unm/plugin-sdk', () => {
  const actual = jest.requireActual('@unm/plugin-sdk');
  return {
    ...actual,
    createFileRepoClient: () =>
      new Proxy({} as FileRepoClient, {
        get(_target, prop) {
          const stub = (globalThis as Record<string, unknown>).__ixRepoStub as FileRepoClient;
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

/** Stub file-repo client: records uploads; optionally rejects them all. */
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
        id: `stub-file-${++nextId}`,
        name: meta.name,
        category: meta.category ?? 'other',
        tags: [],
        sizeBytes: Buffer.byteLength(data),
        sha256: 'stub',
        uploadedBy: null,
        createdAt: new Date().toISOString(),
        providerId: meta.providerId ?? null,
        retentionPolicyId: meta.retentionPolicyId ?? null,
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

/** Stub appliance: config.save via core.download (v26 API) + finished job. */
function fakeClient(bytes: Buffer): TruenasClient {
  return {
    call: async (method: string): Promise<unknown> => {
      if (method === 'core.download') return [7, '/_download/stub-config-backup?auth_token=***'];
      if (method === 'core.get_jobs') return [{ id: 7, state: 'SUCCESS' }];
      throw new Error(`unexpected middlewared call in test: ${method}`);
    },
    downloadAtPath: async (): Promise<Buffer> => bytes,
  } as unknown as TruenasClient;
}

/** Any non-empty bytes — the action only checks length. */
const BACKUP_BYTES = Buffer.from('SQLite format 3 stub backup bytes', 'utf8');

function ctxFor(): TruenasActionContext {
  return {
    client: fakeClient(BACKUP_BYTES),
    creds: {} as TruenasCredentials,
    host: '10.0.0.9',
    deviceId: 'dev-1',
    deviceName: 'nas-test',
  };
}

const downloadAction = registry.getAction('config.backup.download')!;
const restoreAction = registry.getAction('config.restore')!;

describe('config.backup.download — file-repo instance selection (providerId)', () => {
  beforeEach(() => {
    (globalThis as Record<string, unknown>).__ixRepoStub = null;
  });

  it('declares the shared providerId input on the backup action — and NOT on config.restore', () => {
    expect(downloadAction.inputSchema['providerId']).toBeDefined();
    expect((downloadAction.inputSchema['providerId'] as { dynamicOptions?: string }).dynamicOptions).toBe('fileRepoProviders');
    // The existing boolean inputs must survive untouched.
    expect(downloadAction.inputSchema['secretseed']).toBeDefined();
    expect(downloadAction.inputSchema['pool_keys']).toBeDefined();
    expect(downloadAction.inputSchema['root_authorized_keys']).toBeDefined();
    // Restore reads auto-route through the repo — it must never grow the input.
    expect('providerId' in restoreAction.inputSchema).toBe(false);
  });

  it('forwards an explicit providerId to the repo upload and reports the hosting instance', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__ixRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), { providerId: 'p-site-b' });
    expect(r.success).toBe(true);
    expect(uploads).toHaveLength(1);
    expect(uploads[0].meta.providerId).toBe('p-site-b');
    expect((r.details as Record<string, unknown>).repoProviderId).toBe('p-site-b');
    expect((r.details as Record<string, unknown>).repoFileId).toMatch(/^stub-file-/);
  });

  it('omits providerId when the input is absent — default resolution untouched', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__ixRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), {});
    expect(r.success).toBe(true);
    expect(uploads).toHaveLength(1);
    expect(uploads[0].meta.providerId).toBeUndefined();
    // Default provider → the row carries no explicit instance → null.
    expect((r.details as Record<string, unknown>).repoProviderId).toBe(null);
  });

  it('trims an explicit providerId and treats a blank one as absent', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__ixRepoStub = stub;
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
    (globalThis as Record<string, unknown>).__ixRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), { providerId: 'p-gone' });
    // Explicit selection must never degrade to success-with-warning.
    expect(r.success).toBe(false);
    expect(r.error).toBe('Could not store the backup in file-repo instance "p-gone": HTTP 400: unknown file-repo provider');
  });

  it("preserves today's success-with-warning fallback when no instance is selected and the repo rejects", async () => {
    const { stub } = makeStubRepo({ failUpload: 'repo is down' });
    (globalThis as Record<string, unknown>).__ixRepoStub = stub;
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
    (globalThis as Record<string, unknown>).__ixRepoStub = null;
  });

  it('declares the shared retentionPolicyId input on the backup action — and NOT on config.restore', () => {
    expect(downloadAction.inputSchema['retentionPolicyId']).toBeDefined();
    expect((downloadAction.inputSchema['retentionPolicyId'] as { dynamicOptions?: string }).dynamicOptions).toBe('retentionPolicies');
    // The existing boolean inputs must survive untouched.
    expect(downloadAction.inputSchema['secretseed']).toBeDefined();
    // Restore reads auto-route through the repo — it must never grow the input.
    expect('retentionPolicyId' in restoreAction.inputSchema).toBe(false);
  });

  it('forwards an explicit retentionPolicyId to the repo upload and reports the assigned policy', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__ixRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), { retentionPolicyId: 'pol-1' });
    expect(r.success).toBe(true);
    expect(uploads).toHaveLength(1);
    expect(uploads[0].meta.retentionPolicyId).toBe('pol-1');
    expect((r.details as Record<string, unknown>).repoRetentionPolicyId).toBe('pol-1');
  });

  it('omits retentionPolicyId when the input is absent — default resolution untouched', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__ixRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), {});
    expect(r.success).toBe(true);
    expect(uploads[0].meta.retentionPolicyId).toBeUndefined();
    // No policy assigned → the row carries null (kept forever).
    expect((r.details as Record<string, unknown>).repoRetentionPolicyId).toBe(null);
  });

  it('trims an explicit retentionPolicyId and treats a blank one as absent', async () => {
    const { stub, uploads } = makeStubRepo();
    (globalThis as Record<string, unknown>).__ixRepoStub = stub;
    const trimmed = await downloadAction.execute(ctxFor(), { retentionPolicyId: '  pol-1  ' });
    expect(trimmed.success).toBe(true);
    expect(uploads[0].meta.retentionPolicyId).toBe('pol-1');
    const blank = await downloadAction.execute(ctxFor(), { retentionPolicyId: '   ' });
    expect(blank.success).toBe(true);
    expect(uploads[1].meta.retentionPolicyId).toBeUndefined();
  });

  it('FAILS naming the policy when an explicitly selected policy rejects the upload', async () => {
    const { stub } = makeStubRepo({ failUpload: 'HTTP 400: Retention policy "pol-gone" not found' });
    (globalThis as Record<string, unknown>).__ixRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), { retentionPolicyId: 'pol-gone' });
    // Explicit selection must never degrade to success-with-warning.
    expect(r.success).toBe(false);
    expect(r.error).toBe('Could not store the backup with retention policy "pol-gone": HTTP 400: Retention policy "pol-gone" not found');
  });

  it('the PROVIDER branch fires first when both an instance and a policy are selected and the upload rejects', async () => {
    const { stub } = makeStubRepo({ failUpload: 'HTTP 400: unknown file-repo provider' });
    (globalThis as Record<string, unknown>).__ixRepoStub = stub;
    const r = await downloadAction.execute(ctxFor(), { providerId: 'p-gone', retentionPolicyId: 'pol-1' });
    expect(r.success).toBe(false);
    // Review Focus 5: error attribution — the instance error wins.
    expect(r.error).toBe('Could not store the backup in file-repo instance "p-gone": HTTP 400: unknown file-repo provider');
  });
});