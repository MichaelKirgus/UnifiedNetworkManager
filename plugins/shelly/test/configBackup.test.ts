/**
 * Unit tests for the Shelly config-backup/restore feature (src/configBackup.ts
 * + the shelly.config.backup / shelly.config.restore actions).
 *
 * Covers the pure helpers (namespace casing, key parsing, read-only-key
 * stripping, envelope handling) and the action execution path against an
 * in-process fake device + the __setFileRepoForTests seam (stub file repo, injected
 * into the actions module — production path unchanged).
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  componentNameFor, parseComponentKey, stripReadOnlyDeep, extractGen1Settings,
  fetchConfig, restoreConfig,
} from '../src/configBackup';
import { shellyActions, __setFileRepoForTests, type ShellyActionContext } from '../src/actions';
import type { ShellyClientOptions } from '../src/client';
import type { DeviceProfile } from '../src/detect';

interface FakeDevice {
  port: number;
  hits: Array<{ method: string; url: string; body?: Record<string, unknown> }>;
  rpcCalls: Array<{ method: string; params?: unknown }>;
  close(): Promise<void>;
}

const GEN1: DeviceProfile = { gen: 1, model: 'SHSW-1', name: 'Shelly Switch', mac: 'BCDCB43E9A0C', fw: '4.3.0' };
const GEN2_CLASSIC: DeviceProfile = { gen: 2, ns: 'classic', model: 'SWN-1PM', name: 'Plus Wave', mac: '0050C1A63920', fw: '1.4.1' };
const GEN2_MODERN: DeviceProfile = { gen: 2, ns: 'modern', model: 'Pro4Gen4', name: 'Pro 4 Gen4', mac: 'AABBCCDDEE01', fw: '2.0.5' };

/**
 * In-process fake device that serves both Gen1 REST (GET/POST /settings) and
 * Gen2 JSON-RPC (POST /rpc) — dispatches on the request path and, for RPC,
 * on the method inside the batch.
 */
function startFakeDevice(opts: {
  getConfig?: unknown;
  settings?: Record<string, unknown>;
  failRpcMethods?: string[];
}): Promise<FakeDevice> {
  const state: FakeDevice = { port: 0, hits: [], rpcCalls: [], close: async () => {} };
  const failRpc = new Set(opts.failRpcMethods ?? []);
  const server = http.createServer((req, res) => {
    let rawBody = '';
    req.on('data', (c) => (rawBody += c));
    req.on('end', () => {
      let body: Record<string, unknown> | undefined;
      if (rawBody) {
        try {
          const parsed = JSON.parse(rawBody);
          body = { __batch: Array.isArray(parsed) ? parsed : [parsed] };
        } catch { /* non-JSON */ }
      }
      state.hits.push({ method: req.method ?? '', url: req.url ?? '', body });

      if (req.url === '/rpc' && req.method === 'POST') {
        const batch = (body?.__batch ?? []) as Array<{ id: number; method: string; params?: unknown }>;
        const results = batch.map((m) => {
          state.rpcCalls.push({ method: m.method, params: m.params });
          if (failRpc.has(m.method)) {
            return { jsonrpc: '2.0', id: m.id, error: { code: -32603, message: 'boom' } };
          }
          if (m.method === 'Shelly.GetConfig') return { jsonrpc: '2.0', id: m.id, result: opts.getConfig ?? {} };
          return { jsonrpc: '2.0', id: m.id, result: {} };
        });
        res.statusCode = 200;
        res.end(JSON.stringify(results));
        return;
      }
      if (req.url === '/settings' && req.method === 'GET') {
        res.statusCode = 200;
        res.end(JSON.stringify(opts.settings ?? { wifi_sta: { enabled: true, ssid: 'mock-ssid', password: 'mock-wifi-password' } }));
        return;
      }
      if (req.url === '/settings' && req.method === 'POST') {
        res.statusCode = 200;
        res.end('{}');
        return;
      }
      res.statusCode = 404;
      res.end('{}');
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      state.port = (server.address() as AddressInfo).port;
      state.close = () => new Promise<void>((r) => server.close(() => r()));
      resolve(state);
    });
  });
}

function ctxFor(port: number, profile: DeviceProfile): ShellyActionContext {
  const client: ShellyClientOptions = { address: `http://127.0.0.1:${port}`, transport: 'http', timeoutMs: 2000 };
  return { client, profile, deviceId: 'unit-test-device', managementAddress: `127.0.0.1:${port}` };
}

function stubRepo(): { files: Map<string, { name: string; category: string; bytes: Buffer }> } {
  const files = new Map<string, { name: string; category: string; bytes: Buffer }>();
  let nextId = 0;
  __setFileRepoForTests({
    async upload(data: Buffer, meta: { name: string; category?: string; tags?: string[] }) {
      const id = `stub-file-${++nextId}`;
      files.set(id, { name: meta.name, category: meta.category ?? '', bytes: data });
      return { id, name: meta.name, category: meta.category ?? null, tags: [], sizeBytes: data.length, sha256: 'stub', uploadedBy: 'unm', createdAt: new Date().toISOString() };
    },
    async get(id: string) {
      const f = files.get(id);
      if (!f) throw new Error(`file ${id} not found`);
      return f.bytes;
    },
    async getMeta(id: string) {
      const f = files.get(id);
      if (!f) return null;
      return { id, name: f.name, category: f.category, tags: [], sizeBytes: f.bytes.length, sha256: 'stub', uploadedBy: 'unm', createdAt: new Date().toISOString() };
    },
    async recordUse() {
      return { ok: true };
    },
  } as any);
  return { files };
}

describe('componentNameFor — namespace-aware casing', () => {
  it('maps WiFi/Sys/Switch to the correct casing', () => {
    expect(componentNameFor('wifi', 'classic')).toBe('WiFi');
    expect(componentNameFor('wifi', 'modern')).toBe('Wifi');
    expect(componentNameFor('sys', 'classic')).toBe('Sys');
    expect(componentNameFor('sys', 'modern')).toBe('Sys');
    expect(componentNameFor('switch', 'classic')).toBe('Switch');
    expect(componentNameFor('switch', 'modern')).toBe('Switch');
  });

  it('passes through unknown component names unmodified', () => {
    expect(componentNameFor('mqtt', 'classic')).toBe('Mqtt'); // default capitalized
  });
});

describe('parseComponentKey — event/instance suffixes', () => {
  it('splits off the :id suffix (single-instance keys have none)', () => {
    expect(parseComponentKey('wifi')).toStrictEqual({ componentKey: 'wifi' });
    expect(parseComponentKey('switch:0')).toStrictEqual({ componentKey: 'switch', id: 0 });
    expect(parseComponentKey('outlet:1')).toStrictEqual({ componentKey: 'outlet', id: 1 });
  });
});

describe('stripReadOnlyDeep — read-only key removal', () => {
  it('strips cfg_rev from nested objects and arrays', () => {
    const input = {
      sys: { name: 'M', cfg_rev: 5 },
      wifi: [{ ssid: 'A', cfg_rev: 2 }, { ssid: 'B', cfg_rev: 3 }],
      switch: { cfg_rev: 1 },
    };
    const out = stripReadOnlyDeep(input) as Record<string, any>;
    expect(out.sys).toStrictEqual({ name: 'M' });
    expect(out.wifi).toStrictEqual([{ ssid: 'A' }, { ssid: 'B' }]);
    expect(out.switch).toStrictEqual({});
    // original must be left untouched
    expect((input.sys as any).cfg_rev).toBe(5);
  });

  it('leaves leaf values and arrays untouched', () => {
    expect(stripReadOnlyDeep({ temperature: { enabled: true } })).toStrictEqual({ temperature: { enabled: true } });
  });
});

describe('extractGen1Settings — envelope handling', () => {
  it('unwraps the settings envelope', () => {
    expect(extractGen1Settings({ settings: { wifi_sta: {} } })).toStrictEqual({ wifi_sta: {} });
  });

  it('passes a bare settings object through unchanged', () => {
    expect(extractGen1Settings({ wifi_sta: { enabled: true } })).toStrictEqual({ wifi_sta: { enabled: true } });
  });

  it('returns {} for non-object input', () => {
    expect(extractGen1Settings(null)).toStrictEqual({});
    expect(extractGen1Settings('nope')).toStrictEqual({});
  });
});

describe('fetchConfig — Gen1 + Gen2', () => {
  it('Gen1: GET /settings, unwraps envelope keys', async () => {
    const dev = await startFakeDevice({ settings: { wifi_sta: { enabled: true, ssid: 'A' }, cfg_rev: 9 } });
    try {
      const fetched = await fetchConfig({ address: `http://127.0.0.1:${dev.port}`, transport: 'http', timeoutMs: 2000 }, undefined, GEN1);
      if (!fetched.ok) throw new Error(`fetchConfig failed: ${fetched.error}`);
      expect(fetched.config).toStrictEqual({ wifi_sta: { enabled: true, ssid: 'A' }, cfg_rev: 9 });
      expect(dev.hits.some((h) => h.method === 'GET' && h.url === '/settings')).toBe(true);
    } finally {
      await dev.close();
    }
  });

  it('Gen2 classic: Shelly.GetConfig with read-only stripped', async () => {
    const dev = await startFakeDevice({
      getConfig: { sys: { name: 'M', cfg_rev: 5 }, wifi: { ssid: 'A', password: 'P', cfg_rev: 2 } },
    });
    try {
      const fetched = await fetchConfig({ address: `http://127.0.0.1:${dev.port}`, transport: 'http', timeoutMs: 2000 }, undefined, GEN2_CLASSIC);
      if (!fetched.ok) throw new Error(`fetchConfig failed: ${fetched.error}`);
      expect(fetched.config).toStrictEqual({ sys: { name: 'M' }, wifi: { ssid: 'A', password: 'P' } });
      expect(dev.rpcCalls.map((c) => c.method)).toContain('Shelly.GetConfig');
    } finally {
      await dev.close();
    }
  });
});

describe('restoreConfig — Gen1 + Gen2', () => {
  it('Gen1: POSTs the full settings object back to /settings', async () => {
    const dev = await startFakeDevice({});
    try {
      const r = await restoreConfig({ address: `http://127.0.0.1:${dev.port}`, transport: 'http', timeoutMs: 2000 }, undefined, GEN1, { wifi_sta: { enabled: true, ssid: 'A' }, cfg_rev: 9 });
      expect(r.ok).toBe(true);
      const postHit = dev.hits.find((h) => h.method === 'POST' && h.url === '/settings');
      expect(postHit).toBeDefined();
      const settingsSent = (postHit!.body as any)?.__batch?.[0];
      expect(settingsSent).toMatchObject({ wifi_sta: { enabled: true, ssid: 'A' } });
      expect(r.failures).toEqual([]);
    } finally {
      await dev.close();
    }
  });

  it('Gen1: transport failure is reported honestly (never as success)', async () => {
    // No device listening — the client must surface the failure.
    const deadClient: ShellyClientOptions = { address: 'http://127.0.0.1:1', transport: 'http', timeoutMs: 500 };
    const r = await restoreConfig(deadClient, undefined, GEN1, { wifi_sta: {} });
    expect(r.ok).toBe(false);
    expect(r.failures.length).toBeGreaterThan(0);
  });

  it('Gen2 classic: per-component SetConfig with cfg_rev stripped, namespace-correct casing', async () => {
    const dev = await startFakeDevice({});
    try {
      const r = await restoreConfig(
        { address: `http://127.0.0.1:${dev.port}`, transport: 'http', timeoutMs: 2000 }, undefined, GEN2_CLASSIC,
        { sys: { name: 'M' }, wifi: { ssid: 'A' }, switch: { cfg_rev: 1 } }
      );
      expect(r.ok).toBe(true);
      const methods = dev.rpcCalls.map((c) => c.method);
      expect(methods).toContain('Sys.SetConfig');
      expect(methods).toContain('WiFi.SetConfig');
      expect(methods).toContain('Switch.SetConfig');
      // cfg_rev must not ride along in the restore payload
      for (const call of dev.rpcCalls) {
        const params = call.params as { config?: Record<string, unknown> };
        expect(params?.config?.cfg_rev).toBeUndefined();
      }
    } finally {
      await dev.close();
    }
  });

  it('Gen2 modern: Wifi casing (not WiFi)', async () => {
    const dev = await startFakeDevice({});
    try {
      const r = await restoreConfig(
        { address: `http://127.0.0.1:${dev.port}`, transport: 'http', timeoutMs: 2000 }, undefined, GEN2_MODERN, { wifi: { ssid: 'A' } }
      );
      expect(r.ok).toBe(true);
      expect(dev.rpcCalls.map((c) => c.method)).toContain('Wifi.SetConfig');
    } finally {
      await dev.close();
    }
  });

  it('Gen2: per-component failure is reported, never thrown', async () => {
    const dev = await startFakeDevice({ failRpcMethods: ['WiFi.SetConfig'] });
    try {
      const r = await restoreConfig(
        { address: `http://127.0.0.1:${dev.port}`, transport: 'http', timeoutMs: 2000 }, undefined, GEN2_CLASSIC, { sys: { name: 'M' }, wifi: { ssid: 'A' } }
      );
      expect(r.ok).toBe(false);
      expect(r.failures.some((f) => f.component === 'wifi')).toBe(true);
    } finally {
      await dev.close();
    }
  });
});

let repo: Awaited<ReturnType<typeof stubRepo>>;

describe('config backup / restore actions (stub file repo)', () => {
  beforeEach(() => {
    repo = stubRepo();
  });
  afterEach(() => {
    __setFileRepoForTests(undefined);
  });
  // (see below for action-level tests)

  it('config.backup: fetches config, uploads it, records the use note', async () => {
    const dev = await startFakeDevice({ settings: { wifi_sta: { enabled: true, ssid: 'A' } } });
    try {
      const r = await shellyActions.getAction('shelly.config.backup')!.execute(ctxFor(dev.port, GEN1), {});
      expect(r.success).toBe(true);
      const d = r.details as Record<string, any>;
      expect(d.repoFileId).toMatch(/^stub-file-/);
      expect(d.source).toBe('gen1-rest-settings');
      expect(d.sizeBytes).toBeGreaterThan(0);
      expect(d.fileName).toMatch(/config-backup/);
      const bytes = repo.files.get(d.repoFileId)?.bytes;
      expect(bytes).toBeDefined();
      expect(JSON.parse(bytes!.toString('utf8'))).toMatchObject({ wifi_sta: { ssid: 'A' } });
    } finally {
      await dev.close();
    }
  });

  it('config.backup: repo upload failure is reported, never base64-leaks the config', async () => {
    __setFileRepoForTests({
      async upload() { throw new Error('repo is down'); },
      async get() { throw new Error('unreachable'); },
      async getMeta() { return null; },
      async recordUse() { return { ok: true }; },
    } as any);
    const dev = await startFakeDevice({ settings: { wifi_sta: { ssid: 'A', password: 'SUPER-SECRET-P' } } });
    try {
      const r = await shellyActions.getAction('shelly.config.backup')!.execute(ctxFor(dev.port, GEN1), {});
      expect(r.success).toBe(false);
      // honest error — never the config payload
      expect(String((r.details as any)?.error ?? '')).toMatch(/repo is down/);
      expect(JSON.stringify(r)).not.toContain('SUPER-SECRET-P');
    } finally {
      await dev.close();
    }
  });

  it('config.restore: happy path — file fetched, parsed, settings written back (Gen2 classic)', async () => {
    const dev = await startFakeDevice({
      getConfig: { sys: { name: 'BackupHost' }, wifi: { ssid: 'A', password: 'P' } },
    });
    try {
      // Upload a config JSON through the stub repo using the action's own upload path.
      const backup = await shellyActions.getAction('shelly.config.backup')!.execute(ctxFor(dev.port, GEN2_CLASSIC), {});
      expect(backup.success).toBe(true);
      const repoFileId = (backup.details as any).repoFileId as string;
      // Feed a new (different) device state into the restore step is unnecessary —
      // the restore payload comes from the uploaded file.
      const r = await shellyActions.getAction('shelly.config.restore')!.execute(ctxFor(dev.port, GEN2_CLASSIC), { repoFileId });
      expect(r.success).toBe(true);
      const d = r.details as Record<string, any>;
      expect(d.repoFileId).toBe(repoFileId);
      expect(d.fileName).toMatch(/config-backup/);
      expect((d.componentsRestored as string[]).length).toBeGreaterThan(0);
      expect(dev.rpcCalls.map((c) => c.method)).toContain('Sys.SetConfig');
    } finally {
      await dev.close();
    }
  });

  it('config.restore: missing repo id fails honestly', async () => {
    const dev = await startFakeDevice({});
    try {
      const r = await shellyActions.getAction('shelly.config.restore')!.execute(ctxFor(dev.port, GEN1), { repoFileId: 'does-not-exist' });
      expect(r.success).toBe(false);
      expect(String((r.details as any)?.error ?? '')).toMatch(/non-existent|not found|fetch failed/i);
    } finally {
      await dev.close();
    }
  });

  it('config.restore: non-JSON payload fails before touching the device', async () => {
    __setFileRepoForTests({
      async upload() { return { id: 'stub-file-n', name: 'n.json', category: 'config-backup', tags: [], sizeBytes: 4, sha256: 'x', uploadedBy: 'unm', createdAt: new Date().toISOString() }; },
      async get() { return Buffer.from('not json'); },
      async getMeta() { return { id: 'stub-file-n', name: 'n.json', category: 'config-backup', tags: [], sizeBytes: 4, sha256: 'x', uploadedBy: 'unm', createdAt: new Date().toISOString() }; },
      async recordUse() { return { ok: true }; },
    } as any);
    const dev = await startFakeDevice({});
    try {
      const r = await shellyActions.getAction('shelly.config.restore')!.execute(ctxFor(dev.port, GEN2_CLASSIC), { repoFileId: 'stub-file-n' });
      expect(r.success).toBe(false);
      expect(dev.rpcCalls.length).toBe(0); // never touched the device
    } finally {
      await dev.close();
    }
  });
});

// --- file-repo instance selection (providerId) -------------------------------------
// The optional `providerId` input contract for shelly.config.backup:
//  - explicit providerId → forwarded to the repo upload; the entry's ACTUAL
//    hosting instance is reported as details.repoProviderId; a rejected upload
//    FAILS the action naming the instance (never success-with-warning).
//  - absent/empty providerId → today's behavior byte-for-byte (default
//    resolution; on repo failure the honest success:false error shape stays).
describe('shelly.config.backup — file-repo instance selection (providerId)', () => {
  /** Stub repo recording upload meta; echoes the instance ACTUALLY hosting the bytes. */
  function providerStubRepo(opts: { failUpload?: string } = {}): { uploads: Array<{ name: string; category?: string; tags?: string[]; providerId?: string }> } {
    const uploads: Array<{ name: string; category?: string; tags?: string[]; providerId?: string }> = [];
    __setFileRepoForTests({
      async upload(data: Buffer, meta: { name: string; category?: string; tags?: string[]; providerId?: string }) {
        uploads.push(meta);
        if (opts.failUpload) throw new Error(opts.failUpload);
        return { id: 'stub-file-p', name: meta.name, category: meta.category ?? 'other', tags: [], sizeBytes: data.length, sha256: 'stub', uploadedBy: null, createdAt: new Date().toISOString(), providerId: meta.providerId ?? null };
      },
      async get() { throw new Error('unreachable'); },
      async getMeta() { return null; },
      async recordUse() { return { ok: true }; },
    } as any);
    return { uploads };
  }

  const backupAction = shellyActions.getAction('shelly.config.backup')!;
  const restoreAction = shellyActions.getAction('shelly.config.restore')!;

  afterEach(() => {
    __setFileRepoForTests(undefined);
  });

  it('declares the shared providerId input on the backup action — and NOT on config.restore', () => {
    expect(backupAction.inputSchema['providerId']).toBeDefined();
    expect((backupAction.inputSchema['providerId'] as { dynamicOptions?: string }).dynamicOptions).toBe('fileRepoProviders');
    // Restore reads auto-route through the repo — it must never grow the input.
    expect('providerId' in restoreAction.inputSchema).toBe(false);
  });

  it('forwards an explicit providerId to the repo upload and reports the hosting instance', async () => {
    const { uploads } = providerStubRepo();
    const dev = await startFakeDevice({ settings: { wifi_sta: { enabled: true, ssid: 'A' } } });
    try {
      const r = await backupAction.execute(ctxFor(dev.port, GEN1), { providerId: 'p-site-b' });
      expect(r.success).toBe(true);
      expect(uploads).toHaveLength(1);
      expect(uploads[0].providerId).toBe('p-site-b');
      expect((r.details as Record<string, unknown>).repoProviderId).toBe('p-site-b');
      expect((r.details as Record<string, unknown>).repoFileId).toMatch(/^stub-file-/);
    } finally {
      await dev.close();
    }
  });

  it('omits providerId when the input is absent — default resolution untouched', async () => {
    const { uploads } = providerStubRepo();
    const dev = await startFakeDevice({ settings: { wifi_sta: { enabled: true, ssid: 'A' } } });
    try {
      const r = await backupAction.execute(ctxFor(dev.port, GEN1), {});
      expect(r.success).toBe(true);
      expect(uploads).toHaveLength(1);
      expect(uploads[0].providerId).toBeUndefined();
      // Default provider → the row carries no explicit instance → null.
      expect((r.details as Record<string, unknown>).repoProviderId).toBe(null);
    } finally {
      await dev.close();
    }
  });

  it('trims an explicit providerId and treats a blank one as absent', async () => {
    const { uploads } = providerStubRepo();
    const dev = await startFakeDevice({ settings: { wifi_sta: { enabled: true, ssid: 'A' } } });
    try {
      const trimmed = await backupAction.execute(ctxFor(dev.port, GEN1), { providerId: '  p-site-b  ' });
      expect(trimmed.success).toBe(true);
      expect(uploads[0].providerId).toBe('p-site-b');
      const blank = await backupAction.execute(ctxFor(dev.port, GEN1), { providerId: '   ' });
      expect(blank.success).toBe(true);
      expect(uploads[1].providerId).toBeUndefined();
      expect((blank.details as Record<string, unknown>).repoProviderId).toBe(null);
    } finally {
      await dev.close();
    }
  });

  it('FAILS naming the instance when an explicitly selected provider rejects the upload', async () => {
    providerStubRepo({ failUpload: 'HTTP 400: unknown file-repo provider' });
    const dev = await startFakeDevice({ settings: { wifi_sta: { enabled: true, ssid: 'A' } } });
    try {
      const r = await backupAction.execute(ctxFor(dev.port, GEN1), { providerId: 'p-gone' });
      // Explicit selection must never degrade to success-with-warning.
      expect(r.success).toBe(false);
      expect(r.error).toBe('Could not store the backup in file-repo instance "p-gone": HTTP 400: unknown file-repo provider');
    } finally {
      await dev.close();
    }
  });

  it("preserves today's honest failure when no instance is selected and the repo rejects", async () => {
    providerStubRepo({ failUpload: 'repo is down' });
    const dev = await startFakeDevice({ settings: { wifi_sta: { ssid: 'A', password: 'SUPER-SECRET-P' } } });
    try {
      const r = await backupAction.execute(ctxFor(dev.port, GEN1), {});
      // Shelly's existing no-instance failure shape (success:false + details.error),
      // byte-for-byte — and still no base64 leak of the config.
      expect(r.success).toBe(false);
      expect(String((r.details as any)?.error ?? '')).toMatch(/^Backup downloaded \(\d+ bytes\) but could NOT be stored in the UNM file repository: repo is down$/);
      expect(JSON.stringify(r)).not.toContain('SUPER-SECRET-P');
    } finally {
      await dev.close();
    }
  });
});

// --- retention policy selection (retentionPolicyId) ---------------------------------
// Same contract as the instance picker: explicit → forwarded to the upload meta
// (x-file-retention-policy header) and reported back as details.repoRetentionPolicyId
// (the row's ACTUAL policy); an explicitly selected policy rejecting the upload
// FAILS the action naming the policy (provider branch still fires first when both
// are set); absent/empty → default resolution untouched (honest failure shape).
describe('shelly.config.backup — retention policy selection (retentionPolicyId)', () => {
  /** Stub repo recording upload meta; echoes the policy ACTUALLY assigned to the row. */
  function retentionStubRepo(opts: { failUpload?: string } = {}): { uploads: Array<{ name: string; category?: string; tags?: string[]; providerId?: string; retentionPolicyId?: string }> } {
    const uploads: Array<{ name: string; category?: string; tags?: string[]; providerId?: string; retentionPolicyId?: string }> = [];
    __setFileRepoForTests({
      async upload(data: Buffer, meta: { name: string; category?: string; tags?: string[]; providerId?: string; retentionPolicyId?: string }) {
        uploads.push(meta);
        if (opts.failUpload) throw new Error(opts.failUpload);
        return { id: 'stub-file-p', name: meta.name, category: meta.category ?? 'other', tags: [], sizeBytes: data.length, sha256: 'stub', uploadedBy: null, createdAt: new Date().toISOString(), providerId: meta.providerId ?? null, retentionPolicyId: meta.retentionPolicyId ?? null };
      },
      async get() { throw new Error('unreachable'); },
      async getMeta() { return null; },
      async recordUse() { return { ok: true }; },
    } as any);
    return { uploads };
  }

  const backupAction = shellyActions.getAction('shelly.config.backup')!;
  const restoreAction = shellyActions.getAction('shelly.config.restore')!;

  afterEach(() => {
    __setFileRepoForTests(undefined);
  });

  it('declares the shared retentionPolicyId input on the backup action — and NOT on config.restore', () => {
    expect(backupAction.inputSchema['retentionPolicyId']).toBeDefined();
    expect((backupAction.inputSchema['retentionPolicyId'] as { dynamicOptions?: string }).dynamicOptions).toBe('retentionPolicies');
    // Restore reads are unaffected by assignment — it must never grow the input.
    expect('retentionPolicyId' in restoreAction.inputSchema).toBe(false);
  });

  it('forwards an explicit retentionPolicyId to the repo upload and reports the assigned policy', async () => {
    const { uploads } = retentionStubRepo();
    const dev = await startFakeDevice({ settings: { wifi_sta: { enabled: true, ssid: 'A' } } });
    try {
      const r = await backupAction.execute(ctxFor(dev.port, GEN1), { retentionPolicyId: 'pol-1' });
      expect(r.success).toBe(true);
      expect(uploads).toHaveLength(1);
      expect(uploads[0].retentionPolicyId).toBe('pol-1');
      expect((r.details as Record<string, unknown>).repoRetentionPolicyId).toBe('pol-1');
    } finally {
      await dev.close();
    }
  });

  it('omits retentionPolicyId when the input is absent — default resolution untouched', async () => {
    const { uploads } = retentionStubRepo();
    const dev = await startFakeDevice({ settings: { wifi_sta: { enabled: true, ssid: 'A' } } });
    try {
      const r = await backupAction.execute(ctxFor(dev.port, GEN1), {});
      expect(r.success).toBe(true);
      expect(uploads[0].retentionPolicyId).toBeUndefined();
      // No policy assigned → the row carries null (kept forever).
      expect((r.details as Record<string, unknown>).repoRetentionPolicyId).toBe(null);
    } finally {
      await dev.close();
    }
  });

  it('trims an explicit retentionPolicyId and treats a blank one as absent', async () => {
    const { uploads } = retentionStubRepo();
    const dev = await startFakeDevice({ settings: { wifi_sta: { enabled: true, ssid: 'A' } } });
    try {
      const trimmed = await backupAction.execute(ctxFor(dev.port, GEN1), { retentionPolicyId: '  pol-1  ' });
      expect(trimmed.success).toBe(true);
      expect(uploads[0].retentionPolicyId).toBe('pol-1');
      const blank = await backupAction.execute(ctxFor(dev.port, GEN1), { retentionPolicyId: '   ' });
      expect(blank.success).toBe(true);
      expect(uploads[1].retentionPolicyId).toBeUndefined();
    } finally {
      await dev.close();
    }
  });

  it('FAILS naming the policy when an explicitly selected policy rejects the upload', async () => {
    retentionStubRepo({ failUpload: 'HTTP 400: Retention policy "pol-gone" not found' });
    const dev = await startFakeDevice({ settings: { wifi_sta: { enabled: true, ssid: 'A' } } });
    try {
      const r = await backupAction.execute(ctxFor(dev.port, GEN1), { retentionPolicyId: 'pol-gone' });
      // Explicit selection must never degrade to success-with-warning.
      expect(r.success).toBe(false);
      expect(r.error).toBe('Could not store the backup with retention policy "pol-gone": HTTP 400: Retention policy "pol-gone" not found');
    } finally {
      await dev.close();
    }
  });

  it('the PROVIDER branch fires first when both an instance and a policy are selected and the upload rejects', async () => {
    retentionStubRepo({ failUpload: 'HTTP 400: unknown file-repo provider' });
    const dev = await startFakeDevice({ settings: { wifi_sta: { enabled: true, ssid: 'A' } } });
    try {
      const r = await backupAction.execute(ctxFor(dev.port, GEN1), { providerId: 'p-gone', retentionPolicyId: 'pol-1' });
      expect(r.success).toBe(false);
      // Review Focus 5: error attribution — the instance error wins.
      expect(r.error).toBe('Could not store the backup in file-repo instance "p-gone": HTTP 400: unknown file-repo provider');
    } finally {
      await dev.close();
    }
  });
});
