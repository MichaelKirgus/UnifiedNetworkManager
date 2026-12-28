/**
 * Unit tests for the Shelly action catalog (src/actions.ts) — validation and
 * per-generation execute() against an in-process mock device that records
 * exactly which endpoint/method each action hit.
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { validateInput, isValidInput } from '@unm/plugin-sdk';
import { shellyActions, ShellyActionContext } from '../src/actions';
import type { ShellyClientOptions } from '../src/client';
import type { DeviceProfile } from '../src/detect';

interface MockOpts {
  /** When true, relay writes report success but do NOT change state (silent miss). */
  silentMiss?: boolean;
  /** Pre-seed relay states (e.g. relay 0 starts OFF) so a dropped set is observable. */
  initialRelays?: Record<number, boolean>;
}

interface MockDevice {
  port: number;
  hits: Array<{ method: string; url: string; body?: Record<string, unknown> }>;
  /** Live relay state the mock serves on re-read (Gen1 /status, Gen2+ Switch.Get). */
  relayStates: Record<number, boolean>;
  close(): Promise<void>;
}

function startMockDevice(opts: MockOpts = {}): Promise<MockDevice> {
  const relayStates: Record<number, boolean> = { ...(opts.initialRelays ?? {}) };
  const state: MockDevice = { port: 0, hits: [], relayStates, close: async () => {} };
  const server = http.createServer((req, res) => {
    let rawBody = '';
    req.on('data', (c) => (rawBody += c));
    req.on('end', () => {
      let body: Record<string, unknown> | undefined;
      if (rawBody) {
        try {
          const parsed = JSON.parse(rawBody);
          // Normalise to __batch for BOTH array and single-object bodies — the
          // client now sends one single-object request per method.
          body = { __batch: Array.isArray(parsed) ? parsed : [parsed] };
        } catch { /* non-JSON */ }
      }
      state.hits.push({ method: req.method ?? '', url: req.url ?? '', body });

      if (req.url === '/rpc' && req.method === 'POST') {
        const batch = (body?.__batch ?? []) as Array<{ id: number; method: string; params?: Record<string, unknown> }>;
        // State-aware for the Switch component so setRelay's verification re-read
        // (Switch.Get) sees what Switch.Set wrote; every other method keeps the
        // bare `result: {}` the firmware/reboot tests rely on.
        const results = batch.map((m) => {
          if (m.method === 'Switch.Set') {
            const id = Number(m.params?.id ?? 0);
            const on = m.params?.on === true;
            if (!opts.silentMiss) relayStates[id] = on;
            return { jsonrpc: '2.0', id: m.id, result: { id, on } };
          }
          if (m.method === 'Switch.Get') {
            const id = Number(m.params?.id ?? 0);
            return { jsonrpc: '2.0', id: m.id, result: { id, on: relayStates[id] === true } };
          }
          return { jsonrpc: '2.0', id: m.id, result: {} };
        });
        res.statusCode = 200;
        res.end(JSON.stringify(results));
      } else if (req.url === '/ota?update=true') {
        res.statusCode = 200;
        res.end(JSON.stringify({ ota: 'pending' }));
      } else if (/^\/relay\/(\d+)\?turn=(on|off)$/.test(req.url ?? '')) {
        // Gen1 relay set — records the state (unless simulating a silent miss)
        // and answers with the resulting `ison`.
        const m = (req.url ?? '').match(/^\/relay\/(\d+)\?turn=(on|off)$/)!;
        const id = Number(m[1]);
        const on = m[2] === 'on';
        if (!opts.silentMiss) relayStates[id] = on;
        res.statusCode = 200;
        res.end(JSON.stringify({ ison: relayStates[id] === true }));
      } else if (req.url === '/status') {
        // Gen1 status — relay state id-keyed, exactly what readRelayState re-reads.
        const relays = Object.entries(relayStates).map(([k, v]) => ({ id: Number(k), ison: v === true }));
        res.statusCode = 200;
        res.end(JSON.stringify({ relays }));
      } else if (req.url === '/reboot') {
        res.statusCode = 200;
        res.end('{}');
      } else {
        res.statusCode = 404;
        res.end('{}');
      }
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
  return { client, profile };
}

const GEN1: DeviceProfile = { gen: 1, model: 'SHSW-1', name: 'Shelly Switch', mac: 'BCDCB43E9A0C', fw: '4.3.0' };
const GEN2_CLASSIC: DeviceProfile = { gen: 2, ns: 'classic', model: 'SWN-1PM', name: 'Plus Wave', mac: '0050C1A63920', fw: '1.4.1' };
const GEN2_MODERN: DeviceProfile = { gen: 2, ns: 'modern', model: 'Pro4Gen4', name: 'Pro 4 Gen4', mac: 'AABBCCDDEE01', fw: '2.0.5' };

describe('shellyActions — registry shape', () => {
  it('exposes all five actions in the catalog with correct modules', () => {
    const ids = shellyActions.listCatalog().map((a) => a.id).sort();
    expect(ids).toEqual(['shelly.config.backup', 'shelly.config.restore', 'shelly.firmware.update', 'shelly.reboot', 'shelly.setRelay']);
    expect(shellyActions.listModules().sort()).toEqual(['Config', 'Firmware', 'Relays', 'System']);
    expect(shellyActions.getAction('shelly.firmware.update')?.riskLevel).toBe('dangerous');
    expect(shellyActions.getAction('shelly.reboot')?.riskLevel).toBe('write');
    expect(shellyActions.getAction('shelly.setRelay')?.riskLevel).toBe('write');
    expect(shellyActions.getAction('shelly.config.backup')?.riskLevel).toBe('read');
    expect(shellyActions.getAction('shelly.config.restore')?.riskLevel).toBe('dangerous');
  });

  it('validates the stage enum — rejects unknown stages, accepts stable/beta/absent', () => {
    const schema = shellyActions.getAction('shelly.firmware.update')!.inputSchema;
    expect(validateInput(schema, { stage: 'nightly' })).toHaveLength(1);
    expect(isValidInput(schema, { stage: 'stable' })).toBe(true);
    expect(isValidInput(schema, { stage: 'beta' })).toBe(true);
    expect(isValidInput(schema, {})).toBe(true); // stage optional — defaults to stable
  });

  it('config.backup takes no input', () => {
    const schema = shellyActions.getAction('shelly.config.backup')!.inputSchema;
    expect(isValidInput(schema, {})).toBe(true);
    expect(validateInput(schema, { unexpected: 'nope' })).toHaveLength(0); // unknown keys are tolerated
  });

  it('config.restore requires a repoFileId string', () => {
    const schema = shellyActions.getAction('shelly.config.restore')!.inputSchema;
    expect(isValidInput(schema, { repoFileId: 'repo-id-123' })).toBe(true);
    expect(isValidInput(schema, {})).toBe(false);
    expect(validateInput(schema, {})).toHaveLength(1); // required
    expect(validateInput(schema, { repoFileId: 42 })).toHaveLength(1); // must be string
  });

  it('reboot accepts an optional soft flag (defaults to full reboot)', () => {
    const schema = shellyActions.getAction('shelly.reboot')!.inputSchema;
    expect(isValidInput(schema, {})).toBe(true); // no input — full reboot
    expect(isValidInput(schema, { soft: true })).toBe(true);
    expect(validateInput(schema, { soft: 'yes' })).toHaveLength(1); // must be boolean
  });

  it('setRelay requires a boolean on; relayId is optional and bounded', () => {
    const schema = shellyActions.getAction('shelly.setRelay')!.inputSchema;
    expect(validateInput(schema, {})).toHaveLength(1); // missing on
    expect(isValidInput(schema, { on: true })).toBe(true); // relayId defaults to 0
    expect(isValidInput(schema, { on: false, relayId: 3 })).toBe(true);
    expect(validateInput(schema, { on: true, relayId: -1 })).toHaveLength(1);
    expect(validateInput(schema, { on: 'yes' })).toHaveLength(1);
  });
});

describe('shelly.firmware.update — Gen1 (GET /ota?update=true)', () => {
  it('triggers the documented endpoint and reports "update started"', async () => {
    const dev = await startMockDevice();
    try {
      const r = await shellyActions.getAction('shelly.firmware.update')!.execute(ctxFor(dev.port, GEN1), {});
      expect(dev.hits).toEqual([{ method: 'GET', url: '/ota?update=true' }]);
      expect(r.success).toBe(true);
      expect(r.applied).toBe(true);
      expect(String((r.details as Record<string, unknown>)?.note)).toMatch(/reboot/i);
    } finally {
      await dev.close();
    }
  });

  it('rejects the beta stage without touching the device (Gen1 is stable-only)', async () => {
    const dev = await startMockDevice();
    try {
      const r = await shellyActions.getAction('shelly.firmware.update')!.execute(ctxFor(dev.port, GEN1), { stage: 'beta' });
      expect(dev.hits).toEqual([]); // no HTTP at all
      expect(r.success).toBe(false);
      expect(String((r.details as Record<string, unknown>)?.error)).toMatch(/stable/i);
    } finally {
      await dev.close();
    }
  });

  it('rejects a custom URL on Gen1', async () => {
    const dev = await startMockDevice();
    try {
      const r = await shellyActions.getAction('shelly.firmware.update')!.execute(ctxFor(dev.port, GEN1), { url: 'http://example.com/fw.bin' });
      expect(dev.hits).toEqual([]);
      expect(r.success).toBe(false);
    } finally {
      await dev.close();
    }
  });
});

describe('shelly.firmware.update — Gen2+ (JSON-RPC)', () => {
  it('classic: Shelly.Update with stage + optional url in params', async () => {
    const dev = await startMockDevice();
    try {
      const r = await shellyActions.getAction('shelly.firmware.update')!.execute(ctxFor(dev.port, GEN2_CLASSIC), { stage: 'beta' });
      expect(dev.hits).toHaveLength(1);
      expect(dev.hits[0].method).toBe('POST');
      expect(dev.hits[0].url).toBe('/rpc');
      const batch = (dev.hits[0].body?.__batch ?? []) as Array<{ method: string; params?: Record<string, unknown> }>;
      expect(batch).toMatchObject([{ method: 'Shelly.Update', params: { stage: 'beta' } }]);
      expect(r.success).toBe(true);
      expect(String((r.details as Record<string, unknown>)?.note)).toMatch(/stage: beta/);
    } finally {
      await dev.close();
    }
  });

  it('modern: Firmware.Update (default stage stable)', async () => {
    const dev = await startMockDevice();
    try {
      await shellyActions.getAction('shelly.firmware.update')!.execute(ctxFor(dev.port, GEN2_MODERN), {});
      const batch = (dev.hits[0].body?.__batch ?? []) as Array<{ method: string; params?: Record<string, unknown> }>;
      expect(batch).toMatchObject([{ method: 'Firmware.Update', params: { stage: 'stable' } }]);
    } finally {
      await dev.close();
    }
  });

  it('passes a custom firmware URL through in params (Gen2+ only)', async () => {
    const dev = await startMockDevice();
    try {
      await shellyActions.getAction('shelly.firmware.update')!.execute(ctxFor(dev.port, GEN2_CLASSIC), { url: 'http://example.com/fw.bin' });
      const batch = (dev.hits[0].body?.__batch ?? []) as Array<{ method: string; params?: Record<string, unknown> }>;
      expect(batch).toMatchObject([{ method: 'Shelly.Update', params: { stage: 'stable', url: 'http://example.com/fw.bin' } }]);
    } finally {
      await dev.close();
    }
  });

  it('surfaces a per-method RPC error as a failed action', async () => {
    const server = http.createServer((req, res) => {
      let rawBody = '';
      req.on('data', (c) => (rawBody += c));
      req.on('end', () => {
        const parsed = JSON.parse(rawBody);
        const batch = (Array.isArray(parsed) ? parsed : [parsed]) as Array<{ id: number }>;
        res.statusCode = 200;
        res.end(JSON.stringify(batch.map((m) => ({ jsonrpc: '2.0', id: m.id, error: { code: -32602, message: 'Invalid params' } }))));
      });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as AddressInfo).port;
    try {
      const r = await shellyActions.getAction('shelly.firmware.update')!.execute(ctxFor(port, GEN2_CLASSIC), {});
      expect(r.success).toBe(false);
      expect(String((r.details as Record<string, unknown>)?.error)).toMatch(/Invalid params/);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it('fails cleanly when the device is unreachable', async () => {
    const probe = http.createServer(() => {});
    await new Promise<void>((r) => probe.listen(0, '127.0.0.1', () => r()));
    const deadPort = (probe.address() as AddressInfo).port;
    await new Promise<void>((r) => probe.close(() => r()));

    const r = await shellyActions.getAction('shelly.firmware.update')!.execute(ctxFor(deadPort, GEN2_CLASSIC), {});
    expect(r.success).toBe(false);
    expect(String((r.details as Record<string, unknown>)?.error)).toMatch(/unreachable|timed out/i);
  });
});

describe('shelly.reboot — per generation', () => {
  it('Gen1: POST /reboot', async () => {
    const dev = await startMockDevice();
    try {
      const r = await shellyActions.getAction('shelly.reboot')!.execute(ctxFor(dev.port, GEN1), {});
      expect(dev.hits).toEqual([{ method: 'POST', url: '/reboot' }]);
      expect(r.success).toBe(true);
      expect(r.applied).toBe(true);
    } finally {
      await dev.close();
    }
  });

  it('Gen2 classic: Shelly.Reboot; modern: Sys.Reboot', async () => {
    const dev = await startMockDevice();
    try {
      await shellyActions.getAction('shelly.reboot')!.execute(ctxFor(dev.port, GEN2_CLASSIC), {});
      let batch = (dev.hits[0].body?.__batch ?? []) as Array<{ method: string }>;
      expect(batch.map((b) => b.method)).toEqual(['Shelly.Reboot']);

      await shellyActions.getAction('shelly.reboot')!.execute(ctxFor(dev.port, GEN2_MODERN), {});
      batch = (dev.hits[1].body?.__batch ?? []) as Array<{ method: string }>;
      expect(batch.map((b) => b.method)).toEqual(['Sys.Reboot']);
    } finally {
      await dev.close();
    }
  });
});

describe('shelly.setRelay — per generation', () => {
  it('Gen1: POST /relay/{id}?turn=on|off (defaults to relay 0), verified via /status re-read', async () => {
    const dev = await startMockDevice();
    try {
      const r = await shellyActions.getAction('shelly.setRelay')!.execute(ctxFor(dev.port, GEN1), { on: true });
      expect(dev.hits).toEqual([
        { method: 'POST', url: '/relay/0?turn=on' },
        { method: 'GET', url: '/status' },
      ]);
      expect(r.success).toBe(true);
      expect(r.applied).toBe(true);
      expect(r.verified).toBe(true);
      expect(String((r.details as Record<string, unknown>)?.note)).toMatch(/ON/i);

      await shellyActions.getAction('shelly.setRelay')!.execute(ctxFor(dev.port, GEN1), { on: false, relayId: 1 });
      expect(dev.hits[2]).toEqual({ method: 'POST', url: '/relay/1?turn=off' });
      expect(dev.hits[3]).toEqual({ method: 'GET', url: '/status' });
    } finally {
      await dev.close();
    }
  });

  it('Gen2 (classic AND modern): Switch.Set {id, on} — stable across namespaces, verified via Switch.Get', async () => {
    const dev = await startMockDevice();
    try {
      const r = await shellyActions.getAction('shelly.setRelay')!.execute(ctxFor(dev.port, GEN2_CLASSIC), { on: true });
      let batch = (dev.hits[0].body?.__batch ?? []) as Array<{ method: string; params?: Record<string, unknown> }>;
      expect(batch).toMatchObject([{ method: 'Switch.Set', params: { id: 0, on: true } }]);
      expect(r.success).toBe(true);
      expect(r.verified).toBe(true);
      // The verification re-read is a second /rpc call carrying Switch.Get.
      const getBatch = (dev.hits[1].body?.__batch ?? []) as Array<{ method: string }>;
      expect(getBatch).toMatchObject([{ method: 'Switch.Get' }]);

      await shellyActions.getAction('shelly.setRelay')!.execute(ctxFor(dev.port, GEN2_MODERN), { on: false });
      batch = (dev.hits[2].body?.__batch ?? []) as Array<{ method: string; params?: Record<string, unknown> }>;
      expect(batch).toMatchObject([{ method: 'Switch.Set', params: { id: 0, on: false } }]);
    } finally {
      await dev.close();
    }
  });

  it('surfaces a Gen1 HTTP 404 (unknown relay) as a failed action', async () => {
    const server = http.createServer((_req, res) => {
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'no such relay' }));
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as AddressInfo).port;
    try {
      const r = await shellyActions.getAction('shelly.setRelay')!.execute(ctxFor(port, GEN1), { on: true, relayId: 9 });
      expect(r.success).toBe(false);
      expect(String((r.details as Record<string, unknown>)?.error)).toMatch(/HTTP 404/);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it('surfaces a per-method RPC error (Switch.Set) as a failed action', async () => {
    const server = http.createServer((req, res) => {
      let rawBody = '';
      req.on('data', (c) => (rawBody += c));
      req.on('end', () => {
        const parsed = JSON.parse(rawBody);
        const batch = (Array.isArray(parsed) ? parsed : [parsed]) as Array<{ id: number }>;
        res.statusCode = 200;
        res.end(JSON.stringify(batch.map((m) => ({ jsonrpc: '2.0', id: m.id, error: { code: -32602, message: 'Invalid params' } }))));
      });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as AddressInfo).port;
    try {
      const r = await shellyActions.getAction('shelly.setRelay')!.execute(ctxFor(port, GEN2_MODERN), { on: true });
      expect(r.success).toBe(false);
      expect(String((r.details as Record<string, unknown>)?.error)).toMatch(/Invalid params/);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});

describe('shelly.setRelay — verification read-back', () => {
  it('HARD-FAILS on a silent miss (Gen1) — set answers OK but /status still shows the old state', async () => {
    // Relay 0 starts OFF; the set to ON is silently dropped, so the re-read confirms OFF.
    const dev = await startMockDevice({ silentMiss: true, initialRelays: { 0: false } });
    try {
      const r = await shellyActions.getAction('shelly.setRelay')!.execute(ctxFor(dev.port, GEN1), { on: true });
      expect(r.success).toBe(false);
      expect(r.verified).not.toBe(true);
      expect(String(r.error)).toMatch(/Verification failed/);
      expect(r.retryable).toBeUndefined(); // a verification miss must NOT be re-dispatched
      expect(dev.hits.map((h) => h.url)).toEqual(['/relay/0?turn=on', '/status']);
    } finally {
      await dev.close();
    }
  });

  it('HARD-FAILS on a silent miss (Gen2+) — Switch.Set answers OK but Switch.Get shows the old state', async () => {
    const dev = await startMockDevice({ silentMiss: true, initialRelays: { 0: false } });
    try {
      const r = await shellyActions.getAction('shelly.setRelay')!.execute(ctxFor(dev.port, GEN2_MODERN), { on: true });
      expect(r.success).toBe(false);
      expect(r.verified).not.toBe(true);
      expect(String(r.error)).toMatch(/Verification failed/);
      expect(r.retryable).toBeUndefined();
      const methods = dev.hits.flatMap((h) => ((h.body?.__batch ?? []) as Array<{ method: string }>).map((m) => m.method));
      expect(methods).toEqual(['Switch.Set', 'Switch.Get']);
    } finally {
      await dev.close();
    }
  });

  it('reports success WITHOUT verified when the re-read is unreadable (set dispatched, state not confirmable)', async () => {
    // Switch.Set succeeds; the Switch.Get re-read errors → state unconfirmable.
    const server = http.createServer((req, res) => {
      let rawBody = '';
      req.on('data', (c) => (rawBody += c));
      req.on('end', () => {
        const parsed = JSON.parse(rawBody);
        const items = (Array.isArray(parsed) ? parsed : [parsed]) as Array<{ id: number; method: string }>;
        const results = items.map((m) =>
          m.method === 'Switch.Get'
            ? { jsonrpc: '2.0', id: m.id, error: { code: -32000, message: 'read failed' } }
            : { jsonrpc: '2.0', id: m.id, result: {} },
        );
        res.statusCode = 200;
        res.end(JSON.stringify(results));
      });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as AddressInfo).port;
    try {
      const r = await shellyActions.getAction('shelly.setRelay')!.execute(ctxFor(port, GEN2_MODERN), { on: true });
      expect(r.success).toBe(true);
      expect(r.applied).toBe(true);
      expect(r.verified).toBeUndefined(); // not confirmable — the executor marks the step `unverified`
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});
