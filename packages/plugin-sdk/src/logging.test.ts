/**
 * Unit tests for createPluginLogger's repeat coalescing — the guard that stops
 * one unreachable device from producing one plugin_logs row per poll forever.
 * Runs against a local capture server (real HTTP, short window, real timers).
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createPluginLogger, DEFAULT_COALESCE_WINDOW_MS } from './logging';
import type { PluginLogEntry } from './logging';
import type { PluginIdentity } from './identity';

const identity = {
  uuid: 'test-plugin',
  effectiveUuid: 'test-plugin:unit',
  displayName: 'TestPlugin',
  version: '0.0.0',
} as unknown as PluginIdentity;

interface CapturedBatch {
  pluginId: string;
  entries: PluginLogEntry[];
}

function startCaptureServer(): Promise<{ port: number; batches: CapturedBatch[]; close: () => Promise<void> }> {
  const batches: CapturedBatch[] = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => {
      try {
        batches.push(JSON.parse(raw) as CapturedBatch);
      } catch {
        // ignore malformed test traffic
      }
      res.statusCode = 200;
      res.setHeader('content-type', 'application/json');
      res.end('{}');
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const port = (server.address() as AddressInfo).port;
      resolve({
        port,
        batches,
        close: () => new Promise<void>((r) => server.close(() => r())),
      });
    });
  });
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/** Wait until the capture server has received at least n entries (flush cadence is async). */
async function waitForEntries(batches: CapturedBatch[], min: number, timeoutMs = 5000): Promise<PluginLogEntry[]> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const all = batches.flatMap((b) => b.entries);
    if (all.length >= min) return all;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${min} entries, got ${all.length}`);
    await sleep(50);
  }
}

describe('createPluginLogger — repeat coalescing', () => {
  let server: Awaited<ReturnType<typeof startCaptureServer>>;
  const WINDOW = 300; // short window keeps the suite fast
  const FLUSH = 100;

  beforeEach(async () => {
    server = await startCaptureServer();
  });

  afterEach(async () => {
    await server.close();
  });

  it('ships one entry for repeated identical (device, level, message) calls within the window', async () => {
    const logger = createPluginLogger(identity, {
      baseUrl: `http://127.0.0.1:${server.port}/v1`,
      apiKey: 'test-key',
      flushIntervalMs: FLUSH,
      coalesceWindowMs: WINDOW,
    });
    try {
      for (let i = 0; i < 5; i++) logger.error('device unreachable (timeout)', { deviceId: 'dev-1' });
      const entries = await waitForEntries(server.batches, 1);
      // Give any stray flushes a moment, then assert exactly one shipped entry.
      await sleep(FLUSH * 3);
      const all = server.batches.flatMap((b) => b.entries);
      expect(all).toHaveLength(1);
      expect(entries[0].message).toBe('device unreachable (timeout)');
      expect(entries[0].deviceId).toBe('dev-1');
    } finally {
      logger.setEnabled(false);
    }
  });

  it('folds the suppressed count into the next emission as context.coalescedDuplicates', async () => {
    const logger = createPluginLogger(identity, {
      baseUrl: `http://127.0.0.1:${server.port}/v1`,
      apiKey: 'test-key',
      flushIntervalMs: FLUSH,
      coalesceWindowMs: WINDOW,
    });
    try {
      logger.error('device unreachable (timeout)', { deviceId: 'dev-1' });
      await waitForEntries(server.batches, 1); // first emission is out
      for (let i = 0; i < 4; i++) logger.error('device unreachable (timeout)', { deviceId: 'dev-1' }); // suppressed ×4
      await sleep(WINDOW + FLUSH * 2); // let the window expire
      logger.error('device unreachable (timeout)', { deviceId: 'dev-1', context: { endpoint: '/monitoring' } });
      const all = await waitForEntries(server.batches, 2);
      expect(all).toHaveLength(2);
      expect(all[0].context).toBeNull(); // first emission untouched
      expect(all[1].context).toEqual({ endpoint: '/monitoring', coalescedDuplicates: 4 });
    } finally {
      logger.setEnabled(false);
    }
  });

  it('does not coalesce across different devices, levels or messages', async () => {
    const logger = createPluginLogger(identity, {
      baseUrl: `http://127.0.0.1:${server.port}/v1`,
      apiKey: 'test-key',
      flushIntervalMs: FLUSH,
      coalesceWindowMs: WINDOW,
    });
    try {
      logger.error('same message', { deviceId: 'dev-1' });
      logger.error('same message', { deviceId: 'dev-2' }); // different device
      logger.warn('same message', { deviceId: 'dev-1' }); // different level
      logger.error('different message', { deviceId: 'dev-1' }); // different message
      const all = await waitForEntries(server.batches, 4);
      expect(all).toHaveLength(4);
    } finally {
      logger.setEnabled(false);
    }
  });

  it('ships every entry when coalescing is disabled (window 0)', async () => {
    const logger = createPluginLogger(identity, {
      baseUrl: `http://127.0.0.1:${server.port}/v1`,
      apiKey: 'test-key',
      flushIntervalMs: FLUSH,
      coalesceWindowMs: 0,
    });
    try {
      for (let i = 0; i < 3; i++) logger.error('device unreachable (timeout)', { deviceId: 'dev-1' });
      const all = await waitForEntries(server.batches, 3);
      expect(all).toHaveLength(3);
    } finally {
      logger.setEnabled(false);
    }
  });

  it('defaults to a 5 minute coalesce window', () => {
    expect(DEFAULT_COALESCE_WINDOW_MS).toBe(5 * 60_000);
  });
});
