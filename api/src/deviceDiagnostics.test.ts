/**
 * Unit tests for the device diagnostics broker (deviceDiagnostics.ts).
 * House style: jest.mock the db / plugin transport / secrets / settings and
 * seed fixture rows mirroring prod shape. The broker is the single code path
 * every run endpoint uses (Plan 2 Task 3) — these tests pin its 10-step
 * sequence: device → assignment → descriptor → management address → limits →
 * shallow params → credentials → guard → forward → map + persist.
 */

// uuid v14 ships an ESM node entry that jest cannot require — the broker only
// needs it for row ids, which these tests assert on via the fixed mock value.
jest.mock('uuid', () => ({ v4: () => '11111111-1111-4111-8111-111111111111' }));

jest.mock('./db', () => ({
  db: {
    query: {
      devices: { findFirst: jest.fn() },
      devicePlugins: { findMany: jest.fn() },
      plugins: { findMany: jest.fn() },
    },
    insert: jest.fn(),
  },
}));
jest.mock('./utils/pluginHttp', () => ({ pluginAxios: jest.fn() }));
jest.mock('./secretsProvider', () => ({ getSecretFresh: jest.fn() }));
jest.mock('./utils/slotCredentials', () => {
  const actual = jest.requireActual('./utils/slotCredentials');
  return { decryptCredentialSlots: jest.fn(), withSlots: actual.withSlots };
});
jest.mock('./systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));
jest.mock('./pluginSettings', () => ({ settingsHeaders: jest.fn() }));

import { db } from './db';
import { pluginAxios } from './utils/pluginHttp';
import { getSecretFresh } from './secretsProvider';
import { decryptCredentialSlots } from './utils/slotCredentials';
import { getEffectiveSettingValue } from './systemSettings';
import { settingsHeaders } from './pluginSettings';
import { runDeviceDiagnostic, mapPluginOutcome, DiagnosticsError } from './deviceDiagnostics';
import { tryAcquireDiagnosticSlot, __resetDiagnosticsGuard } from './diagnosticsGuard';

const insertValues = jest.fn();

/** Prod-shaped fixtures: a device, an assignment with a primary secret, and a
 *  plugin advertising diagnostics with per-type limits + one declared slot. */
const DEVICE = { id: 'dev-1', name: 'core-sw-01', managementAddress: '10.0.0.1' };
const ASSIGNMENT = {
  id: 'asg-1',
  deviceId: 'dev-1',
  pluginId: 'plug-1',
  secretId: 'sec-1',
  extraCredentials: '{}',
  order: 0,
  createdAt: '2026-01-01T00:00:00.000Z',
};
const PLUGIN = {
  id: 'plug-1',
  endpoint: 'http://plugin-host:9100',
  capabilities: JSON.stringify(['diagnostics', 'sshConsole']),
  diagnosticsDescriptor: JSON.stringify({
    types: ['ping', 'port-check', 'traceroute', 'dns-check', 'route-lookup', 'capture'],
    limits: { ping: { maxCount: 10 }, capture: { maxDurationMs: 30000 } },
  }),
  credentialSlots: JSON.stringify([{ name: 'ssh', secretType: 'sshCredentials' }]),
};
const PING_OK = { reachable: true, avgMs: 1.2, jitterMs: null, lossPercent: 0, sent: 4, received: 4 };
const RUN_ID = '11111111-1111-4111-8111-111111111111';

function seed(opts: { device?: unknown; assignments?: unknown[]; plugins?: unknown[] } = {}): void {
  (db.query.devices.findFirst as jest.Mock).mockResolvedValue(opts.device !== undefined ? opts.device : DEVICE);
  (db.query.devicePlugins.findMany as jest.Mock).mockResolvedValue(opts.assignments ?? [ASSIGNMENT]);
  (db.query.plugins.findMany as jest.Mock).mockResolvedValue(opts.plugins ?? [PLUGIN]);
}

function mockPost(result: unknown): jest.Mock {
  const post = jest.fn().mockResolvedValue(result);
  (pluginAxios as jest.Mock).mockReturnValue({ post });
  return post;
}

/** Awaits a promise expecting it to reject with a DiagnosticsError; fails the
 *  test (with a clear message) if it resolves instead. */
async function expectError(promise: Promise<unknown>): Promise<DiagnosticsError> {
  const err = await promise.then(
    () => null,
    (e) => e
  );
  expect(err).toBeInstanceOf(DiagnosticsError);
  return err as DiagnosticsError;
}

function lastRow(): Record<string, unknown> {
  return insertValues.mock.calls[insertValues.mock.calls.length - 1][0] as Record<string, unknown>;
}

beforeEach(() => {
  jest.clearAllMocks();
  __resetDiagnosticsGuard();
  (db.insert as jest.Mock).mockReturnValue({ values: insertValues });
  (getSecretFresh as jest.Mock).mockResolvedValue({ type: 'sshCredentials', fields: { username: 'admin', password: '***' } });
  (decryptCredentialSlots as jest.Mock).mockResolvedValue({});
  (getEffectiveSettingValue as jest.Mock).mockResolvedValue(undefined);
  (settingsHeaders as jest.Mock).mockResolvedValue({ 'x-unm-settings': '{}' });
  seed();
});

describe('runDeviceDiagnostic', () => {
  it('forwards the flat envelope and persists an ok row', async () => {
    const post = mockPost({ status: 200, data: PING_OK });

    const outcome = await runDeviceDiagnostic({
      deviceId: 'dev-1',
      testType: 'ping',
      params: { host: '10.0.0.53', count: 4 },
      actor: 'user-1',
    });

    expect(outcome.status).toBe('ok');
    expect(outcome.result).toEqual(PING_OK);
    expect(outcome.artifactFileId).toBeNull();
    expect(outcome.runId).toBe(RUN_ID);

    // Forwarding: right endpoint, right path, flat envelope, settings headers.
    expect(pluginAxios).toHaveBeenCalledWith('http://plugin-host:9100');
    expect(post).toHaveBeenCalledTimes(1);
    const [url, body, config] = post.mock.calls[0] as [string, Record<string, unknown>, Record<string, unknown>];
    expect(url).toBe('/diagnostics/ping');
    expect(body).toEqual({
      host: '10.0.0.53',
      count: 4,
      managementAddress: '10.0.0.1',
      credentials: { username: 'admin', password: '***' },
      limits: { maxCount: 10 },
    });
    expect(config.headers).toEqual({ 'x-unm-settings': '{}' });
    expect(typeof config.timeout).toBe('number');

    // ONE row, persisted after the call resolved (no insert-then-update).
    expect(insertValues).toHaveBeenCalledTimes(1);
    const row = lastRow();
    expect(row.id).toBe(RUN_ID);
    expect(row.deviceId).toBe('dev-1');
    expect(row.pluginId).toBe('plug-1');
    expect(row.testType).toBe('ping');
    expect(row.params).toEqual({ host: '10.0.0.53', count: 4 });
    expect(row.status).toBe('ok');
    expect(row.result).toEqual(PING_OK);
    expect(row.error).toBeNull();
    expect(row.executedBy).toBe('user-1');
    expect(Number.isInteger(row.durationMs)).toBe(true);
    expect(Number.isFinite(Date.parse(row.startedAt as string))).toBe(true);
    expect(Number.isFinite(Date.parse(row.finishedAt as string))).toBe(true);
  });

  it('404s an unknown device without persisting a row', async () => {
    (db.query.devices.findFirst as jest.Mock).mockResolvedValue(undefined);
    const err = await expectError(
      runDeviceDiagnostic({ deviceId: 'nope', testType: 'ping', params: {}, actor: null })
    );
    expect(err.status).toBe(404);
    expect(err.message).toBe('device not found');
    expect(insertValues).not.toHaveBeenCalled();
  });

  it('409s when no assignment advertises diagnostics, no row', async () => {
    seed({ plugins: [{ ...PLUGIN, capabilities: JSON.stringify(['sshConsole']) }] });
    const err = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'ping', params: { host: 'x' }, actor: null })
    );
    expect(err.status).toBe(409);
    expect(err.message).toMatch(/diagnostics/i);
    expect(insertValues).not.toHaveBeenCalled();
  });

  it('409s when the explicit pluginId is not an advertising assignment', async () => {
    const err = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', pluginId: 'plug-other', testType: 'ping', params: { host: 'x' }, actor: null })
    );
    expect(err.status).toBe(409);
    expect(err.message).toContain('plug-other');
    expect(insertValues).not.toHaveBeenCalled();
  });

  it('409s when testType is not in the descriptor types, persists a rejected row listing advertised types', async () => {
    seed({ plugins: [{ ...PLUGIN, diagnosticsDescriptor: JSON.stringify({ types: ['ping'] }) }] });
    const err = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'port-check', params: { host: 'x', port: 80 }, actor: null })
    );
    expect(err.status).toBe(409);
    expect(err.message).toContain('ping'); // advertised types are listed
    expect(err.message).toContain('port-check'); // the requested type is named
    expect(insertValues).toHaveBeenCalledTimes(1);
    const row = lastRow();
    expect(row.status).toBe('rejected');
    expect(row.testType).toBe('port-check');
  });

  it('treats a malformed descriptor as not advertising (rejected row, never forwards)', async () => {
    // Task 2 review handoff: the discovery cache guard is shallow — the broker
    // must not consume a descriptor whose types is not an array.
    seed({ plugins: [{ ...PLUGIN, diagnosticsDescriptor: JSON.stringify({ types: 'ping' }) }] });
    const post = mockPost({ status: 200, data: PING_OK });
    const err = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'ping', params: { host: 'x' }, actor: null })
    );
    expect(err.status).toBe(409);
    expect(post).not.toHaveBeenCalled();
    expect(lastRow().status).toBe('rejected');
  });

  it('409s a device with an empty managementAddress, rejected row, never forwards', async () => {
    seed({ device: { ...DEVICE, managementAddress: '' } });
    const post = mockPost({ status: 200, data: PING_OK });
    const err = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'ping', params: { host: 'x' }, actor: null })
    );
    expect(err.status).toBe(409);
    expect(err.message).toMatch(/management address/i);
    expect(post).not.toHaveBeenCalled();
    expect(lastRow().status).toBe('rejected');
  });

  it('400s a missing required param and persists a rejected row, never forwards', async () => {
    const post = mockPost({ status: 200, data: PING_OK });
    const err = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'ping', params: {}, actor: null })
    );
    expect(err.status).toBe(400);
    expect(err.message).toContain('host');
    expect(post).not.toHaveBeenCalled();
    expect(lastRow().status).toBe('rejected');
  });

  it('400s a numeric param over the advertised limit (count > maxCount), rejected row, never forwards', async () => {
    const post = mockPost({ status: 200, data: PING_OK });
    const err = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'ping', params: { host: '10.0.0.53', count: 50 }, actor: null })
    );
    expect(err.status).toBe(400);
    expect(err.message).toContain('count');
    expect(err.message).toContain('10'); // the advertised maxCount
    expect(post).not.toHaveBeenCalled();
    expect(lastRow().status).toBe('rejected');
  });

  it('409s when the assignment has no credential source, naming the declared slots, never forwards', async () => {
    seed({ assignments: [{ ...ASSIGNMENT, secretId: null, extraCredentials: '{}' }] });
    const post = mockPost({ status: 200, data: PING_OK });
    const err = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'ping', params: { host: 'x' }, actor: null })
    );
    expect(err.status).toBe(409);
    expect(err.message).toContain('ssh'); // the plugin's declared slot name
    expect(err.message.endsWith('— bind the slot or a primary secret to run diagnostics')).toBe(true);
    expect(post).not.toHaveBeenCalled();
    expect(lastRow().status).toBe('rejected');
  });

  it('caps effectiveLimits with the diagnosticTimeoutMs setting', async () => {
    // DEFAULT_DIAGNOSTIC_LIMITS has NO maxTimeoutMs key — defaultTimeoutMs is
    // the contract's timeout key (the plan assumed maxTimeoutMs; verified +
    // corrected against packages/plugin-sdk/src/diagnostics.ts).
    seed({
      plugins: [
        {
          ...PLUGIN,
          diagnosticsDescriptor: JSON.stringify({ types: ['ping'], limits: { ping: { defaultTimeoutMs: 30000 } } }),
        },
      ],
    });
    (getEffectiveSettingValue as jest.Mock).mockImplementation(async (key: string) =>
      key === 'diagnosticTimeoutMs' ? 5000 : undefined
    );
    const post = mockPost({ status: 200, data: PING_OK });

    await runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'ping', params: { host: 'x' }, actor: null });

    const [, body] = post.mock.calls[0] as [string, Record<string, unknown>];
    expect((body.limits as Record<string, number>).defaultTimeoutMs).toBe(5000);
  });

  it('maps a plugin 200-with-error body to row status error and HTTP 200 pass-through', async () => {
    const bodyWithError = {
      reachable: false, avgMs: null, jitterMs: null, lossPercent: 100, sent: 4, received: 0,
      error: 'device-side failure',
    };
    mockPost({ status: 200, data: bodyWithError });

    const outcome = await runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'ping', params: { host: 'x' }, actor: null });

    expect(outcome.status).toBe('error');
    expect(outcome.result).toEqual(bodyWithError);
    const row = lastRow();
    expect(row.status).toBe('error');
    expect(row.error).toBe('device-side failure');
  });

  it('maps plugin 4xx to rejected + pass-through status; 5xx to 502 + row error', async () => {
    const post = jest
      .fn()
      .mockRejectedValueOnce({ response: { status: 400, data: { error: 'credentials required' } } })
      .mockRejectedValueOnce({ response: { status: 500, data: {} } });
    (pluginAxios as jest.Mock).mockReturnValue({ post });

    const e4 = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'ping', params: { host: 'x' }, actor: null })
    );
    expect(e4.status).toBe(400);
    expect(e4.message).toBe('credentials required');
    expect(lastRow().status).toBe('rejected');

    const e5 = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'ping', params: { host: 'x' }, actor: null })
    );
    expect(e5.status).toBe(502);
    expect(lastRow().status).toBe('error');
  });

  it('maps an axios timeout to 504 + row timeout; a network error to 502 + row error', async () => {
    const post = jest
      .fn()
      .mockRejectedValueOnce(Object.assign(new Error('timeout of 40000ms exceeded'), { code: 'ECONNABORTED' }))
      .mockRejectedValueOnce(Object.assign(new Error('connect ECONNREFUSED 10.0.0.9:9100'), { code: 'ECONNREFUSED' }));
    (pluginAxios as jest.Mock).mockReturnValue({ post });

    const timedOut = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'ping', params: { host: 'x' }, actor: null })
    );
    expect(timedOut.status).toBe(504);
    expect(timedOut.message).toBe('diagnostics timed out');
    expect(lastRow().status).toBe('timeout');

    const netErr = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'ping', params: { host: 'x' }, actor: null })
    );
    expect(netErr.status).toBe(502);
    expect(netErr.message).toContain('plugin unreachable');
    expect(lastRow().status).toBe('error');
  });

  it('releases the guard slot when the plugin call fails', async () => {
    (pluginAxios as jest.Mock).mockReturnValue({
      post: jest.fn().mockRejectedValue(Object.assign(new Error('network down'), { code: 'ECONNREFUSED' })),
    });

    await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'ping', params: { host: 'x' }, actor: null })
    );

    // No reset between — a fresh acquire for the device must succeed (the
    // finally around the forward released the slot).
    const after = tryAcquireDiagnosticSlot('dev-1', 'ping', 1);
    expect(after.ok).toBe(true);
    if (after.ok) after.release();
  });

  it('rejects port-check without a port — the spec marks [host, port] required', async () => {
    const post = mockPost({ status: 200, data: { host: 'h', port: 80, protocol: 'tcp', open: true, latencyMs: null } });
    const err = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'port-check', params: { host: '10.0.0.53' }, actor: null })
    );
    expect(err.status).toBe(400);
    expect(err.message).toContain('port is required');
    // The API-side gate must not consume a plugin round-trip or a guard slot.
    expect(post).not.toHaveBeenCalled();
    expect(lastRow().status).toBe('rejected');
  });

  it('rejects port-check with a non-integer port', async () => {
    const post = mockPost({ status: 200, data: { host: 'h', port: 80, protocol: 'tcp', open: true, latencyMs: null } });
    const err = await expectError(
      runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'port-check', params: { host: '10.0.0.53', port: '80' }, actor: null })
    );
    expect(err.status).toBe(400);
    expect(err.message).toContain('port must be an integer');
    expect(post).not.toHaveBeenCalled();
  });

  it('transport timeout: a declared defaultTimeoutMs wins, else the SDK per-type default', async () => {
    // Declared in the descriptor → the +10 s margin applies on top of it.
    seed({
      plugins: [{
        ...PLUGIN,
        diagnosticsDescriptor: JSON.stringify({ types: ['traceroute'], limits: { traceroute: { defaultTimeoutMs: 12000 } } }),
      }],
    });
    const declaredPost = mockPost({ status: 200, data: { target: 'example.com', completed: true, hops: [] } });
    await runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'traceroute', params: { target: 'example.com' }, actor: null });
    expect((declaredPost.mock.calls[0] as [string, unknown, { timeout: number }])[2].timeout).toBe(22000);

    // No declaration (the generic-ssh shape: descriptor without a limits
    // block) → the SDK's per-type default (traceroute 60 s), NOT a flat 30 s:
    // the plugin side merges DEFAULT_DIAGNOSTIC_LIMITS, so a 40 s axios
    // timeout would orphan work the device would have completed.
    seed();
    const sdkPost = mockPost({ status: 200, data: { target: 'example.com', completed: true, hops: [] } });
    await runDeviceDiagnostic({ deviceId: 'dev-1', testType: 'traceroute', params: { target: 'example.com' }, actor: null });
    expect((sdkPost.mock.calls[0] as [string, unknown, { timeout: number }])[2].timeout).toBe(70000);
  });
});

describe('mapPluginOutcome', () => {
  it('2xx without error → ok / 200', () => {
    expect(mapPluginOutcome(200, { reachable: true })).toEqual({ rowStatus: 'ok', httpStatus: 200 });
  });

  it('2xx with truthy error → error / 200 pass-through', () => {
    expect(mapPluginOutcome(200, { error: 'device-side failure' })).toEqual({ rowStatus: 'error', httpStatus: 200 });
  });

  it('4xx → rejected + pass-through status', () => {
    expect(mapPluginOutcome(400, { error: 'bad params' })).toEqual({ rowStatus: 'rejected', httpStatus: 400 });
  });

  it('5xx → error + 502', () => {
    expect(mapPluginOutcome(500, {})).toEqual({ rowStatus: 'error', httpStatus: 502 });
  });
});