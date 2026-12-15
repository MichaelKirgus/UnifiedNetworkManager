/**
 * Capture-flow unit tests (Plan 2, Task 4): the broker's capture
 * post-processing (strip pcapBase64 -> file-repo upload -> persist the
 * STRIPPED result -> artifactFileId -> securityEvents audit) and the artifact
 * download route.
 *
 * House style: mock the db / plugin transport / secrets / settings / file-repo
 * modules and seed prod-shaped fixture rows. The repo has no supertest (the
 * plan's test doctrine), so the artifact route is pinned through its exported
 * handler seam (artifactDownloadHandler) with fake req/res, exactly like the
 * permission-map gate test pins routes/diagnostics.ts.
 */

// uuid v14 ships an ESM node entry jest cannot require — the db module graph
// reaches uuid at import time, so every test touching it mocks it first
// (house pattern: deviceDiagnostics.test.ts / routes/diagnostics.permissions.test.ts).
jest.mock('uuid', () => ({ v4: () => '11111111-1111-4111-8111-111111111111' }));

jest.mock('./db', () => {
  const db = {
    query: {
      devices: { findFirst: jest.fn() },
      devicePlugins: { findMany: jest.fn() },
      plugins: { findMany: jest.fn() },
      diagnosticRuns: { findFirst: jest.fn() },
    },
    insert: jest.fn(),
  };
  // Split-DB aliases: the capture audit row goes to security_events on the
  // telemetry handle; diagnostic runs stay on core. Same mock for both.
  return { db, dbTelemetry: db, insert: jest.fn() };
});
jest.mock('./utils/pluginHttp', () => ({ pluginAxios: jest.fn() }));
jest.mock('./secretsProvider', () => ({ getSecretFresh: jest.fn() }));
jest.mock('./utils/slotCredentials', () => {
  const actual = jest.requireActual('./utils/slotCredentials');
  return { decryptCredentialSlots: jest.fn(), withSlots: actual.withSlots };
});
jest.mock('./systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));
jest.mock('./pluginSettings', () => ({ settingsHeaders: jest.fn() }));
jest.mock('./fileRepo', () => ({
  addRepoFile: jest.fn(),
  openRepoFile: jest.fn(),
  recordRepoFileUse: jest.fn(),
}));
jest.mock('./deviceAccess', () => ({ canAccessDevice: jest.fn() }));

import { Readable, Writable } from 'stream';
import type { Request, Response } from 'express';
import { db } from './db';
import * as schema from './db/schema';
import { pluginAxios } from './utils/pluginHttp';
import { getSecretFresh } from './secretsProvider';
import { decryptCredentialSlots } from './utils/slotCredentials';
import { getEffectiveSettingValue } from './systemSettings';
import { settingsHeaders } from './pluginSettings';
import { addRepoFile, openRepoFile, recordRepoFileUse } from './fileRepo';
import { canAccessDevice } from './deviceAccess';
import { runDeviceDiagnostic, DiagnosticsError } from './deviceDiagnostics';
import { __resetDiagnosticsGuard } from './diagnosticsGuard';
import { artifactDownloadHandler } from './routes/diagnostics';

const RUN_ID = '11111111-1111-4111-8111-111111111111';

/** Prod-shaped fixtures: a device, an assignment with a primary secret, and a
 *  plugin advertising diagnostics. The capture descriptor carries the SDK's
 *  DEFAULT_DIAGNOSTIC_LIMITS.capture block (maxDurationMs 60000, maxPackets
 *  20000, maxBytes 10485760, defaultTimeoutMs 60000). */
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
    limits: {
      capture: { maxDurationMs: 60000, maxPackets: 20000, maxBytes: 10485760, defaultTimeoutMs: 60000 },
    },
  }),
  credentialSlots: JSON.stringify([{ name: 'ssh', secretType: 'sshCredentials' }]),
};
const PCAP_BASE64 = Buffer.from('fake-pcap-bytes-for-tests').toString('base64');
/** Plugin fixture response — the EXACT DiagnosticsCaptureResult shape from the
 *  SDK: summary NESTED (packetCount/byteCount/durationMs live under `summary`,
 *  not flat) + pcapBase64. */
const CAPTURE_BODY = {
  summary: {
    packetCount: 42,
    byteCount: 12345,
    durationMs: 5000,
    filter: 'tcp port 80',
    truncated: false,
    topTalkers: [{ ip: '10.0.0.53', count: 30 }],
    protocols: [{ proto: 'tcp', count: 42 }],
  },
  pcapBase64: PCAP_BASE64,
};

const captureInput = (params: Record<string, unknown> = { filter: 'tcp port 80' }) => ({
  deviceId: 'dev-1',
  testType: 'capture' as const,
  params,
  actor: 'user-1',
});

/** The broker inserts TWO tables (diagnostic_runs + security_events); route
 *  each insert to its own spy by TABLE identity (drizzle passes the real
 *  table object; the db mock does not replace ./db/schema). */
const runInsertValues = jest.fn();
const auditInsertValues = jest.fn();

function lastRunRow(): Record<string, unknown> {
  return runInsertValues.mock.calls[runInsertValues.mock.calls.length - 1][0] as Record<string, unknown>;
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

/** Fake res: a real Writable (so stream.pipe(res) actually flows) wearing the
 *  express Response surface the route touches. */
function mockRes() {
  const chunks: Buffer[] = [];
  const state = { statusCode: 200, body: undefined as unknown };
  const setHeader = jest.fn();
  const destroy = jest.fn();
  let res: unknown; // declared before the status/json closures reference it
  const status = jest.fn((code: number) => {
    state.statusCode = code;
    return res;
  });
  const json = jest.fn((payload: unknown) => {
    state.body = payload;
    return res;
  });
  res = Object.assign(
    new Writable({
      write(chunk: unknown, _enc: unknown, cb: (err?: Error | null) => void) {
        chunks.push(Buffer.from(chunk as string | Buffer));
        cb();
      },
    }),
    { headersSent: false, setHeader, status, json, destroy }
  );
  return { res: res as unknown as Response, chunks, state, setHeader, status, json, destroy };
}

function mockReq(params: Record<string, string>): Request {
  return { params, user: { sub: 'user-1' } } as unknown as Request;
}

beforeEach(() => {
  jest.clearAllMocks();
  __resetDiagnosticsGuard();
  (db.insert as jest.Mock).mockImplementation((table: unknown) =>
    table === schema.securityEvents ? { values: auditInsertValues } : { values: runInsertValues }
  );
  (getSecretFresh as jest.Mock).mockResolvedValue({
    type: 'sshCredentials',
    fields: { username: 'admin', password: '***' },
  });
  (decryptCredentialSlots as jest.Mock).mockResolvedValue({});
  (getEffectiveSettingValue as jest.Mock).mockResolvedValue(undefined);
  (settingsHeaders as jest.Mock).mockResolvedValue({ 'x-unm-settings': '{}' });
  (db.query.devices.findFirst as jest.Mock).mockResolvedValue(DEVICE);
  (db.query.devicePlugins.findMany as jest.Mock).mockResolvedValue([ASSIGNMENT]);
  (db.query.plugins.findMany as jest.Mock).mockResolvedValue([PLUGIN]);
  (canAccessDevice as jest.Mock).mockResolvedValue(true);
  // recordRepoFileUse returns a promise in production; the handler chains
  // .catch() on it (fire-and-forget audit), so the mock must resolve too.
  (recordRepoFileUse as jest.Mock).mockResolvedValue(undefined);
});

describe('runDeviceDiagnostic — capture', () => {
  it('400s a missing filter before any forward, persists a rejected row', async () => {
    const post = jest.fn().mockResolvedValue({ status: 200, data: {} });
    (pluginAxios as jest.Mock).mockReturnValue({ post });

    const err = await expectError(runDeviceDiagnostic(captureInput({})));
    expect(err.status).toBe(400);
    expect(err.message).toContain('filter');
    expect(post).not.toHaveBeenCalled(); // rejected BEFORE any plugin round-trip

    const row = lastRunRow();
    expect(row.status).toBe('rejected');
    expect(row.testType).toBe('capture');
    expect(row.error).toContain('filter');
  });

  it('400s a whitespace-only filter', async () => {
    const post = jest.fn().mockResolvedValue({ status: 200, data: {} });
    (pluginAxios as jest.Mock).mockReturnValue({ post });

    const err = await expectError(runDeviceDiagnostic(captureInput({ filter: '   ' })));
    expect(err.status).toBe(400);
    expect(post).not.toHaveBeenCalled();
    expect(lastRunRow().status).toBe('rejected');
  });

  it('409s a second concurrent capture (capture-exclusive), rejected row', async () => {
    // First capture: post() is invoked (guard slot already held) but stays
    // pending until released — the device's capture slot is occupied for real.
    let releaseFirst!: () => void;
    const firstGate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });
    let markForwarded!: () => void;
    const forwarded = new Promise<void>((resolve) => {
      markForwarded = resolve;
    });
    const post = jest.fn().mockImplementation(async () => {
      markForwarded();
      await firstGate;
      return { status: 200, data: CAPTURE_BODY };
    });
    (pluginAxios as jest.Mock).mockReturnValue({ post });
    (addRepoFile as jest.Mock).mockResolvedValue({ entry: { id: 'file-1' }, deduplicated: false });

    const first = runDeviceDiagnostic(captureInput());
    await forwarded; // the first capture now holds the device's guard slot

    const err = await expectError(runDeviceDiagnostic(captureInput()));
    expect(err.status).toBe(409);
    expect(err.message).toContain('capture is already running');
    expect(post).toHaveBeenCalledTimes(1); // the second never reached the plugin

    releaseFirst();
    const outcome = await first;
    expect(outcome.status).toBe('ok');
    expect(outcome.artifactFileId).toBe('file-1');

    // The rejected second attempt left its own `rejected` row — the run
    // history shows why it never reached the device.
    const rejectedRows = runInsertValues.mock.calls
      .map((c) => c[0] as Record<string, unknown>)
      .filter((r) => r.status === 'rejected');
    expect(rejectedRows).toHaveLength(1);
    expect(rejectedRows[0].error).toContain('capture is already running');
  });

  it('uploads the pcap, strips pcapBase64, returns artifactId', async () => {
    const post = jest.fn().mockResolvedValue({ status: 200, data: CAPTURE_BODY });
    (pluginAxios as jest.Mock).mockReturnValue({ post });
    (addRepoFile as jest.Mock).mockResolvedValue({
      entry: { id: 'file-1', name: `diagnostic-${RUN_ID}.pcap` },
      deduplicated: false,
    });

    const outcome = await runDeviceDiagnostic(captureInput({ filter: 'tcp port 80', durationMs: 5000 }));

    expect(outcome.status).toBe('ok');
    expect(outcome.artifactFileId).toBe('file-1');
    // The returned result is the plugin body MINUS pcapBase64.
    expect(outcome.result).toEqual({ summary: CAPTURE_BODY.summary });
    expect(outcome.result).not.toHaveProperty('pcapBase64');

    // The upload: decoded bytes, run-named file, diagnostics category/tags.
    expect(addRepoFile).toHaveBeenCalledTimes(1);
    const args = (addRepoFile as jest.Mock).mock.calls[0][0] as Record<string, unknown>;
    expect(Buffer.isBuffer(args.data)).toBe(true);
    expect((args.data as Buffer).toString()).toBe('fake-pcap-bytes-for-tests');
    expect(args.name).toBe(`diagnostic-${RUN_ID}.pcap`);
    expect(args.category).toBe('diagnostics');
    expect(args.uploadedBy).toBe('user-1');
    expect(args.tags).toEqual(['diagnostics', 'capture']);

    // The PERSISTED result is the stripped body — pcapBase64 NEVER lands in
    // diagnostic_runs.result (the whole point of the strip) — and the row
    // carries the artifact id.
    const row = lastRunRow();
    expect(row.result).toEqual({ summary: CAPTURE_BODY.summary });
    expect(row.result).not.toHaveProperty('pcapBase64');
    expect(JSON.stringify(row.result)).not.toContain('pcapBase64');
    expect(row.artifactFileId).toBe('file-1');
  });

  it('persists no artifact and returns artifactId null when the result carries an error and no pcapBase64', async () => {
    const errorBody = { summary: CAPTURE_BODY.summary, error: 'capture failed on device' };
    const post = jest.fn().mockResolvedValue({ status: 200, data: errorBody });
    (pluginAxios as jest.Mock).mockReturnValue({ post });

    const outcome = await runDeviceDiagnostic(captureInput());

    expect(addRepoFile).not.toHaveBeenCalled();
    expect(outcome.artifactFileId).toBeNull();
    // 2xx with an error body -> error row, 200 pass-through (spec §7).
    expect(outcome.status).toBe('error');
    const row = lastRunRow();
    expect(row.status).toBe('error');
    expect(row.result).toEqual(errorBody);
    expect(row.error).toBe('capture failed on device');
    expect(row.artifactFileId).toBeNull();
  });

  it('inserts a securityEvents audit row when a capture ran', async () => {
    const post = jest.fn().mockResolvedValue({ status: 200, data: CAPTURE_BODY });
    (pluginAxios as jest.Mock).mockReturnValue({ post });
    (addRepoFile as jest.Mock).mockResolvedValue({ entry: { id: 'file-1' }, deduplicated: false });

    await runDeviceDiagnostic(captureInput());

    expect(auditInsertValues).toHaveBeenCalledTimes(1);
    const row = auditInsertValues.mock.calls[0][0] as Record<string, unknown>;
    expect(row.pluginId).toBe('plug-1');
    expect(row.deviceId).toBe('dev-1');
    expect(Number.isInteger(row.tsMs)).toBe(true);
    expect(row.level).toBe('info');
    // Nullable columns stay NULL (house pattern: routes/internal.ts row build).
    expect(row.severity).toBeNull();
    expect(row.facility).toBeNull();
    expect(row.hostname).toBeNull();
    expect(row.appname).toBeNull();
    expect(row.senderIp).toBeNull();
    expect(row.srcIp).toBeNull();
    expect(row.dstIp).toBeNull();
    // The message carries the audit essentials: device id, the EXACT filter,
    // packet/byte counts, artifact id, actor (spec §7).
    expect(row.message).toContain('dev-1');
    expect(row.message).toContain('filter="tcp port 80"');
    expect(row.message).toContain('packets=42');
    expect(row.message).toContain('bytes=12345');
    expect(row.message).toContain('artifact=file-1');
    expect(row.message).toContain('by=user-1');
    // vendorEventId is NOT NULL + unique per (pluginId, vendorEventId) —
    // derived from the fresh run id, so one run can never double-audit.
    expect(typeof row.vendorEventId).toBe('string');
    expect((row.vendorEventId as string).length).toBeGreaterThan(0);
  });

  it('sanitizes a hostile filter in the audit message; persisted params keep the RAW filter', async () => {
    // Review Minor #1: params.filter is request-supplied and
    // security_events.message is what log triggers regex against — a filter
    // carrying quotes/control chars must not forge the message's field
    // structure. The RAW filter stays intact in diagnostic_runs.params.
    const evil = `tcp port 80"\n \x00evil`;
    const post = jest.fn().mockResolvedValue({ status: 200, data: CAPTURE_BODY });
    (pluginAxios as jest.Mock).mockReturnValue({ post });
    (addRepoFile as jest.Mock).mockResolvedValue({ entry: { id: 'file-1' }, deduplicated: false });

    await runDeviceDiagnostic(captureInput({ filter: evil }));

    const audit = auditInsertValues.mock.calls[0][0] as Record<string, unknown>;
    const message = audit.message as string;
    // No control characters anywhere in the message (the raw filter carried \n + NUL).
    expect(message).not.toMatch(/[\x00-\x1f]/);
    // Exactly the two structural quotes remain (filter=" ... ") — the evil
    // quote was neutralized, so the field structure cannot be forged.
    expect((message.match(/"/g) ?? []).length).toBe(2);
    // The filter segment is present, printable, and not the raw text.
    const segment = message.match(/filter="([^"]*)"/)?.[1] ?? '';
    expect(segment).toMatch(/^[ -~]+$/);
    expect(message).not.toContain(evil);
    // The persisted run row keeps the RAW filter (jsonb, parameterized).
    const row = lastRunRow();
    expect((row.params as Record<string, unknown>).filter).toBe(evil);
  });

  it('caps the audit-message filter segment at 200 chars', async () => {
    const post = jest.fn().mockResolvedValue({ status: 200, data: CAPTURE_BODY });
    (pluginAxios as jest.Mock).mockReturnValue({ post });
    (addRepoFile as jest.Mock).mockResolvedValue({ entry: { id: 'file-1' }, deduplicated: false });

    await runDeviceDiagnostic(captureInput({ filter: 'a'.repeat(250) }));

    const audit = auditInsertValues.mock.calls[0][0] as Record<string, unknown>;
    const segment = (audit.message as string).match(/filter="([^"]*)"/)?.[1] ?? '';
    expect(segment).toBe('a'.repeat(200));
    expect(segment.length).toBe(200);
  });

  it('audits a capture whose plugin body is not an object (audit does not depend on body shape)', async () => {
    // Review Minor #2: a plugin 200 with a non-object body still reached the
    // device — spec §7 says every capture that reaches the device is audited.
    const post = jest.fn().mockResolvedValue({ status: 200, data: null });
    (pluginAxios as jest.Mock).mockReturnValue({ post });

    const outcome = await runDeviceDiagnostic(captureInput());

    expect(outcome.status).toBe('ok');
    expect(outcome.result).toBeNull();
    expect(outcome.artifactFileId).toBeNull();
    expect(addRepoFile).not.toHaveBeenCalled();

    const row = lastRunRow();
    expect(row.status).toBe('ok');
    expect(row.result).toBeNull();
    expect(row.artifactFileId).toBeNull();

    expect(auditInsertValues).toHaveBeenCalledTimes(1);
    const audit = auditInsertValues.mock.calls[0][0] as Record<string, unknown>;
    expect(audit.pluginId).toBe('plug-1');
    expect(audit.deviceId).toBe('dev-1');
    expect(audit.level).toBe('info');
    // Non-numeric metrics render '?' — the audit row survives any body shape.
    expect(audit.message).toContain('packets=?');
    expect(audit.message).toContain('bytes=?');
    expect(audit.message).toContain('artifact=none');
    expect(audit.message).toContain('by=user-1');
  });

  it('does NOT insert a securityEvents row for a rejected capture', async () => {
    const post = jest.fn().mockResolvedValue({ status: 200, data: {} });
    (pluginAxios as jest.Mock).mockReturnValue({ post });

    const err = await expectError(runDeviceDiagnostic(captureInput({})));
    expect(err.status).toBe(400);
    expect(post).not.toHaveBeenCalled(); // rejected BEFORE any plugin round-trip
    expect(auditInsertValues).not.toHaveBeenCalled();
    // The `rejected` run row IS the audit trail for a capture that never ran.
    expect(lastRunRow().status).toBe('rejected');
  });
});

describe('artifactDownloadHandler', () => {
  it('GET artifact streams bytes with octet-stream + attachment; 404 when artifactFileId is null or file missing', async () => {
    // (a) Happy path — the pcap streams through with the download headers and
    //     the usage row is recorded (mirrors routes/files.ts GET /files/:id).
    (db.query.diagnosticRuns.findFirst as jest.Mock).mockResolvedValue({
      id: 'run-1',
      deviceId: 'dev-1',
      artifactFileId: 'file-1',
    });
    const pcap = Buffer.from('pcap-bytes-xyz');
    (openRepoFile as jest.Mock).mockResolvedValue({
      entry: { id: 'file-1', name: 'diagnostic-run-1.pcap', sizeBytes: pcap.length },
      stream: Readable.from([pcap]),
    });
    const a = mockRes();
    const finished = new Promise<void>((resolve) => a.res.once('finish', resolve));
    await artifactDownloadHandler(mockReq({ id: 'run-1' }), a.res);
    await finished;
    expect(Buffer.concat(a.chunks)).toEqual(pcap);
    expect(a.state.statusCode).toBe(200);
    expect(a.setHeader).toHaveBeenCalledWith('Content-Type', 'application/octet-stream');
    expect(a.setHeader).toHaveBeenCalledWith(
      'Content-Disposition',
      'attachment; filename="diagnostic-run-1.pcap"'
    );
    expect(recordRepoFileUse).toHaveBeenCalledWith('file-1', { usedBy: 'user-1' });
    expect(openRepoFile).toHaveBeenCalledTimes(1);

    // (b) A run WITHOUT an artifact (a probe run, or a capture that produced
    //     no file) -> 404 'run not found'; the file repo is never touched.
    (db.query.diagnosticRuns.findFirst as jest.Mock).mockResolvedValue({
      id: 'run-2',
      deviceId: 'dev-1',
      artifactFileId: null,
    });
    const b = mockRes();
    await artifactDownloadHandler(mockReq({ id: 'run-2' }), b.res);
    expect(b.state.statusCode).toBe(404);
    expect(b.state.body).toEqual({ error: 'run not found' });
    expect(openRepoFile).toHaveBeenCalledTimes(1); // still only the (a) call

    // (c) Artifact id present but the bytes are gone -> 404 'artifact missing'.
    (db.query.diagnosticRuns.findFirst as jest.Mock).mockResolvedValue({
      id: 'run-3',
      deviceId: 'dev-1',
      artifactFileId: 'file-3',
    });
    (openRepoFile as jest.Mock).mockResolvedValue(null);
    const c = mockRes();
    await artifactDownloadHandler(mockReq({ id: 'run-3' }), c.res);
    expect(c.state.statusCode).toBe(404);
    expect(c.state.body).toEqual({ error: 'artifact missing' });
    expect(openRepoFile).toHaveBeenCalledTimes(2);
    expect(recordRepoFileUse).toHaveBeenCalledTimes(1); // only the (a) download
  });

  it('GET artifact 404s for a run whose device is out of scope', async () => {
    (db.query.diagnosticRuns.findFirst as jest.Mock).mockResolvedValue({
      id: 'run-1',
      deviceId: 'dev-1',
      artifactFileId: 'file-1',
    });
    (canAccessDevice as jest.Mock).mockResolvedValue(false);
    (openRepoFile as jest.Mock).mockResolvedValue({
      entry: { id: 'file-1', name: 'x.pcap', sizeBytes: 3 },
      stream: Readable.from([Buffer.from('abc')]),
    });

    const req = mockReq({ id: 'run-1' });
    const { res, state } = mockRes();
    await artifactDownloadHandler(req, res);

    expect(state.statusCode).toBe(404);
    expect(state.body).toEqual({ error: 'run not found' });
    expect(canAccessDevice).toHaveBeenCalledWith(req, 'dev-1');
    expect(openRepoFile).not.toHaveBeenCalled(); // out-of-scope never touches the bytes
  });
});
