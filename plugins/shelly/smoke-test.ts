/**
 * Shelly plugin — end-to-end smoke test (LOCAL ONLY; not part of the CI
 * contract suite, which runs plugin-test-kit against dist/).
 *
 * Runs the REAL plugin in-process (src/index.ts via ts-node) against mock
 * Shelly devices that emulate all three profiles:
 *
 *   gen1         — legacy REST (GET /shelly auth-free, /status, /ota, /reboot)
 *   gen2-classic — JSON-RPC fw 1.x namespaces (Shelly.*, WiFi.*, Firmware.*)
 *   gen2-modern  — JSON-RPC fw 2.x+ namespaces (Sys.*, Wifi.*, Firmware.*)
 *
 * A stub UNM file repository (in-process, same process) emulates the central
 * file store so the config-backup/restore flow runs end-to-end through the
 * REAL SDK client (upload → recordUse → get → per-component SetConfig /
 * POST /settings) exactly as it does in production.
 *
 * Covered: /discover contract (incl. the config.backup/config.restore actions
 * and the daily-config-backup automation template), monitoring per generation
 * (ok + updates row), namespace separation in the RPC traffic, unreachable +
 * auth-rejected health, firmware update end-to-end (trigger → simulated reboot
 * window → version bump → authoritative empty updates), stable-only/URL guards
 * on Gen1, reboot, relay control, config backup + restore per profile,
 * /plan fan-out with the config-backup prepend + settle-wait + inventory-refresh
 * tail, the web-UI quick action, and the device-health-catalog healthChecks
 * contract (/discover catalog + per-fail-site checks[] emission, task-11).
 *
 * Usage: npm run smoke-test   (from plugins/shelly)
 */

// ts-node runs this file as CommonJS (tsconfig module: commonjs), so the
// built-in require is available — no createRequire needed.
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { startMockShelly } = require('./test/mock-shelly.js');
// eslint-disable-next-line @typescript-eslint/no-var-requires
const http = require('node:http');

const GEN1_PORT = 49320; // Gen1 mock (fw 4.5.0 → 4.5.1 pending)
const CLASSIC_PORT = 49321; // Gen2 classic mock (fw 1.4.1 → 1.4.2 pending)
const MODERN_PORT = 49322; // Gen2 modern mock (fw 2.0.5 → 2.0.6 pending)
const AUTH_GEN1_PORT = 49323; // Gen1 mock with local login enabled, no creds bound
const PLUGIN_PORT = 49324;
const CLOSED_PORT = 49398; // nothing listens here → unreachable target
const REPO_PORT = 49326; // stub UNM file repository (in-process)
const BASE = `http://localhost:${PLUGIN_PORT}`;

const REBOOT_WAIT_MS = 700; // mock reboot window
const SETTLE_AFTER_TRIGGER_MS = 1_200; // > REBOOT_WAIT_MS with margin

process.env.PORT = String(PLUGIN_PORT);
process.env.UNM_API_URL = `http://localhost:${REPO_PORT}/v1`;
process.env.PLUGIN_API_KEY = 'smoke-test-plugin-key';

/**
 * In-process stub of UNM's central file repository — emulates
 * POST /plugin/files (upload), GET /plugin/files/{id} (meta),
 * GET /plugin/files/{id}/content (bytes) and POST /plugin/files/{id}/use
 * (recordUse), exactly as the real API implements them. In-memory only.
 */
function startStubRepo(): Promise<{ server: any; files: Map<string, { name: string; category: string; bytes: Buffer }> }> {
  const files = new Map<string, { name: string; category: string; bytes: Buffer }>();
  let counter = 0;
  const server = http.createServer((req: any, res: any) => {
    const url = new URL(req.url ?? '/', `http://127.0.0.1:${REPO_PORT}`);
    const parts = url.pathname.split('/').filter(Boolean); // ['v1','plugin','files',...]
    const send = (status: number, body: unknown) => {
      const buf = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
      res.writeHead(status, { 'Content-Type': body instanceof Buffer ? 'application/octet-stream' : 'application/json' });
      res.end(buf);
    };
    const bytesOf = (req: any) =>
      new Promise<Buffer>((resolve) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => resolve(Buffer.concat(chunks)));
      });

    if (req.method === 'POST' && parts.length === 3 && parts[2] === 'files') {
      // Upload
      const name = String(req.headers['x-file-name'] ?? '');
      const category = String(req.headers['x-file-category'] ?? 'other');
      if (!name) return send(400, { error: 'x-file-name required' });
      bytesOf(req).then((bytes) => {
        const id = `stub-file-${++counter}`;
        files.set(id, { name, category, bytes });
        send(200, { id, name, category, tags: [], sizeBytes: bytes.length, sha256: 'stub', uploadedBy: null, createdAt: new Date().toISOString() });
      });
      return;
    }
    if (req.method === 'GET' && parts.length === 4 && parts[2] === 'files') {
      const id = parts[3];
      const file = files.get(id);
      if (!file) return send(404, { error: 'not found' });
      return send(200, { id, name: file.name, category: file.category, tags: [], sizeBytes: file.bytes.length, sha256: 'stub', uploadedBy: null, createdAt: new Date().toISOString() });
    }
    if (req.method === 'GET' && parts.length === 5 && parts[2] === 'files' && parts[4] === 'content') {
      const id = parts[3];
      const file = files.get(id);
      if (!file) return send(404, { error: 'not found' });
      return send(200, file.bytes);
    }
    if (req.method === 'POST' && parts.length === 5 && parts[2] === 'files' && parts[4] === 'use') {
      bytesOf(req).then(() => send(200, { ok: true }));
      return;
    }
    send(404, { error: `no such route: ${req.method} ${url.pathname}` });
  });
  return new Promise((resolve) => {
    server.listen(REPO_PORT, '127.0.0.1', () => resolve({ server, files }));
  });
}

let stubRepo: { server: any; files: Map<string, { name: string; category: string; bytes: Buffer }> } | null = null;

let failures = 0;
function check(label: string, cond: boolean, extra?: unknown): void {
  if (cond) {
    console.log(`  ✅ ${label}`);
  } else {
    failures += 1;
    console.log(`  ❌ ${label}${extra !== undefined ? ` — got: ${JSON.stringify(extra)}` : ''}`);
  }
}

async function main(): Promise<void> {
  // --- Mock devices -----------------------------------------------------------
  const gen1 = startMockShelly({ port: GEN1_PORT, profile: 'gen1', name: 'Shelly Gen1 Mock', model: 'SHSW-1', mac: 'AABBCCDDEE01', fw: '4.5.0', latestFw: '4.5.1', rebootMs: REBOOT_WAIT_MS });
  const classic = startMockShelly({ port: CLASSIC_PORT, profile: 'gen2-classic', name: 'Shelly Plus Wave Mock', model: 'SWN-1PM', mac: 'AABBCCDDEE02', fw: '1.4.1', latestFw: '1.4.2', rebootMs: REBOOT_WAIT_MS });
  const modern = startMockShelly({ port: MODERN_PORT, profile: 'gen2-modern', name: 'Shelly Pro 4 Gen4 Mock', model: 'Pro4Gen4', mac: 'AABBCCDDEE03', fw: '2.0.5', latestFw: '2.0.6', rebootMs: REBOOT_WAIT_MS });
  const locked = startMockShelly({ port: AUTH_GEN1_PORT, profile: 'gen1', name: 'Shelly Locked Mock', model: 'SHSW-1', mac: 'AABBCCDDEE04', fw: '4.4.0', latestFw: null, authEnabled: true, rebootMs: REBOOT_WAIT_MS });

  for (const m of [gen1, classic, modern, locked]) await new Promise<void>((r) => m.server.listen(m.state.port, '127.0.0.1', () => r()));
  console.log(`mock devices up on ${GEN1_PORT}/${CLASSIC_PORT}/${MODERN_PORT}/${AUTH_GEN1_PORT}`);

  // In-process stub of the UNM central file repository — the plugin uploads to it
  // through the real SDK client, so the backup/restore flow runs end-to-end.
  stubRepo = await startStubRepo();
  console.log(`stub file repo up on ${REPO_PORT}`);

  // --- Real plugin (in-process; PORT env set above) ---------------------------
  await import('./src/index');
  await new Promise((r) => setTimeout(r, 400)); // let the plugin listen

  const post = async (path: string, body: unknown): Promise<{ status: number; data: any }> => {
    const res = await fetch(`${BASE}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    return { status: res.status, data: (await res.json()) as any };
  };
  const mon = async (address: string) => post('/monitoring', { deviceId: 'smoke-device', managementAddress: address });
  const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

  // --- /discover ---------------------------------------------------------------
  console.log('\n/discover');
  const disc: any = await (await fetch(`${BASE}/discover`)).json();
  check('uuid is the reserved shelly uuid', disc.uuid === 'fba9d8ed-f84b-4da7-98e3-aeac38e37b0f', disc.uuid);
  check('name is Shelly Plugin', disc.name === 'Shelly Plugin', disc.name);
  check('vendors = [shelly]', JSON.stringify(disc.vendors) === '["shelly"]', disc.vendors);
  check(
    'capabilities include monitoring/updates/configuration/planning/quickActions',
    ['monitoring', 'updates', 'configuration', 'planning', 'quickActions'].every((c: string) => (disc.capabilities ?? []).includes(c)),
    disc.capabilities
  );
  check('requiredSecretType = null (credential-free monitoring)', disc.requiredSecretType === null, disc.requiredSecretType);
  const loginSlot = (disc.credentialSlots ?? []).find((s: any) => s.name === 'login');
  check(
    'optional login slot declared (usernamePassword, required:false)',
    !!loginSlot && loginSlot.required === false && JSON.stringify(loginSlot.secretTypes) === '["usernamePassword"]',
    disc.credentialSlots
  );
  check(
    'options declare transport/timeoutMs/logToApi',
    ['transport', 'timeoutMs', 'logToApi'].every((k: string) => (disc.options ?? []).some((o: any) => o.key === k)),
    disc.options?.map((o: any) => o.key)
  );
  check('iconUrl advertised', disc.iconUrl === '/icons/shelly.svg', disc.iconUrl);
  const fwAction = (disc.actions ?? []).find((a: any) => a.id === 'shelly.firmware.update');
  check(
    'firmware.update is dangerous + no retry on dispatch failure',
    fwAction?.riskLevel === 'dangerous' && fwAction?.retryOnDispatchFailure === false,
    fwAction
  );
  const rebootAction = (disc.actions ?? []).find((a: any) => a.id === 'shelly.reboot');
  check('reboot is write-level', rebootAction?.riskLevel === 'write', rebootAction);
  const setRelayAction = (disc.actions ?? []).find((a: any) => a.id === 'shelly.setRelay');
  check(
    'setRelay is write-level with a boolean on input',
    setRelayAction?.riskLevel === 'write' && setRelayAction?.inputSchema?.on?.type === 'boolean',
    setRelayAction
  );
  const backupAction = (disc.actions ?? []).find((a: any) => a.id === 'shelly.config.backup');
  check('config.backup is read-level', backupAction?.riskLevel === 'read', backupAction);
  check(
    'config.backup has no required input (nightly fleet automation calls it with {})',
    !!backupAction && !Object.values(backupAction.inputSchema ?? {}).some((s: any) => s?.required === true),
    backupAction
  );
  const restoreAction = (disc.actions ?? []).find((a: any) => a.id === 'shelly.config.restore');
  check(
    'config.restore is dangerous with a required repoFileId string input',
    restoreAction?.riskLevel === 'dangerous' && restoreAction?.inputSchema?.repoFileId?.type === 'string' && restoreAction?.inputSchema?.repoFileId?.required !== false,
    restoreAction
  );
  const autoTemplate = (disc.automationTemplates ?? []).find((t: any) => t.id === 'daily-config-backup');
  check(
    'daily-config-backup template present (schedule 03:00 → shelly.config.backup, empty devices)',
    !!autoTemplate &&
      autoTemplate.draft?.triggers?.[0]?.type === 'schedule' &&
      autoTemplate.draft?.triggers?.[0]?.schedule?.kind === 'dailyAt' &&
      autoTemplate.draft?.triggers?.[0]?.schedule?.time === '03:00' &&
      autoTemplate.draft?.actions?.[0]?.actionId === 'shelly.config.backup' &&
      JSON.stringify(autoTemplate.draft?.actions?.[0]?.devices) === '{}',
    autoTemplate
  );
  // Health-check catalog (device-health-catalog task-11) — declared in
  // /discover, persisted by the API on the plugin row; override rules bind
  // to these ids. Ids + severities are a contract (see src/healthChecks.ts).
  const hc = disc.healthChecks ?? [];
  check(
    'healthChecks catalog: three pinned ids with brief-pinned severities',
    JSON.stringify(hc.map((c: any) => [c.id, c.defaultSeverity])) ===
      JSON.stringify([['device-unreachable', 'critical'], ['auth-failed', 'critical'], ['collection-failed', 'warning']]),
    hc
  );
  check('every catalog entry has a label', hc.length === 3 && hc.every((c: any) => typeof c.label === 'string' && c.label.length > 0), hc);
  check('quick action webui advertised', (disc.quickActions ?? []).some((q: any) => q.id === 'webui' && q.kind === 'url'), disc.quickActions);
  check(
    'relay-on/relay-off quick actions target shelly.setRelay with prefill',
    (disc.quickActions ?? []).some((q: any) => q.id === 'relay-on' && q.kind === 'action' && q.actionId === 'shelly.setRelay' && q.prefill?.on === true) &&
      (disc.quickActions ?? []).some((q: any) => q.id === 'relay-off' && q.kind === 'action' && q.actionId === 'shelly.setRelay' && q.prefill?.on === false),
    disc.quickActions
  );

  // --- /monitoring — Gen1 happy path -------------------------------------------
  console.log('\n/monitoring (gen1 happy path)');
  let m = await mon(`localhost:${GEN1_PORT}`);
  check('HTTP 200', m.status === 200, m.status);
  check('health ok', m.data.health === 'ok', m.data.health);
  const g1 = m.data.metrics ?? {};
  check('swVersion 4.5.0 (live /shelly probe)', g1['system.swVersion'] === '4.5.0', g1['system.swVersion']);
  check('hostname from device name', g1['hostname'] === 'Shelly Gen1 Mock', g1['hostname']);
  check('model SHSW-1', g1['shelly.model'] === 'SHSW-1', g1['shelly.model']);
  check('mac reported', g1['shelly.mac'] === 'AABBCCDDEE01', g1['shelly.mac']);
  check('uptimeSeconds 3600 (/status.uptime is seconds, Gen1 docs)', g1['shelly.uptimeSeconds'] === 3600, g1['shelly.uptimeSeconds']);
  check('ramFreeBytes 45000 / ramTotalBytes 87300', g1['shelly.ramFreeBytes'] === 45000 && g1['shelly.ramTotalBytes'] === 87300, [g1['shelly.ramFreeBytes'], g1['shelly.ramTotalBytes']]);
  check('fsFreeBytes 200000', g1['shelly.fsFreeBytes'] === 200000, g1['shelly.fsFreeBytes']);
  check('wifiRssiDbm -62', g1['shelly.wifiRssiDbm'] === -62, g1['shelly.wifiRssiDbm']);
  check('wifiSsid reported', g1['shelly.wifiSsid'] === 'SampleNET_IoT', g1['shelly.wifiSsid']);
  check('wifiStaIp reported', g1['shelly.wifiStaIp'] === '192.168.7.50', g1['shelly.wifiStaIp']);
  check('fwUpdateAvailable = 1 (update pending)', g1['shelly.fwUpdateAvailable'] === 1, g1['shelly.fwUpdateAvailable']);
  check('relay0On = 1', g1['shelly.relay0On'] === 1, g1['shelly.relay0On']);
  const g1rows: any[] = Array.isArray(g1['updates']) ? (g1['updates'] as any[]) : [];
  check('exactly one updates row', g1rows.length === 1, g1rows);
  check(
    'row: firmware 4.5.0 → 4.5.1, available, rebootRequired, applyActionId',
    g1rows[0]?.kind === 'firmware' &&
      g1rows[0]?.available === true &&
      g1rows[0]?.currentVersion === '4.5.0' &&
      g1rows[0]?.latestVersion === '4.5.1' &&
      g1rows[0]?.rebootRequired === true &&
      g1rows[0]?.applyActionId === 'shelly.firmware.update',
    g1rows[0]
  );
  check('activeSettings echo (http, 5000ms)', m.data.activeSettings?.transport === 'http' && m.data.activeSettings?.timeoutMs === 5000, m.data.activeSettings);
  check('checks key omitted when health ok (additive contract)', !('checks' in m.data), Object.keys(m.data));

  // --- /monitoring — Gen2 classic ----------------------------------------------
  console.log('\n/monitoring (gen2 classic)');
  m = await mon(`localhost:${CLASSIC_PORT}`);
  check('health ok', m.data.health === 'ok', m.data.health);
  const gc = m.data.metrics ?? {};
  check('swVersion 1.4.1', gc['system.swVersion'] === '1.4.1', gc['system.swVersion']);
  check('model SWN-1PM', gc['shelly.model'] === 'SWN-1PM', gc['shelly.model']);
  check('wifiChannel 6', gc['shelly.wifiChannel'] === 6, gc['shelly.wifiChannel']);
  check('wifiBssid reported', gc['shelly.wifiBssid'] === 'AA:BB:CC:DD:EE:FF', gc['shelly.wifiBssid']);
  check('uptimeSeconds 3600 (sys.uptime is seconds, Gen2+ docs)', gc['shelly.uptimeSeconds'] === 3600, gc['shelly.uptimeSeconds']);
  check('ramFreeBytes 45000 / ramTotalBytes 87300 (sys.ram_free/ram_size)', gc['shelly.ramFreeBytes'] === 45000 && gc['shelly.ramTotalBytes'] === 87300, [gc['shelly.ramFreeBytes'], gc['shelly.ramTotalBytes']]);
  const crows: any[] = Array.isArray(gc['updates']) ? (gc['updates'] as any[]) : [];
  check('updates row 1.4.1 → 1.4.2', crows.length === 1 && crows[0]?.currentVersion === '1.4.1' && crows[0]?.latestVersion === '1.4.2', crows);

  // --- /monitoring — Gen2 modern + namespace separation -------------------------
  console.log('\n/monitoring (gen2 modern)');
  m = await mon(`localhost:${MODERN_PORT}`);
  check('health ok', m.data.health === 'ok', m.data.health);
  const gm = m.data.metrics ?? {};
  check('swVersion 2.0.5', gm['system.swVersion'] === '2.0.5', gm['system.swVersion']);
  check('model Pro4Gen4', gm['shelly.model'] === 'Pro4Gen4', gm['shelly.model']);
  const mrows: any[] = Array.isArray(gm['updates']) ? (gm['updates'] as any[]) : [];
  check('updates row 2.0.5 → 2.0.6', mrows.length === 1 && mrows[0]?.currentVersion === '2.0.5' && mrows[0]?.latestVersion === '2.0.6', mrows);
  // Detection probes the classic namespace first even on modern devices, so a
  // Shelly.GetDeviceInfo in the traffic log is expected — steady-state polling
  // (everything from the first successful Sys.GetDeviceInfo on) must be modern-only.
  const modernPollCalls = modern.state.rpcCalls.slice(Math.max(0, modern.state.rpcCalls.indexOf('Sys.GetDeviceInfo')));
  check(
    'modern namespace used in polling (no Shelly.* after detection)',
    modernPollCalls.includes('Sys.GetStatus') && !modernPollCalls.some((c: string) => c.startsWith('Shelly.')),
    modern.state.rpcCalls
  );
  check(
    'classic namespace used (Shelly.GetDeviceInfo, no Sys.* in traffic)',
    classic.state.rpcCalls.includes('Shelly.GetDeviceInfo') && !classic.state.rpcCalls.some((c: string) => c === 'Sys.GetStatus' || c === 'Sys.Reboot' || c === 'Firmware.Update'),
    classic.state.rpcCalls
  );

  // --- /monitoring — unreachable target ----------------------------------------
  console.log('\n/monitoring (unreachable)');
  m = await mon(`localhost:${CLOSED_PORT}`);
  check('HTTP 200 with critical health', m.status === 200 && m.data.health === 'critical', [m.status, m.data.health]);
  check('system.error mentions detection failure', /could not detect/i.test(String(m.data.metrics?.['system.error'] ?? '')), m.data.metrics?.['system.error']);
  check(
    'checks: device-unreachable @ critical (fail site 2, nothing answers)',
    m.data.checks?.length === 1 && m.data.checks[0].id === 'device-unreachable' && m.data.checks[0].status === 'critical',
    m.data.checks
  );

  // --- /monitoring — auth rejected (local login on, no creds bound) -------------
  console.log('\n/monitoring (auth rejected)');
  m = await mon(`localhost:${AUTH_GEN1_PORT}`);
  check('HTTP 200 with critical health', m.status === 200 && m.data.health === 'critical', [m.status, m.data.health]);
  check(
    'error names the auth rejection (not a misleading 404)',
    /authentication rejected by device \(HTTP 401\)/.test(String(m.data.metrics?.['system.error'] ?? '')),
    m.data.metrics?.['system.error']
  );
  check('updates key omitted on failure', !('updates' in (m.data.metrics ?? {})), Object.keys(m.data.metrics ?? {}));
  check(
    'checks: auth-failed @ critical (fail site 2, detection 401)',
    m.data.checks?.length === 1 && m.data.checks[0].id === 'auth-failed' && m.data.checks[0].status === 'critical',
    m.data.checks
  );

  // --- /monitoring — health-check emission (device-health-catalog task-11) ------
  // Fail-site → check-id mapping, pinned end-to-end (catalog pins live in
  // /discover above; unit pins in test/monitoring-gen2.test.ts):
  //   site 1  no target address       → collection-failed  (warning)
  //   site 2  detection failure       → auth-failed        (critical)  [401 probe — pinned above]
  //            (DetectionError.kind)  → device-unreachable (critical)  [nothing answers — pinned above]
  //   site 3  collection failure      → auth-failed        (critical)  [poll 401]
  //            (CollectResult.errorKind) → device-unreachable (critical) [poll transport failure]
  //                                   → collection-failed  (warning)  [poll non-auth HTTP error]
  // A successful poll fires no checks: checks[] is present-but-empty when the
  // aggregate is non-ok (threshold warnings), omitted when ok.
  console.log('\n/monitoring (no target address — fail site 1)');
  m = await post('/monitoring', { deviceId: 'smoke-device', managementAddress: '' });
  check(
    'HTTP 200 critical, original message kept',
    m.status === 200 && m.data.health === 'critical' && /No target address/.test(String(m.data.metrics?.['system.error'] ?? '')),
    [m.status, m.data.health, m.data.metrics?.['system.error']]
  );
  check(
    'checks: collection-failed @ warning, original message on the check (fail site 1)',
    m.data.checks?.length === 1 &&
      m.data.checks[0].id === 'collection-failed' &&
      m.data.checks[0].status === 'warning' &&
      /No target address/.test(String(m.data.checks[0].message ?? '')),
    m.data.checks
  );

  // Switchable poll-failure mock — GET /shelly always answers (detection sticks
  // in the profile cache), so every poll below exercises fail site 3. Ephemeral
  // port (0) — fixed ports in the ephemeral range can collide with host sockets.
  let pollFailMode: 'http500' | 'auth401' | 'warn' = 'http500';
  const pollFail = http.createServer((req, res) => {
    const send = (code: number, body: unknown): void => {
      res.statusCode = code;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(body));
    };
    if (req.url === '/shelly') return send(200, { type: 'SHSW-1', name: 'PollFail Mock', mac: 'AABBCCDDEE05', fw: '4.5.0' });
    if (pollFailMode === 'http500') return send(500, { error: 'boom' });
    if (pollFailMode === 'auth401') return send(401, {});
    return send(200, { uptime: 100, ram_free: 100, ram_total: 87300, ram_lwm: 4096 }); // warn: RAM low
  });
  await new Promise<void>((r) => pollFail.listen(0, '127.0.0.1', () => r()));
  const pollFailPort = (pollFail.address() as any).port;

  console.log('\n/monitoring (poll HTTP 500 — fail site 3, no errorKind)');
  m = await mon(`localhost:${pollFailPort}`);
  check('HTTP 200 critical (aggregate unchanged)', m.status === 200 && m.data.health === 'critical', [m.status, m.data.health]);
  check(
    'checks: collection-failed @ warning (fail site 3, HTTP error)',
    m.data.checks?.length === 1 && m.data.checks[0].id === 'collection-failed' && m.data.checks[0].status === 'warning',
    m.data.checks
  );

  pollFailMode = 'auth401';
  console.log('\n/monitoring (poll 401 — fail site 3, auth-rejected)');
  m = await mon(`localhost:${pollFailPort}`);
  check('HTTP 200 critical (aggregate unchanged)', m.status === 200 && m.data.health === 'critical', [m.status, m.data.health]);
  check(
    'checks: auth-failed @ critical (fail site 3, 401)',
    m.data.checks?.length === 1 && m.data.checks[0].id === 'auth-failed' && m.data.checks[0].status === 'critical',
    m.data.checks
  );

  pollFailMode = 'warn';
  console.log('\n/monitoring (warning aggregate, no checks fired)');
  m = await mon(`localhost:${pollFailPort}`);
  check('health warning from the RAM-low threshold', m.data.health === 'warning', m.data.health);
  check(
    'checks: present-but-empty when non-ok with no checks (success path)',
    Array.isArray(m.data.checks) && m.data.checks.length === 0,
    m.data.checks
  );
  await new Promise<void>((r) => {
    pollFail.close(() => r());
    pollFail.closeAllConnections?.();
  });

  // Site-3 unreachable branch: detection succeeds and is cached, then the device
  // dies before the poll → transport failure with errorKind 'unreachable'.
  console.log('\n/monitoring (device dies after detection — fail site 3, unreachable)');
  const dieServer = http.createServer((req, res) => {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/json');
    res.end(
      req.url === '/shelly'
        ? JSON.stringify({ type: 'SHSW-1', name: 'Die Mock', mac: 'AABBCCDDEE06', fw: '4.5.0' })
        : JSON.stringify({ uptime: 100, ram_free: 45000, ram_total: 87300 })
    );
  });
  await new Promise<void>((r) => dieServer.listen(0, '127.0.0.1', () => r()));
  const diePort = (dieServer.address() as any).port;
  m = await mon(`localhost:${diePort}`);
  check('baseline poll ok while the device is up (detection cached)', m.data.health === 'ok', m.data.health);
  await new Promise<void>((r) => {
    dieServer.close(() => r());
    dieServer.closeAllConnections?.();
  });
  m = await mon(`localhost:${diePort}`);
  check(
    'checks: device-unreachable @ critical (fail site 3, transport)',
    m.data.checks?.length === 1 && m.data.checks[0].id === 'device-unreachable' && m.data.checks[0].status === 'critical',
    m.data.checks
  );

  // --- /config — Gen1 firmware update end-to-end --------------------------------
  console.log('\n/config (gen1 firmware.update)');
  let c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${GEN1_PORT}`, actionId: 'shelly.firmware.update', input: {} });
  check('trigger accepted', c.status === 200 && c.data.success === true, c.data);
  check('device saw the update trigger', gen1.state.updateTriggers === 1, gen1.state.updateTriggers);
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${GEN1_PORT}`, actionId: 'shelly.firmware.update', input: { stage: 'beta' } });
  check('stage=beta rejected on Gen1 (stable-only)', c.data.success === false && /stable/i.test(String(c.data.result?.details?.error ?? '')), c.data);
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${GEN1_PORT}`, actionId: 'shelly.firmware.update', input: { url: 'http://example.com/fw.bin' } });
  check('custom URL rejected on Gen1', c.data.success === false && /not supported on Gen1/i.test(String(c.data.result?.details?.error ?? '')), c.data);

  await wait(SETTLE_AFTER_TRIGGER_MS); // simulated reboot window
  m = await mon(`localhost:${GEN1_PORT}`);
  check('health ok after update', m.data.health === 'ok', m.data.health);
  check('swVersion bumped to 4.5.1 (live probe, no stale cache)', m.data.metrics?.['system.swVersion'] === '4.5.1', m.data.metrics?.['system.swVersion']);
  check('updates row wiped (authoritative empty)', Array.isArray(m.data.metrics?.['updates']) && (m.data.metrics['updates'] as unknown[]).length === 0, m.data.metrics?.['updates']);
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${GEN1_PORT}`, actionId: 'shelly.firmware.update', input: {} });
  check('re-trigger with nothing pending is rejected', c.data.success === false, c.data);

  // --- /config — Gen2 classic + modern firmware update ---------------------------
  console.log('\n/config (gen2 classic firmware.update)');
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${CLASSIC_PORT}`, actionId: 'shelly.firmware.update', input: { stage: 'stable' } });
  check('trigger accepted', c.data.success === true, c.data);
  check('classic used Shelly.Update', classic.state.rpcCalls.includes('Shelly.Update'), classic.state.rpcCalls);
  await wait(SETTLE_AFTER_TRIGGER_MS);
  m = await mon(`localhost:${CLASSIC_PORT}`);
  check('swVersion bumped to 1.4.2', m.data.metrics?.['system.swVersion'] === '1.4.2', m.data.metrics?.['system.swVersion']);
  check('updates row wiped', Array.isArray(m.data.metrics?.['updates']) && (m.data.metrics['updates'] as unknown[]).length === 0, m.data.metrics?.['updates']);

  console.log('\n/config (gen2 modern firmware.update)');
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${MODERN_PORT}`, actionId: 'shelly.firmware.update', input: { stage: 'stable' } });
  check('trigger accepted', c.data.success === true, c.data);
  check('modern used Firmware.Update', modern.state.rpcCalls.includes('Firmware.Update'), modern.state.rpcCalls);
  await wait(SETTLE_AFTER_TRIGGER_MS);
  m = await mon(`localhost:${MODERN_PORT}`);
  check('swVersion bumped to 2.0.6', m.data.metrics?.['system.swVersion'] === '2.0.6', m.data.metrics?.['system.swVersion']);
  check('updates row wiped', Array.isArray(m.data.metrics?.['updates']) && (m.data.metrics['updates'] as unknown[]).length === 0, m.data.metrics?.['updates']);

  // --- /config — reboot -----------------------------------------------------------
  console.log('\n/config (gen1 reboot)');
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${GEN1_PORT}`, actionId: 'shelly.reboot', input: {} });
  check('reboot accepted', c.data.success === true, c.data);
  check('device saw the reboot', gen1.state.reboots === 1, gen1.state.reboots);
  await wait(SETTLE_AFTER_TRIGGER_MS);
  m = await mon(`localhost:${GEN1_PORT}`);
  check('device back after reboot (health ok, version unchanged)', m.data.health === 'ok' && m.data.metrics?.['system.swVersion'] === '4.5.1', [m.data.health, m.data.metrics?.['system.swVersion']]);

  // --- /config — relay control (setRelay) ---------------------------------------
  console.log('\n/config (gen1 setRelay)');
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${GEN1_PORT}`, actionId: 'shelly.setRelay', input: { on: false } });
  check('Gen1 relay-off accepted', c.data.success === true, c.data);
  m = await mon(`localhost:${GEN1_PORT}`);
  check('Gen1 relay0On flipped to 0 (monitoring reflects the toggle)', m.data.metrics?.['shelly.relay0On'] === 0, m.data.metrics?.['shelly.relay0On']);
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${GEN1_PORT}`, actionId: 'shelly.setRelay', input: { on: true } });
  check('Gen1 relay-on accepted', c.data.success === true, c.data);
  m = await mon(`localhost:${GEN1_PORT}`);
  check('Gen1 relay0On flipped back to 1', m.data.metrics?.['shelly.relay0On'] === 1, m.data.metrics?.['shelly.relay0On']);
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${GEN1_PORT}`, actionId: 'shelly.setRelay', input: { on: true, relayId: 5 } });
  check('unknown relay rejected (Gen1 answers 404)', c.data.success === false && /HTTP 404/.test(String(c.data.result?.details?.error ?? '')), c.data);

  console.log('\n/config (gen2 classic setRelay)');
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${CLASSIC_PORT}`, actionId: 'shelly.setRelay', input: { on: false } });
  check('classic Switch.Set accepted', c.data.success === true, c.data);
  check('classic device saw Switch.Set', classic.state.rpcCalls.includes('Switch.Set'), classic.state.rpcCalls);
  m = await mon(`localhost:${CLASSIC_PORT}`);
  check('classic relay0On flipped to 0', m.data.metrics?.['shelly.relay0On'] === 0, m.data.metrics?.['shelly.relay0On']);

  console.log('\n/config (gen2 modern setRelay)');
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${MODERN_PORT}`, actionId: 'shelly.setRelay', input: { on: false } });
  check('modern Switch.Set accepted', c.data.success === true, c.data);
  check('modern device saw Switch.Set', modern.state.rpcCalls.includes('Switch.Set'), modern.state.rpcCalls);
  m = await mon(`localhost:${MODERN_PORT}`);
  check('modern relay0On flipped to 0', m.data.metrics?.['shelly.relay0On'] === 0, m.data.metrics?.['shelly.relay0On']);

  // --- /config — config backup + restore ----------------------------------------
  console.log('\n/config (gen1 config.backup + restore)');
  const readBackupJson = (id: string | undefined): any => {
    if (!id || !stubRepo) return undefined;
    const bytes = stubRepo.files.get(id)?.bytes;
    if (!bytes) return undefined;
    try { return JSON.parse(bytes.toString('utf8')); } catch { return undefined; }
  };

  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${GEN1_PORT}`, actionId: 'shelly.config.backup', input: {} });
  check('gen1 backup stored in the file repo', c.data.success === true && typeof c.data.result?.details?.repoFileId === 'string', c.data);
  const gen1BackupId = c.data.result?.details?.repoFileId as string | undefined;
  check('backup file name follows the convention', /config-backup/.test(String(c.data.result?.details?.fileName ?? '')), c.data.result?.details?.fileName);
  check('backup reports the source + size', c.data.result?.details?.source === 'gen1-rest-settings' && Number(c.data.result?.details?.sizeBytes ?? 0) > 0, c.data.result?.details);
  const gen1BackupJson = readBackupJson(gen1BackupId);
  check('backup payload contains the device settings', gen1BackupJson?.wifi_sta?.ssid === 'SampleNET_IoT', gen1BackupJson);
  check('device used GET /settings for the backup', gen1.state.settingsGetCalls >= 1, gen1.state.settingsGetCalls);

  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${GEN1_PORT}`, actionId: 'shelly.config.restore', input: { repoFileId: gen1BackupId! } });
  check('gen1 restore accepted (full POST /settings)', c.data.success === true, c.data);
  check('device saw the settings write', gen1.state.settingsPosts.length === 1 && gen1.state.settingsPosts[0]?.wifi_sta?.ssid === 'SampleNET_IoT', gen1.state.settingsPosts);
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${GEN1_PORT}`, actionId: 'shelly.config.restore', input: { repoFileId: 'nonexistent-id' } });
  check('restore with a missing repo file fails honestly', c.data.success === false, c.data);

  console.log('\n/config (gen2 classic config.backup + restore)');
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${CLASSIC_PORT}`, actionId: 'shelly.config.backup', input: {} });
  check('classic backup stored', c.data.success === true && typeof c.data.result?.details?.repoFileId === 'string', c.data);
  const classicBackupId = c.data.result?.details?.repoFileId as string | undefined;
  const classicBackupJson = readBackupJson(classicBackupId);
  check('backup payload contains sys + wifi (cfg_rev stripped)', classicBackupJson?.sys?.name === 'Shelly Plus Wave Mock' && classicBackupJson?.sys?.cfg_rev === undefined && classicBackupJson?.wifi?.ssid === 'SampleNET_IoT', classicBackupJson);
  check('device ran Shelly.GetConfig', classic.state.getConfigCalls >= 1, classic.state.getConfigCalls);
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${CLASSIC_PORT}`, actionId: 'shelly.config.restore', input: { repoFileId: classicBackupId! } });
  check('classic restore accepted', c.data.success === true, c.data);
  check('classic per-component WiFi.SetConfig called (namespace casing)', classic.state.setConfigCalls.some((x: any) => x.method === 'WiFi.SetConfig'), classic.state.setConfigCalls.map((x: any) => x.method));
  check('read-only cfg_rev stripped from the restore payload', !classic.state.setConfigCalls.some((x: any) => x.params?.config?.cfg_rev !== undefined), classic.state.setConfigCalls);

  console.log('\n/config (gen2 modern config.backup + restore)');
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${MODERN_PORT}`, actionId: 'shelly.config.backup', input: {} });
  check('modern backup stored', c.data.success === true && typeof c.data.result?.details?.repoFileId === 'string', c.data);
  const modernBackupId = c.data.result?.details?.repoFileId as string | undefined;
  const modernBackupJson = readBackupJson(modernBackupId);
  check('backup payload contains sys + wifi', modernBackupJson?.sys?.name === 'Shelly Pro 4 Gen4 Mock' && modernBackupJson?.wifi?.ssid === 'SampleNET_IoT', modernBackupJson);
  c = await post('/config', { deviceId: 'smoke-device', managementAddress: `localhost:${MODERN_PORT}`, actionId: 'shelly.config.restore', input: { repoFileId: modernBackupId! } });
  check('modern restore accepted', c.data.success === true, c.data);
  check('modern per-component Wifi.SetConfig called (namespace casing)', modern.state.setConfigCalls.some((x: any) => x.method === 'Wifi.SetConfig'), modern.state.setConfigCalls.map((x: any) => x.method));

  // --- /plan ----------------------------------------------------------------------
  console.log('\n/plan');
  let p = await post('/plan', {
    intent: { actionId: 'shelly.firmware.update', inputs: {} },
    devices: [{ deviceId: 'dev-gen1', managementAddress: `localhost:${GEN1_PORT}`, credentials: {} }],
  });
  const steps: any[] = p.data?.plan?.steps ?? [];
  check('plan HTTP 200', p.status === 200, p.status);
  check(
    'firmware.update plan = backup + update + settle wait + inventory refresh',
    JSON.stringify(steps.map((s) => s.actionId)) ===
      JSON.stringify(['shelly.config.backup', 'shelly.firmware.update', 'unm.wait', 'unm.inventory.refresh']),
    steps.map((s) => s.actionId)
  );
  check('config backup is prepended as a best-effort step', steps[0]?.bestEffort === true && steps[0]?.actionId === 'shelly.config.backup', steps[0]);
  check('settle wait is 120000ms, best-effort', steps[2]?.input?.ms === 120000 && steps[2]?.bestEffort === true, steps[2]);
  check(
    'inventory refresh depends on the wait step, best-effort',
    steps[3]?.actionId === 'unm.inventory.refresh' && JSON.stringify(steps[3]?.dependsOn) === '[2]' && steps[3]?.bestEffort === true,
    steps[3]
  );

  p = await post('/plan', {
    intent: { actionId: 'shelly.reboot', inputs: {} },
    devices: [{ deviceId: 'dev-gen1', managementAddress: `localhost:${GEN1_PORT}`, credentials: {} }],
  });
  check('reboot plan is a single step (no settle tail)', JSON.stringify((p.data?.plan?.steps ?? []).map((s: any) => s.actionId)) === '["shelly.reboot"]', p.data?.plan?.steps);

  p = await post('/plan', {
    intent: { actionId: 'shelly.setRelay', inputs: { on: false } },
    devices: [{ deviceId: 'dev-gen1', managementAddress: `localhost:${GEN1_PORT}`, credentials: {} }],
  });
  check('setRelay plan is a single step (no settle tail)', JSON.stringify((p.data?.plan?.steps ?? []).map((s: any) => s.actionId)) === '["shelly.setRelay"]', p.data?.plan?.steps);
  check('setRelay inputs land on the step', (p.data?.plan?.steps ?? [])[0]?.input?.on === false, p.data?.plan?.steps);

  p = await post('/plan', {
    intent: { actionId: 'shelly.firmware.update', inputs: {} },
    devices: [
      { deviceId: 'dev-classic', managementAddress: `localhost:${CLASSIC_PORT}`, credentials: {} },
      { deviceId: 'dev-modern', managementAddress: `localhost:${MODERN_PORT}`, credentials: {} },
    ],
  });
  const multiSteps: any[] = p.data?.plan?.steps ?? [];
  check(
    'multi-device fan-out: backup per device first, then updates, then per-device tail (8 steps)',
    JSON.stringify(multiSteps.map((s) => s.actionId)) ===
      JSON.stringify(['shelly.config.backup', 'shelly.config.backup', 'shelly.firmware.update', 'shelly.firmware.update', 'unm.wait', 'unm.inventory.refresh', 'unm.wait', 'unm.inventory.refresh']),
    multiSteps.map((s) => s.actionId)
  );
  check(
    'each refresh depends on its own wait step, both best-effort',
    JSON.stringify(multiSteps[5]?.dependsOn) === '[4]' && JSON.stringify(multiSteps[7]?.dependsOn) === '[6]' && multiSteps[5]?.bestEffort === true && multiSteps[7]?.bestEffort === true,
    [multiSteps[5], multiSteps[7]]
  );
  check(
    'both backup steps are best-effort',
    multiSteps[0]?.bestEffort === true && multiSteps[1]?.bestEffort === true,
    [multiSteps[0], multiSteps[1]]
  );

  p = await post('/plan', { intent: { actionId: 'nope.nope', inputs: {} }, devices: [{ deviceId: 'd', managementAddress: `localhost:${GEN1_PORT}`, credentials: {} }] });
  check('unknown action → 400', p.status === 400, [p.status, p.data]);
  p = await post('/plan', { intent: { actionId: 'shelly.firmware.update', inputs: { stage: 'nightly' } }, devices: [{ deviceId: 'd', managementAddress: `localhost:${GEN1_PORT}`, credentials: {} }] });
  check('invalid stage enum → 400', p.status === 400, [p.status, p.data]);
  p = await post('/plan', { intent: { actionId: 'shelly.firmware.update', inputs: {} }, devices: [] });
  check('zero devices → 400', p.status === 400, [p.status, p.data]);

  // --- /quick-action ----------------------------------------------------------------
  console.log('\n/quick-action');
  const qa = await post('/quick-action', { actionId: 'webui', managementAddress: `localhost:${GEN1_PORT}` });
  check('webui resolves to the device web UI', JSON.stringify(qa.data).includes(`http://localhost:${GEN1_PORT}`), qa.data);

  // --- Summary ----------------------------------------------------------------------
  console.log('');
  for (const m2 of [gen1, classic, modern, locked]) m2.server.close();
  stubRepo?.server.close();
  if (failures > 0) {
    console.log(`❌ ${failures} check(s) FAILED`);
    process.exit(1);
  }
  console.log('✅ all shelly smoke checks passed');
  process.exit(0);
}

main().catch((err) => {
  console.error('smoke test crashed:', err);
  process.exit(1);
});
