/**
 * End-to-end smoke test for the NUT UPS plugin.
 *
 * Boots a MOCK upsd (test/mock-upsdd.ts — the NUT wire-protocol server) on
 * port 49340 AND the REAL plugin (src/index.ts on PORT=49341, health listener
 * 49342), then exercises /discover plus every monitoring verdict path:
 *   - ok on line power            (OL, metrics parsed)
 *   - on battery → warning        (OB DISCHARGING)
 *   - unreachable → critical      (closed port)
 *   - auth failure → critical     (mock with upsd.users auth, wrong password)
 *   - anonymous poll works        (no credentials bound)
 *   - missing upsName → critical
 *   - hanging upsd → critical within timeout
 *   - explicit :port in the management address wins over the upsdPort option
 *
 * Run: cd plugins/nut && npx ts-node smoke-test.ts
 * Exit code 1 if any check fails.
 */

const PLUGIN_PORT = 49341;
const MOCK_PORT = 49340;
const CLOSED_PORT = 49399; // nothing listens here → connect failure
const BASE = `http://127.0.0.1:${PLUGIN_PORT}`;

process.env.PORT = String(PLUGIN_PORT);
process.env.HEALTH_PORT = String(PLUGIN_PORT + 1);
// Point registration at a dead local port: it fails fast and retries in the
// background instead of blocking startup (the smoke test has no UNM API).
process.env.UNM_API_URL = `http://127.0.0.1:${CLOSED_PORT}/v1`;

import { startMockUpsdd } from './test/mock-upsdd';

let failures = 0;
let checks = 0;
function check(label: string, cond: boolean, extra?: unknown): void {
  checks++;
  if (cond) {
    console.log(`  ✅ ${label}`);
  } else {
    failures++;
    console.error(`  ❌ ${label}${extra !== undefined ? ` — got: ${JSON.stringify(extra)}` : ''}`);
  }
}

interface PollResult {
  status: number;
  json: Record<string, any>;
}

async function poll(
  body: Record<string, unknown>,
  settings: Record<string, unknown>,
): Promise<PollResult> {
  const res = await fetch(`${BASE}/monitoring`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-unm-settings': JSON.stringify(settings),
    },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: (await res.json()) as Record<string, any> };
}

async function waitForPlugin(timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      const res = await fetch(`${BASE}/healthz`);
      if (res.ok) return;
    } catch {
      /* not up yet */
    }
    if (Date.now() > deadline) throw new Error('plugin did not come up in time');
    await new Promise((r) => setTimeout(r, 150));
  }
}

async function main(): Promise<void> {
  // Boot the REAL plugin (env vars must be set before this import).
  await import('./src/index');
  await waitForPlugin();
  console.log(`NUT plugin up on ${BASE}`);

  // --- /discover ---------------------------------------------------------
  {
    const res = await fetch(`${BASE}/discover`);
    const disc = (await res.json()) as Record<string, any>;
    check('discover responds 200', res.status === 200, res.status);
    check('discover: name is NUT UPS Plugin', disc.name === 'NUT UPS Plugin', disc.name);
    check(
      'discover: capabilities include monitoring',
      Array.isArray(disc.capabilities) && disc.capabilities.includes('monitoring'),
      disc.capabilities,
    );
    const optKeys = (disc.options ?? []).map((o: any) => o.key);
    check(
      'discover: options upsName/upsdPort/timeoutMs',
      ['upsName', 'upsdPort', 'timeoutMs'].every((k) => optKeys.includes(k)),
      optKeys,
    );
    const slot = (disc.credentialSlots ?? []).find((s: any) => s.name === 'upsd');
    check(
      'discover: credential slot upsd accepts usernamePassword',
      !!slot && (slot.secretTypes ?? [slot.secretType]).includes('usernamePassword'),
      slot,
    );
  }

  // --- ok on line power --------------------------------------------------
  {
    const mock = await startMockUpsdd({
      port: MOCK_PORT,
      vars: { 'ups.status': 'OL', 'battery.charge': '100', 'load.load': '23' },
    });
    const r = await poll(
      { deviceId: 'dev-nut-1', managementAddress: '127.0.0.1' },
      { upsName: 'nut', upsdPort: MOCK_PORT },
    );
    check('ok: responds 200', r.status === 200, r.status);
    check('ok: health is ok', r.json.health === 'ok', r.json);
    check(
      'ok: battery.charge metric === 100',
      r.json.metrics?.['battery.charge'] === 100,
      r.json.metrics,
    );
    await mock.stop();
  }

  // --- on battery → warning ----------------------------------------------
  {
    const mock = await startMockUpsdd({ port: MOCK_PORT, vars: { 'ups.status': 'OB DISCHARGING' } });
    const r = await poll(
      { deviceId: 'dev-nut-1', managementAddress: '127.0.0.1' },
      { upsName: 'nut', upsdPort: MOCK_PORT },
    );
    check('warning: health is warning', r.json.health === 'warning', r.json);
    check(
      'warning: reason mentions On battery',
      (r.json.healthReasons ?? []).some((x: any) => /on battery/i.test(x.message)),
      r.json.healthReasons,
    );
    await mock.stop();
  }

  // --- unreachable → critical --------------------------------------------
  {
    const r = await poll(
      { deviceId: 'dev-nut-1', managementAddress: `127.0.0.1:${CLOSED_PORT}` },
      { upsName: 'nut' },
    );
    check('unreachable: responds 200', r.status === 200, r.status);
    check('unreachable: health is critical', r.json.health === 'critical', r.json);
    check(
      'unreachable: reason mentions unreachable',
      (r.json.healthReasons ?? []).some((x: any) => /unreachable/i.test(x.message)),
      r.json.healthReasons,
    );
  }

  // --- auth failure → critical -------------------------------------------
  {
    const mock = await startMockUpsdd({
      port: MOCK_PORT,
      auth: { username: 'nutmon', password: 'secret' },
      vars: { 'ups.status': 'OL' },
    });
    const r = await poll(
      {
        deviceId: 'dev-nut-1',
        managementAddress: '127.0.0.1',
        credentials: { slots: { upsd: { username: 'nutmon', password: 'wrong' } } },
      },
      { upsName: 'nut', upsdPort: MOCK_PORT },
    );
    check('auth: health is critical', r.json.health === 'critical', r.json);
    check(
      'auth: reason mentions authentication failed',
      (r.json.healthReasons ?? []).some((x: any) => /authentication failed/i.test(x.message)),
      r.json.healthReasons,
    );
    await mock.stop();
  }

  // --- anonymous poll works (Review Focus 1) ------------------------------
  {
    const mock = await startMockUpsdd({ port: MOCK_PORT, vars: { 'ups.status': 'OL' } });
    const r = await poll(
      { deviceId: 'dev-nut-1', managementAddress: '127.0.0.1' },
      { upsName: 'nut', upsdPort: MOCK_PORT },
    );
    check('anonymous: no credentials bound → health ok', r.json.health === 'ok', r.json);
    await mock.stop();
  }

  // --- missing upsName → critical (Review Focus 3) ------------------------
  {
    const r = await poll(
      { deviceId: 'dev-nut-1', managementAddress: '127.0.0.1' },
      {},
    );
    check('missing upsName: responds 200', r.status === 200, r.status);
    check('missing upsName: health is critical', r.json.health === 'critical', r.json);
    check(
      'missing upsName: reason mentions upsName',
      (r.json.healthReasons ?? []).some((x: any) => /upsName/i.test(x.message)),
      r.json.healthReasons,
    );
  }

  // --- hanging upsd → critical within timeout (Review Focus 5) ------------
  {
    const mock = await startMockUpsdd({ port: MOCK_PORT, hangMs: 600_000 });
    const t0 = Date.now();
    const r = await poll(
      { deviceId: 'dev-nut-1', managementAddress: '127.0.0.1' },
      { upsName: 'nut', upsdPort: MOCK_PORT, timeoutMs: 300 },
    );
    const elapsed = Date.now() - t0;
    check('hang: health is critical', r.json.health === 'critical', r.json);
    check(
      `hang: answered within timeout (took ${elapsed} ms)`,
      elapsed < 3_000,
      elapsed,
    );
    await mock.stop();
  }

  // --- explicit port in management address wins ---------------------------
  {
    const mock = await startMockUpsdd({ port: MOCK_PORT, vars: { 'ups.status': 'OL' } });
    const r = await poll(
      { deviceId: 'dev-nut-1', managementAddress: `127.0.0.1:${MOCK_PORT}` },
      { upsName: 'nut', upsdPort: 1 }, // wrong option port must be overridden
    );
    check('explicit port: address port wins over upsdPort → ok', r.json.health === 'ok', r.json);
    await mock.stop();
  }

  console.log(`\n${checks - failures}/${checks} checks passed`);
  if (failures > 0) {
    console.error(`SMOKE TEST FAILED (${failures})`);
    process.exit(1);
  }
  console.log('SMOKE TEST PASSED');
  process.exit(0);
}

main().catch((err) => {
  console.error('smoke test crashed:', err);
  process.exit(1);
});