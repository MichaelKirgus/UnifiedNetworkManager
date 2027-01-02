/**
 * End-to-end smoke test for the Gigaset DECT plugin.
 *
 * Boots the REAL plugin (src/index.ts on PORT=49361, health listener 49362)
 * in-process and the kit's pure-JS SNMP v2c agent (packages/plugin-test-kit)
 * on ephemeral loopback ports, then exercises every monitoring verdict path:
 *   - ok       single N610-shaped BS row (identity + counters parsed)
 *   - warning  second poll with incremented counters (delta verdicts fire)
 *   - critical no BS rows (statistics subtree empty)
 *   - critical dead UDP port (transport failure → verdict, never 5xx)
 *   - critical wrong device family (foreign sysObjectID + empty statistics)
 *   - ok live Nx70 wire shape (Net-SNMP sysObjectID, no index arcs)
 *
 * Run: cd plugins/gigaset-dect && npx ts-node smoke-test.ts
 * Exit code 1 if any check fails.
 */

const PLUGIN_PORT = 49361;
const CLOSED_PORT = 49397; // nothing listens here → transport failure
const BASE = `http://127.0.0.1:${PLUGIN_PORT}`;

process.env.PORT = String(PLUGIN_PORT);
process.env.HEALTH_PORT = String(PLUGIN_PORT + 1);
// Point registration at a dead local port: it fails fast and retries in the
// background instead of blocking startup (the smoke test has no UNM API).
process.env.UNM_API_URL = `http://127.0.0.1:${CLOSED_PORT}/v1`;

// The kit's mocks are plain ESM JS without type declarations — require() keeps
// ts-node happy (Node ≥20.19 supports require() of ESM modules).
const { startSnmpMock } = require('../../packages/plugin-test-kit/src/mocks/snmpMock.js');
const { gigasetMib } = require('../../packages/plugin-test-kit/src/mocks/gigasetMibs.js');

// Load the plugin AFTER the env wiring — its module side effects (server
// construction, listen) read PORT/HEALTH_PORT/UNM_API_URL at load time.
require('./src/index');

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

const BS_MAC = '00:11:22:33:44:55';

async function poll(managementAddress: string, snmpPort: number, timeoutMs = 2000, retries = 1): Promise<PollResult> {
  const res = await fetch(`${BASE}/monitoring`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-unm-settings': JSON.stringify({ snmpPort, timeoutMs, retries }),
    },
    body: JSON.stringify({
      deviceId: 'smoke-dect',
      managementAddress,
      credentials: { version: 'v2c', community: 'public' },
    }),
  });
  return { status: res.status, json: (await res.json()) as Record<string, any> };
}

function errorText(json: Record<string, any>): string {
  return String(json.error ?? json.metrics?.['system.error'] ?? '');
}

async function main(): Promise<void> {
  // Wait for the plugin's health listener to come up.
  for (let i = 0; i < 50; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${PLUGIN_PORT + 1}/healthz`, { signal: AbortSignal.timeout(500) });
      if (r.ok) break;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 200));
  }

  const mockA = await startSnmpMock({ mib: gigasetMib() });
  const mockB = await startSnmpMock({
    mib: gigasetMib({ counters: { conn: 150, callDrop: 9, syncLoss: 4, dpcOff: 3 } }),
  });
  const mockEmpty = await startSnmpMock({ mib: gigasetMib({ statistics: false }) });
  const mockForeign = await startSnmpMock({
    mib: gigasetMib({ sysObjectId: '.1.3.6.1.4.1.9999', statistics: false }),
  });
  const mockLive = await startSnmpMock({
    // Live Nx70 shape: generic Net-SNMP sysObjectID + no index arcs on the
    // column OIDs (MAC rides in the bsMAC column value).
    mib: gigasetMib({ sysObjectId: '.1.3.6.1.4.1.8072.3.2.10', macIndex: false }),
  });

  try {
    console.log('\n[1] ok — single N610-shaped base station');
    {
      const { status, json } = await poll('127.0.0.1', mockA.port);
      check('200', status === 200, json);
      check('health ok', json.health === 'ok', json.health);
      check('one base station', json.metrics?.['dect.baseCount'] === 1, json.metrics?.['dect.baseCount']);
      const bs = json.metrics?.['dect.baseStations']?.[BS_MAC];
      check('BS row keyed by MAC', !!bs, Object.keys(json.metrics?.['dect.baseStations'] ?? {}));
      check('name parsed', bs?.name === 'N610-BS1', bs?.name);
      check('rpn parsed (OCTET STRING)', bs?.rpn === '0001234567', bs?.rpn);
      check('counters parsed', bs?.conn === 100 && bs?.callDrop === 2, { conn: bs?.conn, callDrop: bs?.callDrop });
      const table = json.metricDescriptors?.find((d: any) => d.key === 'dect.baseStations');
      check(
        'table descriptor rows = [mac]',
        JSON.stringify(table?.rows) === JSON.stringify([BS_MAC]),
        table?.rows,
      );
    }

    console.log('\n[2] warning — incremented counters on the second poll');
    {
      // Same host — counter state is keyed host:mac (port-independent), so the
      // second poll sees higher counters and the delta verdicts fire.
      const { status, json } = await poll('127.0.0.1', mockB.port);
      check('200', status === 200, json);
      check('health warning', json.health === 'warning', json.health);
      const reasons = `${(json.healthReasons ?? []).join('; ')} ${errorText(json)}`;
      check('LAN drops flagged', reasons.includes('LAN'), json.healthReasons);
      check('sync loss flagged', /sync/i.test(reasons), json.healthReasons);
      check('call drops flagged', /call/i.test(reasons), json.healthReasons);
      const bs = json.metrics?.['dect.baseStations']?.[BS_MAC];
      check('dpcOff counter visible', bs?.dpcOff === 3, bs?.dpcOff);
    }

    console.log('\n[3] critical — no base-station rows');
    {
      const { status, json } = await poll('127.0.0.1', mockEmpty.port);
      check('200', status === 200, json);
      check('health critical', json.health === 'critical', json.health);
      check('no-BS reason', errorText(json).includes('no base-station'), errorText(json));
    }

    console.log('\n[4] critical — dead UDP port (transport failure)');
    {
      const { status, json } = await poll('127.0.0.1', CLOSED_PORT, 1000, 0);
      check('200 (always-200 contract)', status === 200, status);
      check('health critical', json.health === 'critical', json.health);
      check('failure carries a reason', errorText(json).length > 0, json);
    }

    console.log('\n[5] critical — wrong device family (foreign sysObjectID, no statistics rows)');
    {
      const { status, json } = await poll('127.0.0.1', mockForeign.port);
      check('200', status === 200, json);
      check('health critical', json.health === 'critical', json.health);
      check('gate reason', errorText(json).includes('not a Gigaset DECT device'), errorText(json));
    }

    // 'localhost' (not 127.0.0.1): counter state is keyed host:mac — a fresh
    // key keeps this first-poll verdict deterministic (ok, no deltas).
    console.log('\n[6] ok — live Nx70 wire shape (Net-SNMP sysObjectID, no index arcs)');
    {
      const { status, json } = await poll('localhost', mockLive.port);
      check('200', status === 200, json);
      check('health ok', json.health === 'ok', json.health);
      check('one base station', json.metrics?.['dect.baseCount'] === 1, json.metrics?.['dect.baseCount']);
      const bs = json.metrics?.['dect.baseStations']?.[BS_MAC];
      check('BS keyed by value-decoded MAC', !!bs, Object.keys(json.metrics?.['dect.baseStations'] ?? {}));
      check('name parsed', bs?.name === 'N610-BS1', bs?.name);
    }
  } finally {
    await Promise.allSettled([mockA.stop(), mockB.stop(), mockEmpty.stop(), mockForeign.stop(), mockLive.stop()]);
  }

  console.log(`\n${checks - failures}/${checks} checks passed`);
  if (failures > 0) {
    console.error(`${failures} check(s) FAILED`);
    process.exit(1);
  }
  process.exit(0);
}

main().catch((err) => {
  console.error('smoke test crashed:', err);
  process.exit(1);
});