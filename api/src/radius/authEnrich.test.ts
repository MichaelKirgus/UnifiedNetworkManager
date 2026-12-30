/**
 * authEnrich.test.ts — unit tests for the shared inventory-enrichment helper
 * (docs/superpowers/plans/2026-12-15-radius-auth-enrichment.md, Task 1).
 *
 * House style (per deviceDiagnostics.test.ts): mock the db module, route
 * fixture rows by SQL substring. Every SQL string the helper may issue is
 * pinned in the fixtures below, so an unexpected query shape returns no rows
 * and fails loudly through the assertions instead of silently matching.
 */

jest.mock('../db', () => ({ pool: { query: jest.fn() } }));

import { pool } from '../db';
import {
  normalizeClientMac,
  parseNasBssids,
  parseStoredBssids,
  enrichmentSummary,
  buildRejectNotification,
  buildRejectBurstNotification,
  enrichAuthRows,
  type AuthMatch,
} from './authEnrich';

const q = pool.query as jest.Mock;

// prod-shaped fixtures
const DOC = {
  id: 'h1',
  friendlyName: 'kiris-laptop',
  dnsNames: '["laptop.lan"]',
  description: 'Work laptop',
  siteId: 's1',
  tags: '["work"]',
  macs: '["aa:bb:cc:dd:ee:01"]',
  isActive: true,
};
const LIVE = { mac: 'aa:bb:cc:dd:ee:02', hostname: 'pixel-9', ip: '10.0.0.5', source: 'wlan', deviceId: 'd1' };
const DEV = { id: 'd1', name: 'AP-Lobby', siteId: 's2' };
const S1 = { id: 's1', name: 'Office' };
const S2 = { id: 's2', name: 'Home' };
const CERT = { cn: 'kiris-laptop', name: 'kiris-laptop', status: 'issued' };
const NAS = { name: 'Lobby-AP', ip: '10.99.0.1' };

/** Route mock responses by SQL fragment; default empty. */
function route(fixtures: Record<string, any[]>) {
  q.mockImplementation(async (sql: string) => {
    for (const frag of Object.keys(fixtures)) if (sql.includes(frag)) return { rows: fixtures[frag] };
    return { rows: [] };
  });
}

const ALL_FIXTURES: Record<string, any[]> = {
  'FROM documented_hosts': [DOC],
  'documented_host_ips': [],
  'FROM hosts': [LIVE],
  'FROM devices': [DEV],
  'FROM sites': [S1, S2],
  'wifi_client_certs': [CERT],
  'radius_nas_clients': [NAS],
};

const ALL = () => route({ ...ALL_FIXTURES });
/** Same fixture set as ALL(), with selected fragments replaced. */
const routeOver = (over: Record<string, any[]>) => route({ ...ALL_FIXTURES, ...over });

const match = (r: Partial<AuthMatch>): AuthMatch => r as AuthMatch;

beforeEach(() => {
  q.mockReset();
});

// 1-4: normalizeClientMac
it('normalizeClientMac: colon form lowercased', () => {
  expect(normalizeClientMac('AA:BB:CC:DD:EE:FF')).toBe('aa:bb:cc:dd:ee:ff');
});

it('normalizeClientMac: dash form converted', () => {
  expect(normalizeClientMac('aa-bb-cc-dd-ee-ff')).toBe('aa:bb:cc:dd:ee:ff');
});

it('normalizeClientMac: SSID suffix stripped', () => {
  expect(normalizeClientMac('aa:bb:cc:dd:ee:ff:SAMPLENET')).toBe('aa:bb:cc:dd:ee:ff');
});

it('normalizeClientMac: garbage/null rejected', () => {
  expect(normalizeClientMac('hello')).toBeNull();
  expect(normalizeClientMac(null)).toBeNull();
  expect(normalizeClientMac(undefined)).toBeNull();
  expect(normalizeClientMac('aa:bb:cc:dd:ee')).toBeNull();
});

it('normalizeClientMac: Cisco dot notation regrouped to colon pairs', () => {
  expect(normalizeClientMac('0212.3456.789a')).toBe('02:12:34:56:78:9a');
  expect(normalizeClientMac('0212.3456.789A:SampleNET')).toBe('02:12:34:56:78:9a');
});

it('normalizeClientMac: bare 12-hex regrouped when bounded', () => {
  expect(normalizeClientMac('aabbccddeeff')).toBe('aa:bb:cc:dd:ee:ff');
  expect(normalizeClientMac('aabbccddeeff:SSID')).toBe('aa:bb:cc:dd:ee:ff');
});

it('normalizeClientMac: unbounded hex runs are not MACs', () => {
  expect(normalizeClientMac('aabbccddeeff01')).toBeNull(); // 14-hex run
  expect(normalizeClientMac('aabbccddeeffx')).toBeNull();  // hex-adjacent letter
  expect(normalizeClientMac('0011.2233')).toBeNull();      // dot notation needs three groups
});

// 5-15, 19: enrichAuthRows
it('documented host wins over live host and cert', async () => {
  ALL();
  const [row] = await enrichAuthRows([
    { username: 'someone', calledStationId: '10.99.0.1', callingStationId: 'AA:BB:CC:DD:EE:01' },
  ]);
  expect(row.clientName).toBe('kiris-laptop');
  expect(row.clientKind).toBe('documented-host');
  expect(row.clientDetail).toBe('Work laptop · Site: Office · work');
  expect(row.nasName).toBe('Lobby-AP');
  expect(row.site).toBe('Office');
});

it('documented host without friendlyName falls back to first dnsName', async () => {
  routeOver({ 'FROM documented_hosts': [{ ...DOC, friendlyName: null }] });
  const [row] = await enrichAuthRows([{ callingStationId: 'aa:bb:cc:dd:ee:01' }]);
  expect(row.clientName).toBe('laptop.lan');
});

it('retired documented host is marked in detail', async () => {
  routeOver({ 'FROM documented_hosts': [{ ...DOC, isActive: false }] });
  const [row] = await enrichAuthRows([{ callingStationId: 'aa:bb:cc:dd:ee:01' }]);
  expect(row.clientDetail).toContain('retired');
});

it('live host used when no documented match', async () => {
  ALL();
  const [row] = await enrichAuthRows([{ callingStationId: 'aa:bb:cc:dd:ee:02' }]);
  expect(row.clientName).toBe('pixel-9');
  expect(row.clientKind).toBe('live-host');
  expect(row.clientDetail).toBe('via wlan on AP-Lobby · Site: Home');
  expect(row.source).toBe('wlan');
  expect(row.deviceName).toBe('AP-Lobby');
});

it('live host without hostname falls through to cert', async () => {
  routeOver({ 'FROM hosts': [{ ...LIVE, hostname: null }] });
  const [row] = await enrichAuthRows([{ username: 'kiris-laptop', callingStationId: 'aa:bb:cc:dd:ee:02' }]);
  expect(row.clientKind).toBe('cert');
  expect(row.clientName).toBe('kiris-laptop');
  expect(row.clientDetail).toBe('enrolled');
});

it('cert match by name; revoked marked', async () => {
  routeOver({
    'wifi_client_certs': [
      { cn: 'diff-cn', name: 'kiris-laptop', status: 'issued' },
      { cn: 'rev-cn', name: 'revoked-user', status: 'revoked' },
    ],
  });
  const rows = await enrichAuthRows([{ username: 'kiris-laptop' }, { username: 'revoked-user' }]);
  // matched via the cert's `name` column; its `cn` differs
  expect(rows[0].clientKind).toBe('cert');
  expect(rows[0].clientName).toBe('kiris-laptop');
  expect(rows[1].clientKind).toBe('cert');
  expect(rows[1].clientDetail).toBe('enrolled — REVOKED');
});

it('nasName resolves by ip and by name, case-insensitive', async () => {
  ALL();
  const rows = await enrichAuthRows([
    { calledStationId: '10.99.0.1' },
    { calledStationId: 'lobby-ap' },
    { calledStationId: '1.2.3.4' },
  ]);
  expect(rows[0].nasName).toBe('Lobby-AP');
  expect(rows[1].nasName).toBe('Lobby-AP');
  expect(rows[2].nasName).toBeNull();
});

it('all lookups failing degrades to nulls and never throws', async () => {
  const warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => {});
  q.mockRejectedValue(new Error('db down'));
  const rows = await enrichAuthRows([
    { username: 'someone', calledStationId: '10.99.0.1', callingStationId: 'aa:bb:cc:dd:ee:01' },
    { username: 'other', calledStationId: '10.0.0.9' },
  ]);
  expect(rows).toHaveLength(2);
  for (const row of rows) {
    expect(row.clientName).toBeNull();
    expect(row.clientKind).toBeNull();
    expect(row.clientDetail).toBeNull();
    expect(row.site).toBeNull();
    expect(row.source).toBeNull();
    expect(row.deviceName).toBeNull();
    expect(row.nasName).toBeNull();
  }
  expect(warnSpy).toHaveBeenCalled();
  warnSpy.mockRestore();
});

it('partial failure keeps other sources', async () => {
  const warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => {});
  q.mockImplementation(async (sql: string) => {
    if (sql.includes('FROM documented_hosts')) throw new Error('doc hosts down');
    for (const frag of Object.keys(ALL_FIXTURES)) if (sql.includes(frag)) return { rows: ALL_FIXTURES[frag] };
    return { rows: [] };
  });
  const rows = await enrichAuthRows([
    { callingStationId: 'aa:bb:cc:dd:ee:02', calledStationId: '10.99.0.1' },
    { username: 'kiris-laptop' },
  ]);
  // documented lookup failed (warned) but live host + cert + nas still enriched
  expect(rows[0].clientKind).toBe('live-host');
  expect(rows[0].clientName).toBe('pixel-9');
  expect(rows[0].nasName).toBe('Lobby-AP');
  expect(rows[1].clientKind).toBe('cert');
  expect(rows[1].clientName).toBe('kiris-laptop');
  expect(warnSpy).toHaveBeenCalled();
  warnSpy.mockRestore();
});

it('batch: one query per source, shared MAC matched once', async () => {
  ALL();
  const rows = await enrichAuthRows([
    { callingStationId: 'aa:bb:cc:dd:ee:02' },
    { callingStationId: 'aa:bb:cc:dd:ee:02' },
  ]);
  const hostsCalls = q.mock.calls.filter((c) => String(c[0]).includes('FROM hosts'));
  expect(hostsCalls).toHaveLength(1);
  // the shared MAC is passed exactly once (deduplicated + normalized)
  expect(hostsCalls[0][1][0]).toEqual(['aa:bb:cc:dd:ee:02']);
  expect(rows[0].clientName).toBe('pixel-9');
  expect(rows[1].clientName).toBe('pixel-9');
});

it('empty inputs skip queries', async () => {
  ALL();
  const rows = await enrichAuthRows([{ username: '', calledStationId: '', callingStationId: '' }]);
  for (const call of q.mock.calls) {
    const sql = String(call[0]);
    expect(sql).not.toContain('FROM hosts');
    expect(sql).not.toContain('wifi_client_certs');
  }
  expect(rows[0].clientName).toBeNull();
  expect(rows[0].clientKind).toBeNull();
  expect(rows[0].clientDetail).toBeNull();
  expect(rows[0].nasName).toBeNull();
});

// 16: enrichmentSummary
it('enrichmentSummary: exact strings', () => {
  expect(enrichmentSummary(match({ clientName: 'kiris-laptop', clientKind: 'documented-host', site: 'Office' }))).toBe(
    '"kiris-laptop" [documented host, Office]'
  );
  expect(enrichmentSummary(match({ clientName: 'kiris-laptop', clientKind: 'documented-host', site: null }))).toBe(
    '"kiris-laptop" [documented host]'
  );
  expect(
    enrichmentSummary(match({ clientName: 'pixel-9', clientKind: 'live-host', source: 'wlan', deviceName: 'AP-Lobby' }))
  ).toBe('"pixel-9" [discovered host, via wlan on AP-Lobby]');
  expect(enrichmentSummary(match({ clientName: 'kiris-laptop', clientKind: 'cert' }))).toBe(
    '"kiris-laptop" [client cert]'
  );
  expect(enrichmentSummary(match({ clientName: 'kiris-laptop', clientKind: null }))).toBeNull();
});

// 17-18: buildRejectNotification
const DOC_MATCH: AuthMatch = {
  clientName: 'kiris-laptop',
  clientKind: 'documented-host',
  clientDetail: 'Work laptop · Site: Office · work',
  nasName: 'Lobby-AP',
  site: 'Office',
  source: null,
  deviceName: null,
};
const NO_MATCH: AuthMatch = {
  clientName: null,
  clientKind: null,
  clientDetail: null,
  nasName: null,
  site: null,
  source: null,
  deviceName: null,
};

it('buildRejectNotification: local variant', () => {
  const withMatch = buildRejectNotification({
    username: 'kiris-laptop',
    calledStationId: '10.99.0.1',
    callingStationId: 'aa:bb:cc:dd:ee:01',
    authdateText: '2026-12-15T10:00:00.000Z',
    enrichment: DOC_MATCH,
  });
  expect(withMatch.title).toBe('Failed RADIUS login: kiris-laptop');
  expect(withMatch.message).toBe(
    'EAP-TLS authentication was REJECTED from NAS 10.99.0.1 "Lobby-AP" (client aa:bb:cc:dd:ee:01 → "kiris-laptop" [documented host, Office]) at 2026-12-15T10:00:00.000Z. Repeated rejects for the same user are deduplicated.'
  );

  const noMatch = buildRejectNotification({
    username: 'kiris-laptop',
    calledStationId: '10.99.0.1',
    callingStationId: 'aa:bb:cc:dd:ee:01',
    authdateText: '2026-12-15T10:00:00.000Z',
    enrichment: NO_MATCH,
  });
  // no → clause, no NAS name
  expect(noMatch.message).toBe(
    'EAP-TLS authentication was REJECTED from NAS 10.99.0.1 (client aa:bb:cc:dd:ee:01) at 2026-12-15T10:00:00.000Z. Repeated rejects for the same user are deduplicated.'
  );
  expect(noMatch.message).not.toContain('→');
});

it('buildRejectNotification: slave variant', () => {
  const n = buildRejectNotification({
    username: 'kiris-laptop',
    calledStationId: '10.99.0.1',
    callingStationId: 'aa:bb:cc:dd:ee:01',
    authdateText: '2026-12-15T10:00:00.000Z',
    enrichment: DOC_MATCH,
    slaveName: 'slave-1',
  });
  expect(n.title).toBe('Failed RADIUS login on slave "slave-1": kiris-laptop');
  expect(n.message).toContain(' on failover slave "slave-1".');
});

// 19: empty input
it('enrichAuthRows: empty array', async () => {
  const rows = await enrichAuthRows([]);
  expect(rows).toEqual([]);
});

// --- NAS BSSIDs (multi-radio) resolution -------------------------------------
// APs that report Called-Station-Id as BSSID:SSID (or a bare BSSID) instead of
// their address — prod shape: "02-12-34-56-78-9A:SampleNET". Both sides run
// through normalizeClientMac, so separator/case differences never matter.
// Multi-band APs (tri-band: one BSSID per band for the same SSID) list every
// radio on the NAS client — each entry joins.

const NAS_BSSID_A = { name: 'AP_Wohnzimmer', ip: '10.99.1.2', bssids: '["02-12-34-56-78-9A"]' };
const NAS_BSSID_B = { name: 'AP_Alex', ip: '10.99.2.1', bssids: '["02:98:76:54:32:1a"]' };
// Tri-band AP: one BSSID per band, stored in mixed report styles.
const NAS_TRIBAND = {
  name: 'AP_TriBand',
  ip: '10.99.3.1',
  bssids: '["02-12-34-56-78-9A","02-12-34-56-78-9B","0212.3456.789C"]',
};

it('parseNasBssids: accepts arrays of MAC-like forms, trims, stores as entered', () => {
  expect(parseNasBssids(['02-12-34-56-78-9A'])).toEqual(['02-12-34-56-78-9A']);
  expect(parseNasBssids(['  02:12:34:56:78:9a  ', '0212.3456.789b'])).toEqual(['02:12:34:56:78:9a', '0212.3456.789b']);
  expect(parseNasBssids(['02123456789A'])).toEqual(['02123456789A']);
});

it('parseNasBssids: null/undefined/[]/blank entries clear to null', () => {
  expect(parseNasBssids(null)).toBeNull();
  expect(parseNasBssids(undefined)).toBeNull();
  expect(parseNasBssids([])).toBeNull();
  expect(parseNasBssids(['', '   '])).toBeNull(); // split artifacts only
});

it('parseNasBssids: skips empty tokens, dedupes normalized-equal entries (first spelling wins)', () => {
  expect(parseNasBssids(['', '02-12-34-56-78-9A', '  ', '02123456789a', '02:12:34:56:78:9a'])).toEqual(['02-12-34-56-78-9A']);
  // duplicates do not count against the cap
  expect(parseNasBssids(Array(20).fill('02-12-34-56-78-9A'))).toEqual(['02-12-34-56-78-9A']);
});

it('parseNasBssids: rejects non-arrays, malformed and non-string entries', () => {
  expect(() => parseNasBssids('02-12-34-56-78-9A')).toThrow(/bssids/i); // string, not array
  expect(() => parseNasBssids(42)).toThrow(/bssids/i);
  expect(() => parseNasBssids(['10.99.1.2'])).toThrow(/bssids/i); // IP
  expect(() => parseNasBssids(['00-11-22-33-44'])).toThrow(/bssids/i); // five pairs only
  expect(() => parseNasBssids(['aabbccddeeff01'])).toThrow(/bssids/i); // 14-hex run
  expect(() => parseNasBssids(['hello'])).toThrow(/bssids/i);
  expect(() => parseNasBssids([42])).toThrow(/bssids/i); // non-string entry
});

it('parseNasBssids: error message lists every accepted shape', () => {
  expect(() => parseNasBssids(['hello'])).toThrow(/0011\.2233\.4455/);
  expect(() => parseNasBssids(['hello'])).toThrow(/001122334455/);
});

it('parseNasBssids: caps at 16 entries', () => {
  const sixteen = Array.from({ length: 16 }, (_, i) => `02-00-00-00-00-${(i + 1).toString(16).padStart(2, '0')}`);
  expect(parseNasBssids(sixteen)).toHaveLength(16);
  expect(() => parseNasBssids([...sixteen, '02-00-00-00-00-ff'])).toThrow(/at most 16/);
});

it('parseStoredBssids: parses JSON arrays, degrades bad values to []', () => {
  expect(parseStoredBssids('["aa:bb:cc:dd:ee:01"]')).toEqual(['aa:bb:cc:dd:ee:01']);
  expect(parseStoredBssids(null)).toEqual([]);
  expect(parseStoredBssids('not json')).toEqual([]);
  expect(parseStoredBssids('{"a":1}')).toEqual([]);
  expect(parseStoredBssids('["aa:bb:cc:dd:ee:01", 42, null]')).toEqual(['aa:bb:cc:dd:ee:01']); // non-strings dropped
});

it('nasName resolves by BSSID:SSID and bare BSSID, separator/case-insensitive', async () => {
  routeOver({ 'radius_nas_clients': [NAS_BSSID_A, NAS_BSSID_B] });
  const rows = await enrichAuthRows([
    { calledStationId: '02-12-34-56-78-9A:SampleNET' }, // prod shape: dash BSSID + SSID
    { calledStationId: '02:98:76:54:32:1A:SampleNET' }, // colon BSSID + SSID
    { calledStationId: '02-12-34-56-78-9a' }, // bare BSSID, lower case
    { calledStationId: '10.99.1.2' }, // ip matching still wins for address-shaped ids
    { calledStationId: 'FF:FF:FF:FF:FF:FF:Other' }, // unknown BSSID
  ]);
  expect(rows[0].nasName).toBe('AP_Wohnzimmer');
  expect(rows[1].nasName).toBe('AP_Alex');
  expect(rows[2].nasName).toBe('AP_Wohnzimmer');
  expect(rows[3].nasName).toBe('AP_Wohnzimmer');
  expect(rows[4].nasName).toBeNull();
});

it('nasName resolves cross-style: dot-notation and bare-hex ids vs dash/colon configured bssid', async () => {
  routeOver({ 'radius_nas_clients': [NAS_BSSID_A, NAS_BSSID_B] });
  const rows = await enrichAuthRows([
    { calledStationId: '0212.3456.789A:SampleNET' }, // dot notation -> dash-configured
    { calledStationId: '02123456789a' },             // bare hex, lower case -> dash-configured
    { calledStationId: '0298.7654.321a:SampleNET' }, // dot notation -> colon-configured
  ]);
  expect(rows[0].nasName).toBe('AP_Wohnzimmer');
  expect(rows[1].nasName).toBe('AP_Wohnzimmer');
  expect(rows[2].nasName).toBe('AP_Alex');
});

it('nasName: every radio band of a tri-band AP resolves (multi-BSSID)', async () => {
  routeOver({ 'radius_nas_clients': [NAS_TRIBAND] });
  const rows = await enrichAuthRows([
    { calledStationId: '02-12-34-56-78-9A:SampleNET' }, // band 1, stored style
    { calledStationId: '02-12-34-56-78-9B:SampleNET' }, // band 2
    { calledStationId: '0212.3456.789c:SampleNET' },    // band 3, dot style + lower case
    { calledStationId: 'FF:FF:FF:FF:FF:FF:Other' },     // not this AP
  ]);
  expect(rows.map((r) => r.nasName)).toEqual(['AP_TriBand', 'AP_TriBand', 'AP_TriBand', null]);
});

it('nasName: corrupt or missing stored bssids degrade to no match, never throw', async () => {
  routeOver({
    'radius_nas_clients': [
      { name: 'AP_Bad', ip: '10.99.4.1', bssids: 'not json' },
      { name: 'AP_NoCol', ip: '10.99.5.1' }, // bssids key absent entirely
    ],
  });
  const rows = await enrichAuthRows([
    { calledStationId: '02-12-34-56-78-9A:SampleNET' },
    { calledStationId: '10.99.5.1' }, // ip matching still works on the bssids-less row
  ]);
  expect(rows[0].nasName).toBeNull();
  expect(rows[1].nasName).toBe('AP_NoCol');
});

it('nasName: nameless NAS rows are skipped; bssid-less rows keep ip/name matching', async () => {
  routeOver({
    'radius_nas_clients': [
      { name: null, ip: '10.99.1.9', bssids: '["00-11-22-33-44-55"]' },
      { name: 'Lobby-AP', ip: '10.99.0.1', bssids: null },
    ],
  });
  const rows = await enrichAuthRows([
    { calledStationId: '00:11:22:33:44:55:WiFi' }, // bssids set but name null -> nothing to show
    { calledStationId: '10.99.0.1' }, // ip match on a bssid-less row
  ]);
  expect(rows[0].nasName).toBeNull();
  expect(rows[1].nasName).toBe('Lobby-AP');
});

// 20-22: buildRejectBurstNotification — the AGGREGATED "same client keeps
// failing" alert (radiusRejectBurstThreshold/WindowMinutes settings). Text
// contract: title names the client, message carries count + window + first/
// last reject + NAS, and states the resolve condition.
const BURST_BASE = {
  rejects: 7,
  windowMinutes: 60,
  firstRejectAt: '2026-12-17T08:00:00.000Z',
  lastRejectAt: '2026-12-17T09:30:00.000Z',
  calledStationId: '10.99.0.1',
  callingStationId: 'aa:bb:cc:dd:ee:01',
  username: 'kiris-laptop',
};

it('buildRejectBurstNotification: enriched client (MAC-keyed burst)', () => {
  const n = buildRejectBurstNotification({ ...BURST_BASE, clientKey: 'mac:aa:bb:cc:dd:ee:01', enrichment: DOC_MATCH });
  expect(n.title).toBe('Repeated RADIUS login failures: kiris-laptop');
  expect(n.message).toBe(
    'Client aa:bb:cc:dd:ee:01 → "kiris-laptop" [documented host, Office] was REJECTED 7 times in the last 60 minutes ' +
      '(first 2026-12-17T08:00:00.000Z, last 2026-12-17T09:30:00.000Z) from NAS 10.99.0.1 "Lobby-AP". ' +
      'Resolves when the client authenticates successfully or the burst falls out of the window.'
  );
});

it('buildRejectBurstNotification: unknown client (no inventory match, no NAS)', () => {
  const n = buildRejectBurstNotification({
    ...BURST_BASE,
    clientKey: 'mac:aa:bb:cc:dd:ee:01',
    calledStationId: null,
    enrichment: NO_MATCH,
  });
  expect(n.title).toBe('Repeated RADIUS login failures: aa:bb:cc:dd:ee:01');
  expect(n.message).toBe(
    'Client aa:bb:cc:dd:ee:01 was REJECTED 7 times in the last 60 minutes ' +
      '(first 2026-12-17T08:00:00.000Z, last 2026-12-17T09:30:00.000Z). ' +
      'Resolves when the client authenticates successfully or the burst falls out of the window.'
  );
  expect(n.message).not.toContain('→');
  expect(n.message).not.toContain('from NAS');
});

it('buildRejectBurstNotification: username-keyed burst (no MAC on the rows)', () => {
  const n = buildRejectBurstNotification({
    ...BURST_BASE,
    clientKey: 'user:balthasar',
    calledStationId: null,
    callingStationId: null,
    username: 'balthasar',
    enrichment: NO_MATCH,
  });
  expect(n.title).toBe('Repeated RADIUS login failures: balthasar');
  expect(n.message).toContain('Client balthasar was REJECTED 7 times in the last 60 minutes');
  expect(n.message).not.toContain('from NAS');
});