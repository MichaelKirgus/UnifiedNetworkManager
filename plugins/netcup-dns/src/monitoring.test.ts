/**
 * Pure-logic tests for the netcup-dns monitoring layer: row building, the
 * TTL cache, the zone-serial change token, the last-good-snapshot fallback
 * and the health verdict. The API client is faked — no HTTP here.
 */

import {
  buildZoneRow,
  buildRecordRows,
  buildCanonicalDnsRows,
  buildRecordsByTypeRows,
  collectDnsSnapshot,
  healthVerdict,
  type CacheEntry,
  type DnsApiClient,
  type RecordData,
  type ZoneData,
  type ZoneRow,
  type RecordRowOut,
} from './monitoring';

// --- fakes -------------------------------------------------------------------

function makeZone(serial: string, name = 'example.org'): ZoneData {
  return { name, ttl: '3600', serial, refresh: '7200', retry: '3600', expire: '1209600', dnssecstatus: false };
}

function makeRecord(id: string, hostname = 'example.org'): RecordData {
  return { id, hostname, type: 'A', priority: '', destination: '93.184.216.34', deleterecord: false, state: 'active' };
}

interface FakeClientOpts {
  serial?: string;
  zones?: Record<string, ZoneData>;
  records?: Record<string, RecordData[]>;
  failDomain?: Record<string, { kind: 'auth' | 'notfound' | 'transient'; message?: string }>;
  failLogin?: { kind: 'auth' | 'transient'; message?: string };
}

function makeFakeClient(opts: FakeClientOpts = {}): DnsApiClient & {
  calls: { login: number; logout: number; infoDnsZone: string[]; infoDnsRecords: string[] };
} {
  const calls = { login: 0, logout: 0, infoDnsZone: [] as string[], infoDnsRecords: [] as string[] };
  const err = (kind: 'auth' | 'notfound' | 'transient', message = 'fake failure') =>
    Object.assign(new Error(message), { kind, statuscode: kind === 'notfound' ? 5028 : undefined });

  return {
    calls,
    async login() {
      calls.login += 1;
      if (opts.failLogin) throw err(opts.failLogin.kind, opts.failLogin.message);
      return 'sid-1';
    },
    async logout() { calls.logout += 1; },
    async infoDnsZone(_sid: string, domain: string) {
      calls.infoDnsZone.push(domain);
      const fail = opts.failDomain?.[domain];
      if (fail) throw err(fail.kind, fail.message);
      if (opts.zones?.[domain]) return opts.zones[domain];
      return makeZone(opts.serial ?? '1', domain);
    },
    async infoDnsRecords(_sid: string, domain: string) {
      calls.infoDnsRecords.push(domain);
      const fail = opts.failDomain?.[domain];
      if (fail) throw err(fail.kind, fail.message);
      return opts.records?.[domain] ?? [makeRecord('1', domain)];
    },
  };
}

function makeCache(): Map<string, CacheEntry> {
  return new Map();
}

// --- row builders ---------------------------------------------------------------

describe('buildZoneRow', () => {
  it('maps zone fields onto the metric row shape', () => {
    const row = buildZoneRow('example.org', makeZone('2026122801'));
    expect(row).toEqual({
      domain: 'example.org',
      serial: '2026122801',
      ttl: '3600',
      refresh: '7200',
      retry: '3600',
      expire: '1209600',
      dnssec: false,
    });
  });
});

describe('buildRecordRows', () => {
  it('maps record fields and drops write-path-only fields', () => {
    const rows = buildRecordRows('example.org', [
      { id: '1', hostname: 'example.org', type: 'A', priority: '', destination: '93.184.216.34', deleterecord: false, state: 'active' },
      { id: '2', hostname: 'mail.example.org', type: 'MX', priority: '10', destination: 'mail.example.org', deleterecord: false, state: 'active' },
    ]);
    expect(rows).toEqual([
      { domain: 'example.org', id: '1', hostname: 'example.org', type: 'A', priority: '', destination: '93.184.216.34', state: 'active' },
      { domain: 'example.org', id: '2', hostname: 'mail.example.org', type: 'MX', priority: '10', destination: 'mail.example.org', state: 'active' },
    ]);
    expect((rows[0] as unknown as Record<string, unknown>)['deleterecord']).toBeUndefined();
  });
});

describe('buildCanonicalDnsRows', () => {
  // The canonical keys feed the core telemetry ingest (device_dns_zones /
  // device_dns_records — the DNS page Zones tab). The ingest owns domain
  // normalization (lowercase, trailing dot stripped); the plugin passes the
  // vendor values through and coerces the wire-format STRINGS the core ingest
  // cannot read (ttl/refresh/retry/expire/priority arrive as '3600', '' etc.).
  it('coerces numeric strings and maps the dnssec boolean to text', () => {
    const zones: ZoneRow[] = [
      { domain: 'example.org', serial: '2026122801', ttl: '3600', refresh: '7200', retry: '3600', expire: '1209600', dnssec: true },
    ];
    const records: RecordRowOut[] = [
      { domain: 'example.org', id: '1', hostname: 'www', type: 'A', priority: '', destination: '93.184.216.34', state: 'active' },
      { domain: 'example.org', id: '2', hostname: '@', type: 'MX', priority: '10', destination: 'mail.example.org', state: '' },
    ];
    const out = buildCanonicalDnsRows(zones, records);
    expect(out.dnsZones).toEqual([
      { domain: 'example.org', serial: '2026122801', ttl: 3600, refresh: 7200, retry: 3600, expire: 1209600, dnssec: 'signed' },
    ]);
    expect(out.dnsRecords).toEqual([
      { domain: 'example.org', hostname: 'www', type: 'A', priority: null, destination: '93.184.216.34', ttl: null, state: 'active', vendorRecordId: '1' },
      { domain: 'example.org', hostname: '@', type: 'MX', priority: 10, destination: 'mail.example.org', ttl: null, state: null, vendorRecordId: '2' },
    ]);
  });

  it('non-numeric / empty values become null; dnssec false → unsigned', () => {
    const zones: ZoneRow[] = [
      { domain: 'x.de', serial: '', ttl: '', refresh: 'abc', retry: '0', expire: '60', dnssec: false },
    ];
    const out = buildCanonicalDnsRows(zones, []);
    expect(out.dnsZones[0]).toEqual({
      domain: 'x.de',
      serial: null,
      ttl: null,
      refresh: null,
      retry: 0,
      expire: 60,
      dnssec: 'unsigned',
    });
    expect(out.dnsRecords).toEqual([]);
  });
});

// --- collectDnsSnapshot ------------------------------------------------------------

describe('collectDnsSnapshot — cache', () => {
  it('serves a fresh cache hit with ZERO client calls', async () => {
    const cache = makeCache();
    const client = makeFakeClient();
    const key = 'dev-1';
    const now = 1_000_000;

    const first = await collectDnsSnapshot({ client, domains: ['example.org'], cacheKey: key, cache, intervalSec: 900, nowMs: now });
    expect(first.cached).toBe(false);
    expect(client.calls.login).toBe(1);

    const second = await collectDnsSnapshot({ client, domains: ['example.org'], cacheKey: key, cache, intervalSec: 900, nowMs: now + 60_000 });
    expect(second.cached).toBe(true);
    expect(second.stale).toBe(false);
    // Still exactly one login — the second poll hit the cache.
    expect(client.calls.login).toBe(1);
    expect(second.zones).toEqual(first.zones);
  });

  it('re-polls once the interval expires', async () => {
    const cache = makeCache();
    const client = makeFakeClient();
    const key = 'dev-1';
    const now = 1_000_000;
    await collectDnsSnapshot({ client, domains: ['example.org'], cacheKey: key, cache, intervalSec: 900, nowMs: now });
    await collectDnsSnapshot({ client, domains: ['example.org'], cacheKey: key, cache, intervalSec: 900, nowMs: now + 901_000 });
    expect(client.calls.login).toBe(2);
  });
});

describe('collectDnsSnapshot — serial change token', () => {
  it('skips infoDnsRecords when the zone serial is unchanged', async () => {
    const cache = makeCache();
    const client = makeFakeClient({ serial: '42' });
    const key = 'dev-1';
    const now = 1_000_000;

    await collectDnsSnapshot({ client, domains: ['example.org'], cacheKey: key, cache, intervalSec: 900, nowMs: now });
    expect(client.calls.infoDnsRecords).toEqual(['example.org']);

    // Second poll (cache expired, serial unchanged) → zone re-read, records NOT re-read.
    await collectDnsSnapshot({ client, domains: ['example.org'], cacheKey: key, cache, intervalSec: 900, nowMs: now + 901_000 });
    expect(client.calls.infoDnsZone).toEqual(['example.org', 'example.org']);
    expect(client.calls.infoDnsRecords).toEqual(['example.org']); // still only the first poll's call
  });

  it('re-fetches records when the serial moved', async () => {
    const cache = makeCache();
    let serial = '42';
    // A client whose zone serial is mutable, so the second poll sees a moved serial.
    const client: DnsApiClient & { calls: { infoDnsZone: string[]; infoDnsRecords: string[] } } = {
      calls: { infoDnsZone: [], infoDnsRecords: [] },
      async login() { return 'sid-1'; },
      async logout() {},
      async infoDnsZone(_sid, domain) {
        this.calls.infoDnsZone.push(domain);
        return makeZone(serial, domain);
      },
      async infoDnsRecords(_sid, domain) {
        this.calls.infoDnsRecords.push(domain);
        return [makeRecord('1', domain)];
      },
    };

    const key = 'dev-1';
    await collectDnsSnapshot({ client, domains: ['example.org'], cacheKey: key, cache, intervalSec: 900, nowMs: 1_000_000 });
    expect(client.calls.infoDnsRecords).toEqual(['example.org']);

    serial = '43';
    const res = await collectDnsSnapshot({ client, domains: ['example.org'], cacheKey: key, cache, intervalSec: 900, nowMs: 1_901_000 });
    expect(client.calls.infoDnsRecords).toEqual(['example.org', 'example.org']); // re-fetched after the serial moved
    expect(res.zones[0].serial).toBe('43');
  });
});

describe('collectDnsSnapshot — failure policy', () => {
  it('serves the last-good snapshot on transient failure (stale flag, health stays servable)', async () => {
    const cache = makeCache();
    const client = makeFakeClient();
    const key = 'dev-1';
    const now = 1_000_000;
    const first = await collectDnsSnapshot({ client, domains: ['example.org'], cacheKey: key, cache, intervalSec: 900, nowMs: now });

    const failing = makeFakeClient({ failLogin: { kind: 'transient', message: 'network down' } });
    const res = await collectDnsSnapshot({ client: failing, domains: ['example.org'], cacheKey: key, cache, intervalSec: 900, nowMs: now + 901_000 });
    expect(res.stale).toBe(true);
    expect(res.zones).toEqual(first.zones);
    expect(res.records).toEqual(first.records);
  });

  it('throws on transient failure when there is NO snapshot to serve', async () => {
    const cache = makeCache();
    const client = makeFakeClient({ failLogin: { kind: 'transient', message: 'network down' } });
    await expect(
      collectDnsSnapshot({ client, domains: ['example.org'], cacheKey: 'dev-1', cache, intervalSec: 900, nowMs: 1_000_000 }),
    ).rejects.toThrow(/network down/);
  });

  it('throws on auth failure even when a snapshot exists (credentials need attention)', async () => {
    const cache = makeCache();
    const client = makeFakeClient();
    await collectDnsSnapshot({ client, domains: ['example.org'], cacheKey: 'dev-1', cache, intervalSec: 900, nowMs: 1_000_000 });

    const failing = makeFakeClient({ failLogin: { kind: 'auth', message: 'Authentication failed' } });
    await expect(
      collectDnsSnapshot({ client: failing, domains: ['example.org'], cacheKey: 'dev-1', cache, intervalSec: 900, nowMs: 1_901_000 }),
    ).rejects.toThrow(/Authentication failed/);
  });

  it('skips a 5028 (notfound) domain but keeps ingesting the others', async () => {
    const cache = makeCache();
    const client = makeFakeClient({
      failDomain: { 'gone.example.org': { kind: 'notfound', message: 'Domain not found' } },
    });
    const res = await collectDnsSnapshot({
      client,
      domains: ['example.org', 'gone.example.org'],
      cacheKey: 'dev-1',
      cache,
      intervalSec: 900,
      nowMs: 1_000_000,
    });
    expect(res.zones.map((z) => z.domain)).toEqual(['example.org']);
    expect(res.skippedDomains).toEqual(['gone.example.org']);
    expect(client.calls.infoDnsRecords).toEqual(['example.org']);
  });

  it('always logs out, even when a domain read fails mid-poll', async () => {
    const cache = makeCache();
    const client = makeFakeClient({ failDomain: { 'bad.example.org': { kind: 'transient', message: 'boom' } } });
    await expect(
      collectDnsSnapshot({ client, domains: ['example.org', 'bad.example.org'], cacheKey: 'dev-1', cache, intervalSec: 900, nowMs: 1_000_000 }),
    ).rejects.toThrow(/boom/);
    expect(client.calls.logout).toBe(1);
  });
});

// --- health verdict ---------------------------------------------------------------

describe('healthVerdict', () => {
  it('auth failure → critical', () => {
    expect(healthVerdict({ authFailed: true, hasSnapshot: true, snapshotAgeMs: 0 })).toBe('critical');
  });
  it('no snapshot → critical', () => {
    expect(healthVerdict({ authFailed: false, hasSnapshot: false })).toBe('critical');
  });
  it('snapshot older than 24 h → warning', () => {
    expect(healthVerdict({ authFailed: false, hasSnapshot: true, snapshotAgeMs: 25 * 3600 * 1000 })).toBe('warning');
  });
  it('fresh or reasonably stale snapshot → ok', () => {
    expect(healthVerdict({ authFailed: false, hasSnapshot: true, snapshotAgeMs: 0 })).toBe('ok');
    expect(healthVerdict({ authFailed: false, hasSnapshot: true, snapshotAgeMs: 3600 * 1000 })).toBe('ok');
  });
});

// --- records-by-type rollup (device Metrics column) ---------------------------------

describe('buildRecordsByTypeRows', () => {
  const rec = (type: string): RecordRowOut => ({
    domain: 'example.org',
    id: '1',
    hostname: '@',
    type,
    priority: '0',
    destination: 'x',
    state: 'active',
  });

  it('counts rows per type, sorted by count desc then type asc', () => {
    const rows = buildRecordsByTypeRows([
      rec('A'), rec('A'), rec('MX'), rec('MX'), rec('AAAA'), rec('TXT'),
    ]);
    expect(rows).toEqual([
      { type: 'A', count: 2 },
      { type: 'MX', count: 2 },
      { type: 'AAAA', count: 1 },
      { type: 'TXT', count: 1 },
    ]);
  });

  it('normalizes case so a/A count together', () => {
    expect(buildRecordsByTypeRows([rec('a'), rec('A')])).toEqual([{ type: 'A', count: 2 }]);
  });

  it('empty input → empty rollup', () => {
    expect(buildRecordsByTypeRows([])).toEqual([]);
  });

  it('blank/missing type lands in the "?" bucket', () => {
    expect(buildRecordsByTypeRows([rec(''), rec('  '), rec(undefined as unknown as string)])).toEqual([
      { type: '?', count: 3 },
    ]);
  });
});
