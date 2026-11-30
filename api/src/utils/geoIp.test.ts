/**
 * Unit tests for the GeoIP lookup engine (geoIp.ts) — the parsers and range
 * index are pure, so they're tested directly; the load path is exercised with
 * mocked `../db` + `../fileRepo` streaming small fixture files through the REAL
 * container sniffing / extraction / layout detection. Fixtures are built in a
 * temp dir per test (plain CSV, gzip-single, tar.gz bundle).
 */

import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { create as tarCreate } from 'tar';

// ── Mocks (must precede the import under test) ───────────────────────────────

let fixtureForFileId: Record<string, string> = {};
const poolQueryMock = jest.fn(async (_sql: string) => ({
  rows: [
    { key: 'geoipEnabled', value: 'true' },
    { key: 'geoipActiveFileId', value: Object.keys(fixtureForFileId)[0] ?? '' },
  ],
}));

jest.mock('../db', () => ({ pool: { query: (sql: string) => poolQueryMock(sql) } }));
jest.mock('../fileRepo', () => ({
  openRepoFile: (fileId: string) => {
    const p = fixtureForFileId[fileId];
    if (!p) return Promise.resolve(null);
    return Promise.resolve({ stream: fs.createReadStream(p), entry: { sha256: 'test-sha' } });
  },
}));

import {
  buildRangeDb,
  detectCsvLayout,
  gunzipIsTar,
  lookupGeoIp,
  parseCidrCell,
  resetGeoIpCache,
  splitCsvLine,
} from './geoIp';

// ── Fixture helpers ──────────────────────────────────────────────────────────

let tmpDir: string;
beforeAll(async () => {
  tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'unm-geoip-test-'));
});
afterAll(async () => {
  await fsp.rm(tmpDir, { recursive: true, force: true });
});

let fixtureSeq = 0;
async function writeFixture(name: string, content: Buffer | string): Promise<string> {
  const p = path.join(tmpDir, `fixture-${++fixtureSeq}-${name}`);
  await fsp.writeFile(p, content);
  return p;
}

/** Registers fixture bytes as the active file for the next lookup. */
async function activate(name: string, content: Buffer | string): Promise<void> {
  const p = await writeFixture(name, content);
  fixtureForFileId = { [`fid-${++fixtureSeq}`]: p };
  resetGeoIpCache();
}

// ── splitCsvLine (RFC 4180) ──────────────────────────────────────────────────

describe('splitCsvLine', () => {
  it('splits plain unquoted cells and trims whitespace', () => {
    expect(splitCsvLine('a, b ,c')).toEqual(['a', 'b', 'c']);
  });

  it('keeps a comma inside double quotes as one cell', () => {
    expect(splitCsvLine('1.0.0.0/24,US,"Cloudflare, Inc."')).toEqual(['1.0.0.0/24', 'US', 'Cloudflare, Inc.']);
  });

  it('unescapes doubled quotes inside quoted fields', () => {
    expect(splitCsvLine('"say ""hi""",x')).toEqual(['say "hi"', 'x']);
  });

  it('handles empty cells and a lone field', () => {
    expect(splitCsvLine(',,')).toEqual(['', '', '']);
    expect(splitCsvLine('only')).toEqual(['only']);
  });
});

// ── parseCidrCell (delegates to @unm/plugin-sdk) ─────────────────────────────

describe('parseCidrCell', () => {
  it('parses an IPv4 CIDR into its inclusive numeric range', () => {
    expect(parseCidrCell('1.0.0.0/24')).toEqual({ family: 'v4', start: 16777216, end: 16777471 });
  });

  it('normalizes host bits set in the network part', () => {
    expect(parseCidrCell('10.1.2.3/8')).toEqual({ family: 'v4', start: 167772160, end: 184549375 });
  });

  it('handles /0 and /32', () => {
    expect(parseCidrCell('0.0.0.0/0')).toEqual({ family: 'v4', start: 0, end: 2 ** 32 - 1 });
    expect(parseCidrCell('8.8.8.8/32')!.start).toBe(134744072);
  });

  it('parses an IPv6 CIDR into a BigInt range', () => {
    const r = parseCidrCell('2001:db8::/32');
    expect(r?.family).toBe('v6');
    expect((r as any).start).toBe(0x20010db8_00000000_00000000_00000000n);
    expect((r as any).end).toBe(0x20010db8_ffffffff_ffffffff_ffffffffn);
  });

  it('returns null for malformed input and bare addresses (no /)', () => {
    expect(parseCidrCell('not-an-ip')).toBeNull();
    expect(parseCidrCell('1.2.3.4')).toBeNull();
    expect(parseCidrCell('1.0.0.0/99')).toBeNull();
  });
});

// ── detectCsvLayout (header + sample row) ────────────────────────────────────

describe('detectCsvLayout', () => {
  it('detects ipinfo lite.csv (CIDR feed with ASN columns)', () => {
    const l = detectCsvLayout(
      ['network', 'country', 'country_code', 'region', 'city', 'asn', 'as_name'],
      ['1.0.0.0/24', 'United States', 'US', 'California', 'San Francisco', 'AS15169', 'Google LLC'],
    );
    expect(l).toEqual({ kind: 'cidr-direct', netCol: 0, codeCol: 2, nameCol: 1, cityCol: 4, asnCol: 5, asnNameCol: 6 });
  });

  it('detects MaxMind GeoLite2-Country Blocks (geoname id columns win over bare network)', () => {
    const l = detectCsvLayout(
      ['network', 'registered_country_geoname_id', 'represented_country_geoname_id'],
      ['1.0.0.0/8', '6252001', ''],
    );
    expect(l).toEqual({ kind: 'maxmind-blocks', netCol: 0, regCol: 1, repCol: 2 });
  });

  it('detects IP2Location LITE (FromIP/ToIP) before generic CIDR handling', () => {
    const l = detectCsvLayout(
      ['FromIP', 'ToIP', 'Country', 'State/Province', 'City', 'ISP'],
      ['16777216', '16778239', 'US', 'CA', 'San Francisco', 'Google'],
    );
    expect(l).toEqual({ kind: 'lite-range', fromCol: 0, toCol: 1, codeCol: 2, cityCol: 4 });
  });

  it('detects dp-ip single-IP rows and disambiguates code vs name by sample value', () => {
    const l = detectCsvLayout(
      ['ip', 'country_code', 'country_name'],
      ['1.0.0.1', 'US', 'United States'],
    );
    expect(l).toEqual({ kind: 'single-ip', ipCol: 0, codeCol: 1, nameCol: 2, cityCol: null });
  });

  it('prefer="cidr" forces the CIDR layout even on MaxMind Blocks headers (user override wins)', () => {
    const l = detectCsvLayout(
      ['network', 'registered_country_geoname_id', 'represented_country_geoname_id'],
      ['1.0.0.0/8', '6252001', ''],
      'cidr',
    );
    expect(l).toEqual({ kind: 'cidr-direct', netCol: 0, codeCol: -1, nameCol: -1, cityCol: -1, asnCol: -1, asnNameCol: -1 });
  });

  it('prefer="maxmind-blocks" degrades to auto-detection when geoname columns are absent', () => {
    const l = detectCsvLayout(
      ['network', 'country', 'country_code'],
      ['1.0.0.0/24', 'United States', 'US'],
      'maxmind-blocks',
    );
    expect(l.kind).toBe('cidr-direct');
  });

  it('prefer="dpip" hard-forces single-IP rows even on CIDR headers', () => {
    const l = detectCsvLayout(
      ['network', 'country_code'],
      ['1.0.0.0/24', 'US'],
      'dpip',
    );
    expect(l).toMatchObject({ kind: 'single-ip', ipCol: 0, codeCol: 1 });
  });

  it('prefer="auto" (default) is unchanged by the new parameter', () => {
    const a = detectCsvLayout(['network', 'country_code'], ['1.0.0.0/24', 'US']);
    const b = detectCsvLayout(['network', 'country_code'], ['1.0.0.0/24', 'US'], 'auto');
    expect(a).toEqual(b);
  });
});

// ── buildRangeDb + binary search (pure) ──────────────────────────────────────

describe('buildRangeDb', () => {
  it('sorts unsorted input and answers point queries correctly', () => {
    const db = buildRangeDb([
      { family: 4, start: 300, end: 399, code: 'DE' },
      { family: 4, start: 100, end: 199, code: 'US' },
      { family: 4, start: 200, end: 299, code: 'FR' },
    ]);
    // Reach the private lookup helpers via a real file-backed lookup below;
    // here we just verify structural invariants.
    expect(db.rows).toBe(3);
    expect(Array.from(db.v4!.from)).toEqual([100, 200, 300]);
    expect(db.pool).toContain('US');
  });

  it('omits empty families', () => {
    const db = buildRangeDb([{ family: 6, start: 1n, end: 2n, code: 'XX' }]);
    expect(db.v4).toBeUndefined();
    expect(db.v6!.from).toEqual([1n]);
  });
});

// ── lookupGeoIp end-to-end (mocked repo + real container/layout paths) ──────

describe('lookupGeoIp', () => {
  beforeEach(() => {
    fixtureForFileId = {};
    resetGeoIpCache();
  });

  it('returns null for non-literal input without touching the DB file', async () => {
    await activate('x.csv', 'ip\n1.0.0.1\n');
    expect(await lookupGeoIp('not-an-ip')).toBeNull();
    expect(await lookupGeoIp('10.0.0.1:8080')).toBeNull();
  });

  it('parses ipinfo lite.csv — quoted as_name, ASN passthrough, v4 + v6', async () => {
    const csv = [
      'network,country,country_code,region,city,asn,as_name',
      '1.0.0.0/24,United States,US,California,San Francisco,AS15169,"Google, LLC"',
      '8.8.0.0/16,United States,US,,,AS15169,"Google, LLC"',
      '2606:4700::/32,Netherlands,NL,,,AS13335,"Cloudflare, Inc."',
    ].join('\n');
    await activate('lite.csv', csv);

    expect(await lookupGeoIp('1.0.0.42')).toEqual({
      countryCode: 'US', countryName: 'United States', city: 'San Francisco',
      asn: 'AS15169', asnName: 'Google, LLC',
    });
    // /16 range hit + no city cell → city undefined, not ""
    expect(await lookupGeoIp('8.8.4.4')).toMatchObject({ countryCode: 'US', asn: 'AS15169' });
    expect((await lookupGeoIp('8.8.4.4'))?.city).toBeUndefined();
    // IPv6 through the same CIDR layout (BigInt index)
    expect(await lookupGeoIp('2606:4700:4700::1111')).toMatchObject({ countryCode: 'NL', asnName: 'Cloudflare, Inc.' });
    // Unknown range → null
    expect(await lookupGeoIp('9.9.9.9')).toBeNull();
  });

  it('parses dp-ip single-IP rows (code + name from separate columns)', async () => {
    const csv = ['ip,country_code,country_name', '1.0.0.1,US,United States', '2.0.0.1,DE,Germany'].join('\n');
    await activate('dp.csv', csv);
    expect(await lookupGeoIp('1.0.0.1')).toEqual({ countryCode: 'US', countryName: 'United States' });
    expect(await lookupGeoIp('2.0.0.1')).toMatchObject({ countryCode: 'DE' });
    expect(await lookupGeoIp('3.0.0.1')).toBeNull();
  });

  it('parses IP2Location LITE decimal FromIP/ToIP ranges', async () => {
    const csv = ['FromIP,ToIP,Country,City', '16777216,16778239,US,San Francisco'].join('\n');
    await activate('lite-range.csv', csv);
    // 1.0.0.0 .. 1.0.3.255
    expect(await lookupGeoIp('1.0.3.255')).toMatchObject({ countryCode: 'US', city: 'San Francisco' });
    expect(await lookupGeoIp('1.0.4.0')).toBeNull(); // just past the range end
  });

  it('gunzips a single-file gzip payload (lite.csv.gz) and parses the inner CSV', async () => {
    const csv = ['network,country_code,asn', '192.0.2.0/24,FR,AS35415'].join('\n');
    await activate('lite.csv.gz', zlib.gzipSync(csv));
    expect(await lookupGeoIp('192.0.2.7')).toMatchObject({ countryCode: 'FR', asn: 'AS35415' });
  });

  it('extracts a tar.gz MaxMind Country bundle and joins Blocks ↔ Locations by geoname id', async () => {
    const blocksV4 = ['network,registered_country_geoname_id,represented_country_geoname_id', '198.51.100.0/24,6252001,'].join('\n');
    const blocksV6 = ['network,registered_country_geoname_id,represented_country_geoname_id', '2001:db8:1::/48,,6252001'].join('\n');
    const locations = [
      'geoname_id,country_iso_code,country_name',
      '6252001,US,United States',
      '2922306,DE,Germany',
    ].join('\n');

    const dir = path.join(tmpDir, `bundle-${++fixtureSeq}`);
    await fsp.mkdir(dir, { recursive: true });
    await fsp.writeFile(path.join(dir, 'Blocks-IPv4.csv'), blocksV4);
    await fsp.writeFile(path.join(dir, 'Blocks-IPv6.csv'), blocksV6);
    await fsp.writeFile(path.join(dir, 'Locations-en.csv'), locations);
    const tarPath = path.join(tmpDir, `bundle-${fixtureSeq}.tar.gz`);
    await tarCreate({ gzip: true, file: tarPath }, [
      path.join(dir, 'Blocks-IPv4.csv'),
      path.join(dir, 'Blocks-IPv6.csv'),
      path.join(dir, 'Locations-en.csv'),
    ]);

    fixtureForFileId = { [`fid-${fixtureSeq}`]: tarPath };
    resetGeoIpCache();

    // v4: registered geoname id → US
    expect(await lookupGeoIp('198.51.100.9')).toEqual({ countryCode: 'US', countryName: 'United States' });
    // v6: represented-country fallback (registered empty) → US via the join
    expect(await lookupGeoIp('2001:db8:1::abcd')).toMatchObject({ countryCode: 'US' });
    expect(await lookupGeoIp('198.51.101.9')).toBeNull(); // outside the block
  });

  it('ingests a LARGE MaxMind bundle without blowing the call stack (regression)', async () => {
    // A real Blocks-IPv4.csv carries ~1.2 M rows; spreading that many entries
    // into one `entries.push(...part)` exceeds V8's argument limit (~125k) and
    // threw "Maximum call stack size exceeded" on genuine feeds. 130k rows is
    // just over the limit, so this test fails on the old code path.
    const base = (100 << 24) | (64 << 16); // 100.64.0.0 (CGNAT space — plenty of room)
    const rows: string[] = ['network,registered_country_geoname_id,represented_country_geoname_id'];
    for (let i = 0; i < 130_000; i++) {
      const n = base + i * 256; // /24 per row
      rows.push(`${(n >> 24) & 255}.${(n >> 16) & 255}.${(n >> 8) & 255}.${n & 255}/24,6252001,`);
    }
    const blocksV4 = rows.join('\n');
    const locations = ['geoname_id,country_iso_code,country_name', '6252001,US,United States'].join('\n');

    const dir = path.join(tmpDir, `bigbundle-${++fixtureSeq}`);
    await fsp.mkdir(dir, { recursive: true });
    await fsp.writeFile(path.join(dir, 'Blocks-IPv4.csv'), blocksV4);
    await fsp.writeFile(path.join(dir, 'Locations-en.csv'), locations);
    const tarPath = path.join(tmpDir, `bigbundle-${fixtureSeq}.tar.gz`);
    await tarCreate({ gzip: true, file: tarPath }, [
      path.join(dir, 'Blocks-IPv4.csv'),
      path.join(dir, 'Locations-en.csv'),
    ]);

    fixtureForFileId = { [`fid-${fixtureSeq}`]: tarPath };
    resetGeoIpCache();

    // Probe an IP in the LAST /24 — only answered if every row was ingested.
    const lastNet = base + (130_000 - 1) * 256;
    const probe = `${(lastNet >> 24) & 255}.${(lastNet >> 16) & 255}.${(lastNet >> 8) & 255}.${(lastNet & 255) + 7}`;
    expect(await lookupGeoIp(probe)).toMatchObject({ countryCode: 'US', countryName: 'United States' });
  }, 120_000);

  it('caches positive results and clears them on reset (file change)', async () => {
    await activate('a.csv', ['ip,country_code', '1.1.1.1,US'].join('\n'));
    const first = await lookupGeoIp('1.1.1.1');
    expect(first).toMatchObject({ countryCode: 'US' });

    // Swap the active file WITHOUT a reset — the positive-result cache (10 min)
    // still serves the old answer; this is exactly why the worker must call
    // resetGeoIpCache() after each successful store.
    fixtureForFileId = { 'fid-swap': await writeFixture('b.csv', ['ip,country_code', '1.1.1.1,DE'].join('\n')) };
    expect(await lookupGeoIp('1.1.1.1')).toMatchObject({ countryCode: 'US' });

    // Worker-side reset (post-store) → fresh pointer read → new file answers.
    resetGeoIpCache();
    expect(await lookupGeoIp('1.1.1.1')).toMatchObject({ countryCode: 'DE' });
  });

  it('returns null (never throws) when the active file is missing', async () => {
    // Pointer row names a file the repo no longer has → openRepoFile resolves
    // null → ensureLoaded throws → lookup degrades to null with a warn.
    poolQueryMock.mockImplementationOnce(async () => ({
      rows: [
        { key: 'geoipEnabled', value: 'true' },
        { key: 'geoipActiveFileId', value: 'fid-gone' },
      ],
    }));
    fixtureForFileId = {};
    resetGeoIpCache();
    const warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    expect(await lookupGeoIp('1.0.0.1')).toBeNull();
    expect(warnSpy).toHaveBeenCalled();
    warnSpy.mockRestore();
    poolQueryMock.mockClear();
  });

  it('returns null when geoipEnabled is false', async () => {
    poolQueryMock.mockImplementationOnce(async () => ({
      rows: [{ key: 'geoipEnabled', value: 'false' }, { key: 'geoipActiveFileId', value: '' }],
    }));
    await activate('c.csv', ['ip,country_code', '1.1.1.1,US'].join('\n'));
    expect(await lookupGeoIp('1.0.0.1')).toBeNull();
    poolQueryMock.mockClear();
  });
});

// ── gunzipIsTar (container sniffing) ─────────────────────────────────────────

describe('gunzipIsTar', () => {
  it('returns true for a tar.gz bundle', async () => {
    const inner = path.join(tmpDir, `gtar-inner-${++fixtureSeq}.csv`);
    await fsp.writeFile(inner, 'a,b\n1,2\n');
    const gz = path.join(tmpDir, `gtar-${++fixtureSeq}.tar.gz`);
    await tarCreate({ gzip: true, file: gz }, [inner]);
    expect(await gunzipIsTar(gz)).toBe(true);
  });

  it('returns false for a plain single-file gzip', async () => {
    const p = await writeFixture('plain.csv.gz', zlib.gzipSync('network,country\n10.0.0.0/24,US\n'));
    expect(await gunzipIsTar(p)).toBe(false);
  });

  it('resolves a LARGE non-tar gzip quickly (regression: peek must not decompress the whole payload)', async () => {
    // ~63 MB decompressed CSV text. The old implementation resolved on the
    // first chunk but never tore down the pipe, so it kept gunzipping every
    // remaining chunk while re-concatenating into a growing buffer — O(n²)
    // memcpy that took hours on real feeds (ipinfo lite ≈ 250 MB unpacked).
    const line = '10.0.0.0/24,US,United States,AS15169,Google LLC\n';
    const big = Buffer.concat(Array.from({ length: 1_780_000 }, () => Buffer.from(line)));
    expect(big.length).toBeGreaterThan(60 * 1024 * 1024);
    const p = await writeFixture('big.csv.gz', zlib.gzipSync(big));
    const t0 = Date.now();
    expect(await gunzipIsTar(p)).toBe(false);
    expect(Date.now() - t0).toBeLessThan(10_000);
  }, 60_000);
});
