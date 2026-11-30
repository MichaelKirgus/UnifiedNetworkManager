/**
 * Real-data verification for the GeoIP lookup engine — drives the production
 * ensureLoaded pipeline (mocked repository + settings, same mocks as
 * geoIp.test.ts) against genuine feed files:
 *
 *   GeopIPAlias.zip     OPNsense's MaxMind GeoLite2-Country CSV bundle —
 *                       v4+v6 Blocks (~43 MB) + 8 localized Locations members;
 *                       exercises zip extraction, multi-CSV bundle detection,
 *                       the geoname-id join and the BigInt IPv6 index.
 *   ipinfo_lite.csv.gz  ipinfo.io lite feed — ~3.8 M-row CIDR CSV (v4+v6),
 *                       quoted cells; exercises gzip-single handling and the
 *                       typed-array v4 index at scale.
 *
 * Opt-in: set GEOIP_REALDATA_DIR to a directory containing those files. When
 * the variable is unset (or a file is missing) the suite registers an explicit
 * skip-marker test instead, so CI stays green without the (licensed) fixtures —
 * jest otherwise fails suites that contain no tests at all. Run locally with:
 *   GEOIP_REALDATA_DIR=/path/to/feeds npx jest src/utils/geoIp.realdata.test.ts
 */

import fs from 'node:fs';
import path from 'node:path';

const REALDATA_DIR = process.env.GEOIP_REALDATA_DIR ?? '';
const bundlePath = path.join(REALDATA_DIR, 'GeopIPAlias.zip');
const ipinfoPath = path.join(REALDATA_DIR, 'ipinfo_lite.csv.gz');
const hasBundle = fs.existsSync(bundlePath);
const hasIpinfo = fs.existsSync(ipinfoPath);

// ── Mocks (must precede the import under test) ───────────────────────────────

let fixtureForFileId: Record<string, string> = {};
const poolQueryMock = jest.fn(async (_sql: string) => ({
  rows: [
    { key: 'geoipEnabled', value: 'true' },
    { key: 'geoipActiveFileId', value: Object.keys(fixtureForFileId)[0] ?? '' },
    // no geoipCsvFormat row — exercises the 'auto' default
  ],
}));

jest.mock('../db', () => ({ pool: { query: (sql: string) => poolQueryMock(sql) } }));
jest.mock('../fileRepo', () => ({
  openRepoFile: (fileId: string) => {
    const p = fixtureForFileId[fileId];
    if (!p) return Promise.resolve(null);
    return Promise.resolve({ stream: fs.createReadStream(p), entry: { sha256: 'realdata-sha' } });
  },
}));

import { lookupGeoIp, resetGeoIpCache } from './geoIp';

function useFixture(fileId: string, p: string): void {
  fixtureForFileId = { [fileId]: p };
  resetGeoIpCache();
}

const describeReal = hasBundle || hasIpinfo ? describe : describe.skip;

if (!hasBundle && !hasIpinfo) {
  // Jest fails suites that contain no tests at all — register an explicit
  // skip marker so CI (no licensed fixtures) stays green.
  it('skipped: set GEOIP_REALDATA_DIR to a directory with GeopIPAlias.zip + ipinfo_lite.csv.gz', () => {
    expect(true).toBe(true);
  });
}

describeReal('real-data GeoIP feeds (GEOIP_REALDATA_DIR)', () => {
  if (hasBundle) {
    describe('MaxMind GeoLite2-Country CSV bundle (GeopIPAlias.zip)', () => {
      it('resolves v4 through the geoname-id join (8.8.8.8 → US)', async () => {
        useFixture('real-bundle', bundlePath);
        const r = await lookupGeoIp('8.8.8.8');
        expect(r).toMatchObject({ countryCode: 'US', countryName: 'United States' });
      }, 120_000);

      it('resolves v6 through the same bundle (2001:4860:4860::8888 → US)', async () => {
        useFixture('real-bundle', bundlePath);
        const r = await lookupGeoIp('2001:4860:4860::8888');
        expect(r).toMatchObject({ countryCode: 'US', countryName: 'United States' });
      }, 120_000);
    });
  }

  if (hasIpinfo) {
    describe('ipinfo.io lite CSV (ipinfo_lite.csv.gz, ~3.8 M rows)', () => {
      it('resolves v4 CIDR rows with ASN data (8.8.8.8 → US / Google LLC)', async () => {
        useFixture('real-ipinfo', ipinfoPath);
        const r = await lookupGeoIp('8.8.8.8');
        expect(r).toMatchObject({
          countryCode: 'US',
          countryName: 'United States',
          asn: 'AS15169',
          asnName: 'Google LLC',
        });
      }, 300_000);

      it('resolves a second v4 prefix (1.0.0.1 → AU / Cloudflare)', async () => {
        useFixture('real-ipinfo', ipinfoPath);
        const r = await lookupGeoIp('1.0.0.1');
        expect(r).toMatchObject({ countryCode: 'AU', countryName: 'Australia', asn: 'AS13335' });
      }, 300_000);

      it('resolves v6 CIDR rows (2001:4860:4860::8888 → US / Google LLC)', async () => {
        useFixture('real-ipinfo', ipinfoPath);
        const r = await lookupGeoIp('2001:4860:4860::8888');
        expect(r).toMatchObject({ countryCode: 'US', countryName: 'United States', asn: 'AS15169' });
      }, 300_000);
    });
  }
});
