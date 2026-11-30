/**
 * GeoIP lookups for flow endpoint IPs (Flows page "Location" column).
 *
 * Mirrors reverseDns.ts: strictly best-effort — never throws, caches positive
 * results (negatives are re-checked so a newly fetched file can answer them),
 * and loads the active database lazily on first use. The ACTIVE file is whatever
 * `geoipActiveFileId` points at in system settings (the geoip worker updates it
 * after each successful refresh). When no file has ever been fetched, every
 * lookup returns null and the Flows route simply omits the location fields — a
 * missing database must never break the page.
 *
 * The stored bytes are kept EXACTLY as delivered by the geoip worker (web-fetch
 * `extract: 'none'`); this module auto-detects BOTH the container and the
 * payload, by magic bytes rather than file extension (the worker names files
 * `geoip-<basename>-<YYYY-MM-DD>`, a date suffix AFTER any extension):
 *
 *   Containers:
 *     - raw file        — used directly
 *     - gzip single     — gunzipped (e.g. ipinfo's lite.csv.gz)
 *     - tar.gz / zip    — members extracted; an MMDB member wins, one CSV
 *                         member is parsed standalone, several CSV members form
 *                         a bundle (MaxMind GeoLite2-Country CSV edition:
 *                         Blocks-IPv4/IPv6 joined with Locations-* by geoname_id)
 *
 *   Payloads:
 *     - MMDB (GeoLite2-City / ipinfo mmdb-lite) via the `maxmind` reader —
 *       whole file in memory at open, synchronous lookups, IPv4 + IPv6.
 *     - CIDR feeds, IPv4 AND IPv6 (BigInt range index, binary search):
 *         · ipinfo lite.csv      network,country,country_code,…,asn,as_name
 *         · MaxMind Country CSV  Blocks-*.csv + Locations-*.csv bundle
 *     - legacy CSV — dp-ip single-IP rows and IP2Location LITE FromIP/ToIP
 *       ranges (IPv4 only, as those sources provide).
 *
 * All IP literal / CIDR math comes from @unm/plugin-sdk's ip helpers — the ONE
 * place in UNM that parses addresses. Nothing here re-implements that.
 */

import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import zlib from 'node:zlib';
import { Reader as MmdbReader } from 'maxmind';
import { extract as tarExtract } from 'tar';
import unzipper from 'unzipper';
import { ipFamily, ipv4ToInt as sdkIpv4ToInt, ipv6ToBigInt, splitCidr } from '@unm/plugin-sdk';
import { pool } from '../db';
import { openRepoFile } from '../fileRepo';

export interface GeoResult {
  countryCode?: string; // ISO-3166 alpha-2 (e.g. "US")
  countryName?: string; // English name (e.g. "United States")
  city?: string; // most-specific populated place (MMDB / LITE feeds)
  /** Present only when the active feed carries ASN data (ipinfo lite.csv). */
  asn?: string; // e.g. "AS13335"
  asnName?: string; // e.g. "Cloudflare, Inc."
}

const RESULT_TTL_MS = 10 * 60_000; // per-IP result cache — DBs change monthly, not per request
const MAX_RESULT_CACHE = 20_000;

/** Single fixed temp slot for the downloaded file — only one database is active at a time. */
const TMP_PATH = path.join(os.tmpdir(), 'unm-geoip-active.bin');
/** Gunzipped single-file payload (e.g. lite.csv.gz → lite.csv). */
const INNER_PATH = path.join(os.tmpdir(), 'unm-geoip-active-inner.bin');
/** Working dir for archive member extraction (rm -rf before each use; one load at a time). */
const WORK_DIR = path.join(os.tmpdir(), 'unm-geoip-work');

// ── Loaded-database state (module-level, process-wide) ───────────────────────

type LoadedDb =
  | { fileId: string; sha256: string; kind: 'mmdb'; reader: InstanceType<typeof MmdbReader> }
  | { fileId: string; sha256: string; kind: 'range'; range: RangeDb };

let loaded: LoadedDb | null = null;
let loadingPromise: Promise<LoadedDb | null> | null = null;

/** Per-IP POSITIVE-result cache (cleared whenever the active file changes). */
const resultCache = new Map<string, { res: GeoResult; at: number }>();

function pruneResultCache(): void {
  if (resultCache.size <= MAX_RESULT_CACHE) return;
  const now = Date.now();
  for (const [ip, e] of resultCache) if (now - e.at > RESULT_TTL_MS) resultCache.delete(ip);
}

// ── CSV line splitting (RFC 4180, quote-aware) ───────────────────────────────

/**
 * Splits one CSV line into cells, honoring double-quoted fields: `"Cloudflare,
 * Inc."` is ONE cell; `""` inside quotes is a literal quote. Plain unquoted
 * files (dp-ip, MaxMind Blocks) pass through unchanged. Cells are trimmed of
 * surrounding whitespace. Never throws — malformed lines yield best-effort cells.
 */
export function splitCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let inQ = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (inQ) {
      if (c === '"') {
        if (line[i + 1] === '"') { cur += '"'; i++; } // escaped quote
        else inQ = false;
      } else {
        cur += c;
      }
    } else if (c === '"' && cur.trim() === '') {
      inQ = true; // quote at field start opens quoting
    } else if (c === ',') {
      out.push(cur);
      cur = '';
    } else {
      cur += c;
    }
  }
  out.push(cur);
  return out.map((s) => s.trim());
}

// ── Range parsing (delegates to @unm/plugin-sdk ip helpers) ──────────────────

export type ParsedCidr =
  | { family: 'v4'; start: number; end: number }
  | { family: 'v6'; start: bigint; end: bigint };

/**
 * Parses a CIDR cell ("1.0.0.0/24", "2001:db8::/32") into its inclusive
 * [start, end] address range, normalizing any host bits set in the network
 * part. Accepts both families; null when malformed or not a CIDR (bare
 * addresses are rejected — splitCidr requires the '/').
 */
export function parseCidrCell(cell: string): ParsedCidr | null {
  const s = splitCidr(cell);
  if (!s) return null;
  if (s.net.includes(':')) {
    const net = ipv6ToBigInt(s.net);
    if (net === null) return null;
    const ALL128 = (1n << 128n) - 1n;
    const mask = s.prefix === 0 ? 0n : ALL128 ^ ((1n << BigInt(128 - s.prefix)) - 1n);
    const start = net & mask;
    return { family: 'v6', start, end: start | (ALL128 ^ mask) };
  }
  const net = sdkIpv4ToInt(s.net);
  if (net === null) return null;
  const mask = s.prefix === 0 ? 0 : (~0 << (32 - s.prefix)) >>> 0;
  const start = (net & mask) >>> 0;
  return { family: 'v4', start, end: (start | (~mask >>> 0)) >>> 0 };
}

/**
 * Parses a legacy CSV IP cell to an unsigned int. Accepts BOTH dotted-quad
 * (dp-ip) and plain decimal integers — IP2Location LITE writes FromIP/ToIP as
 * raw integers (e.g. `16777216` = 1.0.0.0). NaN when not a v4 address.
 */
function ipCellToNum(cell: string): number {
  const t = cell.trim();
  if (/^\d{1,10}$/.test(t)) {
    const n = Number(t);
    return n >= 0 && n < 2 ** 32 ? n : NaN;
  }
  const n = sdkIpv4ToInt(t);
  return n === null ? NaN : n;
}

// ── Range database (sorted range index + string pool) ────────────────────────

export interface RangeEntry {
  family: 4 | 6;
  start: number | bigint; // inclusive, normalized (host bits cleared)
  end: number | bigint; // inclusive
  code?: string;
  name?: string;
  city?: string;
  asn?: string;
  asnName?: string;
}

interface V4Table {
  from: Uint32Array; // sorted ascending — one entry per row/range
  to: Uint32Array;
  code: Int32Array; // pool ids, -1 = absent
  name: Int32Array;
  city: Int32Array;
  asn: Int32Array;
  asnName: Int32Array;
}

interface V6Table {
  from: bigint[]; // sorted ascending
  to: bigint[];
  code: Int32Array;
  name: Int32Array;
  city: Int32Array;
  asn: Int32Array;
  asnName: Int32Array;
}

export interface RangeDb {
  pool: string[]; // interned attribute values (codes, names, cities, ASNs)
  v4?: V4Table;
  v6?: V6Table;
  rows: number;
}

/**
 * Builds the binary-searchable range index from parsed entries. Interns all
 * attribute strings into a pool (per-row ids in Int32Array — compact for
 * millions of rows), sorts each family by `from` defensively (feeds are
 * pre-sorted, but binary search must stay valid regardless), and converts the
 * v4 arrays to typed arrays. Empty families are omitted.
 */
export function buildRangeDb(entries: RangeEntry[]): RangeDb {
  const poolMap = new Map<string, number>();
  const poolArr: string[] = [];
  const intern = (s: string | undefined): number => {
    if (!s) return -1;
    let id = poolMap.get(s);
    if (id === undefined) {
      id = poolArr.length;
      poolArr.push(s);
      poolMap.set(s, id);
    }
    return id;
  };

  const v4: { from: number[]; to: number[]; code: number[]; name: number[]; city: number[]; asn: number[]; asnName: number[] } =
    { from: [], to: [], code: [], name: [], city: [], asn: [], asnName: [] };
  const v6: { from: bigint[]; to: bigint[]; code: number[]; name: number[]; city: number[]; asn: number[]; asnName: number[] } =
    { from: [], to: [], code: [], name: [], city: [], asn: [], asnName: [] };

  for (const e of entries) {
    const t = e.family === 4 ? v4 : v6;
    (t.from as unknown[]).push(e.start);
    (t.to as unknown[]).push(e.end);
    t.code.push(intern(e.code));
    t.name.push(intern(e.name));
    t.city.push(intern(e.city));
    t.asn.push(intern(e.asn));
    t.asnName.push(intern(e.asnName));
  }

  let v4Table: V4Table | undefined;
  if (v4.from.length > 0) {
    const order = v4.from.map((_, i) => i).sort((a, b) => v4.from[a] - v4.from[b]);
    const pick = (arr: number[]) => order.map((i) => arr[i]);
    v4Table = {
      from: Uint32Array.from(pick(v4.from)),
      to: Uint32Array.from(pick(v4.to)),
      code: Int32Array.from(pick(v4.code)),
      name: Int32Array.from(pick(v4.name)),
      city: Int32Array.from(pick(v4.city)),
      asn: Int32Array.from(pick(v4.asn)),
      asnName: Int32Array.from(pick(v4.asnName)),
    };
  }

  let v6Table: V6Table | undefined;
  if (v6.from.length > 0) {
    const order = v6.from.map((_, i) => i).sort((a, b) => (v6.from[a] < v6.from[b] ? -1 : v6.from[a] > v6.from[b] ? 1 : 0));
    const pickB = (arr: bigint[]) => order.map((i) => arr[i]);
    const pickN = (arr: number[]) => order.map((i) => arr[i]);
    v6Table = {
      from: pickB(v6.from),
      to: pickB(v6.to),
      code: Int32Array.from(pickN(v6.code)),
      name: Int32Array.from(pickN(v6.name)),
      city: Int32Array.from(pickN(v6.city)),
      asn: Int32Array.from(pickN(v6.asn)),
      asnName: Int32Array.from(pickN(v6.asnName)),
    };
  }

  return { pool: poolArr, v4: v4Table, v6: v6Table, rows: entries.length };
}

/** Assembles a GeoResult from one table row (null when it carries no data). */
function rowToResult(
  t: { code: Int32Array; name: Int32Array; city: Int32Array; asn: Int32Array; asnName: Int32Array },
  poolArr: string[],
  i: number,
): GeoResult | null {
  const at = (ids: Int32Array) => (ids[i] >= 0 ? poolArr[ids[i]] : undefined);
  const res: GeoResult = {};
  const code = at(t.code);
  const name = at(t.name);
  const city = at(t.city);
  const asn = at(t.asn);
  const asnName = at(t.asnName);
  if (!code && !name && !city && !asn) return null;
  res.countryCode = code;
  res.countryName = name;
  res.city = city;
  res.asn = asn;
  res.asnName = asnName;
  return res;
}

/** Binary search: largest row with from <= ip, then check ip <= to. */
function rangeLookupV4(t: V4Table, poolArr: string[], ipNum: number): GeoResult | null {
  let lo = 0;
  let hi = t.from.length - 1;
  let found = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (t.from[mid] <= ipNum) { found = mid; lo = mid + 1; }
    else hi = mid - 1;
  }
  if (found < 0 || ipNum > t.to[found]) return null;
  return rowToResult(t, poolArr, found);
}

function rangeLookupV6(t: V6Table, poolArr: string[], ipBig: bigint): GeoResult | null {
  let lo = 0;
  let hi = t.from.length - 1;
  let found = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (t.from[mid] <= ipBig) { found = mid; lo = mid + 1; }
    else hi = mid - 1;
  }
  if (found < 0 || ipBig > t.to[found]) return null;
  return rowToResult(t, poolArr, found);
}

// ── CSV layout detection + row collection ────────────────────────────────────

type CsvLayout =
  | { kind: 'single-ip'; ipCol: number; codeCol: number | null; nameCol: number | null; cityCol: number | null } // dp-ip
  | { kind: 'lite-range'; fromCol: number; toCol: number; codeCol: number | null; cityCol: number | null } // IP2Location LITE
  | { kind: 'cidr-direct'; netCol: number; codeCol: number; nameCol: number; cityCol: number; asnCol: number; asnNameCol: number } // ipinfo lite.csv
  | { kind: 'maxmind-blocks'; netCol: number; regCol: number | null; repCol: number | null }; // GeoLite2 Country Blocks

function normHeader(h: string): string {
  return h.trim().toLowerCase().replace(/[\s_-]/g, '');
}

/** Values accepted by the `geoipCsvFormat` setting (layout preference). */
export type CsvFormat = 'auto' | 'dpip' | 'ip2location-lite' | 'cidr' | 'maxmind-blocks';

/**
 * Detects the CSV layout from a header row (and, for dp-ip-style files, the
 * first data row). Default order: MaxMind Blocks are recognized by their
 * geoname-id columns FIRST (they also have a `network` column), then LITE by
 * FromIP/ToIP, then generic CIDR feeds by a bare network column; anything
 * else falls back to single-IP dp-ip handling.
 *
 * `prefer` reorders which layout is tried first — the geoipCsvFormat setting
 * forces a specific layout. Every probe still validates its required columns,
 * so a wrong override degrades to auto-detection instead of mis-parsing;
 * 'dpip' is the only hard force (single-IP rows are the catch-all fallback).
 */
export function detectCsvLayout(header: string[], sampleRow: string[], prefer: CsvFormat = 'auto'): CsvLayout {
  const lower = header.map((h) => h.trim().toLowerCase());
  // Exact (normalized) match first, so 'country' never grabs 'country_code'.
  const exact = (names: string[]): number => {
    for (const n of names) {
      const i = lower.findIndex((h) => normHeader(h) === n);
      if (i >= 0) return i;
    }
    return -1;
  };
  const loose = (name: string): number => lower.findIndex((h) => h.includes(name));

  // MaxMind GeoLite2-Country CSV — network + geoname-id columns.
  const probeMaxMindBlocks = (): CsvLayout | null => {
    const netCol = exact(['network', 'cidr']);
    const regCol = exact(['registeredcountrygeonameid']);
    const repCol = exact(['representedcountrygeonameid']);
    if (netCol < 0 || (regCol < 0 && repCol < 0)) return null;
    return { kind: 'maxmind-blocks', netCol, regCol: regCol >= 0 ? regCol : null, repCol: repCol >= 0 ? repCol : null };
  };

  // IP2Location LITE — explicit FromIP/ToIP range columns (decimal or dotted).
  const probeLiteRange = (): CsvLayout | null => {
    const fromIdx = exact(['fromip']);
    const toIdx = exact(['toip']);
    if (fromIdx < 0 || toIdx < 0) return null;
    const codeCol = exact(['isocode', 'countrycode']) >= 0 ? exact(['isocode', 'countrycode']) : loose('country') >= 0 ? loose('country') : -1;
    // LITE's Country column is the ISO code; no separate name. City when present.
    const cityCol = loose('city') >= 0 ? loose('city') : -1;
    return { kind: 'lite-range', fromCol: fromIdx, toCol: toIdx, codeCol: codeCol >= 0 ? codeCol : null, cityCol: cityCol >= 0 ? cityCol : null };
  };

  // CIDR feeds (ipinfo lite.csv style) — network column without geoname ids.
  const probeCidr = (): CsvLayout | null => {
    const netCol = exact(['network', 'cidr']);
    if (netCol < 0) return null;
    return {
      kind: 'cidr-direct',
      netCol,
      codeCol: exact(['countrycode', 'isocode']),
      nameCol: exact(['country', 'countryname']),
      cityCol: exact(['city']),
      asnCol: exact(['asn']),
      asnNameCol: exact(['asname']),
    };
  };

  // Single-IP rows (dp-ip style). IP = first column that parses as an IPv4 in
  // the sample row, else column 0.
  const probeDpip = (): CsvLayout => {
    let ipCol = 0;
    for (let i = 0; i < header.length; i++) {
      if (/ip/i.test(header[i]) || !Number.isNaN(ipCellToNum(sampleRow[i] ?? ''))) { ipCol = i; break; }
    }

    // Country code vs name: prefer a column whose sample value is exactly 2 chars.
    const countryCols = lower.map((h, i) => ({ h, i })).filter(({ h }) => /country/i.test(h));
    let codeCol: number | null = null;
    let nameCol: number | null = null;
    for (const { i } of countryCols) {
      const v = (sampleRow[i] ?? '').trim();
      if (/^[a-z]{2}$/i.test(v)) { if (codeCol === null) codeCol = i; else if (nameCol === null) nameCol = i; }
    }
    // Fallbacks when the sample didn't disambiguate.
    if (codeCol === null && countryCols.length > 0) codeCol = countryCols[0].i;
    if (nameCol === null && countryCols.length > 1) nameCol = countryCols.find((c) => c.i !== codeCol)?.i ?? null;

    return { kind: 'single-ip', ipCol, codeCol, nameCol, cityCol: loose('city') >= 0 ? loose('city') : null };
  };

  const probes: Array<[CsvFormat, () => CsvLayout | null]> = [
    ['maxmind-blocks', probeMaxMindBlocks],
    ['ip2location-lite', probeLiteRange],
    ['cidr', probeCidr],
  ];
  if (prefer === 'dpip') return probeDpip(); // hard force — single-IP is the catch-all anyway
  if (prefer !== 'auto') {
    const i = probes.findIndex(([k]) => k === prefer);
    if (i >= 0) probes.unshift(probes.splice(i, 1)[0]); // preferred layout first
  }
  for (const [, probe] of probes) {
    const r = probe();
    if (r) return r;
  }
  return probeDpip();
}

/**
 * Streams one CSV file into RangeEntries per its detected layout (`prefer`
 * reorders detection — see detectCsvLayout). `locations` is the geoname_id →
 * {code,name} join table for MaxMind bundle members (null for standalone
 * files). Malformed rows are skipped, never fatal.
 */
async function collectEntriesFromFile(
  filePath: string,
  locations: Map<string, { code: string; name: string }> | null,
  prefer: CsvFormat = 'auto',
): Promise<RangeEntry[]> {
  // Header + first data row (quote-aware) drive layout detection.
  let headerLine = '';
  let firstDataLine = '';
  {
    const fh = await fsp.open(filePath);
    try {
      const buf = Buffer.alloc(65536);
      const { bytesRead } = await fh.read(buf, 0, buf.length, 0);
      const text = buf.subarray(0, bytesRead).toString('utf8');
      for (const raw of text.split('\n')) {
        if (!raw || !raw.trim()) continue;
        if (!headerLine) headerLine = raw.replace(/^\uFEFF/, ''); // strip BOM
        else if (!firstDataLine) firstDataLine = raw;
        if (headerLine && firstDataLine) break;
      }
    } finally { await fh.close(); }
  }

  const layout = detectCsvLayout(splitCsvLine(headerLine), firstDataLine ? splitCsvLine(firstDataLine) : [], prefer);
  const entries: RangeEntry[] = [];

  const stream = fs.createReadStream(filePath, { encoding: 'utf8' });
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });
  let lineNo = 0;
  for await (const line of rl) {
    if (!line || !line.trim()) continue;
    lineNo++;
    if (lineNo === 1) continue; // header row
    const cells = splitCsvLine(line);

    switch (layout.kind) {
      case 'single-ip': {
        const n = ipCellToNum(cells[layout.ipCol] ?? '');
        if (Number.isNaN(n)) continue;
        entries.push({
          family: 4, start: n, end: n,
          code: layout.codeCol !== null ? cells[layout.codeCol] : undefined,
          name: layout.nameCol !== null ? cells[layout.nameCol] : undefined,
          city: layout.cityCol !== null ? cells[layout.cityCol] : undefined,
        });
        break;
      }
      case 'lite-range': {
        const from = ipCellToNum(cells[layout.fromCol] ?? '');
        if (Number.isNaN(from)) continue;
        const to = layout.toCol === layout.fromCol ? from : ipCellToNum(cells[layout.toCol] ?? '');
        if (Number.isNaN(to) || to < from) continue;
        entries.push({
          family: 4, start: from, end: to,
          code: layout.codeCol !== null ? cells[layout.codeCol] : undefined,
          city: layout.cityCol !== null ? cells[layout.cityCol] : undefined,
        });
        break;
      }
      case 'cidr-direct': {
        const r = parseCidrCell(cells[layout.netCol] ?? '');
        if (!r) continue; // malformed / non-CIDR row — skip
        entries.push({
          family: r.family === 'v4' ? 4 : 6,
          start: r.start, end: r.end,
          code: layout.codeCol >= 0 ? cells[layout.codeCol] : undefined,
          name: layout.nameCol >= 0 ? cells[layout.nameCol] : undefined,
          city: layout.cityCol >= 0 ? cells[layout.cityCol] : undefined,
          asn: layout.asnCol >= 0 ? cells[layout.asnCol] : undefined,
          asnName: layout.asnNameCol >= 0 ? cells[layout.asnNameCol] : undefined,
        });
        break;
      }
      case 'maxmind-blocks': {
        const r = parseCidrCell(cells[layout.netCol] ?? '');
        if (!r) continue;
        // Represented country is the user-facing one (GeoIP semantics); fall
        // back to registered when absent.
        const rep = layout.repCol !== null ? cells[layout.repCol] : '';
        const reg = layout.regCol !== null ? cells[layout.regCol] : '';
        const geonameId = rep || reg;
        const loc = geonameId && locations ? locations.get(geonameId) : undefined;
        entries.push({
          family: r.family === 'v4' ? 4 : 6,
          start: r.start, end: r.end,
          code: loc?.code || undefined,
          name: loc?.name || undefined,
        });
        break;
      }
    }
  }

  return entries;
}

/**
 * Parses a MaxMind Locations-*.csv member into geoname_id → {code, name}.
 * (The Country CSV edition carries country_iso_code + country_name per id —
 * no external geoname table needed.)
 */
async function loadLocationsJoin(filePath: string): Promise<Map<string, { code: string; name: string }>> {
  const map = new Map<string, { code: string; name: string }>();
  const stream = fs.createReadStream(filePath, { encoding: 'utf8' });
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });
  let headerSeen = false;
  let idCol = -1;
  let codeCol = -1;
  let nameCol = -1;
  for await (const line of rl) {
    if (!line || !line.trim()) continue;
    const cells = splitCsvLine(line);
    if (!headerSeen) {
      headerSeen = true;
      const lower = cells.map((c) => normHeader(c));
      idCol = lower.findIndex((h) => h === 'geonameid');
      codeCol = lower.findIndex((h) => h === 'countryisocode' || h === 'isocode');
      nameCol = lower.findIndex((h) => h === 'countryname');
      if (idCol < 0) throw new Error(`locations member has no geoname_id column: ${filePath}`);
      continue;
    }
    const id = cells[idCol];
    if (!id) continue;
    map.set(id, { code: codeCol >= 0 ? cells[codeCol] ?? '' : '', name: nameCol >= 0 ? cells[nameCol] ?? '' : '' });
  }
  return map;
}

// ── Container sniffing + extraction ──────────────────────────────────────────

type Container = 'mmdb' | 'gzip' | 'zip' | 'plain';

/** Magic-byte container detection (NOT extension — see module header). */
async function sniffContainer(filePath: string): Promise<Container> {
  try {
    const fh = await fsp.open(filePath, 'r');
    try {
      const head = Buffer.alloc(4);
      const { bytesRead } = await fh.read(head, 0, 4, 0);
      if (bytesRead < 4) return 'plain';
      if (head[0] === 0x00 && head[1] === 0x00 && head[2] === 0x01 && head[3] === 0x00) return 'mmdb';
      if (head[0] === 0x1f && head[1] === 0x8b) return 'gzip';
      if (head[0] === 0x50 && head[1] === 0x4b && (head[2] === 0x03 || head[2] === 0x05)) return 'zip';
      return 'plain';
    } finally { await fh.close(); }
  } catch { return 'plain'; }
}

/** True when the first block of a gzip stream is a valid tar header. */
export async function gunzipIsTar(gzPath: string): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v: boolean) => { if (!settled) { settled = true; resolve(v); } };
    try {
      const src = fs.createReadStream(gzPath);
      const gz = zlib.createGunzip();
      let acc = Buffer.alloc(0);
      // We only ever need the first 512 decompressed bytes — stop accumulating
      // (and destroy both streams) as soon as we have them. Resolving without
      // tearing down the pipe would keep gunzipping the entire payload while
      // re-concatenating every chunk: O(n²) and hours on a multi-GB feed.
      const finish = (v: boolean) => { src.destroy(); gz.destroy(); done(v); };
      src.on('error', () => done(false));
      gz.on('error', () => done(false));
      // 'end' on the GUNZIP stream, not the source: src ends when the COMPRESSED
      // bytes run out, which can precede gunzip flushing its buffered output —
      // deciding on src's 'end' raced small archives and mis-detected tar as CSV.
      gz.on('end', () => done(false)); // all decompressed output consumed (<512 B) — not a tar
      gz.on('data', (chunk: Buffer) => {
        if (settled) return;
        acc = Buffer.concat([acc, chunk]).subarray(0, 512);
        if (acc.length < 512) return;
        if (acc.subarray(257, 263).toString('latin1').startsWith('ustar')) return finish(true); // GNU tar
        // Legacy V7 header — validate the octal checksum field.
        const chkField = acc.subarray(148, 156).toString('latin1').replace(/\s/g, '');
        if (!/^[0-7]{6,8}$/.test(chkField)) return finish(false);
        let sum = 0;
        for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 0x20 : acc[i]; // field counted as spaces
        finish(Number.parseInt(chkField, 8) === sum);
      });
      src.pipe(gz);
    } catch { done(false); }
  });
}

/** Rejects absolute paths and `..` segments; returns the joined path or null. */
function safeJoin(base: string, relPath: string): string | null {
  const cleaned = String(relPath).replace(/\\/g, '/');
  if (cleaned.startsWith('/')) return null;
  const segs = cleaned.split('/').filter((s) => s.length > 0);
  if (segs.some((s) => s === '..')) return null;
  const dest = path.join(base, ...segs);
  return dest.startsWith(base + path.sep) ? dest : null;
}

/** Extracts all members of a zip or tar(.gz) archive into WORK_DIR. */
async function extractMembers(archivePath: string, container: 'zip' | 'gzip'): Promise<string[]> {
  await fsp.rm(WORK_DIR, { recursive: true, force: true });
  await fsp.mkdir(WORK_DIR, { recursive: true });

  if (container === 'zip') {
    const { files } = await unzipper.Open.file(archivePath);
    for (const e of files) {
      // Directory entries end with '/' — the `type` field is unreliable across
      // unzipper versions (undefined in 0.12.x), so don't filter on it.
      if (!e.path || e.path.endsWith('/')) continue;
      const dest = safeJoin(WORK_DIR, e.path);
      if (!dest) continue; // zip-slip guard
      await fsp.mkdir(path.dirname(dest), { recursive: true });
      const data = await e.buffer();
      await fsp.writeFile(dest, data);
    }
  } else {
    await tarExtract({ file: archivePath, cwd: WORK_DIR });
  }

  const out: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    for (const ent of await fsp.readdir(dir, { withFileTypes: true })) {
      const p = path.join(dir, ent.name);
      if (ent.isDirectory()) await walk(p);
      else out.push(p);
    }
  };
  await walk(WORK_DIR);
  return out;
}

async function gunzipFile(srcPath: string, destPath: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const out = fs.createWriteStream(destPath);
    const gz = zlib.createGunzip();
    const src = fs.createReadStream(srcPath);
    src.on('error', reject);
    gz.on('error', reject);
    out.on('finish', resolve);
    out.on('error', reject);
    src.pipe(gz).pipe(out);
  });
}

// ── MMDB lookup ───────────────────────────────────────────────────────────────

function mmdbLookup(reader: InstanceType<typeof MmdbReader>, ip: string): GeoResult | null {
  let data: Record<string, any> | null = null;
  try {
    // The reader returns a typed GeoLite2 record (or null for unknown IPs);
    // we only consume the country/city name fields below.
    data = reader.get(ip) as unknown as Record<string, any> | null;
  } catch {
    return null; // unknown IP / unsupported family — best-effort
  }
  if (!data || typeof data !== 'object') return null;

  const countryCode: string | undefined = data.country?.iso_code;
  const countryName: string | undefined = pickName(data.country?.names);
  const city: string | undefined = pickName(data.city?.names) ?? (typeof data.subdivisions?.[0]?.names?.en === 'string' ? data.subdivisions[0].names.en : undefined);
  if (!countryCode && !countryName && !city) return null;
  return { countryCode, countryName, city };
}

/** GeoLite2 names are keyed by locale — prefer English, fall back to any. */
function pickName(names: Record<string, string> | undefined): string | undefined {
  if (!names || typeof names !== 'object') return undefined;
  return names.en ?? Object.values(names).find((v) => typeof v === 'string' && v.length > 0);
}

// ── Database loading ──────────────────────────────────────────────────────────

/** Streams a readable into a file (bounded by the caller's maxBytes upstream). */
async function streamToFile(source: NodeJS.ReadableStream, destPath: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const out = fs.createWriteStream(destPath);
    // pipe() alone does the writing — a manual 'data' listener would double-write.
    source.on('error', reject);
    out.on('finish', resolve);
    out.on('error', reject);
    source.pipe(out, { end: true });
  });
}

/** True when the stored BYTES are an MMDB database (magic header check). */
async function sniffMmdb(filePath: string): Promise<boolean> {
  return (await sniffContainer(filePath)) === 'mmdb';
}

async function loadMmdbFromPath(p: string, fileId: string, sha256: string): Promise<LoadedDb> {
  // The Reader takes the whole file as an in-memory Buffer.
  const buf = await fsp.readFile(p);
  return { fileId, sha256, kind: 'mmdb', reader: new MmdbReader(buf) };
}

/** Builds a RangeDb from a MaxMind Country CSV bundle (Blocks-* + Locations-*). */
async function loadMaxMindBundle(csvFiles: string[]): Promise<RangeDb> {
  const base = (p: string) => path.basename(p);
  // English locations member first, then any localized one.
  const locFile =
    csvFiles.find((p) => /locations.*-en\.csv$/i.test(base(p))) ??
    csvFiles.find((p) => /locations/i.test(base(p)));
  if (!locFile) throw new Error('CSV bundle has no Locations member — cannot resolve geoname ids');
  const locations = await loadLocationsJoin(locFile);

  const blocks = csvFiles.filter((p) => p !== locFile && /blocks/i.test(base(p)));
  if (blocks.length === 0) throw new Error(`unrecognized CSV bundle layout in ${csvFiles.map(base).join(', ')}`);

  // Family comes from the DATA (first parseable network cell), not the name.
  // NOTE: never `entries.push(...part)` here — a real Blocks-IPv6 file carries
  // millions of rows and spreading them into one call exceeds V8's argument
  // limit ("Maximum call stack size exceeded").
  const parts = await Promise.all(blocks.map((b) => collectEntriesFromFile(b, locations)));
  return buildRangeDb(parts.flat());
}

/**
 * Reads the pointer rows DIRECTLY from system_settings — deliberately NOT via
 * getEffectiveValues(). The worker writes `geoipActiveFileId` with a raw SQL
 * upsert and busts its OWN module instance's settings cache, but another
 * replica's 5 s TTL cache can still hold the previous pointer. A direct read is
 * cheap (3 rows) and always fresh; a short in-process snapshot bounds it to at
 * most one query per POINTER_TTL_MS even when a top-talkers request fans out
 * hundreds of concurrent lookups. The worker calls resetGeoIpCache() after each
 * successful store, so the same process picks up a new file immediately.
 */
const POINTER_TTL_MS = 2_000;
let pointerSnap: { at: number; enabled: boolean; fileId: string; csvFormat: CsvFormat } | null = null;

/** Normalizes a raw geoipCsvFormat value (raw SQL can bypass the registry pattern). */
function normalizeCsvFormat(v: unknown): CsvFormat {
  const s = String(v ?? '').trim();
  return (['auto', 'dpip', 'ip2location-lite', 'cidr', 'maxmind-blocks'] as const).includes(s as CsvFormat)
    ? (s as CsvFormat)
    : 'auto';
}

async function readActivePointer(): Promise<{ enabled: boolean; fileId: string; csvFormat: CsvFormat }> {
  if (pointerSnap && Date.now() - pointerSnap.at < POINTER_TTL_MS) return pointerSnap;
  try {
    const res = await pool.query(
      `SELECT "key", value FROM system_settings WHERE "key" IN ('geoipEnabled','geoipActiveFileId','geoipCsvFormat')`
    );
    let enabled = true; // default-on — matches the registry descriptor
    let fileId = '';
    let csvFormat: CsvFormat = 'auto';
    for (const row of res.rows) {
      if (row.key === 'geoipEnabled') enabled = String(row.value).trim() !== 'false';
      else if (row.key === 'geoipActiveFileId') fileId = String(row.value ?? '').trim();
      else if (row.key === 'geoipCsvFormat') csvFormat = normalizeCsvFormat(row.value);
    }
    pointerSnap = { at: Date.now(), enabled, fileId, csvFormat };
    return pointerSnap;
  } catch {
    return { enabled: false, fileId: '', csvFormat: 'auto' }; // DB hiccup — degrade (not snapshotted)
  }
}

async function ensureLoaded(): Promise<LoadedDb | null> {
  const pointer = await readActivePointer();
  if (!pointer.enabled) return null;
  const fileId = pointer.fileId;
  if (!fileId) return null;

  if (loaded && loaded.fileId === fileId) return loaded;
  if (loadingPromise) return loadingPromise;

  loadingPromise = (async (): Promise<LoadedDb | null> => {
    const opened = await openRepoFile(fileId);
    if (!opened) throw new Error(`active geoip file ${fileId} is missing from the repository`);

    await streamToFile(opened.stream, TMP_PATH);

    const sha256 = opened.entry.sha256;
    // Layout preference for STANDALONE CSVs — bundle members are always
    // MaxMind Blocks by construction, so loadMaxMindBundle ignores it.
    const prefer = pointer.csvFormat;
    let db: LoadedDb;
    try {
      const container = await sniffContainer(TMP_PATH);

      if (container === 'mmdb') {
        db = await loadMmdbFromPath(TMP_PATH, fileId, sha256);
      } else if (container === 'zip' || (container === 'gzip' && (await gunzipIsTar(TMP_PATH)))) {
        // Multi-member archive — an MMDB member wins (GeoLite2-City.tar.gz ships
        // the .mmdb plus license text), one CSV parses standalone, several form
        // a MaxMind Country bundle.
        const members = await extractMembers(TMP_PATH, container === 'zip' ? 'zip' : 'gzip');
        const mmdbMember = (await Promise.all(members.map(async (p) => ((await sniffMmdb(p)) ? p : null)))).find(Boolean);
        if (mmdbMember) {
          db = await loadMmdbFromPath(mmdbMember, fileId, sha256);
        } else {
          const csvs = members.filter((p) => /\.csv$/i.test(path.basename(p)));
          if (csvs.length === 1) {
            db = { fileId, sha256, kind: 'range', range: buildRangeDb(await collectEntriesFromFile(csvs[0], null, prefer)) };
          } else if (csvs.length > 1) {
            db = { fileId, sha256, kind: 'range', range: await loadMaxMindBundle(csvs) };
          } else {
            throw new Error('archive contains no parseable member (expected .mmdb or .csv)');
          }
        }
      } else if (container === 'gzip') {
        // Single-file gzip (e.g. ipinfo lite.csv.gz) — gunzip, re-detect payload.
        await gunzipFile(TMP_PATH, INNER_PATH);
        const innerKind = await sniffContainer(INNER_PATH);
        if (innerKind === 'mmdb') {
          db = await loadMmdbFromPath(INNER_PATH, fileId, sha256);
        } else {
          db = { fileId, sha256, kind: 'range', range: buildRangeDb(await collectEntriesFromFile(INNER_PATH, null, prefer)) };
        }
      } else {
        // Plain CSV — detect layout from header + first data row.
        db = { fileId, sha256, kind: 'range', range: buildRangeDb(await collectEntriesFromFile(TMP_PATH, null, prefer)) };
      }

      // A range DB with no usable ranges means the payload wasn't what we
      // expected (e.g. a mis-detected binary parsed as CSV) — fail loudly so
      // lookups degrade to null-with-warn instead of silently answering "no".
      if (db.kind === 'range' && db.range.v4 === undefined && db.range.v6 === undefined) {
        throw new Error('database parsed with zero usable ranges (unrecognized layout?)');
      }
    } catch (err) {
      await fsp.rm(WORK_DIR, { recursive: true, force: true }).catch(() => undefined);
      await fsp.unlink(INNER_PATH).catch(() => undefined);
      throw err;
    }

    // Temp artifacts are consumed — drop them (the Reader holds the mmdb bytes).
    await fsp.rm(WORK_DIR, { recursive: true, force: true }).catch(() => undefined);
    await fsp.unlink(INNER_PATH).catch(() => undefined);
    await fsp.unlink(TMP_PATH).catch(() => undefined);

    // A new file is active — any cached per-IP results are stale.
    resultCache.clear();
    loaded = db;
    return db;
  })().finally(() => { loadingPromise = null; });

  return loadingPromise;
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Resolve an IP literal to a GeoIP result. Returns `null` when the IP isn't a
 * plain literal, no database is active/loaded, or the DB has no entry for it.
 * Never throws. Positive results cache 10 min (cleared on file change);
 * negatives are re-evaluated so a newly fetched database can answer them.
 */
export async function lookupGeoIp(ip: string): Promise<GeoResult | null> {
  const family = ipFamily(ip); // SDK parse doubles as literal validation
  if (!family) return null;

  const hit = resultCache.get(ip);
  if (hit && Date.now() - hit.at < RESULT_TTL_MS) return hit.res;

  let db: LoadedDb | null = null;
  try {
    db = await ensureLoaded();
  } catch (err) {
    // eslint-disable-next-line no-console
    console.warn(`[geoip] failed to load active database:`, (err as Error).message);
    return null;
  }
  if (!db) return null;

  let res: GeoResult | null = null;
  try {
    if (db.kind === 'mmdb') {
      res = mmdbLookup(db.reader, ip);
    } else if (family === 'v4' && db.range.v4) {
      const n = sdkIpv4ToInt(ip); // validated non-null by ipFamily above
      res = n !== null ? rangeLookupV4(db.range.v4, db.range.pool, n) : null;
    } else if (family === 'v6' && db.range.v6) {
      const b = ipv6ToBigInt(ip);
      res = b !== null ? rangeLookupV6(db.range.v6, db.range.pool, b) : null;
    }
  } catch (err) {
    // eslint-disable-next-line no-console
    console.warn(`[geoip] lookup failed for ${ip}:`, (err as Error).message);
    res = null;
  }

  // Cache POSITIVE results only. A negative ("IP not in this database") is
  // re-evaluated on every call: the active file can change at any time, and a
  // cached null would survive until TTL even though the NEW database might
  // know the IP (e.g. an MMDB without it replaced by a CSV that does). The
  // re-check is cheap — ensureLoaded returns the in-memory DB instantly when
  // the pointer is unchanged, and the lookup itself is a sync read / binary
  // search.
  if (res) {
    resultCache.set(ip, { res, at: Date.now() });
    pruneResultCache();
  }
  return res;
}

/**
 * Drop the loaded DB, result cache and pointer snapshot — forces a fresh read
 * of `geoipActiveFileId` + reload on the next lookup. The geoip worker calls
 * this after each successful store so THIS process switches to the new file
 * immediately (other replicas follow within POINTER_TTL_MS). Also exported as a
 * test hook.
 */
export function resetGeoIpCache(): void {
  loaded = null;
  loadingPromise = null;
  pointerSnap = null;
  resultCache.clear();
}
