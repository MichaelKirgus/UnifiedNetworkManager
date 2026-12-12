/**
 * Unit tests for the filesystem-agnostic storage I/O contract
 * (`@unm/plugin-sdk/storageIo`). Pure logic: /proc parsers + disk rate math.
 * No exec, no network, no child_process.
 *
 * The diskstats / proc-stat / meminfo fixtures are transcribed VERBATIM from a
 * real TrueNAS box (kernel 6.18-based, captured 2026-12-12 —
 * plugins/ix-truenas/test/fixtures/storageio/). Repo rule: parsers are written
 * against captured bytes, never implementation assumptions.
 */

import {
  parseDiskstats,
  parseProcStatCpu,
  parseMemAvailable,
  diskIoDelta,
  createDiskRateState,
  diskRates,
  evictStaleDiskState,
  parseArcstats,
  createCacheRateState,
  cacheStats,
  storageIoDescriptors,
  DiskCounters,
} from './storageIo';

// --- /proc/diskstats fixtures ------------------------------------------------
// Real rows from the target box. Kernel >= 5.5 emits 20 fields per line
// (14 base + 4 discard + 2 flush appended); kernel 4.18–5.4 emits 18; older
// kernels 14. The parser reads by 1-indexed token position ($4,$6,$8,$10,
// $13,$14) and must accept all three layouts — the appended fields do not
// shift the base indices.
const DISKSTATS_FIXTURE = [
  // 20-field rows (verbatim capture): major minor name + 17 stats
  '  8       0 sda 50534478 8980 2519009552 266823621 900154013 5270347 47097443632 2187749541 0 1275337540 3403846980 0 0 0 0 8546879 949273816',
  '  65      96 sdw 43193148 12887 10275325732 32997741 196286153 692676 5956355424 59817182 0 70104016 117381346 0 0 0 0 6347167 24566422',
  // synthetic 18-field row (kernel 4.18–5.4: discard fields, no flush yet)
  '  8       1 sdb 100 10 2000 500 50 5 1000 200 0 300 350 1 0 100 50',
  // synthetic 14-field row (pre-4.18 kernel)
  '  8       2 sdc 200 20 4000 600 60 6 2000 300 0 400 500',
  '',
  'not a diskstats line',
].join('\n');

// --- /proc/stat fixture (verbatim aggregate line + per-cpu noise) ------------
const PROC_STAT_FIXTURE = [
  'cpu  6897888231 2867532 3638303976 19501677467 1406862222 0 426900126 0 1209602716 0',
  'cpu0 182812653 187183 105294624 640413117 52094793 0 31391475 0 84128874 0',
  'cpu1 174628290 155978 94356176 670978020 45375016 0 26622702 0 86404927 0',
  'intr 12345 0 0',
].join('\n');

// --- /proc/meminfo fixture (verbatim capture) --------------------------------
const MEMINFO_FIXTURE = 'MemTotal:       528245112 kB\nMemAvailable:   186412200 kB\n';

// --- synthetic counter sets for the rate math -------------------------------
const PREV: DiskCounters = { readOps: 100, readSectors: 1000, writeOps: 50, writeSectors: 500, msDoingIo: 300, weightedMs: 350 };
const CURR: DiskCounters = { readOps: 200, readSectors: 3000, writeOps: 100, writeSectors: 1500, msDoingIo: 800, weightedMs: 1000 };
const OTHER_PREV: DiskCounters = { readOps: 10, readSectors: 100, writeOps: 5, writeSectors: 50, msDoingIo: 30, weightedMs: 35 };
const OTHER_CURR: DiskCounters = { readOps: 30, readSectors: 400, writeOps: 15, writeSectors: 250, msDoingIo: 90, weightedMs: 110 };

describe('parseDiskstats', () => {
  const m = parseDiskstats(DISKSTATS_FIXTURE);

  it('keys rows by kernel device name and skips junk/blank lines', () => {
    expect(m.size).toBe(4);
    expect(m.has('sda')).toBe(true);
    expect(m.has('sdw')).toBe(true);
    expect(m.has('')).toBe(false);
  });

  it('reads fields $4,$6,$8,$10,$13,$14 from a 20-field row (verbatim fixture)', () => {
    expect(m.get('sda')).toEqual({
      readOps: 50534478,
      readSectors: 2519009552,
      writeOps: 900154013,
      writeSectors: 47097443632,
      msDoingIo: 1275337540,
      weightedMs: 3403846980,
    });
    expect(m.get('sdw')).toEqual({
      readOps: 43193148,
      readSectors: 10275325732,
      writeOps: 196286153,
      writeSectors: 5956355424,
      msDoingIo: 70104016,
      weightedMs: 117381346,
    });
  });

  it('parses 18-field (discard, no flush) rows with the same indices', () => {
    expect(m.get('sdb')).toEqual({
      readOps: 100, readSectors: 2000, writeOps: 50, writeSectors: 1000, msDoingIo: 300, weightedMs: 350,
    });
  });

  it('parses legacy 14-field rows', () => {
    expect(m.get('sdc')).toEqual({
      readOps: 200, readSectors: 4000, writeOps: 60, writeSectors: 2000, msDoingIo: 400, weightedMs: 500,
    });
  });

  it('skips lines with fewer than 14 fields or non-numeric counters', () => {
    const m2 = parseDiskstats('8 0 sdd 1 2 3\n8 0 sx x a b c\n');
    expect(m2.size).toBe(0);
  });
});

describe('parseProcStatCpu', () => {
  it('sums the aggregate cpu line and picks iowait as the 5th field', () => {
    expect(parseProcStatCpu(PROC_STAT_FIXTURE)).toEqual({
      iowaitTicks: 1406862222,
      totalTicks: 33084102270, // 6897888231+2867532+3638303976+19501677467+1406862222+0+426900126+0+1209602716+0
    });
  });

  it('does not confuse per-cpu lines (cpu0/cpu1) with the aggregate', () => {
    expect(parseProcStatCpu('cpu0 1 2 3 4 5\nintr 9\n')).toBeNull();
  });

  it('returns null when no aggregate cpu line exists', () => {
    expect(parseProcStatCpu('')).toBeNull();
  });
});

describe('parseMemAvailable', () => {
  it('converts kB to bytes from the fixture', () => {
    expect(parseMemAvailable(MEMINFO_FIXTURE)).toBe(186412200 * 1024);
  });

  it('returns null when MemAvailable is absent', () => {
    expect(parseMemAvailable('MemTotal:       528245112 kB\nMemFree: 100 kB\n')).toBeNull();
  });
});

describe('diskIoDelta', () => {
  it('computes Bps/IOPS/wait/util from two counter sets 10s apart', () => {
    const row = diskIoDelta('sda', PREV, CURR, 10);
    expect(row).not.toBeNull();
    expect(row!.name).toBe('sda');
    expect(row!.readBps).toBe((3000 - 1000) * 512 / 10); // 102400 — sectors are ALWAYS 512 B
    expect(row!.writeBps).toBe((1500 - 500) * 512 / 10); // 51200
    expect(row!.readIops).toBe(100 / 10);
    expect(row!.writeIops).toBe(50 / 10);
    expect(row!.avgWaitMs).toBeCloseTo((1000 - 350) / ((200 - 100) + (100 - 50)), 6); // Δweighted/Δops
    expect(row!.utilPct).toBeCloseTo((800 - 300) / (10 * 1000) * 100, 6); // 5%
  });

  it('returns null when the window is not positive', () => {
    expect(diskIoDelta('sda', PREV, CURR, 0)).toBeNull();
    expect(diskIoDelta('sda', PREV, CURR, -5)).toBeNull();
  });

  it('returns null when ANY counter went backwards (reset/wrap)', () => {
    const reset: DiskCounters = { ...CURR, readOps: PREV.readOps - 1 };
    expect(diskIoDelta('sda', PREV, reset, 10)).toBeNull();
    const resetMs: DiskCounters = { ...CURR, msDoingIo: PREV.msDoingIo - 1 };
    expect(diskIoDelta('sda', PREV, resetMs, 10)).toBeNull();
  });

  it('avgWaitMs is null when no ops completed in the window', () => {
    const noOps: DiskCounters = { ...PREV, readOps: 100, writeOps: 50, readSectors: 2000, writeSectors: 900 };
    const row = diskIoDelta('sda', PREV, noOps, 10);
    expect(row!.avgWaitMs).toBeNull();
    expect(row!.readBps).toBe((2000 - 1000) * 512 / 10); // other rates still computed
  });

  it('clamps utilPct to 0..100', () => {
    const huge: DiskCounters = { ...PREV, msDoingIo: PREV.msDoingIo + 50000 }; // 50s of IO in a 10s window
    expect(diskIoDelta('sda', PREV, huge, 10)!.utilPct).toBe(100);
  });
});

describe('diskRates', () => {
  it('FIRST CALL: every row carries its name but all rates are null', () => {
    const state = createDiskRateState();
    const rows = diskRates(state, new Map([['sda', PREV], ['sdb', OTHER_PREV]]), 1000);
    expect(rows.map((r) => r.name)).toEqual(['sda', 'sdb']); // sorted by name
    for (const r of rows) {
      expect(r.readBps).toBeNull();
      expect(r.writeBps).toBeNull();
      expect(r.readIops).toBeNull();
      expect(r.writeIops).toBeNull();
      expect(r.avgWaitMs).toBeNull();
      expect(r.utilPct).toBeNull();
    }
  });

  it('SECOND CALL with advanced counters yields non-null rates', () => {
    const state = createDiskRateState();
    diskRates(state, new Map([['sda', PREV]]), 1000);
    const rows = diskRates(state, new Map([['sda', CURR]]), 11000);
    expect(rows).toHaveLength(1);
    expect(rows[0].readBps).toBe(102400);
    expect(rows[0].writeIops).toBe(5);
  });

  it('a disk whose counters went backwards is skipped this cycle (baseline refreshed)', () => {
    const state = createDiskRateState();
    diskRates(state, new Map([['sda', PREV], ['sdb', OTHER_PREV]]), 1000);
    const rows = diskRates(
      state,
      new Map([['sda', CURR], ['sdb', { ...OTHER_PREV, readOps: 1 }]]), // sdb went backwards
      11000,
    );
    expect(rows.map((r) => r.name)).toEqual(['sda']); // sdb skipped
    // baseline for sdb was refreshed to the reset value — next sample computes against it
    const rows2 = diskRates(state, new Map([['sdb', { ...OTHER_PREV, readOps: 2, readSectors: 200 }]]), 21000);
    expect(rows2.map((r) => r.name)).toEqual(['sdb']);
    expect(rows2[0].readBps).toBe((200 - 100) * 512 / 10);
  });

  it('a disk present in prev but gone from curr disappears from output and prev', () => {
    const state = createDiskRateState();
    diskRates(state, new Map([['sda', PREV], ['sdb', OTHER_PREV]]), 1000);
    const rows = diskRates(state, new Map([['sda', CURR]]), 11000);
    expect(rows.map((r) => r.name)).toEqual(['sda']);
    expect(state.prev.has('sdb')).toBe(false); // pruned — no unbounded growth
  });

  it('a disk new to curr gets a null-rate row (baseline established)', () => {
    const state = createDiskRateState();
    diskRates(state, new Map([['sda', PREV]]), 1000);
    const rows = diskRates(state, new Map([['sda', CURR], ['sdc', OTHER_PREV]]), 11000);
    const sdc = rows.find((r) => r.name === 'sdc');
    expect(sdc).toBeDefined();
    expect(sdc!.readBps).toBeNull();
  });

  it('same timestamp twice: second call returns null rates (no positive window)', () => {
    const state = createDiskRateState();
    diskRates(state, new Map([['sda', PREV]]), 1000);
    const rows = diskRates(state, new Map([['sda', CURR]]), 1000);
    expect(rows[0].readBps).toBeNull();
  });
});

describe('evictStaleDiskState', () => {
  it('clears the state when unseen for more than 2h', () => {
    const state = createDiskRateState();
    state.prev.set('sda', PREV);
    state.lastAt = 1000;
    evictStaleDiskState(state, 1000 + 2 * 60 * 60 * 1000 + 1);
    expect(state.prev.size).toBe(0);
  });

  it('keeps the state within the 2h window (boundary: exactly 2h is kept)', () => {
    const state = createDiskRateState();
    state.prev.set('sda', PREV);
    state.lastAt = 1000;
    evictStaleDiskState(state, 1000 + 2 * 60 * 60 * 1000);
    expect(state.prev.size).toBe(1);
  });
});

// --- ZFS kstat (arcstats) fixtures ------------------------------------------
// Verbatim subset of the production capture (plugins/ix-truenas/test/fixtures/
// storageio/arcstats.txt): the 2-line kstat header, every key the parser
// surfaces, and a type-3 row (memory_available_bytes) proving the type column
// is NOT a filter. Junk lines appended below the real data.
const ARC_FIXTURE = [
  '24 1 0x01 147 39984 14385044262 10349008414457940',
  'name                            type data',
  'hits                            4    138646616206',
  'iohits                          4    15366118',
  'misses                          4    1027837589',
  'c                               4    214748364800',
  'c_min                           4    16903843584',
  'c_max                           4    214748364800',
  'size                            4    209664603096',
  'l2_size                         4    0',
  'l2_hits                         4    0',
  'l2_misses                       4    0',
  'evict_skip                      4    5163835',
  'evict_not_enough                4    264963',
  'deleted                         4    847578681',
  'mutex_miss                      4    443874',
  'memory_available_bytes          3    147953351936',
  'mfu_hits                        4    129195265208',
  'mru_hits                        4    8137034916',
  '',
  'garbage line without types',
  'notanum x y',
].join('\n');

describe('parseArcstats', () => {
  const arc = parseArcstats(ARC_FIXTURE);

  it('parses the headline keys from the verbatim capture', () => {
    expect(arc.hits).toBe(138646616206);
    expect(arc.misses).toBe(1027837589);
    expect(arc.size).toBe(209664603096);
    expect(arc.c).toBe(214748364800);
    expect(arc.c_max).toBe(214748364800);
  });

  it('accepts non-4 kstat types (type column is not a filter)', () => {
    expect(arc.memory_available_bytes).toBe(147953351936); // type 3 row
  });

  it('skips the kstat header, column header, and junk lines', () => {
    expect(arc['24']).toBeUndefined();
    expect(arc.name).toBeUndefined();
    expect(arc.garbage).toBeUndefined();
    expect(arc.notanum).toBeUndefined();
    expect(arc['']).toBeUndefined();
  });

  it('surfaces L2ARC + eviction counters as plain numbers', () => {
    expect(arc.l2_size).toBe(0);
    expect(arc.evict_skip).toBe(5163835);
    expect(arc.evict_not_enough).toBe(264963);
  });
});

describe('cacheStats', () => {
  const ARC = parseArcstats(ARC_FIXTURE);

  it('FIRST CALL: hitRatio null but size/max set (Review Focus 5 baseline)', () => {
    const state = createCacheRateState();
    const stats = cacheStats(state, ARC, 1000);
    expect(stats).not.toBeNull();
    expect(stats!.kind).toBe('zfs');
    expect(stats!.sizeBytes).toBe(209664603096);
    expect(stats!.maxBytes).toBe(214748364800);
    expect(stats!.hitRatio).toBeNull();
  });

  it('SECOND CALL: hitRatio = Δhits/(Δhits+Δmisses)', () => {
    const state = createCacheRateState();
    cacheStats(state, ARC, 1000);
    const advanced = { ...ARC, hits: ARC.hits + 1000, misses: ARC.misses + 250 };
    const stats = cacheStats(state, advanced, 11000);
    expect(stats!.hitRatio).toBeCloseTo(1000 / 1250, 10); // 0.8
  });

  it('zero delta → hitRatio null', () => {
    const state = createCacheRateState();
    cacheStats(state, ARC, 1000);
    const stats = cacheStats(state, { ...ARC }, 11000); // identical counters
    expect(stats!.hitRatio).toBeNull();
  });

  it('counter reset (hits backwards) → hitRatio null, baseline refreshed', () => {
    const state = createCacheRateState();
    cacheStats(state, ARC, 1000);
    const reset: Record<string, number> = { ...ARC, hits: ARC.hits - 1 };
    expect(cacheStats(state, reset, 11000)!.hitRatio).toBeNull();
    // baseline is now the reset value — next sample computes against it
    const after = { ...ARC, hits: reset.hits + 500, misses: reset.misses + 500 };
    expect(cacheStats(state, after, 12000)!.hitRatio).toBeCloseTo(0.5, 10);
  });

  it('c = 0 (unlimited) → maxBytes null', () => {
    const stats = cacheStats(createCacheRateState(), { ...ARC, c: 0 }, 1000);
    expect(stats!.maxBytes).toBeNull();
  });

  it('arc missing size or c → returns null (caller omits the cache block)', () => {
    expect(cacheStats(createCacheRateState(), { c: 100, hits: 5, misses: 5 }, 1000)).toBeNull();
    expect(cacheStats(createCacheRateState(), { size: 100 }, 1000)).toBeNull();
    expect(cacheStats(createCacheRateState(), {}, 1000)).toBeNull();
  });

  it('hits/misses absent → hitRatio null but sizeBytes still set', () => {
    const stats = cacheStats(createCacheRateState(), { size: 123, c: 456 }, 1000);
    expect(stats!.sizeBytes).toBe(123);
    expect(stats!.hitRatio).toBeNull();
  });

  it('extra carries the eviction/L2ARC counters when present', () => {
    const stats = cacheStats(createCacheRateState(), ARC, 1000);
    expect(stats!.extra).toMatchObject({ l2_size: 0, evict_skip: 5163835, evict_not_enough: 264963, deleted: 847578681, mutex_miss: 443874 });
  });
});

describe('storageIoDescriptors', () => {
  const desc = storageIoDescriptors();
  const byKey = new Map(desc.map((d) => [d.key, d]));

  it('emits exactly the six storage-io keys', () => {
    expect(desc).toHaveLength(6);
    expect([...byKey.keys()].sort()).toEqual([
      'storage.io.cacheHitRatio',
      'storage.io.cacheSize',
      'storage.io.disks',
      'storage.io.volumes',
      'storage.io.zfs',
      'system.iowaitPct',
    ]);
  });

  it('table descriptors carry the exact column sets and Storage group', () => {
    expect(byKey.get('storage.io.disks')).toMatchObject({
      visualization: 'table',
      group: 'Storage',
      columns: ['Disk', 'Read', 'Write', 'Read IOPS', 'Write IOPS', 'Wait ms', 'Util %'],
    });
    expect(byKey.get('storage.io.volumes')).toMatchObject({
      visualization: 'table',
      group: 'Storage',
      columns: ['Volume', 'Read', 'Write'],
    });
    expect(byKey.get('storage.io.zfs')).toMatchObject({
      visualization: 'table',
      group: 'Storage',
      columns: ['Pool', 'Read errors', 'Write errors', 'Checksum errors', 'Data errors', 'Scrub'],
    });
  });

  it('gauges: cacheHitRatio 0–100 %, cacheSize bytes-formatted, iowaitPct 0–100 %', () => {
    expect(byKey.get('storage.io.cacheHitRatio')).toMatchObject({
      visualization: 'gauge', min: 0, max: 100, unit: '%', group: 'Storage',
    });
    expect(byKey.get('storage.io.cacheSize')).toMatchObject({
      visualization: 'gauge', unit: 'bytes', format: 'bytes', group: 'Storage',
    });
    expect(byKey.get('system.iowaitPct')).toMatchObject({
      visualization: 'gauge', min: 0, max: 100, unit: '%', group: 'System',
    });
  });
});