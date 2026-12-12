/**
 * Task 5 — ZFS backend collector tests.
 *
 * Fixtures are the REAL captures from test/fixtures/storageio/ (ground truth
 * from the target box, kernel 6.18-based). Synthetic sections cover shapes
 * the fixtures don't contain (error counters, unresolvable members).
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import {
  buildCollectorScript,
  parseCollectorOutput,
  parseDevpaths,
  parseZpoolStatus,
  resolvePoolDisks,
  createStorageIoTrackers,
  collectStorageIoSnapshot,
  storageIoEmission,
  type ZfsPoolDetail,
} from '../src/storageIo';
import { diskRates, type DiskCounters, type FsIoSnapshot } from '@unm/plugin-sdk';

const FIX = (name: string): string => readFileSync(join(__dirname, 'fixtures', 'storageio', name), 'utf8');

// ---------------------------------------------------------------------------
// buildCollectorScript
// ---------------------------------------------------------------------------

describe('buildCollectorScript', () => {
  const script = buildCollectorScript();

  it('contains the SEVEN section markers', () => {
    for (const m of ['DISKSTATS', 'PROCSTAT', 'MEMINFO', 'ARCSTATS', 'ZPOOLSTATUS', 'DEVPATHS', 'SYSBLOCK']) {
      expect(script).toContain(`---${m}---`);
    }
  });

  it('probes arcstats paths in order with a fallback', () => {
    expect(script).toContain('/proc/spl/kstat/zfs/arcstats');
    expect(script).toContain('/sys/kernel/spl/zfs/arcstats');
    // first candidate must appear before the fallback
    expect(script.indexOf('/proc/spl/kstat/zfs/arcstats')).toBeLessThan(
      script.indexOf('/sys/kernel/spl/zfs/arcstats'),
    );
  });

  it('resolves devpaths with readlink -f', () => {
    expect(script).toContain('readlink -f');
  });

  it('is strictly read-only (no write commands, zpool status only)', () => {
    // stderr redirects to /dev/null are read-only plumbing — strip them, then
    // assert no other redirection operator survives.
    const stripped = script.replace(/2>\/dev\/null/g, '');
    expect(stripped).not.toContain('>');
    expect(script).not.toMatch(/\brm\b/);
    expect(script).not.toMatch(/\bmkfs\b/);
    expect(script).not.toMatch(/\bdd\b/);
    expect(script).not.toMatch(/\btee\b/);
    expect(script).not.toMatch(/\bzpool\s+(create|destroy|online|offline|replace|clear|attach|detach|add|remove|upgrade|export|import|reguid|detach)\b/);
    const zpoolCalls = [...script.matchAll(/\bzpool\s+(\S+)/g)].map((m) => m[1]);
    expect(zpoolCalls.length).toBeGreaterThan(0);
    expect(zpoolCalls.every((c) => c === 'status')).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// parseCollectorOutput / parseDevpaths
// ---------------------------------------------------------------------------

function sections(parts: Record<string, string>): string {
  const order = ['DISKSTATS', 'PROCSTAT', 'MEMINFO', 'ARCSTATS', 'ZPOOLSTATUS', 'DEVPATHS', 'SYSBLOCK'];
  return order.map((m) => `---${m}---\n${parts[m] ?? ''}`).join('\n');
}

describe('parseCollectorOutput', () => {
  it('splits sectioned text into all seven fields', () => {
    const out = parseCollectorOutput(
      sections({
        DISKSTATS: 'diskstats-body',
        PROCSTAT: 'procstat-body',
        MEMINFO: 'meminfo-body',
        ARCSTATS: 'arcstats-body',
        ZPOOLSTATUS: 'zpoolstatus-body',
        DEVPATHS: 'devpaths-body',
        SYSBLOCK: 'sysblock-body',
      }),
    );
    expect(out.diskstats).toBe('diskstats-body');
    expect(out.procStat).toBe('procstat-body');
    expect(out.meminfo).toBe('meminfo-body');
    expect(out.arcstats).toBe('arcstats-body');
    expect(out.zpoolStatus).toBe('zpoolstatus-body');
    expect(out.devpaths).toBe('devpaths-body');
    expect(out.sysblock).toBe('sysblock-body');
  });

  it('empty ARCSTATS section → arcstats null', () => {
    const out = parseCollectorOutput(sections({ DISKSTATS: 'x', ARCSTATS: '' }));
    expect(out.arcstats).toBeNull();
    expect(out.diskstats).toBe('x');
  });

  it('missing sections → empty strings, arcstats null', () => {
    const out = parseCollectorOutput('---DISKSTATS---\nonly\n');
    expect(out.diskstats).toBe('only');
    expect(out.procStat).toBe('');
    expect(out.arcstats).toBeNull();
  });
});

describe('parseDevpaths', () => {
  it('parses TAB-separated path→resolved pairs', () => {
    const m = parseDevpaths('/dev/disk/by-partuuid/u1\t/dev/sda\n/dev/disk/by-partuuid/u2\t/dev/sdb\n');
    expect(m.get('/dev/disk/by-partuuid/u1')).toBe('/dev/sda');
    expect(m.get('/dev/disk/by-partuuid/u2')).toBe('/dev/sdb');
  });

  it('skips malformed lines (no TAB)', () => {
    const m = parseDevpaths('garbage-line\n/dev/x\t/dev/y\n');
    expect(m.size).toBe(1);
    expect(m.get('/dev/x')).toBe('/dev/y');
  });
});

// ---------------------------------------------------------------------------
// parseZpoolStatus — against the REAL fixture
// ---------------------------------------------------------------------------

describe('parseZpoolStatus (fixture)', () => {
  const pools = parseZpoolStatus(FIX('zpool-status.txt'));

  it('finds all three pools', () => {
    expect([...pools.keys()].sort()).toEqual(['DATA01', 'VIRTUALIZATION01', 'boot-pool']);
  });

  it('"errors: No known data errors" → all-zero error counts', () => {
    for (const [name, d] of pools) {
      expect({ pool: name, ...d }).toMatchObject({
        readErrors: 0,
        writeErrors: 0,
        checksumErrors: 0,
        dataErrors: 0,
      });
    }
  });

  it('parses the scrub scan line', () => {
    expect(pools.get('DATA01')!.scrub).toContain('scrub repaired 0B');
    expect(pools.get('DATA01')!.scrub).toContain('14:39:23');
    expect(pools.get('VIRTUALIZATION01')!.scrub).toContain('01:44:58');
    expect(pools.get('boot-pool')!.scrub).toContain('00:05:03');
  });

  it('collects DATA01 by-partuuid member paths; REMOVED numeric-id line skipped', () => {
    const members = pools.get('DATA01')!.memberPaths;
    // raidz3-0: 8 + raidz3-1: 8 + raidz3-2: 7 ONLINE = 23 (the REMOVED slot
    // carries a numeric vdev id, no /dev/ path of its own).
    expect(members).toHaveLength(23);
    expect(members.every((p) => p.startsWith('/dev/disk/by-partuuid/'))).toBe(true);
    expect(members.some((p) => p.includes('18321890912693855095'))).toBe(false);
    // the "was /dev/disk/by-partuuid/83c4ffe0…" suffix of the REMOVED line
    // must NOT resurrect the removed disk as a member.
    expect(members.some((p) => p.includes('83c4ffe0'))).toBe(false);
  });

  it('boot-pool memberPaths are the direct device paths', () => {
    expect(pools.get('boot-pool')!.memberPaths.sort()).toEqual(['/dev/sdad3', '/dev/sdw3']);
  });

  it('does not throw on a pool with no config section', () => {
    const pools2 = parseZpoolStatus('  pool: weird\n state: FAULTED\nerrors: No known data errors\n');
    expect(pools2.get('weird')!.memberPaths).toEqual([]);
    expect(pools2.get('weird')!.scrub).toBeNull();
  });
});

describe('parseZpoolStatus — error counters (synthetic)', () => {
  it('parses numeric error counts from the errors line', () => {
    const pools = parseZpoolStatus(
      '  pool: tank\n state: ONLINE\nerrors: 15 data errors, 3 checksum errors, 2 read errors, 1 write errors\n',
    );
    expect(pools.get('tank')).toMatchObject({
      dataErrors: 15,
      checksumErrors: 3,
      readErrors: 2,
      writeErrors: 1,
    });
  });

  it('"No known data errors" → zeros even though the phrase contains "data errors"', () => {
    const pools = parseZpoolStatus('  pool: tank\n state: ONLINE\nerrors: No known data errors\n');
    expect(pools.get('tank')!.dataErrors).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// resolvePoolDisks
// ---------------------------------------------------------------------------

function detail(memberPaths: string[]): ZfsPoolDetail {
  return { readErrors: 0, writeErrors: 0, checksumErrors: 0, dataErrors: 0, scrub: null, memberPaths };
}

describe('resolvePoolDisks', () => {
  it('resolves by-partuuid via devpaths, strips partitions, drops non-sysblock names', () => {
    const pools = new Map([
      [
        'DATA01',
        detail(['/dev/disk/by-partuuid/u1', '/dev/sdw3', '/dev/nvme0n1p1', '/dev/gone', '/dev/sdab1']),
      ],
    ]);
    const devpaths = new Map([['/dev/disk/by-partuuid/u1', '/dev/sdx']]);
    const sysblock = new Set(['sdx', 'sdw', 'nvme0n1', 'sdab']);
    const out = resolvePoolDisks(pools, devpaths, sysblock);
    expect(out.get('DATA01')).toEqual(new Set(['sdx', 'sdw', 'nvme0n1', 'sdab']));
    // 'gone' → base name not in sysblock → dropped
  });

  it('nvme partition form nvme0n1p1 → nvme0n1 (synthetic)', () => {
    const pools = new Map([['P', detail(['/dev/nvme0n1p1'])]]);
    const out = resolvePoolDisks(pools, new Map(), new Set(['nvme0n1']));
    expect(out.get('P')).toEqual(new Set(['nvme0n1']));
  });

  it('whole nvme name passes through unchanged', () => {
    const pools = new Map([['P', detail(['/dev/nvme0n1'])]]);
    const out = resolvePoolDisks(pools, new Map(), new Set(['nvme0n1']));
    expect(out.get('P')).toEqual(new Set(['nvme0n1']));
  });

  it('unresolvable paths are skipped, never fatal', () => {
    const pools = new Map([['P', detail(['/dev/mapper/vg-lv', '/dev/disk/by-partuuid/missing'])]]);
    const out = resolvePoolDisks(pools, new Map(), new Set(['sda']));
    expect(out.get('P')).toEqual(new Set());
  });

  it('deduplicates members that resolve to the same whole disk', () => {
    const pools = new Map([['P', detail(['/dev/sda1', '/dev/sda2'])]]);
    const out = resolvePoolDisks(pools, new Map(), new Set(['sda']));
    expect(out.get('P')).toEqual(new Set(['sda']));
  });
});

// ---------------------------------------------------------------------------
// collectStorageIoSnapshot — fake exec, two-call rate contract
// ---------------------------------------------------------------------------

// 20-field diskstats rows (kernel >= 5.5 layout). sda/sdb are the DATA01
// members; zd240/sdw1/sr0 are NON-members that must be filtered out.
const DISKSTATS_T0 = [
  '   8       0 sda 1000 0 50000 2000 800 0 40000 1500 0 5000 9000 0 0 0 0 0',
  '   8      16 sdb 2000 0 70000 3000 400 0 20000 900 0 2000 4000 0 0 0 0 0',
  '   8       1 zd240 500 0 9000 100 10 0 500 20 0 50 80 0 0 0 0 0',
  '   8       2 sdw1 300 0 6000 50 20 0 300 10 0 30 60 0 0 0 0 0',
  '  11       0 sr0 10 0 100 1 2 0 50 2 0 5 10 0 0 0 0 0',
].join('\n');

const DISKSTATS_T1 = [
  // sda: ΔreadOps=300, ΔreadSectors=30000, ΔwriteOps=120, ΔwriteSectors=8000,
  //      ΔmsDoingIo=600, ΔweightedMs=1200 over 60 s
  '   8       0 sda 1300 0 80000 2600 920 0 48000 1600 0 5600 10200 0 0 0 0 0',
  // sdb: ΔreadOps=300, ΔreadSectors=6000, ΔwriteOps=120, ΔwriteSectors=4000,
  //      ΔmsDoingIo=300, ΔweightedMs=400 over 60 s
  '   8      16 sdb 2300 0 76000 3300 520 0 24000 1000 0 2300 4400 0 0 0 0 0',
  '   8       1 zd240 500 0 9000 100 10 0 500 20 0 50 80 0 0 0 0 0',
  '   8       2 sdw1 300 0 6000 50 20 0 300 10 0 30 60 0 0 0 0 0',
  '  11       0 sr0 10 0 100 1 2 0 50 2 0 5 10 0 0 0 0 0',
].join('\n');

const ZPOOL_STATUS_SYNTH = [
  '  pool: DATA01',
  ' state: ONLINE',
  '  scan: scrub repaired 0B in 01:00:00 with 0 errors on Sun Dec  7 01:00:00 2026',
  'config:',
  '',
  '\tNAME                                                            STATE     READ WRITE CKSUM',
  '\tDATA01                                                          ONLINE       0     0     0',
  '\t  mirror-0                                                      ONLINE       0     0     0',
  '\t    /dev/disk/by-partuuid/u1                                    ONLINE       0     0     0',
  '\t    /dev/disk/by-partuuid/u2                                    ONLINE       0     0     0',
  '\t    /dev/disk/by-partuuid/u4                                    ONLINE       0     0     0',
  '\t    12345678901234567890                                        REMOVED      0     0     0  was /dev/disk/by-partuuid/u3',
  '',
  'errors: No known data errors',
].join('\n');

const DEVPATHS_SYNTH = '/dev/disk/by-partuuid/u1\t/dev/sda\n/dev/disk/by-partuuid/u2\t/dev/sdb';
const SYSBLOCK_SYNTH = 'sda\nsdb';
const MEMINFO_SYNTH = 'MemTotal:       528245112 kB\nMemAvailable:   186412200 kB';
const PROCSTAT_T0 = 'cpu  100 20 30 4000 500 10 20 0 0 0\ncpu0 50 10 15 2000 250 5 10 0 0 0';
const PROCSTAT_T1 = 'cpu  200 40 60 8100 1100 20 40 0 0 0\ncpu0 100 20 30 4050 550 10 20 0 0 0';
const ARC_STATS = [
  'size 4 209664603096',
  'c 4 214748364800',
  'hits 4 1000000',
  'misses 4 10000',
].join('\n');
const ARC_STATS_T1 = [
  'size 4 209664603096',
  'c 4 214748364800',
  'hits 4 1000500',
  'misses 4 10050',
].join('\n');

function synthSections(opts: { diskstats: string; procStat: string; arcstats?: string }): string {
  return sections({
    DISKSTATS: opts.diskstats,
    PROCSTAT: opts.procStat,
    MEMINFO: MEMINFO_SYNTH,
    ARCSTATS: opts.arcstats ?? ARC_STATS,
    ZPOOLSTATUS: ZPOOL_STATUS_SYNTH,
    DEVPATHS: DEVPATHS_SYNTH,
    SYSBLOCK: SYSBLOCK_SYNTH,
  });
}

describe('collectStorageIoSnapshot', () => {
  const T0 = 1_000_000;
  const T1 = T0 + 60_000;

  it('first call: baseline — null rates, cache size without hitRatio, null iowait', async () => {
    const exec = async () => synthSections({ diskstats: DISKSTATS_T0, procStat: PROCSTAT_T0 });
    const trackers = createStorageIoTrackers(true, `test-first-${Math.random()}`);
    const snap = await collectStorageIoSnapshot(exec, trackers, T0);

    // ONLY pool-member whole disks survive the filter (Review Focus 6):
    // zd240 (virtual), sdw1 (partition row), sr0 (optical) are dropped.
    // u4 has no devpaths/sysblock entry → unresolvable, dropped too.
    expect(snap.disks.map((d) => d.name)).toEqual(['sda', 'sdb']);
    for (const d of snap.disks) {
      expect(d.readBps).toBeNull();
      expect(d.writeBps).toBeNull();
    }
    // volumes = per-pool sums; baseline → nulls
    expect(snap.volumes).toEqual([{ name: 'DATA01', readBps: null, writeBps: null }]);
    // cache: size/max reported, hitRatio needs a second sample
    expect(snap.cache).toMatchObject({ kind: 'zfs', sizeBytes: 209664603096, maxBytes: 214748364800, hitRatio: null });
    // system: first iowait sample → null; meminfo always parsed
    expect(snap.system).toMatchObject({ iowaitPct: null, memAvailableBytes: 186412200 * 1024 });
    // zfs detail rides along for the descriptor table
    expect(snap.zfs.get('DATA01')).toMatchObject({ readErrors: 0, dataErrors: 0 });
    expect(snap.collectedAt).toBe(new Date(T0).toISOString());
  });

  it('second call: rates non-null, volumes are member sums, hitRatio + iowait computed', async () => {
    let t = T0;
    const exec = async () =>
      synthSections({
        diskstats: t === T0 ? DISKSTATS_T0 : DISKSTATS_T1,
        procStat: t === T0 ? PROCSTAT_T0 : PROCSTAT_T1,
        arcstats: t === T0 ? ARC_STATS : ARC_STATS_T1,
      });
    const trackers = createStorageIoTrackers(true, `test-second-${Math.random()}`);

    await collectStorageIoSnapshot(exec, trackers, T0);
    t = T1;
    const snap = await collectStorageIoSnapshot(exec, trackers, T1);

    const sda = snap.disks.find((d) => d.name === 'sda')!;
    const sdb = snap.disks.find((d) => d.name === 'sdb')!;
    // sda: 30000 sectors * 512 B / 60 s = 256000 B/s read; 8000*512/60 write
    expect(sda.readBps).toBeCloseTo((30000 * 512) / 60, 6);
    expect(sda.writeBps).toBeCloseTo((8000 * 512) / 60, 6);
    expect(sda.readIops).toBeCloseTo(300 / 60, 6);
    expect(sda.writeIops).toBeCloseTo(120 / 60, 6);
    expect(sda.avgWaitMs).toBeCloseTo(1200 / 420, 6);
    expect(sda.utilPct).toBeCloseTo((600 / 60000) * 100, 6);
    expect(sdb.readBps).toBeCloseTo((6000 * 512) / 60, 6);
    // volume = sum of members
    expect(snap.volumes).toEqual([
      { name: 'DATA01', readBps: ((30000 + 6000) * 512) / 60, writeBps: ((8000 + 4000) * 512) / 60 },
    ]);
    // ARC hit ratio: Δhits 500 / (500+50) = 0.909090…
    expect(snap.cache!.hitRatio).toBeCloseTo(500 / 550, 9);
    // iowait: Δiowait 600 ticks, Δtotal 4880 ticks over the same 60 s window
    expect(snap.system!.iowaitPct).toBeCloseTo((600 / 4880) * 100, 9);
  });

  it('empty arcstats section → cache absent, disks + system still present (Review Focus 5)', async () => {
    const exec = async () => synthSections({ diskstats: DISKSTATS_T0, procStat: PROCSTAT_T0, arcstats: '' });
    const trackers = createStorageIoTrackers(true, `test-noarc-${Math.random()}`);
    const snap = await collectStorageIoSnapshot(exec, trackers, T0);
    expect(snap.cache).toBeUndefined();
    expect(snap.disks).toHaveLength(2);
    expect(snap.system).toBeDefined();
  });

  it('pool with no resolvable members → volume row with null rates (not an error)', async () => {
    const text = sections({
      DISKSTATS: DISKSTATS_T0,
      PROCSTAT: PROCSTAT_T0,
      MEMINFO: MEMINFO_SYNTH,
      ARCSTATS: ARC_STATS,
      ZPOOLSTATUS: '  pool: GHOST\n state: ONLINE\n\tNAME        STATE     READ WRITE CKSUM\n\tGHOST       ONLINE       0     0     0\n\t  mirror-0  ONLINE       0     0     0\n\t    /dev/disk/by-partuuid/nope  ONLINE  0  0  0\nerrors: No known data errors',
      DEVPATHS: '',
      SYSBLOCK: 'sda',
    });
    const exec = async () => text;
    const trackers = createStorageIoTrackers(true, `test-ghost-${Math.random()}`);
    const snap = await collectStorageIoSnapshot(exec, trackers, T0);
    expect(snap.volumes).toEqual([{ name: 'GHOST', readBps: null, writeBps: null }]);
    expect(snap.disks).toEqual([]); // no members resolvable → no disk rows
  });
});

// ---------------------------------------------------------------------------
// storageIoEmission — the pure emission-decision helper (Task 6)
// ---------------------------------------------------------------------------

describe('storageIoEmission', () => {
  const fmt = (b: number): string => `${b}B`;
  const snap: FsIoSnapshot & { zfs: Map<string, ZfsPoolDetail> } = {
    collectedAt: '2026-12-12T00:00:00.000Z',
    disks: [
      { name: 'sda', readBps: 1024, writeBps: null, readIops: 12.34, writeIops: null, avgWaitMs: 1.234, utilPct: 4.567 },
    ],
    volumes: [{ name: 'DATA01', readBps: 2048, writeBps: null }],
    cache: { kind: 'zfs', sizeBytes: 1000, maxBytes: 2000, hitRatio: 0.98765 },
    system: { iowaitPct: 12.345, memAvailableBytes: 5 },
    zfs: new Map([['DATA01', { readErrors: 1, writeErrors: 0, checksumErrors: 2, dataErrors: 3, scrub: 'scrub repaired 0B', memberPaths: [] }]]),
  };

  it('option off → the three empty tables and NOTHING else (authoritative wipe)', () => {
    const out = storageIoEmission(snap, { collectStorageIo: false, sshAvailable: true }, fmt);
    expect(out).toEqual({ 'storage.io.disks': [], 'storage.io.volumes': [], 'storage.io.zfs': [] });
  });

  it('option on, no SSH → {} (silent no-op)', () => {
    expect(storageIoEmission(snap, { collectStorageIo: true, sshAvailable: false }, fmt)).toEqual({});
  });

  it('snapshot null (failure) → {} (omit, never wipe)', () => {
    expect(storageIoEmission(null, { collectStorageIo: true, sshAvailable: true }, fmt)).toEqual({});
  });

  it('snapshot with cache → all six keys, hitRatio scaled to 0–100, cells formatted', () => {
    const out = storageIoEmission(snap, { collectStorageIo: true, sshAvailable: true }, fmt);
    expect(Object.keys(out).sort()).toEqual([
      'storage.io.cacheHitRatio',
      'storage.io.cacheSize',
      'storage.io.disks',
      'storage.io.volumes',
      'storage.io.zfs',
      'system.iowaitPct',
    ]);
    expect(out['storage.io.cacheHitRatio']).toBe(98.8); // 0.98765 → 98.765 → 1 decimal
    expect(out['storage.io.cacheSize']).toBe(1000);
    expect(out['system.iowaitPct']).toBe(12.3);
    expect(out['storage.io.disks']).toEqual([
      {
        'Disk': 'sda',
        'Read': '1024B/s',
        'Write': '—',
        'Read IOPS': '12.3',
        'Write IOPS': '—',
        'Wait ms': '1.23',
        'Util %': '4.6',
      },
    ]);
    expect(out['storage.io.volumes']).toEqual([{ 'Volume': 'DATA01', 'Read': '2048B/s', 'Write': '—' }]);
    expect(out['storage.io.zfs']).toEqual([
      { 'Pool': 'DATA01', 'Read errors': 1, 'Write errors': 0, 'Checksum errors': 2, 'Data errors': 3, 'Scrub': 'scrub repaired 0B' },
    ]);
  });

  it('no cache + null iowait → tables only; conditional keys omitted', () => {
    const snap2: FsIoSnapshot & { zfs: Map<string, ZfsPoolDetail> } = {
      ...snap,
      cache: undefined,
      system: { iowaitPct: null, memAvailableBytes: null },
    };
    const out = storageIoEmission(snap2, { collectStorageIo: true, sshAvailable: true }, fmt);
    expect(Object.keys(out).sort()).toEqual(['storage.io.disks', 'storage.io.volumes', 'storage.io.zfs']);
  });

  it('cache present but hitRatio null (first sample) → cacheSize only, no hitRatio key', () => {
    const snap3: FsIoSnapshot & { zfs: Map<string, ZfsPoolDetail> } = {
      ...snap,
      cache: { kind: 'zfs', sizeBytes: 1000, maxBytes: 2000, hitRatio: null },
    };
    const out = storageIoEmission(snap3, { collectStorageIo: true, sshAvailable: true }, fmt);
    expect(out['storage.io.cacheSize']).toBe(1000);
    expect('storage.io.cacheHitRatio' in out).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Tracker registries — trend vs probe are disjoint
// ---------------------------------------------------------------------------

describe('createStorageIoTrackers', () => {
  it('trend and probe registries are disjoint objects', () => {
    const trend = createStorageIoTrackers(true, 'iso-test');
    const probe = createStorageIoTrackers(false, 'iso-test');
    expect(trend).not.toBe(probe);
    expect(trend.disks.prev).not.toBe(probe.disks.prev);
    expect(trend.trend).toBe(true);
    expect(probe.trend).toBe(false);
  });

  it('same registry kind + host key → same instance (idempotent)', () => {
    expect(createStorageIoTrackers(true, 'h1')).toBe(createStorageIoTrackers(true, 'h1'));
    expect(createStorageIoTrackers(true, 'h1')).not.toBe(createStorageIoTrackers(true, 'h2'));
    expect(createStorageIoTrackers(true, 'h1')).not.toBe(createStorageIoTrackers(false, 'h1'));
  });

  it('sampling the probe tracker does not move the trend tracker baselines', () => {
    const trend = createStorageIoTrackers(true, 'iso-sep');
    const probe = createStorageIoTrackers(false, 'iso-sep');
    const samples = new Map<string, DiskCounters>([
      ['sda', { readOps: 10, readSectors: 100, writeOps: 5, writeSectors: 50, msDoingIo: 20, weightedMs: 30 }],
    ]);
    diskRates(probe.disks, samples, 1000);
    diskRates(probe.disks, samples, 2000); // probe now has real baselines
    expect(probe.disks.prev.size).toBe(1);
    // trend tracker untouched by the probe cycle:
    expect(trend.disks.prev.size).toBe(0);
    const rows = diskRates(trend.disks, samples, 3000);
    expect(rows[0].readBps).toBeNull(); // first sample for trend → null baseline
  });
});