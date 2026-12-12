/**
 * ZFS storage I/O backend for ix-truenas — the first implementation of the
 * filesystem-agnostic `@unm/plugin-sdk/storageIo` contract.
 *
 * Everything here is PURE: the collector script is a string, the parsers take
 * text, the snapshot builder takes an injected exec closure. index.ts owns the
 * SSH wiring (sshPool.get → exec). Design:
 * docs/superpowers/specs/2026-12-12-truenas-storage-io-design.md
 *
 * Collection is ONE read-only SSH call per cycle (probe contract: keep it
 * cheap). Pool membership is resolved ON-DEVICE (zpool status -P paths →
 * readlink via the DEVPATHS section → /sys/block whitelist), so the plugin
 * never needs a pool.query topology dependency and no ordering constraint
 * exists within the monitoring batch.
 */

import {
  CounterTracker,
  cacheStats,
  createCacheRateState,
  createDiskRateState,
  diskRates,
  evictStaleDiskState,
  parseArcstats,
  parseDiskstats,
  parseMemAvailable,
  parseProcStatCpu,
  type CacheRateState,
  type DiskCounters,
  type DiskRateState,
  type FsIoSnapshot,
  type SystemIoStats,
  type VolumeIoRow,
} from '@unm/plugin-sdk';

// ---------------------------------------------------------------------------
// Collector script — seven sections, strictly read-only
// ---------------------------------------------------------------------------

/**
 * arcstats probe candidates, in order. TrueNAS SCALE/SCALE-E and CORE both
 * expose /proc/spl/kstat/zfs/arcstats; the /sys/kernel/spl path covers
 * illumos-style kernels. When none is readable the section is EMPTY (never a
 * script failure) and the snapshot omits the cache block.
 */
const ARCSTATS_PATHS = ['/proc/spl/kstat/zfs/arcstats', '/sys/kernel/spl/zfs/arcstats'];

/**
 * The single command sent over SSH. Read-only by construction: cat/ls/
 * readlink/echo only, `zpool status` (the ONLY zpool subcommand), stderr
 * discarded to /dev/null. No writes, no state changes — safe to run every
 * few seconds against production.
 */
export function buildCollectorScript(): string {
  return [
    "echo '---DISKSTATS---'",
    'cat /proc/diskstats 2>/dev/null',
    "echo '---PROCSTAT---'",
    'cat /proc/stat 2>/dev/null',
    "echo '---MEMINFO---'",
    'cat /proc/meminfo 2>/dev/null',
    "echo '---ARCSTATS---'",
    `for f in ${ARCSTATS_PATHS.join(' ')}; do [ -r "$f" ] && cat "$f" && break; done`,
    "echo '---ZPOOLSTATUS---'",
    'zpool status -P 2>/dev/null',
    "echo '---DEVPATHS---'",
    // Resolve every by-partuuid/by-id symlink once; parseDevpaths() turns the
    // TAB-separated pairs into a lookup map. Direct /dev/sdX paths need no
    // mapping (basename + partition-suffix strip is enough).
    "for d in /dev/disk/by-partuuid/* /dev/disk/by-id/*; do [ -e \"$d\" ] && printf '%s\\t%s\\n' \"$d\" \"$(readlink -f \"$d\" 2>/dev/null)\"; done",
    "echo '---SYSBLOCK---'",
    'ls /sys/block 2>/dev/null',
  ].join('\n');
}

// ---------------------------------------------------------------------------
// Section splitting
// ---------------------------------------------------------------------------

export interface CollectorSections {
  diskstats: string;
  procStat: string;
  meminfo: string;
  /** null when the section is empty (arcstats unavailable on this host). */
  arcstats: string | null;
  zpoolStatus: string;
  devpaths: string;
  sysblock: string;
}

/**
 * Split collector output on the `---SECTION---` markers. Content between
 * markers belongs to the section above it; unknown markers are ignored
 * (forward-compatible with later sections). Empty/missing sections → ''.
 */
export function parseCollectorOutput(text: string): CollectorSections {
  const parts = new Map<string, string>();
  let current: string | null = null;
  let buf: string[] = [];
  for (const line of text.split('\n')) {
    const m = /^---([A-Z]+)---\s*$/.exec(line);
    if (m) {
      if (current !== null) parts.set(current, buf.join('\n').trim());
      current = m[1];
      buf = [];
      continue;
    }
    if (current !== null) buf.push(line);
  }
  if (current !== null) parts.set(current, buf.join('\n').trim());
  const get = (name: string): string => parts.get(name) ?? '';
  const arcRaw = get('ARCSTATS');
  return {
    diskstats: get('DISKSTATS'),
    procStat: get('PROCSTAT'),
    meminfo: get('MEMINFO'),
    arcstats: arcRaw.length > 0 ? arcRaw : null,
    zpoolStatus: get('ZPOOLSTATUS'),
    devpaths: get('DEVPATHS'),
    sysblock: get('SYSBLOCK'),
  };
}

/**
 * Parse the DEVPATHS section: TAB-separated `symlink<TAB>resolved-target`
 * pairs emitted by the collector's readlink loop. Malformed lines (no TAB,
 * empty key) are skipped — never fatal.
 */
export function parseDevpaths(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const line of text.split('\n')) {
    const i = line.indexOf('\t');
    if (i <= 0) continue;
    const key = line.slice(0, i).trim();
    const value = line.slice(i + 1).trim();
    if (key && value) out.set(key, value);
  }
  return out;
}

// ---------------------------------------------------------------------------
// zpool status parsing
// ---------------------------------------------------------------------------

export interface ZfsPoolDetail {
  readErrors: number;
  writeErrors: number;
  checksumErrors: number;
  dataErrors: number;
  /** The raw `scan:` line content (scrub/resilver status), null when absent. */
  scrub: string | null;
  /** Device paths as printed by `zpool status -P` (per pool). */
  memberPaths: string[];
}

/**
 * Parse `zpool status -P` output into per-pool detail.
 *
 * - Pool blocks start at `pool: <name>` (indentation varies across zpool
 *   versions — the fixture's first pool has none, later ones two spaces).
 * - Error counts: `errors: No known data errors` → zeros. Any numeric
 *   `<n> <counter> errors` tokens on the errors line are mapped
 *   (data/checksum|cksum/read/write); unknown counter words are ignored.
 * - memberPaths: indented lines whose first token is a `/dev/…` path
 *   followed by a vdev state keyword. The REMOVED-line form
 *   (`<numeric-id> REMOVED … was /dev/…`) carries no leading /dev/ token and
 *   is deliberately NOT collected — a removed member must not resurrect as a
 *   monitored disk.
 */
export function parseZpoolStatus(text: string): Map<string, ZfsPoolDetail> {
  const out = new Map<string, ZfsPoolDetail>();
  let current: ZfsPoolDetail | null = null;
  for (const line of text.split('\n')) {
    const poolMatch = /^\s*pool:\s*(\S+)\s*$/.exec(line);
    if (poolMatch) {
      current = {
        readErrors: 0,
        writeErrors: 0,
        checksumErrors: 0,
        dataErrors: 0,
        scrub: null,
        memberPaths: [],
      };
      out.set(poolMatch[1], current);
      continue;
    }
    if (!current) continue;

    const scanMatch = /^\s*scan:\s*(.+?)\s*$/.exec(line);
    if (scanMatch) {
      current.scrub = scanMatch[1];
      continue;
    }

    const errorsMatch = /^\s*errors:\s*(.*)$/.exec(line);
    if (errorsMatch) {
      const body = errorsMatch[1];
      if (!/^\s*No known/i.test(body)) {
        for (const m of body.matchAll(/(\d+)\s+(data|checksum|cksum|read|write|metadata|nvlist|io|parse|root)\s+errors?/gi)) {
          const n = Number(m[1]);
          switch (m[2].toLowerCase()) {
            case 'data':
              current.dataErrors = n;
              break;
            case 'checksum':
            case 'cksum':
              current.checksumErrors = n;
              break;
            case 'read':
              current.readErrors = n;
              break;
            case 'write':
              current.writeErrors = n;
              break;
            default:
              break; // unknown counter word — ignore, never fatal
          }
        }
      }
      continue;
    }

    const memberMatch = /^\s+(\/dev\/\S+)\s+(?:ONLINE|DEGRADED|OFFLINE|UNAVAIL|REMOVED|FAULTED)\b/.exec(line);
    if (memberMatch) current.memberPaths.push(memberMatch[1]);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Pool membership resolution (on-device data → whole-disk names)
// ---------------------------------------------------------------------------

/**
 * Strip partition suffixes to the whole-disk name:
 *  - nvme0n1p1 / nvme0c0n1p1 → nvme0n1 / nvme0c0n1
 *  - mmcblk0p1 → mmcblk0
 *  - sdw3 / sdad12 / vdb1 / xvdg2 / hda1 → sdw / sdad / vdb / xvdg / hda
 * Names that don't match any pattern pass through unchanged.
 */
function stripPartitionSuffix(name: string): string {
  let m = /^(nvme\d+(?:c\d+)?n\d+)p\d+$/.exec(name);
  if (m) return m[1];
  m = /^(mmcblk\d+)p\d+$/.exec(name);
  if (m) return m[1];
  m = /^(sd[a-z]+|hd[a-z]+|xvd[a-z]+|vd[a-z]+)\d+$/.exec(name);
  if (m) return m[1];
  return name;
}

/**
 * Resolve each pool's member paths to WHOLE-DISK names:
 *  1. map the zpool path through the devpaths lookup (readlink resolution of
 *     by-partuuid/by-id symlinks); unmapped paths are used as-is;
 *  2. take the basename, strip the partition suffix;
 *  3. keep only names present in /sys/block (the authoritative whole-disk
 *     whitelist — virtual devices like zd, loop, dm-* never match a pool
 *     member, so no extra filtering is needed).
 * Unresolvable paths are skipped, never fatal. A pool whose members cannot be
 * resolved gets an empty set (the caller still emits its volume row with null
 * rates).
 */
export function resolvePoolDisks(
  pools: Map<string, ZfsPoolDetail>,
  devpaths: Map<string, string>,
  sysblock: Set<string>,
): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const [poolName, detail] of pools) {
    const disks = new Set<string>();
    for (const memberPath of detail.memberPaths) {
      const resolved = devpaths.get(memberPath) ?? memberPath;
      const base = resolved.slice(resolved.lastIndexOf('/') + 1);
      if (!base) continue;
      const whole = stripPartitionSuffix(base);
      if (sysblock.has(whole)) disks.add(whole);
    }
    out.set(poolName, disks);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Emission — the pure decision helper behind the index.ts wiring
// ---------------------------------------------------------------------------

/**
 * Decide which metric keys this poll emits. Pure — index.ts owns the SSH
 * call and passes the result in.
 *
 * Rules (design doc "Emission contract"):
 *  - `collectStorageIo: false` → the three tables emitted EMPTY (authoritative
 *    wipe — the trend history must clear when the admin disables collection).
 *    No other key is emitted; the option gate wins over everything.
 *  - `sshAvailable: false` (no bound SSH secret) → silent no-op: {}.
 *  - `snapshot === null` (collection failed) → omit everything: {} — never
 *    wipe stale-good data on a transient failure.
 *  - Otherwise emit all six keys whose data is present: the three tables
 *    always (possibly empty rows), cacheHitRatio/cacheSize only when the
 *    cache block exists, system.iowaitPct only when non-null.
 *
 * `formatBytes` is injected (index.ts passes its own formatBytes) so this
 * stays pure and unit-testable. Rate cells are formatted sizes plus "/s";
 * null rates render as "—" (the webapp's existing null convention).
 */
export function storageIoEmission(
  snapshot: (FsIoSnapshot & { zfs: Map<string, ZfsPoolDetail> }) | null,
  opts: { collectStorageIo: boolean; sshAvailable: boolean },
  formatBytes: (bytes: number) => string,
): Record<string, unknown> {
  if (!opts.collectStorageIo) {
    return { 'storage.io.disks': [], 'storage.io.volumes': [], 'storage.io.zfs': [] };
  }
  if (!opts.sshAvailable || snapshot === null) return {};

  const rate = (bps: number | null): string => (bps !== null ? `${formatBytes(bps)}/s` : '—');
  const num = (v: number | null, decimals: number): string =>
    v !== null ? String(Math.round(v * 10 ** decimals) / 10 ** decimals) : '—';

  const out: Record<string, unknown> = {};
  out['storage.io.disks'] = snapshot.disks.map((d) => ({
    'Disk': d.name,
    'Read': rate(d.readBps),
    'Write': rate(d.writeBps),
    'Read IOPS': num(d.readIops, 1),
    'Write IOPS': num(d.writeIops, 1),
    'Wait ms': num(d.avgWaitMs, 2),
    'Util %': num(d.utilPct, 1),
  }));
  out['storage.io.volumes'] = snapshot.volumes.map((v) => ({
    'Volume': v.name,
    'Read': rate(v.readBps),
    'Write': rate(v.writeBps),
  }));
  const zfsRows: Record<string, unknown>[] = [];
  for (const [pool, detail] of snapshot.zfs) {
    zfsRows.push({
      'Pool': pool,
      'Read errors': detail.readErrors,
      'Write errors': detail.writeErrors,
      'Checksum errors': detail.checksumErrors,
      'Data errors': detail.dataErrors,
      'Scrub': detail.scrub ?? '—',
    });
  }
  out['storage.io.zfs'] = zfsRows;

  if (snapshot.cache) {
    if (snapshot.cache.hitRatio !== null) {
      out['storage.io.cacheHitRatio'] = Math.round(snapshot.cache.hitRatio * 1000) / 10;
    }
    if (snapshot.cache.sizeBytes !== null) out['storage.io.cacheSize'] = snapshot.cache.sizeBytes;
  }
  if (snapshot.system?.iowaitPct !== null && snapshot.system?.iowaitPct !== undefined) {
    out['system.iowaitPct'] = Math.round(snapshot.system.iowaitPct * 10) / 10;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Tracker registries — trend vs probe are SEPARATE
// ---------------------------------------------------------------------------

export interface StorageIoTrackers {
  disks: DiskRateState;
  cache: CacheRateState;
  /** iowait ticks tracker (toBitsPerSec: false); keys 'iowait' + 'total'. */
  iowait: CounterTracker;
  trend: boolean;
}

/**
 * Module-level registries keyed by `<trend|probe>:<hostKey>`. Trend and probe
 * trackers are DISJOINT — a live probe cycle must never move the trend
 * baselines (and vice versa). Keyed by host because one plugin process can
 * monitor several appliances; identical device names (sda) across hosts would
 * otherwise corrupt each other's baselines.
 */
const registries = new Map<string, StorageIoTrackers>();

export function createStorageIoTrackers(trend: boolean, hostKey: string = 'default'): StorageIoTrackers {
  const key = `${trend ? 'trend' : 'probe'}:${hostKey}`;
  let trackers = registries.get(key);
  if (!trackers) {
    trackers = {
      disks: createDiskRateState(),
      cache: createCacheRateState(),
      iowait: new CounterTracker({ toBitsPerSec: false }),
      trend,
    };
    registries.set(key, trackers);
  }
  return trackers;
}

// ---------------------------------------------------------------------------
// Snapshot builder — one exec call, full FsIoSnapshot
// ---------------------------------------------------------------------------

/**
 * Run the collector once and build the full snapshot:
 *  - diskstats filtered to whole disks that are members of SOME pool
 *    (partitions, virtual devices, optical drives, spare disks: dropped —
 *    Review Focus 6);
 *  - diskRates advances the tracker baselines (first cycle → null rates);
 *  - volumes = per-pool sums of member read/write Bps (pools with no
 *    resolvable members still get a row — null rates, not an error);
 *  - cache block only when arcstats was available AND parseable with size/c
 *    (Review Focus 5 — otherwise the key is absent);
 *  - iowaitPct = Δiowait/Δtotal over the SAME window (both counters sampled
 *    at the same `now` through one CounterTracker), clamped 0–100;
 *  - the zfs detail Map rides along for the storage.io.zfs table rows.
 *
 * `now` is injectable for tests; production passes nothing (Date.now()).
 */
export async function collectStorageIoSnapshot(
  exec: (cmd: string) => Promise<string>,
  trackers: StorageIoTrackers,
  now: number = Date.now(),
): Promise<FsIoSnapshot & { zfs: Map<string, ZfsPoolDetail> }> {
  const raw = await exec(buildCollectorScript());
  const s = parseCollectorOutput(raw);

  // Bound memory: drop host-level state unseen for >2h.
  evictStaleDiskState(trackers.disks, now);
  trackers.iowait.evictStale(now);

  const pools = parseZpoolStatus(s.zpoolStatus);
  const devpaths = parseDevpaths(s.devpaths);
  const sysblock = new Set(
    s.sysblock
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean),
  );
  const poolDisks = resolvePoolDisks(pools, devpaths, sysblock);

  const members = new Set<string>();
  for (const diskSet of poolDisks.values()) {
    for (const d of diskSet) members.add(d);
  }

  const allDisks = parseDiskstats(s.diskstats);
  const memberSamples = new Map<string, DiskCounters>();
  for (const [name, counters] of allDisks) {
    if (members.has(name)) memberSamples.set(name, counters);
  }

  const diskRows = diskRates(trackers.disks, memberSamples, now);

  // Per-pool volume rates = sum of member disk rates. A member missing from
  // the diskstats sample (removed device) contributes nothing; null only
  // when NO member has a rate this cycle.
  const rowByName = new Map(diskRows.map((r) => [r.name, r]));
  const volumes: VolumeIoRow[] = [];
  for (const poolName of [...pools.keys()].sort()) {
    const memberSet = poolDisks.get(poolName) ?? new Set<string>();
    let readBps: number | null = null;
    let writeBps: number | null = null;
    for (const d of memberSet) {
      const row = rowByName.get(d);
      if (!row) continue;
      if (row.readBps !== null) readBps = (readBps ?? 0) + row.readBps;
      if (row.writeBps !== null) writeBps = (writeBps ?? 0) + row.writeBps;
    }
    volumes.push({ name: poolName, readBps, writeBps });
  }

  const cache = s.arcstats ? cacheStats(trackers.cache, parseArcstats(s.arcstats), now) : null;

  const cpu = parseProcStatCpu(s.procStat);
  let iowaitPct: number | null = null;
  if (cpu) {
    const iowaitRate = trackers.iowait.sample('iowait', cpu.iowaitTicks, now);
    const totalRate = trackers.iowait.sample('total', cpu.totalTicks, now);
    if (iowaitRate !== null && totalRate !== null && totalRate > 0) {
      iowaitPct = Math.min(100, Math.max(0, (iowaitRate / totalRate) * 100));
    }
  }
  const system: SystemIoStats = { iowaitPct, memAvailableBytes: parseMemAvailable(s.meminfo) };

  const snapshot: FsIoSnapshot & { zfs: Map<string, ZfsPoolDetail> } = {
    collectedAt: new Date(now).toISOString(),
    disks: diskRows,
    volumes,
    system,
    zfs: pools,
  };
  if (cache) snapshot.cache = cache;
  return snapshot;
}