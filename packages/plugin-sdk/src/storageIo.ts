/**
 * Storage I/O & cache metrics — filesystem-agnostic contract (pure logic).
 *
 * One contract, pluggable backends: ZFS (ix-truenas) today, ext4/XFS or Ceph
 * plugins later — each implements the same snapshot shape with its own
 * backend tool. This module holds ONLY the vendor-neutral pieces:
 *   - /proc parsers (diskstats, stat, meminfo) written against captured bytes
 *   - cumulative-counter → rate math for the universal disk tier
 *   - (Task 3) ARC/cache stats + metric-descriptor factories
 * No exec, no network, no child_process — plugins own the collection.
 *
 * Design: docs/superpowers/specs/2026-12-12-truenas-storage-io-design.md
 * Plan:   docs/superpowers/plans/2026-12-12-truenas-storage-io-plan.md
 */

import type { MetricDescriptor } from './types';
import { gaugeMetric, tableMetric } from './metrics';

// ---------------------------------------------------------------------------
// Universal disk tier — /proc/diskstats
// ---------------------------------------------------------------------------

export interface DiskCounters {
  readOps: number;
  readSectors: number;
  writeOps: number;
  writeSectors: number;
  msDoingIo: number;
  weightedMs: number;
}

export interface DiskIoRow {
  name: string;
  /** Read throughput, bytes/second. Null until a second sample exists. */
  readBps: number | null;
  /** Write throughput, bytes/second. Null until a second sample exists. */
  writeBps: number | null;
  readIops: number | null;
  writeIops: number | null;
  /** Mean time per completed request, ms (ΔweightedMs / Δops). Null when Δops = 0. */
  avgWaitMs: number | null;
  /** Fraction of the window the device had IO in flight, 0–100. */
  utilPct: number | null;
}

/**
 * Kernel convention: /proc/diskstats reports sectors in 512-byte units ALWAYS —
 * even on 4Kn (4096-byte-sector) disks. Never infer the sector size from the
 * device.
 */
const SECTOR_BYTES = 512;

/**
 * Parse /proc/diskstats into per-device cumulative counters.
 *
 * Field layout (1-indexed awk positions): $4 readOps, $6 readSectors, $8
 * writeOps, $10 writeSectors, $13 msDoingIo, $14 weightedMs. Kernel >= 5.5
 * appends discard + flush fields (20 fields per line); kernel 4.18–5.4 appends
 * discard only (18); older kernels emit the classic 14. The appended fields do
 * NOT shift the base indices, so we accept any line with >= 14 numeric fields
 * and key purely off token position. Lines with < 14 fields or non-numeric
 * counters are skipped, not fatal.
 */
export function parseDiskstats(text: string): Map<string, DiskCounters> {
  const out = new Map<string, DiskCounters>();
  for (const line of text.split('\n')) {
    const t = line.trim().split(/\s+/);
    if (t.length < 14) continue; // major minor name + >= 11 stats
    const name = t[2];
    if (!name) continue;
    // 1-indexed $4,$6,$8,$10,$13,$14 → 0-indexed [3],[5],[7],[9],[12],[13]
    const nums = [t[3], t[5], t[7], t[9], t[12], t[13]].map(Number);
    if (!nums.every(Number.isFinite)) continue;
    out.set(name, {
      readOps: nums[0],
      readSectors: nums[1],
      writeOps: nums[2],
      writeSectors: nums[3],
      msDoingIo: nums[4],
      weightedMs: nums[5],
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// System tier — /proc/stat iowait + /proc/meminfo
// ---------------------------------------------------------------------------

export interface CpuTimes {
  iowaitTicks: number;
  /** Sum of ALL cpu-line fields (user+nice+system+idle+iowait+irq+softirq+steal+guest+guest_nice). */
  totalTicks: number;
}

/**
 * Parse the AGGREGATE `cpu` line of /proc/stat. Per-cpu lines (cpu0, cpu1, …)
 * are deliberately NOT matched — only the aggregate gives whole-system iowait.
 * Returns null when no aggregate line exists.
 */
export function parseProcStatCpu(text: string): CpuTimes | null {
  for (const line of text.split('\n')) {
    const m = /^cpu\s+(.*)$/.exec(line); // \s+ after 'cpu' excludes 'cpu0 …'
    if (!m) continue;
    const nums = m[1].trim().split(/\s+/).map(Number);
    if (nums.length < 5 || !nums.every(Number.isFinite)) continue;
    return { iowaitTicks: nums[4], totalTicks: nums.reduce((a, b) => a + b, 0) };
  }
  return null;
}

/**
 * Parse MemAvailable from /proc/meminfo, converting kB → bytes.
 * Returns null when the key is absent (older kernels use MemFree — callers
 * fall back).
 */
export function parseMemAvailable(text: string): number | null {
  const m = /^MemAvailable:\s+(\d+)\s*kB/m.exec(text);
  return m ? Number(m[1]) * 1024 : null;
}

// ---------------------------------------------------------------------------
// Disk rate math — cumulative counters → per-second rates
// ---------------------------------------------------------------------------

/**
 * Delta one disk's counters over a positive window.
 *
 * Invariants (mirrors the SDK CounterTracker contract):
 *  - `seconds <= 0` → null (no positive window).
 *  - ANY counter going backwards = device/counter reset → null (skip sample;
 *    callers still refresh the baseline).
 *  - Δops = 0 → avgWaitMs null (no requests completed to average over); other
 *    rates still computed.
 *  - utilPct clamped to 0–100.
 */
export function diskIoDelta(name: string, prev: DiskCounters, curr: DiskCounters, seconds: number): DiskIoRow | null {
  if (!(seconds > 0)) return null;
  if (
    curr.readOps < prev.readOps ||
    curr.readSectors < prev.readSectors ||
    curr.writeOps < prev.writeOps ||
    curr.writeSectors < prev.writeSectors ||
    curr.msDoingIo < prev.msDoingIo ||
    curr.weightedMs < prev.weightedMs
  ) {
    return null; // counter reset — skip this sample
  }
  const dReadOps = curr.readOps - prev.readOps;
  const dWriteOps = curr.writeOps - prev.writeOps;
  const dOps = dReadOps + dWriteOps;
  const utilPct = ((curr.msDoingIo - prev.msDoingIo) / (seconds * 1000)) * 100;
  return {
    name,
    readBps: ((curr.readSectors - prev.readSectors) * SECTOR_BYTES) / seconds,
    writeBps: ((curr.writeSectors - prev.writeSectors) * SECTOR_BYTES) / seconds,
    readIops: dReadOps / seconds,
    writeIops: dWriteOps / seconds,
    avgWaitMs: dOps > 0 ? (curr.weightedMs - prev.weightedMs) / dOps : null,
    utilPct: Math.min(100, Math.max(0, utilPct)),
  };
}

export interface DiskRateState {
  /** Per-host baseline counters; keyed by kernel device name. */
  prev: Map<string, DiskCounters>;
  /** Timestamp (ms) of the last diskRates() call — the shared sample window. */
  lastAt: number;
}

export function createDiskRateState(): DiskRateState {
  return { prev: new Map(), lastAt: 0 };
}

/** Host-level state is discarded after 2h without a poll (matches CounterTracker). */
const DISK_STATE_STALE_MS = 2 * 60 * 60 * 1000;

/**
 * Advance the rate state with a fresh diskstats sample and return per-disk
 * rows. Contract (matches CounterTracker semantics):
 *  - First sighting of a disk → row with the name and null rates (baseline).
 *  - Counter reset → row skipped this cycle (baseline refreshed).
 *  - Disk gone from the sample → absent from output AND pruned from prev
 *    (no unbounded growth across device renames/removals).
 *  - `now <= state.lastAt` → null rates (no positive window).
 * Output is sorted by device name for stable diffs. Mutates `state`.
 */
export function diskRates(
  state: DiskRateState,
  samples: Map<string, DiskCounters>,
  now: number = Date.now(),
): DiskIoRow[] {
  const out: DiskIoRow[] = [];
  const hasWindow = now > state.lastAt;
  const seconds = hasWindow ? (now - state.lastAt) / 1000 : 0;
  const nullRow = (name: string): DiskIoRow => ({
    name, readBps: null, writeBps: null, readIops: null, writeIops: null, avgWaitMs: null, utilPct: null,
  });
  for (const name of [...samples.keys()].sort()) {
    const curr = samples.get(name)!;
    const prev = state.prev.get(name);
    state.prev.set(name, curr); // always refresh the baseline
    if (!prev || !hasWindow) {
      out.push(nullRow(name));
      continue;
    }
    const row = diskIoDelta(name, prev, curr, seconds);
    if (row) out.push(row); // null ⇒ counter reset ⇒ skipped this cycle
  }
  for (const key of [...state.prev.keys()]) {
    if (!samples.has(key)) state.prev.delete(key);
  }
  state.lastAt = now;
  return out;
}

/** Drop host-level disk state unseen for more than 2h (device removed, host decommissioned). */
export function evictStaleDiskState(state: DiskRateState, now: number = Date.now()): void {
  if (now - state.lastAt > DISK_STATE_STALE_MS) state.prev.clear();
}

// ---------------------------------------------------------------------------
// Per-filesystem tier — cache stats (ZFS ARC today; shape is backend-defined)
// ---------------------------------------------------------------------------

export interface CacheStats {
  /** Backend-defined cache kind ('zfs' = ZFS ARC; future: 'l2arc', 'ceph', …). */
  kind: 'zfs' | 'l2arc' | string;
  /** Current cache size in bytes. */
  sizeBytes: number | null;
  /** Configured cap in bytes (zfs_arc_max); null when unlimited or unknown. */
  maxBytes: number | null;
  /** Delta-based hit ratio 0–1; null on first sample / zero delta / reset. */
  hitRatio: number | null;
  /** Backend extras surfaced alongside (eviction pressure, L2ARC counters, …). */
  extra?: Record<string, number>;
}

export interface VolumeIoRow {
  name: string;
  readBps: number | null;
  writeBps: number | null;
}

export interface SystemIoStats {
  iowaitPct: number | null;
  memAvailableBytes: number | null;
}

/**
 * Filesystem-agnostic I/O snapshot — the shape every storage plugin produces
 * (ZFS today; ext4/XFS/Ceph plugins later implement the same shape with their
 * own backend tool). `fsDetail` is the backend-specific extension seam.
 */
export interface FsIoSnapshot {
  collectedAt: string;
  disks: DiskIoRow[];
  volumes: VolumeIoRow[];
  /** Absent = backend has no cache layer (or the cache stats were unavailable). */
  cache?: CacheStats;
  system?: SystemIoStats;
  /** Backend-specific detail (ZFS: pool error counters, scrub status). */
  fsDetail?: Record<string, unknown>;
}

/**
 * Parse ZFS kstat arcstats output (`kstat -p zs_arc_stats:arcstats` style
 * "name <type> <value>" lines) into a flat record.
 *
 * The type column is informational ONLY — not every key is type 4 (e.g.
 * `memory_available_bytes` is type 3) — so any integer type is accepted and
 * parsing keys purely off the name column. The 2-line kstat header and junk
 * lines fail the numeric check and are skipped.
 */
export function parseArcstats(text: string): Record<string, number> {
  const out: Record<string, number> = {};
  for (const line of text.split('\n')) {
    const t = line.trim().split(/\s+/);
    if (t.length !== 3) continue;
    if (!/^\d+$/.test(t[1]) || !/^\d+$/.test(t[2])) continue;
    out[t[0]] = Number(t[2]);
  }
  return out;
}

export interface CacheRateState {
  prevHits: number | null;
  prevMisses: number | null;
  /** Timestamp (ms) of the last cacheStats() call. */
  prevAt: number;
}

export function createCacheRateState(): CacheRateState {
  return { prevHits: null, prevMisses: null, prevAt: 0 };
}

/** Eviction-pressure / L2ARC keys surfaced in CacheStats.extra when present. */
const CACHE_EXTRA_KEYS = ['l2_size', 'evict_skip', 'evict_not_enough', 'deleted', 'mutex_miss'] as const;

/**
 * Advance the cache-rate state with a fresh ARC sample and return cache stats.
 *
 * Contract:
 *  - `arc` lacks `size` or `c` → null (caller omits the cache block — Review
 *    Focus 5; e.g. arcstats unavailable on a non-ZFS host).
 *  - First sample → hitRatio null (baseline), size/max still reported.
 *  - hitRatio = Δhits/(Δhits+Δmisses) clamped 0–1; null on zero delta or
 *    counter reset (negative delta; baseline still refreshed).
 *  - maxBytes from `c`; 0 means unlimited → null.
 * Mutates `state`.
 */
export function cacheStats(state: CacheRateState, arc: Record<string, number>, now: number = Date.now()): CacheStats | null {
  const size = arc.size;
  const cap = arc.c;
  if (typeof size !== 'number' || typeof cap !== 'number') return null;
  const hits = typeof arc.hits === 'number' ? arc.hits : null;
  const misses = typeof arc.misses === 'number' ? arc.misses : null;
  let hitRatio: number | null = null;
  if (hits !== null && misses !== null && state.prevHits !== null && state.prevMisses !== null) {
    const dHits = hits - state.prevHits;
    const dMisses = misses - state.prevMisses;
    if (dHits >= 0 && dMisses >= 0 && dHits + dMisses > 0) {
      hitRatio = Math.min(1, Math.max(0, dHits / (dHits + dMisses)));
    }
    // negative deltas = counter reset → null ratio this cycle
  }
  if (hits !== null) state.prevHits = hits;
  if (misses !== null) state.prevMisses = misses;
  state.prevAt = now;
  const extra: Record<string, number> = {};
  for (const k of CACHE_EXTRA_KEYS) {
    if (typeof arc[k] === 'number') extra[k] = arc[k];
  }
  return {
    kind: 'zfs',
    sizeBytes: size,
    maxBytes: cap > 0 ? cap : null, // 0 = unlimited
    hitRatio,
    extra: Object.keys(extra).length > 0 ? extra : undefined,
  };
}

// ---------------------------------------------------------------------------
// Trend metric descriptors (pushed on every metrics poll; keys match the
// trend metrics the plugins emit — see the design doc's "Trend metrics" table)
// ---------------------------------------------------------------------------

/**
 * The six storage-io trend descriptors. Tables carry the row/column contract
 * the webapp renders without plugin-specific code; `storage.io.cacheSize` is
 * built as a literal because gaugeMetric's opts don't expose `format`
 * (MetricFormat includes 'bytes' — types.ts).
 */
export function storageIoDescriptors(): MetricDescriptor[] {
  return [
    tableMetric('storage.io.disks', 'Disk I/O', ['Disk', 'Read', 'Write', 'Read IOPS', 'Write IOPS', 'Wait ms', 'Util %'], { group: 'Storage' }),
    tableMetric('storage.io.volumes', 'Volume I/O', ['Volume', 'Read', 'Write'], { group: 'Storage' }),
    tableMetric('storage.io.zfs', 'ZFS health', ['Pool', 'Read errors', 'Write errors', 'Checksum errors', 'Data errors', 'Scrub'], { group: 'Storage' }),
    gaugeMetric('storage.io.cacheHitRatio', 'Cache hit ratio', { min: 0, max: 100, unit: '%', group: 'Storage' }),
    { key: 'storage.io.cacheSize', label: 'Cache size', type: 'number', visualization: 'gauge', unit: 'bytes', format: 'bytes', group: 'Storage' },
    gaugeMetric('system.iowaitPct', 'I/O wait', { min: 0, max: 100, unit: '%', group: 'System' }),
  ];
}