# Storage I/O & Cache Metrics — Design (v1)

Date: 2026-12-12 · Status: draft for approval · Author: Hermes Agent (with Michael)

## Intent & why

Troubleshooting ZFS/iowait problems on the managed TrueNAS boxes today is
blind: the ix-truenas plugin reports capacity (`storage.poolUsedPct`), scrub
STATE, SMART alert health and disk rotation rate — but nothing about what the
disks are actually DOING. When a pool gets slow, UNM cannot answer:

- Is the array saturated, or is ONE disk dragging the vdev down? (ZFS punishes
  a whole vdev for its slowest member.)
- Is the ARC doing its job, or is everything falling through to rust?
- Is the iowait on the CPU graphs actually disk-bound?

Goal: per-disk read/write **throughput, IOPS and latency**, per-volume rates,
**ARC cache stats** and system **iowait**, delivered on two paths:

1. **Live probe** — a new `storageIo` probe key (capability `probe`) for
   short-cycle (1–5 s) debugging from the webapp/agent while the problem is
   happening.
2. **Always-on trend** — the same numbers sampled on every metrics poll and
   pushed as regular metrics, so UNM has history to correlate with iowait
   spikes after the fact.

The collection contract must be **filesystem-agnostic** so later plugins
(generic Linux hosts with ext4/XFS, Ceph) can implement the same contract
without inventing new shapes. TrueNAS/ZFS is the first backend; nothing else
ships in v1.

## Scope

### In (v1)

- SDK module `@unm/plugin-sdk/storageIo`: pure contract (types, parsers,
  descriptor factories, rate helpers). No exec, no I/O — same philosophy as
  `diagnostics.ts`.
- ix-truenas ZFS backend: one read-only collector script over the bound SSH
  slot, trend + live-probe paths, new plugin option `collectStorageIo`
  (default **on**).
- Metric emission + a new probe key `storageIo`.
- Jest unit tests (SDK parsers + plugin gating/collection logic).

### Out (v1, later phases)

- Webapp live panel / storage page integration (metrics appear on the existing
  metrics views via descriptors; a dedicated live panel is a follow-up).
- Other backends (ext4/XFS via a generic-Linux plugin, Ceph OSD stats).
- SMART raw counters (reallocated/pending sectors), zfetch, ZIL/SLOG,
  fragmentation, per-dataset growth — contract has room for all of these.

### Constraints

- The TrueNAS API exposes **no** I/O or ARC data — everything comes over SSH
  (the plugin already has `sshPool`, pinning, and the live-probe machinery).
- Probe contract: keep it cheap — reuse the pooled SSH connection, one exec,
  read-only. Trend path must never sink a poll (best-effort, omit-on-failure).
- No bound SSH secret ⇒ feature is a no-op (same contract as
  `collectContainerPackages` / GPU probes).
- Rates need deltas: cumulative counters + `CounterTracker` (SDK `rates.ts`),
  with SEPARATE tracker instances for trend vs. probe (the `containerStats`
  precedent: fast probe cycles must not disturb trend baselines).

## Approaches

- **A — SDK contract module (PICKED).** New `packages/plugin-sdk/src/storageIo.ts`
  defines the result shape + pure parsers + descriptor factories; each plugin
  implements the backend (commands + wiring). The universal tier
  (`/proc/diskstats`, `/proc/stat`, `/proc/meminfo`) is Linux-generic, so a
  future ext4/XFS plugin implements the same contract with zero new concepts;
  filesystem-specific data (ZFS ARC, Ceph OSD) rides optional blocks.
- **B — one universal on-device script shipped by the SDK.** Rejected: ZFS
  needs `zpool`/arcstats, Ceph needs `ceph` cmds, ext4/XFS need only
  diskstats — one script becomes an if/else pile and cannot exploit each
  system's rich stats.
- **C — collector in UNM core/API.** Rejected: plugins are self-contained
  processes with their own poll cycles; the core must not know about
  filesystems.

Placement note (confirmed with user): the live path extends the **probe**
capability (`POST /probe`, keyed, 1–5 s live reads) — NOT the `diagnostics`
capability, which is for device-originated network tests (ping/traceroute/…).

## Design

### Contract (SDK `storageIo.ts`)

```ts
// Universal per-disk counters (cumulative) + derived rates
interface DiskIoRow {
  name: string;                 // kernel device name (sda, nvme0n1, ...)
  readBps: number | null;       // null = first sample, no baseline yet
  writeBps: number | null;
  readIops: number | null;
  writeIops: number | null;
  avgWaitMs: number | null;     // Δweighted-ms / Δops between samples
  utilPct: number | null;       // Δms-doing-IO / window
}
interface VolumeIoRow { name: string; readBps: number | null; writeBps: number | null; }
interface CacheStats {
  kind: 'zfs' | 'l2arc' | string;   // backend-defined
  sizeBytes: number | null;         // current cache size
  maxBytes: number | null;          // configured cap (zfs_arc_max)
  hitRatio: number | null;          // 0..1, delta-based
  extra?: Record<string, number>;   // backend extras (evictions, l2 hits, ...)
}
interface SystemIoStats { iowaitPct: number | null; memAvailableBytes: number | null; }
interface FsIoSnapshot {
  collectedAt: string;
  disks: DiskIoRow[];
  volumes: VolumeIoRow[];           // pool-level; v1: sum of member disks
  cache?: CacheStats;               // absent = backend has no cache layer
  system?: SystemIoStats;
  fsDetail?: Record<string, unknown>; // backend-specific (ZFS: pool errors, scrub)
}
```

Pure helpers (all jest-tested against captured fixtures):

- `parseDiskstats(text)` → `Map<name, DiskCounters>` (fields 4/6/8/10/13/14;
  sector size is ALWAYS 512 B per kernel convention — document it; accepts
  14/18/20-field layouts — kernel ≥ 5.5 appends discard+flush fields,
  indices unchanged; fixture box emits 20).
- `parseArcstats(text)` → record (hits, misses, size, c).
- `parseProcStatCpu(text)` / `parseMemAvailable(text)`.
- `diskstatsRate(prev, curr, windowS)` → `DiskIoRow` (CounterTracker-based;
  handles counter resets via the existing tracker invariants).
- `storageIoDescriptors()` → `MetricDescriptor[]` for the trend keys below.

Backend-specific parsing (zpool status error counts, scrub errors) stays in
the plugin; the contract's `fsDetail`/`extra` blocks are the extension seam.

### TrueNAS backend (ix-truenas)

**Collector script** — one exec, read-only, section-delimited output:

```
cat /proc/diskstats; cat /proc/stat; cat /proc/meminfo;
cat /proc/spl/kstat/zfs/arcstats 2>/dev/null;
zpool status -P        # error counts + scrub lines + member device paths (captured once)
# DEVPATHS: resolve every /dev/ path from zpool status via `readlink -f`
#           (by-partuuid/by-id symlinks → /dev/sdX; numeric REMOVED-vdev ids skipped)
ls /sys/block          # authoritative whole-disk whitelist
```

(Fixture-verified 2026-12-12: TrueNAS 25.x/26 lists pool members as
`/dev/disk/by-partuuid/…`, which `bareDiskName()` in index.ts cannot resolve —
so membership is resolved ON-DEVICE via readlink, not from `pool.query`
topology. `zpool iostat` is still NOT used in v1: pool volumes = sums of
member-disk rates. One less version-sensitive parser; `zpool iostat` column
layouts drift across OpenZFS releases.)

**Trend path** (every metrics poll):

- Gated by option `collectStorageIo` (default `true`), read via
  `readSettings()`; no SSH slot ⇒ silent no-op, metric keys omitted.
- Option OFF after having collected ⇒ emit EMPTY tables (authoritative wipe,
  so stale rows vanish) — same contract as `filesystems`/`disks`.
- Transport/parse failure ⇒ OMIT the keys for that poll (null-on-failure);
  never count toward device health, never sink the poll.
- Cumulative counters → dedicated **trend** `CounterTracker`s (keyed per host,
  stale-evicted) → rates. First poll after plugin restart: `null` rates
  (webapp shows "—"), baselines established for the next poll.
- Disk rows filtered to whole-disk pool members (resolved on-device:
  zpool-status paths → readlink → partition-suffix strip → `/sys/block`
  whitelist; boot-pool partitions like `/dev/sdw3` → `sdw`); volumes =
  per-pool sums of member rates.
- ARC: `cache` block, `kind:'zfs'`; hit ratio from hits/misses deltas;
  `maxBytes` from the `c` kstat line.
- `fsDetail.zfs`: per-pool error counts (READ/WRITE/CKSUM/Data) + scrub
  errors found/corrected — parsed from `zpool status`.

**Live probe** — new key `storageIo` in `PROBE_KEYS`:

- Same script, dedicated **probe** trackers (separate from trend).
- Requested via `keys: ['storageIo']`; requires bound SSH slot (throws with
  the existing "No SSH credential bound" error otherwise — consistent with
  `containerStats`/`vmStats`).
- Response shape: `{ storageIo: FsIoSnapshot }` under `metrics`.

**Metric keys** (trend; descriptors via `storageIoDescriptors()`):

| Key | Type | Visualization | Group |
|---|---|---|---|
| `storage.io.disks` | table (disk, read, write, readIOPS, writeIOPS, waitMs, util%) | table | Storage |
| `storage.io.volumes` | table (volume, read, write) | table | Storage |
| `storage.io.cacheHitRatio` | gauge 0–100 % | gauge | Storage |
| `storage.io.cacheSize` | gauge (bytes→formatted) | gauge | Storage |
| `system.iowaitPct` | gauge 0–100 % | gauge | System |

(Exact descriptor shapes finalized during implementation against the
`MetricDescriptor` type; byte formatting reuses the plugin's `formatBytes`.)

### Plugin option

```
key: 'collectStorageIo', label: 'Collect storage I/O & cache metrics',
type: boolean, default: true,
description: "Sample per-disk read/write throughput, IOPS, latency and ARC
cache stats over SSH on every metrics poll ... Disable on large systems or
when SSH probe traffic is unwanted. Requires a bound SSH secret — without one
this is a no-op."
```

## Testing

- SDK: `storageIo.test.ts` — parsers against captured fixtures (diskstats
  header/row shapes, arcstats, /proc/stat, meminfo), rate math incl. counter
  reset + first-sample-null, descriptor factory shape.
- Plugin: gating tests (option on/off/no-SSH-slot × metrics-only vs inventory
  polls), probe-key dispatch (`storageIo` in PROBE_KEYS, unknown-key behavior
  unchanged), wipe-vs-omit semantics, tracker separation (probe cycle does not
  move trend baselines).
- Fixtures captured from the REAL box during implementation (see verification
  gate below) — never from implementation assumptions (repo rule).
- Existing gates: SDK `npm run build` + refresh file:-linked node_modules
  copies (stale-SDK pitfall), plugin `npm run build && npm test`,
  `make test` for the repo suite.

## Verification gate (before implementation)

Two ground-truth checks on the target TrueNAS release (25.x/26) — the user
runs these (they admin the box) or authorizes SSH access:

1. `cat /proc/spl/kstat/zfs/arcstats | head` — confirm path + key names
   (hits, misses, size, c). Fallback if moved: locate via
   `find /proc/spl /sys/kernel/spl -name arcstats 2>/dev/null`.
2. `cat /proc/diskstats | head` + `zpool status <pool>` — confirm column
   layout and the error/scrub line shapes for the parser fixtures.

## Delivery

Branch `feat/storage-io-metrics` from current `origin/main` (local checkout
is on a stale merged branch — do not build on it). No commits without
explicit authorization (user rule). Deploy/verify on devvm per unm-dev-stack;
on-box verification of real numbers needs the user's TrueNAS.