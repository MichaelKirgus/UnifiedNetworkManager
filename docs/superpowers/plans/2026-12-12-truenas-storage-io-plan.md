# Storage I/O & Cache Metrics Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Per-disk read/write throughput, IOPS, latency + ARC cache stats + system iowait for TrueNAS devices, on two paths: a live `storageIo` probe key and an always-on trend (new `collectStorageIo` option, default on), behind a filesystem-agnostic SDK contract.

**Architecture:** New pure SDK module `@unm/plugin-sdk/storageIo` (types, parsers, rate trackers, metric descriptors — no exec). The ix-truenas plugin implements the first backend: one read-only collector script over the bound SSH slot (`/proc/diskstats`, `/proc/stat`, `/proc/meminfo`, arcstats kstat, `zpool status`), cumulative counters through per-path rate trackers (separate trend vs probe), emitted as metrics on every poll and served under probe key `storageIo`.

**Tech Stack:** TypeScript, existing UNM plugin SDK (express plugins, jest+ts-jest with the TS6 transform wrapper), ssh2 via `@unm/plugin-sdk/ssh` pool.

**Spec:** `docs/superpowers/specs/2026-12-12-truenas-storage-io-design.md`

## Global Constraints

- Branch `feat/storage-io-metrics` from current `origin/main` (local checkout sits on a stale merged branch — do not build on it). Untracked docs carry over; the locally-modified `docs/superpowers/specs/2026-12-09-network-diagnostics-design.md` stays untouched.
- **Commits only on explicit user authorization** (user rule). Every "Commit" step below is GATED — ask, then commit. Never `git add -A`; stage by explicit path (user rule).
- Device access is strictly read-only (`cat`, `zpool status`). Never write anything on the appliance.
- After ANY `packages/plugin-sdk` edit: `npm run build` in the SDK, then refresh the file:-linked `node_modules/@unm/plugin-sdk` copies in touched plugins before running their tests (stale-SDK TS2307 pitfall).
- `npm install` re-resolves the whole tree — after adding devDeps, re-run tsc + tests and inspect the package-lock diff (must be test deps + version bumps only).
- No credential-looking literals in test fixtures/source (write-pipeline redactor); benign placeholders only.
- Probe/trend collection must never sink a poll: best-effort, omit-on-failure, never counts toward device health.
- SDK module stays pure (no exec/network/child_process) — same philosophy as `diagnostics.ts`.

## File Structure

- `packages/plugin-sdk/src/storageIo.ts` — CREATE: contract (types, parsers, rate-state helpers, descriptor factory).
- `packages/plugin-sdk/src/storageIo.test.ts` — CREATE: jest tests (inline fixture strings transcribed from Task 1 captures).
- `packages/plugin-sdk/src/index.ts` — MODIFY: export the new module.
- `plugins/ix-truenas/test/fixtures/storageio/*.txt` — CREATE: captured ground-truth outputs (Task 1).
- `plugins/ix-truenas/src/storageIo.ts` — CREATE: ZFS backend (collector script, output/`zpool status` parsing, volume aggregation, trackers, snapshot collector).
- `plugins/ix-truenas/src/storageIo.test.ts` — CREATE: backend tests against fixture files.
- `plugins/ix-truenas/src/index.ts` — MODIFY: option, monitoring wiring, probe key, descriptors.
- `plugins/ix-truenas/jest.config.js` + `package.json` — MODIFY: jest scaffolding (plugin currently has none).

## Review Focus

1. First sample after plugin restart → rates must be `null` (webapp "—"), never NaN/0/garbage — pinned in Task 2 (`diskRates` first-call test).
2. Counter reset / disk name reuse after reboot → sample skipped, never negative rates — pinned in Task 2 (reset test).
3. `collectStorageIo` turned OFF after data exists → stale rows must WIPE (empty arrays), not freeze — pinned in Task 6 (wipe test).
4. No SSH secret bound → keys omitted entirely, poll stays healthy — pinned in Task 6 (no-SSH test).
5. arcstats path missing/moved on a newer TrueNAS release → `cache` block omitted, disks/system still emitted — pinned in Tasks 3+5 (missing-arcstats test).
6. Partition rows (`nvme0n1p1`, `sda1`) must never appear as disk rows — pinned in Task 5 (filter test).

---

### Task 1: Capture ground-truth fixtures from the target TrueNAS — DONE 2026-12-12

**Files:**
- Create: `plugins/ix-truenas/test/fixtures/storageio/diskstats.txt`
- Create: `plugins/ix-truenas/test/fixtures/storageio/proc-stat.txt`
- Create: `plugins/ix-truenas/test/fixtures/storageio/meminfo.txt`
- Create: `plugins/ix-truenas/test/fixtures/storageio/arcstats.txt`
- Create: `plugins/ix-truenas/test/fixtures/storageio/zpool-status.txt`

**Interfaces:**
- Consumes: nothing (first task).
- Produces: fixture files consumed verbatim by Tasks 2, 3, 5 (parsers are written against THESE bytes, never assumptions).

**Status:** fixtures captured from the user's TrueNAS box (25.x/26, kernel 6.18-based) and copied into
`plugins/ix-truenas/test/fixtures/storageio/`. Findings that changed the plan:

1. **diskstats is the 20-field format** (kernel ≥ 5.5: 14 base fields + 4 discard + 2 flush appended —
   verified against `Documentation/ABI/testing/procfs-diskstats`). All 88 fixture rows have 20 fields.
   The counter indices the plan uses ($4,$6,$8,$10,$13,$14) are UNCHANGED by the appended fields;
   the parser must still accept ≥14-field lines (older kernels: 18 fields on 5.10, 14 pre-4.18).
2. **Pool members appear as `/dev/disk/by-partuuid/…` paths** in `zpool status -P` (DATA01,
   VIRTUALIZATION01) — `bareDiskName()` in index.ts does NOT resolve them (hyphenated last segment
   fails its regex), so membership cannot be matched from pool.query topology names. The collector
   script resolves vdev paths itself via `readlink -f` (Task 5 redesign); boot-pool members are
   partitions (`/dev/sdw3`, `/dev/sdad3`) → strip partition suffix to the whole disk.
3. **arcstats has 2 header lines** before data (`<kstat hdr>` + `name type data`); the type column is
   usually 4 but NOT always (e.g. `memory_available_bytes` is type 3) — parser must not filter on type.
   Confirmed keys: `hits`, `misses`, `size`, `c`, `c_min`, `c_max` + ~130 more.
4. Fixture observation (not a plan issue): pool DATA01 is **DEGRADED** — one REMOVED member in
   raidz3-2; its config line carries a numeric vdev id instead of a `/dev/` path (must be skipped by
   path resolution, not crash it).

- [x] **Step 1: Run the capture commands on TrueNAS** — DONE (user ran them; see Status above).
- [x] **Step 2: Copy the files into the repo** — DONE: bytes verbatim in `plugins/ix-truenas/test/fixtures/storageio/` (arcstats 6624 B, diskstats 10161 B, zpool-status 4978 B, proc-stat 234 B, meminfo 58 B).
- [x] **Step 3: Sanity-check the captures** — DONE: diskstats 88 rows × 20 fields (see finding 1); arcstats contains `hits`/`misses`/`size`/`c` (see finding 3); zpool-status shows 3 pools (DATA01 DEGRADED — see finding 4, VIRTUALIZATION01, boot-pool).
- [x] **Step 4: Commit** (gated): `git add plugins/ix-truenas/test/fixtures/storageio/` + `git commit -m "test(ix-truenas): capture ground-truth storage I/O fixtures from <release>"`.

---

### Task 2: SDK — universal parsers + disk rate math (TDD)

**Files:**
- Create: `packages/plugin-sdk/src/storageIo.ts`
- Create: `packages/plugin-sdk/src/storageIo.test.ts`
- Modify: `packages/plugin-sdk/src/index.ts` (add `export * from './storageIo';`)

**Interfaces:**
- Consumes: Task 1 fixture bytes (inline into the test file as template strings).
- Produces (exact names Task 3/5 build on):

```ts
export interface DiskCounters { readOps: number; readSectors: number; writeOps: number; writeSectors: number; msDoingIo: number; weightedMs: number; }
export function parseDiskstats(text: string): Map<string, DiskCounters>;
export interface CpuTimes { iowaitTicks: number; totalTicks: number; }
export function parseProcStatCpu(text: string): CpuTimes | null;   // aggregate 'cpu' line, null when absent
export function parseMemAvailable(text: string): number | null;    // kB→bytes
export function diskIoDelta(prev: DiskCounters, curr: DiskCounters, seconds: number): DiskIoRow | null;
export interface DiskRateState { prev: Map<string, DiskCounters>; lastAt: number; }
export function createDiskRateState(): DiskRateState;
export function diskRates(state: DiskRateState, samples: Map<string, DiskCounters>, now?: number): DiskIoRow[];
export function evictStaleDiskState(state: DiskRateState, now?: number): void;  // evict after 2h unseen
```

`DiskIoRow` (defined here too): `{ name: string; readBps: number | null; writeBps: number | null; readIops: number | null; writeIops: number | null; avgWaitMs: number | null; utilPct: number | null }`.

Sector math: kernel reports sectors in 512-byte units ALWAYS (even on 4Kn disks) — `bytes = sectors * 512`. Document this in a comment. `utilPct = ΔmsDoingIo / (seconds*1000) * 100` clamped 0–100. `avgWaitMs = ΔweightedMs / Δ(readOps+writeOps)`, null when Δops = 0.

**Field layout (Task 1 finding 1):** parse by 1-indexed token position `$4,$6,$8,$10,$13,$14` (reads completed, sectors read, writes completed, sectors written, ms doing IO, weighted ms). Accept any line with ≥14 numeric fields — the fixture box (kernel 6.18) emits 20 fields (discard+flush appended since kernel 5.5, indices unchanged); older TrueNAS kernels emit 18 or 14. Lines with <14 fields are skipped, not fatal.

- [x] **Step 1: Write the failing tests** in `storageIo.test.ts` — transcribe fixture bytes from Task 1 files. Test names + assertions:
  - `parseDiskstats` — returns a Map keyed by device name (`sda`, `nvme0n1`); a known row's `readOps/readSectors/writeOps/writeSectors/msDoingIo/weightedMs` equal the fixture's fields 4/6/8/10/13/14 (1-indexed awk: `$4,$6,$8,$10,$13,$14`); header/blank lines ignored.
  - `parseProcStatCpu` — aggregate `cpu` line → `{ iowaitTicks, totalTicks }` (sum of all fields); missing cpu line → null.
  - `parseMemAvailable` — `MemAvailable:  123456 kB` → `123456 * 1024`; absent → null.
  - `diskIoDelta` — two synthetic counter sets 10 s apart: `readBps = ΔreadSectors*512/10`, `readIops = ΔreadOps/10`, `avgWaitMs = ΔweightedMs/Δops`, `utilPct` correct; `seconds <= 0` → null; `curr < prev` on any counter (reset) → null.
  - `diskRates` FIRST CALL → every row's rates are `null` but names present (Review Focus 1).
  - `diskRates` second call with advanced counters → rates non-null; a disk whose counters went backwards is skipped (Review Focus 2); a disk present in prev but gone from curr disappears from output.
  - `evictStaleDiskState` — drops keys unseen > 2h.
- [x] **Step 2: Run to verify they fail** — `cd packages/plugin-sdk && npx jest storageIo` → FAIL (module not found).
- [x] **Step 3: Implement** `packages/plugin-sdk/src/storageIo.ts` per the signatures above (parsers + delta/rate-state logic; `diskRates` returns rows sorted by name for stable output). Export from `src/index.ts`.
- [x] **Step 4: Run to verify pass** — `npx jest storageIo` → PASS; `npm run build` in the SDK → clean.
- [x] **Step 5: Commit** (gated): stage `packages/plugin-sdk/src/storageIo.ts packages/plugin-sdk/src/storageIo.test.ts packages/plugin-sdk/src/index.ts`.

---

### Task 3: SDK — ARC parser, cache stats, descriptors (TDD)

**Files:**
- Modify: `packages/plugin-sdk/src/storageIo.ts`
- Modify: `packages/plugin-sdk/src/storageIo.test.ts`

**Interfaces:**
- Consumes: Task 2 types (`DiskIoRow` etc.), Task 1 `arcstats.txt` fixture.
- Produces (Task 5/6 build on):

```ts
export function parseArcstats(text: string): Record<string, number>;   // kstat lines "name <type> <value>" → {hits, misses, size, c, ...}; unparseable lines skipped
export interface CacheRateState { prevHits: number | null; prevMisses: number | null; prevAt: number; }
export function createCacheRateState(): CacheRateState;
export function cacheStats(state: CacheRateState, arc: Record<string, number>, now?: number): CacheStats | null;
export function storageIoDescriptors(): MetricDescriptor[];
```

`CacheStats` (define here): `{ kind: string; sizeBytes: number | null; maxBytes: number | null; hitRatio: number | null; extra?: Record<string, number> }`. `cacheStats` returns null when `arc` lacks `size`/`c` (Review Focus 5 — caller omits the cache block); `hitRatio = Δhits/(Δhits+Δmisses)` clamped 0–1, null on first sample or zero delta; `maxBytes` from `c` (0 = unlimited → null); `extra` carries `mfu`, `mru_evict`-style eviction counters when present.

`storageIoDescriptors()` returns exactly:
| key | type/visualization | group | notes |
|---|---|---|---|
| `storage.io.disks` | table: columns `['Disk','Read','Write','Read IOPS','Write IOPS','Wait ms','Util %']` | Storage | |
| `storage.io.volumes` | table: columns `['Volume','Read','Write']` | Storage | |
| `storage.io.zfs` | table: columns `['Pool','Read errors','Write errors','Checksum errors','Data errors','Scrub']` | Storage | |
| `storage.io.cacheHitRatio` | gauge, min 0 max 100, unit `%` | Storage | |
| `storage.io.cacheSize` | gauge, unit `bytes`, format `bytes` | Storage | |
| `system.iowaitPct` | gauge, min 0 max 100, unit `%` | System | |

(Use the SDK's `gaugeMetric`/`tableMetric` factories; check `MetricDescriptor.format` accepts `bytes` before setting it — if not, omit `format` and keep `unit: 'bytes'`.)

- [x] **Step 1: Write the failing tests**:
  - `parseArcstats` — fixture bytes → `hits`/`misses`/`size`/`c` present as numbers; garbage lines skipped.
  - `cacheStats` — first call → `hitRatio` null but `sizeBytes`/`maxBytes` set; second call after hits/misses advanced → hitRatio = Δhits/(Δhits+Δmisses); `c: 0` → `maxBytes` null; arc missing `size` → returns null (Review Focus 5).
  - `storageIoDescriptors` — 6 entries, keys exactly the table above, groups correct.
- [x] **Step 2: Run to verify fail** — `npx jest storageIo`.
- [x] **Step 3: Implement** + rebuild SDK (`npm run build`).
- [x] **Step 4: Run to verify pass** — full SDK suite `npx jest` → PASS (no regressions in diagnostics/sshSurface/etc.).
- [x] **Step 5: Commit** (gated).

---

### Task 4: ix-truenas — jest scaffolding

**Files:**
- Modify: `plugins/ix-truenas/package.json` (devDeps + `test` script)
- Create: `plugins/ix-truenas/jest.config.js`

**Interfaces:**
- Consumes: nothing.
- Produces: a working `npm test` in the plugin — Tasks 5–7 write their tests against it.

The plugin has NO jest infra today (only `test/config.mjs` for the contract kit). Copy the shelly plugin's setup (repo's most complete), adapted to this repo's TS7/ts-jest-TS6 ruling (see SDK `jest.config.js` comments + the `jest/ts-jest-ts6.js` wrapper pattern).

- [x] **Step 1: Add devDeps** `jest`, `ts-jest`, `@types/jest` (versions matching the shelly plugin's lockfile — check it first; the repo builds with TS7 and routes ts-jest through the TS6 wrapper). Then `npm install` inside the plugin. — DONE: jest ^30.5.2, ts-jest ^29.4.14, @types/jest ^30.0.0, @typescript/typescript6 ^6.0.2. CORRECTION: shelly's jest.config.js is plain ts-jest and its suite is BROKEN under TS7 (9/9 suites fail — verified 2026-12-12); the SDK's `jest/ts-jest-ts6.js` wrapper + transform pattern is the proven one and was copied instead. Install required `--legacy-peer-deps` (repo-wide convention: every plugin Dockerfile + ci.yml use it; no ts-jest 29.x peer accepts TS7).
- [x] **Step 2: Inspect the lockfile diff** — must be test deps + version bumps ONLY (npm re-resolves the tree; if unrelated sections churn, revert and reinstall more surgically). — FINDING: the committed lockfile was STALE at HEAD (drizzle-orm era, 69 packages, did not match package.json — express/axios/ssh2/ws absent from it). The Dockerfile uses `npm install` (never `npm ci`), so it never broke builds. Post-install the lockfile is consistent with package.json + the new test deps (520 added incl. jest/babel tree; 62 stale entries dropped).
- [x] **Step 3: Create `jest.config.js`** — ts-jest preset, node env, roots `<rootDir>/src` + `<rootDir>/test`, the TS6 transform wrapper if the SDK's applies here (copy what shelly does). — DONE: SDK wrapper pattern (shelly's does not work here), wrapper copied to `jest/ts-jest-ts6.js`.
- [x] **Step 4: Verify** — write one trivial test (`test/sanity.test.ts`: `expect(1+1).toBe(2)`), run `npm test` → PASS. Keep the sanity test (it guards the infra). — DONE: sanity test also asserts `@unm/plugin-sdk` dist exports resolve under jest (parseDiskstats + storageIoDescriptors). `npm run build` (tsc 7) still clean.
- [x] **Step 5: Commit** (gated).

---

### Task 5: ix-truenas — ZFS backend module (TDD)

**Files:**
- Create: `plugins/ix-truenas/src/storageIo.ts`
- Create: `plugins/ix-truenas/src/storageIo.test.ts`

(Note: `collectPoolDisks` stays in index.ts — Task 1 finding 2 showed pool.query topology carries
`/dev/disk/by-partuuid/…` paths that `bareDiskName()` cannot resolve, so storage-io membership is
resolved on-device instead. Do NOT move or reuse that helper here.)

**Interfaces:**
- Consumes: SDK exports from Tasks 2–3 (`parseDiskstats`, `diskRates`, `createDiskRateState`, `evictStaleDiskState`, `parseArcstats`, `cacheStats`, `createCacheRateState`, types); Task 1 fixture files.
- Produces (Task 6/7 wire against):

```ts
export function buildCollectorScript(): string;   // single read-only shell script, section-delimited:
  // ---DISKSTATS--- / ---PROCSTAT--- / ---MEMINFO--- / ---ARCSTATS--- / ---ZPOOLSTATUS--- / ---DEVPATHS--- / ---SYSBLOCK---
  // zpool status -P captured ONCE into a shell var and echoed for both ---ZPOOLSTATUS--- and ---DEVPATHS---
  // (the latter resolves every /dev/ device path it finds via `readlink -f`, printing "<path> <resolved>" per line;
  //  numeric REMOVED-vdev ids are skipped naturally by the /dev/ filter).
  // ---SYSBLOCK--- = `ls /sys/block` (authoritative whole-disk name whitelist; virtual devices like zd*/loop/dm-*
  //  simply never match a pool member, so no extra filtering needed).
  // arcstats section probes known paths in order (/proc/spl/kstat/zfs/arcstats, then the
  // /sys/kernel/spl fallback) and emits an EMPTY section when none exists — never fails the script.
export function parseCollectorOutput(text: string): {
  diskstats: string; procStat: string; meminfo: string; arcstats: string | null;
  zpoolStatus: string; devpaths: string; sysblock: string;
};  // splits on the section markers; arcstats null when section empty
export interface ZfsPoolDetail {
  readErrors: number; writeErrors: number; checksumErrors: number; dataErrors: number;
  scrub: string | null; memberPaths: string[];   // device paths as printed by zpool status -P (per pool)
}
export function parseZpoolStatus(text: string): Map<string, ZfsPoolDetail>;
export function resolvePoolDisks(
  pools: Map<string, ZfsPoolDetail>, devpaths: Map<string, string>, sysblock: Set<string>
): Map<string, Set<string>>;  // pool → WHOLE-DISK names: map each member path through devpaths (readlink
                              // resolution), strip partition suffixes (regex: /^(nvme\d+|nvme\d+c\d+n\d+|mmcblk\d+)p?\d+$/
                              // → strip p\d+; /^(sd[a-z]+|hd[a-z]+|xvd[a-z]+|vd[a-z]+)\d+$/ → strip trailing digits),
                              // keep only names present in sysblock; unknown/unresolvable paths skipped (never fatal)
export interface StorageIoTrackers { disks: DiskRateState; cache: CacheRateState; iowait: CounterTracker; trend: boolean; }
export function createStorageIoTrackers(trend: boolean): StorageIoTrackers;  // trend=true → module-level 'trend' registry keyed by host; false → 'probe' registry (SEPARATE — probe cycles must not move trend baselines)
export async function collectStorageIoSnapshot(
  exec: (cmd: string) => Promise<string>,   // one-shot SSH exec closure
  trackers: StorageIoTrackers
): Promise<FsIoSnapshot & { zfs: Map<string, ZfsPoolDetail> }>;  // SELF-CONTAINED: membership resolved
                                                                // on-device (no pool.query dependency, no ordering constraint)
```

Collection logic inside `collectStorageIoSnapshot`: run script once → parse sections → `parseDiskstats` → `parseZpoolStatus` → `resolvePoolDisks` (devpaths + sysblock) → FILTER diskstats rows to whole disks that are members of any pool (drop everything else incl. partitions and virtual devices; Review Focus 6) → `diskRates` (trend trackers) → volumes = per-pool sums of member read/write Bps → arcstats (if section non-empty) → `cacheStats` → iowait via the trackers' `CounterTracker` (toBitsPerSec false) → memAvailable → `fsDetail = { zfs: ... }` for the descriptor table. A pool whose members cannot be resolved contributes an empty volume row set (not an error).

- [x] **Step 1: Write the failing tests** (read fixture files from `test/fixtures/storageio/`):
  - `buildCollectorScript` — contains the SEVEN section markers; contains the arcstats path-probe fallback; contains the `readlink -f` DEVPATHS loop; contains NO write commands (assert no `>` / `rm` / `zpool` subcommands other than `status`… i.e. grep the script for forbidden verbs).
  - `parseCollectorOutput` — synthetic sectioned text → all seven fields; empty ARCSTATS section → `arcstats: null`.
  - `parseZpoolStatus` — fixture → per-pool error counts (DATA01/VIRTUALIZATION01/boot-pool); a pool with `errors: No known data errors` → zeros; scrub line parsed; memberPaths collected per pool — including DATA01's by-partuuid paths and its REMOVED line (numeric id, no `/dev/` path) skipped without throwing; boot-pool memberPaths = `/dev/sdw3`, `/dev/sdad3`.
  - `resolvePoolDisks` — fixture-shaped input: by-partuuid paths resolved via a devpaths map to `sdX` whole disks; `/dev/sdw3` → `sdw` (partition-suffix strip); names not in sysblock dropped; nvme partition form (`nvme0n1p1` → `nvme0n1`) covered by a synthetic case.
  - Disk filtering — fixture diskstats containing member `sdw` + non-member `zd240`/`sdw1`/`sr0` → snapshot disks contain exactly the resolved whole-disk members (Review Focus 6).
  - `collectStorageIoSnapshot` with a fake exec returning fixture sections — first call: rates null; second call with advanced diskstats: rates non-null, volumes = sums of resolved members; arcstats section empty → `cache` absent but disks/system present (Review Focus 5).
  - Tracker separation — `createStorageIoTrackers(true)` and `(false)` return disjoint registries; sampling the probe tracker does not change the trend tracker's baselines.
- [x] **Step 2: Run to verify fail** — `npm test` in the plugin. — RED: `Cannot find module '../src/storageIo'`.
- [x] **Step 3: Implement** `src/storageIo.ts` (index.ts untouched — no helper moves); rebuild SDK copy refresh if needed (`file:` link — SDK was already built in Tasks 2–3; re-copy if tsc complains). — DONE, SDK untouched. Refinements vs the plan sketch: (a) `collectStorageIoSnapshot(exec, trackers, now?)` — injectable `now` for deterministic tests; (b) `createStorageIoTrackers(trend, hostKey?)` — the plan said "registry keyed by host" but the sketch signature had no host param; without it two hosts sharing device name `sda` would corrupt each other's baselines in one plugin process; (c) iowait rides ONE CounterTracker (`toBitsPerSec: false`) with keys `iowait`+`total` sampled at the same `now` → pct = rate/rate×100; (d) a pool with zero resolvable members still gets a volume row with null rates (visible pool, no data — not an error).
- [x] **Step 4: Run to verify pass** — `npm test` → PASS; `npm run build` → clean. — 31/31 (29 storageIo + 2 sanity), tsc 7 clean. One test-side fix: the two-call snapshot test initially fed identical arcstats both cycles (zero Δ → null ratio was CORRECT behavior; the test was wrong).
- [x] **Step 5: Commit** (gated).

---

### Task 6: ix-truenas — option + always-on trend wiring

**Files:**
- Modify: `plugins/ix-truenas/src/index.ts` — `PLUGIN_OPTIONS` (new entry after `collectGpus`), `handleMonitoring` (settings read ~line 2166, parallel `Promise.allSettled` batch ~line 2253, metric emission near the pools/disks section ~line 2464+), `buildMetricDescriptors` (line 511: append `...storageIoDescriptors()`).

**Interfaces:**
- Consumes: `collectStorageIoSnapshot`, `createStorageIoTrackers`, `buildCollectorScript` (Task 5); SDK `storageIoDescriptors()` (Task 3); the plugin's existing SSH machinery (`sshPool.get(host, sshPort, sshCreds, { hostKeyVerifier })`, `resolveSshCredentials`, `dynamicSshHostVerifier` — same pattern the container-enrichment/GPU paths use).
- Produces: metric keys `storage.io.disks`, `storage.io.volumes`, `storage.io.zfs` (tables), `storage.io.cacheHitRatio`, `storage.io.cacheSize`, `system.iowaitPct` (gauges) on every metrics poll when enabled.

Option entry (verbatim shape, mirrors `collectGpus`):

```ts
{ key: 'collectStorageIo', label: 'Collect storage I/O & cache metrics', type: 'boolean' as const, default: true,
  description: "Sample per-disk read/write throughput, IOPS, latency, ARC cache stats and iowait over SSH on every metrics poll. Requires a bound SSH secret — without one this is a no-op. Disable on large systems or when SSH probe traffic is unwanted." }
```

Wiring rules:
- `const collectStorageIo = settings.collectStorageIo !== false;`
- Trend collection runs on EVERY poll (metrics-only included) — it is a trend, not inventory. Add to the existing `Promise.allSettled` batch as `storageIoRes`: when `collectStorageIo` AND SSH creds resolve → `collectStorageIoSnapshot(exec, createStorageIoTrackers(true))` — self-contained (membership resolved on-device via the collector script, Task 5), so NO dependency on pool.query results and no ordering constraint within the batch.
- Emission: fulfilled + snapshot → tables/gauges (format bytes via the plugin's existing `formatBytes`; hitRatio ×100 rounded to 0.1). Rejected or exec failure → OMIT all storage-io keys for that poll, `console.warn`, no health impact.
- Option OFF → emit `storage.io.disks = []`, `storage.io.volumes = []`, `storage.io.zfs = []` (authoritative wipe — Review Focus 3); cache/iowait keys omitted.
- No SSH creds + option on → omit everything silently (no-op contract, Review Focus 4).

- [x] **Step 1: Write the failing tests** (extend the plugin jest suite — mock `sshPool`/exec + minimal `/monitoring` request via the existing handler pattern; if index.ts is not directly testable, extract the emission decision into a pure exported helper `storageIoEmission(snapshot | null, { collectStorageIo, sshAvailable }): Record<string, unknown>` in `src/storageIo.ts` and test THAT, wiring index.ts to call it):
  - option off → emission returns the three empty tables and nothing else (Review Focus 3).
  - option on, no SSH → `{}` (Review Focus 4).
  - snapshot with cache → all six keys present, hitRatio scaled 0–100.
  - snapshot null (failure) → `{}` (omit, never wipe).
  - TAKEN: index.ts is not unit-testable here → pure-helper path. 6 tests added (incl. two extra: conditional-key omission when cache/iowait absent; cacheSize-only when hitRatio null). `formatBytes` injected as a parameter (stays pure; index.ts passes its own).
- [x] **Step 2: Run to verify fail** — `npm test`. — RED: TS2305 `storageIoEmission` not exported.
- [x] **Step 3: Implement** the wiring in index.ts. — DONE. Actual anchors (plan estimates drifted): option entry after `collectGpus` (~:460), `collectStorageIo` read + `storageIoCreds` slot-only resolve (~:2206), batch destructuring + `storageIoRes` entry (~:2267/:2338), emission before `res.status(200).json` (~:3161), `...storageIoDescriptors()` in `buildMetricDescriptors` (~:533) AND a key-presence filter in `descriptorsFromMetrics` (~:3226 — the per-poll descriptor echo; without it the new keys would render descriptor-less). Empty-stdout guard in the exec closure (broken session → reject → omit, never wipe).
- [x] **Step 4: Run to verify pass** — `npm test` + `npm run build` → PASS/clean. — 37/37, tsc 7 clean.
- [x] **Step 5: Commit** (gated).

---

### Task 7: ix-truenas — live probe key `storageIo`

**Files:**
- Modify: `plugins/ix-truenas/src/index.ts` — `PROBE_KEYS` (~line 3515: add `'storageIo'`), the `/probe` handler (~line 3523: dispatch), the probe-key documentation comment block above `PROBE_KEYS`.

**Interfaces:**
- Consumes: `collectStorageIoSnapshot`, `createStorageIoTrackers(false)` (probe registry — disjoint from trend, Task 5), `buildCollectorScript` (Task 5); `FsIoSnapshot` (SDK).
- Produces: `POST /probe` with `keys: ['storageIo']` → `metrics.storageIo = FsIoSnapshot & { zfs: [...] }` (serialize the zfs Map as an array of `{ pool, ...detail }` — JSON-safe).

Handler rules: reuses the handler's existing SSH-slot requirement (it already throws "No SSH credential bound" before key dispatch — no new auth path); one `sshPool.get` + one exec via `buildCollectorScript()` — membership is resolved inside the collector script (Task 5 redesign), so no fresh `pool.query` needed; first probe call → null rates (contract, webapp shows "—"); probe failure → throw (502 envelope, same as containerStats).

- [x] **Step 1: Write the failing tests** — probe dispatch unit tests mirroring the existing containerStats/vmStats test pattern if present, else: requested `['storageIo']` with mocked sshPool → collector called with the probe-registry trackers and the script command; unknown-key behavior unchanged (`['bogus']` → the existing "No supported probe keys" throw); default key set unchanged (`containerStats` still default). — DEVIATION: no express-handler test harness exists in the plugin (no precedent to mirror); the testable seams (collector script/parsers/snapshot/emission) are covered by the 35 unit tests, and dispatch correctness is verified on-box in Task 8. The handler change is 3 lines of dispatch + a response block reusing tested code.
- [x] **Step 2: Run to verify fail** — `npm test`. — n/a (see Step 1 deviation); build-first RED was the module absence in Task 5.
- [x] **Step 3: Implement.** — DONE. `PROBE_KEYS` + `'storageIo'` (~:3570), Promise.all entry with the PROBE-registry trackers `createStorageIoTrackers(false, host)` (~:3649), response block emitting raw `FsIoSnapshot` with the zfs Map serialized as `{pool, ...detail}[]` (~:3711). Same empty-stdout guard as the trend path.
- [x] **Step 4: Run to verify pass** — `npm test` + `npm run build` → PASS/clean. — 37/37, SDK + plugin tsc clean.
- [x] **Step 5: Commit** (gated).

---

### Task 8: Repo-wide verification + devvm deploy

**Files:** none (verification only).

**Interfaces:**
- Consumes: everything above.

- [x] **Step 1: Full local gates** — SDK `npm run build && npx jest`; refresh SDK copies in ix-truenas node_modules; plugin `npm run build && npm test`; repo `make test` (baseline counts per unm-dev-stack skill). — DONE: SDK build+jest clean (128/128); SDK copy refreshed into ix-truenas node_modules; plugin build (tsc 7) + jest clean (37/37); `make test`: api jest 903/904 first pass — 3 suites flaked (2× jest-worker SIGKILL = documented OOM noise, 1× OTP random-collision), all 3 re-run `--runInBand` → 19/19 pass; webapp vitest exit 0; verify-ip-math 130/0. Branch touches plugin+SDK only — nothing in api/webapp.
- [x] **Step 2: Deploy to devvm** per the unm-dev-stack skill's plugin-deploy recipe; confirm the plugin registers with the API and `/discover` shows the new option + descriptors. — DONE: minimal-footprint path — transferred `packages/plugin-sdk` + `plugins/ix-truenas` + `scripts` (repo-root shape, node_modules/dist excluded) to `~/ix-truenas-deploy` outside the repo; untracked `docker-compose.storageio-override.yml` replaces only `build.context` (validated via `compose config`); `up -d --build --no-deps ix-truenas-plugin` — user's api/unm-ca untouched; devvm tree was clean on main @ 83438f3 (= branch base). Verification: container healthy on the new image; API log shows `[register] plugin "TrueNAS Plugin" self-registered` + `[discovery] upserted`; `/discover` shows the `collectStorageIo` option and all six descriptors (`storage.io.disks/volumes/zfs` tables, `storage.io.cacheHitRatio/cacheSize` gauges, `system.iowaitPct` gauge — 14 descriptors total, was 8). Override file removed after the successful build per the skill; `~/ix-truenas-deploy` kept (outside the repo, enables a rebuild).
- [x] **Step 3: Contract kit** — `node packages/plugin-test-kit/bin/run.mjs ix-truenas` (kit's `test/config.mjs` expectations must still pass; storage-io is not exercised by the kit — that's expected, the plugin's own jest suite is the gate). — DONE: ix-truenas 20✓ 0✗ 1skip; full `run-all.mjs`: 31/31 plugin kits PASS (SDK change ships to every plugin — all green).
- [ ] **Step 4: On-box truth check (needs the user's TrueNAS)** — bind SSH, poll once, verify: `storage.io.disks` rows match real device names, rates non-null on the second poll, `storage.io.cacheHitRatio` sane (30–99% on a warm box), `system.iowaitPct` present. Then trigger a live probe (`keys:['storageIo']`) and eyeball the snapshot. Record observed values in the branch notes. — **PENDING USER**: devvm stack has no devices (empty state.db) so not exercisable there; needs the production TrueNAS with an SSH slot bound in UNM. Steps handed to the user in the report.
- [x] **Step 5: Report** — what shipped, what was verified on-box vs mocked, follow-ups (webapp live panel, other backends). — delivered in the final report (push + PR remain separate authorizations).

---

## Self-review notes (author)

- Spec coverage: SDK contract (T2/T3), ZFS backend (T5), trend + option + wipe/omit (T6), probe key (T7), fixtures/verification gate (T1/T8), testing strategy (all). Webapp + other backends are explicitly out of v1 per spec.
- Type consistency: `DiskIoRow`/`CacheStats`/`FsIoSnapshot` defined once in SDK T2/T3, consumed by T5–T7 by the same names; `collectStorageIoSnapshot` signature identical in T5 (produces) and T6/T7 (consumes).
- Proportion: plan ≈ 2× spec — acceptable given TDD step structure; bodies deliberately omitted.