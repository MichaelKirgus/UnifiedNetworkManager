# Gigaset DECT Plugin Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `plugins/gigaset-dect` — a UNM plugin monitoring Gigaset Nx70 DECT base stations (N610 first) via SNMP: per-BS DECT statistics, counter rates, health verdicts.

**Architecture:** Dedicated SNMP plugin on `@unm/snmp-client` (GetBulk walk of enterprise `1.3.6.1.4.1.32775.1.1` + system group), pure parser/health/metrics modules, thin `/monitoring` wiring on `@unm/plugin-sdk` `createPluginServer`. Contract-tested against the kit's pure-JS SNMP v2c mock; pure logic unit-tested.

**Tech Stack:** TypeScript 5.9 + jest 30 + ts-jest 29 (nut pattern — the repo's only proven jest-running plugin combo; TS7 packages don't run jest), `@unm/plugin-sdk`, `@unm/snmp-client`, `@unm/plugin-test-kit`, Docker multi-stage.

**Spec:** `docs/superpowers/specs/2026-12-13-gigaset-dect-plugin-design.md`

## Global Constraints

- EUPL-1.2 (copy `plugins/nut/LICENSE.md`), fresh `PLUGIN_UUID` via `crypto.randomUUID()` (generate once, hardcode in `src/index.ts`), version `0.1.0`.
- `/monitoring` always answers 200 with `health`; never 5xx; per-request timeout ≤ 9 s (option max 9000).
- `npm install --legacy-peer-deps` in the plugin dir on devvm (repo convention).
- Scaffold shape (package.json scripts, tsconfig, jest.config.js, Dockerfile, icons) cloned from `plugins/nut`; kit contract shape cloned from `plugins/generic-snmp/test/config.mjs`.
- Dependencies: `@unm/plugin-sdk` + `@unm/snmp-client` (file: links) + bonjour-service/cors/express (SDK server peers, as nut); no ssh2.
- **Commits deferred:** per Michael's standing rule, no `git commit`/`push` without his explicit authorization. Work on branch `feat/gigaset-dect-plugin` (from `main`); tasks end with verified green suites, changes left in the working tree.
- Kit SNMP mock is v2c-only — contract tests use v2c credentials against the mock; the real device requires v3 authPriv (Task 8's live walk is the v3 gate).

## Review Focus

1. bsMAC index encoding may differ between agent implementations (raw octet arcs vs length-prefixed vs hex-string) — parser must decode leniently; the live walk confirms the real device. → Task 1 test `decodes both MAC index encodings`.
2. Statistics-window reset (bsFrom moved / counters decreased) must not yield spurious warnings or negative rates. → Task 2 test `marks reset and skips verdict`.
3. First poll with no prior sample must be ok (rates null, no verdicts), not warning. → Task 2 test `first poll yields null rates and ok`.
4. Firmware may serve columns/OIDs beyond the 2017 MIB (sync swaps, PTP offset) — unknown columns/slots must not break parsing. → Task 1 test `ignores unknown columns and slots`.
5. Device answers SNMP but the statistics subtree is empty (SNMP on, no BS registered) → critical, not ok. → Task 2 test + Task 6 smoke scenario 3.

---

### Task 1: Scaffold + ein2MIB statistics parser

**Files:**
- Create: `plugins/gigaset-dect/{package.json,tsconfig.json,jest.config.js,LICENSE.md}`, `plugins/gigaset-dect/src/gigasetMib.ts`, `plugins/gigaset-dect/test/gigasetMib.test.ts`
- Test: `plugins/gigaset-dect/test/gigasetMib.test.ts`

**Interfaces:**
- Consumes: `SnmpValue` from `@unm/snmp-client`.
- Produces (Tasks 2–5 build on these):
  - `GIGASET_ENTERPRISE_OID = '1.3.6.1.4.1.32775'`, `BS_STATISTICS_ROOT = '1.3.6.1.4.1.32775.1.1'`
  - `DectBsRow { slot: number; mac: string; name: string | null; rpn: string | null; cluster: number | null; syncLevel: number | null; since: string | null; until: string | null; conn: number; hoIn: number; hoOut: number; callDrop: number; syncLoss: number; busy: number; dpcOff: number }` — MIB `bsAsync` maps to `syncLoss` (`async` is a reserved word).
  - `parseStatisticsWalk(entries: Iterable<{ oid: string; value: SnmpValue }>): DectBsRow[]`
  - `decodeMacIndex(indexOid: string): string | null` → `AA:BB:CC:DD:EE:FF`; tries length-prefixed arcs, raw octet arcs, and 12-char ASCII hex in that order; null if undecodable.
  - `isGigasetObjectId(objectId: string | null): boolean` — true only when the dotted OID starts with `1.3.6.1.4.1.32775` (tolerates a leading dot).
  - OID layout: slot *N*, column *k* → `1.3.6.1.4.1.32775.1.1.N.1.k.<index>`; columns 1–14 = bsMAC, bsFrom, bsTo, bsRPN, bsName, bsCl, bsLv, bsConn, bsHoIn, bsHoOut, bsCallDrop, bsAsync, bsBusy, bsDpcOff. `bsFrom`/`bsTo`/`bsRPN` are OCTET STRINGs → `string | null`; the bsCl/bsLv/bsConn/bsHoIn/bsHoOut/bsCallDrop/bsAsync/bsBusy/bsDpcOff columns are INTEGERs → `number`. `bsMAC` is SIZE(0|12) — the on-wire encoding is confirmed by the live walk (Review Focus 1).

- [x] **Step 0: Branch + scaffold.** On devvm: `git checkout -b feat/gigaset-dect-plugin` (from main; untracked files carry over). Copy nut's scaffold: package.json (rename `unm-plugin-gigaset-dect`, version 0.1.0, description; add `"@unm/snmp-client": "file:../../packages/snmp-client"` dep), tsconfig.json, jest.config.js, LICENSE.md, icons/, Dockerfile. `npm install --legacy-peer-deps`; `npm run build` passes with a stub `src/index.ts`.
- [x] **Step 1: Write failing test** `test/gigasetMib.test.ts` (fixtures: full dotted OIDs as strings):
  - `parses a single BS row (N610 singlecell)` — 14 columns at slot 1, raw-octet MAC index → one complete row.
  - `parses multiple slots (N870 multicell shape)` — rows at slots 1 and 37 → two rows, `slot` preserved.
  - `returns empty for an empty walk`.
  - `decodes every MAC index encoding` — raw octet arcs, length-prefixed arcs, and 12-char ASCII hex → same `AA:BB:…` MAC.
  - `recognises Gigaset sysObjectID prefixes` — `.1.3.6.1.4.1.32775…` and `1.3.6.1.4.1.32775…` → true; other enterprise OIDs / null → false.
  - `ignores unknown columns and slots` — column 15+ / OIDs outside the enterprise tree present → still exactly the known rows.
  - `tolerates missing columns` — row without bsBusy still parses (null/0 defaults pinned in the test).
- [x] **Step 2: Run → verify RED.** `npx jest test/gigasetMib.test.ts` — fails: `Cannot find module '../src/gigasetMib'`.
- [x] **Step 3: Implement** `src/gigasetMib.ts` — constants, column map, group by (slot, index), lenient MAC decode, numeric coercion.
- [x] **Step 4: Run → verify GREEN** — 6 tests pass, `npm run build` clean.
- [ ] **Step 5 (deferred — Michael's authorization):** `git add plugins/gigaset-dect && git commit -m "feat(gigaset-dect): scaffold + ein2MIB statistics parser"`.

### Task 2: Counters + health (pure logic)

**Files:** Create `src/counters.ts`, `src/health.ts`, `test/counters.test.ts`, `test/health.test.ts`

**Interfaces:**
- Consumes: `DectBsRow` (Task 1); `CounterTracker` from `@unm/plugin-sdk` — **read `packages/plugin-sdk/src/rates.ts` first**: if it exposes raw deltas, reuse; otherwise keep a module-level last-seen map for health deltas and use `CounterTracker.sample` for rates (generic-snmp's `computeRates` pattern).
- Produces:
  - `BsDeltas { reset: boolean; deltas: Partial<Record<'conn'|'hoIn'|'hoOut'|'callDrop'|'syncLoss'|'busy'|'dpcOff', number>>; rates: { callSetupRate: number | null; callDropRate: number | null; lanDropRate: number | null; syncLossRate: number | null } }` — rates per second (confirm `CounterTracker.sample` unit in rates.ts; pin in tests).
  - `computeBsDeltas(host: string, rows: DectBsRow[], now?: number): Map<string /*mac*/, BsDeltas>` — module-level state, key `${host}:${mac}`; reset when any counter decreased OR `since` changed → `reset: true`, empty deltas, null rates.
  - `HealthVerdict { health: Health; healthReasons: string[] }`
  - `evaluateDect(rows: DectBsRow[], deltas: Map<string, BsDeltas>): HealthVerdict` — **refinement of the design's `(rows, sys, deltas)`: system facts never affect the verdict, so they drop out** (metrics-only). Zero rows → critical `"no base-station statistics reported — check the device's SNMP manager configuration"`. ≥1 row → ok unless a non-reset BS has dpcOff/syncLoss/callDrop delta > 0 → one warning listing every counter ("LAN/TCP-IP drops to <mac>: N", "DECT sync lost: N", "calls dropped: N").
  - `snmpFailureVerdict(err: unknown): HealthVerdict` — /auth|security|authentication/i → critical `"SNMP authentication failed"`; /timeout|ECONNREFUSED|ENETUNREACH|no response|noAnswer/i → critical `"base station unreachable"`; else → critical `"SNMP collection failed: <message>"`.
- [x] **Step 1: Write failing tests** — `counters.test.ts`: delta matrix (each counter zero/non-zero), `marks reset and skips verdict` (counter decrease + `since` change), `first poll yields null rates and ok`. `health.test.ts`: no-rows critical, delta→warning matrix (each counter), multi-counter collapse into one warning, `snmpFailureVerdict` mapping (auth/timeout/generic).
- [x] **Step 2: Run → verify RED** (modules not found).
- [x] **Step 3: Implement** both modules.
- [x] **Step 4: Run → verify GREEN** — full `npx jest` suite passes (all tasks' suites stay green).
- [ ] **Step 5 (deferred):** commit `"feat(gigaset-dect): counter deltas + DECT health verdicts"`.

### Task 3: Metric descriptors

**Files:** Create `src/metrics.ts`, `test/metrics.test.ts`

**Interfaces:**
- Consumes: `MetricDescriptor` from `@unm/plugin-sdk`.
- Produces: `buildDescriptors(bsKeys: string[]): MetricDescriptor[]` — one table `dect.baseStations` (visualization `'table'`, group `'DECT'`, `rows: bsKeys`, `columns: ['mac','name','rpn','cluster','syncLevel','since','until','conn','hoIn','hoOut','callDrop','syncLoss','busy','dpcOff','callSetupRate','callDropRate','lanDropRate','syncLossRate']`) + system-group descriptors (`system.description`, `system.objectId`, `system.name`, `system.uptime` — generic-snmp factory shape, group `'System'`). `DISCOVER_METRICS = buildDescriptors([])`.
- [x] **Step 1: Write failing tests** — table descriptor has rows+columns arrays and every column is a string; `DISCOVER_METRICS` non-empty; a fixture metrics object's every key has a descriptor (contract cross-check).
- [x] **Step 2: Run → verify RED.**
- [x] **Step 3: Implement.**
- [x] **Step 4: Run → verify GREEN** (full suite).
- [ ] **Step 5 (deferred):** commit `"feat(gigaset-dect): metric descriptors"`.

### Task 4: Plugin wiring (/monitoring, /discover, client)

**Files:** Create `src/gigasetClient.ts`, rewrite stub `src/index.ts`, flesh out `src/deviceSupport.ts`

**Interfaces:**
- Consumes: Tasks 1–3 exports; `createPluginServer`, `resolvePluginIdentity`, `readSettings`, `hostFromAddress`, `clampInt`, `errorDescriptor`, `createPluginLogger`, `Health`, `MetricDescriptor` from `@unm/plugin-sdk`; `snmpWalk`, `buildSnmpCredentials`, `SnmpCredentials`, `TransportOptions` from `@unm/snmp-client`.
- Produces:
  - `GigasetWalkOptions { port: number; timeoutMs: number; retries: number }`
  - `SystemFacts { description: string | null; name: string | null; objectId: string | null; uptimeSeconds: number | null }` (timeticks ÷ 100 → seconds)
  - `walkDectStatistics(host: string, creds: SnmpCredentials, opts: GigasetWalkOptions): Promise<DectBsRow[]>` — `snmpWalk(host, creds, [BS_STATISTICS_ROOT], opts)` → entries → `parseStatisticsWalk`; throws on transport errors (wiring catches).
  - `walkSystem(host: string, creds: SnmpCredentials, opts: GigasetWalkOptions): Promise<SystemFacts>` — walk `.1.3.6.1.2.1.1`; missing scalars → null fields.
  - index.ts: `PLUGIN_UUID` (generated once at scaffold), `PLUGIN_NAME = 'Gigaset DECT Plugin'`, identity via `resolvePluginIdentity` (version 0.1.0, vendors `['gigaset']` — kit T2 validates; if rejected use `['generic']`), capabilities `['monitoring']`.
  - `PLUGIN_OPTIONS`: `snmpPort` (int, 161), `timeoutMs` (int, default 5000, min 1000, **max 9000**), `retries` (int, 2), `logToApi` (bool, true — generic-snmp pattern).
  - `createPluginServer({ identity, logTag: 'gigaset-dect-plugin', assetsDir, discovery: { requiredSecretType: 'snmp', metrics: DISCOVER_METRICS, options: PLUGIN_OPTIONS, deviceSupport: GIGASET_DEVICE_SUPPORT } })`; `server.listen()`.
  - `/monitoring` flow: readSettings → hostFromAddress → `buildSnmpCredentials(body.credentials)` → fail() 200-critical paths (no address / no creds) → ONE shared client module instance → `walkSystem` + `walkDectStatistics` → non-Gigaset gate: `!isGigasetObjectId(sys.objectId)` → fail critical `"not a Gigaset DECT device (sysObjectID …)"` (walk answered, wrong device family) → `computeBsDeltas` → `evaluateDect` → metrics `{ 'system.*': …, dect.baseStations: { <mac>: {…18 columns} }, 'dect.baseCount': rows.length (summary: true) }` → descriptors + `errorDescriptor()` on failure → 200 `{ deviceId, collectedAt, health, healthReasons?, metrics, metricDescriptors, activeSettings }`. Never throws, never 5xx. Catch-all → `snmpFailureVerdict`.
  - deviceSupport.ts: `GIGASET_DEVICE_SUPPORT: DeviceSupport` — license EUPL-1.2 (`LICENSE.md`), `docPath: 'docs/README.md'`, `defaultCapabilities: [{ name: 'monitoring', label: 'DECT base-station statistics (Gigaset Nx70)' }]`.
- [x] **Step 1: Write failing test** — extend the stub check: `npm run build` + start `node dist/src/index.js` on a test port → `GET /healthz` 200; `GET /discover` JSON contains the uuid, options (snmpPort/timeoutMs/retries/logToApi), `requiredSecretType: 'snmp'`, deviceSupport. (Transport-level behaviour is covered by Tasks 5–6, not here.)
- [x] **Step 2: Run → verify RED** (server not wired / discover empty).
- [x] **Step 3: Implement** client + wiring.
- [x] **Step 4: Run → verify GREEN** — healthz/discover checks pass; full jest suite green; `npm run build` clean.
- [ ] **Step 5 (deferred):** commit `"feat(gigaset-dect): monitoring wiring + discovery"`.

### Task 5: Kit fixture + contract suite

**Files:** Create `packages/plugin-test-kit/src/mocks/gigasetMibs.js`; Modify `packages/plugin-test-kit/src/mocks/index.js` (export `gigasetMib`); Create `plugins/gigaset-dect/test/config.mjs`

**Interfaces:**
- Consumes: kit `startSnmpMock({ mib, community })` (rows `{ oid, value: { type: 'str'|'int', data } }`, full dotted OIDs); generic-snmp's config.mjs shape (`setup({ startSnmpMock, getDeadUdpPort })` → `{ mocks, config }`).
- Produces: `gigasetMib()` — system-group scalars (`.1.3.6.1.2.1.1.{1,2,3,5}.0`; sysObjectID = a string under `.1.3.6.1.4.1.32775`) + one N610-shaped BS row at slot 1, all 14 columns, MAC index in raw-octet encoding (comment: real-device encoding confirmed in Task 8). `test/config.mjs`: live `127.0.0.1` + dead `127.0.0.2`, `settings: { snmpPort: snmp.port, timeoutMs: 1500, retries: 1 }`, `settingsForDead: { snmpPort: <dead port>, timeoutMs: 1000, retries: 0 }`, `credentials: { version: 'v2c', community: 'public' }`, `expectHealth: 'ok'`, `expectDeadHealth: 'critical'`, extraChecks: mock received a GetBulk for the `32775` subtree.
- [x] **Step 1: Write fixture + config** (this task is wiring to an existing mock agent — the contract suite IS the test).
- [ ] **Step 2: Run → verify FAIL first.** `cd plugins/gigaset-dect && npm run build && cd ../.. && node packages/plugin-test-kit/bin/run.mjs gigaset-dect` — expected failure mode pinned before fixing (e.g. T4 health mismatch or T2 descriptor rejection — note which).
- [x] **Step 3: Fix whatever the suite surfaces** (parser/wiring/fixture mismatches), re-run → T1–T5 green. If T2 rejects vendor `gigaset`, switch to `generic` and re-run. *nothing surfaced — green on first run (14 passed / 0 failed / 4 skipped).*
- [ ] **Step 4 (deferred):** commit `"test(gigaset-dect): kit contract suite + gigasetMibs fixture"`.

### Task 6: Smoke scenarios

**Files:** Create `plugins/gigaset-dect/smoke-test.ts` (follow `plugins/nut/smoke-test.ts` mechanics — read it first; mock + built plugin on test ports, avoid the plugin health port)

- [x] **Step 1: Write the five scenarios** — (1) ok single BS via `gigasetMib`; (2) warning — second poll with dpcOff/callDrop/syncLoss incremented → warning health with reasons; (3) critical — empty statistics MIB; (4) critical — dead port; (5) critical — sysObjectID outside the enterprise tree (a generic SNMP device answering) → `"not a Gigaset DECT device"`.
- [x] **Step 2: Run → verify RED→GREEN** — all five scenarios pass.
- [ ] **Step 3 (deferred):** commit `"test(gigaset-dect): smoke scenarios"`.

### Task 7: Docs, Dockerfile, compose wiring

**Files:** Create `plugins/gigaset-dect/docs/README.md`, `plugins/gigaset-dect/Dockerfile` (nut's shape, renames, keep the `UNM_BUILD_TAG` RUNTIME block); Modify `docker-compose.dev.yml` (service `gigaset-dect-plugin`, host port **4032**:4080 — verified free vs origin/main 4001–4031 and feat/nut-upsd-plugin ≤ 4030)

- [x] **Step 1:** README content — device-side setup (web UI → System → SNMP: manager address required on fw ≥ 2.36; v3 authPriv, SHA + AES-128), UNM device setup (snmp secret fields), metric reference (18 columns), health verdict table, phase-2 note (SIP registration via web UI/CLI/syslog — not SNMP).
- [x] **Step 2:** Dockerfile + compose wiring; verify: `docker build` passes for the plugin; `grep '"4032:4080"' docker-compose.dev.yml` matches.
- [ ] **Step 3 (deferred):** commit `"docs(gigaset-dect): README, Dockerfile, compose service"`.

### Task 8: Deploy + live verification (Michael-dependent)

- [ ] **Step 1:** Deploy to devvm per the `unm-dev-stack` skill (plugin-deploy-devvm flow); verify API registration + discovery via the API.
- [ ] **Step 2 (needs Michael):** he enables SNMP on the N610 (manager address + v3 user) and provides credentials; run the live walk `snmpwalk -v 3 -l authPriv … 1.3.6.1.4.1.32775.1.1`; compare served OIDs/columns vs the 2017 MIB; confirm the real MAC index encoding — if it differs from the parser's lenient decode, add support TDD-style.
- [ ] **Step 3:** Bind the device in UNM → confirm ok health + metrics render in the devices view.