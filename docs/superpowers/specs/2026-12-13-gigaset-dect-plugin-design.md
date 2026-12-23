# Gigaset DECT (Nx70) Monitoring Plugin — Design

Date: 2026-12-13 · Status: approved (Michael, 2026-12-13: "OK, create implementation plan and then TDD build"); builder-check review complete (2026-12-13, independent reviewer): "nothing important left" — no amendments.

## Intent & why

Michael installed a Gigaset N610 IP PRO DECT base (singlecell: DECT manager +
base station in one appliance). It exposes a documented SNMP surface (enterprise
`1.3.6.1.4.1.32775`, `ein2MIB`): per-base-station DECT statistics and two
traps. No UNM plugin covers Gigaset DECT today.

Dedicated plugin, not a `generic-snmp` extension — Michael's call: DECT is
niche ("nobody have an benefit from it if we pack it in the generic plugin"), a
plugin is the opt-in deployment unit, and phase 2 will add device configuration
via the vendor API, which cannot live in a generic SNMP plugin anyway.
(Documented exception to the "SNMP stays in generic-snmp" convention.)

Phase 1 (this design): SNMP monitoring only. SIP account registration state is
phase 2 (Michael: "OK, sip registration in phase 2") — and it is not on the
SNMP surface at all (verified: zero SIP objects in ein2MIB); phase 2 will reach
it via the device web UI's HTTP endpoints, its SSH CLI, or syslog.

## Goals

- Discover + verify Gigaset DECT bases at enterprise OID
  `1.3.6.1.4.1.32775` (sysObjectID under the enterprise tree = fast detection
  signal).
- Poll DECT base-station statistics via SNMPv3 (authPriv, SHA + AES-128 — the
  device's documented profile; agent port 161) and report per-BS:
  - identity: MAC, name, RPN number, cluster, sync level, statistics window
    (`bsFrom`/`bsTo`);
  - counters: connection setups, handover in/out, call drops, DECT-over-air
    sync losses, busy (max connections), LAN/TCP-IP drops;
  - counter rates via `CounterTracker` (calls/min, drops/min, …) — same pattern
    as generic-snmp's interface throughput.
- Health verdict from row presence + counter deltas (see Health mapping).
- System group basics (uptime, description, name) — this plugin owns the device
  exclusively; no coexistence with generic-snmp.
- Works for the whole Nx70 family (N530/N610/N670/N770/N870 share ein2MIB); the
  data model is keyed by BS MAC so multicell systems (one row per managed base)
  need no redesign — v1 target is the singlecell N610 (exactly one row).

## Non-goals (v1)

- **No SNMP traps.** Traps (`trBsOnlineState` `.2.1`, `trBsSyncState` `.2.2`)
  need a UDP/162 listener + event pipeline; no such infra exists in the repo and
  polling already catches offline/sync-loss within one poll cycle. My call,
  flagged: phase-3 candidate if sub-poll-cycle alerting is ever needed.
- **No SIP account registration state** — phase 2 (not on the SNMP surface; see
  Intent). No recon of the web UI/CLI/syslog paths in this design.
- **No configuration actions / vendor API writes** — phase 2.
- **No `/inventory` capability endpoint in v1** — my call, flagged (NUT pattern):
  static facts (model/firmware from `sysDescr`, BS count) ship as text metrics
  in the monitoring payload; a proper `/inventory` endpoint can follow without
  breaking anything.
- **No per-BS virtual entities** (N870 multicell hub-aggregator) — the table
  tolerates 1..61 rows, but v1 does not split them into virtual devices.
- **No kit-mock SNMPv3 support in v1** — the kit's `snmpMock.js` is v2c-only
  (verified: no USM code anywhere in plugin-test-kit); contract tests drive the
  plugin with v2c credentials against the mock. The v3 wire format is
  `@unm/snmp-client`'s proven domain (generic-snmp). Extending the mock to v3
  is a flagged stretch, not a gate.

## Constraints

- `/monitoring` always answers 200 with `health` carrying the verdict
  (PLUGIN-DEVELOPMENT.md contract); per-request timeout ≤ 9 s.
- Device-side: SNMP is disabled until a manager address is set in the device web
  UI (fw ≥ 2.36); v3 authPriv with SHA auth + CFB-AES-128 privacy; the
  transport rejects DES on Node ≥ 17 (the device uses AES anyway).
- ein2MIB (rev 2017-06-28) may lag newer firmware's web UI columns (sync swaps,
  PTP offset, missed calls). v1 implements the MIB; a live `snmpwalk` against
  the real N610 during development settles what the device actually serves
  (Michael has the device + credentials).
- Repo: `@unm/snmp-client` (GetBulk walks, v3 USM) is the transport;
  `CounterTracker` for rates; metric descriptors follow the SDK's ARRAY/TABLE
  form; EUPL-1.2; fresh `PLUGIN_UUID`; compose-only wiring.

## Approaches considered

1. **Dedicated plugin, SNMP polling (chosen).** Detection + one GetBulk walk of
   the statistics subtree + parse + health verdict. Transport, counter tracking,
   and the contract-kit SNMP mock harness all already exist.
2. Extend `generic-snmp` with a Gigaset module. Rejected (Michael): niche
   payload in a generic plugin can't be opted out per environment; the phase-2
   config API has no home there; generic-snmp's walk map is standard-MIB only.
3. Dedicated plugin + traps from day one. Rejected for v1: new UDP listener +
   event pipeline infra, no precedent in repo; polling covers the signals.
4. Scrape the web UI over HTTP for status. Rejected for phase 1: the XHTML UI is
   an internal surface; SNMP is the sanctioned, documented one. (Revisit in
   phase 2 for SIP registration state, where SNMP has nothing.)

## Design

### MIB module — `src/gigasetMib.ts`

OID constants + row parser:

- Enterprise tree `1.3.6.1.4.1.32775`; `bsStatistics` root = `…32775.1.1`; 61
  table slots `…1.1.1` … `…1.1.61`, each `SEQUENCE OF` entries indexed by
  `bsMAC`; 14 columns per entry: `bsMAC`(1) `bsFrom`(2) `bsTo`(3) `bsRPN`(4)
  `bsName`(5) `bsCl`(6) `bsLv`(7) `bsConn`(8) `bsHoIn`(9) `bsHoOut`(10)
  `bsCallDrop`(11) `bsAsync`(12) `bsBusy`(13) `bsDpcOff`(14) — column *k* of
  slot *N* walks to `1.3.6.1.4.1.32775.1.1.N.1.k.<index>`.
- `parseStatisticsWalk(oids): DectBsRow[]` — one walk of the `…32775.1.1`
  subtree covers all 61 slots (agents return only populated OIDs); group
  returned OIDs into `(slot, column, index)` rows; decode the `bsMAC` index per
  RFC 2578 string-index encoding into `AA:BB:CC:DD:EE:FF` (pattern:
  generic-snmp's `normalizeMac`; snmp-client's `suffixOf`/walk output shape pins
  the details). Slot semantics (does slot *N* mean a fixed BS?) are unverified —
  the parser stays slot-agnostic; the real-device walk settles it.
- `DectBsRow`: `{ slot, mac, name, rpn, cluster, syncLevel, since, until, conn,
  hoIn, hoOut, callDrop, async, busy, dpcOff }` — counters typed per
  snmp-client's value typing.

### Collection — `src/gigasetClient.ts`

Thin wrapper over `@unm/snmp-client` (no new deps):

- `walkDectStatistics(credentials, opts): Promise<DectBsRow[]>` — GetBulk walk
  of the statistics root; empty result → `[]` (drives the "no BS" verdict).
- `walkSystem(credentials, opts): Promise<SystemFacts>` — `.1.3.6.1.2.1.1`:
  `sysDescr`, `sysName`, `sysObjectID`, `sysUpTime` (generic-snmp's system walk
  minus ifTable).
- Options: `snmpPort` (default 161), `timeoutMs` (≤ 9000), `retries`.
- Construct the snmp-client once per plugin instance and share (per-request
  clients disable caching — known pitfall).

### Health mapping — `src/health.ts`

`evaluateDect(rows, sys, deltas): { health, healthReasons, metrics }`

- SNMP unreachable / timeout / auth failure → critical ("base station
  unreachable", "SNMP authentication failed", …).
- Device answers, zero BS rows → critical ("no base-station statistics — check
  SNMP manager config / BS registration"). My call, flagged.
- ≥1 row → ok, then per-row delta verdicts since last poll:
  - `dpcOff` delta > 0 → warning "LAN/TCP-IP drops to <bs>: N" (the BS lost
    network — it reports again, so it recovered);
  - `async` delta > 0 → warning "DECT sync lost: N";
  - `callDrop` delta > 0 → warning "calls dropped: N";
  - all non-zero deltas collapse into one warning listing every counter.
- First poll after a statistics-window start (`bsFrom` moved / counters
  decreased) → `CounterTracker` reset-skip, no verdict, ok.
- `bsLv` (sync level) ships as a metric only, no verdict in v1 — semantics
  (higher = further from sync origin?) unconfirmed; flagged.

### Metrics — `src/metrics.ts`

- One ARRAY-form descriptor `dect.baseStations`, one row per BS MAC: identity
  columns (mac, name, rpn, cluster, syncLevel, since, until) + absolute
  counters (conn, hoIn, hoOut, callDrop, async, busy, dpcOff) + rate columns
  (callSetupRate, callDropRate, lanDropRate, syncLossRate — units pinned by
  tests; per-minute vs per-second follows generic-snmp's throughput convention).
- System-group descriptors (uptime, description, name) — generic-snmp's factory
  shape.
- `metricDescriptors` emitted on every `/monitoring` response (contract).

### Plugin wiring — `src/index.ts`

- Identity: `unm-plugin-gigaset-dect`, capabilities `['monitoring']`, vendors
  `['gigaset']` (verify against SDK-accepted vendor values; fall back to
  `generic`); fresh `PLUGIN_UUID` (crypto.randomUUID).
- Options per device via `x-unm-settings`: `snmpPort` (161), `timeoutMs`
  (default per generic-snmp, max 9000), `retries`.
- Credential slot: SNMP — copy generic-snmp's slot shape, documented for this
  device as v3 authPriv (username, authProtocol SHA, privProtocol AES,
  authPassword, privPassword); the transport passes v1/v2c through too, but the
  device requires v3.
- `POST /monitoring`: settings + credentials → `walkSystem` +
  `walkDectStatistics` → `CounterTracker` deltas → `evaluateDect` → 200
  `{ health, healthReasons, metrics, metricDescriptors }`. Never throws, never
  5xx.
- Detection/discovery: `/discover` via deviceSupport + sysObjectID enterprise
  prefix (`1.3.6.1.4.1.32775`) as the match signal; non-Gigaset answers get a
  clear "not a Gigaset device" verdict.

### Test strategy

- Kit fixture `packages/plugin-test-kit/src/mocks/gigasetMibs.js` (following the
  `lancomMibs.js` precedent): serves the `32775` subtree with one N610-shaped BS
  row + the system group; `test/config.mjs` mirrors generic-snmp's (live
  `127.0.0.1` + dead target, `expectHealth` ok/critical, extraChecks asserting
  the enterprise-subtree GetBulk).
- jest suites (TS7 pattern: SDK `jest/ts-jest-ts6.js` wrapper + compiler,
  `--legacy-peer-deps`):
  - `gigasetMib.test.ts` — synthetic walked OIDs → rows: single slot, multi-slot
    (N870 shape), empty subtree, MAC index decode, missing columns tolerated;
  - `health.test.ts` — delta matrix (zero/non-zero per counter), no-rows
    critical, unreachable critical, window-reset skip;
  - `metrics.test.ts` — descriptor shape/contract.
- `smoke-test.ts` (wled/opnsense pattern): kit mock + real plugin; scenarios:
  ok single BS, warning on deltas, critical no rows, critical unreachable.
- Live verification (post-deploy, needs the real device): `snmpwalk -v3 …
  1.3.6.1.4.1.32775.1.1` per the manual; confirm served OIDs vs the 2017 MIB
  (firmware may add columns — the parser maps by column number, so additions
  slot in without redesign).

### Scaffold & deploy

- `plugins/gigaset-dect` cloned from generic-snmp's shape: package.json (deps
  `@unm/plugin-sdk` + `@unm/snmp-client`; drop bonjour/ssh2 unless the source
  actually uses them — verify by grep), tsconfig, Dockerfile with the
  `UNM_BUILD_TAG` RUNTIME block, EUPL-1.2 LICENSE + H1 rename, icons.
- Compose: `gigaset-dect-plugin` service, host port **4032** (next free after
  origin/main's 4001–4031; checked against `feat/nut-upsd-plugin` too — it tops
  out at 4030), container 4080; compose-only wiring, no Makefile change.
- Docs: `plugins/gigaset-dect/docs/README.md` + `src/deviceSupport.ts` (both
  mandatory): device-side SNMP enablement (manager address, fw ≥ 2.36 trap),
  credential setup, OID/metric reference, health verdict table.
- Deploy to devvm per `unm-dev-stack` (plugin-deploy-devvm.md); verify
  registration + discovery via the API; then the live walk above.

## Left to the builder

- MAC index decode + walk-output parsing details (pinned by the mock fixture +
  one real-device walk).
- Rate units and the exact descriptor column list (pinned by tests).
- Health verdict wording/tuning — the defaults above are my call.
- Whether `sysDescr` parsing (model/firmware extraction) ships raw or cleaned
  text metrics.
- Kit-mock v3 stretch (only if cheap; not a gate).
- Icon artwork (placeholder ok for v1, like other plugins).