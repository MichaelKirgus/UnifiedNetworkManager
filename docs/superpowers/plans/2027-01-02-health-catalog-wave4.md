# Health Check Catalog — Wave 4 (plugin-side migration, 8 plugins)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring the final 8 plugins up to the house health-check-catalog form
(Approach 2, wave 1). **Correction (recon, 2027-01-02):** opnsense + ix-truenas
already ship catalogs as an inline `HEALTH_CHECK_CATALOG` in `src/index.ts`
(wave-1 pilots `ba31c8a0`/`9616e6c3`, ancestors of the wave-1 merge) — already
wired into `/discover` and emitting fired-only `checks[]`. Functional fleet
coverage is therefore **already 132/132 assignments**; the earlier
"124/132, 20/22" counted only the file-form (`src/healthChecks.ts`) catalog.
The remaining work is **house-form consistency + catalog completeness +
emission-gap closure** for those two (Ruling W4-1), plus genuine greenfield
migration for the 6 zero-fleet plugins. After this wave: all 22 in-fleet
plugins declare their catalog in `src/healthChecks.ts`, every health-affecting
verdict driver is bound to a check, and every critical emission site emits
`checks[]`.

**Architecture:** Unchanged from waves 1–3. Purely plugin-side: each plugin gains
`src/healthChecks.ts` (catalog, pure + DB-free), wires the catalog into its
`/discover` extras, and emits fired-only `checks[]` on its monitoring response
using the conditional-spread idiom. No API/SDK/schema/OpenAPI changes — SDK 0.2.0
already forwards `healthChecks` + `checks[]`.

**Tech stack:** TypeScript plugins, jest (per-plugin harness), tsc build per plugin.

**Precedent:** `docs/superpowers/plans/2027-01-01-health-catalog-wave3.md`
(committed; waves 1–3 lineage, global constraints, harness rulings).

## Scope

**In scope — 8 plugins, one task each (8 tasks):**

| # | plugin | fleet assignments | fleet devices | notes |
|---|--------|------------------:|--------------:|-------|
| 1 | `opnsense` | 6 | 6 | inline wave-1 catalog (2 ids) → extract to house form + bind `appliance-status` (the `metadata.system.status` verdict driver is unbound — biggest gap) |
| 2 | `ix-truenas` | 2 | 2 | inline wave-1 catalog (6 ids) → extract + close crash-net / missing-credentials emission gaps (critical health, no `checks[]`) |
| 3 | `generic-snmp` | 0 | 0 | zero-fleet, has monitoring logic |
| 4 | `generic-http` | 0 | 0 | zero-fleet, has monitoring logic |
| 5 | `generic-windows` | 0 | 0 | zero-fleet, has monitoring logic |
| 6 | `homeassistant` | 0 | 0 | zero-fleet, has monitoring logic |
| 7 | `nginxproxymanager` | 0 | 0 | zero-fleet, has monitoring logic |
| 8 | `docker` | 0 | 0 | zero-fleet, has monitoring logic |

Task order (dispatch sequence): opnsense → ix-truenas → generic-snmp →
generic-http → generic-windows → homeassistant → nginxproxymanager → docker
(device-attached first; then descending monitoring complexity — final order
confirmed against recon).

**The 37 plugin dirs partition exactly (wave-3 lesson: enumerate the partition,
never derive scope lists independently):**

- **20 migrated** (catalog ships; waves 1–3 + feature origin): fbox, generic-ipmi,
  generic-ntp, generic-ssh, gigaset-dect, icmp, lancom-lcos, lancom-lx, lancom-sx,
  litellm, mailcow, mikrotik-routeros, mikrotik-swos, netcup-dns, netcup-scp,
  nut, openwrt, shelly, wled, zabbix.
- **8 in this wave** (table above).
- **9 remain, excluded with reason:** `_template` (scaffold, not a plugin);
  `basic-auth`, `basic-notifications`, `file-repo`, `secrets-provider`,
  `syslog-collector`, `web-fetch` (utility plugins — no device health to
  catalog, permanently out per wave-3 plan); `flow-collector`, `freeradius`
  (infrastructure services — flow collection and RADIUS auth; no per-device
  health semantics; wave-3 plan listed only the 6 above as wave-4 candidates).

**Fleet math (live `get_devices`, 2027-01-02, re-verified at wave-3 branch
end):** 63 devices carry 132 device×plugin assignments across exactly 22
distinct plugins. All 22 already emit `checks[]` functionally — 20 via the
file-form catalog, opnsense + ix-truenas via their inline wave-1 catalogs.
This wave does NOT add coverage; it brings **house-form consistency** (all 22
catalogs in `src/healthChecks.ts`), **catalog completeness** (opnsense
appliance-status binding) and **emission-gap closure** (ix-truenas), plus
greenfield migration for 6 of the 14 zero-fleet plugin dirs (the other 8 —
6 utility + 2 infrastructure — stay out forever, above; `_template` is not a
plugin).

## Global Constraints (binding on every task)

1. **Catalog shape** — `src/healthChecks.ts` exports a const array of
   `HealthCheckDescriptor` (`{ id, label, description?, defaultSeverity, group? }`),
   typed from `@unm/plugin-sdk`. Pure module: no imports of the plugin's client,
   config, or logger; zero side effects.
2. **IDs are kebab-case, plugin-prefixed, and stable forever.** Never rename a
   shipped id — operators' overrides bind to `(deviceId, pluginId, checkId)`.
   **Exception (Ruling W4-2):** the opnsense/ix-truenas inline catalogs shipped
   UNPREFIXED ids (`api-reachability`, `frr-session`, `pool-offline`, …). Those
   ids are verbatim-immutable (shipped); NEW ids for these two plugins follow
   the existing family style (kebab-case, unprefixed) for operator-facing
   coherence — overrides are pluginId-scoped, so there is no ambiguity. The
   prefix convention remains binding for the 6 greenfield plugins.
3. **Fired-only emission** — emit only non-`ok` checks. Clean success omits
   `checks` entirely. Idiom (wave-2 house shape):
   `...(checks && checks.length > 0 ? { checks } : {})` on the response object,
   with `checks` accumulated as `HealthCheckResult[]` (never declared empty in
   the happy path).
4. **`status` reflects what the site actually emits** — a site that fails with
   `'unknown'` emits `{ status: 'unknown' }` (wave-2 rule: unknown sites keep
   unknown; do not launder to warning/critical). Dynamic-status checks emit the
   severity the site's logic produces.
5. **Verdict byte-identity** — existing health verdicts and all inline
   `health =` assignments stay BYTE-IDENTICAL. `checks` ride alongside; never
   restructure, reword, or re-order verdict logic. (Wave-3 precedent: additive
   optional result fields via Ruling W3-1 where a verdict site needs extra
   state — `failureKind`/`warningKinds` style — never message-string matching.)
6. **Legacy `healthReasons` untouched** — plugins emitting `healthReasons` keep
   their exact shape and content. NO `checkId` stamping into healthReasons
   (wave-2 rule).
7. **Pure verdict functions stay as-is** — catalog emission happens at the CALL
   sites in index.ts, not inside verdict helpers (wave-3 rule; e.g. gigaset
   `evaluateDect()` pinned by its tests).
8. **Additive-only** — pre-existing stale pins, failing tests, or missing devDeps
   are NEVER fixed inside a feature commit; park and report (wave-1/2/3 rule).
9. **Harness rules** — implementers NEVER run `npm install`. Plugins with jest
   devDeps + `jest.config.js` run their existing suites unchanged. Plugins
   without get a new `jest.config.js` mirroring the fbox both-stub variant
   whenever ANY local typescript stub exists (Ruling W3-6, amended: the
   both-stub seed is mandatory for local-stub plugins; the single-stub variant
   is safe only with no local stub), run via
   `plugins/wled/node_modules/.bin/jest --no-cache --config <plugin>/jest.config.js`
   with `NODE_PATH=<WT>/node_modules:<WT>/packages/plugin-sdk/node_modules`.
   CI does not run per-plugin jest, so harness work is local-verification-only;
   do not touch package.json.
10. **Test placement** — follow each plugin's existing convention (colocated
    `src/*.test.ts` where tests exist; `test/healthChecks.test.ts` for plugins
    with no existing tests, wave-2 wled precedent). Per-task: the brief pins it.
11. **Commits** — one commit per task, conventional message
    `feat(<plugin>): add health check catalog (N checks)`. Stage explicit paths
    only (never `git add -A`). Per-task commits are authorized at plan approval
    (wave-1/2/3 precedent); push/PR/merge require separate explicit authorization.
12. **Diff hygiene** — plugin files only. No shared/core/SDK/API/schema/OpenAPI
    file, no lockfile, no node_modules, no secrets in any commit.
13. **Sanitization** — no live-system identifiers (hostnames, FQDNs, MACs, IPs
    of real devices) in committed code, comments, or test fixtures; synthetic
    artifacts only (standing user rule; zero hits branch-wide in wave 3).

## Review Focus (whole-branch review checklist)

- Per-commit scope: each commit touches only its plugin's directory.
- Catalog fidelity: N ids across 8 plugins exactly as pinned in the task tables
  (ids, labels, defaultSeverities). Cross-check the sums per plugin.
- Wire contract: fired-only; conditional-spread idiom everywhere; `checks` absent
  on clean success; `unknown` preserved at unknown sites.
- Verdict invariance: diff shows no change to verdict functions/assignments
  (byte-identical health logic).
- Legacy healthReasons untouched (byte-identical emission).
- Diff hygiene: no lockfile/node_modules/shared-file drift; conventional messages.
- Sanitization: zero live identifiers in committed files.
- **opnsense/ix-truenas verdict invariance deserves extra scrutiny** — the two
  device-attached plugins have live verdict logic on 8 real assignments; their
  checks must ride alongside, never alter, existing verdicts.
- Helper extensions are additive-optional only (W3-1): `fail(health, error,
  checks?)` / `criticalPoll(deviceId, message, checks?)` — existing 2-arg call
  sites behave byte-identically; no signature tightening, no new required args.
- Extraction tasks (1–2): the inline catalog's descriptor fields move
  byte-identically (descriptions refined only where the task says so); shipped
  ids/labels/severities verbatim.

## Tasks

### Task 1 — opnsense: extract inline catalog → house form + bind `appliance-status` (3 checks)

**Files:**
- Create: `plugins/opnsense/src/healthChecks.ts`
- Modify: `plugins/opnsense/src/index.ts` — inline catalog `:1423-1438`, `/discover` wiring `:1494`, verdict block `:2740-2749`, checks push sites `:2762` (frr-session) / `:2804` (api-reachability catch), success spread `:2778`
- Create: `plugins/opnsense/src/healthChecks.test.ts` (colocated — 23 test files live under `src/`, convention `src/*.test.ts`)

**Catalog — pinned ids (Ruling W4-2 family style; shipped ids verbatim, never renamed):**

| id | label | defaultSeverity | provenance |
|----|-------|-----------------|------------|
| `api-reachability` | OPNsense API reachability | critical | existing — verbatim from `:1424-1431` |
| `frr-session` | FRR routing session | warning | existing — verbatim from `:1432-1437` |
| `appliance-status` | Appliance self-status | critical | NEW — binds the `metadata.system.status` verdict driver (`:2742-2749`), currently unbound |

**Exports (house form, fbox precedent):** `OPNSENSE_API_REACHABILITY`,
`OPNSENSE_FRR_SESSION`, `OPNSENSE_APPLIANCE_STATUS` (each
`HealthCheckDescriptor`), `OPNSENSE_HEALTH_CHECK_CATALOG` (array). Pure module —
SDK type imports only; header comment per fbox `healthChecks.ts` (ids are a
contract; module kept separate so jest can import it).

**Steps:**
1. Move the two inline descriptors to `src/healthChecks.ts` BYTE-IDENTICAL
   (id/label/description/defaultSeverity). Add `OPNSENSE_APPLIANCE_STATUS`:
   id `appliance-status`, label `Appliance self-status`, defaultSeverity
   `critical` (primary failure mode is status-0=critical; matches the
   ix-truenas `appliance-alerts` worst-of precedent), description covering the
   mapping (opnsense `metadata.system.status`: 2=ok, 1=warning, 0/other=critical).
2. `index.ts`: delete the inline `HEALTH_CHECK_CATALOG` const;
   `import { OPNSENSE_HEALTH_CHECK_CATALOG } from './healthChecks';`; wiring
   `:1494` → `healthChecks: OPNSENSE_HEALTH_CHECK_CATALOG`.
3. Bind `appliance-status` in the verdict block (`:2742-2749`): in the
   `typeof sysStatus === 'number'` branch, push
   `{ id: 'appliance-status', status: sysStatus === 1 ? 'warning' : 'critical',
   message: <condition + value, ≤300 chars> }` onto the existing `checks` array
   when `sysStatus` is 0 or 1. The success spread
   (`...(checks.length > 0 || health !== 'ok' ? { checks } : {})`, `:2778`) is
   already wired — no response-shape change.
   - The two fallback branches (metrics-present→ok; empty→critical): verdicts
     BYTE-IDENTICAL, NO check binding (empty-metrics fallback is documented
     unreachable at `:2799-2803`; real unreachability is covered by the
     api-reachability catch).
   - `healthReasons` unchanged (FRR-only by design, `:2773`).
4. `frr-session` (`:2761-2762`) and `api-reachability` (`:2804`) emission sites
   BYTE-IDENTICAL.
5. Tests (`src/healthChecks.test.ts`): catalog shape (exactly 3 ids, verbatim
   id strings, severities critical/warning/critical, non-empty labels);
   source-guard pins (section-marker pattern, wave-3 gigaset precedent):
   appliance-status push inside the sysStatus branch; frr-session push
   unchanged; api-reachability catch push unchanged; `/discover` wiring
   references `OPNSENSE_HEALTH_CHECK_CATALOG`.
6. Verify: `npm test` (LOCAL harness — jest.config.js + `jest/ts-jest-ts6.js`
   wrapper + test script + local TS stub all present; ~476 existing tests must
   stay green; if any existing test references the old inline
   `HEALTH_CHECK_CATALOG` name, update the reference as part of the extraction
   — that is extraction, not a pre-existing-failure fix). `npm run build` rc 0.

**Constraints:** verdict byte-identity (rule 5); shipped ids immutable (rule 2 +
W4-2); additive checks only (rule 3); no legacy healthReasons in this plugin.

### Task 2 — ix-truenas: extract inline catalog → house form + close 2 emission gaps (6 checks)

**Files:**
- Create: `plugins/ix-truenas/src/healthChecks.ts`
- Modify: `plugins/ix-truenas/src/index.ts` — inline catalog `:933-972`, `/discover` wiring `:1025`, crash-net response `:2274`, missing-credentials response `:2330`
- Create: `plugins/ix-truenas/test/healthChecks.test.ts` (`test/` is the majority convention — 5 of 7 test files; jest roots = src+test)

**Catalog — 6 ids VERBATIM from `:933-972` (Ruling W4-2 family style):**

| id | label | defaultSeverity |
|----|-------|-----------------|
| `api-reachability` | TrueNAS API reachability | critical |
| `pool-offline` | Pool offline | critical |
| `pool-state` | Pool state | warning |
| `appliance-alerts` | Appliance alerts | critical |
| `monitoring-partial` | Monitoring partial | warning |
| `dataset-inventory` | Dataset inventory | warning |

**Exports:** `IX_TRUENAS_API_REACHABILITY`, `IX_TRUENAS_POOL_OFFLINE`,
`IX_TRUENAS_POOL_STATE`, `IX_TRUENAS_APPLIANCE_ALERTS`,
`IX_TRUENAS_MONITORING_PARTIAL`, `IX_TRUENAS_DATASET_INVENTORY` +
`IX_TRUENAS_HEALTH_CHECK_CATALOG`.

**Steps:**
1. Move the 6 descriptors to `src/healthChecks.ts` verbatim. ONE description
   refinement allowed (descriptions are not the contract): extend
   `api-reachability`'s description to cover the new binding sites ("the
   appliance is unreachable or rejecting credentials, or credentials /
   management address are missing — monitoring cannot proceed").
2. `index.ts`: delete the inline const; import `IX_TRUENAS_HEALTH_CHECK_CATALOG`;
   wiring `:1025` → `healthChecks: IX_TRUENAS_HEALTH_CHECK_CATALOG`.
3. Close the crash-net gap (`:2274` response): add
   `checks: [{ id: 'api-reachability', status: 'critical', message: errMsg(err).slice(0, 300) }]`.
   This also closes the cert-pin-mismatch path (`assertPinned` throw `:2305`
   propagates to this net).
4. Close the missing-credentials gap (`:2330` response): add
   `checks: [{ id: 'api-reachability', status: 'critical', message: (credError ?? 'Missing managementAddress').slice(0, 300) }]`.
   - Both sites ALWAYS fire critical → direct `checks` array (the
     conditional-spread idiom governs OPTIONAL accumulation, not fixed-firing
     sites; clean-success omission rule is unaffected).
   - Main response (`:3322`) + its 6 push sites (`:2652`, `:2813`, `:3282`,
     `:3290`, `:3295`, `:3304`) BYTE-IDENTICAL. Uncategorized fallback (`:3310`,
     deliberately no checkId) unchanged. `health.alert*` internal-flag stripping
     (`:3315-3316`) unchanged.
5. Tests (`test/healthChecks.test.ts`): catalog shape (6 ids verbatim,
   severities above); source guards: crash-net response carries the
   api-reachability checks entry; missing-credentials likewise; main-response
   checks spread + push sites unchanged.
6. Verify: `npm test` (LOCAL harness — jest.config.js + ts-jest-ts6 wrapper +
   test script + local TS stub; ~66 existing tests green; update any reference
   to the old inline name as extraction) + `npm run build` rc 0.

**Constraints:** verdict byte-identity (rule 5); shipped ids immutable (rule 2 +
W4-2); additive checks only (rule 3).

### Task 3 — generic-snmp: greenfield catalog (5 checks) + created BOTH-STUB harness

**Files:** Create `plugins/generic-snmp/src/healthChecks.ts`, `plugins/generic-snmp/test/healthChecks.test.ts`, `plugins/generic-snmp/jest.config.js` + `plugins/generic-snmp/jest/ts-jest-ts6.js` (fbox-pattern BOTH-STUB wrapper — a local TS7 stub exists, Ruling W3-6 amended); Modify `plugins/generic-snmp/src/index.ts` (fail helper `:198`, condition sites `:212`/`:215`/`:224`/`:314-323`/`:347`, `/discover` extras `:134-141`).

**Catalog — pinned ids (prefix convention binding for greenfield):**

| id | label | defaultSeverity | condition (site) |
|----|-------|-----------------|------------------|
| `generic-snmp-address-configured` | SNMP host configured | critical | no host (`:212`) |
| `generic-snmp-credentials` | SNMP credentials | critical | bad/missing SNMP creds (`:215`, snmp-client errors) |
| `generic-snmp-walk` | SNMP walk | critical | full walk failure — device-side unreachable/timeout/protocol (`:224`) |
| `generic-snmp-data-quality` | SNMP data quality | warning | partial data — no system group / no interfaces / walk error (`:314-323`) |
| `generic-snmp-collection` | Monitoring collection | critical | outermost throw (`:347`) — generic-ssh collection precedent |

**Steps:** exports `GENERIC_SNMP_*` + `GENERIC_SNMP_HEALTH_CHECK_CATALOG` (house form). Extend `fail` to `(health, error, checks?: HealthCheckResult[])` (Ruling W3-1 additive), conditional-spread inside; pass checks at the five sites. Created harness mirrors fbox (BOTH-STUB seed; `test/` root). Tests: catalog shape (5 ids/severities) + source guards for the five emission sites + fail-helper spread. **Parked (do NOT implement):** counter-walk cache fallback (`:233-238`) is invisible on an ok verdict — follow-up candidate, not a wave-4 check. Verify: created-harness jest recipe (`--no-cache`, NODE_PATH, maxWorkers=2) + `npm run build` rc 0.

### Task 4 — generic-http: greenfield catalog (4 checks) + created BOTH-STUB harness

**Files:** Create `plugins/generic-http/src/healthChecks.ts`, `plugins/generic-http/test/healthChecks.test.ts`, `plugins/generic-http/jest.config.js` + `plugins/generic-http/jest/ts-jest-ts6.js` (BOTH-STUB — local TS7 stub exists); Modify `plugins/generic-http/src/index.ts` (fail helper `:331`, sites `:342`/`:345`/`:371`/`:406`/`:414`, `/discover` extras `:180-188`).

**Catalog:**

| id | label | defaultSeverity | condition (site) |
|----|-------|-----------------|------------------|
| `generic-http-address-configured` | Address configured | critical | no address (`:342`) or unparseable target (`:345`) |
| `generic-http-reachability` | Endpoint reachability | critical | all endpoints dead/timeout — dual https+http probe (`:371`) |
| `generic-http-error-status` | HTTP error status | warning | answered but 4xx/5xx (`:406`) |
| `generic-http-collection` | Monitoring collection | critical | outermost throw (`:414`) |

**Steps:** same shape as Task 3 (exports `GENERIC_HTTP_*`, fail→3-arg, conditional spread, tests + source guards). No credentials condition (requiredSecretType null). Verify: created-harness recipe + build rc 0.

### Task 5 — generic-windows: greenfield catalog (5 checks, mirrors generic-ssh family)

**Files:** Create `plugins/generic-windows/src/healthChecks.ts`, `plugins/generic-windows/src/healthChecks.test.ts` (colocated — all 4 test files live in `src/`); Modify `plugins/generic-windows/src/index.ts` (inline verdicts `:221-228`/`:310-322`/`:328-335`; verdict rule in `src/monitoring.ts:162-168` — **unchanged**, rule 7).

**Catalog — mirrors the generic-ssh id family (recon directive; verdict rule is literally "same rule as generic-ssh"):**

| id | label | defaultSeverity | condition (site) |
|----|-------|-----------------|------------------|
| `generic-windows-address-configured` | Address configured | critical | missing/unparseable address (`:213-215`, `:328` catch) |
| `generic-windows-credentials` | WinRM credential | critical | no WinRM credential (`:221-227`) |
| `generic-windows-collection` | Monitoring collection | critical | MONITOR_SCRIPT exit≠0 — WinRM/NTLM/shell failures (`:234`) |
| `generic-windows-metrics` | Metrics collected | critical | zero metrics |
| `generic-windows-core-metrics` | Core system metrics | warning | cpu+memory both missing (`monitoring.ts:163-168`) |

**Steps:** exports `GENERIC_WINDOWS_*` + catalog. NO fail() helper — emit at the inline verdict call sites in index.ts (additive `checks` on the response objects; `buildWindowsMetrics` pure function untouched). **Emission discrimination (no W3-1 field needed):** the verdict health value from `buildWindowsMetrics` discriminates the two data-quality branches — `'critical'` = zero metrics → `generic-windows-metrics`; `'warning'` = cpu+memory both missing → `generic-windows-core-metrics`; the error sites (`:221-228` creds, `:234` script-exit, `:328` address catch) bind their own checks at index.ts. Inventory/BOM/WUA failures never affect health — no checks there. LOCAL harness (jest.config + `test: jest` + local jest/ts-jest, TS aliased to real TS6) — run `npm test` (~58 existing tests green). Build rc 0.

### Task 6 — homeassistant: greenfield catalog (6 checks, one `unknown`)

**Files:** Create `plugins/homeassistant/src/healthChecks.ts`, `plugins/homeassistant/test/healthChecks.test.ts` (`test/` is the majority convention — 11 of 12 test files); Modify `plugins/homeassistant/src/index.ts` (fail helper `:108`, sites `:120`/`:130`/`:137`/`:174-181`, legacy healthReasons `:167` — **byte-identical, NO checkId stamping**, rule 6) and `plugins/homeassistant/src/monitoring.ts` (verdict sites `:107-114` AuthError, `:116-122` unreachable, `:164-174` no-entity, `:179-184`/`:190-200` entity states — verdict functions' return shapes unchanged; emission at index.ts call sites, rule 7).

**Catalog:**

| id | label | defaultSeverity | condition (site) |
|----|-------|-----------------|------------------|
| `homeassistant-address-configured` | Address configured | critical | no deviceId (`:120`) or bad URL config (`:137`) |
| `homeassistant-credentials` | Home Assistant token | critical | no token (`:130`) |
| `homeassistant-authentication` | Authentication | critical | AuthError 401/403 (`monitoring.ts:107-114`) |
| `homeassistant-collection` | Monitoring collection | critical | unreachable (`monitoring.ts:116-122`, fetch-exception style → ssh merge precedent) + internal error (`index.ts:174-181`) |
| `homeassistant-entity-bound` | Entity bound | **unknown** | no entity bound (`monitoring.ts:164-174`) — **preserve `unknown`, never launder (rule 4)**; the wave's only unknown check |
| `homeassistant-entity-state` | Entity state | warning | entity not registered (`:179-184`) + state unavailable/unknown (`:190-200`) |

**Steps:** exports `HOMEASSISTANT_*` + catalog. Extend `fail` → 3-arg (W3-1); monitoring.ts verdict results carry the check binding info additively if needed (W3-1 pattern — e.g. an optional field on the result object; never message-string matching). Legacy `healthReasons` (`:167`) byte-identical. LOCAL harness (real TS 5.9.3) — `npm test` (~200 existing tests green). Build rc 0.

### Task 7 — nginxproxymanager: greenfield catalog (5 checks)

**Files:** Create `plugins/nginxproxymanager/src/healthChecks.ts`, `plugins/nginxproxymanager/src/healthChecks.test.ts` (colocated — 8 test files in `src/`, incl. index.test.ts driving the real app); Modify `plugins/nginxproxymanager/src/index.ts` (`criticalPoll` builder `:180-187` + call sites `:205`/`:220`/`:228`/`:283`/`:286`/`:288`→`:291`, `/discover` extras `:139-149`).

**Catalog:**

| id | label | defaultSeverity | condition (site) |
|----|-------|-----------------|------------------|
| `nginxproxymanager-address-configured` | Address configured | critical | missing address (`:220`) |
| `nginxproxymanager-credentials` | API credentials | critical | no creds (`:228`) |
| `nginxproxymanager-two-factor` | 2FA account | critical | 2FA-enabled account — app-token guidance (`:283`, C4 message) |
| `nginxproxymanager-authentication` | Authentication | critical | invalid creds (`:286`) |
| `nginxproxymanager-collection` | Monitoring collection | critical | transport/unreachable (`:288`) + crash (`:205`) |

**Steps:** exports `NGINX_PROXY_MANAGER_*` + catalog (export names split the single-token plugin id for readability — export names are not the contract, ids are). Extend `criticalPoll(deviceId, message, checks?)` (W3-1) with conditional spread; each critical site passes its check id. No warning tier exists — every check is defaultSeverity critical. Cert-list failure (`:262`) best-effort — no check. LOCAL harness (TS7 stub + @typescript/typescript6 installed locally) — `npm test` (~133 existing tests green; index.test.ts drives the real app — emission changes must not break its assertions; update assertions ONLY if they pin the response shape, as extraction-not-fix). Pre-existing stale package.json version (0.1.0 vs identity 0.3.0) — PARK, do not fix (rule 8). Build rc 0.

### Task 8 — docker: greenfield catalog (4 checks)

**Files:** Create `plugins/docker/src/healthChecks.ts`, `plugins/docker/test/healthChecks.test.ts` (`test/` majority); Modify `plugins/docker/src/index.ts` (fail helper `:428`, sites `:440`/`:335`/`:356`/`:574`, `/discover` extras `:228-253`).

**Catalog:**

| id | label | defaultSeverity | condition (site) |
|----|-------|-----------------|------------------|
| `docker-address-configured` | Address configured | critical | no address on non-socket transport (`:440`) |
| `docker-engine-reachable` | Engine reachable | critical | engine unreachable on all transports (`:335`) |
| `docker-container-list` | Container list | critical | /containers/json fail on full poll (`:356`) |
| `docker-collection` | Monitoring collection | critical | outermost throw (`:574`) |

**Steps:** exports `DOCKER_*` + catalog; extend `fail` → 3-arg (W3-1). Verdict is effectively binary ok/critical — no warning checks. **Parked (do NOT implement):** metrics-only-poll degradation invisible (`:354` ok with 0/0) — follow-up candidate; container exited/dead state deliberately does NOT degrade health (`:541-548`, notification mirror only) — keep as-is, no check. No credential condition (TCP unauthenticated; TLS slot optional). LOCAL harness (TS7 stub, ts6 from WT root) — `npm test` (~14 existing tests green). Pre-existing stale package.json version (0.9.0 vs identity 0.14.0) — PARK (rule 8). Build rc 0.

---

**Status: FINAL (2027-01-02)** — scope + constraints + all 8 task tables pinned
(recon A `scratch/w4-recon-a.md`, recon B `scratch/w4-recon-b.md`; rulings
W4-1/W4-2/W4-3 in `.superpowers/sdd/2027-01-02-health-catalog-wave4/progress.md`).
Per-task commits authorized at approval; push/PR/merge need separate explicit
authorization.