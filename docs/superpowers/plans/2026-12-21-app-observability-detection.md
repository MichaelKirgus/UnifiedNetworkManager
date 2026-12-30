# App-Log Detection + Triggers (Plan 4a) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make collected application logs (tier-2 `app_log_micro`, shipped by Plan 3) detectable and triggerable — Sigma rules scan app logs into the existing findings/notification pipeline, and automation log triggers gain an `app` source with application identity tokens.

**Architecture:** Extend the EXISTING logRules machinery (spec §9: "No parallel detector") on two surfaces: (1) the `logRules` worker grows a second scan phase over `app_log_micro` with its own in-memory tsMs watermark, reusing the same compiled rules, threshold buffers, `upsertFinding` and notification path — findings carry application identity in `context`; (2) the automation `LogTrigger` gains source `'app'` scanning the same table through the existing `scanLogMatches`/`evaluateLogTriggers` path, with a new `{{log.application}}` template token. Sigma gains one supported field (`level`) so rules can correlate app-log severity; app-log rows map onto the existing `LogRuleRow` via a pure mapper (application name → `appname`, device name → `hostname`).

**Tech Stack:** api (TypeScript, jest+ts-jest, Drizzle/pg pools), webapp (React/TS, vitest), docs.

**Spec:** `docs/superpowers/specs/2026-12-21-app-observability-design.md` (§9 `logRules` extension bullet, §10 note, §14 phasing). Plan-4 refinement: spec §14's single "Detection + vendor plugins" row splits into 4a (this plan — detection + log triggers), 4b (app-metric-driven triggers), 4c (nginxproxymanager plugin; postgres/nextcloud deferred).

## Global Constraints

- **TDD Iron Law:** no production code without a failing test first (RED → verify-fail → GREEN → verify-pass → task gate). api gate = `cd api && npx jest <path>` + `npx tsc -p . --noEmit`; webapp gate = `cd webapp && npx vitest run <file>` + `npx tsc -p . --noEmit`.
- **Tier-2 discipline:** `app_log_micro` lives on the telemetry pool — every read uses `poolTelemetry`. Core-only lookups (application names, device names) use `pool`. Never cross pools in one statement.
- **Reuse, no new machinery:** no new worker, no new leader key, no new setting (SD2), no new table. The findings/automation/notification pipeline is shared verbatim.
- **No parallel detector:** the app scan uses the SAME compiled rule cache, threshold buffers, `handleHit`, `upsertFinding` and `emitNotification` as the security_events scan.
- **Commit hygiene:** per-task commits, explicit paths only (never `git add -A`); commit messages `feat(api): …` / `test(api): …` / `docs: …` / `fix(api): …` suffixed `(Plan 4a Task N)`.
- **Redactor-avoidance:** no credential-shaped field access appears in this plan; if one is ever needed, bracket notation + `od -c` verification (standing rule).
- **Ledger hygiene:** never write a SHA into `.superpowers/sdd/2026-12-21-app-observability-detection/progress.md` before the commit exists — read `git log` and backfill in a separate block.
- **Push gate:** no push without explicit user authorization (branch `feat/app-observability-detection`).

## Review Focus

Failure modes the spec implies that no task's tests exercise by default — each pinned to the owning task:

1. **Scoped rules must not leak across applications.** A rule scoped via `logsource.service/product` evaluates only rows whose mapped `appname` equals the scope — app rows with a DIFFERENT application name must never match, and an app row whose application name happens to equal a syslog service name matching the scope is accepted cross-source behavior (documented, SD1). → Task 1 (scope evaluation) + Task 2 (mapping) tests.
2. **Deleted/missing application or device must not break the scan.** Unresolved ids map to `null` appname/hostname — only unscoped rules can match; no throw, no row drop. → Task 2 test.
3. **Watermark replay + catch-up semantics.** After restart nothing older than the boot floor is rescanned; a full page advances only past the last scanned row (catch-up continues); the rules-empty fast path fast-forwards BOTH watermarks. → Task 3 structural pins + Task 5 first-run floor test.
4. **Null/absent fields never match.** `level` absent (null) must not match any matcher — the existing null contract extended to the new field. → Task 1 test.
5. **Invalid regex in an `app`-source trigger.** Validator rejects at write time; the scan skips invalid patterns silently (existing contract extended to the new source). → Task 4 validator test + Task 5 scan test.

---

### Task 1: Sigma `level` field support

**Files:**
- Modify: `api/src/logRules/sigma.ts` (`LogRuleRow` interface :38-45, `SUPPORTED_FIELDS` :71)
- Test: `api/src/logRules/sigma.test.ts` (append to the existing matcher/evaluate describes)

**Interfaces:**
- Consumes: nothing (foundation task).
- Produces: `LogRuleRow.level?: string | null` (OPTIONAL — the security_events scan builds rows without it; `undefined == null` hits the existing never-matches contract, so zero fixture/worker churn) + `'level'` in `SUPPORTED_FIELDS` — Tasks 2/3 map app-log levels onto this field (the mapper always sets it); Task 5 does NOT use it (log triggers filter levels in SQL).

- [ ] **Step 1: Write the failing tests** — append to `sigma.test.ts` (follow the existing field-matcher test style — read the file first for the exact YAML-condition syntax the compiler accepts):
  - a rule whose condition matches `level` (e.g. `contains: error`) compiles and evaluates `true` against `{level: 'error', …}` and `false` against `{level: 'info', …}`;
  - `level: null` never matches (extend the existing null-field contract to the new field);
  - a rule scoped `logsource.service: <x>` still returns `false` for a row whose `appname` differs even when the level matcher would match (scope-first contract).
- [ ] **Step 2: Run to verify RED** — `cd api && npx jest src/logRules/sigma.test.ts` → FAIL: unknown field `level` rejected at parse (or type error on the fixture row).
- [ ] **Step 3: Implement** — `sigma.ts`: add `level?: string | null;` to `LogRuleRow` (update its doc comment: "security_events columns" → "scan-row shape — security_events columns plus optional `level`, which app-log rows supply"); append `'level'` to `SUPPORTED_FIELDS`. `rowValue`/`matchersMatch` are generic — no other change. The security_events scan's row construction needs NO edit (optional field).
- [ ] **Step 4: Run to verify GREEN** — same command → PASS (full sigma suite must stay green: existing rules never reference `level`, addition is backward-compatible).
- [ ] **Step 5: Gate + commit** — `npx tsc -p . --noEmit`; `git add api/src/logRules/sigma.ts api/src/logRules/sigma.test.ts && git commit -m "feat(api): Sigma level field support (Plan 4a Task 1)"`.

### Task 2: Pure app-log row mapping + finding context

**Files:**
- Create: `api/src/logRules/appRows.ts` (pure, db-free — testable without mocks)
- Test: `api/src/logRules/appRows.test.ts`

**Interfaces:**
- Consumes: `LogRuleRow` from `./sigma` (Task 1's `level` field).
- Produces (Task 3 wires these into the worker):
  ```ts
  export interface AppLogScanRow {
    tsMs: number;
    applicationId: string;
    deviceId: string | null;
    pluginId: string | null;
    level: string;
    srcIp: string | null;
    message: string;
  }
  export interface AppLogNames {
    appNames: Map<string, string>;    // applicationId → name
    deviceNames: Map<string, string>; // deviceId → name
  }
  export function mapAppLogRowToRuleRow(row: AppLogScanRow, names: AppLogNames): LogRuleRow;
  export function buildAppLogFindingContext(row: AppLogScanRow, names: AppLogNames): Record<string, unknown>;
  ```

- [ ] **Step 1: Write the failing tests** — `appRows.test.ts`:
  - mapping: `appname` ← `names.appNames.get(row.applicationId) ?? null`; `hostname` ← `names.deviceNames.get(row.deviceId) ?? null` (and `null` when `deviceId` is null); `message`/`srcIp`/`level` pass through; `facility`/`dstIp` are `null`;
  - unresolved ids (deleted application/device) → `null` fields, no throw (Review Focus #2);
  - `buildAppLogFindingContext` returns `{ applicationId, applicationName, pluginId, level }` — `applicationName: null` when unresolved; `pluginId` passes through (null ok).
- [ ] **Step 2: Run to verify RED** — `cd api && npx jest src/logRules/appRows.test.ts` → FAIL: `Cannot find module './appRows'`.
- [ ] **Step 3: Implement** — `appRows.ts` exactly per the signatures above; `mapAppLogRowToRuleRow` returns `{ message: row.message, appname, facility: null, hostname, srcIp: row.srcIp, dstIp: null, level: row.level }`.
- [ ] **Step 4: Run to verify GREEN** — same command → PASS.
- [ ] **Step 5: Gate + commit** — `npx tsc -p . --noEmit`; `git add api/src/logRules/appRows.ts api/src/logRules/appRows.test.ts && git commit -m "feat(api): pure app-log row mapping + finding context (Plan 4a Task 2)"`.

### Task 3: logRules worker — app_log_micro scan phase

**Files:**
- Modify: `api/src/workers/logRules.ts` (state :32-39, `handleHit` :136, `beat` :209-271, `getLogRulesStats` :276-288)
- Test: `api/src/workers/logRules.test.ts` (CREATE — structural source-contract style per the worker-harness skill rule 13; precedents `ca.serverCertIdentity.test.ts`, `workers/radiusMonitor.rejectBurst.test.ts`)

**Interfaces:**
- Consumes: `mapAppLogRowToRuleRow`, `buildAppLogFindingContext`, `AppLogScanRow`, `AppLogNames` (Task 2); `AppLogScanRow` mirrors the columns selected in Step 3.
- Produces: `getLogRulesStats()` gains `appLogWatermarkMs: number` — the route `GET /v1/log-rules` spreads the stats object (`routes/logRules.ts:92`), so the field is exposed automatically; no route change.

**Design (SD2 — reuse both settings):** the app phase runs inside the SAME beat, under the same `busy` guard, the same `logRulesEnabled` gate and the same `logRulesScanLimitPerBeat` limit (per-source limit). Its watermark is module state `let appWmMs = Date.now();` with the identical contract as `wmMs`: rows ≤ watermark never rescanned; `FUTURE_GUARD_MS` upper bound; full page → advance past the last scanned row (`lastTsMs + 1`); partial/empty → advance to `now - FUTURE_GUARD_MS`; rules-empty fast path fast-forwards BOTH watermarks. Application/device NAMES resolve once per page from the CORE pool (`applications`, `devices`) — never in the tier-2 statement.

- [ ] **Step 1: Write the failing structural test** — `logRules.test.ts`: `readFileSync(join(__dirname, 'logRules.ts'), 'utf8')` + `toContain` pins (one per contract fragment):
  - app-scan SQL: `FROM app_log_micro` with the guard pair `"tsMs" > $1 AND "tsMs" < $2` and `ORDER BY "tsMs" ASC LIMIT $3`;
  - `appWmMs` module state + both advance branches (`appWmMs = Math.max(appWmMs, …)`);
  - the rules-empty fast path touches `appWmMs`;
  - name resolution reads `FROM applications WHERE id = ANY` and `FROM devices WHERE id = ANY` on the CORE pool (pin the statements; the pool choice is pinned by the implementation review — `pool.query` for names, `poolTelemetry.query` for the scan);
  - `getLogRulesStats` returns `appLogWatermarkMs`;
  - `handleHit` accepts an optional app-context parameter merged into the finding `context` (pin `...appContext` spread or equivalent).
- [ ] **Step 2: Run to verify RED** — `cd api && npx jest src/workers/logRules.test.ts` → FAIL (pins absent).
- [ ] **Step 3: Implement** in `logRules.ts`:
  - `handleHit(cr, row, deviceId, tsMs, appContext?: Record<string, unknown>)` — merge `appContext` into `context` when present (existing keys win on collision — none collide: app keys are `applicationId/applicationName/pluginId/level`);
  - in `beat()`, after the security_events phase (before `pruneThresholdBuffers()`), add the app phase: skip when `rules.length === 0` is handled by the existing fast path (extend it to fast-forward `appWmMs` too); otherwise select `tsMs, "applicationId", "deviceId", "pluginId", level, "srcIp", message` from `app_log_micro` on `poolTelemetry` (`wm` params `[appWmMs, Date.now() - FUTURE_GUARD_MS, limit]`), resolve names via two core-pool `ANY($1)` batch queries (empty id arrays → skip the query), map each row with Task 2's mapper, evaluate ALL cached rules, and on a hit call `handleHit(cr, ruleRow, r.deviceId, Number(r.tsMs), buildAppLogFindingContext(...))`;
  - advance `appWmMs` with the same full-page/partial contract; a beat error in the app phase must not corrupt the security watermark (wrap the app phase so `lastError` records and the throw still reaches `trackBeat` — simplest: sequential code, the existing catch handles both);
  - `getLogRulesStats()` += `appLogWatermarkMs: appWmMs`.
- [ ] **Step 4: Run to verify GREEN** — `npx jest src/workers/logRules.test.ts` → PASS.
- [ ] **Step 5: Gate + commit** — `npx tsc -p . --noEmit`; `git add api/src/workers/logRules.ts api/src/workers/logRules.test.ts && git commit -m "feat(api): logRules app_log_micro scan phase (Plan 4a Task 3)"`.

**Threshold-grouping note (documented semantics, no new code):** threshold buffers are shared across sources keyed `${ruleId}:${groupValue}`. An app row grouping by `srcIp`/`hostname`(device name)/`device`(deviceId) can continue the SAME finding as a security_events row of the same rule+group — accepted: same rule, same group = same ongoing condition (the dedupeKey is already source-independent).

### Task 4: LogTrigger source `'app'` — types + validator

**Files:**
- Modify: `api/src/automations/types.ts` (`LogTrigger.source` :83 + doc comment :72-79)
- Modify: `api/src/automations/engine.ts` (`validateAutomationDraft` case `'log'` :108-115)
- Test: `api/src/automations/engine.test.ts` (append to the `validateAutomationDraft` describe :43)

**Interfaces:**
- Consumes: nothing.
- Produces: `LogTrigger.source` union gains `'app'` (Task 5 scans it); validator accepts it.

- [ ] **Step 1: Write the failing tests** — `engine.test.ts` (validateAutomationDraft describe): a draft log trigger with `source: 'app'` + valid `pattern` validates with NO errors; `source: 'bogus'` still errors with the updated message.
- [ ] **Step 2: Run to verify RED** — `cd api && npx jest src/automations/engine.test.ts` → FAIL (source 'app' rejected).
- [ ] **Step 3: Implement** — `types.ts`: `source: 'plugin' | 'firewall' | 'security' | 'app';` + extend the doc comment: source `'app'` scans `app_log_micro` (tsMs epoch-ms axis; rows carry a normalized `level` column so the `levels` filter applies there too, same as `'security'`; bounded to `LOG_SCAN_LIMIT` rows per tick). `engine.ts`: add `'app'` to the allowed-sources check + error message (`source must be "plugin", "firewall", "security" or "app"`).
- [ ] **Step 4: Run to verify GREEN** — same command → PASS.
- [ ] **Step 5: Gate + commit** — `npx tsc -p . --noEmit`; `git add api/src/automations/types.ts api/src/automations/engine.ts api/src/automations/engine.test.ts && git commit -m "feat(api): LogTrigger source app — types + validator (Plan 4a Task 4)"`.

### Task 5: `app` source scan + application context/token

**Files:**
- Modify: `api/src/workers/automations.ts` (`LogMatch` :477-482, `scanLogMatches` :524-589, `evaluateLogTriggers` :592-643)
- Modify: `api/src/automations/types.ts` (`TriggerContext` — add `logApplication?: string | null;`)
- Modify: `api/src/automations/engine.ts` (`templateVarsFor` :553-567 — add `logApplication?: string | null` param + `vars['log.application']`)
- Test: `api/src/workers/automations.logTrigger.test.ts` (CREATE — db-mock harness per the worker-harness skill: mock `uuid` + `../db` `{pool, poolTelemetry: pool, db:{}}`; `scanLogMatches` is already exported)
- Test: `api/src/automations/engine.test.ts` (append to the `renderTemplate / templateVarsFor` describe :449)

**Interfaces:**
- Consumes: Task 4's `'app'` source; `poolTelemetry` from `../db`.
- Produces: `LogMatch.applicationId?: string | null`; `TriggerContext.logApplication`; token `{{log.application}}`.

- [ ] **Step 1: Write the failing tests**:
  - `automations.logTrigger.test.ts` — `scanLogMatches` with `{type:'log', source:'app', pattern, …}`:
    - queries `app_log_micro` on the TELEMETRY pool with the tsMs guard (assert recorded SQL + params: first run floors at `now - 24h`, stored watermark used when present — Review Focus #3/#5);
    - `levels` filter applies (`level = ANY($n)`) only when provided; `pluginId` filter applies only when provided (host-plugin filter — `app_log_micro.pluginId`);
    - matching rows → `LogMatch {deviceId, message, axisValue: tsMs, applicationId}`; non-matching rows advance the watermark but produce no match; invalid pattern → no throw, no matches (existing contract);
    - watermark returned = max scanned `tsMs` (number axis).
  - `engine.test.ts` — `templateVarsFor` with `logApplication: 'Nextcloud'` → `vars['log.application'] === 'Nextcloud'`; absent/null → key not present.
- [ ] **Step 2: Run to verify RED** — both commands FAIL (source 'app' unknown / token missing).
- [ ] **Step 3: Implement**:
  - `scanLogMatches`: new `if (t.source === 'app')` branch BEFORE the firewall/security fallback — `poolTelemetry`, `app_log_micro`, `"tsMs" > $1` + optional `"pluginId" = $n` + optional `level = ANY($n)`, `ORDER BY "tsMs" ASC LIMIT ${LOG_SCAN_LIMIT}`, select `"deviceId", message, "tsMs", "applicationId"`; regex-test `message` (try/catch skip, same contract); watermark = max `tsMs`;
  - `LogMatch`: add `applicationId?: string | null;` (doc: set for `app`-source matches);
  - `evaluateLogTriggers`: after the `inScope` filter, when matches carry `applicationId`s, batch-resolve names from the CORE pool (`SELECT id, name FROM applications WHERE id = ANY($1)`, unique ids, once per rule-scan); take the newest in-scope match's application name;
  - `fireRule` context gains `applicationId`/`applicationName` (null-safe when absent); `ctx` gains `logApplication: <name|null>`;
  - `types.ts` `TriggerContext.logApplication?: string | null`; `engine.ts` `templateVarsFor` accepts it and sets `vars['log.application']` when truthy.
- [ ] **Step 4: Run to verify GREEN** — both suites PASS.
- [ ] **Step 5: Gate + commit** — `npx tsc -p . --noEmit`; `git add api/src/workers/automations.ts api/src/workers/automations.logTrigger.test.ts api/src/automations/types.ts api/src/automations/engine.ts api/src/automations/engine.test.ts && git commit -m "feat(api): LogTrigger source app scan + application token (Plan 4a Task 5)"`.

### Task 6: Webapp — log trigger source option

**Files:**
- Modify: `webapp/src/pages/RuleBuilderDialog.tsx` (source `<select>` :434 — add the `'app'` option + widen the cast; check the surrounding options list for the label pattern)
- Test: `webapp/src/pages/RuleBuilderDialog.test.tsx` (CREATE — the file does not exist; house rule: one test file per component, extend rather than parallelize in future)

**Interfaces:**
- Consumes: Task 4's accepted source (the form must round-trip a block with `source: 'app'`).
- Produces: user-visible option; no API contract change.

- [ ] **Step 1: Write the failing test** — `RuleBuilderDialog.test.tsx`: render the dialog with a log trigger block; the source select offers an option for `app` (label "Application log" — match the existing option label style); selecting it sets `block.source === 'app'` and clears `pluginId` (mirroring the existing `source === 'plugin'` handling inverted: `pluginId` stays undefined for non-plugin sources). Follow the existing dialog-test jsdom stubs (read `Applications.test.tsx` or the nearest dialog test for the pattern).
- [ ] **Step 2: Run to verify RED** — `cd webapp && npx vitest run src/pages/RuleBuilderDialog.test.tsx` → FAIL (no `app` option).
- [ ] **Step 3: Implement** — add `<option value="app">Application log</option>` (label per the existing options' style) + widen the onChange cast union. Grep the webapp for other places enumerating log-trigger sources (e.g. a trigger summary/label map) and extend them in the same task if found.
- [ ] **Step 4: Run to verify GREEN** — same command → PASS.
- [ ] **Step 5: Gate + commit** — `npx tsc -p . --noEmit`; `git add webapp/src/pages/RuleBuilderDialog.tsx webapp/src/pages/RuleBuilderDialog.test.tsx && git commit -m "feat(webapp): log trigger source option app (Plan 4a Task 6)"`.

### Task 7: Docs

**Files:**
- Modify: `docs/LOG-RULES.md` (scan description :4/:28/:135, field-mapping table :96, injection note :214)
- Modify: `docs/PLANS-AUTOMATIONS.md` (log trigger source documentation — grep for the `source` list)

**Interfaces:** consumed by nobody — documentation close.

- [ ] **Step 1: Update `docs/LOG-RULES.md`**:
  - the pipeline diagram/scan description gains the second source: `app_log_micro` (application logs, tier-2) scanned with an independent tsMs watermark under the same `logRulesEnabled` gate and per-beat limit;
  - the field-mapping table gains `level` (new Sigma field; app-log rows supply it) + a note that app rows map application name → `appname` (scope rules can target applications; a name collision with a syslog service is accepted cross-source behavior — SD1) and device name → `hostname`;
  - findings raised from app logs carry `applicationId`/`applicationName`/`pluginId`/`level` in `context` and are tied to the application's source device for notifications.
- [ ] **Step 2: Update `docs/PLANS-AUTOMATIONS.md`**: log trigger source list gains `app` (scans `app_log_micro`; `levels` filter applies — normalized level column; `pluginId` filters by the HOST plugin; matches carry the application and `{{log.application}}` is available to templates).
- [ ] **Step 3: Commit** — `git add docs/LOG-RULES.md docs/PLANS-AUTOMATIONS.md && git commit -m "docs: app-log detection + log trigger source app (Plan 4a Task 7)"`.

### Task 8: Full sweep + close

**Files:**
- Modify: `docs/superpowers/specs/2026-12-21-app-observability-design.md` (§14 phasing table — split the Plan-4 row)
- Ledger: `.superpowers/sdd/2026-12-21-app-observability-detection/progress.md` (uncommitted session artifact)

- [ ] **Step 1: Full gate sweep** (scratch script via terminal, log to scratch): api `tsc -p . --noEmit` + `npx jest src/logRules/ src/workers/ src/automations/`; webapp `tsc -p . --noEmit` + `npx vitest run` + `npx vite build`; SDK `npx jest` (untouched but cheap); known-flaky note: a cold full api run can SIGKILL suites under memory pressure — re-run named suites in isolation to confirm (Plan 3b precedent), never report a sweep green on SIGKILLed suites without the isolation re-run.
- [ ] **Step 2: Spec §14 refinement** — replace the single Plan-4 row with:
  - `**4a — App-log detection + triggers** (`2026-12-21-app-observability-detection.md`) | Insight | logRules scan of `app_log_micro` (Sigma `level` field, app-context findings), automation `LogTrigger` source `'app'` + `{{log.application}}` token.`
  - `**4b — App-metric triggers** | Insight | metric-driven automation triggers over `app_metric_samples` (app-scoped comparator trigger).`
  - `**4c — Vendor plugins** | Actions | `nginxproxymanager` plugin; postgres/nextcloud graduation deferred; canonical intents none justified (documented).`
- [ ] **Step 3: Commit** — `git add docs/superpowers/specs/2026-12-21-app-observability-design.md && git commit -m "docs: spec Plan-4 split 4a/4b/4c (Plan 4a Task 8)"`.
- [ ] **Step 4: Ledger close** — row 8 DONE with the sweep summary + SHA; header note: **Plan 4a COMPLETE — 8/8**, branch unpushed (authorization pending).

---

## Flagged decisions (proposed defaults — open questions do not block drafting)

- **SD1 — appname ← application name.** App rows map the application's NAME onto `appname` so `logsource.service/product`-scoped rules can target applications; collision with a syslog service name of the same string is accepted cross-source behavior (same rule, same scope — both sources legitimately match). Alternative (null appname) would make scoped rules useless for app logs.
- **SD2 — reuse `logRulesEnabled` + `logRulesScanLimitPerBeat`.** One switch, one limit (per-source application of the limit). A separate `appLogRulesEnabled` would contradict the spec's "no parallel detector" and double the settings surface. App scan pauses with the master switch; watermark stays put while off (existing contract).
- **SD3 — `level` as a Sigma-supported field.** Backward-compatible addition (existing rules never reference it); gives app-log rules real severity correlation instead of message regex alone. Alternatives (fold level into message, or add every parsed field `user`/`path`/`status`/`method`) are strictly worse: message pollution, or row-shape bloat for YAGNI fields.
- **SD4 — application identity on matches/contexts.** `LogMatch.applicationId` + `TriggerContext.logApplication` + `{{log.application}}` token; findings carry `applicationId/applicationName/pluginId/level` in `context`. A trigger firing without knowing WHICH application fired would be near-useless.
- **SD5 — webapp minimal.** Source option in the existing form only; the Findings table gains no application column (the context JSON already carries app identity; a findings→app link/column is a follow-up candidate, not Plan 4a scope).

## Out of scope (explicit)

- **App-metric-driven automation triggers** (metric conditions over `app_metric_samples`) — Plan 4b. The existing `MetricTrigger` is device-telemetry-keyed; app metrics need an app-scoped trigger — separate design, separate plan.
- **`nginxproxymanager` plugin** (+ postgres/nextcloud graduation) — Plan 4c.
- **Canonical intents** — none justified: app-log detection is a core pipeline (no cross-vendor write surface); proxyhost management (Plan 4c) is NPM-specific. Documented rationale required in the 4c plan, not here.
- **Findings-table application column/link** — follow-up candidate (SD5).
- **`containerLog` trigger consolidation** — the pre-existing container-log tail trigger (`ContainerLogTrigger`) overlaps conceptually with the Plan-3 tier-2 pipeline but is a separate existing surface; the spec does not ask for consolidation. Noted as an observation for a future cleanup plan.
- **Backfill/replay of historical app logs through rules** — the watermark contract (boot floor, 24h first-run floor for triggers) means detection starts fresh; replaying history is explicitly not a goal.