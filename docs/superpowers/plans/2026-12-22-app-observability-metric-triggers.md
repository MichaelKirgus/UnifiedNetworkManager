# App-Metric Triggers (Plan 4b) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Automation `metric` triggers gain an application dimension: a trigger with `applicationId` fires when the latest `app_metric_samples` row for that application meets its comparator/regex condition — reusing the existing metric-condition, sustained-window, cooldown and firing machinery.

**Architecture:** Extend `MetricTrigger` with optional `applicationId` (no new trigger type — reuse over new machinery). The automations worker grows an app-metric evaluation path: `loadLatestAppMetrics()` (DISTINCT ON newest row per application, CORE pool — `app_metric_samples` is a core table, SD1 of Plan 3b) + `evaluateOneAppMetricTrigger` mirroring `evaluateOneMetricTrigger` (exact app lookup instead of scope scan; identical window/cooldown/fire semantics). App triggers evaluate even when telemetry is empty. Templates gain `{{metric.application}}`.

**Tech Stack:** TypeScript, Express + Drizzle/pg (api), React + react-query + vitest (webapp), jest (api tests).

**Spec:** `docs/superpowers/specs/2026-12-21-app-observability-design.md` §14 row 4b ("metric-driven automation triggers over `app_metric_samples` (app-scoped comparator trigger)"); data model §`app_metric_samples` (schema.ts :2519-2547); existing metric trigger: `api/src/automations/types.ts` MetricTrigger (:50-66), `api/src/workers/automations.ts` loadLatestTelemetry/evaluateMetricTriggers/evaluateOneMetricTrigger (:161-444), `api/src/automations/engine.ts` evaluateMetricCondition + validator case 'metric' (:94-103).

## Global Constraints

- TDD Iron Law: no production code without a failing test first (RED → verify-fail → GREEN → verify-pass → gate).
- Commit after every task; stage files explicitly by path (never `git add -A`).
- No push without explicit authorization.
- Worker beat/tick is private module state — unrunnable in unit tests (worker-harness rule 13): pin worker wiring with structural source-contract tests; cover pure logic separately.
- `app_metric_samples` is a CORE table (Plan 3b SD1) — read via `pool`, never `poolTelemetry`.
- Malformed metrics JSON: parse defensively, treat as empty (schema contract: "readers can JSON.parse defensively but never expect garbage").
- Gates: api `npx tsc -p . --noEmit` + `npx jest <paths>`; webapp `npx tsc -p . --noEmit` + `npx vitest run <file>`; final sweep per Task 6.

## Review Focus

Failure modes the spec implies but no single task's happy path exercises — each pinned by the named task's test:

1. **Deleted app / app with no samples** — trigger must not fire, must clear any open sustained window, must not crash. → Task 2 structural pin (window-clear path) + deleted-app skip.
2. **metricKey absent from the app's metrics blob** — treated as condition-unmet (no match → window cleared), never a crash or a fire. → Task 2 pin (value type-check precedes condition eval, mirroring telemetry path).
3. **App whose host device is deleted or `sourceDeviceId` is null** — fires with `device: null` context; `{{device.name}}` stays literal; no crash. → Task 2 pin + Task 3 token test (absent → literal).
4. **Sustained window recovery** — condition stops holding mid-window → window cleared so a future breach accumulates fresh (existing contract, must not fork for app triggers). → Task 2 pin (reuses readMetricWindowStart/setMetricWindowStart).
5. **Webapp user without `apps:read`** — the applications picker query 403s; the dialog must degrade to the default option only and stay usable. → Task 4 test (query error → no crash, default option present).

## Flagged decisions (proposed defaults — open questions do not block drafting)

- **SD1′ — extend MetricTrigger with `applicationId`** (not a new `appMetric` trigger type). Comparator/regex evaluation (`evaluateMetricCondition`), dotted-key lookup (`lookupDotted`), sustained-window state, cooldown and firing all reuse as-is; a parallel type would duplicate ~70 lines of window logic for one extra field.
- **SD2′ — app triggers evaluate independently of telemetry volume.** The current `evaluateMetricTriggers` early-returns when telemetry is empty; app rules must still run (different data path, CORE pool). Telemetry rules keep their existing early-return.
- **SD3′ — token `{{metric.application}}`** (namespace-parallel to Plan 4a's `{{log.application}}`); run context carries `applicationId`/`applicationName`/`deviceId` (deviceId = app's `sourceDeviceId`, null when unbound). A trigger firing without knowing WHICH application fired would be near-useless (4a SD4 precedent).
- **SD4′ — stale-sample semantics identical to telemetry**: the newest row per app is evaluated regardless of age (same contract as `loadLatestTelemetry`); the 30-day retention sweep (`appMetricRetentionDays`) bounds staleness. Not a new leak class — documented, not fixed here.
- **SD5′ — webapp minimal**: an "Application" select inside the existing metric editor (list from `api.applications()`, which gates on `apps:read`); when an app is selected, the Plugin select and ScopeEditor unmount and their fields are cleared (app triggers ignore both); picker degrades gracefully when the list query fails.

## Out of scope (explicit)

- Metric triggers over aggregates (`app_metric_agg`-style rollups) — samples only.
- Per-app metric-key discovery in the UI (free-text metricKey, same as telemetry triggers).
- Findings/notifications changes; vendor plugins (Plan 4c); postgres/nextcloud graduation.
- Merging/PR — branch stays local until push authorization.

---

### Task 1: MetricTrigger.applicationId types + validator pin

**Files:**
- Modify: `api/src/automations/types.ts:50-66` (MetricTrigger) + TriggerContext (after Plan 4a's `logApplication` field)
- Modify: `webapp/src/api/client.ts:4465-4477` (AutomationMetricTrigger mirror)
- Test: `api/src/automations/engine.test.ts` (validator suite)

**Interfaces:**
- Consumes: nothing (first task).
- Produces: `MetricTrigger.applicationId?: string` — consumed by Task 2 (worker) and Task 4 (webapp round-trip); `TriggerContext.applicationName?: string | null` — consumed by Task 2 (fireRule context) and Task 3 (token rendering); webapp mirror `AutomationMetricTrigger.applicationId?: string`.

- [ ] **Step 1: Write the failing test** — in `engine.test.ts` validator suite, next to the existing metric-trigger validation tests:

```ts
it('accepts metric trigger with applicationId (app-scoped metric)', () => {
  const draft = {
    name: 'app cpu', description: '', enabled: true, cooldownSec: 0,
    triggers: [{ id: 't1', type: 'metric', metricKey: 'cpu.usage', mode: 'compare', comparator: '>=', value: 90, applicationId: 'app-1' }],
    actions: [{ id: 'a1', type: 'notification', severity: 'warning', titleTemplate: 'x', messageTemplate: 'y' }],
  } as never;
  expect(validateAutomationDraft(draft)).toEqual([]);
});
```

(Use the file's existing draft/validate helper names exactly — read the surrounding tests first; this block pins the assertion shape, not the harness.)

- [ ] **Step 2: Run to verify RED** — `cd api && npx jest src/automations/engine.test.ts -t "applicationId"` → the trigger currently validates clean ONLY if the unknown field passes through — confirm the actual failure mode (excess-property type error at compile, or a validator rejection) before implementing; if the suite passes without any change, the test still stands as a regression pin but the types change in Step 3 is what makes `applicationId` legal — adjust the RED expectation to the compile error (ts-jest).
- [ ] **Step 3: Implement** — `types.ts` MetricTrigger gains, after `pluginId`:

```ts
  /** When set, evaluate against the latest app_metric_samples row for this
   *  application (core pool) instead of device telemetry; scope/pluginId are
   *  ignored (the app's own device supplies the template context). */
  applicationId?: string;
```

and TriggerContext gains (after Plan 4a's `logApplication`), so Task 2's fireRule context is type-clean:

```ts
  /** Application name for app-scoped metric triggers ({{metric.application}} token). */
  applicationName?: string | null;
```

Mirror the identical optional `applicationId` field + a one-line doc in `webapp/src/api/client.ts` AutomationMetricTrigger.
- [ ] **Step 4: Run to verify GREEN** — same jest command; then `npx tsc -p . --noEmit` (api) and `cd ../webapp && npx tsc -p . --noEmit`.
- [ ] **Step 5: Commit** — `git add api/src/automations/types.ts webapp/src/api/client.ts api/src/automations/engine.test.ts && git commit -m "feat(api): MetricTrigger applicationId types (Plan 4b Task 1)"`.

### Task 2: Worker app-metric evaluation

**Files:**
- Modify: `api/src/workers/automations.ts` (LatestTelemetry region :161-229; evaluateMetricTriggers :334-360; new evaluateOneAppMetricTrigger after evaluateOneMetricTrigger :431)
- Test: `api/src/workers/automations.metricTrigger.test.ts` (new — structural source-contract pins, worker-harness rule 13)

**Interfaces:**
- Consumes: Task 1's `MetricTrigger.applicationId`; existing `evaluateMetricCondition`, `lookupDotted`, `readMetricWindowStart`, `setMetricWindowStart`, `fireRule` (all already in-file/engine).
- Produces: `LatestAppMetric { applicationId: string; collectedAt: string; metrics: Record<string, unknown> }`; `loadLatestAppMetrics(): Promise<LatestAppMetric[]>`; app-metric firing writes run context `{ kind:'metric', metricKey, value, applicationId, applicationName, deviceId }` and TriggerContext `{ trigger, device: <app device or null>, metric: { key, value }, applicationName }` — Task 3 consumes `applicationName` for the token.

- [ ] **Step 1: Write the failing test** — new `automations.metricTrigger.test.ts`, structural pins only (the tick loop is private module state — worker-harness rule 13; the pure comparator/window logic is already covered by engine tests). Mocks follow `automations.logTrigger.test.ts` (uuid + `../db` as `{ pool, poolTelemetry: pool }` + systemSettings + notifications). Read the source of `workers/automations.ts` with `readFileSync` and pin:

```ts
describe('app-metric evaluation wiring (structural)', () => {
  const SRC = readFileSync(join(__dirname, 'automations.ts'), 'utf8');
  it('loads the newest app_metric_samples row per application on the CORE pool', () => {
    expect(SRC).toContain('FROM app_metric_samples');
    expect(SRC).toContain('DISTINCT ON ("applicationId")');
    expect(SRC).toContain('loadLatestAppMetrics');
  });
  it('skips deleted apps and missing snapshots, clearing the sustained window', () => {
    expect(SRC).toContain('evaluateOneAppMetricTrigger');
    // window-clear helper reused for the no-match paths:
    expect(SRC.match(/setMetricWindowStart\(rule\.id, t\.id, null\)/g)!.length).toBeGreaterThanOrEqual(3);
  });
  it('fires with application identity in the run context', () => {
    expect(SRC).toContain('applicationId');
    expect(SRC).toContain('applicationName');
  });
  it('evaluates app rules independently of telemetry emptiness', () => {
    // the telemetry early-return must not gate app rules — pin the split:
    expect(SRC).toContain('evaluateAppMetricTriggers');
  });
});
```

(Exact helper names are the plan's pin — the implementer keeps them; the count `>= 3` covers: deleted-app path, no-snapshot path, condition-unmet path, plus the existing telemetry paths.)

- [ ] **Step 2: Run to verify RED** — `cd api && npx jest src/workers/automations.metricTrigger.test.ts` → all 4 fail (symbols absent).
- [ ] **Step 3: Implement** in `workers/automations.ts`:

1. `LatestAppMetric` interface + `loadLatestAppMetrics()` — CORE `pool`:

```sql
SELECT DISTINCT ON ("applicationId") "applicationId", "collectedAt", metrics
  FROM app_metric_samples
 ORDER BY "applicationId", "collectedAt" DESC
```

Parse `metrics` defensively (malformed/Array → `{}`), mirroring `loadLatestTelemetry`'s JSON handling. Uses the `(applicationId, collectedAt)` index.

2. `evaluateAppMetricTriggers(rules, nowMs)` — loads `loadLatestAppMetrics()`, `db.query.applications.findMany()` → `appsById`, `db.query.devices.findMany()` → `devicesById` (same maps the telemetry path builds; reuse `toScopeDevice`), then per rule: cooldown check (identical to the telemetry loop), per trigger `evaluateOneAppMetricTrigger` inside try/catch (error isolation identical).

3. `evaluateOneAppMetricTrigger(rule, t, latestApps, appsById, devicesById, nowMs)`:
   - `app = appsById.get(t.applicationId)` — missing (deleted app) → clear window (`setMetricWindowStart(rule.id, t.id, null)` if an open window exists) → return.
   - `snap = latestApps.find(a => a.applicationId === t.applicationId)` — missing (no samples) → same window-clear → return.
   - `value = lookupDotted(snap.metrics, t.metricKey)`; type-check number/string/boolean exactly like the telemetry path (missing/non-scalar → treat as no match → window-clear → return).
   - `!evaluateMetricCondition(t, value)` → window-clear → return.
   - Match: `durationSec > 0` → accumulate/fire/re-arm via the SAME `readMetricWindowStart`/`setMetricWindowStart` calls as the telemetry path; else fire immediately.
   - `fireRule(rule, t, { kind:'metric', metricKey: t.metricKey, value, applicationId: app.id, applicationName: app.name, deviceId: app.sourceDeviceId ?? null }, { trigger: t, device: dev ?? null, metric: { key: t.metricKey, value }, applicationName: app.name })` where `dev = app.sourceDeviceId ? devicesById.get(app.sourceDeviceId) : undefined` (device row missing → `device: null`, fire anyway — Review Focus 3).

4. Wire into `evaluateMetricTriggers` (the entry at :334): split incoming rules — telemetry rules keep the current flow (including the `latest.length === 0` early return); app rules (`t.applicationId` set) go to `evaluateAppMetricTriggers` and run regardless of telemetry volume (SD2′). A rule with BOTH kinds of metric triggers evaluates both halves (each trigger independently).

- [ ] **Step 4: Run to verify GREEN** — `npx jest src/workers/automations.metricTrigger.test.ts` (4 pass) + `npx jest src/workers/` (no regressions) + `npx tsc -p . --noEmit`.
- [ ] **Step 5: Commit** — `git add api/src/workers/automations.ts api/src/workers/automations.metricTrigger.test.ts && git commit -m "feat(api): app-metric trigger evaluation (Plan 4b Task 2)"`.

### Task 3: {{metric.application}} token

**Files:**
- Modify: `api/src/automations/engine.ts` (templateVarsFor signature + body)
- Modify: `api/src/automations/actions.ts` (BOTH templateVarsFor call sites: executeAction + simulateAction — `applicationName: ctx.applicationName ?? null`)
- Test: `api/src/automations/engine.test.ts` (renderTemplate/templateVarsFor suite)

**Interfaces:**
- Consumes: Task 1's `TriggerContext.applicationName` + Task 2's fireRule context.
- Produces: `vars['metric.application']` rendered by `renderTemplate` when present; literal passthrough when absent.

- [ ] **Step 1: Write the failing test** — in the `renderTemplate / templateVarsFor` describe, mirroring Plan 4a's log-application test:

```ts
it('renders metric.application tokens for app-scoped metric triggers', () => {
  const vars = templateVarsFor('X', { triggerType: 'metric', metricKey: 'cpu.usage', metricValue: 95, applicationName: 'Nextcloud', firedAtIso: 't' });
  expect(renderTemplate('{{metric.application}}', vars)).toBe('Nextcloud');

  const without = templateVarsFor('X', { triggerType: 'metric', metricKey: 'cpu.usage', metricValue: 95, firedAtIso: 't' });
  expect(without['metric.application']).toBeUndefined();
  expect(renderTemplate('{{metric.application}}', without)).toBe('{{metric.application}}');
});
```

- [ ] **Step 2: Run to verify RED** — `npx jest src/automations/engine.test.ts -t "metric.application"` → compile error (excess property `applicationName`) — RED confirmed.
- [ ] **Step 3: Implement** — `templateVarsFor` param object gains `applicationName?: string | null` and body gains `if (ctx.applicationName) vars['metric.application'] = ctx.applicationName;` right after the metric block; both `actions.ts` call sites pass `applicationName: ctx.applicationName ?? null`. (The TriggerContext field itself landed in Task 1.)
- [ ] **Step 4: Run to verify GREEN** — `npx jest src/automations/` + `npx tsc -p . --noEmit`.
- [ ] **Step 5: Commit** — `git add api/src/automations/engine.ts api/src/automations/actions.ts api/src/automations/engine.test.ts && git commit -m "feat(api): metric.application template token (Plan 4b Task 3)"`.

### Task 4: Webapp — Application select in the metric editor

**Files:**
- Modify: `webapp/src/pages/RuleBuilderDialog.tsx` (MetricTriggerEditor :348-397)
- Test: `webapp/src/pages/RuleBuilderDialog.test.tsx` (extend the Plan 4a file)

**Interfaces:**
- Consumes: Task 1's `AutomationMetricTrigger.applicationId`; existing `api.applications()` (GET /applications, `apps:read`-gated, bare `SerializedApplication[]`).
- Produces: UI round-trip of `applicationId`; no API contract change beyond Task 1's mirror type.

- [ ] **Step 1: Write the failing test** — extend `RuleBuilderDialog.test.tsx`: add `applications: vi.fn().mockResolvedValue([{ id: 'app-1', name: 'Nextcloud' }])` to the mocked `api` object; new describe with a metric-trigger draft:

```ts
const metricDraft = { name: 'app cpu', description: '', enabled: true,
  triggers: [{ id: 't-m1', type: 'metric', metricKey: 'cpu.usage', mode: 'compare', comparator: '>=', value: 90 }],
  actions: [{ id: 'a-1', type: 'notification', severity: 'warning', titleTemplate: 'x', messageTemplate: 'y' }], cooldownSec: 0 };
```

Tests: (a) the editor shows an "Application" select whose options include the app's name; selecting it sets the select value to `app-1` AND unmounts the "Plugin (optional)" select (app triggers ignore plugin/scope); (b) when `api.applications` rejects (403 simulation — `mockRejectedValue(new Error('403'))`), the dialog still renders and the select shows only the default "Device telemetry" option (Review Focus 5). Use `waitFor` for the query-driven options; follow the file's existing observer stubs + QueryClient harness.

- [ ] **Step 2: Run to verify RED** — `cd webapp && npx vitest run src/pages/RuleBuilderDialog.test.tsx` → new tests fail (no Application select).
- [ ] **Step 3: Implement** in `MetricTriggerEditor`:
  - `const appsQ = useQuery({ queryKey: ['applications'], queryFn: () => api.applications(), retry: false })`; `const apps = appsQ.data ?? []`.
  - New first field "Application": select, value `block.applicationId ?? ''`, options: `<option value="">Device telemetry (no application)</option>` + `apps.map(a => <option value={a.id}>{a.name}</option>)`; onChange: value === '' → `onChange({ ...block, applicationId: undefined, pluginId: undefined, scope: undefined })`; else `onChange({ ...block, applicationId: value, pluginId: undefined, scope: undefined })`.
  - When `block.applicationId` is set: hide the Plugin select and the ScopeEditor (conditional render), and adjust the metricKey help text to "metric name as declared in the application profile".
  - Query error → `apps` stays `[]` → only the default option (graceful degradation, Review Focus 5).
- [ ] **Step 4: Run to verify GREEN** — same vitest command (all pass, Plan 4a tests still green) + `npx tsc -p . --noEmit`.
- [ ] **Step 5: Commit** — `git add webapp/src/pages/RuleBuilderDialog.tsx webapp/src/pages/RuleBuilderDialog.test.tsx && git commit -m "feat(webapp): application select for metric triggers (Plan 4b Task 4)"`.

### Task 5: Docs

**Files:**
- Modify: `docs/PLANS-AUTOMATIONS.md` (metric trigger documentation — add the app-scoped paragraph next to the log-trigger paragraph added in Plan 4a)

**Interfaces:** consumed by nobody — documentation close.

- [ ] **Step 1: Update `docs/PLANS-AUTOMATIONS.md`** — after the `log`-trigger source paragraph: a paragraph documenting the app-scoped metric mode: `applicationId` on a metric trigger evaluates the newest `app_metric_samples` row for that application (CORE pool, independent of telemetry volume); `scope`/`pluginId` are ignored in this mode; comparator/regex modes, `durationSec` sustained window and cooldown semantics identical to device-telemetry metric triggers; the newest row is evaluated regardless of age (30-day retention bounds staleness — same contract as telemetry); templates can use `{{metric.application}}` alongside `{{metric.key}}`/`{{metric.value}}`.
- [ ] **Step 2: Commit** — `git add docs/PLANS-AUTOMATIONS.md && git commit -m "docs: app-scoped metric triggers (Plan 4b Task 5)"`.

### Task 6: Full sweep + close

**Files:**
- Ledger: `.superpowers/sdd/2026-12-22-app-observability-metric-triggers/progress.md` (uncommitted session artifact)

**Interfaces:** none.

- [ ] **Step 1: Full gate sweep** (scratch script via terminal, log to scratch): api `tsc -p . --noEmit` + `npx jest src/automations/ src/workers/ src/logRules/`; webapp `tsc -p . --noEmit` + `npx vitest run` + `npx vite build`; SDK `npx jest`. Known-flaky note: a cold full api run can SIGKILL suites under memory pressure — re-run named suites in isolation to confirm (Plan 3b precedent), never report a sweep green on SIGKILLed suites without the isolation re-run.
- [ ] **Step 2: Ledger close** — all rows DONE with SHAs; header: **Plan 4b COMPLETE — N/N**, branch HEAD + unpushed status.
- [ ] **Step 3: Report** — present the sweep summary + commit chain; push only on explicit authorization.

---

## Verification (whole plan)

1. `cd api && npx tsc -p . --noEmit` clean; `npx jest src/automations/ src/workers/ src/logRules/` green.
2. `cd webapp && npx tsc -p . --noEmit` clean; `npx vitest run` green; `npx vite build` succeeds.
3. Manual contract check: a metric trigger JSON with `applicationId` saves via `POST /automations` (validator accepts — Task 1) and, with samples present for that app, the worker fires with `applicationId/applicationName/deviceId` in the run context (Task 2) and renders `{{metric.application}}` (Task 3).
4. No `poolTelemetry` reference in the app-metric path (core table — Global Constraints).