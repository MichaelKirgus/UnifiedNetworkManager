# Notification kinds — fine-grained security-alert routing via notification rules — design

**Date:** 2026-12-26 · **Status:** drafted, pending approval · **Plan:** `docs/superpowers/plans/2026-12-26-notification-kinds.md`

## Intent and why

Multiple teams own different security parts of the network (log-rule/Sigma detection,
threat-intel, DNS security, vulnerability management, RADIUS authentication, device
security checks). Each team wants the alerts it owns delivered to **its own channel** —
and notification rules already own channel routing (shared `channelIds` + personal-channel
audience fan-out). What rules lack is a way to *identify* security alerts: today the only
levers are `severities`/`sources` (too coarse — every security alert is just a `device` or
`system` notification) and brittle `titleRegex` approximations that break when a title
changes.

This design adds a first-class, fine-grained **kind** to notification-center rows and a
`kinds` filter dimension to notification rules, so a rule can say "deliver exactly these
alert families to these channels" — per team, per channel, no regex archaeology.

## Scope

IN:
- `notifications.kind` — nullable column; security emitters stamp the alert family.
- `NOTIFICATION_KINDS` catalog (closed list, 12 values) in the notification-center service.
- `notification_rules.filter.kinds` — new filter dimension (API validation, dispatch
  matching, template var, OpenAPI, webapp rule editor).
- Stamping at every current security-alert emitter (8 emitter functions, 10 call sites).
- Read-side exposure: `NotificationRow`/`serialize` + OpenAPI `Notification.kind` + webapp type.

OUT (follow-ups, see bottom):
- `kind` query param / UI filter on `GET /notifications` (notification center list).
- Plugin-pushed notifications (`POST /v1/plugin/notifications`) stamping kinds.
- Umbrella value (`security`) matching all kinds; select-all convenience in the editor.
- `cert-expiry`/`cert-change`, `radius:slave-down`, syslog/flow silence alerts (not security).
- Automation `securityFinding` trigger changes (already kind-filtered; unaffected).

## Upstream facts (verified 2026-12-26 against origin/main @ 569ef234)

- Filter dimensions live in `NotificationRuleFilter` (`api/src/notificationDispatch.ts:29-44`):
  `severities`, `sources`, `deviceTags`, `vendors`, `deviceTypes`, `titleRegex`, `messageRegex`.
  Evaluation is pure JS in `ruleMatches()` (`:181-223`), called from `dispatchNotification()`
  (`:392`) with the full DB row — a new row field flows through without wiring.
- Rule-write validation: `validateFilter()` in `api/src/routes/notificationRules.ts:30-72`;
  closed-list dimensions (`severities`/`sources`) are validated against constant arrays
  (`SEVERITIES`/`SOURCES`, `:16-17`) and deduped; regexes length-capped + compiled.
- `serializeRule()` (`routes/notificationRules.ts:271-286`) passes the stored filter JSON
  through generically — no per-field work needed for a new dimension.
- Notification rows: `notifications` table (`api/src/db/schema.ts:2893-2940`); emitter input
  `EmitNotificationInput` (`api/src/notifications.ts:44-54`); `severity`/`source` are coerced
  against `NOTIFICATION_SEVERITIES`/`NOTIFICATION_SOURCES` at emit (`:114-115`) — unknown
  values degrade, never throw. Dedupe upsert (`:122-144`) refreshes an open row in place and
  does NOT re-dispatch; `dispatchNotification` runs only on INSERT.
- Additive columns: `schemaSync.ts` applies `ALTER TABLE … ADD COLUMN IF NOT EXISTS` for every
  missing column of a declared table on boot (path 2 of its additive sync) — a new nullable
  column needs no migration work.
- Finding-kind vocabulary already exists: `FLOW_SECURITY_KINDS` (`workers/flowSecurity.ts:72`)
  = `new-destination, port-scan, egress-baseline, beacon, ioc-hit, dns-ioc-hit, dga,
  dns-tunnel, log-rule`; mirrored (no import) in `automations/types.ts:198` as
  `FLOW_SECURITY_FINDING_KINDS`, used by the `securityFinding` automation trigger's `kinds`.
- Security-alert emit sites (all call `emitNotification` with a stable `dedupeKey` prefix):
  | Emitter | Site | Title pattern | dedupeKey prefix |
  |---|---|---|---|
  | flowSecurity `notifyFinding` | `workers/flowSecurity.ts:572` | New internet destination / Possible port scan / Unusual egress / Possible beaconing | `flow-security:<kind>:` |
  | logRules | `workers/logRules.ts:181` | `Log rule hit: <name>` | `log-rule:` |
  | threatIntel `notifyIocHit` | `workers/threatIntel.ts:686` | `Threat-intel hit: <ips>` | `flow-security:ioc-hit:` |
  | threatIntel `notifyDnsIocHit` | `workers/threatIntel.ts:822` | `Threat-intel hit: <domains>` | `flow-security:dns-ioc-hit:` |
  | dnsSecurity `notifyDnsSecurityFinding` | `workers/dnsSecurity.ts:236` | DGA-like domain / Possible DNS tunneling | `flow-security:dga:` / `flow-security:dns-tunnel:` |
  | cve worker (individual) | `cve/worker.ts:408` | `New CVE finding on …` | `cve-found:` |
  | cve worker (batch overflow) | `cve/worker.ts:421` | `N additional new CVE findings` | `cve-found-batch` |
  | telemetry seccheck | `workers/telemetry.ts:2945` | `Security check warning/critical on …` | `seccheck:` |
  | radiusMonitor (primary auth fails) | `workers/radiusMonitor.ts:529` | auth-fail titles | `radius:auth-fail:` |
  | radiusMonitor (slave auth fails) | `workers/radiusMonitor.ts:337` | auth-fail titles | `radius:slave-auth-fail:` |
  NOT stamped (non-security): `radius:slave-down` (availability), `syslog-silence`,
  `flow-silence`, plan/cert/NTP/stack-update notifications.
- OpenAPI: `NotificationRuleFilter` (`openapi/unified-network-manager.openapi.yaml:13851`)
  declares closed enums for `severities`/`sources`; `Notification` schema at `:13724` uses
  `type: [string, 'null']` for nullable fields. CI runs `node validate-openapi.cjs`
  (plugin-tests.yml, docker-publish.yml).
- Webapp: mirror types in `webapp/src/api/client.ts` — `NotificationSeverity`/`NotificationSource`
  (`:2139-2140`), `Notification` (`:2144`), `NotificationRuleFilter` (`:2236-2244`); rule editor
  `webapp/src/components/NotificationRulesTab.tsx` — `filterSummary` (`:79-89`), form state
  (`:227-233`), save payload (`:306-313`), severity/source checkbox rows (`:386-392`).
- Tests: pure-function suite `api/src/notificationDispatch.test.ts` (jest, `uuid` mocked);
  route "tests" are pure-map/validation tests with the same `uuid` mock (no HTTP layer —
  see `routes/diagnostics.permissions.test.ts`); live dispatch E2E = `scripts/e2e-notification-dispatch.ts`.
- Schema-sync precedent for additive column tests: `schemaSync.test.ts` (`buildAddColumn`).

## §1 Data model — `notifications.kind`

One nullable text column on `notifications` (core pool; the table is not partitioned):

```ts
// api/src/db/schema.ts — inside the notifications pgTable columns, after `source`
// Alert family for security-alert routing (see NOTIFICATION_KINDS in notifications.ts).
// NULL for everything that is not a stamping security emitter (the vast majority).
kind: text('kind'),
```

- Additive → `schemaSync` applies `ADD COLUMN IF NOT EXISTS "kind" text` on next boot.
  Existing rows stay NULL. No backfill (history was never classified; rules match new rows only).
- No index: dispatch matches in JS (like every other filter dimension); no SQL `kind` axis in v1.
- Dedupe upsert keeps the column untouched — a dedupe key is emitter-namespaced, so the kind
  of an open row can never change under it.

## §2 Catalog — `NOTIFICATION_KINDS` (closed list, 12 values)

Lives in `api/src/notifications.ts` next to `NOTIFICATION_SEVERITIES`/`NOTIFICATION_SOURCES`:

```ts
export const NOTIFICATION_KINDS = [
  // flow_security_findings kinds (mirror FLOW_SECURITY_KINDS, workers/flowSecurity.ts:72)
  'new-destination', 'port-scan', 'egress-baseline', 'beacon',   // flow-security worker
  'ioc-hit', 'dns-ioc-hit',                                      // threat-intel worker
  'dga', 'dns-tunnel',                                           // DNS-security worker
  'log-rule',                                                    // Sigma log-rule worker
  // non-finding security emitters
  'cve',            // CVE finding alerts (individual + batch overflow)
  'seccheck',       // device security-check warning/critical transitions
  'radius-auth-fail', // RADIUS auth failures (primary + failover slave)
] as const;
export type NotificationKind = (typeof NOTIFICATION_KINDS)[number];
```

House precedent for the mirror-instead-of-import: `automations/types.ts:197-199` duplicates the
list with a comment because the types module stays import-free; `notifications.ts` importing
`workers/flowSecurity.ts` would close an import cycle (flowSecurity imports notifications).

Emit-time coercion mirrors `severity`/`source` (`notifications.ts:114-115`): an unknown or
absent `kind` stores NULL — never throws, never breaks the emitter. A small exported pure
helper `coerceKind(raw: unknown): NotificationKind | null` keeps this unit-testable.

## §3 Rule filter — `filter.kinds`

- `NotificationRuleFilter.kinds?: string[]` (dispatch interface) + `RuleFilter.kinds` (route
  interface). Semantics identical to `severities`/`sources`: absent/empty = unconstrained;
  non-empty = ANY-match against `row.kind`; a row with NULL kind never matches a non-empty list.
- Validation (`validateFilter`): `kinds` joins the closed-list loop — entries must be strings
  from `NOTIFICATION_KINDS`, deduped, error message names the invalid value + allowed set
  (same shape as the severities/sources error).
- Matching (`ruleMatches`): one more list check; `buildNotificationVars` gains
  `{{notification.kind}}` (empty string when NULL) so per-kind templates can label messages.
- `dispatchNotification` passes `row.kind` into the vars object (the `ruleMatches` call needs
  no change — it receives the full row).

## §4 Emitter stamping (10 call sites, 8 functions)

Each site adds one field to its `emitNotification` call; the value is the family it belongs to
(table in Upstream facts). Finding-driven helpers stamp `kind: f.kind` (their `FindingInput.kind`
is already exactly the catalog value); the fixed emitters stamp literals (`'log-rule'`, `'cve'`,
`'seccheck'`, `'radius-auth-fail'`). No emitter changes behavior, ordering, dedupe or severity.

## §5 API surface & OpenAPI

- `NotificationRuleFilter` schema: `kinds: { type: array, items: { type: string, enum: [12 values] } }`
  + description (ANY-match; NULL-kind rows never match a non-empty list).
- `Notification` schema: `kind: { type: [string, 'null'], description: ... }` (local file style).
- `NotificationRuleInput` needs no change (references `NotificationRuleFilter`).
- No new permissions (`notifications:read`/`notifications:write` unchanged), no new settings,
  no LEADER_KEYS, no routes — so no `express-openapi-validator` mount concern; the spec update
  keeps CI `node validate-openapi.cjs` green.

## §6 Webapp

- `client.ts`: `NotificationKind` type + `NOTIFICATION_KINDS` const (mirror),
  `Notification.kind?: string | null`, `NotificationRuleFilter.kinds?: NotificationKind[]`.
- `NotificationRulesTab.tsx`: a "Kinds" checkbox grid in the filter section (same toggle pattern
  as severities/sources, `:386-392`), `kinds` state + save-payload inclusion, and a
  `filterSummary` chip `kind: a/b/c`. Raw kebab-case values shown (house style: severity/source
  render raw values too).

## §7 Tests & verification

- Unit (jest, no DB): `ruleMatches` kinds cases (match / no-match / NULL-kind-no-match /
  unconstrained-when-absent), `buildNotificationVars` kind var, `coerceKind`, catalog pin
  (exactly the 12 values), `validateFilter` kinds cases (invalid value rejected with the
  allowed-set message, non-array rejected, dedupe, empty = unconstrained).
- Static: `cd api && npm run build` (tsc), `node validate-openapi.cjs` from repo root,
  `cd webapp && npm run build` (tsc).
- Live (optional, dev stack): extend `scripts/e2e-notification-dispatch.ts` with a negative
  case — a `kinds: ['log-rule']` rule must NOT fire for a plugin-pushed (kindless) notification.
  Positive end-to-end (a real log-rule hit delivering to a channel) is a manual dev-stack smoke:
  inject a syslog line matching a built-in rule, watch the delivery row.

## §8 Rollout

Single deployable unit (API + webapp ship together as today). On boot, schemaSync adds the
column; until emitters stamp (same image), rules with `kinds` simply match nothing — safe
intermediate state. No feature gate/setting: the dimension is inert unless a rule uses it.

## Flagged decisions (proposed defaults — approval is one read)

1. **Name: `kind` / `kinds`** (not `category`). Rationale: one vocabulary with the existing
   finding `kind` column, `FLOW_SECURITY_KINDS` and the automation trigger's `kinds`.
   Cost if wrong: a rename later touches column + filter + spec enum (additive, small).
2. **Closed catalog validated at rule-write time** (like severities/sources). Rationale: typo
   protection + CI-visible contract. Cost if wrong: adding a kind requires a spec+catalog update
   (intended — the enum is the contract teams code against).
3. **No umbrella `security` value.** Rationale: "all security" = select-all in the editor;
   an umbrella would need maintenance as the catalog grows and hides which family fired.
   Cost if wrong: a SOC-wide rule must re-select kinds when the catalog grows.
4. **`radius-auth-fail` in scope; `radius:slave-down` not.** Rationale: auth failures are
   security signals (brute force); slave-down is availability. Cost if wrong: one catalog entry.
5. **Read-side exposure without UI.** `kind` appears in the notification JSON; the center UI
   does not show/filter it yet. Rationale: keeps this plan routing-only. Cost if wrong: none —
   additive.
6. **E2E negative case only.** Rationale: positive kind delivery needs a live emitter; unit
   tests pin the decision core. Cost if wrong: an emitter-stamping regression is caught only
   by the manual smoke — mitigated by tsc (every stamp is typed against the catalog).

## Follow-ups (not this cycle)

- `GET /notifications?kind=` + notification-center UI chip/filter.
- Plugin push endpoint kind passthrough (lets sender plugins label their alerts).
- `cert-expiry`/`cert-change` as kinds (PKI-owning teams may want them).
- Select-all / group-by-family convenience in the rule editor if the 12-box grid gets tedious.