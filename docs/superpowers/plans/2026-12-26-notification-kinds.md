# Notification Kinds Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give notification rules a fine-grained `kinds` filter so each team's security alerts (log-rule hits, IOC/DNS detections, flow-security findings, CVE, seccheck, RADIUS auth failures) can be routed to that team's own channels.

**Architecture:** A nullable `notifications.kind` column stamped by every security-alert emitter from a closed 12-value catalog (`NOTIFICATION_KINDS`); the rule filter gains a `kinds` dimension evaluated in the existing pure `ruleMatches()`; dispatch, validation, OpenAPI and the webapp rule editor mirror it. No new permissions, settings, routes or leader keys.

**Tech Stack:** TypeScript (Express + Drizzle ORM, jest), React webapp (tsc + vitest), OpenAPI 3 spec validated by `validate-openapi.cjs` in CI.

**Spec:** `docs/superpowers/specs/2026-12-26-notification-kinds-design.md`

## Global Constraints

- Catalog is CLOSED and exactly these 12 values, in this order (spec §2): `new-destination, port-scan, egress-baseline, beacon, ioc-hit, dns-ioc-hit, dga, dns-tunnel, log-rule, cve, seccheck, radius-auth-fail`. Names are kebab-case, case-sensitive (like `severities`/`sources`).
- Coercion pattern (spec §2): an unknown/absent `kind` at emit time stores NULL and never throws — emitters are best-effort by contract.
- `ruleMatches` semantics (spec §3): `kinds` absent/empty = unconstrained; non-empty = ANY-match; a row with NULL/absent kind NEVER matches a non-empty list.
- The dedupe upsert in `emitNotification` must NOT list `kind` in its `.set()` — an open row's kind is immutable (spec §1).
- OpenAPI parity: `NotificationRuleFilter.kinds` enum and `Notification.kind` must land in the same commit as the API change; `node validate-openapi.cjs` (repo root) must pass before push (CI: plugin-tests.yml, docker-publish.yml).
- House test pattern: jest with `jest.mock('uuid', () => ({ v4: () => '…' }))` when a module graph reaches auth/db; pure functions only — no HTTP/DB test layer exists.
- Stage files explicitly by path — never `git add -A` (user rule). Per-task commits below are pre-authorized by plan approval; nothing is pushed without an explicit push instruction (user rule).
- No new permissions (`notifications:read`/`notifications:write` unchanged), no settings, no LEADER_KEYS, no feature gate (spec §8).

## File Structure

| File | Responsibility in this change |
|---|---|
| `api/src/notificationDispatch.ts` | Modify — `NotificationRuleFilter.kinds`, `ruleMatches` kinds check, `buildNotificationVars` kind var |
| `api/src/notificationDispatch.test.ts` | Modify — kinds matching + vars tests |
| `api/src/db/schema.ts` | Modify — `notifications.kind` nullable column |
| `api/src/notifications.ts` | Modify — `NOTIFICATION_KINDS`/`NotificationKind`/`coerceKind`, `EmitNotificationInput.kind`, `NotificationRow.kind`, serialize + INSERT |
| `api/src/notifications.test.ts` | Create — catalog pin + `coerceKind` tests |
| `api/src/routes/notificationRules.ts` | Modify — `RuleFilter.kinds`, `validateFilter` closed-list entry, export `validateFilter` |
| `api/src/routes/notificationRules.test.ts` | Create — `validateFilter` kinds tests |
| `api/src/workers/{flowSecurity,logRules,threatIntel,dnsSecurity,telemetry,radiusMonitor}.ts`, `api/src/cve/worker.ts` | Modify — stamp `kind` at 10 emit call sites |
| `openapi/unified-network-manager.openapi.yaml` | Modify — `NotificationRuleFilter.kinds` enum, `Notification.kind` |
| `webapp/src/api/client.ts` | Modify — `NotificationKind` + `NOTIFICATION_KINDS` mirror, `Notification.kind`, `NotificationRuleFilter.kinds` |
| `webapp/src/components/NotificationRulesTab.tsx` | Modify — kinds checkbox grid, state, save payload, summary chip |
| `scripts/e2e-notification-dispatch.ts` | Modify — negative case: kinds rule silent for kindless push |
| `docs/LOG-RULES.md`, `docs/SECURITY.md` | Modify — kind stamping note + routing section |

## Review Focus (pinned to owning tasks)

1. **NULL-kind rows must never leak into a kinds-filtered rule** — legacy notifications and every non-security emitter stay kindless; a team's channel must not receive them. Pinned: Task 1 test "a row without a kind never matches a non-empty kinds list".
2. **A typo'd kind in a rule payload must be rejected at write time** with the allowed-set message — a silently stored typo would make the rule never fire with no error anywhere. Pinned: Task 2 `validateFilter` tests.
3. **An emitter passing an unknown kind must degrade to NULL, not break the beat** (emitters are best-effort by contract — a throw here kills a detection worker's notification path). Pinned: Task 2 `coerceKind` tests.
4. **The dedupe upsert must not touch `kind`** — identity is emitter-namespaced, so an open row's kind can never legitimately change; listing it in `.set()` would be dead weight at best. No unit-test layer for DB behavior — reviewer verifies the upsert `.set()` in Task 2 omits `kind` (spec §1).
5. **Catalog ↔ OpenAPI enum drift** — `validate-openapi.cjs` enforces route parity, not enum values, so a drifted enum passes CI silently. Pinned: Task 5 battery step compares the yaml enum against `NOTIFICATION_KINDS` by eye before the commit.

---

### Task 1: API — `kinds` filter dimension in the dispatch core (pure)

**Files:**
- Modify: `api/src/notificationDispatch.ts` (`NotificationRuleFilter` :29-44, `ruleMatches` :181-223, `buildNotificationVars` :226-254)
- Test: `api/src/notificationDispatch.test.ts`

**Interfaces:**
- Consumes: nothing (first task; pure functions only).
- Produces: `NotificationRuleFilter.kinds?: string[]`; `ruleMatches` row param gains `kind?: string | null`; `buildNotificationVars` row param gains `kind?: string | null` and emits `vars['notification.kind']` (empty string when absent/null). Tasks 2-4 build on these names.

- [ ] **Step 1: Write the failing tests** — append to the `ruleMatches` describe in `api/src/notificationDispatch.test.ts` (the existing `ROW` const has no `kind` — keep it; add kinded rows locally):

```ts
it('kinds are any-match against the row kind', () => {
  const row = { ...ROW, kind: 'log-rule' };
  expect(ruleMatches({ kinds: ['log-rule'] }, row, null)).toBe(true);
  expect(ruleMatches({ kinds: ['ioc-hit', 'log-rule'] }, row, null)).toBe(true);
  expect(ruleMatches({ kinds: ['ioc-hit'] }, row, null)).toBe(false);
});

it('a row without a kind never matches a non-empty kinds list', () => {
  expect(ruleMatches({ kinds: ['log-rule'] }, ROW, null)).toBe(false);
  expect(ruleMatches({ kinds: ['log-rule'] }, { ...ROW, kind: null }, null)).toBe(false);
});

it('kinds absent or empty is unconstrained', () => {
  expect(ruleMatches({}, ROW, null)).toBe(true);
  expect(ruleMatches({ kinds: [] }, { ...ROW, kind: 'dga' }, null)).toBe(true);
  expect(ruleMatches({ kinds: ['', '  '] }, { ...ROW, kind: 'dga' }, null)).toBe(true);
});

it('kinds AND with other dimensions', () => {
  // ROW.severity is 'warning' (test-file fixture); the positive assertion
  // needs a row that also satisfies the severities gate.
  const row = { ...ROW, kind: 'port-scan', severity: 'critical' };
  expect(ruleMatches({ kinds: ['port-scan'], severities: ['critical'] }, row, null)).toBe(true);
  expect(ruleMatches({ kinds: ['port-scan'], severities: ['info'] }, row, null)).toBe(false);
});
```

and to the `buildNotificationVars` describe:

```ts
it('exposes notification.kind (empty string when null)', () => {
  const vars = buildNotificationVars({ ...ROW_BASE, kind: 'ioc-hit' }, null, null, null);
  expect(vars['notification.kind']).toBe('ioc-hit');
  const none = buildNotificationVars({ ...ROW_BASE, kind: null }, null, null, null);
  expect(none['notification.kind']).toBe('');
});
```

(`ROW_BASE` = the severity/source/status/createdAt/lastSeenAt/occurrences fields the existing vars tests already construct — follow their exact object shape.)

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest notificationDispatch`
Expected: FAIL — `kinds`/`kind` properties unknown to the types (tsc-in-jest) or assertions false.

- [ ] **Step 3: Implement**

In `api/src/notificationDispatch.ts`:
1. `NotificationRuleFilter`: add `/** Any-match against the notification kind (spec §2 catalog); rows without a kind never match a non-empty list. */ kinds?: string[];`
2. `ruleMatches`: widen the row param to `{ severity: string; source: string; title: string; message: string; kind?: string | null }` and add, right after the `sources` check:
```ts
const kinds = list(filter.kinds);
if (kinds.length > 0) {
  if (!row.kind || !kinds.includes(row.kind)) return false;
}
```
3. `buildNotificationVars`: widen the row param the same way and add `vars['notification.kind'] = row.kind ?? '';` next to the other `notification.*` vars.

Do NOT touch `dispatchNotification` yet (the DB column lands in Task 2 — passing `row.kind` there would not typecheck until then; the `ruleMatches` call site needs no change because it forwards the whole row).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd api && npx jest notificationDispatch`
Expected: PASS (all, including pre-existing tests — the optional param keeps them compiling).

- [ ] **Step 5: Commit**

```bash
git add api/src/notificationDispatch.ts api/src/notificationDispatch.test.ts
git commit -m "feat(notifications): kinds filter dimension in rule matching + template vars"
```

---

### Task 2: API — kind column, catalog, emit plumbing, rule validation, OpenAPI

**Files:**
- Modify: `api/src/db/schema.ts` (notifications pgTable :2893-2940)
- Modify: `api/src/notifications.ts` (:26-30 constants, :44-54 input, :56-73 row, :85-104 serialize, :111-160 emit)
- Modify: `api/src/notificationDispatch.ts` (:398-403 vars call site — pass `row.kind`)
- Modify: `api/src/routes/notificationRules.ts` (:19-27 RuleFilter, :30-72 validateFilter)
- Modify: `openapi/unified-network-manager.openapi.yaml` (`NotificationRuleFilter` :13851-13877, `Notification` :13724-13759)
- Test: `api/src/notifications.test.ts` (create), `api/src/routes/notificationRules.test.ts` (create)

**Interfaces:**
- Consumes: Task 1's `NotificationRuleFilter.kinds` + `ruleMatches`/`buildNotificationVars` signatures.
- Produces: `NOTIFICATION_KINDS` (readonly tuple, 12 values, spec §2 order) + `NotificationKind` type + `coerceKind(raw: unknown): NotificationKind | null` exported from `api/src/notifications.ts`; `EmitNotificationInput.kind?: string | null`; `NotificationRow.kind: string | null`; exported `validateFilter` from `api/src/routes/notificationRules.ts`. Tasks 3-4 consume the catalog/type names.

- [ ] **Step 1: Write the failing tests**

Create `api/src/notifications.test.ts` (uuid mock per house pattern — the module imports uuid):

```ts
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

import { NOTIFICATION_KINDS, coerceKind } from './notifications';

describe('NOTIFICATION_KINDS', () => {
  it('pins the twelve catalog values in order', () => {
    expect([...NOTIFICATION_KINDS]).toEqual([
      'new-destination', 'port-scan', 'egress-baseline', 'beacon',
      'ioc-hit', 'dns-ioc-hit', 'dga', 'dns-tunnel', 'log-rule',
      'cve', 'seccheck', 'radius-auth-fail',
    ]);
  });
});

describe('coerceKind', () => {
  it('passes catalog values through', () => {
    expect(coerceKind('log-rule')).toBe('log-rule');
    expect(coerceKind('radius-auth-fail')).toBe('radius-auth-fail');
  });
  it('degrades everything else to null (case-sensitive, like severities)', () => {
    expect(coerceKind('LOG-RULE')).toBeNull();
    expect(coerceKind('nope')).toBeNull();
    expect(coerceKind('')).toBeNull();
    expect(coerceKind(undefined)).toBeNull();
    expect(coerceKind(null)).toBeNull();
    expect(coerceKind(42)).toBeNull();
  });
});
```

Create `api/src/routes/notificationRules.test.ts` (uuid mock; imports the router module graph like `diagnostics.permissions.test.ts` does):

```ts
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

import { validateFilter } from './notificationRules';

describe('validateFilter kinds', () => {
  it('accepts catalog values and dedupes', () => {
    const r = validateFilter({ kinds: ['log-rule', 'ioc-hit', 'log-rule'] });
    expect(r.ok && r.value.kinds).toEqual(['log-rule', 'ioc-hit']);
  });
  it('rejects unknown values naming the value and the allowed set', () => {
    const r = validateFilter({ kinds: ['nope'] });
    expect(r.ok).toBe(false);
    expect(!r.ok && r.error).toContain('nope');
    expect(!r.ok && r.error).toContain('log-rule');
  });
  it('rejects non-array kinds', () => {
    const r = validateFilter({ kinds: 'log-rule' });
    expect(r.ok).toBe(false);
  });
  it('empty array stays unconstrained (stored as [])', () => {
    const r = validateFilter({ kinds: [] });
    expect(r.ok && r.value.kinds).toEqual([]);
  });
  it('absent kinds is omitted from the result', () => {
    const r = validateFilter({ severities: ['info'] });
    expect(r.ok && r.value.kinds).toBeUndefined();
  });
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest notifications notificationRules`
Expected: FAIL — `NOTIFICATION_KINDS`/`coerceKind`/exported `validateFilter` not defined.

- [ ] **Step 3: Implement**

1. `api/src/db/schema.ts` — inside the `notifications` pgTable, after the `source` column:
```ts
    // Alert family for security-alert routing (NOTIFICATION_KINDS in notifications.ts).
    // NULL for everything that is not a stamping security emitter.
    kind: text('kind'),
```
2. `api/src/notifications.ts` — after `NOTIFICATION_SOURCES` (:29-30):
```ts
/** Closed catalog of security-alert families storable in notifications.kind.
 * The first nine mirror FLOW_SECURITY_KINDS (workers/flowSecurity.ts:72) —
 * duplicated, not imported, to keep this module dependency-free of the workers
 * (house precedent: automations/types.ts FLOW_SECURITY_FINDING_KINDS). */
export const NOTIFICATION_KINDS = [
  'new-destination', 'port-scan', 'egress-baseline', 'beacon',
  'ioc-hit', 'dns-ioc-hit', 'dga', 'dns-tunnel', 'log-rule',
  'cve', 'seccheck', 'radius-auth-fail',
] as const;
export type NotificationKind = (typeof NOTIFICATION_KINDS)[number];

/** Coerces an emitted kind against the catalog — unknown degrades to null, never throws. */
export function coerceKind(raw: unknown): NotificationKind | null {
  return typeof raw === 'string' && (NOTIFICATION_KINDS as readonly string[]).includes(raw)
    ? (raw as NotificationKind)
    : null;
}
```
   Then: `EmitNotificationInput` gains `kind?: string | null;` (doc: security-alert family, must be a NOTIFICATION_KINDS value or it stores null); `NotificationRow` gains `kind: string | null;`; `serialize()` returns `kind: row.kind`; the INSERT in `emitNotification` adds `kind: coerceKind(input.kind),`; the dedupe-upsert `.set()` stays UNTOUCHED (Review Focus 4).
3. `api/src/notificationDispatch.ts` — in `dispatchNotification`'s `buildNotificationVars` call (:398-403), add `kind: row.kind,` to the row object literal.
4. `api/src/routes/notificationRules.ts` — add `kinds?: string[];` to `RuleFilter`; import `NOTIFICATION_KINDS` from `../notifications`; change the closed-list loop header from `for (const key of ['severities', 'sources'] as const)` to `for (const key of ['severities', 'sources', 'kinds'] as const)` with `const allowed = key === 'severities' ? SEVERITIES : key === 'sources' ? SOURCES : NOTIFICATION_KINDS;` (the existing error message already interpolates `allowed`); export `validateFilter`.
5. `openapi/unified-network-manager.openapi.yaml` — in `NotificationRuleFilter.properties` add:
```yaml
        kinds:
          type: array
          items: { type: string, enum: [new-destination, port-scan, egress-baseline, beacon, ioc-hit, dns-ioc-hit, dga, dns-tunnel, log-rule, cve, seccheck, radius-auth-fail] }
          description: "Any-match against the notification kind; rows without a kind never match a non-empty list. Empty/absent = unconstrained."
```
   and in `Notification.properties` (after `source`):
```yaml
        kind: { type: [string, 'null'], nullable: true, description: "Security-alert family (NOTIFICATION_KINDS catalog); null for non-security notifications" }
```

- [ ] **Step 4: Run tests + build + validator**

Run: `cd api && npx jest notifications notificationRules && npm run build` then `cd .. && node validate-openapi.cjs`
Expected: all PASS; validator exit 0. Review Focus 5: the yaml enum lists exactly the 12 catalog values in order.

- [ ] **Step 5: Commit**

```bash
git add api/src/db/schema.ts api/src/notifications.ts api/src/notifications.test.ts api/src/notificationDispatch.ts api/src/routes/notificationRules.ts api/src/routes/notificationRules.test.ts openapi/unified-network-manager.openapi.yaml
git commit -m "feat(notifications): kind column + NOTIFICATION_KINDS catalog + kinds rule validation"
```

---

### Task 3: API — stamp the security emitters + e2e negative case

**Files:**
- Modify: `api/src/workers/flowSecurity.ts:572` (`notifyFinding` emit — `kind: f.kind`)
- Modify: `api/src/workers/logRules.ts:181` (emit — `kind: 'log-rule'`)
- Modify: `api/src/workers/threatIntel.ts:686` (`notifyIocHit` — `kind: f.kind`) and `:822` (`notifyDnsIocHit` — `kind: f.kind`)
- Modify: `api/src/workers/dnsSecurity.ts:236` (`notifyDnsSecurityFinding` — `kind: f.kind`)
- Modify: `api/src/cve/worker.ts:408` and `:421` (both emits — `kind: 'cve'`)
- Modify: `api/src/workers/telemetry.ts:2945` (seccheck emit — `kind: 'seccheck'`)
- Modify: `api/src/workers/radiusMonitor.ts:337` and `:529` (auth-fail emits — `kind: 'radius-auth-fail'`; the `radius:slave-down` emit at :164 stays UNSTAMPED)
- Modify: `scripts/e2e-notification-dispatch.ts` — new negative case

**Interfaces:**
- Consumes: Task 2's `EmitNotificationInput.kind` (typed `string | null`; the finding helpers' `f.kind` is `FlowSecurityKind`, a subset of the catalog — typechecks).
- Produces: nothing for later tasks (Task 4 is independent); completes the routing path.

- [ ] **Step 1: Add the `kind` field to each emit call**

One line per site, exactly as listed in Files (value per spec §4 table). The four finding-driven helpers (`notifyFinding`, `notifyIocHit`, `notifyDnsIocHit`, `notifyDnsSecurityFinding`) stamp `kind: f.kind` — their `FindingInput.kind` is already exactly the catalog value (verified: `FindingInput.kind: FlowSecurityKind`, `workers/flowSecurity.ts:477-478`; threatIntel inputs use `'ioc-hit'` :736/:797 and `'dns-ioc-hit'` :915). No other behavior changes at these sites — no dedupe, severity, ordering or context edits.

- [ ] **Step 2: Typecheck + full jest**

Run: `cd api && npm run build && npx jest --passWithNoTests`
Expected: tsc clean (every stamp is checked against `EmitNotificationInput`), jest green.

- [ ] **Step 3: Extend the e2e script with the kinds negative case**

In `scripts/e2e-notification-dispatch.ts`, after case D (cooldown) and before cleanup E, add case D2 following the existing `check()`/`api()` plumbing and the `e2e-notify-*` naming convention: create rule `e2e-notify-kinds-negative` with `filter: { kinds: ['log-rule'] }` bound to the existing sink channel, fire the SAME plugin-push trigger case C uses (a kindless `plugin`-source notification), then assert the sink received NOTHING for it and no new `sent` delivery row references the rule (poll with the existing `sleep()` + a short retry window, ~3s total). Cleanup: the existing cleanup step must delete the rule by name — add it to the same query.

- [ ] **Step 4: Run the e2e (dev stack required)**

Run (repo root, dev stack up with basic-notifications plugin): `npx tsx scripts/e2e-notification-dispatch.ts`
Expected: all checks ok, including `e2e-notify-kinds-negative` silent. If no dev stack is available, record the skip in the progress ledger and rely on Step 2 + Task 1 unit tests.

- [ ] **Step 5: Commit**

```bash
git add api/src/workers/flowSecurity.ts api/src/workers/logRules.ts api/src/workers/threatIntel.ts api/src/workers/dnsSecurity.ts api/src/cve/worker.ts api/src/workers/telemetry.ts api/src/workers/radiusMonitor.ts scripts/e2e-notification-dispatch.ts
git commit -m "feat(notifications): stamp security-alert kinds at every detection emitter"
```

---

### Task 4: Webapp — kinds in the rule editor + mirror types

**Files:**
- Modify: `webapp/src/api/client.ts` (:2139-2140 type defs, :2144-2164 `Notification`, :2236-2244 `NotificationRuleFilter`)
- Modify: `webapp/src/components/NotificationRulesTab.tsx` (:79-89 `filterSummary`, :227-233 state, :306-313 save payload, :380-395 severity/source checkbox rows)

**Interfaces:**
- Consumes: Task 2's API contract (`filter.kinds`, `Notification.kind`) — mirrored, not imported (webapp has no shared runtime with the API).
- Produces: `NotificationKind` type + `NOTIFICATION_KINDS` const in `client.ts` (later webapp surfaces — e.g. a notification-center kind chip — consume these names).

- [ ] **Step 1: Mirror types in `client.ts`**

After `NotificationSource` (:2140):
```ts
export type NotificationKind =
  | 'new-destination' | 'port-scan' | 'egress-baseline' | 'beacon'
  | 'ioc-hit' | 'dns-ioc-hit' | 'dga' | 'dns-tunnel' | 'log-rule'
  | 'cve' | 'seccheck' | 'radius-auth-fail';
/** Mirror of the API's NOTIFICATION_KINDS — order matters for the editor grid. */
export const NOTIFICATION_KINDS: NotificationKind[] = [
  'new-destination', 'port-scan', 'egress-baseline', 'beacon',
  'ioc-hit', 'dns-ioc-hit', 'dga', 'dns-tunnel', 'log-rule',
  'cve', 'seccheck', 'radius-auth-fail',
];
```
`Notification` gains `kind?: string | null;` (after `source`); `NotificationRuleFilter` gains `kinds?: NotificationKind[];` (after `sources`).

- [ ] **Step 2: Wire the rule form**

In `NotificationRulesTab.tsx`:
1. State next to `sources` (:228): `const [kinds, setKinds] = useState<NotificationKind[]>(initial?.filter.kinds ?? []);`
2. Save payload (:306-313): `if (kinds.length > 0) filter.kinds = kinds;`
3. Summary chip (:79-89): `if (f.kinds?.length) parts.push(\`kind: ${f.kinds.join('/')}\`);`
4. UI: after the sources checkbox row (:392), a "Kinds" block using the same `toggle()` + checkbox pattern, rendering `NOTIFICATION_KINDS` in catalog order (import it from `../api/client`). Label copy: `Kinds (security alert families)`; no other copy changes.

- [ ] **Step 3: Typecheck + build**

Run: `cd webapp && npm run build`
Expected: `tsc && vite build` clean. Manual check (dev stack optional): open the rule editor, tick two kinds, save, reopen — both persist; an old rule without kinds still saves unchanged (round-trip).

- [ ] **Step 4: Commit**

```bash
git add webapp/src/api/client.ts webapp/src/components/NotificationRulesTab.tsx
git commit -m "feat(webapp): kinds filter in the notification rule editor"
```

---

### Task 5: Docs + full battery

**Files:**
- Modify: `docs/LOG-RULES.md` (pipeline section ~:40/:147)
- Modify: `docs/SECURITY.md` (new short section after "Model overview")
- Test: full battery (no new code)

**Interfaces:**
- Consumes: everything above.
- Produces: nothing.

- [ ] **Step 1: Docs**

`docs/LOG-RULES.md`: one sentence in the pipeline description — log-rule hit notifications carry `kind: 'log-rule'` and can be routed via the notification-rules `kinds` filter.
`docs/SECURITY.md`: new section "Routing security alerts — notification kinds": the 12-value catalog with a one-line owner hint per family (flow-security / threat-intel / DNS security / log rules / CVE / seccheck / RADIUS), a two-rule example (team A: `kinds: ['ioc-hit','dns-ioc-hit','dga','dns-tunnel']` → their channel; team B: `kinds: ['log-rule']` → theirs), and the pointer that personal channels + audience fan-out deliver per-person. Keep it under ~25 lines; link the spec.

- [ ] **Step 2: Full battery**

Run, in order: `cd api && npx jest --passWithNoTests` · `cd api && npm run build` · `node validate-openapi.cjs` (repo root) · `cd webapp && npm run build` · `cd webapp && npm test` (vitest — existing suite must stay green; no new webapp tests in this plan)
Expected: all green. Review Focus 5 final pass: yaml enum == `NOTIFICATION_KINDS` (12 values, same order).

- [ ] **Step 3: Commit**

```bash
git add docs/LOG-RULES.md docs/SECURITY.md
git commit -m "docs: notification kinds — routing security alerts per team"
```

## Out of Scope

- `GET /notifications?kind=` query param + notification-center UI display/filter of kind (spec follow-up).
- Plugin push endpoint (`POST /v1/plugin/notifications`) kind passthrough.
- `cert-expiry`/`cert-change`, `radius:slave-down`, syslog/flow-silence as kinds.
- Umbrella `security` value / select-all convenience in the editor.
- Automation `securityFinding` trigger changes (already kind-filtered via `FLOW_SECURITY_FINDING_KINDS`).