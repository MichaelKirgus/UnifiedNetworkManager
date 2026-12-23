# Firewall rule gateway + reply-to fields Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add canonical `gateway` + `replyTo` fields to the firewallRules unified shape end-to-end (plugin emit → API schema/ingest → webapp columns), read-only.

**Architecture:** OPNsense filter rules carry `gateway`/`replyto` model fields that the plugin mapper currently drops. The fields become first-class columns (like `scope`), flowing: opnsense plugin `mapFilterRule` → telemetry worker explicit mapping → `firewall_rules` table (drizzle-kit push) → full-row `findMany` read (no route change) → webapp Firewall page columns.

**Tech Stack:** TypeScript, Drizzle ORM (Postgres), jest+ts-jest (plugin/api), vitest (webapp).

**Spec:** `docs/superpowers/specs/2026-12-16-firewall-rule-gateway-replyto-design.md`

## Global Constraints

- **No commits without explicit user authorization** (user rule); commit and push are separate authorizations. Work stays uncommitted in the working tree until the user says otherwise. Stage by explicit path if/when authorized — never `git add -A`.
- Vendor spelling `replyto` (OPNsense) maps to row/DB/webapp spelling `replyTo` / column `replyTo`; row key `gateway` stays `gateway`.
- `''` (empty string) = unset everywhere (consistent with `scope`/`description`/`protocol`); never `null` in DB columns.
- Read-only change: no RuleFormDialog/write-intent changes, no `disablereplyto`, no RouterOS mapping.
- Defensive mapping only: non-string vendor values → `''` (display '—'), never throw.
- Work in the main checkout at `/opt/data/UnifiedNetworkManager` (branch `main`, shared repo — another session may have unrelated uncommitted edits, e.g. `webapp/src/components/DataTable.tsx`; do not touch or commit those).

## Review Focus

1. **Wire value is not a plain string** (JsonKeyValueStore fields can surface odd shapes across firmware) — a row must render '—' instead of breaking the table. Pinned by Task 1's non-string test + Task 2's `typeof` guards.
2. **Vendors that never emit the keys** (RouterOS/LCOS/NAT rows) — ingest must default to `''`, and the upsert must not wipe a previously-set value with `undefined`. Pinned by Task 1's absent-key test; Task 2 relies on the same `typeof` guard + explicit `set:` list.
3. **Existing DB rows from before the columns existed** — `ALTER TABLE ADD COLUMN ... DEFAULT ''` must backfill, not fail on NOT NULL. Verified in Task 4's dev-DB column check (psql) against a table that already has rows.
4. **Upsert `set:` list omission** — a field missing from `onConflictDoUpdate.set` would never refresh after first write. Pinned by Task 2's explicit addition of both fields; end-to-end refresh verified on the dev stack in Task 4.
5. **Stale UI expectations** — the Firewall page column list gains two entries; export/column-prefs behavior must match the `scope` column precedent (no `exportValue`, `orDash` render). Pinned by Task 3's render test.

---

### Task 1: Plugin — emit `gateway` / `replyTo` from `mapFilterRule`

**Files:**
- Modify: `plugins/opnsense/src/firewall.ts` (`FirewallRuleRow` interface ~line 30; `mapFilterRule` ~line 309)
- Test: `plugins/opnsense/src/firewall.test.ts` (`describe('mapFilterRule')` block, ~line 118)

**Interfaces:**
- Consumes: raw OPNsense `search_rule` row keys `gateway`, `replyto` (strings as configured; may be absent/empty).
- Produces: `FirewallRuleRow.gateway?: string` and `FirewallRuleRow.replyTo?: string` — always set by the filter mapper, `''` = unset; NAT mappers leave them absent. Tasks 2–3 consume these names.

- [ ] **Step 1: Write the failing test** — append to the `mapFilterRule` describe block (reuse the existing `base` const and `resolverFor` helper):

```ts
  it('maps gateway + replyto onto the canonical fields (trim; empty/absent/non-string → "")', () => {
    const row = mapFilterRule({ ...base, gateway: ' V6_GROUP ', replyto: 'WAN_GW' }, 0, resolverFor([]));
    expect(row?.gateway).toBe('V6_GROUP');
    expect(row?.replyTo).toBe('WAN_GW');
    const empty = mapFilterRule({ ...base, gateway: '', replyto: '' }, 0, resolverFor([]));
    expect(empty?.gateway).toBe('');
    expect(empty?.replyTo).toBe('');
    const absent = mapFilterRule({ ...base }, 0, resolverFor([]));
    expect(absent?.gateway).toBe('');
    expect(absent?.replyTo).toBe('');
    const weird = mapFilterRule(
      { ...base, gateway: { a: 1 } as never, replyto: 42 as never },
      0,
      resolverFor([]),
    );
    expect(weird?.gateway).toBe('');
    expect(weird?.replyTo).toBe('');
  });
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd plugins/opnsense && npx jest src/firewall.test.ts -t 'maps gateway'`
Expected: FAIL — `row?.gateway` is `undefined`.

- [ ] **Step 3: Implement**

In `firewall.ts`: add to the `FirewallRuleRow` interface after `ipVersion`:

```ts
  /** Per-rule policy routing — OPNsense filter rules only; '' = unset/default. */
  gateway?: string;
  /** Reply-to gateway override — OPNsense filter rules only; '' = unset. */
  replyTo?: string;
```

In `mapFilterRule`'s returned object, after the `ipVersion` line:

```ts
    gateway: typeof row['gateway'] === 'string' ? (row['gateway'] as string).trim() : '',
    replyTo: typeof row['replyto'] === 'string' ? (row['replyto'] as string).trim() : '',
```

Do NOT touch the NAT mappers (no upstream gateway field) and do NOT add these keys to `extra`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd plugins/opnsense && npx jest src/firewall.test.ts`
Expected: PASS (new test + existing suite, incl. the row-shape regression guard).

- [ ] **Step 5: Type-check**

Run: `cd plugins/opnsense && npm run build`
Expected: tsc clean.

- [ ] **Step 6: Commit gate** — no commit (user authorization required; see Global Constraints).

---

### Task 2: API — schema columns + telemetry ingest

**Files:**
- Modify: `api/src/db/schema.ts` (`firewallRules` table, ~line 1660, after `scope`)
- Modify: `api/src/workers/telemetry.ts` (firewallRules block ~lines 1480–1550: values type, mapping, `onConflictDoUpdate` `set:`)

**Interfaces:**
- Consumes: plugin row keys `gateway`, `replyTo` (Task 1 output; strings, `''` = unset).
- Produces: `schema.firewallRules.gateway` / `.replyTo` — `text notNull default ''`, returned by the full-row `findMany` in `GET /firewall-rules` (route spreads `...r`; no route change).

- [ ] **Step 1: Add the columns** — in `api/src/db/schema.ts`, after the `scope` column:

```ts
    // Per-rule policy routing (OPNsense filter rules): gateway or gateway
    // group this rule's traffic is routed through ('' = default/unset).
    gateway: text('gateway').notNull().default(''),
    // Reply-to gateway override ('' = unset); OPNsense filter rules only.
    replyTo: text('replyTo').notNull().default(''),
```

- [ ] **Step 2: Extend the ingest mapping** — in `api/src/workers/telemetry.ts`:
  - values-array type literal: add `gateway: string; replyTo: string;` (next to `scope: string;`)
  - in the `values.push({...})`, after the `scope:` entry:

```ts
          gateway: typeof r['gateway'] === 'string' ? (r['gateway'] as string).trim() : '',
          replyTo: typeof r['replyTo'] === 'string' ? (r['replyTo'] as string).trim() : '',
```

  - in the `onConflictDoUpdate` `set:` list, after `scope`:

```ts
            gateway: sql`excluded.gateway`,
            replyTo: sql`excluded."replyTo"`,
```

- [ ] **Step 3: Type-check + test baseline**

Run: `cd api && npm run build && npx jest --passWithNoTests`
Expected: tsc clean, tests pass (no existing unit test covers this inline block; gates are build + repo `make test` in Task 4).

- [ ] **Step 4: Push schema to the dev DB**

Run on the dev stack host (devvm — container/DB connection details in the unm-dev-stack skill): `drizzle-kit push` from `api/` (host-side tooling per docker-compose.dev.yml comment).
Expected: `2 columns added to "firewall_rules"`. Then verify against a populated table (Review Focus #3):

```bash
docker exec -i <postgres container> psql -U <user> -d <db> -c \
  "select column_name, column_default, is_nullable from information_schema.columns where table_name='firewall_rules' and column_name in ('gateway','\"replyTo\"');"
```

Expected: two rows, `is_nullable = NO`, default `''`; existing rows backfilled with `''`.

- [ ] **Step 5: Commit gate** — no commit (user authorization required).

---

### Task 3: Webapp — row type + Gateway / Reply-to columns

**Files:**
- Modify: `webapp/src/api/client.ts` (`FirewallRuleRow` ~line 1263)
- Modify: `webapp/src/pages/Firewall.tsx` (column list, after the `scope` column ~line 756)
- Test: `webapp/src/pages/Firewall.test.tsx` (describe block ~line 148; fixtures `openwrtRow`/`scpRow` ~line 54)

**Interfaces:**
- Consumes: API rows carrying `gateway` / `replyTo` (`''` = unset) from Task 2's read path.
- Produces: rendered columns "Gateway" and "Reply-to"; `FirewallRuleRow.gateway?: string; replyTo?: string;` for component code.

- [ ] **Step 1: Write the failing test** — new `it(...)` inside the existing describe block, following the file's render/await idiom (see the first existing test for the `renderPage()` + `findBy*` pattern):

```tsx
  it('renders Gateway and Reply-to values, with a dash when unset', async () => {
    defaultApiMocks([
      { ...openwrtRow, gateway: 'V6_GROUP', replyTo: '' },
      { ...scpRow, gateway: '', replyTo: 'GW_BACKUP' },
    ]);
    renderPage();
    expect(await screen.findByText('V6_GROUP')).toBeTruthy();
    expect(await screen.findByText('GW_BACKUP')).toBeTruthy();
    // unset values render as the standard dash (same treatment as scope)
    const dashes = screen.getAllByText('—');
    expect(dashes.length).toBeGreaterThan(0);
  });
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/pages/Firewall.test.tsx -t 'Gateway and Reply-to'`
Expected: FAIL — `findByText('V6_GROUP')` times out (no such column).

- [ ] **Step 3: Implement**

`webapp/src/api/client.ts` — in `FirewallRuleRow`, after `scope`:

```ts
  /** Per-rule policy routing gateway/gateway group name ('' or absent = unset); OPNsense filter rules. */
  gateway?: string;
  /** Reply-to gateway override ('' or absent = unset); OPNsense filter rules. */
  replyTo?: string;
```

`webapp/src/pages/Firewall.tsx` — two column entries directly after the `scope` column, matching its rendering idiom (no `exportValue`, like `scope`):

```tsx
    {
      // Per-rule policy routing — gateway/gateway group the rule routes via
      // (OPNsense filter rules; '—' = default/unset).
      header: 'Gateway',
      key: 'gateway',
      width: 130,
      render: (row) => <span className="text-xs text-secondary">{orDash(row.gateway)}</span>,
    },
    {
      header: 'Reply-to',
      key: 'replyTo',
      width: 130,
      render: (row) => <span className="text-xs text-secondary">{orDash(row.replyTo)}</span>,
    },
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd webapp && npx vitest run src/pages/Firewall.test.tsx`
Expected: PASS (new test + existing page suite).

- [ ] **Step 5: Type-check**

Run: `cd webapp && npm run build`
Expected: tsc + vite build clean.

- [ ] **Step 6: Commit gate** — no commit (user authorization required).

---

### Task 4: Contract doc + full verification battery

**Files:**
- Modify: `docs/PLUGIN-DEVELOPMENT.md` (unified firewallRules shape paragraph, ~line 333)

**Interfaces:**
- Consumes: everything above.
- Produces: updated plugin-developer contract; verified gates.

- [ ] **Step 1: Update the contract doc** — in the Firewall page paragraph, extend the shape literal with `gateway?, replyTo?` (after `scope`) and add one sentence: per-rule policy routing fields — OPNsense emits them for filter rules from the raw `gateway`/`replyto` keys (`''` = unset); NAT rules and vendors without the concept omit them; RouterOS `routing-mark` mapping is a planned follow-up.

- [ ] **Step 2: Full gates**

```bash
cd plugins/opnsense && npm test && npm run build
cd ../../webapp && npx vitest run && npm run build
cd ../api && npm run build
cd .. && make test
```

Expected: all green; `make test` counts at or above the documented baseline (unm-dev-stack skill).

- [ ] **Step 3: End-to-end on the dev stack** — restart the opnsense plugin + API containers, wait one poll, then confirm a rule with a configured gateway shows its value through `GET /firewall-rules` (columns present, upsert refresh works — Review Focus #4). If the dev stack has no OPNsense device with a gateway-configured rule, verify via a rule with an empty gateway (column present, '—') and note the gap.

- [ ] **Step 4: Live wire-format pin against the user's appliance** — one read-only check that a rule with a gateway/gateway-group selected returns the expected string shape (name vs special value) from `search_rule`; adjust the Task 1 mapper only if the wire shape differs from a plain string. If unreachable before merge, the defensive `''` fallback keeps the display safe — record the result (or deferral) in the completion report.

- [ ] **Step 5: Report** — summarize changed files, gate results, dev-DB column state, prod-drizzle-push note (deploy step), wire-format verification outcome. Commit only after explicit user authorization (explicit paths; push is a separate authorization).