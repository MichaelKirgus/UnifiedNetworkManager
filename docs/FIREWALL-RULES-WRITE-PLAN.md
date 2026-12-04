# Firewall rule write-path + device groups (HA sync) — Implementation Plan

> **For Hermes:** this is the design + phased plan for the largest in-flight
> feature in this repo. Do **not** implement it from this document without a
> per-phase commit — every phase is independently shippable and testable.
> Phase 1 is the bulk of the work and is what the user asked for first.

**Goal:** let UNM edit, enable/disable, delete and create firewall rules on
any rule-capable vendor (OPNsense, RouterOS, OpenWrt, netcup-scp), with bulk
disable/delete/copy across devices, and give the whole fleet device groups so
identical (HA-configured) firewalls can be synced with a single plan —
independently of any vendor's built-in HA mechanism (OPNsense does **not**
auto-deploy rules onto its peer; that is exactly the gap this closes).

**Architecture (3 layers, in the order they are built):**

1. **Canonical intent layer** (`packages/plugin-sdk`) — one cross-vendor
   `firewall.rule.*` contract modeled exactly on the existing fleet-intents
   pattern (`network.create`, `dns.set`): same canonical action id everywhere,
   vendor-specific `inputSchema` as a compatible subset, fan-out via
   `POST /plans` with `devices[]` (one step per device) — the plan machinery is
   reused unchanged.
2. **Plugin layer** — OPNsense + RouterOS first (full CRUD already exists
   natively), OpenWrt next (add update/toggle, then register), netcup-scp last
   (its per-account policy model needs a design decision — see §8).
3. **Webapp + API layer** — a write path on the Firewall page (per-row
   edit/disable/delete, new-rule dialog, bulk disable/delete/copy), a
   `firewall:write` permission, a device-groups ground (schema → API → webapp),
   and the HA sync feature on top of it.

**Tech stack:** the existing UNM stack — TypeScript/Express API (Drizzle +
Postgres), React 18/TS webapp (TanStack Query, DataTable, ExecutionModeToggle),
per-vendor plugins under `plugins/` with canonical ids in
`packages/plugin-sdk/src/intents.ts`, vitest for unit tests.
**Scope constraint (YAGNI):** filter rules (`filter` kind) everywhere in
Phase 1. NAT kinds (`dnat`/`snat`/`one-to-one`/`npt`) follow the same pattern
in Phase 2 (they already exist per vendor and are already read — only their
write actions and the UI need wiring).

---

## 1. User decisions (locked)

1. **Vendors:** OPNsense + RouterOS first, then OpenWrt, then netcup-scp.
2. **Staging UX:** the existing global `ExecutionModeToggle` (Read-Only /
   Plan / Execute) — exactly like every other plan-driven page (DNS,
   Dhcp, Mail, …). There is **no** bespoke "staged" modal. A staged plugin
   (OPNsense) is executed as a **multi-step plan**: the mutate step(s) +
   an explicit `firewall.apply` step at the end, and the UI runs it in
   Execute mode. Plan mode = saved, unexecuted (including that apply step) —
   same semantics as DNS.
3. **netcup-scp:** becomes part of the normalized abstraction (user
   decision). See §8 for the design fork — its identity model (named
   per-account policy + interface apply) is genuinely different from
   per-device rules.
4. **Bulk actions on the Firewall page:** **bulk disable, bulk delete,
   bulk copy (to other device(s))** — the copy operation is the same engine
   that powers the HA group sync (a rule set cloned from a source device to
   its group members).
5. **Device groups:** generalize the ground — today UNM only knows devices.
   New `device_groups` ground object (devices are members, one group per
   device), intended for HA pairs and any symmetric fleet layout. HA sync
   must work **independently of the vendor's built-in HA** — UNM pushes,
   it never assumes the vendor pushes.

## 2. Verified current state (what exists today)

Read path — complete and normalized (do **not** re-build):

- `plugins/{opnsense,mikrotik-routeros,openwrt,netcup-scp}/src/actions/…`
  collect firewall rules → `/plugin/firewall-rules` (or state endpoint) →
  API upserts `firewall_rules` rows (`api/src/db/schema.ts`, PK =
  `(deviceId, pluginId, ruleType, vendorRuleId)`; `ruleType` normalized to
  lowercase `filter|dnat|snat|one-to-one|npt`; `action` → `allow|deny|other`;
  `extra` = vendor-specific JSON).
- Cross-device resolution in `api/src/utils/firewallEnrichment.ts`;
  `GET /firewall-rules` in `api/src/routes/networks.ts` (line ~1369),
  paged `GET /firewall-events`, `/firewall-sessions` — all read-only, gated
  by `firewall:read`.
- Webapp: `webapp/src/pages/Firewall.tsx` — Rules + Sessions tabs. No write
  affordance at all. `wedapp/src/api/client.ts` `firewallRules({ deviceId,
  siteId, ruleType })` (line ~4917), `firewallSessions()`. `DataTable` has
  the `isFetching` loading state (from the recent fix).
- Sessions tab: `firewallSessions()` — read only.

Write actions — exist per vendor but are reachable only via ad-hoc plan
invocations, never from the Firewall page:

| Vendor | Actions (verified ids) | Staging | Identity |
|---|---|---|---|
| OPNsense | `firewall.rule.add` / `.update` / `.toggle` / `.delete` (+ `.read`), `firewall.apply`, `firewall.alias.*`, `firewall.{kind}.*` for all 4 NAT kinds | **staged** — mutates the config, applies only via `firewall.apply` | `uuid` |
| RouterOS | `firewall.rule.add` / `.update` / `.toggle` / `.delete` (+ `.read`), `firewall.aliases.read` + `firewall.alias.add`/`.delete`, `firewall.sessions.read` | immediate (verified by re-read) | `.id` or unique comment (no name field) |
| OpenWrt | `firewall.rule.add` / `firewall.rule.delete`, `firewall.alias.add`, `firewall.reload`, plus reads | commit + `firewall restart` | uci `fw4:@rule[N]` |
| netcup-scp | `firewall.policy.create` / `.update` / `.delete` + `firewall.interface.apply` | immediate (task-wait) | policy **name** (account-scoped) |
| LANCOM-lcos | `firewall.rules.read` only | — | — |
| generic-ssh | drop-log enable/disable only | — | — |
| fbox / mailcow / syslog-collector | nothing firewall-write | — | — |

The plumbing for writes — also exists, unused for this feature:

- `webapp/src/executionMode.tsx` — `createAndExecutePlan(pluginId, actionId,
  steps, mode)` (multi-device, multi-step; `steps[] = {deviceId, input}`),
  `savedPlanIdOf`, `stepResultOf`.
- `webapp/src/components/ExecutionModeToggle.tsx` — global Read-Only / Plan /
  Execute toggle in the top bar; controls whether actions run or are saved.
- `webapp/src/components/BulkActionDialog.tsx` — the exact pattern for bulk
  ops: one plan, one step per item, `api.addPlanStepsBulk(plan.id, steps)`.
- Top bar in `webapp/src/components/Layout.tsx` — the plan/execute surface.
- `api/src/workers/planExecutor.ts` — strictly sequential executor; crash →
  fail (no auto-resume, deliberate, for staged-safety); multi-step plans
  supported.
- `api/src/routes/networks.ts` — `GET /firewall-rules` (read only).
- Permission: `api/src/auth/permissions.ts` — **`firewall:read` only**.

## 3. The design

### 3.1 Canonical intents (Phase 1 core)

Reuse the `docs/INTENTS.md` pattern exactly. New file:
`packages/plugin-sdk/src/firewallIntents.ts` (or extend `intents.ts` — keep
the single source of truth; new `INTENT_FIREWALL_RULE_*` constants +
`FIREWALL_RULE_*_SCHEMA` objects + one `CANONICAL_FIREWALL_INTENTS` export
in the same module so `CANONICAL_INTENTS` includes the new ids).

Canonical ids (namespaced `firewall.rule.*`, `deviceCount: 1` for per-device
steps — the same shape that `containers.image.set` uses, which is fan-out
via `CANONICAL_INTENTS`):

| Canonical id | Meaning | Identity input |
|---|---|---|
| `firewall.rule.add` | Create a rule (idempotent) | body fields (`enabled`, `description`, `protocol`, `sourceIp`, `destIp`, `sourcePort`, `destPort`, `action`, `ipVersion`, `scope`, `extra`); `name`/description doubles as the idempotency key |
| `firewall.rule.update` | Patch an existing rule | `vendorRuleId` (required) + patch fields |
| `firewall.rule.toggle` | Enable/disable an existing rule | `vendorRuleId` (required) + `enabled` |
| `firewall.rule.delete` | Delete an existing rule | `vendorRuleId` (required) |
| `firewall.apply` | Finalize staged changes (OPNsense; no-op on vendors whose writes are immediate) | none |

`firewall.rule.copy` is **not** a separate canonical action — it is a
plan fan-out: the source row is mapped to an `firewall.rule.add` input, and
`POST /plans` with `devices[] = [target…]` fans one step per target. Same
machinery as bulk disable/delete (`BulkActionDialog` pattern) and fleet
intents. One engine, three UI verbs.

**Field contract** (superset schema, same conventions as `network.create`):
- Names/descriptions unique per device, 1..64 chars, double as the
  idempotency key for `add` (vendor may additionally map to a stable
  vendor-local identity).
- Family-explicit CIDRs (`cidr` / `cidrV6`) for source/dest — **not** a
  bare `ip` field. Ports as strings (single or range).
- `action` normalized to `allow | deny | other` (NAT kinds map to
  `other` — matches the read model).
- Optional fields advertise capability: each plugin's catalog entry
  advertises only what it supports; the API validates per-plugin at plan
  time. OPNsense advertises `log`, `tag`, `quick`, `state` extras; RouterOS
  advertises `connectionState`, address-list support, `toAddresses/toPorts`.
- **Identity:** `vendorRuleId` is the stable per-vendor identity from the
  read model (OPNsense uuid / RouterOS .id-or-comment / uci key). Plugins
  map it onto their native id in `execute` — never reconstruct a rule
  identity client-side.

### 3.2 Webapp structure (Phase 1)

`webapp/src/pages/Firewall.tsx` grows, keeping the read-only default:

- **Row-level actions** (per device row, gated on `firewall:write` +
  `hasAction(row.pluginId, 'firewall.rule.*')`): Edit (opens rule dialog),
  Enable/Disable (click toggle), Delete (confirm dialog, danger). Buttons
  carry the plugin-appropriate action id (e.g. OPNsense's native id if it
  differs from the canonical id — no: **canonical ids only**, so the page
  is vendor-agnostic).
- **New rule** button — top of Rules tab — opens `RuleFormDialog`:
  SchemaForm driven by the canonical input schema (shared with the plan
  step), one dialog for add; update edits the same form from a row prefill.
- **Bulk bar** (appears when ≥1 row is selected — the DataTable already has
  selection; verify today's selection API in `DataTable.tsx`): Bulk
  enable/disable (checkbox-driven confirm), Bulk delete (danger confirm),
  Bulk copy to… (a target picker dialog — multi-select devices — then one
  plan, one `firewall.rule.add` step per target device, identical body per
  target, same input across all targets). Bulk copy is the UI entry point
  for HA sync.
- **Staging UX:** identical to DNS — the global top-bar toggle; the page
  calls `createAndExecutePlan` exactly like Mail/Dhcp. For staged vendors
  (OPNsense), the plan built is **mutate + `firewall.apply`** as two steps
  (`execute` = run both; `plan` mode = save both, unexecuted; `readonly` =
  nothing). The page shows a "staged, awaiting apply" state when the user
  leaves it in Plan mode.
- Sessions tab unchanged (read-only).

New components (proposed):
- `webapp/src/pages/RuleFormDialog.tsx` — add/edit form (SchemaForm).
- `webapp/src/pages/BulkRuleDialog.tsx` — bulk-disable / bulk-delete /
  bulk-copy (device picker).
- `webapp/src/pages/FilterRulesCell.tsx` — row action cell (edit/enable/
  disable/delete). Could also be folded into `Firewall.tsx`; prefer a
  small component for testability.

Per-row/bulk actions reuse the existing dialog machinery verbatim
(`ActionDialog`/`SchemaForm`/`DialogShell`) — no new primitives.

### 3.3 Permission

`firewall:write` — new entry in `api/src/auth/permissions.ts` (next to
`firewall:read`). Gates: POST /plans with `firewall.rule.*` steps (API-side
plan-creation permission check — see `api/src/routes/plans.ts`), and the
webapp write affordances. Keep `firewall:read` unchanged.

### 3.4 Device groups (Phase 3 ground)

Schema (additive, no destructive migration):

```ts
export const deviceGroups = pgTable('device_groups', {
  id: text('id').primaryKey(),               // nanoid, like devices.id
  name: text('name').notNull(),               // unique per UNM instance
  description: text('description'),
  siteId: text('siteId'),                    // optional site anchor (FK-lite)
  createdAt: text('createdAt').notNull(),
  updatedAt: text('updatedAt').notNull(),
});
// devices: new nullable column `groupId` (FK device_groups.id, on delete set null)
```

- One group per device (matches HA/symmetric-fleet semantics; HA means pairs
  or groups that are *logically* identical — never multi-membership).
- `GET/POST /v1/device-groups`, `PATCH`, `DELETE`, plus
  `GET /v1/devices?groupId=…` filter support and a `groupId` field on the
  device record. Device POST already accepts siteId — extend to groupId.
- Webapp: **Groups page** (list + create/rename/delete + membership picker
  + HA-sync status), a group badge/filter on the Devices page, and group
  targeting on the firewall bulk-copy dialog (target a whole group instead
  of a manual device list).
- **Sync is the identity model of the ground**, not of the firewall page:
  the sync engine works on the `firewallRules` table (and generalizes later)
  but the *membership* is ground truth.

### 3.5 HA sync semantics (Phase 4)

Two complementary mechanisms, both read-safe and plan-driven:

**a) Drift detection (read-only, ships first).** For a chosen group, compare
every member's current `firewall_rules` rows (joined via `firewallRulesView`)
against an elected source member:
- rows present in source, absent in target → "missing"
- rows present in both with a differing normalized field (action/enabled/
  protocol/scope/description) → "drift"
- rows present in target only → "extra" (do not delete without explicit
  confirmation — report only)
- Grouped report rendered on the group page + Firewall page banner. Zero
  writes, no plan needed.

**b) Push sync (mutative, opt-in).** From an elected source device to all
other members: for each target, for each source rule that is missing or
drifted, emit `firewall.rule.add` (idempotent) with the source rule's body
(mapped per-vendor). One plan, one step per (rule × target) — same engine as
bulk copy. Plan mode previews exactly what would go out; Execute runs it
(+ `firewall.apply` for staged vendors).

**Election of the source:** explicit user choice on the group ("this device
of the group is authoritative") — never an inferred/arbitrary one. HA-pairs
should be configured so the source is the device that owns the production
config; UNM never picks one silently.

**Built-in HA independence:** UNM's mechanism is deliberately independent of
OPNsense's own HA sync (which does not push rules onto peers and is
unreliable for symmetric pairs) and of any other vendor's HA. The group is
not a HA concept — it is a "coordinated set of devices" concept; built-in
HA (when it exists) is a bonus layer, not a prerequisite.

## 4. Phase plan

### Phase 0 — SDK contract + docs (M·E·S·T: 0.5–1 day)
- Add `firewall.rule.add/update/toggle/delete` + `firewall.apply` constants,
  `FIREWALL_RULE_ADD_SCHEMA` (superset: `name`, `description`, `enabled`,
  `action`, `protocol`, `cidr`, `cidrV6`, `sourcePort`, `destPort`,
  `scope`, `extra` object), `FIREWALL_RULE_UPDATE_SCHEMA`,
  `FIREWALL_RULE_TOGGLE_SCHEMA`, `FIREWALL_RULE_DELETE_SCHEMA`.
- Register ids in `CANONICAL_INTENTS` (`deviceCount: 1`, fan-out-enabled —
  same mechanism as `containers.image.set`).
- Update `docs/INTENTS.md` with a new §"Firewall rules" + the identity
  conventions (filter-rules scope this phase; NAT kinds documented as the
  same pattern for Phase 2).
- Unit test: ids registered, schemas validate, subsets documented.

### Phase 1 — OPNsense + RouterOS write path (the big one: ~1–2 weeks)
1. **OPNsense** `plugins/opnsense/src/actions/firewall.ts` + `plan.ts`:
   add canonical ids alongside the native ones (keep native `firewall.rule.*`
   ids as aliases — do not break existing plan references; plan executor
   passes through `/discover` so the page can call either). Staged semantics
   preserved: `firewall.rule.*` = staged mutate. `firewall.apply` already
   exists — the **plan is built as mutate + apply** in the webapp layer, not
   in the plugin. Unit tests: canonical add/update/toggle/delete map onto
   native `firewall.rule.*` with `uuid` identity; full apply flow.
2. **RouterOS** `plugins/mikrotik-routeros/src/actions/firewall.ts`:
   same canonical ids, delegate to the native actions (immediate semantics).
   Unit tests: identity mapping (.id / comment) retained.
3. **`firewall:write` permission** — `api/src/auth/permissions.ts` + plan
   creation gate in `api/src/routes/plans.ts` (same pattern as
   `firewall:read`'s list-gate). Webapp permission gate via `hasPermission`.
4. **Webapp Firewall page** (`Firewall.tsx` + new components):
   - Fine-grained: row cell (Edit / Enable·Disable / Delete) + new-rule
     dialog + bulk bar (bulk disable / bulk delete / bulk copy).
   - All through `createAndExecutePlan` (top-bar toggle, readonly/plan/execute).
   - Bulk copy = multi-device plan via `api.addPlanStepsBulk` — the same
     code path as the VirtualSwitch's BulkActionDialog.
   - Row identity from the read model (`vendorRuleId`) — never
     reconstructed.
   - Tests: renders write affordances iff `firewall:write` + `hasAction`;
     bulk disable builds 1 step per row on the same device; bulk copy
     builds 1 step per target device; new-rule dialog validates + submits;
     readonly mode disables everything (never leaks a plan).
5. **Lint/tsc/vitest pass** + a real smoke pass on devvm against the stub
   (mock plugin) — not against prod.

### Phase 2 — OpenWrt + netcup-scp (~3–5 days)
- **OpenWrt**: add `firewall.rule.update` + `firewall.rule.toggle` (uci
  editing: load → mutate → write → commit → `firewall restart`), register
  the canonical ids. Read-side identity = uci `@rule[N]`.
  - This is the phase where the canonical contract proves it is vendor-
    agnostic: the same fields, the same plan shape, the same webapp.
- **netcup-scp**: normalize into the contract (see §8 decision). Verified
  today it does **not** have a per-device rule model — its rules live in
  named per-account policies applied to interfaces. Two options:
  - **(A) Policy-as-rule** (recommended): the "rule" abstraction maps to
    the *interface-scoped policy* — `add` creates a policy + applies it to
    the interface, `toggle` = detach/reattach the interface to the policy
    (disable/enable at the interface level), `update` = edit the policy,
    `delete` = delete the policy (only when no interface uses it).
    `vendorRuleId` = `scp:<policyUuid>:<interfaceUuid>`. This fits the
    system-wide shape and the webapp without restructuring.
  - **(B) Out of scope:** keep netcup-scp out of the firewall write path;
    document explicitly why. (Recommended if the policy model proves to
    be too different — err on the side of a clean write path.)
- OpenWrt + netcup-scp get UI tests through the same components.

### Phase 3 — Device groups ground (~1 week)
1. Schema: `device_groups` + nullable `devices.groupId` + index;
   migration wired into the bootstrap runner.
2. API: CRUD + membership + `groupId` filter + "group HA status" helper
   (returns the elected source member + drift counts — see Phase 4).
3. Webapp: Groups page (list, create, rename, delete, membership picker),
   Devices page group badge/filter, `groupId` on the firewall bulk-copy
   target picker.
4. Cross-cutting hook: fleet-intent fan-out gains a `groupId` target
   (Network Rollout dialog) — extend, don't invent.

### Phase 4 — HA sync (~1 week)
1. Drift detection: `api/src/utils/groupDrift.ts` — source election +
   normalized comparison (`ruleType`, verdict, enabled, protocol, scope,
   description, src/dst as raw text) → group report.
2. Push sync: `webapp` group page + `Firewall.tsx` group banner —
   one-click "sync to source" builds the multi-step plan (mutate +
   apply per target for staged vendors). Same plan engine as bulk copy.
3. Tests: drift detection (pure function, property-based over normalized
   rows); push-sync plan build (pure); API CRUD; webapp page renders.

### Phase 5 — Rollout + docs
- Rollout: deploy webapp + api + OPNsense/RouterOS/OpenWrt/netcup-scp to
  dev stack; smoke-test the full loop on a dev HA pair; prod deploy only
  after user sign-off.
- Docs: `docs/FIREWALL-WRITE-PATH.md` (architecture + per-vendor mapping
  table + identity conventions) + extend `docs/INTENTS.md`; `README.md`
  and `docs/FLOWS.md` mention HA sync.

## 5. Files likely to change (Phase 1, for reference)

SDK & API:
- `packages/plugin-sdk/src/intents.ts` (+ unit tests)
- `api/src/auth/permissions.ts` (`firewall:write`)
- `api/src/routes/plans.ts` (permission gate for `firewall.rule.*` steps)
- `api/src/routes/networks.ts` (nothing needed — read path unchanged)

Plugins:
- `plugins/opnsense/src/actions/firewall.ts`, `plan.ts` (canonical ids +
  alias maps) + unit tests
- `plugins/mikrotik-routeros/src/actions/firewall.ts` (canonical ids) +
  unit tests
- `plugins/openwrt/src/actions/firewall.ts` (add update/toggle) + tests
- `plugins/netcup-scp/src/actions.ts`, `monitoring.ts` (Phase 2) + tests

Webapp:
- `webapp/src/pages/Firewall.tsx` (write affordances + bulk bar)
- `webapp/src/pages/RuleFormDialog.tsx` (new)
- `webapp/src/pages/BulkRuleDialog.tsx` (new)
- `webapp/src/pages/FilterRulesCell.tsx` (new)
- `webapp/src/executionMode.tsx` (no change — reuse)
- tests: `webapp/src/pages/Firewall.test.tsx` (new),
  `webapp/src/pages/RuleFormDialog.test.tsx` (new)

Phase 3+:
- `api/src/db/schema.ts` (`device_groups`, `devices.groupId`)
- `api/src/routes/deviceGroups.ts` (new)
- `api/src/utils/groupDrift.ts` (new)
- `webapp/src/pages/Groups.tsx` (new), Devices page updates, Firewall page
  group banner

## 6. Testing strategy

Per phase, TDD; each plugin keeps its existing native tests green throughout.

- **SDK:** canonical id registry, schema validation (valid/invalid cases
  per field: cidr family, action enum, port format, enabled boolean),
  `CANONICAL_INTENTS` membership, per-plugin subset advertisement.
- **Plugins:** identity mapping (uuid / .id / uci key), staged vs immediate
  plan shape, full add/update/toggle/delete cycles against a transcript
  (existing `client.test.ts` pattern).
- **API:** `firewall:write` gate (read-allowed/write-denied matrix),
  plan creation for `firewall.rule.*`, `/device-groups` CRUD + filter.
- **Webapp (vitest):** write affordances iff permission + `hasAction`;
  readonly/plan/execute behavior; bulk-disable plan build (1 step/row);
  bulk-copy plan build (1 step/target device); new-rule dialog validation;
  drift banner render (Phase 4).
- **Integration:** devvm dev stack, dev HA pair (or mock HA pair via stub
  plugins) — edit → staged apply → reload; bulk copy to sibling; group
  drift report on a deliberately out-of-sync pair; sync executes and
  converges.

## 7. Risks & tradeoffs

1. **Staging safety.** OPNsense staged writes + the executor's
   crash→fail semantics (no auto-resume) are the current best fit. A
   multi-step plan (mutate + apply) in Plan mode is never executed until
   the user chooses — the same contract as DNS, with the same risk: a
   plan left in Plan mode can sit unexecuted indefinitely. Mitigate with a
   visible "staged — awaiting apply" state and a 30-day stale-plan sweep.
2. **Identity drift on copy.** Copying a rule from an OPNsense box to a
   RouterOS box (or any sibling) creates an *add*, never an update — no
   direct identity transfer. This is correct behavior (idempotency by
   name), but the doc must state it clearly: copied rules get fresh
   vendor-local ids.
3. **Bulk delete is destructive.** Requires a per-row-level confirm
   (`window.confirm`-class, not a network-re-add), plus a danger styling.
   Keep `bulk delete` out of the default toolbar — it lives behind
   explicit selection.
4. **Group election is a judgment call.** Wrong source election → wrong
   propagation direction. Never infer it: require the user to pick.
   HA pairs should be configured with the source explicitly.
5. **Schema risk for netcup-scp.** Option A maps policies to rules —
   it is a real abstraction, not a 1:1 pretend. Mitigate by keeping
   the native actions (`firewall.policy.*`) as aliases so nothing breaks;
   the plan is built on the canonical id in the webapp.
6. **Destructive bulk-delete.** Keep confirmations per-row and per-bulk,
   never single-step.

## 8. Open questions / decisions needed

1. **netcup-scp** — Option A (policy-as-rule) or Option B (out of scope)?
   The user pre-decided "normalized" — this doc recommends A; confirm.
2. **NAT kinds** — same phase as filter or immediately after? Recommend
   filter-only in Phase 1 (YAGNI) with NAT in Phase 2 (they share the
   canonical field contract).
3. **Bulk copy identity** — do we want the copied rule to be marked
   (e.g. `description` suffix "(copied)") or to carry over the same
   description? Recommend carry-over, no suffix — vendors differ.
4. **Device groups** — one-group-per-device (recommended) or
   multi-membership? HA semantics argue one.
5. **Groups UI** — separate Groups page (recommended) or Devices-page
   sidebar section? Phase 3 recommends a separate page mirroring the
   existing network/device pages.
6. **HA source election** — manual picker per group (recommended) or
   auto-prefer the healthiest member? Manual.

---

## Appendix — key verified identifiers

| Topic | Location |
|---|---|
| Canonical intent registry | `packages/plugin-sdk/src/intents.ts` |
| Intent docs | `docs/INTENTS.md` |
| Rules schema | `api/src/db/schema.ts` (`firewallRules`) |
| Rules API route | `api/src/routes/networks.ts` (~line 1363) |
| Permission model | `api/src/auth/permissions.ts` |
| Webapp rules page | `webapp/src/pages/Firewall.tsx` |
| Webapp API client | `webapp/src/api/client.ts` (`firewallRules` ~line 4917) |
| Plan executor | `api/src/workers/planExecutor.ts` |
| Execution mode | `webapp/src/executionMode.tsx`, `ExecutionModeToggle.tsx` |
| Bulk-action pattern | `webapp/src/components/BulkActionDialog.tsx` |
| OPNsense firewall actions | `plugins/opnsense/src/actions/firewall.ts`, `plan.ts` |
| RouterOS firewall actions | `plugins/mikrotik-routeros/src/actions/firewall.ts` |
| OpenWrt firewall actions | `plugins/openwrt/src/actions/firewall.ts` |
| netcup-scp actions | `plugins/netcup-scp/src/actions.ts` |
| HA failover docs (precedent) | `docs/RADIUS-FAILOVER.md` |
