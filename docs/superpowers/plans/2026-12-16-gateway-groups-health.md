# Gateway Groups Health & Verdicts Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Collect OPNsense gateway groups (membership, tiers, live member health) and gateways (config + status) as inventory metrics, and enrich every firewall rule with a device-scoped `gatewayVerdict`/`replyToVerdict` so "rules with dead/missing gateway groups never match" is visible on the Firewall page.

**Architecture:** Two new opnsense-plugin inventory metrics (`gatewayGroups`, `gateways`) flow through the standard pipeline (plugin collector → telemetry ingest → typed tables → read endpoints). The verdict is a pure, device-scoped join computed at read time in `firewallEnrichment.ts` (same pattern as `sourceResolved`/`destResolved`) and surfaced as two new badge columns on the Firewall page plus a Gateway Groups section on the Routes page.

**Tech Stack:** TypeScript (plugin: jest; api: express + drizzle/pg, jest; webapp: react + vitest + @tanstack/react-query).

**Spec:** `docs/superpowers/specs/2026-12-16-gateway-groups-health-design.md`

## Global Constraints

- **No commits without explicit user authorization; commit and push are separate authorizations.** The user has batched commits for later — every "Commit" step below executes ONLY on explicit go-ahead, staged by explicit path (never `git add -A`).
- Work on `main` in the shared checkout at `/opt/data/UnifiedNetworkManager`. Another session may have in-flight edits (`webapp/src/components/DataTable.tsx` is off-limits); check `git status` before staging and never switch branches.
- OPNsense API facts: `searchAction` endpoints return `{rows: [...]}`; writes fail silently (read-only work here — no writes). The groups endpoint slug `/api/routing/groupsettings/search` is derived from `GroupSettingsController.php` + `searchAction` (same convention as `settings`/`filter`) — **pin against the live appliance before trusting** (Task 1, Step 1); parse defensively until then.
- New canonical metric pipeline (skill rule): plugin collector → telemetry ingest explicit mapping + upsert `set:` list → typed table → read route spreads rows. camelCase columns need quoted SQL identifiers (`excluded."replyTo"` style).
- Wire-format rule: new wire shapes pinned against the live appliance + a recording mock before trust — fixtures alone are not enough.
- Test gates after every task: plugin `npx jest` (targeted) + `npm run build`; api `npm run build` + `npx jest` (targeted); webapp `npx vitest run <file>` + `npm run build`. Full battery (`make test`) at Task 9.

## File Structure

**Create:**
- `plugins/opnsense/src/gatewayGroups.ts` — `GatewayGroupRow` type, response parser, `collectGatewayGroups`.
- `plugins/opnsense/src/gatewayGroups.test.ts` — parser tests (recorded shapes).
- `api/src/utils/gatewayVerdict.test.ts` — verdict join unit tests (pure function).

**Modify:**
- `plugins/opnsense/src/client/routes.ts` — add `searchGatewayGroups`.
- `plugins/opnsense/src/routes.ts` — add `GatewayRow` type + `collectGateways` (config rows + own status call).
- `plugins/opnsense/src/index.ts` — snapshot fields, best-effort collection, metric emission, descriptor registration.
- `plugins/opnsense/src/inventoryTypes.ts` — snapshot type fields.
- `api/src/db/schema.ts` — `gatewayGroups` + `gateways` tables.
- `api/src/workers/telemetry.ts` — ingest blocks for both metrics (present-vs-absent contract + stale sweeps).
- `api/src/routes/networks.ts` — `GET /gateway-groups`, `GET /gateways`; apply verdicts in `GET /firewall-rules`.
- `api/src/utils/firewallEnrichment.ts` — `GatewayVerdict` type, `buildGatewayVerdict` (pure), gateway-ref index loader.
- `webapp/src/api/client.ts` — row types + fetchers + verdict fields on `FirewallRuleRow`.
- `webapp/src/pages/Firewall.tsx` + `Firewall.test.tsx` — Gateway health / Reply-to health columns.
- `webapp/src/pages/Routes.tsx` (+ new `Routes.test.tsx`) — Gateway Groups section.
- `docs/PLUGIN-DEVELOPMENT.md` — contract shapes for the two new metrics.

---

### Task 1: Plugin — gateway-groups collector + parser

**Files:**
- Modify: `plugins/opnsense/src/client/routes.ts` (add one client call near `getGatewayStatus`, ~:92)
- Create: `plugins/opnsense/src/gatewayGroups.ts`, `plugins/opnsense/src/gatewayGroups.test.ts`

**Interfaces:**
- Consumes: `get(client, path, query)` pattern from `client/routes.ts`; `isObj` helper style from `routes.ts`.
- Produces (used by Tasks 3, 4):
  ```ts
  export interface GatewayGroupMember {
    name: string; tier: number; status: string; loss: number | null;
    delay: number | null; statusTranslated: string; label: string;
  }
  export interface GatewayGroupRow {
    name: string; trigger: string; poolopts: string; descr: string;
    tiers: GatewayGroupMember[][]; // tiers[0] = highest-priority tier
  }
  export function parseGatewayGroupsResponse(data: unknown): GatewayGroupRow[];
  export async function collectGatewayGroups(client: AxiosInstance): Promise<GatewayGroupRow[]>;
  ```

- [ ] **Step 1: Pin the wire (before trusting any shape)**

If a live OPNsense device is reachable (dev stack device or user-assisted):
`curl -u <key>:<secret> 'https://<host>/api/routing/groupsettings/search'` — record the
actual slug (expect `groupsettings`) and response JSON into
`docs/superpowers/specs/` notes or the task log. If no appliance is reachable, note
"deferred to deploy" and proceed — the parser below is defensive by construction and
Task 9 re-verifies. Do NOT fabricate a live result.

- [ ] **Step 2: Write the failing tests** (`gatewayGroups.test.ts`)

Recorded shapes (from `GroupSettingsController::searchAction` source):

```ts
const TIERS_RESPONSE = { rows: [
  { name: 'V6_GROUP', uuid: 'u1', trigger: 'down', poolopts: '', descr: '',
    gateways: [
      [ { name: 'GW_A', address: '2001:db8::1', status: 'online', loss: '0.0',
          delay: '9.2 ms', stddev: 0.1, monitor: 'GW_A', status_translated: 'Online', label: 'success' } ],
      [ { name: 'GW_B', address: '', status: '', loss: '', delay: '', stddev: 0,
          monitor: '', status_translated: '', label: 'default' } ],
    ] },
] };
```

Tests (name → assertion):
- `parses tiers with member health` — `parseGatewayGroupsResponse(TIERS_RESPONSE)` → one row; `tiers[0][0]` = `{name:'GW_A', tier:0, status:'online', loss:0, delay:9.2, statusTranslated:'Online', label:'success'}`; `tiers[1][0].name === 'GW_B'`, `tier:1`, loss/delay null.
- `maps the appliance Disabled-or-inactive member` — member `{name:'GW_C', label:'danger', status_translated:'Disabled or inactive'}` → `statusTranslated:'Disabled or inactive'`, `label:'danger'`, loss/delay null.
- `falls back to item fields when gateways tiers are absent` — row with `item:'GW_A', item2:'GW_B'` and NO `gateways` key → `tiers[0]` = [GW_A(tier 0)], `tiers[1]` = [GW_B(tier 1)] (field order `item, item2, item3, item4, item5`; empty/missing slots skipped).
- `skips non-object rows and empty names` — `rows:[null, {name:''}, {name:'G'}]` → one row.
- `returns [] for malformed input` — `null`, `'x'`, `{}` → `[]`.
- delay parsing: `'9.2 ms'` → `9.2`; `''`/garbage → `null` (same normalization as `routes.ts` enrichment).

- [ ] **Step 3: Run tests to verify they fail**

Run: `cd plugins/opnsense && npx jest src/gatewayGroups.test.ts`
Expected: FAIL — module `./gatewayGroups` not found.

- [ ] **Step 4: Implement `gatewayGroups.ts`**

`collectGatewayGroups` → `searchGatewayGroups(client)` (new client fn: `get(client, '/api/routing/groupsettings/search')` — pin result from Step 1 overrides the path if different), extract `rows` (`Array.isArray(d['rows']) ? d['rows'] : Array.isArray(d) ? d : []`), map via `parseGatewayGroupsResponse`. Parser: per row — `name` required (trimmed non-string → skip); `trigger`/`poolopts`/`descr` trimmed strings (`''` fallback); `tiers` from `row['gateways']` (array of arrays; each member normalized: name required, `status`/`statusTranslated` (from `status_translated`)/`label` trimmed strings `''` fallback, `loss`/`delay` number-or-null via the same regex normalization as `routes.ts` `'9.2 ms'` parsing); when `gateways` absent/non-array → build tiers from `item, item2, item3, item4, item5` in that order (each non-empty string = one member, tier = field index). Never throw on unexpected shapes — return what parsed.

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd plugins/opnsense && npx jest src/gatewayGroups.test.ts`
Expected: PASS (6 tests).

- [ ] **Step 6: Commit (only on explicit user authorization)**

```bash
git add plugins/opnsense/src/client/routes.ts plugins/opnsense/src/gatewayGroups.ts plugins/opnsense/src/gatewayGroups.test.ts
git commit -m "feat(opnsense): gateway-groups collector with tier/member health parser"
```

---

### Task 2: Plugin — gateways collector + status join

**Files:**
- Modify: `plugins/opnsense/src/routes.ts` (append; reuse `str`/`num`/`bool`/`isObj` helpers and the gateway-status parse already inside `enrichRoutesWithGatewayStatus`)
- Test: `plugins/opnsense/src/routes.test.ts` (append to existing file)

**Interfaces:**
- Produces (used by Tasks 3, 4):
  ```ts
  export interface GatewayRow {
    name: string; iface: string; gateway: string; ipProtocol: string; // 'v4'|'v6'|''
    disabled: boolean;
    extra: { status: string; loss: number | null; delay: number | null; statusTranslated: string };
  }
  export async function collectGateways(client: AxiosInstance): Promise<GatewayRow[]>;
  ```

- [ ] **Step 1: Write the failing tests** (append to `routes.test.ts`)

- `collectGateways joins config rows with live status` — mock client: `search_gateway` → `{rows:[{name:'GW_A', interface:'wan', gateway:'2001:db8::1', ipprotocol:'inet6', disabled:'0'}, {name:'GW_B', interface:'lan', gateway:'10.0.0.1', disabled:'1'}]}`; `getGatewayStatus` → `{items:[{name:'GW_A', status:'online', loss:'0.0', delay:'9.2 ms', status_translated:'Online'}]}` → result: GW_A `{ipProtocol:'v6', disabled:false, extra:{status:'online', delay:9.2, statusTranslated:'Online'}}`; GW_B `{ipProtocol:'v4', disabled:true, extra:{status:'', loss:null, delay:null, statusTranslated:''}}`.
- `infers ipProtocol from the address when the field is absent` — no `ipprotocol` key: `2001:db8::1` → `'v6'`, `10.0.0.1` → `'v4'`; garbage address → `''`.
- `normalizes ipprotocol field values` — `'inet'`→`'v4'`, `'inet6'`→`'v6'`, `'v4'`/`'v6'` passthrough; unknown value → fall through to address inference.
- `status fetch failure degrades to config-only rows` — status call rejects → rows still returned, `extra.status === ''`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd plugins/opnsense && npx jest src/routes.test.ts -t collectGateways`
Expected: FAIL — `collectGateways` not exported.

- [ ] **Step 3: Implement `collectGateways` in `routes.ts`**

Call `searchGateways(client)` (existing) + `getGatewayStatus(client)` (existing) — its own call, one per cycle (spec-corrected); build a `Map<name, {status, loss, delay, statusTranslated}>` from the status response using the SAME tolerant extraction as `enrichRoutesWithGatewayStatus` (items array / plain array / keyed / `gateways`-wrapped); map config rows: `name` (skip empty), `iface` ← `interface` key, `gateway` ← `gateway` key, `disabled` ← `bool(row,['disabled']) !== false && ... !== true` inverted properly (`disabled` true when key is truthy `'1'`/true — mirror the existing `bool()` helper semantics used by `deriveConnectedAndDefaultRoutes`), `ipProtocol` per normalization above, `extra` from the map (missing → empty strings/nulls). Never throw — on status failure return config-only rows (test 4).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd plugins/opnsense && npx jest src/routes.test.ts`
Expected: PASS (all, including new ones).

- [ ] **Step 5: Commit (only on explicit user authorization)**

```bash
git add plugins/opnsense/src/routes.ts plugins/opnsense/src/routes.test.ts
git commit -m "feat(opnsense): gateways collector joining config with live status"
```

---

### Task 3: Plugin — metric wiring (snapshot, emission, descriptors)

**Files:**
- Modify: `plugins/opnsense/src/inventoryTypes.ts` (:37-39 area), `plugins/opnsense/src/index.ts` (snap flow ~:756-777, emission ~:1846, descriptors ~:1105)
- Test: coverage via existing index tests if present; otherwise verification = build + type-check (collectors themselves are tested in Tasks 1-2).

**Interfaces:**
- Consumes: `collectGatewayGroups`, `GatewayGroupRow` (Task 1); `collectGateways`, `GatewayRow` (Task 2).
- Produces: metric keys `gatewayGroups` (rows `GatewayGroupRow[]`) and `gateways` (rows `GatewayRow[]`) on the `/monitoring` payload; snapshot fields `gatewayGroups: GatewayGroupRow[] | null` and `gatewayList: GatewayRow[] | null`.

- [ ] **Step 1: Snapshot type + collection**

`inventoryTypes.ts`: add `gatewayGroups: GatewayGroupRow[] | null;` and `gatewayList: GatewayRow[] | null;` (import types). `index.ts` snap flow, next to the existing `snap.firewallRules` try/catch (~:756) and the `snap.gateways` block (~:770): add best-effort `snap.gatewayGroups = await collectGatewayGroups(client);` and `snap.gatewayList = await collectGateways(client);` — each in its own try/catch, `null` on failure (same present-vs-absent contract comment style as `firewallRules`). Leave `snap.gateways` (raw config) untouched — it feeds `deriveConnectedAndDefaultRoutes`.

- [ ] **Step 2: Metric emission**

In the normalization flow where `metrics['firewallRules'] = fwRows;` is set (~:1846): emit the new keys under the SAME present-vs-absent contract as firewallRules — `if (snap.gatewayGroups !== null) metrics['gatewayGroups'] = snap.gatewayGroups;` and likewise `metrics['gateways']` from `snap.gatewayList` (null = omit the key entirely; never `?? []` — that would turn a collector failure into an authoritative empty snapshot and wipe stored rows). Follow the exact pattern of the neighboring firewallRules emission.

- [ ] **Step 3: Descriptors**

In `buildMetricDescriptors` next to the `routes`/`firewallRules` pushes (~:1105):
```ts
push({ key: 'gatewayGroups', label: 'Gateway Groups', type: 'string', visualization: 'table', group: 'Inventory', columns: ['name', 'trigger', 'poolopts'], intervalMs: INVENTORY_INTERVAL_MS });
push({ key: 'gateways', label: 'Gateways', type: 'string', visualization: 'table', group: 'Inventory', columns: ['name', 'iface', 'gateway', 'ipProtocol'], intervalMs: INVENTORY_INTERVAL_MS });
```
(Match the surrounding conditional-emission pattern exactly.)

- [ ] **Step 4: Build + targeted tests**

Run: `cd plugins/opnsense && npm run build && npx jest src/gatewayGroups.test.ts src/routes.test.ts`
Expected: tsc clean; tests PASS.

- [ ] **Step 5: Commit (only on explicit user authorization)**

```bash
git add plugins/opnsense/src/inventoryTypes.ts plugins/opnsense/src/index.ts
git commit -m "feat(opnsense): emit gatewayGroups + gateways inventory metrics"
```

---

### Task 4: API — tables + telemetry ingest

**Files:**
- Modify: `api/src/db/schema.ts` (after `firewallRules` ~:1630-1690), `api/src/workers/telemetry.ts` (after the firewallRules ingest block ~:1476)

**Interfaces:**
- Produces (used by Tasks 5, 6): `schema.gatewayGroups` and `schema.gateways` tables; columns exactly as below.

- [ ] **Step 1: Schema**

```ts
export const gatewayGroups = pgTable('gateway_groups', {
  deviceId: text('deviceId').notNull(),
  pluginId: text('pluginId').notNull(),
  name: text('name').notNull(),
  trigger: text('trigger').notNull().default('down'),
  poolopts: text('poolopts').notNull().default(''),
  descr: text('descr').notNull().default(''),
  tiers: jsonb('tiers').$type<unknown[][]>().notNull().default([]), // per tier: member objects
  collectedAt: timestamp('collectedAt', { withTimezone: true }).notNull(),
}, (t) => ({ pk: primaryKey({ columns: [t.deviceId, t.pluginId, t.name] }) }));

export const gateways = pgTable('gateways', {
  deviceId: text('deviceId').notNull(),
  pluginId: text('pluginId').notNull(),
  name: text('name').notNull(),
  iface: text('iface').notNull().default(''),
  gateway: text('gateway').notNull().default(''),   // address
  ipProtocol: text('ipProtocol').notNull().default(''), // v4 | v6 | ''
  disabled: boolean('disabled').notNull().default(false),
  extra: jsonb('extra').$type<{ status?: string; loss?: number | null; delay?: number | null; statusTranslated?: string }>().notNull().default({}),
  collectedAt: timestamp('collectedAt', { withTimezone: true }).notNull(),
}, (t) => ({ pk: primaryKey({ columns: [t.deviceId, t.pluginId, t.name] }) }));
```
(Match existing import/style in schema.ts; `jsonb`/`primaryKey` imports per current file conventions.)

- [ ] **Step 2: Ingest — `gatewayGroups`**

Copy the firewallRules ingest block's contract exactly (PRESENT-but-empty array = authoritative → wipe stale; ABSENT key → untouched + 24h sweep). Per row: `name` required non-empty (skip others); `trigger`/`poolopts`/`descr` trimmed strings (`''` fallback); `tiers` passed through as-is (already normalized by the plugin; defensive: non-array → `[]`). Upsert `onConflictDoUpdate` target `[deviceId, pluginId, name]`, set all columns + `collectedAt: sql\`excluded."collectedAt"\``. Stale sweep: existing names for the device not in the snapshot → delete (mirror the mailAliases/firewallRules sweep pattern).

- [ ] **Step 3: Ingest — `gateways`**

Same contract. Per row: `name` required; `iface`, `gateway` trimmed strings; `ipProtocol` trimmed (`''` fallback); `disabled` boolean (true only for `true`/`'1'`); `extra` object passthrough (non-object → `{}`). Upsert target `[deviceId, pluginId, name]`; stale sweep by name.

- [ ] **Step 4: Build + api test suite**

Run: `cd api && npm run build && npx jest`
Expected: tsc clean; all suites PASS (existing telemetry tests must stay green — new blocks must not disturb them).

- [ ] **Step 5: Commit (only on explicit user authorization)**

```bash
git add api/src/db/schema.ts api/src/workers/telemetry.ts
git commit -m "feat(api): gateway_groups + gateways tables and telemetry ingest"
```

---

### Task 5: API — read endpoints

**Files:**
- Modify: `api/src/routes/networks.ts` (near the `/routes` endpoint :1287)

**Interfaces:**
- Produces (used by Tasks 6, 8): `GET /gateway-groups` and `GET /gateways` — both `requireAuth, requirePermission('routes:read')`, optional `deviceId` + `siteId` query filters and pagination following the `/routes` endpoint's exact conventions; rows spread (`...r`) like other inventory endpoints; ordered by `deviceId, name`.

- [ ] **Step 1: Implement both endpoints**

Follow the `/routes` handler structure (filter building, `db.query.<table>.findMany`, response shape incl. any pagination helper used there). No enrichment in this task — raw rows.

- [ ] **Step 2: Build**

Run: `cd api && npm run build`
Expected: tsc clean.

- [ ] **Step 3: Commit (only on explicit user authorization)**

```bash
git add api/src/routes/networks.ts
git commit -m "feat(api): GET /gateway-groups and /gateways inventory endpoints"
```

---

### Task 6: API — verdict join (the diagnostic core)

**Files:**
- Modify: `api/src/utils/firewallEnrichment.ts`, `api/src/routes/networks.ts` (`GET /firewall-rules` handler :1369-1530)
- Create: `api/src/utils/gatewayVerdict.test.ts`

**Interfaces:**
- Consumes: `schema.gatewayGroups` / `schema.gateways` (Task 4).
- Produces (used by Tasks 7):
  ```ts
  export type GatewayVerdictState = 'ok' | 'degraded' | 'unavailable' | 'empty' | 'unresolved';
  export interface GatewayVerdict {
    state: GatewayVerdictState;
    kind: 'group' | 'gateway';
    note: string;
    members: Array<{ name: string; tier: number; status: string; loss: number | null;
                     delay: number | null; statusTranslated: string; label: string }>;
  }
  export function buildGatewayVerdict(
    ref: string,
    groups: Array<{ name: string; tiers: unknown[][] }>,
    gws: Array<{ name: string; extra: { status?: string; loss?: number | null; delay?: number | null; statusTranslated?: string } }>
  ): GatewayVerdict | null;
  ```
  (`null` when `ref.trim() === ''`. Member cap: 32 total per verdict; overflow → note suffix `+N more`.)

- [ ] **Step 1: Write the failing tests** (`gatewayVerdict.test.ts`)

- `empty ref yields null` — `buildGatewayVerdict('', ...)` → `null`; whitespace-only → `null`.
- `group with all-healthy online members is ok` — tiers `[[{name:'A',...online}]]` → `state:'ok', kind:'group'`, members[0] preserved.
- `group with one online and one disabled member is degraded` — note mentions the unhealthy member by name.
- `group with zero online members is unavailable`.
- `group with no members is empty`.
- `disabled-or-inactive member counts as unhealthy` — member `{statusTranslated:'Disabled or inactive', label:'danger'}` → not online (verdict `unavailable` when it's the only member).
- `plain gateway online is ok; offline is unavailable` — gateway match via `gws` list, `kind:'gateway'`, single-member array.
- `unknown name is unresolved` — matches neither list → `state:'unresolved', kind:'gateway'` (best-guess default), empty members, note says the name was not found.
- `device has no group/gateway data at all yields null, NOT unresolved` — both arrays empty → `null` (we don't know; never fabricate a ghost verdict). **This is the Review-Focus pin.**
- `member cap at 32 with +N more note` — 40 members → `members.length === 32`, note contains `+8 more`.
- `online determination` — member online iff normalized `statusTranslated`/`status` contains 'online' (case-insensitive) — same normalization as the plugin route enrichment ('Online' → online; 'Offline'/'Disabled or inactive'/'' → not).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/utils/gatewayVerdict.test.ts`
Expected: FAIL — module exports missing.

- [ ] **Step 3: Implement `buildGatewayVerdict` + index loader in `firewallEnrichment.ts`**

Pure function per the signature (member normalization + cap + note strings: `"1/2 members online; GW_B: Disabled or inactive"` style). Plus a cached loader `loadGatewayRefIndex(deviceIds: string[])` → `Map<deviceId, {groups: ..., gateways: ...}>` reading both tables (same TTL-cache pattern as the existing inventory index; entries only for devices that HAVE rows — a device with no rows gets no map entry, which the route treats as "no data" → verdict null).

- [ ] **Step 4: Wire into `GET /firewall-rules`**

After `loadDeviceViews`/`loadPluginNames` (~:1427): `const gatewayRefs = await loadGatewayRefIndex(deviceIdsOfRows)`; per row: `gatewayVerdict: buildGatewayVerdict(r.gateway, ...refsFor(r.deviceId))`, `replyToVerdict: buildGatewayVerdict(r.replyTo, ...)` — both included in the response rows (alongside `sourceResolved`/`destResolved`).

- [ ] **Step 5: Run tests + api suite**

Run: `cd api && npx jest src/utils/gatewayVerdict.test.ts && npx jest`
Expected: new tests PASS; full suite green.

- [ ] **Step 6: Commit (only on explicit user authorization)**

```bash
git add api/src/utils/firewallEnrichment.ts api/src/utils/gatewayVerdict.test.ts api/src/routes/networks.ts
git commit -m "feat(api): device-scoped gateway/reply-to verdicts on firewall rules"
```

---

### Task 7: Webapp — Firewall health columns (TDD)

**Files:**
- Modify: `webapp/src/api/client.ts` (`FirewallRuleRow` :1263 area), `webapp/src/pages/Firewall.tsx` (columns after Reply-to ~:765), `webapp/src/pages/Firewall.test.tsx`

**Interfaces:**
- Consumes: `gatewayVerdict`/`replyToVerdict` on rows (Task 6).
- Produces: `GatewayVerdict` + state union types in `client.ts`; badge rendering in both new columns.

- [ ] **Step 1: Write the failing test** (append to `Firewall.test.tsx`)

`renders Gateway health and Reply-to health columns with verdict states` — mock rows: one with `gatewayVerdict: {state:'ok', kind:'group', note:'1/1 members online', members:[...]}`, one with `replyToVerdict: {state:'unresolved', ...}`, one with both `null` → assert 'Gateway health'/'Reply-to health' headers; 'ok' badge + 'unresolved' badge rendered; null rows show '—'; tooltip (`title` attr) contains the note.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/pages/Firewall.test.tsx`
Expected: FAIL (columns missing).

- [ ] **Step 3: Implement types + columns**

`client.ts`: `GatewayVerdict` interface + `FirewallRuleRow.gatewayVerdict?: GatewayVerdict | null` / `replyToVerdict?: GatewayVerdict | null`. `Firewall.tsx`: two columns after Reply-to — header 'Gateway health'/'Reply-to health', cell renders a colored badge by state (ok=green, degraded=amber, unavailable=red, empty=red, unresolved=red/outline, null='—') with `title` = `note` + member lines (`name (tier N): statusTranslated`), styled with existing badge/chip conventions in the page (match the file's current styling idioms; do NOT touch `DataTable.tsx`).

- [ ] **Step 4: Run test + build**

Run: `cd webapp && npx vitest run src/pages/Firewall.test.tsx && npm run build`
Expected: PASS; build clean.

- [ ] **Step 5: Commit (only on explicit user authorization)**

```bash
git add webapp/src/api/client.ts webapp/src/pages/Firewall.tsx webapp/src/pages/Firewall.test.tsx
git commit -m "feat(webapp): gateway health + reply-to health columns on Firewall page"
```

---

### Task 8: Webapp — Routes page Gateway Groups section (TDD)

**Files:**
- Modify: `webapp/src/api/client.ts` (fetcher + `GatewayGroupRow` type), `webapp/src/pages/Routes.tsx`, Create: `webapp/src/pages/Routes.test.tsx`

**Interfaces:**
- Consumes: `GET /gateway-groups` (Task 5).
- Produces: `getGatewayGroups()` fetcher; groups section on the Routes page.

- [ ] **Step 1: Write the failing test** (new `Routes.test.tsx`)

`renders the Gateway Groups section with member health` — mock `getGatewayGroups` → one group `{name:'V6_GROUP', trigger:'down', poolopts:'', members tiers: [[{name:'GW_A', statusTranslated:'Online', ...}], [{name:'GW_B', statusTranslated:'Disabled or inactive', ...}]]}` → assert section header, group name, trigger, both member names with health indication; empty response → section renders an empty-state (not a crash).

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/pages/Routes.test.tsx`
Expected: FAIL.

- [ ] **Step 3: Implement**

`client.ts`: `GatewayGroupRow` type (name, trigger, poolopts, descr, tiers, deviceId, collectedAt) + `getGatewayGroups()` following existing fetcher conventions (same query hook pattern as routes, `refetchInterval: 30_000`). `Routes.tsx`: below the routes table, a heading + `DataTable` (or the page's existing list idiom — match the file) for groups: columns Name, Trigger, Pool options, Members (per tier: member names with health color/badge, tier separators), Device, Collected. Keep the page's current styling idioms; do NOT touch `DataTable.tsx`.

- [ ] **Step 4: Run test + full webapp suite + build**

Run: `cd webapp && npx vitest run src/pages/Routes.test.tsx src/pages/Firewall.test.tsx && npm run build`
Expected: PASS; build clean.

- [ ] **Step 5: Commit (only on explicit user authorization)**

```bash
git add webapp/src/api/client.ts webapp/src/pages/Routes.tsx webapp/src/pages/Routes.test.tsx
git commit -m "feat(webapp): Gateway Groups section on the Routes page"
```

---

### Task 9: Docs, wire re-verification, full battery

**Files:**
- Modify: `docs/PLUGIN-DEVELOPMENT.md` (firewallRules contract section neighborhood)

- [ ] **Step 1: Document the two metric contracts**

Add to the inventory-contract area: `gatewayGroups` row shape (`name, trigger, poolopts, descr, tiers[][]` — per-member `{name, tier, status, loss, delay, statusTranslated, label}`) and `gateways` row shape (`name, iface, gateway, ipProtocol, disabled, extra{status,loss,delay,statusTranslated}`), with the present-vs-absent emission rule and a one-liner that other vendors MAY emit them (canonical, optional) — the verdict join is vendor-neutral.

- [ ] **Step 2: Re-verify wire shapes (Task 1 Step 1 deferred items)**

If a live appliance became reachable: pin `/api/routing/groupsettings/search` slug + shape, the `search_gateway` row keys (`interface`, `gateway`, `ipprotocol`), and correct the parsers if reality differs. Record the outcome (pinned values or "still deferred to deploy"). Never fabricate.

- [ ] **Step 3: Full battery**

Run: `make test` (repo root)
Expected: plugin/api/webapp suites green; build baseline unchanged (31/32 documented baseline).

- [ ] **Step 4: Dev-stack deploy check (when authorized)**

Per the `unm-dev-stack` skill: commit (authorized) → push (separate authorization) → `git pull` on devvm → API boot schema-sync creates the tables automatically (no manual drizzle push) → verify: `GET /gateway-groups` + `/gateways` return rows for the opnsense device, `GET /firewall-rules` rows carry `gatewayVerdict`/`replyToVerdict`, Firewall page columns + Routes groups section render. Prod at deploy time.

- [ ] **Step 5: Commit docs (only on explicit user authorization)**

```bash
git add docs/PLUGIN-DEVELOPMENT.md
git commit -m "docs: gatewayGroups + gateways metric contracts"
```

---

## Review Focus (pinned to owning tasks)

1. **Dangling reference** (rule names a gateway/group that exists nowhere) → `unresolved` verdict — the core diagnostic; pinned in Task 6 (`unknown name is unresolved`).
2. **All members `Disabled or inactive`** → `unavailable` (appliance label, not a parse error); pinned in Task 6.
3. **Device reports firewall rules but no groups/gateways data** (version skew, collection failure) → verdict `null`, never a fabricated `unresolved`; pinned in Task 6 (`device has no group/gateway data at all yields null`).
4. **Stale group rows after a group is deleted on the device** → ingest sweep removes them so verdicts flip to `unresolved` instead of lingering `ok`; pinned in Task 4 (stale sweep steps) + Task 6 join.
5. **Legacy firmware without the `gateways` tiers key** → `item*` fallback tiers, never a crash or empty-group misread; pinned in Task 1 (`falls back to item fields`).
6. **Empty rule gateway/replyTo fields** (most rules) → `null` verdict, '—' column, zero join work; pinned in Task 6 + Task 7.