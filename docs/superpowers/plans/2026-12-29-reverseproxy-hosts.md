# Reverse-Proxy Hosts Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give UNM a vendor-agnostic way to view, create, edit, enable/disable and delete reverse-proxy host entries, enriched with app-resolution and DNS-consistency checks — Nginx Proxy Manager first, any future proxy vendor plugin-only.

**Architecture:** Canonical intent family `reverseproxy.host.{add,update,toggle,delete}` in the plugin SDK (superset contract, webapp never sniffs `pluginId`); the NPM plugin implements them by delegating to its existing vendor executors, emits a `reverseProxyHosts` inventory metric, and appends `unm.inventory.refresh` after writes; the API stores a `reverse_proxy_hosts` read model fed by telemetry ingest and serves one enriched route; the webapp gets one `ReverseProxy` page mirroring the Firewall page pattern.

**Tech Stack:** TypeScript monorepo (npm workspaces): `packages/plugin-sdk` (jest), `api` (Express + Drizzle/Postgres, jest), `webapp` (React + TanStack Query, vitest), `plugins/nginxproxymanager` (jest + ts-jest).

**Spec:** `docs/superpowers/specs/2026-12-29-reverseproxy-hosts-design.md` (user-approved 2026-12-29; builder-checked — 8 findings folded in; step-0 probe results recorded in its §0). The plan argues from the spec; read both.

**Worktree:** `/opt/data/UnifiedNetworkManager-wt/reverseproxy-hosts`, branch `feat/reverseproxy-hosts`, base `origin/main` @ `1233e327`. The main checkout `/opt/data/UnifiedNetworkManager` belongs to another session — never operate on it; all work happens in this worktree.

## Global Constraints

- Canonical intent ids only in the webapp — **never** sniff `pluginId` (spec §1; house layering rule, same as Firewall/DNS pages).
- `deviceCount: 1` on all four canonical actions (RouterOS firewall precedent; proxy-host writes are inherently single-device).
- Vendor extras ride the canonical action's catalog `inputSchema` — no runtime validator enforces subset-hood; the plugin's own schema declares extras (builder-check Q1).
- `vendorHostId` is TEXT end-to-end (NPM numeric ids stored as text — identity fidelity; spec §1).
- Idempotency: every write stays re-run safe; preserve existing executor semantics (already-exists / not-found handling per the mailcow precedent in `actions.test.ts`).
- NPM credentials remain device-scoped (ruling C1) — canonical actions never touch credential handling.
- Never `git add -A` — stage files explicitly by path (user rule).
- Commit steps in this plan are pre-authorized by plan approval; **push only on separate explicit instruction** (user rule: commit and push are separate authorizations).
- Test runners: `api`, `packages/plugin-sdk`, `plugins/*` = **jest** (`npx jest`); `webapp` = **vitest** (`npx vitest run`). Vitest inside `api/` fails with "describe is not defined" — the convention does not transfer. Every test command below is self-contained with its `cd` (task scripts run from the worktree root).
- Worker caps (8 GiB cgroup vs 32 cores — default parallelism OOM-kills suites): api `--maxWorkers=2`, webapp `--maxWorkers=1`.
- Capture rc on every gating command: `cmd > log 2>&1; rc=$?; echo RC=$rc` — never pipe test output through `tail` (exit-code masking).
- New API routes: mount **after** `express-openapi-validator` (`api/src/index.ts` ~:345) and ship the OpenAPI entry **in the same commit** (validator 404s undocumented public paths). Verify with `node validate-openapi.cjs` (repo-root script; in a fresh worktree run it with `NODE_PATH=<main-checkout>/node_modules`).
- New read surfaces get their own `*:read` permission (PERMISSIONS.md house rule, line 49); the admin role is granted every permission automatically (`api/src/auth/permissions.ts:205` convention) — no separate backfill list; PERMISSIONS.md row in the same commit.
- Fresh-worktree provisioning before any test run: build `packages/plugin-sdk` FIRST (`npm install --legacy-peer-deps --no-audit --no-fund && npm run build`), then `api`, `webapp`, plugins with `npm install --legacy-peer-deps` (never `npm ci` — `file:` dep lockfiles reject it); replace hardlinked `@unm/plugin-sdk` copies in api/webapp/plugin `node_modules` with relative symlinks per the `unm-local-dev` skill; check `git status` before every commit and restore install-dirtied lockfiles (`git checkout -- package-lock.json`).
- House OpenAPI response-schema style: keep row schemas loose where parsers vary (`{ type: string, nullable: true }` style).
- Prod has **zero** NPM device assignments — assigning the plugin to a device is a user-side rollout step (see Rollout), not a code task; step-0 item 4 (real `npm.proxyhost.list` capture) happens after assignment.

## Review Focus

The five input classes most likely to bite a user, each pinned by a test in the owning task:

1. **Stale or empty inventory reads as "no entries"** — 19/62 prod devices are not fully online; a device whose NPM poll failed must render as *stale* (old `collectedAt`), never as "this device has no proxy hosts". → Task 9 test `renders a stale note for old collectedAt`.
2. **Ambiguous upstream across devices** — docker bridge networks reuse RFC1918 ranges (172.17.0.x on many hosts); a `forwardHost` matching containers on **multiple** devices must resolve as `ambiguous` with candidates listed, never auto-badge/link one app. → Task 8 test `multi-device container-IP match resolves ambiguous`.
3. **Wildcard and apex FQDNs crash the DNS check** — NPM entries with `*.example.com` domains or apex (`@`) FQDNs must not crash `dnsCheck`; wildcards are informational (no fix offered), apex splits to `hostname='@'`. → Task 8 tests `wildcard domain is informational` + `apex FQDN splits to hostname @`.
4. **Public ingress behind dNat shows as "points-elsewhere"** — a DNS record pointing at a public IP that dNat-forwards to the proxy device is *correct*, not stale; `ok` comparison uses proxy **ingress** addresses (device IPs ∪ dNat public IPs mapping to the proxy device). → Task 8 test `dNat public destination counts as ok`.
5. **`create(enabled:false)` lands enabled** — NPM create may ignore `enabled` at create time (unverified, builder-check Q5); the canonical add must compose create→disable (both idempotent) so the host ends disabled and re-runs are safe. → Task 3 test `create with enabled false ends disabled and is re-run safe`.

---

## Before Task 1 — Provision & Baseline

- [ ] **Step 0.1: Provision the worktree** (per Global Constraints provisioning rule): SDK build → api → webapp → nginxproxymanager plugin installs; symlink `@unm/plugin-sdk` into api/webapp/plugin `node_modules`; verify `node -e "console.log(require.resolve('@unm/plugin-sdk',{paths:['api/src']}))"` prints a path inside the worktree's `packages/plugin-sdk/dist`.
- [ ] **Step 0.2: Record the green baseline.** Run, each with rc capture, and record suite/test counts + any pre-existing failures in the ledger:
  - `cd api && npx jest --maxWorkers=2 --passWithNoTests > /tmp/baseline-api.log 2>&1; rc=$?`
  - `bash -c "cd webapp && npx vitest run --maxWorkers=1 > /tmp/baseline-webapp.log 2>&1"; rc=$?`
  - `cd packages/plugin-sdk && npx jest --passWithNoTests > /tmp/baseline-sdk.log 2>&1; rc=$?`
  - `cd plugins/nginxproxymanager && npx jest > /tmp/baseline-npm.log 2>&1; rc=$?`
- [ ] **Step 0.3: Adjudicate the NPM plugin suite at base.** If `baseline-npm.log` shows a ts-jest load failure ("does not expose the JavaScript compiler API required by ts-jest", 0 tests collected) that is the pre-existing toolchain gap — do NOT fix it inside this plan; verify plugin changes with `npx tsc --noEmit` + a throwaway differential harness per `unm-local-dev`. If it runs green, jest is the gate for Tasks 3–5.

---

### Task 1: Step-0 fixtures + commit spec and plan

**Files:**
- Create: `plugins/nginxproxymanager/test-fixtures/proxyHosts.sample.json`
- Create (already present, untracked): `docs/superpowers/plans/2026-12-29-reverseproxy-hosts.md` (this file)
- Untracked companion: `docs/superpowers/specs/2026-12-29-reverseproxy-hosts-design.md` (commit alongside)

**Interfaces:**
- Consumes: measured prod shapes recorded in the spec §0 (`containers.extra` = `{ips: string[], ports: number[], exposedPorts: number[]}`; `deviceDnsRecords` rows = `{domain, hostname, type, destination, state}`; 222 containers / 213 with ips / 2 with published ports / 172 with exposedPorts).
- Produces: the fixture file Task 4's mapper tests load; the row shape it encodes is what Task 6's ingest tests mirror.

- [ ] **Step 1.1: Record remaining tallies or declare synthetic.** Run the spec §0 items 2–3 tallies that are still open (`applications` rows by status; `device_dns_records` per zone; `deviceIps` shape) via the prod MCP read tools or psql-on-KIRGUSBANDE (user runs it there). If a tally surface is unavailable, record that in the ledger and proceed with synthetic fixtures mirroring the measured shapes above — the shapes, not the counts, are what the tests need.
- [ ] **Step 1.2: Write `proxyHosts.sample.json`** — an array conforming to `NpmProxyHost` (`plugins/nginxproxymanager/src/client/npmClient.ts:59-84`: `id: number`, `domain_names: string[]`, `forward_scheme: 'http'|'https'`, `forward_host: string`, `forward_port: number`, `enabled?: boolean`, `certificate_id?: number`, `meta?: {nginx_online?, nginx_err?}`) with four entries: (a) plain http host id 1; (b) https host id 2 with `certificate_id: 7` and `meta.nginx_online: true`; (c) disabled host id 3 (`enabled: false`); (d) wildcard host id 4 (`domain_names: ["*.example.com"]`).
- [ ] **Step 1.3: Verify the fixture parses.** Run: `node -e "const a=JSON.parse(require('fs').readFileSync('plugins/nginxproxymanager/test-fixtures/proxyHosts.sample.json','utf8')); if(!Array.isArray(a)||a.length!==4) process.exit(1)"` Expected: exit 0, no output.
- [ ] **Step 1.4: Commit spec + plan + fixture.**

```bash
git add docs/superpowers/specs/2026-12-29-reverseproxy-hosts-design.md docs/superpowers/plans/2026-12-29-reverseproxy-hosts.md plugins/nginxproxymanager/test-fixtures/proxyHosts.sample.json
git commit -m "docs(reverseproxy): design spec, implementation plan, step-0 list fixture"
```

---

### Task 2: SDK canonical intent family

**Files:**
- Modify: `packages/plugin-sdk/src/intents.ts` (append after the `FIREWALL_RULE_*` / `DNSZONE_RECORD_*` block; registration arrays near the bottom)
- Modify: `packages/plugin-sdk/src/index.ts` (barrel: extend the named-export list with the eight new names — additive only; `c9d628b1` precedent)
- Test: `packages/plugin-sdk/src/reverseproxyIntents.test.ts` (create; mirror `firewallIntents.test.ts`)
- Modify: `docs/INTENTS.md` (human reference — must stay in sync)

**Interfaces:**
- Consumes: `InputSchema` = `Record<string, InputSchemaProperty>` (`packages/plugin-sdk/src/types.ts:417-444`); `InputSchemaProperty` supports `type: 'string'|'number'|'boolean'|'array'|'object'`, `required`, `minLength/maxLength`, `min/max`, `enum`, `items` (array precedent: `vlanPorts` at `intents.ts:356`).
- Produces (exact names — Tasks 3, 5, 9, 10, 11 import these):
  - `INTENT_REVERSEPROXY_HOST_ADD = 'reverseproxy.host.add'`
  - `INTENT_REVERSEPROXY_HOST_UPDATE = 'reverseproxy.host.update'`
  - `INTENT_REVERSEPROXY_HOST_TOGGLE = 'reverseproxy.host.toggle'`
  - `INTENT_REVERSEPROXY_HOST_DELETE = 'reverseproxy.host.delete'`
  - `REVERSEPROXY_HOST_ADD_SCHEMA`, `REVERSEPROXY_HOST_UPDATE_SCHEMA`, `REVERSEPROXY_HOST_TOGGLE_SCHEMA`, `REVERSEPROXY_HOST_DELETE_SCHEMA: InputSchema`
  - All four ids registered in `CANONICAL_INTENTS` + `CANONICAL_INTENT_SCHEMAS`; `isCanonicalIntent()` returns true for each.

Schemas (exact fields — the superset contract; vendor plugins implement compatible subsets and add extras in their own catalog):

```ts
export const REVERSEPROXY_HOST_ADD_SCHEMA: InputSchema = {
  domains:       { type: 'array',   required: true,  items: { type: 'string', minLength: 1, maxLength: 255 },
                   description: 'Domains/FQDNs the proxy entry answers for (at least one).' },
  forwardScheme: { type: 'string',  required: true,  enum: ['http', 'https'] },
  forwardHost:   { type: 'string',  required: true,  minLength: 1, maxLength: 255 },
  forwardPort:   { type: 'number',  required: true,  min: 1, max: 65535 },
  enabled:       { type: 'boolean', required: false, default: true,
                   description: 'Optional at create. Vendors that cannot disable at create time compose create→disable (idempotent).' },
};
// UPDATE: vendorHostId (string, required, maxLength 64) + every ADD field optional.
// TOGGLE: vendorHostId (string, required, maxLength 64) + enabled (boolean, required).
// DELETE: vendorHostId (string, required, maxLength 64) only.
```

- [ ] **Step 2.1: Write the failing test** `reverseproxyIntents.test.ts` (mirror `firewallIntents.test.ts` structure):

```ts
// pins: four ids registered; schemas present; shapes per the superset contract
expect(CANONICAL_INTENTS).toEqual(expect.arrayContaining([
  'reverseproxy.host.add', 'reverseproxy.host.update', 'reverseproxy.host.toggle', 'reverseproxy.host.delete']));
expect(isCanonicalIntent('reverseproxy.host.toggle')).toBe(true);
expect(CANONICAL_INTENT_SCHEMAS['reverseproxy.host.add']).toBeDefined(); // etc. for all four
// ADD: domains/forwardScheme/forwardHost/forwardPort required; enabled optional with default true; NO vendorHostId
// UPDATE: vendorHostId required; domains/forwardScheme/forwardHost/forwardPort/enabled all optional
// TOGGLE: vendorHostId + enabled required; nothing else
// DELETE: vendorHostId only (required, maxLength 64)
```

- [ ] **Step 2.2: Run test to verify it fails.** Run: `cd packages/plugin-sdk && npx jest reverseproxyIntents > /tmp/t2.log 2>&1; rc=$?; echo RC=$rc` Expected: FAIL — exports undefined / ids not registered.
- [ ] **Step 2.3: Implement** the four constants + four schemas in `intents.ts` exactly as above; append ids to `CANONICAL_INTENTS` and entries to `CANONICAL_INTENT_SCHEMAS` (follow the `FIREWALL_RULE_*` placement and comment style). Also extend the barrel named-export list in `packages/plugin-sdk/src/index.ts` with the eight new names (additive only) and rebuild dist (`npm run build`): Tasks 3+ import from `'@unm/plugin-sdk'` (resolves to `main: dist/index.js`), so omitting this hits TS2305 at the first consumer — precedent: `c9d628b1` fixed exactly this gap for the llm family after the fact.
- [ ] **Step 2.4: Run test to verify it passes.** Same command. Expected: PASS. Then full sdk suite: `cd packages/plugin-sdk && npx jest --passWithNoTests > /tmp/t2full.log 2>&1; rc=$?` Expected: PASS, counts = baseline + new tests only.
- [ ] **Step 2.5: Sync `docs/INTENTS.md`** — add a "Reverse Proxy Hosts" section: four ids, direction (write), permissions (`npm:write` for add/update/toggle; `npm:reverseproxy.host.delete` for delete — plugin-prefixed per house pattern), the `vendorHostId` TEXT note, and the matrix row.
- [ ] **Step 2.6: Commit.**

```bash
git add packages/plugin-sdk/src/intents.ts packages/plugin-sdk/src/reverseproxyIntents.test.ts docs/INTENTS.md
git commit -m "feat(sdk): canonical reverseproxy.host.* intent family + schemas"
```

---

### Task 3: NPM canonical actions (delegate to existing executors)

**Files:**
- Modify: `plugins/nginxproxymanager/src/actions.ts` (extract shared executors; add four canonical descriptors)
- Test: `plugins/nginxproxymanager/src/actions.test.ts` (extend; fake-`NpmClient` + `host()` helper pattern already in the file)
- Test: `plugins/nginxproxymanager/src/index.test.ts` (extend the `/discover` catalog pin with the four canonical `reverseproxy.host.*` ids)

> Note (fix round 1, ledger R8): the catalog-growth `/discover` pin update is part of Task 3 (C1 plan-gap; precedent: Task 2's barrel Files patch 572b768b).

**Interfaces:**
- Consumes: Task 2 constants (`INTENT_REVERSEPROXY_HOST_*`, `REVERSEPROXY_HOST_*_SCHEMA`); existing vendor descriptors `npm.proxyhost.{list,enable,disable,create,update,delete}` and their executors; `domainList()` normalizer (`actions.ts:58`); the `bool()` passthrough helper; `NPM_REGISTRY = createRegistry<NpmActionContext>(...)` pattern.
- Produces (Tasks 5, 9, 10 rely on these): `NPM_REGISTRY` entries with ids `reverseproxy.host.{add,update,toggle,delete}`; `riskLevel`: add/update/toggle = `write`, delete = `dangerous`; `requiredPermission`: `npm:write` ×3, `npm:reverseproxy.host.delete` for delete; `deviceCount: 1` all four; catalog `inputSchema` = canonical core fields **plus** the 11 extras passthrough (`certificateId`, `accessListId`, `sslForced`, `cachingEnabled`, `blockExploits`, `allowWebsocketUpgrade`, `http2Support`, `hstsEnabled`, `hstsSubdomains`, `trustForwardedProto`, `advancedConfig` — reuse the create-schema extras block, camelCase→wire mapping unchanged).

Design decisions (pinned):
- **Single implementation, two ids:** extract each vendor descriptor's `execute` body into a named function `(ctx, input, hostId: string)`; vendor and canonical descriptors both delegate. Canonical executors coerce `Number(vendorHostId)` → `hostId` (existing hostId string-coercion precedent) and map `{domains}` → `{domainNames}` before the shared executor (vendor input field is `domainNames`, `actions.ts:202`).
- **`enabled:false` at create (Review Focus 5):** after a canonical create with `input.enabled === false`, re-read the host; if still enabled, run the disable path (idempotent — already-disabled yields `applied:false, verified:true`). Covers NPM ignoring `enabled` at create time; re-run safe either way. The real-NPM behavior is settled by the step-0 probe after device assignment; the read-back covers both outcomes.
- Aliases unchanged — vendor descriptors keep their exact ids, permissions, risk levels, behavior.

- [ ] **Step 3.1: Write the failing tests** in `actions.test.ts` (fake `NpmClient`, `host()` helper):

```ts
// (a) registry pins: the four canonical ids exist with riskLevel write/write/write/dangerous,
//     requiredPermission 'npm:write'×3 + 'npm:reverseproxy.host.delete', deviceCount 1 each
// (b) canonical add maps domains→domain_names on the wire and passes extras
//     (certificateId → certificate_id) through
// (c) canonical toggle delegates to the enable/disable executors (assert client call counts)
// (d) canonical delete is dangerous + permission 'npm:reverseproxy.host.delete'
// (e) Review Focus 5: create with enabled:false on a client whose create ignores `enabled`
//     → host ends disabled; second run is a safe no-op (applied:false, verified:true)
// (f) vendorHostId coercion: '42' reaches the wire as 42
```

- [ ] **Step 3.2: Run test to verify it fails.** Run: `cd plugins/nginxproxymanager && npx jest actions > /tmp/t3.log 2>&1; rc=$?; echo RC=$rc` Expected: FAIL on the new pins (ids absent). If the suite fails to *load* per Step 0.3 adjudication, verify with `npx tsc --noEmit` + differential harness instead and record it.
- [ ] **Step 3.3: Implement** — extract the shared executor functions, add the four canonical descriptors (catalog schema = `REVERSEPROXY_HOST_*_SCHEMA` merged with the extras block), wire the `enabled:false` composition.
- [ ] **Step 3.4: Run test to verify it passes.** Same command. Expected: PASS — new pins green AND all pre-existing vendor-alias tests still green (no behavior change to aliases). Then `cd plugins/nginxproxymanager && npx tsc --noEmit > /tmp/t3tsc.log 2>&1; rc=$?`.
- [ ] **Step 3.5: Commit.**

```bash
git add plugins/nginxproxymanager/src/actions.ts plugins/nginxproxymanager/src/actions.test.ts
git commit -m "feat(nginxproxymanager): canonical reverseproxy.host.* actions delegating to NPM executors"
```

---

### Task 4: NPM `reverseProxyHosts` metric emission

**Files:**
- Create: `plugins/nginxproxymanager/src/proxyHosts.ts` (mapper + row type)
- Test: `plugins/nginxproxymanager/src/proxyHosts.test.ts`
- Modify: `plugins/nginxproxymanager/src/index.ts` (~:239, alongside the existing `npm.proxyHostCount` metric — the hosts list is already fetched every poll at ~:236, and the cert list is already fetched for `mapNpmCertificates`)

**Interfaces:**
- Consumes: `NpmProxyHost` (`npmClient.ts:59-84`); Task 1 fixture `test-fixtures/proxyHosts.sample.json`; cert display name = `nice_name` (`certificates.ts:63` — the cert list index.ts already has).
- Produces (Task 6 ingest mirrors this row shape):

```ts
export interface ReverseProxyHostMetricRow {
  vendorHostId: string;          // String(host.id) — TEXT identity
  domains: string[];
  forwardScheme: string;
  forwardHost: string;
  forwardPort: number;
  enabled: boolean;
  certificateName: string;       // '' when no certificate_id or cert not in list
  meta: { nginx_online?: boolean } | null;
}
export function mapNpmProxyHosts(
  hosts: NpmProxyHost[],
  opts: { host: string; certsById?: Map<number, string> },
): ReverseProxyHostMetricRow[];
```

Mapper rules (pinned): skip rows without a finite numeric `id`; `domains = Array.isArray(h.domain_names) ? [...h.domain_names] : (h.domain_names ? [String(h.domain_names)] : [])`; `enabled = h.enabled !== false`; `certificateName = h.certificate_id != null ? (opts.certsById?.get(h.certificate_id) ?? '') : ''`; `meta = (typeof h.meta?.nginx_online === 'boolean') ? { nginx_online: h.meta.nginx_online } : null`; empty list → `[]`.

- [ ] **Step 4.1: Write the failing test** `proxyHosts.test.ts` — load the Task 1 fixture:

```ts
// fixture → 4 rows with exact field values (ids '1'..'4' as strings; wildcard domains preserved;
//           row 2 certificateName resolved via certsById new Map([[7, 'cert-7']]))
// malformed rows (no id / non-numeric id) are skipped; [] → []; missing certsById → certificateName ''
// enabled absent → true; enabled:false → false
```

- [ ] **Step 4.2: Run test to verify it fails.** Run: `cd plugins/nginxproxymanager && npx jest proxyHosts > /tmp/t4.log 2>&1; rc=$?; echo RC=$rc` Expected: FAIL (module absent).
- [ ] **Step 4.3: Implement** `proxyHosts.ts` per the rules above; wire into `index.ts`: build `certsById` from the cert list already fetched, then `metrics['reverseProxyHosts'] = mapNpmProxyHosts(hosts, { host: address, certsById })` next to `npm.proxyHostCount` — **no** `collectInventory` gate (rows are light and both lists are already fetched every poll).
- [ ] **Step 4.4: Run test to verify it passes.** Same command → PASS. Then `npx tsc --noEmit`.
- [ ] **Step 4.5: Commit.**

```bash
git add plugins/nginxproxymanager/src/proxyHosts.ts plugins/nginxproxymanager/src/proxyHosts.test.ts plugins/nginxproxymanager/src/index.ts
git commit -m "feat(nginxproxymanager): reverseProxyHosts inventory metric emission"
```

---

### Task 5: NPM plan refresh tail

**Files:**
- Modify: `plugins/nginxproxymanager/src/plan.ts`
- Test: `plugins/nginxproxymanager/src/plan.test.ts` (extend; create if absent)
- Test: `plugins/nginxproxymanager/src/index.test.ts` (update the stale `/plan` step-count pin — the tail adds `unm.*` steps per device)

> Note (R11 plan-gap): the Task 5 refresh tail updates the stale step-count pins in `plan.test.ts` (fan-out test) and `index.test.ts` (`/plan` route test) — filter out `unm.*` system steps and assert the write fan-out count, per controller ruling R11.

**Interfaces:**
- Consumes: SDK `appendSettleAndRefresh(plan, invalidateActions: string[], waitMs: number)` (`packages/plugin-sdk/src/planning.ts:127-148` — appends `SYSTEM_STEP_WAIT` + `SYSTEM_STEP_INVENTORY_REFRESH` per device that received a matching step); Task 3 canonical ids + existing vendor write ids; homeassistant precedent (`plugins/homeassistant/src/plan.ts` task 7.1).
- Produces: `WRITE_ACTION_IDS: string[]` export = `['reverseproxy.host.add', 'reverseproxy.host.update', 'reverseproxy.host.toggle', 'reverseproxy.host.delete', 'npm.proxyhost.create', 'npm.proxyhost.update', 'npm.proxyhost.enable', 'npm.proxyhost.disable', 'npm.proxyhost.delete']`; `buildPlan(...)` appends the tail.

Design (pinned): `appendSettleAndRefresh(plan, WRITE_ACTION_IDS, 0)` — `waitMs: 0` because NPM needs no settle/reboot; the refresh step alone fixes post-write freshness (15-min inventory window would otherwise make writes look like no-ops).

- [ ] **Step 5.1: Write the failing tests:**

```ts
// (a) a plan whose steps include reverseproxy.host.toggle ends with a
//     SYSTEM_STEP_INVENTORY_REFRESH step (bestEffort true, dependsOn the wait step) per device
// (b) npm.proxyhost.create (vendor alias) also triggers the tail
// (c) npm.proxyhost.list does NOT trigger it
// (d) multi-device plan → one wait+refresh pair per device, first-seen order
```

- [ ] **Step 5.2: Run test to verify it fails.** Run: `cd plugins/nginxproxymanager && npx jest plan > /tmp/t5.log 2>&1; rc=$?; echo RC=$rc` Expected: FAIL (no tail).
- [ ] **Step 5.3: Implement** — import `appendSettleAndRefresh`, export `WRITE_ACTION_IDS`, wrap the `buildPlan` return.
- [ ] **Step 5.4: Run test to verify it passes.** Same command → PASS; full plugin suite re-run → no regressions vs baseline; `npx tsc --noEmit`.
- [ ] **Step 5.5: Commit.**

```bash
git add plugins/nginxproxymanager/src/plan.ts plugins/nginxproxymanager/src/plan.test.ts
git commit -m "feat(nginxproxymanager): append inventory refresh after proxy-host writes"
```

---

### Task 6: API read-model table + telemetry ingest

**Files:**
- Modify: `api/src/db/schema.ts` (add `reverseProxyHosts` table near `firewallRules` ~:1674)
- Modify: `api/src/db.ts` (DDL bootstrap statement — mirror `CREATE TABLE IF NOT EXISTS firewall_rules` at `api/src/db.ts:1328`, same labeled-bootstrap style)
- Modify: `api/src/workers/telemetry.ts` (add `'reverseProxyHosts'` to the inventory-metric keys; ingest block after the `firewallRules` block ~:1722-1816)
- Test: `api/src/workers/telemetry.reverseProxyHosts.test.ts` (create; mirror `telemetry.dnsZones.test.ts` harness)

**Interfaces:**
- Consumes: Task 4 row shape (`vendorHostId` TEXT, `domains` string[], …); the `firewallRules` ingest pattern (dedupe map → `onConflictDoUpdate` → delete-on-absent).
- Produces (Tasks 7, 8 query this table):

```ts
// schema.ts — columns (house jsonb array precedent: `bands: jsonb('bands').$type<string[]>()` at schema.ts:3878)
reverseProxyHosts: {
  deviceId:        text('deviceId').notNull(),
  pluginId:        text('pluginId').notNull(),
  vendorHostId:    text('vendorHostId').notNull(),   // TEXT identity (Global Constraints)
  domains:         jsonb('domains').notNull().$type<string[]>(),
  forwardScheme:   text('forwardScheme').notNull().default('http'),
  forwardHost:     text('forwardHost').notNull().default(''),
  forwardPort:     integer('forwardPort').notNull().default(0),
  enabled:         boolean('enabled').notNull().default(true),
  certificateName: text('certificateName').notNull().default(''),
  meta:            jsonb('meta'),                     // nullable
  collectedAt:     timestamptz('collectedAt').notNull().defaultNow(),
  // PK: primary key (deviceId, pluginId, vendorHostId) named 'reverse_proxy_hosts_pkey'
  // index: idx_reverse_proxy_hosts_device on (deviceId)
}
```

Ingest rules (mirror `firewallRules`): read `metrics['reverseProxyHosts']`; skip rows without a string `vendorHostId`; dedupe by `vendorHostId` (last wins); upsert `onConflictDoUpdate` targeting `[deviceId, pluginId, vendorHostId]` setting all columns + `collectedAt = now()`; delete-on-absent — select existing `vendorHostId`s for the device+plugin and delete rows not seen in this poll.

- [ ] **Step 6.1: Write the failing test** `telemetry.reverseProxyHosts.test.ts`:

```ts
// (a) upsert inserts rows with all columns (domains as string[])
// (b) re-poll updates domains/enabled in place (no duplicate PK rows)
// (c) delete-on-absent removes hosts that vanished from the poll
// (d) malformed rows (missing vendorHostId) are skipped
// (e) collectedAt is refreshed on every upsert
```

- [ ] **Step 6.2: Run test to verify it fails.** Run: `cd api && npx jest src/workers/telemetry.reverseProxyHosts --maxWorkers=2 > /tmp/t6.log 2>&1; rc=$?; echo RC=$rc` Expected: FAIL (table/ingest absent).
- [ ] **Step 6.3: Implement** — schema.ts table + db.ts DDL (both, per house split: drizzle declares for queries, db.ts bootstrap creates at runtime) + telemetry.ts ingest per the rules above.
- [ ] **Step 6.4: Run test to verify it passes.** Same command → PASS. Full api sweep: `cd api && npx jest --maxWorkers=2 --passWithNoTests > /tmp/t6full.log 2>&1; rc=$?` — suite/test count delta vs Step 0.2 baseline must equal exactly the tests added.
- [ ] **Step 6.5: Commit.**

```bash
git add api/src/db/schema.ts api/src/db.ts api/src/workers/telemetry.ts api/src/workers/telemetry.reverseProxyHosts.test.ts
git commit -m "feat(api): reverse_proxy_hosts read model + telemetry ingest"
```

---

### Task 7: API route + permission + OpenAPI

**Files:**
- Create: `api/src/routes/reverseProxy.ts` (route; exports `ReverseProxyHostRow` base type)
- Test: `api/src/routes/reverseProxy.gate.test.ts` (source-text guard — `devices.execGate.test.ts` precedent; check `applications.test.ts` shape first and mirror whichever house pattern fits)
- Modify: `api/src/index.ts` (import + mount ~:345, after the validator)
- Modify: `api/src/auth/permissions.ts` (PERMISSIONS map: `'reverseproxy:read': 'View the Reverse Proxy page (reverse-proxy host entries across devices)'`)
- Modify: `docs/PERMISSIONS.md` (table row, same commit)
- Modify: `openapi/unified-network-manager.openapi.yaml` (`/reverse-proxy-hosts` path mirroring the `/firewall-rules` entry; loose row schema)

**Interfaces:**
- Consumes: Task 6 table; `allowedDeviceIds` scoping helper; the `/firewall-rules` route's device-metadata join (`api/src/routes/networks.ts:404` — `deviceViews` + `pluginNames` pattern).
- Produces (Tasks 8, 9 rely on these): `GET /reverse-proxy-hosts` — chain `requireAuth` → `requirePermission('reverseproxy:read')` → handler; query filters `deviceId`, `siteId` (v1; domain filtering is client-side — spec §3 says "device/site filters like /firewall-rules"); `allowedDeviceIds` scoping (empty → `[]`); response rows = table columns + `deviceName`, `managementAddress`, `siteName`, `pluginName`, `collectedAt`. Exported type `ReverseProxyHostRow` (the route's row shape, before enrichment).

- [ ] **Step 7.1: Write the failing gate test** (source-text guard):

```ts
// regex the router.get('/reverse-proxy-hosts', ...) declaration up to its handler; assert the
// chain contains requireAuth, requirePermission('reverseproxy:read'), and allowedDeviceIds
// scoping; assert forbidden gates (e.g. requireAdmin) do NOT appear. (devices.execGate.test.ts pattern)
```

- [ ] **Step 7.2: Run test to verify it fails.** Run: `cd api && npx jest src/routes/reverseProxy --maxWorkers=2 > /tmp/t7.log 2>&1; rc=$?; echo RC=$rc` Expected: FAIL (route absent).
- [ ] **Step 7.3: Implement** route + mount + permission entry + PERMISSIONS.md row + OpenAPI path (admin auto-granted per `permissions.ts:205` — no role-list edit).
- [ ] **Step 7.4: Verify.** Gate test → PASS; `cd api && npx tsc --noEmit`; OpenAPI parity: `NODE_PATH=<main-checkout>/node_modules node validate-openapi.cjs > /tmp/t7oa.log 2>&1; rc=$?` Expected: RC=0 (path-param parity included).
- [ ] **Step 7.5: Commit.**

```bash
git add api/src/routes/reverseProxy.ts api/src/routes/reverseProxy.gate.test.ts api/src/index.ts api/src/auth/permissions.ts docs/PERMISSIONS.md openapi/unified-network-manager.openapi.yaml
git commit -m "feat(api): GET /reverse-proxy-hosts + reverseproxy:read permission + OpenAPI entry"
```

---

### Task 8: Upstream resolution + dnsCheck enrichment

**Files:**
- Create: `api/src/routes/reverseProxyEnrich.ts` (pure functions — no DB access inside; ctx passed in)
- Test: `api/src/routes/reverseProxyEnrich.test.ts` (synthetic fixtures mirroring the measured prod shapes)
- Modify: `api/src/routes/reverseProxy.ts` (fetch ctx tables, attach enrichment per row)

**Interfaces:**
- Consumes: Task 6 table rows; `deviceIps`, `containers` (`extra.ips/ports/exposedPorts`), `applications`, `documentedHosts`, `deviceDnsZones`, `deviceDnsRecords`, `firewallRules` (dnat rows) tables; Task 7 `ReverseProxyHostRow`.
- Produces (Task 9 mirrors these in the webapp client):

```ts
export interface EnrichCtx {   // row types = the schema.ts `$infer` types of the respective tables
  devices: DeviceRow[]; deviceIps: DeviceIpRow[]; containers: ContainerRow[];
  applications: ApplicationRow[]; documentedHosts: DocumentedHostRow[];
  dnsZones: DnsZoneRow[]; dnsRecords: DnsRecordRow[]; firewallRules: FirewallRuleRow[];
}
export interface ResolvedUpstream {
  kind: 'application' | 'device' | 'documented-host' | 'ambiguous' | 'unknown';
  applicationId?: string; appName?: string; appStatus?: string;
  deviceName?: string;
  candidates?: { deviceName: string; appName?: string }[];   // ambiguous rung
  basis?: 'published-port' | 'container-ip' | 'device-ip' | 'documented-host';
}
export interface DnsCheckEntry {
  domain: string;                                   // the FQDN as proxied
  status: 'ok' | 'no-record' | 'points-elsewhere' | 'not-in-zones' | 'wildcard';
  hostname?: string;        // '@' at apex
  zoneDomain?: string;      // longest matching zone apex
  vendorRecordId?: string;  // for the update fix
  destination?: string;     // current record value
  suggestedType?: 'A' | 'AAAA';
  targetDeviceId?: string;  // zone-serving DNS device — NEVER the proxy device
  targetPluginId?: string;
}
export function resolveUpstream(row: ReverseProxyHostRow, ctx: EnrichCtx): ResolvedUpstream;
export function dnsCheckFor(row: ReverseProxyHostRow, ctx: EnrichCtx): DnsCheckEntry[];
```

Ladder (spec §3, post-probe): **published-port** (`forwardHost` ∈ proxy-device `deviceIps` ∧ `forwardPort` ∈ `containers.extra.ports[]`) → **container-ip** (`forwardHost` ∈ `extra.ips[]`, corroborated by `forwardPort` ∈ `extra.exposedPorts[]`; single-device → app join) → **ambiguous** (multi-device match → candidates listed, no auto-badge, falls through to device rung) → **device** (`forwardHost` ∈ `deviceIps` → device + candidate apps) → **documented-host** → **unknown**. App join: `containers(name)` ↔ `applications(sourceDeviceId, sourcePluginId, sourceLocator)` — verify the locator join in `api/src/applications/rows.ts` during implementation (the spec flags this).

dnsCheck rules (pinned): domain starting `*` → `wildcard` (informational, no fix fields); longest zone-apex suffix match against `dnsZones` (case-insensitive) — none → `not-in-zones`; `hostname` = FQDN minus `.`+zone, `'@'` when FQDN == apex; record match by `(domain, hostname, type ∈ {A, AAAA})` — none → `no-record`; `destination ∈` **ingress addresses** (proxy-device `deviceIps` ∪ `firewallRules` `ruleType='dnat'` sourceIps whose dest maps to the proxy device) → `ok`, else `points-elsewhere`; `suggestedType` = `'A'` when the proxy device has a v4 ingress address else `'AAAA'`; `target*` = the zone row's `deviceId`/`pluginId`.

- [ ] **Step 8.1: Write the failing tests** (one per rung + each Review Focus case):

```ts
// resolveUpstream: published-port match (basis 'published-port'); container-ip single-device
//   with exposedPorts corroboration; multi-device container-IP match → kind 'ambiguous' with
//   candidates (Review Focus 2); device fallback; documented-host; unknown.
// dnsCheckFor: wildcard domain informational (Review Focus 3); apex FQDN → hostname '@'
//   (Review Focus 3); no-record; points-elsewhere; dNat public destination → 'ok'
//   (Review Focus 4); not-in-zones; suggestedType A (v4 ingress) vs AAAA (v6 only).
```

- [ ] **Step 8.2: Run test to verify it fails.** Run: `cd api && npx jest src/routes/reverseProxyEnrich --maxWorkers=2 > /tmp/t8.log 2>&1; rc=$?; echo RC=$rc` Expected: FAIL (module absent).
- [ ] **Step 8.3: Implement** the pure functions per the pinned rules; wire into the route: load ctx tables (scoped to the result rows' devices), attach `resolvedUpstream` + `dnsCheck` per row.
- [ ] **Step 8.4: Run test to verify it passes.** Same command → PASS; full api sweep delta vs baseline.
- [ ] **Step 8.5: Commit.**

```bash
git add api/src/routes/reverseProxyEnrich.ts api/src/routes/reverseProxyEnrich.test.ts api/src/routes/reverseProxy.ts
git commit -m "feat(api): upstream resolution + dnsCheck enrichment for reverse-proxy hosts"
```

---

### Task 9: Webapp client + list page + nav

**Files:**
- Modify: `webapp/src/api/client.ts` (types + `api.reverseProxyHosts`)
- Create: `webapp/src/pages/ReverseProxy.tsx` + `webapp/src/pages/ReverseProxy.test.tsx`
- Modify: `webapp/src/App.tsx` (route — mirror the `/firewall` entry: `grep -n 'path="/firewall"' webapp/src/App.tsx`)
- Modify: `webapp/src/components/navItems.ts` (entry after Firewall ~:98)
- Modify: `webapp/src/components/Layout.tsx:16` (add `'/reverse-proxy'` to `PLAN_ACTION_PATHS`)

**Interfaces:**
- Consumes: Task 7/8 route response; `hasAction` from `usePluginActionCatalogs`; `usePlanTracking`/`useExecutionMode`/`createAndExecutePlan`/`READONLY_MESSAGE`; `DataTable`/`DeviceChip`/`PageTabs`/`TypeBadge` components; `can` from auth/permissions — all per the `Firewall.tsx` precedent.
- Produces:

```ts
export interface ReverseProxyHostRow {
  deviceId: string; pluginId: string; vendorHostId: string;
  domains: string[]; forwardScheme: string; forwardHost: string; forwardPort: number;
  enabled: boolean; certificateName: string; collectedAt: string;
  deviceName: string; managementAddress?: string; siteName?: string; pluginName?: string;
  resolvedUpstream?: ResolvedUpstream;   // mirrored from Task 8
  dnsCheck?: DnsCheckEntry[];            // mirrored from Task 8
}
api.reverseProxyHosts(params?: { deviceId?: string; siteId?: string }): Promise<ReverseProxyHostRow[]>
// → apiFetch<ReverseProxyHostRow[]>('/reverse-proxy-hosts' + query)  (client.ts firewallRules pattern)
```

Page (mirrors `Firewall.tsx`): `Layout` + `DataTable` columns — domains (chips), forward (`scheme://host:port`), enabled (`Power`/`PowerOff` toggle → `createAndExecutePlan` step `{deviceId, actionId: 'reverseproxy.host.toggle', input: {vendorHostId, enabled: !row.enabled}, intentActionId}`), upstream badge (`kind` → label; `application` → link when an `/applications` route exists — verify in App.tsx; else device chip), dns chip (`ok` green / `points-elsewhere` amber / `no-record` grey / `not-in-zones` info / `wildcard` muted), certificate name, `DeviceChip`, `collectedAt` staleness note (Review Focus 1: `collectedAt` older than 30 min ≈ 2× the 15-min inventory window → muted "stale" note), actions (edit → Task 10 dialog; delete → dangerous confirm → `reverseproxy.host.delete` step). Gating: `hasAction(pluginId, canonicalId)` hides toggle/edit/delete per plugin; readonly mode → `READONLY_MESSAGE`. Filter bar: device + site selects mirroring `Firewall.tsx`'s filter controls (the route already supports both params).

- [ ] **Step 9.1: Write the failing tests** (`// @vitest-environment jsdom` + `vi.mock('../api/client', ...)` — `DeviceDiagnosticsSection.test.tsx` pattern; assert exact values at the API boundary):

```tsx
// renders domains/forward/enabled/upstream/dns columns from mocked rows
// toggle button disabled when hasAction false for the row's pluginId
// delete gated behind the dangerous confirm
// Review Focus 1: row with collectedAt 2h old renders a stale note (never "no entries")
// Review Focus 2: resolvedUpstream.kind 'ambiguous' renders candidates, not an app link
// Review Focus 3: dnsCheck wildcard entry renders no fix affordance
```

- [ ] **Step 9.2: Run test to verify it fails.** Run: `bash -c "cd webapp && npx vitest run src/pages/ReverseProxy.test.tsx > /tmp/t9.log 2>&1"; rc=$?; echo RC=$rc` Expected: FAIL (page absent).
- [ ] **Step 9.3: Implement** client types + fetch, page, nav entry (`{ to: '/reverse-proxy', label: 'Reverse Proxy', icon: <lucide icon distinct from ShieldHalf/Stethoscope — check navItems.ts imports>, requiresPermission: 'reverseproxy:read' }`), App route, `PLAN_ACTION_PATHS` entry.
- [ ] **Step 9.4: Run test to verify it passes.** Same command → PASS. Full webapp sweep: `bash -c "cd webapp && npx vitest run --maxWorkers=1 > /tmp/t9full.log 2>&1"; rc=$?` — delta vs baseline; known load flakes (Diagnostics/Firewall/Plugins xterm timeouts) adjudicate by isolated re-run per `unm-local-dev`.
- [ ] **Step 9.5: Commit.**

```bash
git add webapp/src/api/client.ts webapp/src/pages/ReverseProxy.tsx webapp/src/pages/ReverseProxy.test.tsx webapp/src/App.tsx webapp/src/components/navItems.ts webapp/src/components/Layout.tsx
git commit -m "feat(webapp): Reverse Proxy page — list, toggle, delete, enrichment badges"
```

---

### Task 10: Create/edit dialog

**Files:**
- Create: `webapp/src/pages/ProxyHostFormDialog.tsx` + `webapp/src/pages/ProxyHostFormDialog.test.tsx`
- Modify: `webapp/src/pages/ReverseProxy.tsx` (create button + edit action open it)

**Interfaces:**
- Consumes: `SchemaForm` (`{schema, values, onChange, fieldErrors}`) + `validateSchema` from `webapp/src/components/SchemaForm.tsx`; canonical catalog entry from `usePluginActionCatalogs` (the plugin's persisted `reverseproxy.host.add`/`.update` schema **includes the 11 extras** — they render automatically, no webapp change per vendor); `api.dnsZones` (zone apexes for domain autocomplete); `api.containers` + `api.applications` (upstream picker — `client.ts:6191`/`:6198`); Task 9 `createAndExecutePlan` path.
- Produces: `ProxyHostFormDialog({ open, mode: 'create'|'edit', row?, devices, onClose })` — on submit builds `{deviceId, actionId: 'reverseproxy.host.add'|'reverseproxy.host.update', input, intentActionId}` and executes via the Task 9 plan path.

Design (pinned): **create** — `SchemaForm` over the canonical add schema (domains array field, forwardScheme/forwardHost/forwardPort, `enabled` switch default true, extras section); domain autocomplete suggests zone apexes from `api.dnsZones` + free text; upstream picker = searchable list of containers/applications (device chip + ips + ports) — selecting fills `forwardHost` from the container IP (`forwardPort` stays manual: published ports are ~1% filled in this fleet, per the probe); `validateSchema` client-side before submit. **edit** — prefill ALL current values from the row (the update input carries unchanged fields; `vendorHostId` pinned, not editable). Readonly mode → `READONLY_MESSAGE`, no submit.

- [ ] **Step 10.1: Write the failing tests:**

```tsx
// extras fields (certificateId, sslForced, …) render from the catalog schema without per-vendor code
// submit builds step {actionId: 'reverseproxy.host.add', input: {domains: [...], forwardHost, forwardPort, ...}}
// edit mode prefills every field from the row and pins vendorHostId (not editable)
// upstream picker selection fills forwardHost from the container IP
// readonly mode shows READONLY_MESSAGE and disables submit
```

- [ ] **Step 10.2: Run test to verify it fails.** Run: `bash -c "cd webapp && npx vitest run src/pages/ProxyHostFormDialog.test.tsx > /tmp/t10.log 2>&1"; rc=$?; echo RC=$rc` Expected: FAIL.
- [ ] **Step 10.3: Implement** + wire into `ReverseProxy.tsx`.
- [ ] **Step 10.4: Run test to verify it passes.** Same command → PASS; webapp sweep delta vs baseline.
- [ ] **Step 10.5: Commit.**

```bash
git add webapp/src/pages/ProxyHostFormDialog.tsx webapp/src/pages/ProxyHostFormDialog.test.tsx webapp/src/pages/ReverseProxy.tsx
git commit -m "feat(webapp): reverse-proxy host create/edit dialog (schema-driven extras)"
```

---

### Task 11: DNS fix dialog + orphan-records panel

**Files:**
- Create: `webapp/src/components/DnsFixDialog.tsx` + `webapp/src/components/DnsFixDialog.test.tsx`
- Modify: `webapp/src/pages/ReverseProxy.tsx` (dns chip click → fix dialog; `PageTabs` sub-view "Orphan DNS records")

**Interfaces:**
- Consumes: Task 8 `DnsCheckEntry` (`targetDeviceId`/`targetPluginId`/`zoneDomain`/`hostname`/`vendorRecordId`/`suggestedType`/`destination`); `DNSZONE_RECORD_ADD_SCHEMA` / `DNSZONE_RECORD_UPDATE_SCHEMA` (`packages/plugin-sdk/src/intents.ts:451-460` — update identity: `vendorRecordId` preferred, `oldDestination` disambiguates); `api.dnsZones` + `api.dnsZoneRecords(domain)` (`client.ts:6152`); Task 9 plan-execution path; `Dns.tsx` step-construction + confirm-view precedent.
- Produces: `DnsFixDialog({ entry, row, onClose })` — for `no-record` ("Create record") builds `{deviceId: entry.targetDeviceId, actionId: 'dnszone.record.add', input: {domain: entry.zoneDomain, hostname: entry.hostname, type: suggestedType (user-adjustable A/AAAA/CNAME), destination: proxy ingress address (default from the resolved device's addresses; manual override), ttl?}}`; for `points-elsewhere` with `vendorRecordId` ("Repoint record") builds `dnszone.record.update` with `{vendorRecordId, destination, oldDestination: entry.destination}`. **Target is always the zone-serving DNS device — never the proxy device.** Confirm view shows the exact record line (Dns.tsx pattern). Orphan panel: fetch zones + records per zone; list records whose FQDN (`hostname + '.' + zoneDomain`; `'@'` → apex) matches **no** proxy row's domains on this page — informational table (zone, hostname, type, destination, device chip).

- [ ] **Step 11.1: Write the failing tests:**

```tsx
// fix step targets the DNS-provider device (entry.targetDeviceId), NOT the proxy device
// confirm view renders the exact record line (domain/hostname/type/destination)
// repoint (update) carries vendorRecordId + oldDestination
// orphan panel excludes FQDNs matched by any proxy row's domains; wildcard rows yield no fix button
```

- [ ] **Step 11.2: Run test to verify it fails.** Run: `bash -c "cd webapp && npx vitest run src/components/DnsFixDialog.test.tsx > /tmp/t11.log 2>&1"; rc=$?; echo RC=$rc` Expected: FAIL.
- [ ] **Step 11.3: Implement** + wire into `ReverseProxy.tsx`.
- [ ] **Step 11.4: Run test to verify it passes.** Same command → PASS; webapp sweep delta vs baseline.
- [ ] **Step 11.5: Commit.**

```bash
git add webapp/src/components/DnsFixDialog.tsx webapp/src/components/DnsFixDialog.test.tsx webapp/src/pages/ReverseProxy.tsx
git commit -m "feat(webapp): DNS fix dialog + orphan-records panel for reverse-proxy hosts"
```

---

### Task 12: Final gate + docs + version bump

**Files:**
- Modify: `plugins/nginxproxymanager/src/pluginMeta.ts` (version `0.2.0` → `0.3.0` — verify the bump convention against `git log -- plugins/nginxproxymanager/src/pluginMeta.ts` first)
- Modify: `plugins/nginxproxymanager/docs/README.md` (capabilities section: four canonical ids + permissions, `reverseProxyHosts` metric, plan refresh tail)
- Verify: `docs/INTENTS.md` + `docs/PERMISSIONS.md` in sync with Tasks 2/7

- [ ] **Step 12.1: Full gates** (each rc-captured; idle machine only — full sweeps under contention produce rotating OOM failures):
  - `cd packages/plugin-sdk && npx jest --passWithNoTests > /tmp/g1.log 2>&1; rc=$?`
  - `cd api && npx jest --maxWorkers=2 --passWithNoTests > /tmp/g2.log 2>&1; rc=$?` — counts vs Step 0.2 baseline
  - `bash -c "cd webapp && npx vitest run --maxWorkers=1 > /tmp/g3.log 2>&1"; rc=$?` — flake rule applies
  - `cd plugins/nginxproxymanager && npx jest > /tmp/g4.log 2>&1; rc=$?` (or the Step 0.3 adjudicated harness)
  - `NODE_PATH=<main-checkout>/node_modules node validate-openapi.cjs > /tmp/g5.log 2>&1; rc=$?`
  - `npx tsc --noEmit` in every changed package
- [ ] **Step 12.2: Docs + version bump** per Files above.
- [ ] **Step 12.3: Commit.**

```bash
git add plugins/nginxproxymanager/src/pluginMeta.ts plugins/nginxproxymanager/docs/README.md
git commit -m "docs(nginxproxymanager): canonical actions docs + 0.3.0 bump"
```

---

## Rollout (non-code, user-side — after the branch merges)

1. Assign the `nginxproxymanager` plugin to a prod device and bind its credentials (prod currently has **zero** NPM assignments — spec §0).
2. Capture a real `npm.proxyhost.list` output (step-0 item 4) → compare against the Task 1 fixture; adjust mapper/ingest only if the real shape diverges.
3. Verify the page against real rows: toggle a host, confirm `collectedAt` refreshes via the plan tail (the `unm.inventory.refresh` mechanism, homeassistant precedent).
4. Exercise the DNS fix + orphan panel against a real netcup zone and a proxied domain.

## Left to the builder

- Nav icon choice for the entry (candidates: `ServerCog`, `Globe`, `Network`, `Waypoints` — check `navItems.ts` lucide imports for collisions).
- Verify the `applications/rows.ts` locator join for the container→app resolution (spec §3 flags it).
- Verify an `/applications` route exists in `App.tsx` for the upstream badge link target (else device chip only).
- `plan.test.ts` existence in the NPM plugin (create if absent — Task 5).
- Commit-message house style — check `git log` on `main`; the messages above are defaults, adjust if the house convention differs.
- NPM plugin suite toolchain state (Step 0.3 adjudication decides jest vs tsc+harness for Tasks 3–5).
