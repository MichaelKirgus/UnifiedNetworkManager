# Fine-Grained Plugin RBAC Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make plugin action/intent permissions a first-class, dynamic RBAC surface: namespaced + provenance-tracked grants, safe plugin removal, tolerant orphan handling, per-request live permission resolution that stays O(1)-cached as the plugin catalog grows, and a webapp that never offers an action the caller cannot execute.

**Architecture:** Extend the existing ruling-C8 catalog model (plugins declare `requiredPermission` ids in their action catalog; API core stays vendor-agnostic). Plugins opt into a namespaced declaration scheme (`permissionPrefix`) whose invariants the SDK enforces at startup — dangerous and destructive-id actions must declare per-action permissions, never a shared domain id (D1). Add a `permission_sources` provenance table so grants know their declaring plugin and removal can purge exactly its own grants; add a short-TTL cached live-permission resolver that `requireAuth` consults per request (replacing JWT-claim enforcement); add a real `DELETE /plugins/:id` path; and gate the webapp's action surfaces with `can(requiredPermission)`.

**Tech Stack:** TypeScript (API: Express + Drizzle/pg; webapp: React + Vite + vitest; plugin SDK: TypeScript + jest), OpenAPI spec with `validate-openapi.cjs` CI parity.

**Spec:** No separate spec doc — design approved in conversation 2026-12-27 (remedies 1–4 + live permission resolution, with the scalability constraint); D1 granularity revised the same day after user review (destructive actions must never hide behind a shared `:write`). The design record travels in Global Constraints + Flagged Decisions below.

**Base:** worktree `/opt/data/UnifiedNetworkManager-wt/fine-grained-rbac`, branch `feat/fine-grained-rbac` @ `228a9a60` (origin/main, PR #375 `refactor/code-dedup-2026-12` merge). Line references re-verified against this commit on 2026-12-27 after the re-base; anchors moved by PR #375 are updated inline (marked "re-anchored").

**Execution gate — CLEARED 2026-12-27 (user directive: "Merged, please pull the changes and start"):** the gate required the large multi-file refactor PR to merge into `main` with green CI before Task 1. PR #375 (`refactor/code-dedup-2026-12`; 135 files, +11,177/−7,817) merged as `228a9a60`; all code-gate checks green (tests, api, webapp, plugin-tests, compose-sync, meta, code-scanning; Docker `publish` image builds still running — non-blocking). Checklist: (1) re-base ✓ — worktree fast-forwarded to `228a9a60` (branch had no commits of its own). (2) Line references/paths/interfaces re-verified against the new base ✓ — anchors updated inline where PR #375 moved them (`roles.ts` validateRolePayload :28/permissions block :45-57, `users.ts` validateRoleAndPermissionIds :125, `client.ts` CatalogEntry :4463, ix-truenas `createRegistry` :7172); all other cited files byte-identical to the original base. (3) D1 fleet list re-confirmed ✓ — all 45 write-level destructive ids present with unchanged risk levels; ix-truenas's five lifecycle actions (containers.stop/start, vms.start/kill/suspend) moved into the `makeBatchLifecycleAction` factory, which stamps `riskLevel: 'write'`, so `vms.kill` remains write-level and pattern-caught; zero ids removed; no dangerous/write reclassifications introduced (netcup-scp/generic-ssh/openwrt/docker verified base-vs-current). Execution mode: **subagent-driven** (user-approved 2026-12-27). The cron watcher was never scheduled (confirmation card expired); the user cleared the gate directly.

## Global Constraints

- Ruling C8 holds: API core never hardcodes vendor permission strings. `api/src/auth/permissions.ts` stays vendor-agnostic; `api/src/auth/permissions.test.ts` pins this — it must keep passing (extended in Task 8).
- SDK changes are additive only (new optional params/exports; no breaking signature changes). `createRegistry(actions)` without the new option must behave exactly as today.
- Repo has no HTTP-level test layer. Gate tests are pure functions / exported maps following the house pattern in `api/src/routes/diagnostics.permissions.test.ts` (`jest.mock('uuid', ...)` to let the module graph load). Do not invent an HTTP test harness.
- Every new or changed route must be added to `openapi/unified-network-manager.openapi.yaml` — CI runs `node validate-openapi.cjs` (`.github/workflows/plugin-tests.yml:46`, `docker-publish.yml:162`). Destructive routes carry `x-2fa-required: true` (existing examples at spec lines 3101/3133/3303).
- Fail-closed everywhere: a permission-resolution failure answers 503, never falls back to the JWT claim, never allows.
- Destructive invariant (D1, enforced in Task 4): when a plugin declares `permissionPrefix`, an action with `riskLevel: 'dangerous'` or an id matching `DESTRUCTIVE_ID_PATTERN` must declare exactly `<prefix>:<actionId>` — a shared domain id on such an action fails plugin startup. `riskLevel` is a plugin-authored UI hint; the permission gate does not trust it alone (verified misclassifications in D1). Plugin-drivenness is preserved: `DESTRUCTIVE_ID_PATTERN` is a vendor-agnostic SDK validation rule — generic English verbs, names no vendor, grants no permission; every permission id still originates from a plugin declaration, and no vendor string ever enters `api/src/` (pinned by the C8 boundary test, extended in Task 8).
- Cache house pattern (`api/src/deviceAccess.ts`): 5 000 ms TTL, per-key `Map`, unbounded-growth guard (`size > 512 → clear()`), exported invalidation function called write-through from mutation routes.
- Drizzle house pattern: table in `api/src/db/schema.ts` (pgTable) + raw idempotent DDL in `api/src/db.ts` (`CREATE TABLE IF NOT EXISTS` / `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, see the `actionDescriptors` column at `db.ts:410`).
- Stage files explicitly by path (`git add <path>`); never `git add -A`. One commit per task; push only on explicit user authorization.
- No new npm dependencies. `npm install --legacy-peer-deps` where needed.
- After any SDK change: rebuild the SDK and refresh plugin `file:` links before running plugin tests (see `docs/DEVELOPMENT.md`).
- Exact existing error strings that must not change: `Missing required permission: ${id}` (403), `Unknown permission id(s): ${ids}` (400), `Account is disabled` / code `user_disabled` (401), `Unable to verify account status` (503).
- `ADMIN_PERMISSIONS = [...ALL_PERMISSIONS]` (`permissions.ts:198`) is derived — adding a core permission automatically grants it to admin via the existing backfills. Do not hand-edit admin grants.

## Review Focus

Failure modes the design implies but no single task's unit test fully exercises. Each line names the owning test.

1. **Orphan lockout** — a role holding a permission whose plugin was removed must remain editable (even for description-only changes); only *new* unknown ids are rejected. → Task 2: `splitKnownFromUnknown` tests.
2. **Shared-id removal** — two plugins declare the same permission id; removing one must NOT purge grants the other still needs. → Task 1: `exclusiveSourceIds` tests.
3. **Resurrection** — plugin removed then reinstalled (same uuid): old grants must NOT reactivate; removal purged them, reinstall starts fail-closed. → Task 5 purge steps + Review-Focus manual check on dev stack.
4. **Stale JWT enforcement** — a session JWT minted before a grant/revocation must enforce the LIVE set, not the claim; revocation takes effect without re-login (≤ TTL). → Task 3: cache-function tests + `requireAuth` code path; manual check on dev stack.
5. **Fail-closed resolution** — if the live resolver's DB read fails, `requireAuth` answers 503 `Unable to verify permissions`; it must never serve requests on a stale claim or an empty set. → Task 3: error-propagation test on the cache wrapper.
6. **Scalability bound** — repeated resolutions for one user within the TTL perform exactly one DB fetch; the cache has a growth guard. This is the performance guarantee as the plugin catalog grows. → Task 3: fetch-count + growth-guard tests.
7. **Token-cache coherence** — role/user mutations clear BOTH the live-permission cache and the API-token payload cache (30 s), so token revocations are not stuck behind the token cache. → Task 3 invalidation wiring; a forgotten call site degrades to ≤30 s token staleness (D9).
8. **Webapp honesty** — an action whose `requiredPermission` the caller lacks renders disabled with a tooltip (never silently clickable into a 403); orphaned stored grants render visibly gray. → Task 6 vitest tests.
9. **Fail-fast SDK** — a plugin declaring a `requiredPermission` outside its `permissionPrefix` must fail at plugin startup, not run silently. → Task 4 SDK tests.
10. **Runtime 404 parity** — `DELETE /plugins/{id}` missing from the OpenAPI spec = runtime 404 + CI failure even though the route exists. → Task 5 spec step + `validate-openapi.cjs` run.
11. **Removed-plugin plans** — executing/retrying a plan whose plugin was removed answers 409 with a clear message, never a 500 from a dead dispatch. → Task 5.
12. **Core stays vendor-agnostic** — adding `plugins:delete` must not introduce vendor strings; boundary tests keep passing. → Task 8.
13. **Destructive action hiding behind a shared id** — a `dangerous` action or delete/kill/unmount-semantics action declaring a shared `<prefix>:write` (live example: nginxpm's `npm.proxyhost.delete` + `npm:write`) must fail plugin startup under the Task 4 validator and must not survive the Task 7 migration silently. → Task 4 validator tests + Task 7 registry-shape tests.

## Flagged Decisions

Defaults chosen so execution is not blocked; each states the cost of being wrong. User may override any at review.

- **D1 — Granularity rule (revised 2026-12-27 after user review — ":write is not enough to gate dangerous actions"):** three tiers; the destructive tier is semantic and SDK-enforced, never inferred from `riskLevel` alone:
  - **read** → declares nothing (page baseline + peek-path enforcement, Task 2).
  - **write** (non-destructive) → domain id `<prefix>:write`.
  - **destructive** → per-action id `<prefix>:<actionId>`, never shared. Destructive = (a) any `riskLevel: 'dangerous'` action, or (b) any non-read action whose id matches `DESTRUCTIVE_ID_PATTERN` (delete|destroy|kill|wipe|purge|remove|reset|unmount|unassign|decommission|terminate|detach), or (c) write actions the sweep audit classifies as destructive — irreversible data loss, unrecoverable replacement, forced workload termination, or security-boundary change — judged semantically and pinned in the plugin's registry-shape test.
  - Verified problems this fixes (grep 2026-12-27): `npm.proxyhost.delete` is `dangerous` yet declares `npm:write` (nginxproxymanager/src/actions.ts:363); `vms.kill`, `storage.unmount`, `vms.nic-detach`, `vms.device-detach` are plain `write` in ix-truenas; 45 destructive-id actions sit at `write` level across 8 plugins (list in Out of Scope). `riskLevel` is a plugin-authored UI hint, not a security boundary — rules (a)+(b) are enforced by the SDK validator at startup (Task 4), rule (c) by the sweep audit + registry test (Task 7).
  *Cost if wrong:* adding per-action ids later is purely additive (grants reference ids); demoting one is a fail-closed re-grant (D11).
- **D2 — Reinstall is fail-closed:** removal purges the plugin's grants; a reinstall (even same uuid) starts with zero grants. *Cost if wrong:* redeploy friction; the alternative (keep grants) weakens the purge guarantee.
- **D3 — Removal cascade:** `DELETE /plugins/:id` also deletes the plugin's `device_plugins` assignments and `plugin_settings` rows. *Cost if wrong:* assignments lost on remove+reinstall; keeping them leaves phantom UI.
- **D4 — Plans survive removal:** plan rows are kept; execute/retry answer 409 while the plugin is absent and work again if it returns (same uuid). *Cost if wrong:* plan-list clutter.
- **D5 — Peek path enforced:** `POST /plugins/:id/actions/execute` (read-action peek) enforces a declared `requiredPermission` too, not just `plugins:read`. *Cost if wrong:* none foreseen.
- **D6 — Disabled, not hidden:** webapp actions with unmet permissions render disabled + tooltip (not removed). *Cost if wrong:* picker noise for over-privileged accounts.
- **D7 — `plugins:delete` is a new core permission** (admin-derived automatically). *Cost if wrong:* none — additive.
- **D8 — Stale threshold fixed at 14 days** (`lastSeenAt`), no system setting in v1. *Cost if wrong:* move to `system_settings` later.
- **D9 — Invalidation is belt-and-braces:** every roles/users mutation route calls both `invalidateUserPermissions()` and `clearApiTokenResolutionCache()`. *Cost if wrong:* a forgotten call site leaves ≤30 s token staleness only.
- **D10 — Removing a running plugin is allowed:** it re-registers on the next discovery beat (catalog returns, grants stay purged — fail-closed). The webapp confirm warns "stop the plugin first". *Cost if wrong:* catalog churn; the alternative (refuse while `lastSeenAt` < 60 s) is flaky.
- **D11 — Destructive migrations are tightening (fail-closed):** actions moving from a shared `<prefix>:write` to a per-action id (nginxpm's `npm.proxyhost.delete` → `npm:proxyhost.delete`; ix-truenas promotions) revoke the old coverage — existing `:write` holders lose those actions until an admin grants the new id. The webapp picker surfaces the new id unchecked (Task 6). *Cost if wrong:* brief admin friction at upgrade; the alternative (keep shared coverage) is exactly the hole the user flagged.

**Open questions (non-blocking):** Q1 delete confirmation — plain dangerous-confirm (proposed, house pattern) vs type-plugin-name; Q2 stale-plugin notification — badge only in v1 (proposed) vs notification-center entry.

## Out of Scope (follow-up plans)

- Declaring permissions for the remaining ~33 plugins (this plan proves the pattern on ix-truenas + nginxproxymanager; the sweep is mechanical and splits cleanly into per-plugin batches). The D1 audit checklist, `DESTRUCTIVE_ID_PATTERN` lint, and registry-shape test pattern travel with it. Verified write-level destructive candidates found today (grep 2026-12-27 — all become per-action under D1 when their plugin adopts a prefix): **opnsense (18):** firewall.rule.delete, firewall.alias.delete, vlan.delete, lagg.delete, ipsec.connection.delete, openvpn.instance.delete, gateway.delete, route.delete, syslog.destination.delete, monit.service.delete, trafficshaper.pipe.delete, trafficshaper.rule.delete, system.user.delete, wireguard.server.delete, wireguard.peer.delete, dhcp.staticMapping.delete, dhcp.network.delete, dns.host.delete; **mikrotik-routeros (12):** firewall.rule.delete, firewall.alias.delete, vlan.delete, route.delete, gateway.delete, dhcp.staticMapping.delete, dns.host.delete, system.user.delete, system.script.delete, system.scheduler.delete, wireguard.server.delete, wireguard.peer.delete; **openwrt (5):** dns.host.delete, dhcp.staticMapping.delete, firewall.rule.delete, openvpn.instance.delete, wireless.ssid.delete; **ix-truenas (4):** vms.kill, vms.nic-detach, vms.device-detach, storage.unmount; **generic-ssh (2):** firewall.rule.delete, route.delete; **netcup-scp (2):** iso.detach, rdns.delete; **lancom-lcos (1):** dhcp.staticMapping.delete; **lancom-lx (1):** ntp.server.remove.
- Per-action permissions for read actions (v1: D1).
- ABAC-style conditions (time windows, approvals), wildcard/hierarchical ids, JWT-claim removal (the claim stays as the login-response/UX snapshot; enforcement is live), MCP changes (MCP tools proxy the API as a bearer token and inherit this granularity for free).

## File Structure

**Create:**
- `api/src/auth/livePermissions.ts` — live effective-permission resolver, 5 s TTL cache, invalidation exports (Task 3).
- `api/src/auth/livePermissions.test.ts` — cache/fetch-count/error tests (Task 3).
- `api/src/plugins/discovery.provenance.test.ts` — pure provenance-helper tests (Task 1).

**Modify (API):**
- `api/src/db/schema.ts` — `permissionSources` table (Task 1).
- `api/src/db.ts` — DDL + provenance/grant-purge wrappers (Task 1).
- `api/src/auth/permissions.ts` — `plugins:delete` description + pure helpers `splitKnownFromUnknown`, `filterOutPermissions` (Tasks 2, 8).
- `api/src/plugins/discovery.ts` — provenance recording hook in `upsertPlugin` (Task 1).
- `api/src/routes/roles.ts` — tolerant validation + invalidation calls (Task 2, 3).
- `api/src/routes/users.ts` — effective-catalog validation fix + invalidation calls (Task 2, 3).
- `api/src/auth/middleware.ts` — `requireAuth` live-permission injection (Task 3).
- `api/src/auth/apiTokens.ts` — shared resolver + `clearApiTokenResolutionCache()` export (Task 3).
- `api/src/routes/auth.ts` — `/auth/me` serves live permissions (Task 3).
- `api/src/routes/plugins.ts` — `DELETE /plugins/:id` + peek-path permission check (Tasks 2, 5).
- `api/src/routes/plans.ts` — 409 gate on execute/retry for removed plugins (Task 5).
- `openapi/unified-network-manager.openapi.yaml` — `/plugins/{id}` delete path (Task 5).

**Modify (SDK / plugins):**
- `packages/plugin-sdk/src/actions.ts` — `createRegistry` optional `{ permissionPrefix }` + `validatePermissionDeclarations` + `DESTRUCTIVE_ID_PATTERN`/`isDestructiveActionId` exports (Task 4).
- `plugins/ix-truenas/src/actions.ts` — prefix + declarations (Task 7).
- `plugins/nginxproxymanager/src/actions.ts` — prefix + delete migration (Task 7).

**Modify (webapp):**
- `webapp/src/api/client.ts` — `CatalogEntry.requiredPermission`, permissions-response types (Task 6).
- `webapp/src/auth/permissions.ts` — `actionAllowed()`, `refreshStoredPermissions()` (Task 6).
- `webapp/src/App.tsx` — 60 s + focus refresh wiring (Task 6).
- `webapp/src/pages/DeviceConfig.tsx`, `webapp/src/components/DeviceActionsCell.tsx` — action gating (Task 6).
- `webapp/src/pages/Roles.tsx`, `webapp/src/pages/Users.tsx` — plugin-grouped picker + orphan chips (Task 6).
- `webapp/src/pages/Plugins.tsx` (+ `Plugins.test.tsx`) — delete button + stale badge (Task 5).

**Modify (docs):** `docs/PLUGIN-DEVELOPMENT.md` — permission-declaration section (Task 8).

---

### Task 1: Permission provenance table + recording on registration

Grants learn which plugin declared the permission they reference, so removal can purge exactly its own grants and reinstalls start fail-closed.

**Files:**
- Modify: `api/src/db/schema.ts` (new `permissionSources` pgTable near `pluginSettings` at :743)
- Modify: `api/src/db.ts` (DDL in the ensureSchema section near :410; helpers next to `getPluginPermissionCatalog` at :2788)
- Modify: `api/src/auth/permissions.ts` (pure helpers `exclusiveSourceIds`, `filterOutPermissions` next to `diffDeclaredPermissions` at :254)
- Modify: `api/src/plugins/discovery.ts` (hook in `upsertPlugin`, after the row upsert, gated by the existing `hasActions` guard at :545)
- Test: `api/src/plugins/discovery.provenance.test.ts` (create)

**Interfaces:**
- Consumes: `collectDeclaredPermissions(descriptorsJson: string): string[]` (existing, `permissions.ts`); drizzle `db`/`pool` (existing, `db.ts`).
- Produces (Task 5 relies on these exact names):
  - Table `permission_sources (permissionId text NOT NULL, sourcePluginId text NOT NULL, pluginName text NOT NULL, declaredAt text NOT NULL, PRIMARY KEY (permissionId, sourcePluginId))`; drizzle export `schema.permissionSources`.
  - `db.ts`: `recordPermissionSources(pluginId: string, pluginName: string, declaredIds: string[]): Promise<void>` (INSERT ... ON CONFLICT (permissionId, sourcePluginId) DO UPDATE SET pluginName = EXCLUDED.pluginName — keep the name fresh), `removePermissionSources(pluginId: string): Promise<void>`, `permissionsSourcedExclusivelyBy(pluginId: string): Promise<string[]>`, `purgePermissionGrants(permissionIds: string[]): Promise<void>`.
  - `permissions.ts` (pure): `exclusiveSourceIds(rows: Array<{ permissionId: string; sourcePluginId: string }>, pluginId: string): string[]` — ids whose rows are ALL for `pluginId`; `filterOutPermissions(jsonText: string, ids: Set<string>): string | null` — re-serializes a JSON grant array without `ids`, or `null` when nothing would change (null = caller skips the UPDATE).

- [ ] **Step 1: Write the failing tests** for the two pure helpers

```ts
// api/src/plugins/discovery.provenance.test.ts — pure helpers, no DB (house pattern)
import { exclusiveSourceIds, filterOutPermissions } from '../auth/permissions';

describe('exclusiveSourceIds', () => {
  it('returns ids sourced only by the given plugin', () => {
    const rows = [
      { permissionId: 'a:write', sourcePluginId: 'p1' },
      { permissionId: 'b:write', sourcePluginId: 'p1' },
      { permissionId: 'b:write', sourcePluginId: 'p2' }, // shared — survives p1 removal
    ];
    expect(exclusiveSourceIds(rows, 'p1').sort()).toEqual(['a:write']);
  });
  it('returns [] when no rows reference the plugin', () => {
    expect(exclusiveSourceIds([{ permissionId: 'a:write', sourcePluginId: 'p2' }], 'p1')).toEqual([]);
  });
});

describe('filterOutPermissions', () => {
  it('removes the given ids from a JSON grant array', () => {
    expect(JSON.parse(filterOutPermissions('["a:write","devices:read"]', new Set(['a:write']))!)).toEqual(['devices:read']);
  });
  it('returns null when nothing matches (caller skips the write)', () => {
    expect(filterOutPermissions('["devices:read"]', new Set(['a:write']))).toBeNull();
  });
  it('survives malformed stored JSON (returns null)', () => {
    expect(filterOutPermissions('{not json', new Set(['x']))).toBeNull();
  });
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/plugins/discovery.provenance.test.ts`
Expected: FAIL — `exclusiveSourceIds`/`filterOutPermissions` not exported.

- [ ] **Step 3: Implement the pure helpers** in `api/src/auth/permissions.ts` (next to `diffDeclaredPermissions`) and the table + DDL + DB wrappers per the Interfaces block. `purgePermissionGrants`: `SELECT` all `roles` rows + all `users` rows with non-empty permissions, apply `filterOutPermissions`, `UPDATE` changed rows only. `permissionsSourcedExclusivelyBy`: query `permission_sources` rows for all sources of the given ids' permissions and delegate to `exclusiveSourceIds`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd api && npx jest src/plugins/discovery.provenance.test.ts src/auth/permissions.test.ts`
Expected: PASS (both files — the boundary tests must stay green).

- [ ] **Step 5: Wire the recording hook** in `discovery.ts` `upsertPlugin`: after the plugins-row upsert succeeds, inside the existing `hasActions` branch (:545), best-effort (`try/catch`, log-only — discovery must never fail because of provenance):

```ts
await recordPermissionSources(identity.uuid, <name feeding plugins.name>, collectDeclaredPermissions(actionDescriptors!));
```

Verify the exact identity field that feeds `plugins.name` while implementing.

- [ ] **Step 6: Verify + commit**

Run: `cd api && npx jest` (full API suite green)
```bash
git add api/src/db/schema.ts api/src/db.ts api/src/auth/permissions.ts api/src/plugins/discovery.ts api/src/plugins/discovery.provenance.test.ts
git commit -m "feat(rbac): permission provenance table + recording on plugin registration"
```

---

### Task 2: Tolerant validation + enforcement consistency

Fixes the orphan lockout and the roles/users validation asymmetry; enforces declared permissions on the read-action peek path.

**Files:**
- Modify: `api/src/auth/permissions.ts` (pure `splitKnownFromUnknown` next to the Task 1 helpers)
- Modify: `api/src/routes/roles.ts` (`validateRolePayload` at :28, permissions block at :45-57 — re-anchored after PR #375)
- Modify: `api/src/routes/users.ts` (`validateRoleAndPermissionIds` at :125, called at :218 — currently validates against `ALL_PERMISSIONS` only; re-anchored after PR #375)
- Modify: `api/src/routes/plugins.ts` (`POST /plugins/:id/actions/execute` peek handler)
- Test: `api/src/routes/roles.validation.test.ts` (create)

**Interfaces:**
- Consumes: `getEffectivePermissions()` (existing, `db.ts`); `resolveActionRequiredPermission(pluginId, actionId)` (existing, `db.ts`).
- Produces:
  - `permissions.ts`: `splitKnownFromUnknown(submitted: string[], effective: string[], alreadyStored: string[]): string[]` — the ids in `submitted` that are in neither `effective` nor `alreadyStored`.
  - `roles.ts` `validateRolePayload` and `users.ts` update path both use it; on update, `alreadyStored` = the role's/user's currently stored permission ids (load the row first). Error string unchanged: `Unknown permission id(s): ${unknown.join(', ')}`.
  - Peek path: a declared `requiredPermission` the caller lacks → 403 `Missing required permission: ${required}` (exact existing string).

- [ ] **Step 1: Write the failing test**

```ts
// api/src/routes/roles.validation.test.ts
import { splitKnownFromUnknown } from '../auth/permissions';

describe('splitKnownFromUnknown', () => {
  it('accepts an id that is in the effective catalog', () => {
    expect(splitKnownFromUnknown(['devices:read'], ['devices:read'], [])).toEqual([]);
  });
  it('tolerates a stored id that vanished from the catalog (orphan lockout fix)', () => {
    expect(splitKnownFromUnknown(['npm:write'], ['devices:read'], ['npm:write'])).toEqual([]);
  });
  it('rejects a genuinely unknown NEW id even when orphans are stored', () => {
    expect(splitKnownFromUnknown(['npm:write', 'typo:perm'], ['devices:read'], ['npm:write'])).toEqual(['typo:perm']);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd api && npx jest src/routes/roles.validation.test.ts`
Expected: FAIL — not exported.

- [ ] **Step 3: Implement** `splitKnownFromUnknown` in `permissions.ts`; rewire `roles.ts` `validateRolePayload` (update mode: load the existing role row, pass its permissions as `alreadyStored`; create mode: `alreadyStored = []`); rewire `users.ts` `validateRoleAndPermissionIds` to take the effective catalog (`getEffectivePermissions()`) + the user's stored permissions and use the same helper.

- [ ] **Step 4: Add the peek-path enforcement** in `plugins.ts` `POST /plugins/:id/actions/execute`: after the action is resolved from the catalog, `const required = await resolveActionRequiredPermission(pluginId, actionId); if (required && !(req.user?.permissions ?? []).includes(required)) → 403` with the exact message above. Verify the route's current gate while implementing (expected: `requirePermission('plugins:read')`).

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd api && npx jest src/routes/roles.validation.test.ts src/auth/permissions.test.ts`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add api/src/auth/permissions.ts api/src/routes/roles.ts api/src/routes/users.ts api/src/routes/plugins.ts api/src/routes/roles.validation.test.ts
git commit -m "feat(rbac): tolerant orphan-grant validation + peek-path permission enforcement"
```

---

### Task 3: Live permission resolution (scalable)

Replaces JWT-claim enforcement with a per-request cached live resolution. This is the scalability-critical task: per-request cost must be one `Map` lookup; per user per 5 s window exactly two indexed queries (user row, role rows). The plugin catalog (`getEffectivePermissions`) must NOT move onto the request path — it stays on validation/picker/registration paths only.

**Files:**
- Create: `api/src/auth/livePermissions.ts`
- Create: `api/src/auth/livePermissions.test.ts`
- Modify: `api/src/auth/middleware.ts` (`requireAuth` JWT branch :80-81; token branch unchanged except Task 3's apiTokens swap)
- Modify: `api/src/auth/apiTokens.ts` (effective-set computations at :96 and :185; new export)
- Modify: `api/src/routes/auth.ts` (`/auth/me` :182)
- Modify: `api/src/routes/roles.ts`, `api/src/routes/users.ts` (invalidation calls)

**Interfaces:**
- Consumes: `expandRolePermissions(roles: string[], explicit: string[]): Promise<string[]>` (existing, `routes/roles.ts` — `apiTokens.ts` already imports from there, so the layering is established); `AuthPolicyEntry`/`resolveAuthState` (existing, untouched).
- Produces (Tasks 5/6 rely on these exact names):
  - `livePermissions.ts`:
    - `export const LIVE_PERM_CACHE_TTL_MS = 5_000;`
    - `export function cachedResolve<T>(key: string, ttlMs: number, fetcher: () => Promise<T>, cache: Map<string, { value: T; cachedAt: number }>): Promise<T>` — generic TTL wrapper: cache hit within TTL returns without calling `fetcher`; fetch errors propagate (never cached, never swallowed); growth guard `cache.size > 512 → cache.clear()` (deviceAccess pattern). Exported so the cache contract is unit-testable without a DB.
    - `export async function resolveUserEffectivePermissions(userId: string): Promise<string[]>` — user row (`permissions`, `roles`) → `expandRolePermissions`; caches through `cachedResolve`. Throws on DB error (fail-closed is the caller's job).
    - `export function invalidateUserPermissions(userId?: string): void` — one user or all.
  - `apiTokens.ts`: `export function clearApiTokenResolutionCache(): void` (clears the 30 s `resolutionCache`); both effective-set computations (:96 grant-validation, :185 payload intersection) call `resolveUserEffectivePermissions` instead of raw `expandRolePermissions` so they share the 5 s cache.
  - `middleware.ts` `requireAuth` JWT branch: after the disabled/TTL checks, `req.user = { ...payload, permissions: <live> }` where `<live>` comes from `resolveUserEffectivePermissions(payload.sub)`; on throw → `503 { error: 'Unable to verify permissions' }` (fail-closed; the stale claim is NEVER enforced). The token branch is unchanged (its payload already carries intersected permissions).
  - `routes/auth.ts` `/auth/me`: `effectivePermissions` served from `resolveUserEffectivePermissions(req.user.sub)` (webapp refresh reads truth).
  - Invalidation call sites (D9 — BOTH calls, one line comment "call both"): every mutation route in `roles.ts` (POST/PUT/DELETE) and `users.ts` (create/update/delete touching roles or permissions) calls `invalidateUserPermissions()` + `clearApiTokenResolutionCache()` after the DB write.

- [ ] **Step 1: Write the failing tests** (cache contract — the scalability guarantee)

```ts
// api/src/auth/livePermissions.test.ts — pure cache wrapper, no DB
import { cachedResolve } from './livePermissions';

describe('cachedResolve (scalability bound)', () => {
  it('performs exactly one fetch for repeated resolutions within the TTL', async () => {
    const cache = new Map(); let fetches = 0;
    const fetcher = async () => { fetches++; return ['devices:read']; };
    await Promise.all([1,2,3,4,5].map(() => cachedResolve('u1', 5000, fetcher, cache)));
    expect(fetches).toBe(1);
  });
  it('re-fetches after the TTL expires', async () => {
    const cache = new Map(); let fetches = 0;
    const fetcher = async () => { fetches++; return ['x']; };
    await cachedResolve('u1', 0, fetcher, cache); // ttl 0 = always stale
    await cachedResolve('u1', 0, fetcher, cache);
    expect(fetches).toBe(2);
  });
  it('propagates fetch errors and caches nothing (fail-closed)', async () => {
    const cache = new Map();
    await expect(cachedResolve('u1', 5000, async () => { throw new Error('db down'); }, cache)).rejects.toThrow('db down');
    expect(cache.size).toBe(0);
  });
  it('clears the cache past the 512-entry growth guard', async () => {
    const cache = new Map();
    for (let i = 0; i < 513; i++) await cachedResolve(`u${i}`, 5000, async () => i, cache);
    expect(cache.size).toBeLessThanOrEqual(512);
  });
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/auth/livePermissions.test.ts`
Expected: FAIL — not exported.

- [ ] **Step 3: Implement `livePermissions.ts`** per the Interfaces block (`cachedResolve` first — the tests pin it; then `resolveUserEffectivePermissions` + `invalidateUserPermissions` on top).

- [ ] **Step 4: Wire `requireAuth`** (JWT branch) + `apiTokens.ts` swap + `clearApiTokenResolutionCache()` + `/auth/me` + invalidation call sites, exactly per Interfaces. Keep `resolveAuthState` untouched.

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd api && npx jest src/auth/ src/routes/`
Expected: PASS.

- [ ] **Step 6: Manual fail-closed check on dev stack** (no HTTP test layer exists): start the stack, confirm a normal request still works; then verify by code review that the only path that serves `req.user.permissions` is the resolver-or-503. Record the check in the commit message.

- [ ] **Step 7: Commit**

```bash
git add api/src/auth/livePermissions.ts api/src/auth/livePermissions.test.ts api/src/auth/middleware.ts api/src/auth/apiTokens.ts api/src/routes/auth.ts api/src/routes/roles.ts api/src/routes/users.ts
git commit -m "feat(rbac): live per-request permission resolution with 5s cache + write-through invalidation"
```

---

### Task 4: SDK permission-prefix validation + destructive invariant (additive)

Fails a plugin at startup when it declares a `requiredPermission` outside its own namespace — and when a dangerous or destructive-id action hides behind a shared domain id (the D1 invariant; the live example is nginxpm's `npm.proxyhost.delete` + `npm:write`). Convention half of the collision defense (provenance is the structural half).

**Files:**
- Modify: `packages/plugin-sdk/src/actions.ts` (`createRegistry` at :145)
- Test: `packages/plugin-sdk/src/actions.prefix.test.ts` (create; follow the SDK's existing test setup — check `packages/plugin-sdk/package.json` test script)

**Interfaces:**
- Consumes: `ActionDescriptor.requiredPermission?: string` + `riskLevel` (existing, `actions.ts:123`).
- Produces:
  - `export const DESTRUCTIVE_ID_PATTERN: RegExp` — `/(delete|destroy|kill|wipe|purge|remove|reset|unmount|unassign|decommission|terminate|detach)/i`, the mechanical floor of the D1 destructive tier (the semantic ceiling lives in Task 7's audit). `export function isDestructiveActionId(id: string): boolean` — test helper wrapping the pattern.
  - `export function validatePermissionDeclarations(prefix: string, actions: Array<{ id: string; riskLevel?: string; requiredPermission?: string }>): void` — active only when called with a non-empty prefix (plugins without one keep today's behavior — additive-only constraint). Throws one `Error` listing every offending action id + reason when: (1) a non-empty `requiredPermission` does not start with `${prefix}:`; (2) a `riskLevel: 'dangerous'` action does not declare exactly `${prefix}:${action.id}`; (3) a non-read action whose id matches `DESTRUCTIVE_ID_PATTERN` does not declare exactly `${prefix}:${action.id}`. Rules (2)+(3) are the D1 invariant — a shared domain id (`<prefix>:write`) on a dangerous or destructive action is a startup violation, not a lint.
  - `createRegistry<Context>(actions: ActionDescriptor<Context>[], opts?: { permissionPrefix?: string })` — runs `validatePermissionDeclarations` when `opts.permissionPrefix` is set (fail-fast at plugin startup); without `opts` behavior is byte-identical to today.

- [ ] **Step 1: Write the failing tests**

```ts
// packages/plugin-sdk/src/actions.prefix.test.ts
import { createRegistry, validatePermissionDeclarations, isDestructiveActionId } from './actions';

describe('isDestructiveActionId', () => {
  it('matches the destructive verbs, case-insensitively', () => {
    for (const id of ['vms.kill', 'storage.unmount', 'firewall.rule.delete', 'ntp.server.remove', 'vms.nic-detach', 'config.reset']) {
      expect(isDestructiveActionId(id)).toBe(true);
    }
    for (const id of ['containers.start', 'pools.list', 'storage.snapshot', 'alerts.dismiss', 'bootenv.keep']) {
      expect(isDestructiveActionId(id)).toBe(false);
    }
  });
});

describe('validatePermissionDeclarations', () => {
  it('throws listing violating ids when a declaration is outside the prefix', () => {
    expect(() => validatePermissionDeclarations('truenas', [
      { id: 'a', requiredPermission: 'truenas:write' },
      { id: 'b', requiredPermission: 'other:write' },
    ])).toThrow(/b/);
  });
  it('throws when a dangerous action shares a domain-level permission (the nginxpm anti-pattern)', () => {
    expect(() => validatePermissionDeclarations('npm', [
      { id: 'proxyhost.delete', riskLevel: 'dangerous', requiredPermission: 'npm:write' },
    ])).toThrow(/proxyhost\.delete/);
  });
  it('throws when a dangerous action declares nothing', () => {
    expect(() => validatePermissionDeclarations('npm', [
      { id: 'proxyhost.delete', riskLevel: 'dangerous' },
    ])).toThrow(/proxyhost\.delete/);
  });
  it('throws when a destructive-id action shares the domain id (the vms.kill class)', () => {
    expect(() => validatePermissionDeclarations('truenas', [
      { id: 'vms.kill', riskLevel: 'write', requiredPermission: 'truenas:write' },
    ])).toThrow(/vms\.kill/);
  });
  it('passes when dangerous + destructive actions declare per-action ids and plain writes share :write', () => {
    expect(() => validatePermissionDeclarations('truenas', [
      { id: 'system.reboot', riskLevel: 'dangerous', requiredPermission: 'truenas:system.reboot' },
      { id: 'vms.kill', riskLevel: 'write', requiredPermission: 'truenas:vms.kill' },
      { id: 'containers.start', riskLevel: 'write', requiredPermission: 'truenas:write' },
      { id: 'pools.list', riskLevel: 'read' },
    ])).not.toThrow();
  });
  it('createRegistry without opts is unchanged (backward compat)', () => {
    const reg = createRegistry([{ id: 'a', label: 'A', requiredPermission: 'free:form' } as never]);
    expect(reg.getAction('a')).toBeDefined();
  });
  it('createRegistry with a mismatched prefix throws at construction (fail-fast)', () => {
    expect(() => createRegistry([{ id: 'a', label: 'A', riskLevel: 'dangerous', requiredPermission: 'wrong:x' } as never], { permissionPrefix: 'right' })).toThrow();
  });
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd packages/plugin-sdk && npx jest src/actions.prefix.test.ts` (adjust to the SDK's actual test command)
Expected: FAIL.

- [ ] **Step 3: Implement** `DESTRUCTIVE_ID_PATTERN`/`isDestructiveActionId` + `validatePermissionDeclarations` + the optional second parameter; rebuild the SDK (`docs/DEVELOPMENT.md` build step) so `file:`-linked plugins pick it up.

- [ ] **Step 4: Run tests to verify they pass**, then commit:

```bash
git add packages/plugin-sdk/src/actions.ts packages/plugin-sdk/src/actions.prefix.test.ts
git commit -m "feat(plugin-sdk): permissionPrefix validation + dangerous/destructive per-action invariant in createRegistry"
```

---

### Task 5: Plugin removal path (`DELETE /plugins/:id`)

The real removal operation: purges the catalog's grants, cascades assignments/settings, and gates plans of removed plugins with 409. Plus the webapp delete button + stale badge.

**Files:**
- Modify: `api/src/auth/permissions.ts` (add `'plugins:delete'` to `PERMISSION_DESCRIPTIONS`; `ADMIN_PERMISSIONS` derives automatically)
- Modify: `api/src/routes/plugins.ts` (new route)
- Modify: `api/src/routes/plans.ts` (execute + retry handlers)
- Modify: `openapi/unified-network-manager.openapi.yaml` (new `/plugins/{id}` path with `delete` op, `x-2fa-required: true`; note: no bare `/plugins/{id}` path exists today — sub-paths start at :3796)
- Modify: `webapp/src/pages/Plugins.tsx`, `webapp/src/pages/Plugins.test.tsx`
- Test: existing suites + `validate-openapi.cjs`

**Interfaces:**
- Consumes (Task 1): `permissionsSourcedExclusivelyBy`, `removePermissionSources`, `purgePermissionGrants`; (Task 3): `invalidateUserPermissions`, `clearApiTokenResolutionCache`.
- Produces:
  - `DELETE /plugins/:id` — gate chain mirrors `POST /plans/:id/execute` (`requireAuth` + `requirePermission('plugins:delete')` + 2FA via `require2FA`). Single transaction (follow the existing transaction pattern — grep `BEGIN` / `pool.connect` in `api/src`, e.g. the backup code): 404 when the plugin row is absent; otherwise (1) `exclusive = await permissionsSourcedExclusivelyBy(id)`, (2) delete `device_plugins` rows for the plugin, (3) delete `plugin_settings` rows for the plugin (verify both tables' plugin-id column names in `schema.ts` — `devicePlugins` :160, `pluginSettings` :743), (4) delete the `plugins` row, (5) `removePermissionSources(id)`, (6) `purgePermissionGrants(exclusive)`, (7) COMMIT. After commit: `invalidateUserPermissions()` + `clearApiTokenResolutionCache()` + an audit `console.log` line (house pattern for admin actions). Response: `{ ok: true, purgedPermissions: string[], removedDeviceAssignments: number, removedSettings: number }`.
  - `plans.ts` execute + retry: before dispatch, load the plan's plugin row; absent → `409 { error: 'Plugin removed — plan cannot execute' }`. Plans are never auto-deleted or auto-cancelled (D4).
  - Webapp: delete button on `Plugins.tsx` (dangerous-confirm dialog, house pattern; confirm text warns the plugin should be stopped first — D10), enabled only when `can('plugins:delete')`; stale badge when `lastSeenAt` is older than 14 days (D8; verify `GET /plugins` serializes `lastSeenAt` — add it if absent).

- [ ] **Step 1: Add the core permission + spec path**, then run `node validate-openapi.cjs` (locate via the CI workflow lines; it must pass — this is the runtime-404 parity guard, Review Focus #10).

- [ ] **Step 2: Implement the route + transaction** per Interfaces. Write the purge-order logic so the transaction rolls back entirely on any failure (grants purged only after the row delete succeeds).

- [ ] **Step 3: Implement the plans 409 gate** (execute + retry).

- [ ] **Step 4: Webapp delete button + stale badge**; extend `Plugins.test.tsx` (vitest) with: delete button hidden without `plugins:delete`; stale badge renders for an old `lastSeenAt`; confirm dialog appears before the call.

- [ ] **Step 5: Run tests + commit**

Run: `cd api && npx jest && cd ../webapp && npx vitest run src/pages/Plugins.test.tsx`
```bash
git add api/src/auth/permissions.ts api/src/routes/plugins.ts api/src/routes/plans.ts openapi/unified-network-manager.openapi.yaml webapp/src/pages/Plugins.tsx webapp/src/pages/Plugins.test.tsx
git commit -m "feat(rbac): DELETE /plugins/:id with grant purge, plan 409 gate, webapp delete + stale badge"
```

---

### Task 6: Webapp — permission-aware actions, grouped picker, orphan surfacing, live refresh

**Files:**
- Modify: `api/src/db.ts` (`getPluginPermissionCatalog` return type — the grouping data is already computed internally at :2788 but dropped; return `{ id, description, pluginName, actions }[]`), `api/src/routes/users.ts` (`GET /permissions` passthrough — additive, backward compatible)
- Modify: `webapp/src/api/client.ts` (`CatalogEntry` :4463 add `requiredPermission?: string`; permissions-response types — re-anchored after PR #375)
- Modify: `webapp/src/auth/permissions.ts` (`actionAllowed`, `refreshStoredPermissions`)
- Modify: `webapp/src/App.tsx` (refresh wiring), `webapp/src/pages/DeviceConfig.tsx`, `webapp/src/components/DeviceActionsCell.tsx`, `webapp/src/pages/Roles.tsx`, `webapp/src/pages/Users.tsx`
- Test: `webapp/src/auth/permissions.actionAllowed.test.ts` (create), extend `Roles`/`DeviceActionsCell` tests where they exist

**Interfaces:**
- Consumes: `can(permission)` (existing, `webapp/src/auth/permissions.ts:45`); `/auth/me` live `effectivePermissions` (Task 3); grouped permissions response (this task's API slice).
- Produces:
  - `webapp/src/auth/permissions.ts`: `export function actionAllowed(entry: { requiredPermission?: string }): boolean` — `!entry.requiredPermission || can(entry.requiredPermission)`; `export async function refreshStoredPermissions(): Promise<void>` — fetches `/auth/me`, writes `effectivePermissions` into the same store `getPermissions()` reads (verify the existing setter name while implementing).
  - `App.tsx`: `useEffect` calling `refreshStoredPermissions()` every 60 s and on `window` `focus`.
  - Gating (D6): every catalog-driven action entry in `DeviceConfig.tsx` (sections, intent pickers, bulk) and `DeviceActionsCell.tsx` (quick actions — existing riskLevel rules stay) renders DISABLED with `title="Requires permission: <id>"` when `!actionAllowed(entry)`.
  - Pickers (`Roles.tsx`, `Users.tsx`): permission checkboxes grouped — "Core" section first, then one section per `pluginName` (from the extended `GET /permissions`); stored ids absent from the served list render as disabled gray chips with hint "Not declared by any installed plugin" (orphan surfacing, Review Focus #1/#8).

- [ ] **Step 1: API slice** — extend `getPluginPermissionCatalog` return + `GET /permissions` passthrough; run `cd api && npx jest` (green = backward compatible).

- [ ] **Step 2: Write the failing webapp tests** — `actionAllowed` (no permission declared → true; declared + `can` false → false; declared + `can` true → true); `DeviceActionsCell` filter (unpermitted quick action not rendered/enabled); picker grouping + orphan chip render (extend or create vitest files following `Plugins.test.tsx` patterns).

- [ ] **Step 3: Run them to verify they fail**, then implement client types, `actionAllowed`, `refreshStoredPermissions`, App wiring, gating, pickers.

- [ ] **Step 4: Run the full webapp suite**

Run: `cd webapp && npx vitest run && npx tsc --noEmit`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add api/src/db.ts api/src/routes/users.ts webapp/src/api/client.ts webapp/src/auth/permissions.ts webapp/src/auth/permissions.actionAllowed.test.ts webapp/src/App.tsx webapp/src/pages/DeviceConfig.tsx webapp/src/components/DeviceActionsCell.tsx webapp/src/pages/Roles.tsx webapp/src/pages/Users.tsx <any new/extended test files>
git commit -m "feat(rbac): permission-aware webapp actions, grouped picker, orphan chips, live permission refresh"
```

---

### Task 7: Reference sweep — ix-truenas + nginxproxymanager

Proves the pattern end-to-end on the largest real plugin (92 action ids; 19 dangerous / 50 write / 23 read by grep count — Step 2 produces the definitive per-action inventory from the live registry, the source of truth) and migrates the only declaring plugin, fixing its dangerous+`:write` conflation (D1/D11). Post-PR-#375 note: five lifecycle actions (containers.stop/start, vms.start/kill/suspend) are factory-generated (`makeBatchLifecycleAction`, stamps `riskLevel: 'write'` once for all five), so a literal grep census reads 19/46/23 while the registry inventory remains 19/50/23 — Step 2's registry-based count stays the source of truth.

**Files:**
- Modify: `plugins/ix-truenas/src/actions.ts` (`createRegistry` at :7172 — re-anchored after PR #375; the file now contains the `makeBatchLifecycleAction` factory, which stamps `riskLevel: 'write'` for containers.stop/start + vms.start/kill/suspend)
- Modify: `plugins/nginxproxymanager/src/actions.ts` (`NPM_REGISTRY = createRegistry` at :382)
- Modify: `plugins/ix-truenas/src/actions.test.ts` / `plugins/nginxproxymanager/src/actions.test.ts` (registry-shape tests)
- Modify: `plugins/ix-truenas/docs/README.md`, `plugins/nginxproxymanager/docs/README.md`

**Interfaces:**
- Consumes: Task 4's `createRegistry(actions, { permissionPrefix })` + its dangerous⇒per-action and destructive-id⇒per-action invariants (`isDestructiveActionId`).
- Produces:
  - **ix-truenas** (`permissionPrefix: 'truenas'`): the 19 dangerous actions → `truenas:<actionId>` each (unique; the SDK invariant enforces). Destructive-id writes → per-action: `vms.kill`, `storage.unmount`, `vms.nic-detach`, `vms.device-detach` (the SDK invariant catches all four — verified write-level 2026-12-27). Audit-promoted writes (rule (c), judgment): `containers.upgrade`, `containers.update`, `images.update` (unrecoverable software replacement), `update.profile.set` (channel change pulls major versions system-wide) → per-action, one-line rationale each in the README. All remaining write actions → `truenas:write`. Borderline kept as write, documented: `vms.stop`/`containers.stop`/`containers.restart` (graceful/availability, recoverable), `storage.mount` (additive), `storage.snapshot` (restore point), `storage.scrub`/`storage.boot-scrub` (I/O load only), `storage.quota-set` (reversible), `storage.disk-online`, `system.clock.sync` (self-healing NTP), `system.timezone.set`, `bootenv.keep` (protective), `alerts.*` (benign), `vms.disk-attach`/`vms.iso-upload`/`images.pull`/`containers.install` (additive). Reads → none.
  - **nginxproxymanager** (`permissionPrefix: 'npm'`): the four non-delete declarations stay `npm:write`; `npm.proxyhost.delete` (dangerous) migrates `npm:write` → `npm:proxyhost.delete` (D11 — fail-closed tightening; README notes the re-grant).
  - Registry-shape tests (both plugins) pin: dangerous ⇒ per-action + unique; `isDestructiveActionId` ⇒ per-action; audit-promoted ids ⇒ per-action; every other write ⇒ exactly `<prefix>:write`; read ⇒ none; and no dangerous/destructive action shares a domain id (the D1 invariant at test level, mirroring the SDK validator).

- [ ] **Step 1: Rebuild the SDK** (Task 4) so the plugins resolve the new `createRegistry` signature.

- [ ] **Step 2: Produce the definitive inventory** — enumerate every action id + riskLevel from the live registry (`registry.listCatalog()`), not grep (grep count and regex pairing disagree slightly: 19/50/23 vs 19/46/22; the registry is the source of truth). Audit every write-level id against the D1 rule of thumb (irreversible data loss / unrecoverable replacement / forced workload termination / security-boundary change ⇒ per-action; reversible, additive, or availability-only ⇒ `:write`); add anything the promotion list missed, with a one-line rationale in the README.

- [ ] **Step 3: Extend the registry-shape tests FIRST** (both plugins, per Interfaces), run to verify they fail, then add the declarations + prefix option to both `createRegistry` calls and the `npm.proxyhost.delete` migration.

- [ ] **Step 4: Run plugin tests + update the two READMEs** (declaration table incl. promotion rationale + borderline notes + the D11 re-grant note for npm delete), then commit:

```bash
cd plugins/ix-truenas && npx jest && cd ../nginxproxymanager && npx jest
git add plugins/ix-truenas/src/actions.ts plugins/ix-truenas/src/actions.test.ts plugins/ix-truenas/docs/README.md plugins/nginxproxymanager/src/actions.ts plugins/nginxproxymanager/src/actions.test.ts plugins/nginxproxymanager/docs/README.md
git commit -m "feat(plugins): truenas permission declarations + npm delete migration (RBAC reference sweep)"
```

- [ ] **Step 5: Carry the audit rule forward** — the follow-up sweep plans (remaining ~33 plugins) reuse the D1 audit checklist, the `isDestructiveActionId` lint, and the registry-shape test pattern; the verified write-level candidate list travels in Out of Scope above.

---

### Task 8: Docs + boundary parity + full verification

**Files:**
- Modify: `docs/PLUGIN-DEVELOPMENT.md` (new "Permission declarations" section)
- Modify: `api/src/auth/permissions.test.ts` (extend)

**Interfaces:**
- Consumes: everything above.
- Produces: documentation of the `permissionPrefix` convention, the granularity rule (D1: three tiers, destructive ⇒ per-action, `DESTRUCTIVE_ID_PATTERN` floor + audit ceiling), and the provenance/removal lifecycle; a boundary test pinning that `plugins:delete` is core and the catalog stays vendor-agnostic.

- [ ] **Step 1: Extend `permissions.test.ts`** — assert `'plugins:delete'` is in `ALL_PERMISSIONS` and `PERMISSION_DESCRIPTIONS`; assert no description string contains a vendor plugin name (house vendor-agnostic pin, if not already covered). Also annotate the existing fixture (`npm.proxyhost.delete` + `npm:write`, :16-19) with a comment that it deliberately simulates a LEGACY catalog: the core parsing helpers stay tolerant of pre-invariant declarations — the D1 invariant is enforced at plugin startup (Task 4), never by the core parsers. Run to green.

- [ ] **Step 2: Write the docs section** — when to declare `requiredPermission`, the prefix convention, the granularity rule (D1: read → none; non-destructive write → `<prefix>:write`; dangerous or destructive-id action → `<prefix>:<actionId>`, never shared), the audit obligation for new plugins (rule-of-thumb checklist), what removal purges (D2/D3), and the fail-fast behavior (Task 4).

- [ ] **Step 3: Full verification sweep**

Run: `cd api && npx jest && cd ../webapp && npx vitest run && npx tsc --noEmit && cd ../packages/plugin-sdk && npx jest && node ../../validate-openapi.cjs` (adjust the validator path per the CI workflow)
Expected: all green.

- [ ] **Step 4: Commit**

```bash
git add api/src/auth/permissions.test.ts docs/PLUGIN-DEVELOPMENT.md
git commit -m "docs(rbac): permission declaration guide + boundary test parity"
```

---

## Self-Review Notes (author)

- **Coverage:** approved remedies 1–4 + live resolution map to Tasks 4 (namespacing + D1 invariant), 1+5 (provenance + removal), 2 (tolerant validation), 3 (live resolution), 6 (webapp surfacing), 7 (proof sweep + npm delete migration), 8 (docs/parity). D1 was revised 2026-12-27 after user review (":write must not gate dangerous actions") — the revision is structural (SDK startup invariant + audited promotion list + verified fleet candidate list), not a later migration; D11 flags the fail-closed re-grant cost.
- **Type consistency:** `invalidateUserPermissions`/`clearApiTokenResolutionCache` (Task 3) are the names Tasks 5's mutation routes call; `permissionsSourcedExclusivelyBy`/`purgePermissionGrants`/`removePermissionSources` (Task 1) are Task 5's purge sequence; `actionAllowed` (Task 6) is used by both webapp gating sites; `validatePermissionDeclarations`/`isDestructiveActionId`/`createRegistry` opts (Task 4) are what Task 7 consumes; the D1 rule + promotion list appear identically in Flagged Decisions, Task 4's validator tests, Task 7's registry-shape tests, and Task 8's docs. Checked across all Interfaces blocks.
- **Proportion:** bodies are omitted wherever signatures + tests determine them; the two largest bodies (`cachedResolve`, the purge transaction) are pinned by tests/ordering rather than transcribed.
- **Known verify-while-implementing points** (flagged inline, low risk): identity field feeding `plugins.name` (Task 1); execute/retry exact route paths (Task 5); `device_plugins`/`plugin_settings` plugin-id column names (Task 5); `GET /plugins` `lastSeenAt` serialization (Task 5); webapp permission-store setter name (Task 6); SDK test command (Task 4); validator script path (Task 5/8).
- **Scalability claim check (Task 3):** hot path = one `Map` lookup per request; per user per 5 s = user row + role rows (both indexed); `getEffectivePermissions`/`getPluginPermissionCatalog` (full-catalog scans) stay off the request path; both caches carry the 512-entry growth guard. As plugins grow 10×, per-request cost is unchanged — only validation/picker paths grow linearly, and those are admin-frequency.
