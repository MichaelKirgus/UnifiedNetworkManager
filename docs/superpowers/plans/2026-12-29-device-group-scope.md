# Device-Group Device Scope Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make device-group membership a real RBAC device-scope dimension — an account scoped to `{groupIds:[…]}` sees exactly the group's members, closing the fail-open where a group-only scope parsed to "unrestricted".

**Architecture:** The enforcement core (`api/src/deviceAccess.ts`) already accepts, validates, merges and persists `groupIds`; this plan completes the read path: preserve `groupIds` in `parseDeviceScope`, count it in `isScopeEmpty`, carry `groupId` in the devices snapshot, and match it in the `allowedDeviceIds` loop — the single chokepoint every consumer funnels through. Cache invalidation joins `PUT /device-groups/:id/members`; OpenAPI schemas and the two webapp scope summaries come into parity.

**Tech Stack:** TypeScript, Express + Drizzle/postgres, jest (api), React + Vite + vitest (webapp), OpenAPI 3 spec with CI parity gate (`validate-openapi.cjs`).

**Spec:** `docs/superpowers/specs/2026-12-29-device-group-scope-design.md` (same branch; the binding authority — conflicts resolve against it).

## Global Constraints

- **Spec is binding.** Every behavior below is pinned by the spec; this plan only decides file/task placement, names, and test code.
- **Atomicity:** ALL FIVE Task-1 edits (DeviceRowLite, snapshot columns, parse, isEmpty, matching loop) land in ONE commit. No partial landing ships — each subset is broken in some direction (spec §Constraints).
- **Commits only on explicit user authorization.** The Commit steps below carry the proposed message; when running unattended, stop at each Commit step and present the staged diff instead of committing. Never `git add -A` — stage explicit paths only.
- **Work only in the worktree** `/opt/data/UnifiedNetworkManager-wt/device-group-scope` (branch `feat/device-group-scope`, off `origin/main` @ `1233e327`). Never touch `/opt/data/UnifiedNetworkManager` (another session's dirty checkout).
- **Performance model invariant:** `SNAPSHOT_TTL_MS`/`ALLOWED_CACHE_TTL_MS` = 5 s, growth guard (`allowedCache.size > 512 → clear()`), fail-closed catch (`Set()` on db error), `{}` = unrestricted convention, `devices:all` bypass. None of these change.
- **No new permission ids, no schema/migration changes, no feature flag, no FK validation of scope ids.**
- **Do not touch:** `api/src/automations/*` (already group-aware — reference matcher only), `webapp/src/components/DeviceScopeEditor.tsx`, `webapp/src/pages/RuleBuilderDialog.tsx` (already group-aware), `applications.ts`/`documentedHosts.ts` (pre-existing unscoped enumerations — flagged separately in the spec, out of scope).
- **Out of scope:** nested/transitive groups, per-action RBAC (`feat/fine-grained-rbac` — orthogonal, no file overlap), Devices-page group filter (already works).
- **Test commands:** api — `cd api && npx jest <paths> --maxWorkers=2` (NEVER vitest in api); webapp — `cd webapp && npx vitest run <paths> --maxWorkers=1`; typecheck gate — `cd webapp && npm run build` (vitest does not typecheck); OpenAPI parity — from the worktree root: `NODE_PATH=/opt/data/UnifiedNetworkManager/node_modules node validate-openapi.cjs`. Never raise the worker caps (container memory ceiling).

## Review Focus

Failure modes the spec implies that no single task's happy path would catch — each line is pinned by a named test in the owning task:

1. **Group-only scope reads as unrestricted** (the original fail-open) → Task 1: `isScopeEmpty` group-only case + `allowedDeviceIds` "group-only scope is not treated as unrestricted" case.
2. **One of the five core edits missing** (partial wiring) → Task 1: one pin per leg — parse preserves, isEmpty counts, snapshot carries `groupId` (implied by member-matching), loop matches, union intact.
3. **Stale grants after a device moves groups** (until TTL) → Task 1: invalidation-semantics case; Task 2: route wiring pin.
4. **Over-tightening** — `{}` accounts or `devices:all` accounts losing visibility → Task 1: "empty scope stays unrestricted" + "devices:all bypasses" cases.
5. **Fail-closed regression** — a db outage accidentally granting instead of denying → Task 1: "db error fails closed to empty set" case.
6. **Union broken by the new leg** — site/tag/device rules ignored when groups are present → Task 1: "union with site/tag rules" + "role scope unions with user scope" cases.
7. **Webapp mislabels a group-only scope as "—" (unrestricted)** → Task 4: Roles + Users badge tests.
8. **OpenAPI drift** — CI parity gate or generated MCP tool schemas missing the field → Task 3: validator run + 14 `$ref` propagation (spec §3).

---

### Task 1: Enforcement core — the atomic security fix

**Files:**
- Modify: `api/src/deviceAccess.ts` — `DeviceRowLite` (:52), `parseDeviceScope` (:85-115), `isScopeEmpty` (:136-142), `getDeviceSnapshot` (:163-176), `allowedDeviceIds` matching loop (:229-236)
- Test: `api/src/deviceAccess.test.ts` (new — no dedicated test file exists for this module)

**Interfaces:**
- Consumes: existing exports only — `parseDeviceScope`, `isScopeEmpty`, `allowedDeviceIds`, `mergeDeviceScopes`, `invalidateDeviceAccessCache`, `UNRESTRICTED_PERMISSION`, `DeviceScope` (already carries `groupIds?: string[]`).
- Produces: **no new exports.** Behavior changes later tasks/consumers rely on: `parseDeviceScope` preserves non-empty `groupIds`; `isScopeEmpty` counts `groupIds`; `allowedDeviceIds` admits devices whose `groupId` is in the scope's `groupIds`; internal `DeviceRowLite` carries `groupId: string | null`.

- [ ] **Step 1: Write the failing test** — create `api/src/deviceAccess.test.ts`.

DB mock per the house `jest.mock` full-export-factory pattern (cf. `api/src/utils/deviceViews.test.ts`). `resolveEffectiveScope` builds `eq()`/`inArray()` against `schema` column refs; the mocked finders ignore the where clause and drizzle stores binds as Params without serializing, so plain markers suffice:

```ts
jest.mock('./db', () => {
  const devicesFindMany = jest.fn(async (_opts?: unknown) => [] as unknown[]);
  const usersFindFirst = jest.fn(async (_opts?: unknown) => null as unknown);
  const rolesFindMany = jest.fn(async (_opts?: unknown) => [] as unknown[]);
  return {
    __mock: { devicesFindMany, usersFindFirst, rolesFindMany },
    db: {
      query: {
        devices: { findMany: devicesFindMany },
        users: { findFirst: usersFindFirst },
        roles: { findMany: rolesFindMany },
      },
    },
    schema: { users: { id: 'users.id' }, roles: { name: 'roles.name' } },
  };
});
```

If the installed drizzle version rejects non-Column binds at `eq()`/`inArray()` construction, define the two refs with `drizzle-orm/pg-core` `text()` columns inside the factory instead (they are never serialized).

Fixtures and helpers:

```ts
import {
  allowedDeviceIds, isScopeEmpty, parseDeviceScope, invalidateDeviceAccessCache,
} from './deviceAccess';
import type { Request } from 'express';

const mocks = (jest.requireMock('./db') as any).__mock;

const ROWS = [
  { id: 'd1', siteId: null, tags: ['t1'], groupId: 'g1' },
  { id: 'd2', siteId: null, tags: [], groupId: null },
  { id: 'd3', siteId: 's1', tags: [], groupId: null },
];

function reqFor(sub: string, permissions: string[] = ['devices:read']): Request {
  return { user: { sub, permissions } } as unknown as Request;
}

/** Scope the single user 'u1' carries; roles stay empty unless a test adds them. */
function setUser(deviceScope: unknown, roles = '[]'): void {
  mocks.usersFindFirst.mockResolvedValue({ id: 'u1', roles, deviceScope });
}
```

Every `allowedDeviceIds` test must call `invalidateDeviceAccessCache()` in `beforeEach` (module-level caches persist across tests in one file).

Write these cases — the first four as code (the pins that matter most), the rest as named cases with the stated assertion:

```ts
describe('parseDeviceScope', () => {
  it('preserves non-empty groupIds (deduped, empty strings dropped)', () => {
    expect(parseDeviceScope({ groupIds: ['g1', 'g1', ''] })).toEqual({ groupIds: ['g1'] });
  });

  it('drops absent/empty groupIds', () => {
    expect(parseDeviceScope({ groupIds: [] })).toEqual({});
    expect(parseDeviceScope({ siteIds: ['s1'] })).toEqual({ siteIds: ['s1'] });
  });

  it('survives corrupt JSON', () => {
    expect(parseDeviceScope('{not json')).toEqual({});
  });
});

describe('isScopeEmpty', () => {
  it('a group-only scope is NOT empty — fail-open regression pin', () => {
    expect(isScopeEmpty({ groupIds: ['g1'] })).toBe(false);
  });

  it('an empty scope is empty', () => {
    expect(isScopeEmpty({})).toBe(true);
  });
});
```

```ts
describe('allowedDeviceIds', () => {
  it('group rule admits members only — end-to-end fail-open pin', async () => {
    setUser('{"groupIds":["g1"]}');
    mocks.devicesFindMany.mockResolvedValue(ROWS);
    const allowed = await allowedDeviceIds(reqFor('u1'));
    expect(allowed).toBeInstanceOf(Set);          // NOT null — a group-only scope is restricted
    expect(allowed!.has('d1')).toBe(true);
    expect(allowed!.has('d2')).toBe(false);       // groupId = null never matches
    expect(allowed!.has('d3')).toBe(false);
  });

  it('union with site/tag rules — the new leg does not shadow the old ones', async () => {
    setUser('{"siteIds":["s1"],"groupIds":["g1"]}');
    mocks.devicesFindMany.mockResolvedValue(ROWS);
    const allowed = await allowedDeviceIds(reqFor('u1'));
    expect(allowed!.has('d1')).toBe(true);        // via group
    expect(allowed!.has('d3')).toBe(true);        // via site
    expect(allowed!.has('d2')).toBe(false);
  });
```

Remaining named cases (same setup pattern; assert exactly what each line states):

- `devices:all bypasses — returns null` — `reqFor('u1', ['devices:all'])`, any scope → `null`.
- `empty scope stays unrestricted` — `setUser('{}')` → `null` (pre-feature accounts keep visibility).
- `empty group → empty allowed set, not null` — `{"groupIds":["g-none"]}` → `Set` of size 0 (restricted-to-nothing).
- `role scope unions with user scope` — user `deviceScope '{}'`, `roles '["operator"]'`, `rolesFindMany → [{ deviceScope: '{"groupIds":["g1"]}' }]` → allowed `{d1}`. (This also covers the API-token path: tokens resolve through the same `resolveEffectiveScope` → `allowedDeviceIds` chain, `sub: user.id` — no token-specific handling exists.)
- `db error fails closed to an empty set` — `devicesFindMany.mockRejectedValue(new Error('down'))` → resolves `Set` size 0, does not throw, does not return `null`.
- `invalidateDeviceAccessCache drops per-user caches` — resolve once (populate), flip `devicesFindMany` to return `d1` with `groupId: 'g2'`, resolve again → still the OLD set (cache proven); call `invalidateDeviceAccessCache()`; resolve again → empty set (d1 moved out of g1).

- [ ] **Step 2: Run test to verify it fails**

Run: `cd api && npx jest src/deviceAccess.test.ts --maxWorkers=2`
Expected: FAIL — `isScopeEmpty({groupIds:['g1']})` returns `true`; the group cases return `null` or empty sets (parse strips `groupIds`).

- [ ] **Step 3: Implement the five edits in `api/src/deviceAccess.ts`** (one commit — atomicity)

1. `DeviceRowLite` (:52): add `groupId: string | null;`.
2. `getDeviceSnapshot` (:163): add `groupId: true` to the `columns` selection and `groupId: r.groupId` to the row mapping; update the function's doc comment (`id + siteId + tags + groupId`).
3. `parseDeviceScope` (:85): after the `deviceIds` lines add `const groupIds = clean(record.groupIds);` and `if (groupIds.length > 0) scope.groupIds = groupIds;`.
4. `isScopeEmpty` (:136): append `&& (scope.groupIds?.length ?? 0) === 0` — **closes the fail-open**.
5. `allowedDeviceIds` (:229): add `const groupSet = new Set(scope.groupIds ?? []);` beside `siteSet`/`tagSet`, and extend the row condition to
   `(row.siteId !== null && siteSet.has(row.siteId)) || row.tags.some((t) => tagSet.has(t)) || (row.groupId !== null && groupSet.has(row.groupId))`.

Unchanged: `validateDeviceScopeField`, `mergeDeviceScopes`, `canAccessDevice`, `filterByDeviceScope` (dead-code export — leave as-is), `invalidateDeviceAccessCache`, both TTLs, the 512 guard, the fail-closed catch, the `devices:all` bypass.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd api && npx jest src/deviceAccess.test.ts --maxWorkers=2`
Expected: PASS, all cases green.

- [ ] **Step 5: Commit** (gated — see Global Constraints)

```bash
git add api/src/deviceAccess.ts api/src/deviceAccess.test.ts
git commit -m "fix(api): enforce device-scope groupIds — close the group-only fail-open"
```

### Task 2: Membership-change cache invalidation

**Files:**
- Modify: `api/src/routes/deviceGroups.ts` — import block (:11-17) + `PUT /device-groups/:id/members` handler (:254)
- Test: `api/src/routes/deviceGroups.invalidate.test.ts` (new — source-level wiring pin per the `devices.cacheBust.test.ts` precedent; there are no route-level HTTP tests in this repo)

**Interfaces:**
- Consumes: `invalidateDeviceAccessCache` (existing export, `api/src/deviceAccess.ts`); nothing from Task 1's new code.
- Produces: nothing for later tasks — this is a terminal behavior fix.

- [ ] **Step 1: Write the failing test** — pure source-level test, no app imports, no db mock needed:

```ts
import fs from 'node:fs';
import path from 'node:path';

const src = fs.readFileSync(path.join(__dirname, 'deviceGroups.ts'), 'utf8');

it('imports invalidateDeviceAccessCache from ../deviceAccess', () => {
  expect(src).toMatch(/import\s*\{[^}]*invalidateDeviceAccessCache[^}]*\}\s*from\s*'\.\.\/deviceAccess'/);
});

it('PUT members invalidates the device-access cache after membership writes', () => {
  expect(src).toMatch(
    /router\.put\('\/device-groups\/:id\/members'[\s\S]*?invalidateDeviceAccessCache\(\)/,
  );
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd api && npx jest src/routes/deviceGroups.invalidate.test.ts --maxWorkers=2`
Expected: FAIL — no import, no call.

- [ ] **Step 3: Implement** in `api/src/routes/deviceGroups.ts`

Add `invalidateDeviceAccessCache` to the existing `../deviceAccess` import (or create the import if the route file does not yet import from it). Inside the PUT members handler, call `invalidateDeviceAccessCache();` **immediately after the two membership update loops** (the `toUngroup` loop and the assignment loop), before `const members = await groupMembers(id);` — that placement covers every `devices.groupId` write on all response paths; the later `sourceDeviceId` update does not affect device scope.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd api && npx jest src/routes/deviceGroups.invalidate.test.ts --maxWorkers=2`
Expected: PASS.

- [ ] **Step 5: Commit** (gated)

```bash
git add api/src/routes/deviceGroups.ts api/src/routes/deviceGroups.invalidate.test.ts
git commit -m "fix(api): invalidate device-access cache on group membership changes"
```

### Task 3: OpenAPI parity

**Files:**
- Modify: `openapi/unified-network-manager.openapi.yaml` — `DeviceScope` schema (~:14436-14456), `AutomationDeviceScope` (~:20026-20035)

**Interfaces:**
- Consumes: nothing. Produces: the `groupIds` property visible to all 14 `$ref` sites (role/user + automation request bodies) and to MCP tool-schema generation (`mcp/src/specTools.ts`).

- [ ] **Step 1: Add `groupIds` to both schemas**

In `DeviceScope` and in `AutomationDeviceScope`, add beside `deviceIds`:

```yaml
          groupIds:
            type: array
            items:
              type: string
            description: Visible devices belonging to ANY of these device groups.
```

Update both schema-level descriptions to include groups (e.g. "…site id, tag, group or explicit device id…"). House schema style: `{ type: string, nullable: true }` where nullable applies; these arrays are optional, not nullable.

- [ ] **Step 2: Verify the parity gate**

Run from the worktree root: `NODE_PATH=/opt/data/UnifiedNetworkManager/node_modules node validate-openapi.cjs`
Expected: exit 0, no parity errors.

- [ ] **Step 3: Commit** (gated)

```bash
git add openapi/unified-network-manager.openapi.yaml
git commit -m "docs(openapi): list groupIds in DeviceScope and AutomationDeviceScope schemas"
```

### Task 4: Webapp scope summaries

**Files:**
- Modify: `webapp/src/pages/Roles.tsx` — Scope column renderer (~:101-115); `webapp/src/pages/Users.tsx` — `isDeviceRestricted` predicate (~:214-219) + badge tooltip (~:271)
- Test: `webapp/src/pages/Roles.permissions.test.tsx` (extend), `webapp/src/pages/Users.test.tsx` (new)

**Interfaces:**
- Consumes: nothing from Tasks 1-3 (independent webapp surface).
- Produces: both list surfaces render a group-only scope as the "device-restricted" badge instead of "—".

- [ ] **Step 1: Write the failing Roles test** — extend `Roles.permissions.test.tsx` following its existing fixture/`beforeEach`/`renderPage` pattern (scaffolding already mocks `api.groups`):

```tsx
const groupScopedRole: Role = {
  name: 'group-operator',
  description: 'Scoped by device group only',
  permissions: ['devices:read'],
  deviceScope: { groupIds: ['g1'] },
};

it('renders a group-only scope as device-restricted, not "—" (fail-open parity pin)', async () => {
  apiMock.roles.mockResolvedValue([groupScopedRole]);
  renderPage();
  expect(await screen.findByText('device-restricted')).toBeTruthy();
  const badge = screen.getByText('device-restricted').closest('span');
  expect(badge?.getAttribute('title')).toContain('1 group(s)');
});
```

(Also assert the inverse in the same style: a role with `deviceScope: {}` still renders "—".)

- [ ] **Step 2: Write the failing Users test** — create `Users.test.tsx` by copying the `Roles.permissions.test.tsx` scaffolding verbatim (`// @vitest-environment jsdom`, Layout mock, api-client mock via `importActual` spread, `renderPage` helper, ResizeObserver polyfill, localStorage permission seeding) and enumerating the api methods the Users page actually calls: `grep -oE 'api\.[a-zA-Z]+' webapp/src/pages/Users.tsx | sort -u` — add each to `apiMock` (at minimum: the users list, `permissionCatalog`, `sites`, `devices`, `groups`, `me`). Fixtures: user A with `deviceScope: { groupIds: ['g1'] }` and effective permissions without `devices:all` → badge renders with a `1 group(s)` tooltip; user B with `deviceScope: { groupIds: ['g1'] }` AND `devices:all` → NO badge (bypass wins).

- [ ] **Step 3: Run tests to verify they fail**

Run: `cd webapp && npx vitest run src/pages/Roles.permissions.test.tsx src/pages/Users.test.tsx --maxWorkers=1`
Expected: FAIL — both surfaces render "—"/no badge for group-only scopes.

- [ ] **Step 4: Implement**

`Roles.tsx` Scope column (~:105):

```tsx
if (!s.siteIds?.length && !s.tags?.length && !s.deviceIds?.length && !s.groupIds?.length)
  return <span className="text-faint">—</span>;
```

and extend the tooltip: `…, ${s.deviceIds?.length ?? 0} device(s), ${s.groupIds?.length ?? 0} group(s).`

`Users.tsx` `isDeviceRestricted` (~:218):

```tsx
return Boolean(s.siteIds?.length || s.tags?.length || s.deviceIds?.length || s.groupIds?.length);
```

and the same tooltip addition at ~:271.

- [ ] **Step 5: Run tests + typecheck**

Run: `cd webapp && npx vitest run src/pages/Roles.permissions.test.tsx src/pages/Users.test.tsx --maxWorkers=1` → PASS.
Run: `cd webapp && npm run build` → tsc + vite build clean.

- [ ] **Step 6: Commit** (gated)

```bash
git add webapp/src/pages/Roles.tsx webapp/src/pages/Users.tsx webapp/src/pages/Roles.permissions.test.tsx webapp/src/pages/Users.test.tsx
git commit -m "fix(webapp): recognize group-only device scopes in Users and Roles summaries"
```

### Task 5: Full verification + review package

**Files:** none modified (verification only; fixups go back to the owning task's commit style as a follow-up commit, gated).

- [ ] **Step 1: Targeted api suites**

Run: `cd api && npx jest src/deviceAccess.test.ts src/utils/deviceScope.test.ts src/routes/devices.cacheBust.test.ts src/routes/deviceGroups.invalidate.test.ts --maxWorkers=2`
Expected: all PASS.

- [ ] **Step 2: Full api sweep**

Run: `cd api && npx jest --maxWorkers=2`
Expected: green. If anything fails, check it against the `origin/main` baseline first (worktree off the same commit — a failure present on both is pre-existing, not ours).

- [ ] **Step 3: Webapp sweep + typecheck**

Run: `cd webapp && npx vitest run --maxWorkers=1` then `npm run build`. Expected: green.

- [ ] **Step 4: OpenAPI parity**

Run: `NODE_PATH=/opt/data/UnifiedNetworkManager/node_modules node validate-openapi.cjs` (worktree root). Expected: exit 0.

- [ ] **Step 5: Prod re-probe (spec §0 — re-run before ship)**

Re-run the three read-only prod MCP reads: `get_device_groups`, `get_users`, `get_roles`. Expected: still no groups and no scoped accounts (or: if a group-only-scoped account appeared since draft, notify that account's owner BEFORE deploy — the fix flips it from unrestricted to group-only, the correct fail-closed direction).

- [ ] **Step 6: Review package**

Run: `git log --oneline origin/main..HEAD` + `git diff origin/main --stat`. Present the commit list and diffstat to the user for review. No push without explicit authorization.

## Self-review notes (written with the plan)

- **Spec coverage:** spec §1 → Task 1; §2 → Task 2; §3 → Task 3; §4 → Task 4; §5 tests distributed across Tasks 1/2/4 (deviceAccess unit suite, wiring pin, webapp badges); §0 probe → Task 5 Step 5; Rollout/atomicity → Global Constraints + Task 1 single commit. No spec requirement without a task.
- **Ordering/interface variants:** Task 2 consumes only the pre-existing `invalidateDeviceAccessCache` export — it is code-independent of Task 1 and safe to land before or after it (worst case without Task 1: membership changes propagate via the 5 s TTL, the documented degradation). Tasks 3 and 4 are independent surfaces. Task 5 last.
- **Type consistency:** `DeviceRowLite.groupId: string | null` (Task 1 edit + mock rows use `groupId: string | null`); `DeviceScope.groupIds?: string[]` pre-exists; mock factory shape identical across all Task 1 cases; webapp `deviceScope` fixtures use the generated `DeviceScope` type from `api/client` (already carries `groupIds`).
- **Proportion:** plan ≈ spec length; test bodies given only for the pins that carry the security argument (fail-open, member-matching, union) plus the two wiring tests; remaining cases are named assertions.