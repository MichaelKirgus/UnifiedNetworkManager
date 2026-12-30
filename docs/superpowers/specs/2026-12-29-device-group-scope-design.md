# Device-group device scope — make "member of a group" a real access rule (design)

## Intent and why

RBAC device scope (`users.deviceScope` / `roles.deviceScope`, enforced in `api/src/deviceAccess.ts`) matches three dimensions today — `siteIds`, `tags`, `deviceIds` — unioned across the caller's own rules and every role's rules. The device-groups rollout Phase 5 (commit `17468c0b`, 2026-12-04) added a fourth dimension, `groupIds`, everywhere **except** the enforcement core:

- ✅ `DeviceScope.groupIds` in the interface; `validateDeviceScopeField` accepts and persists it; `mergeDeviceScopes` merges it (`api/src/deviceAccess.ts`).
- ✅ Webapp `DeviceScopeEditor` renders a working "Groups" picker on the Users and Roles pages; its "Unrestricted" checkbox already accounts for `groupIds`.
- ✅ The automations engine has resolved group membership for a while (`api/src/automations/engine.ts` scope matcher, `api/src/automations/actions.ts` `resolveScopeDeviceIds`) — the reference implementation for matching semantics.
- ❌ `parseDeviceScope` **drops** `groupIds` (copies only siteIds/tags/deviceIds).
- ❌ `isScopeEmpty` does not count `groupIds`.
- ❌ The device snapshot (`DeviceRowLite`) carries no `groupId`; the `allowedDeviceIds` matching loop checks only site/tag.
- ❌ `PUT /device-groups/:id/members` never calls `invalidateDeviceAccessCache()`.
- ❌ OpenAPI `DeviceScope` and `AutomationDeviceScope` schemas never listed `groupIds`.

Consequence: an admin who selects **only groups** in the shipped UI produces `{groupIds:[…]}`, which parses to `{}` → `isScopeEmpty` → treated as unrestricted → **the account sees every device**. A fail-open reachable through shipped UI. The fleet-management win this feature is for — grant access to a group instead of N devices — is exactly what the half-shipped surface promises but does not deliver.

This design completes the wiring: a security fix and a feature completion in one atomic change.

## Goals

1. `groupIds` enforced as a fourth ANY-match scope dimension; the union model, live ~5 s resolution, `devices:all` bypass, and fail-closed error behavior are unchanged.
2. The fail-open is closed: a group-only scope is restricted, never unrestricted.
3. Group-membership changes take effect immediately (invalidation house pattern), bounded by the existing 5 s TTLs even if an invalidation is ever missed.
4. Spec + list-summary parity: OpenAPI schemas list `groupIds`; Roles/Users scope summaries recognize a group-only restriction.
5. Zero behavior change for existing prod accounts (probe-verified below: no groups exist; no account carries any scope rule).

## Non-goals / anti-goals

- **Nested / transitive groups** — `devices.groupId` is single-valued and groups have no parent; "member of" means direct membership. Nesting would be a separate future extension.
- **New permission ids** — this is the device-scope axis; `groups:read` / `groups:write` already gate group management (`api/src/auth/permissions.ts:124-125`).
- **Per-action RBAC** — the `feat/fine-grained-rbac` draft (permissions axis) is orthogonal: it cites `deviceAccess.ts` only as a cache-pattern precedent and touches none of these files. Either lands first safely.
- **FK validation of scope rules** — scope strings are free-form today (a dangling `siteIds`/`deviceIds` entry matches nothing, fail-closed); a deleted group's id in a scope behaves identically. No new validation.
- **MCP changes** — the bridge inherits the full API stack as a scoped user; the OpenAPI fix flows into generated tool schemas automatically.
- **Pre-existing unscoped enumerations** — `applications.ts` / `documentedHosts.ts` do not consult `allowedDeviceIds` (grep-verified at draft time); they are equally unscoped today with respect to site/tag scopes. This work neither creates nor fixes that posture; flagged for a separate audit.
- **Schema / migration changes** — `devices.groupId` and the scope JSON already exist; this change is read-path only.
- **Feature flag** — the surface is already half-shipped and the UI already promises enforcement ("Changes apply to existing sessions within ~5 s"); a flag would preserve the fail-open.

## Constraints

- The `deviceAccess.ts` performance model is invariant: devices snapshot (TTL 5 s) + per-user allowed-id cache (TTL 5 s) + unbounded-growth guard (512) + fail-closed on lookup errors + 404-not-403 on `:deviceId` routes. Adding one snapshot column stays inside the model; no new per-request query axis.
- **Atomicity**: parse + isEmpty + snapshot + matching land in ONE change. Parse without the isEmpty fix leaves group-only scopes unrestricted; isEmpty without parse is a no-op (a parsed scope never carries groupIds); matching without parse does nothing. Every partial landing is broken in some direction.
- The `{}` = unrestricted convention is preserved (pre-feature accounts keep full visibility).
- OpenAPI parity CI gate (`validate-openapi.cjs`, plugin-tests.yml); request bodies are strictly validated at runtime, responses are not.
- api jest `--maxWorkers=2`, webapp vitest `--maxWorkers=1` (container memory ceilings).
- Commits only on explicit user authorization; stage explicit paths, never `git add -A`.

## Approaches considered

- **A — complete the wiring at the single chokepoint (recommended).** Add `groupId` to the snapshot, preserve `groupIds` in parse, count it in isEmpty, match it in `allowedDeviceIds`, invalidate on membership change, fix spec + summaries. Every consumer benefits at once because all of them funnel through `allowedDeviceIds`: `requireDeviceAccess` (devices.ts ×24, diagnostics.ts ×1), direct `allowedDeviceIds` callers (networks, mail, updates, securityChecks, securityEvents, plans, counts, cve, dnsQueries, logs, topology, wlan, auth, deviceDiagnostics), plus `filterByDeviceScope` / `buildDeviceScopeFilter` (networks.ts). Small diff; reuses the proven union/live/cache model and the automations matcher semantics.
- **B — live per-request group-membership subquery (no snapshot column).** Rejected: violates the documented performance model ("no per-request permission queries"; snapshot + per-user cache), adds a query axis to the auth hot path for no benefit.
- **C — revert the Phase-5 scaffolding (strip groupIds from UI/validator), ship group scope later.** Rejected: removes a shipped UI capability, leaves the fail-open in place until removal lands, and is more churn than completion.
- **D — model groups as tags (auto-tag members).** Rejected: conflates two identities (renames/duplicate tags break the mapping); groups are first-class entities with HA source anchors, tags stay user-free-form.

## Design

### 0. Live probe (run 2026-12-29 — recorded; re-run before ship)

Read-only prod MCP probes at draft time:

| Probe | Result |
|---|---|
| `get_device_groups` | `[]` — no device groups exist |
| `get_users` | `admin` deviceScope `{}` (+`devices:all`); `hermes-agent` `{}` (+`devices:all`) |
| `get_roles` | `admin` `{}` (+`devices:all`); `agents` `{}` (+`devices:all`) |

**Conclusion:** no account stores `groupIds`, and no scoped (non-`devices:all`) account exists → the fail-open is latent, and the tightening is behavior-neutral in prod today. Zero migration, zero data fixup.

Re-run before ship (accounts may have been created since draft): the same three MCP reads; DB fallback `SELECT id, "deviceScope" FROM users` / `… FROM roles`. Degradation path: if a group-only-scoped account appears before ship, the fix flips it from unrestricted to group-only — still the correct (fail-closed) direction, but notify that account's owner first.

### 1. Enforcement core (`api/src/deviceAccess.ts`)

- `DeviceRowLite` (:52): add `groupId: string | null`. `getDeviceSnapshot` column selection: add `groupId: true` and carry it through the row mapping.
- `parseDeviceScope` (:85): clean and copy `record.groupIds` exactly like `deviceIds` (dropped when empty).
- `isScopeEmpty` (:136): add `&& (scope.groupIds?.length ?? 0) === 0` — **closes the fail-open**.
- `allowedDeviceIds` (:211): build `groupSet = new Set(scope.groupIds ?? [])`; extend the row loop so a row matches when `row.groupId !== null && groupSet.has(row.groupId)`, alongside the existing site/tag conditions. Semantics mirror the automations matcher (`engine.ts`: `device.groupId && groupIds.includes(device.groupId)`).
- Unchanged: `validateDeviceScopeField`, `mergeDeviceScopes`, `canAccessDevice`, `filterByDeviceScope`, `invalidateDeviceAccessCache`, both TTLs, the growth guard, the fail-closed catch, and the `devices:all` bypass.
- `filterByDeviceScope` has zero callers today (dead-code export, grep-verified) — left as-is; every live consumer funnels through `allowedDeviceIds` and inherits group matching.
- API tokens inherit automatically: `resolveApiTokenPayload` stamps `sub: user.id` (`api/src/auth/apiTokens.ts:190`) and token requests resolve scope through the same `allowedDeviceIds` path — no token-specific handling.
- Matching semantics, pinned: a device matches when its `groupId` is in the scope's `groupIds`; a device with `groupId = null` never matches a group rule; a group with zero members matches nothing (restricted-to-nothing, never unrestricted); a dangling/deleted group id matches nothing (fail-closed, same as dangling siteIds today).

### 2. Cache invalidation (`api/src/routes/deviceGroups.ts`)

- `PUT /device-groups/:id/members` (:254): call `invalidateDeviceAccessCache()` (import from `../deviceAccess`) after the member-update loops. House pattern: devices.ts create/patch/clone/delete/bulk-delete already invalidate on every mutation; the device-side `groupId` change (PATCH /devices/:id, `validateGroupRef` at :189) is already covered there — the membership route is the only mutation path missing invalidation.
- `DELETE /device-groups/:id` (:309): refuses with 409 while any device references the group → no orphan-member path; a group-row-only delete needs no invalidation (scope rules holding the deleted id match nothing).
- `PATCH /device-groups/:id` (:187): metadata only (name/description/siteId/sourceDeviceId) — no `devices.groupId` change, no invalidation.

### 3. OpenAPI parity (`openapi/unified-network-manager.openapi.yaml`)

- `DeviceScope` schema (~:14436): add `groupIds: { type: array, items: { type: string } }` with description "Visible devices belonging to ANY of these device groups"; mention groups in the schema-level description.
- `AutomationDeviceScope` (~:20026): add `groupIds` and fix the description ("site id, tag, group or explicit id") — the engine has resolved groupIds since Phase 5 but the spec never caught up. Drift repair, not a contract change: neither schema sets `additionalProperties: false`, so the runtime validator already tolerates the field the webapp sends.
- Propagation: both schemas are `$ref`'d at 14 sites across role/user and automation request bodies, and MCP tool schemas are generated from the spec (`mcp/src/specTools.ts`) — the field reaches every body and the MCP surface without further edits.
- No route/path changes; re-run `validate-openapi.cjs` locally before push (CI parity gate).

### 4. Webapp scope summaries (`webapp/src/pages/Roles.tsx`, `Users.tsx`)

Both list surfaces render "unrestricted" for a group-only scope — the same bug family as the API side:

- `Roles.tsx` Scope column (~:105): the "—" early-return and the tooltip count check only `siteIds/tags/deviceIds`; add `groupIds` to both.
- `Users.tsx` `isDeviceRestricted` (~:214): add `s.groupIds?.length` to the boolean.
- `DeviceScopeEditor` (:68, :135): **no change** — picker and unrestricted logic are already group-aware and unit-tested (`DeviceScopeEditor.test.tsx` covers the Groups dimension).
- `RuleBuilderDialog` `ScopeEditor`: **no change** — already group-aware (automations side).

### 5. Tests

- **New `api/src/deviceAccess.test.ts`** (no dedicated test file exists for this module today; house mock pattern: full-export db factory, cf. `deviceViews.test.ts`):
  - `parseDeviceScope`: preserves non-empty `groupIds`; drops empty/absent; survives corrupt JSON.
  - `isScopeEmpty`: a group-only scope is NOT empty — **the fail-open regression pin**.
  - `allowedDeviceIds`: member device allowed; non-member denied; `groupId = null` device denied under a group rule; empty group → empty allowed set (restricted, not unrestricted); group rule unions with site/tag/device rules; `devices:all` → `null`; `{}` → `null`; db error → fail-closed empty set.
  - Invalidation: after `invalidateDeviceAccessCache()`, a device whose `groupId` moved resolves under its new group's rules.
- `api/src/utils/deviceScope.test.ts`: **unchanged** — it mocks `allowedDeviceIds`; group logic lives upstream of it.
- deviceGroups invalidation: no route-HTTP harness exists for `deviceGroups.ts` — use the source-level wiring-test precedent (`api/src/routes/devices.cacheBust.test.ts`: readFileSync + regex asserting the import + call wiring) to pin that `PUT /device-groups/:id/members` calls `invalidateDeviceAccessCache()`.
- Webapp: extend `Roles.permissions.test.tsx` to pin that a group-only scope renders the restricted badge, not "—". `Users.tsx` has no existing page-test file — builder picks the minimal approach (new small test, or extract `isDeviceRestricted` as a testable export) and pins the same behavior.
- CI: `validate-openapi.cjs` parity; api jest `--maxWorkers=2`; webapp vitest `--maxWorkers=1`.

## Rollout

Single atomic change on `feat/device-group-scope` (worktree off `origin/main` @ `1233e327`). No feature flag, no migration, no data fixup (probe §0). Deploy = normal API + webapp release. Prod impact at deploy: none until an admin creates groups and scoped accounts; from that point the Groups picker enforces as advertised. Sequencing: orthogonal to `feat/fine-grained-rbac` (draft, unmerged) — no file overlap; either order is safe.

## Left to the builder

- Users-page test approach: new minimal test file vs. extracting `isDeviceRestricted` as a testable export (no Users page test exists today).
- Exact test names within the deviceAccess.test.ts case list.
- Keep user-facing copy accurate: with invalidation, membership changes apply immediately in practice; the "~5 s" TTL promise stays true as the worst case.