# RBAC permission picker: bulk select, filter, copy-from (design)

Short design for a small change — no API or grant-model changes; webapp only.

## Intent & why

The fine-grained RBAC migration (merged: `feat/rbac-plugin-migration`, `feat/fine-grained-rbac`) made plugins declare permissions per action (dangerous/destructive → `<plugin>:<actionId>`, other writes → `<plugin>:write`). The served catalog is now ~70 core ids + plugin-derived ids — **100+ checkboxes** in the Roles/Users permission pickers. Granting "all actions" to a role currently means ticking 100+ boxes by hand in a `max-h-64` scroll list. The picker markup is also duplicated across three forms (Roles create/edit, Users create/edit), each with section grouping (`groupPermissionCatalog`) and orphan-chip rendering (`findOrphanPermissions`) but no bulk affordances.

## Goals

- Allow all actions with one click: master select-all/clear-all + per-section tri-state checkboxes.
- Keep 100+ items navigable: filter box over id + description.
- Let a role/user start from an existing role's or user's permissions ("copy from…").
- One shared component so all three forms behave identically.

## Non-goals

- No wildcard/`*` grant semantics (approach C — rejected: changes role validation, JWT expansion, provenance machinery for a snapshot-avoidance benefit that the admin-role backfill already covers for the admin case).
- No role presets/templates (approach B — rejected: bundles drift as plugins add permissions; a third copy of "what full access means").
- No future-proofing of snapshot grants: permissions declared by plugins AFTER a select-all are not auto-granted to custom roles. Accepted — explicit-grant lists are snapshots by design; the discovery backfill remains admin-only.
- No API, OpenAPI, or grant-model changes. Stored grants stay explicit id lists.

## Constraints

- House conventions: design-language style constants (`fieldCls` etc. from `components/styles.ts`), vitest + jsdom page/component tests, `npm run build` as a separate gate from vitest, install via `npm install --legacy-peer-deps`.
- The picker data is already loaded by all three forms (`['permissionCatalog']` query; Users forms additionally have `users` + `catalog.roles`). No new endpoints.
- `GET /users` is gated on `users:read` — the copy-from surface on the Roles page must degrade (roles-only) when that query fails.

## Approaches considered

- **A. Tri-state section checkboxes + master select-all + filter — CHOSEN.** Pure webapp, no semantic change; the classic permission-picker pattern.
- **B. Role presets/templates — rejected.** See non-goals.
- **C. Wildcard sentinel grant — rejected.** See non-goals.
- **D. Copy-from role/user — CHOSEN as an addition to A.** Cheap, no semantic change; the natural companion when tuning roles.

## Design

### 1. New shared component `webapp/src/components/PermissionPicker.tsx`

Props: `value: string[]`, `onChange: (next: string[]) => void`, `catalog: PermissionCatalogItem[]`, plus an optional `copySources` prop (see §3) and the scroll container (`max-h-64 overflow-y-auto`) moved inside.

Renders, top to bottom:

1. **Toolbar row**: filter input (`fieldCls`, placeholder "Filter permissions…", matches id + description case-insensitively) + `Select all` / `Clear` buttons + optional copy-from control (§3).
2. **Sections** via existing `groupPermissionCatalog(catalog)` — Core first, then per-plugin, first-seen order (unchanged helper):
   - Section header: tri-state checkbox + section name + live count `n/total selected`.
   - Tri-state semantics: unchecked → click selects all in section; fully checked → click clears all; partial → `indeterminate` (native property via ref/effect; not an attribute) → click selects all.
   - **Toggle scope is the WHOLE section, never the filtered subset** — the filter only hides rows; a section with zero visible rows is hidden entirely. Predictable and matches the GitHub-style picker.
3. **Orphan chips**: `findOrphanPermissions(value, catalog)` rendered under the list (disabled, "Not declared by any installed plugin") — moves the existing per-page rendering into the component so all three forms stay consistent.

Filter/select-all operate on the full catalog regardless of filter state (decided — see above). Select-all selects every catalog id; orphans are not selectable (they are not in the catalog).

### 2. Page integration (three forms)

- `Roles.tsx` create + edit forms and `Users.tsx` create + edit forms replace their inline fieldset bodies with `<PermissionPicker>`. The surrounding `<fieldset>`/legend and helper copy stay at the page level.
- Dead code gate: after integration, grep for the removed inline symbols (`groupPermissionCatalog`/`findOrphanPermissions` imports, `toggleInList` usages that served only the picker) — `tsconfig` has `noUnusedLocals: false`, the build will NOT catch leftovers.

### 3. Copy-from (D)

- Control: a small "Copy from…" button/menu in the toolbar row, listing **roles** (name + description) and, when available, **users** (username).
- Source semantics — the permission set copied is what the source CAN do (its effective set), not necessarily what is stored on it:
  - Role source → the role's stored `permissions` (roles have no explicit/derived split).
  - User source → `effectivePermissions(user)` = explicit grants ∪ role-derived, the same union the API computes at login. The Users page already has this computation (`effectivePermissions` helper in `Users.tsx`); the Roles page needs `api.users()` + the same union over `catalog.roles`. Rationale: copying explicit-only would copy a fraction of what the admin sees on the Users page; the copy is meant to capture the source's real reach. Consequence (accepted): role-derived grants become explicit grants on the target — they survive later role changes, which is the point of copying reach.
- **Replace semantics**: choosing a source REPLACES the current draft selection, with an inline hint ("Copied N permissions from <source> — review and save"). Draft-only state, so nothing is persisted until submit.
- Degradation: the users list is fetched with the page's existing `usersQuery` where present; on the Roles page add an `api.users()` query — if it fails (e.g. no `users:read`), the menu shows roles only (silent degradation, no error banner).
- Self-exclusion: the menu excludes the entity currently being edited (copying from self is a no-op that risks confusion).

### 4. Decisions made by the builder-side author (flagged for review)

- Replace-vs-merge for copy: **replace** (predictable; the draft is unsaved, and merge would make the hint counts ambiguous). Cost if wrong: an admin who wanted a merge must re-tick — one click with select-all to recover.
- Effective-set (not explicit-only) for user sources: see §3.
- Whole-section toggle scope under an active filter: see §1.
- Sticky section headers inside the scroll box: optional polish, left to the builder; not required.

## Testing strategy

- New `PermissionPicker.test.tsx` (component, jsdom): tri-state cycle (empty→all→indeterminate→none), count rendering, filter hides non-matching rows + empty sections while section toggle still selects the whole section, select-all/clear-all, orphan chips render for unknown stored ids, copy-from replace + hint + roles-only degradation when the users query fails.
- Page tests: verify the three forms still render/save through the picker (existing Roles/Users tests should pass untouched unless they assert picker internals — builder checks; any assertion on the old inline markup moves into the component test).
- Gates: `npx vitest run` for touched files, then the full webapp suite (`--maxWorkers=1` per house contention rule), `tsc --noEmit` / `npm run build` separately (vitest does not typecheck).
- No OpenAPI impact (no request/response shape changes) — the CI parity gate is not triggered; builder confirms no spec edit needed.

## Out of scope

- Live permission resolution / revocation liveness (orthogonal RBAC option C from the enforcement map — separate feature).
- Auto-backfill of new plugin permissions into non-admin roles.
- DeviceScope changes.