# RBAC Permission Picker: Bulk Select, Filter, Copy-from — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the duplicated 100+ checkbox permission pickers on the Roles/Users pages with one shared `PermissionPicker` component offering tri-state section checkboxes, master select-all/clear, a filter box, and copy-from-role/user.

**Architecture:** A new `webapp/src/components/PermissionPicker.tsx` owns the picker (sections via the existing `groupPermissionCatalog`, orphan chips via `findOrphanPermissions`); the three existing forms (Roles create/edit — one form, Users create + edit) swap their inline markup for the component. Copy-from sources are built by each page (roles + users, effective-set semantics for users via a new pure helper in `auth/permissions.ts`). No API, OpenAPI, or grant-model changes — stored grants stay explicit id lists.

**Tech Stack:** React + TypeScript + Vite + Tailwind (webapp only), vitest + jsdom + @testing-library.

**Spec:** `docs/superpowers/specs/2027-01-01-rbac-picker-bulk-select-design.md`

## Global Constraints

- Work happens in the worktree `/opt/data/UnifiedNetworkManager-wt/rbac-picker-bulk-select` (branch `feat/rbac-picker-bulk-select`, based on origin/main `21d9bc47`). Never touch the shared checkout `/opt/data/UnifiedNetworkManager` (another session is mid-task there).
- Fresh worktree has NO install artifacts. Before the first gate run: `cd webapp && npm install --legacy-peer-deps --no-audit --no-fund` (loop on flaky egress). `npm install` rewrites `webapp/package-lock.json` — restore with `git checkout -- webapp/package-lock.json` before staging; install artifacts are never staged.
- All vitest/tsc commands run from `webapp/` (that's where the configs live).
- House test rules (skill `unm-webapp-frontend`): every rendering test file needs an explicit `afterEach(cleanup)`; jsdom docblock `// @vitest-environment jsdom`; vitest does NOT typecheck — run the tsc/build gate separately; the terminal guard may refuse one-shot `npm run build` as a long-lived process — rerun with `background=true` + log file, never conclude the build is broken.
- Design language: control classes come from `webapp/src/components/styles.ts` constants (`fieldCls`, `fieldCompactCls`, `btnSecondaryCls`, …); never hardcode hex; 12px (`text-xs`) is the text floor; never a bare `border`.
- Stage files explicitly by path — never `git add -A`. Commit messages conventional (`feat(webapp): …`). Per-task commits below are part of executing this plan; the plan doc itself is committed first on explicit commit authorization.
- No API route, OpenAPI spec, or permission-id changes anywhere in this plan.

## Review Focus

The failure modes most likely to bite an admin using this UI; each is pinned by a named test in the owning task.

1. **Inverted tri-state**: a section checkbox in the partial state must render `indeterminate` and its click must SELECT ALL (not deselect). Classic tri-state bug. → Task 2, test "tri-state cycle + indeterminate".
2. **Filter-scoped toggle under-granting**: with a filter active, a section checkbox must still select the WHOLE section — a user who filtered to one row and clicks the header expects everything; scoping to visible rows silently under-grants. → Task 2, test "section toggle ignores filter".
3. **Asymmetric bulk semantics**: Select all is ADDITIVE (union of current value + every catalog id, orphans included); Clear empties the ENTIRE draft including orphan ids. Surprising unless pinned. → Task 2, tests "Select all is additive" / "Clear removes orphan ids".
4. **Stale copy hint**: copy-from REPLACES the draft (never merges) and shows "Copied N permissions from <label> — review and save"; any subsequent manual edit clears the hint. → Task 3, tests "copy replaces + hint" / "manual edit clears hint".
5. **Copy-menu reach and self-exclusion**: the Roles page copy menu degrades to roles-only when `GET /users` fails (caller lacks `users:read`) with no error surface; every form excludes the entity currently being edited from its own menu. → Task 4, tests "degrades to roles-only" / "excludes role being edited".
6. **Integration compatibility contract**: `Roles.permissions.test.tsx` (checkbox accessible names matching permission ids, orphan chip markup `span[aria-disabled="true"]` + hint text, Core-first section order) and `Users.test.tsx` must pass UNCHANGED after the component swap — re-run their files in Tasks 4, 5 and the full suite in Task 6.

## Plan-time resolutions (ambiguities the spec leaves open)

- **Copy strings pinned**: filter placeholder `Filter permissions…`; buttons `Select all` / `Clear`; copy select placeholder `Copy from…`; empty-filter state `No permissions match "<filter>".` (with the literal filter text); copy hint `Copied ${n} permissions from ${label} — review and save`.
- **Section counts always visible** (`0/N` included) — predictable and testable; no conditional hiding.
- **Toolbar buttons** use `btnSecondaryCls`; the filter input uses `fieldCls` (compact variant acceptable if the toolbar row gets cramped — builder's call, both are house constants).
- **The Roles page `usersQuery` shares the query key `['users']`** with the Users page — react-query dedupes identical keys into one fetch; no cost when both pages are open.
- **No special-casing for an empty catalog** — toolbar + empty scroll area + orphan chips render unconditionally; the pages only render the picker when the catalog query has resolved (existing `catalog &&` guards stay).
- **`apply` funnel**: every manual mutation (row toggle, section toggle, select all, clear) goes through one internal `apply(next)` that also clears the copy hint; the copy path calls `onChange` directly and sets the hint. This is what makes resolution "hint clears on manual edit" fall out structurally.

---

### Task 1: `effectivePermissionIds` pure helper

**Files:**
- Modify: `webapp/src/auth/permissions.ts` (append after `findOrphanPermissions`, ~line 140)
- Create: `webapp/src/auth/permissions.effective.test.ts` (precedent: `permissions.actionAllowed.test.ts` — pure unit, no jsdom)

**Interfaces:**
- Consumes: nothing (new).
- Produces: `effectivePermissionIds(user: { roles: string[]; permissions: string[] }, catalogRoles: { name: string; permissions: string[] }[] | undefined): string[]` — the deduped union (explicit grants first in stored order, then role-derived in role order), the same union the API computes at login. Tasks 4/5 rely on this exact name/signature.

- [ ] **Step 1: Write the failing test** in `permissions.effective.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { effectivePermissionIds } from './permissions';

describe('effectivePermissionIds', () => {
  it('unions explicit grants with role-derived permissions, deduped', () => {
    const user = { roles: ['viewer', 'admin'], permissions: ['devices:read', 'extra:direct'] };
    const catalogRoles = [
      { name: 'viewer', permissions: ['devices:read', 'users:read'] }, // devices:read dup
      { name: 'admin', permissions: ['users:write'] },
    ];
    expect(effectivePermissionIds(user, catalogRoles)).toEqual([
      'devices:read', 'extra:direct', 'users:read', 'users:write',
    ]);
  });
  it('ignores unknown role names and tolerates undefined catalogRoles', () => {
    const user = { roles: ['ghost'], permissions: ['devices:read'] };
    expect(effectivePermissionIds(user, undefined)).toEqual(['devices:read']);
    expect(effectivePermissionIds(user, [])).toEqual(['devices:read']);
  });
});
```

- [ ] **Step 2: Run to verify it fails**

Run: `cd webapp && npx vitest run src/auth/permissions.effective.test.ts`
Expected: FAIL — `effectivePermissionIds` is not exported.

- [ ] **Step 3: Implement** in `webapp/src/auth/permissions.ts`:

```ts
/**
 * The permission set a user effectively holds: explicit grants ∪ every grant
 * of the roles they carry (same union the API computes at login). Pure —
 * takes the role list from the served catalog; unknown role names are
 * ignored. Single owner of this computation: Users.tsx and the picker
 * copy-from both call it.
 */
export function effectivePermissionIds(
  user: { roles: string[]; permissions: string[] },
  catalogRoles: { name: string; permissions: string[] }[] | undefined,
): string[] {
  const out: string[] = [...user.permissions];
  const seen = new Set(out);
  for (const role of catalogRoles ?? []) {
    if (!user.roles.includes(role.name)) continue;
    for (const p of role.permissions) {
      if (!seen.has(p)) { seen.add(p); out.push(p); }
    }
  }
  return out;
}
```

- [ ] **Step 4: Run to verify it passes**

Run: `cd webapp && npx vitest run src/auth/permissions.effective.test.ts`
Expected: PASS (2 tests).

- [ ] **Step 5: Commit**

```bash
git add webapp/src/auth/permissions.ts webapp/src/auth/permissions.effective.test.ts
git commit -m "feat(webapp): effectivePermissionIds — single owner of the explicit∪role-derived union"
```

---

### Task 2: `PermissionPicker` component — tri-state sections, select-all/clear, filter, orphan chips

**Files:**
- Create: `webapp/src/components/PermissionPicker.tsx`
- Create: `webapp/src/components/PermissionPicker.test.tsx` (scaffolding precedent: `DeviceScopeEditor.test.tsx` — jsdom docblock, explicit `afterEach(cleanup)`)

**Interfaces:**
- Consumes: `groupPermissionCatalog(permissions: PermissionCatalogItem[]): PermissionSection[]` and `findOrphanPermissions(selected: string[], catalog: PermissionCatalogItem[]): string[]` from `../auth/permissions` (both exist, unchanged); `PermissionCatalogItem` type from the same module.
- Produces: `PermissionPicker` named export with props `{ value: string[]; onChange: (next: string[]) => void; catalog: PermissionCatalogItem[] }` (Task 3 adds `copySources?`; Tasks 4/5 consume). Internal contract the tests pin: section checkbox accessible name contains the section name + `n/total`; row checkboxes keep accessible names matching their permission id (label wraps input + id text — existing page tests query `getByRole('checkbox', { name: /devices:read/ })`).

- [ ] **Step 1: Write the failing test** `PermissionPicker.test.tsx`. Fixtures: catalog with 2 core ids (`devices:read`, `users:read`), 1 npm-plugin id (`devices:reboot`), 1 fw-plugin id (`firewall:write`). Render `<PermissionPicker value={...} onChange={onChange} catalog={...} />` with `onChange = vi.fn()`. Tests (assertion-level; write the bodies):

  1. *renders sections Core-first with counts* — `screen.findByText('Core')` precedes `npm-plugin`/`fw-plugin` (DOCUMENT_POSITION, as in Roles.permissions.test.tsx); each section header shows `0/2`, `0/1`, `0/1`; row checkboxes findable by `getByRole('checkbox', { name: /devices:read/ })`.
  2. *tri-state cycle + indeterminate* — with `value=['devices:read']` (Core partial): the Core section checkbox `.indeterminate === true` (native property, set via ref/effect — jsdom supports it; NOT an attribute). Click Core checkbox → `onChange` called with `['devices:read','users:read']` (selects the rest of the section). Click again → `onChange` called with `[]` (section cleared). With `value=[]`, click → all 4 catalog ids.
  3. *Select all is additive* — `value=['ghost:perm']`, click `Select all` → `onChange` called with an array containing `ghost:perm` AND every catalog id (order: existing value first).
  4. *Clear removes orphan ids* — `value=['ghost:perm','devices:read']`, click `Clear` → `onChange` called with `[]`.
  5. *section toggle ignores filter* — type `reboot` into the filter input: only the `devices:reboot` row renders, core/fw sections hidden; click the npm-plugin section checkbox → `onChange` receives the full value union with `devices:reboot` (whole-section semantics), NOT scoped to the filter.
  6. *filter empty state* — type `zzz` → `No permissions match "zzz".` renders; no row checkboxes.
  7. *orphan chips* — `value=['ghost:perm']` renders `getByText('ghost:perm', { selector: 'span[aria-disabled="true"]' })` + the hint text `Not declared by any installed plugin` (markup copied verbatim from the current Roles.tsx orphan block so the page tests keep matching).

- [ ] **Step 2: Run to verify it fails**

Run: `cd webapp && npx vitest run src/components/PermissionPicker.test.tsx`
Expected: FAIL — module `../components/PermissionPicker` not found.

- [ ] **Step 3: Implement `PermissionPicker.tsx`**

- Props interface exactly as in the Interfaces block; named export.
- Local state: `filter` (string), and (from Task 3) the copy hint — Task 2 has no hint.
- Internal `apply(next: string[])`: calls `onChange(next)`; every manual path (row toggle, section toggle, Select all, Clear) goes through it.
- Sections: `groupPermissionCatalog(catalog)`; header row = `<label>` wrapping the tri-state checkbox + section-name span (own text node — page tests do `findByText('Core')`) + count span `{selected}/{total}` (always rendered).
- Tri-state checkbox: `checked` = all section ids in value; `indeterminate` = some-but-not-all, assigned in a ref/effect (`el.indeterminate = partial`); `onChange` = section toggle: if all selected → remove section ids from value, else → union value with section ids (whole section, filter ignored).
- Toolbar: filter input (`fieldCls`, placeholder `Filter permissions…`) + `Select all` / `Clear` buttons (`btnSecondaryCls`). Select all → `apply` with `[...new Set([...value, ...catalog.map(p => p.id)])]`... careful: preserve value order first, then append missing catalog ids (test 3 pins existing-value-first). Clear → `apply([])`.
- Row filter: `p.id` or `p.description` case-insensitively includes the filter; sections with zero visible rows hidden; all-hidden → the pinned empty-state string.
- Scroll container `max-h-64 overflow-y-auto` INSIDE the component (pages drop theirs); orphan chips below the sections, markup verbatim from Roles.tsx lines ~245-258.
- Row labels keep `<label title={p.description}>` wrapping checkbox + id + description span (accessible-name contract).
- Design tokens only; reuse the class strings the current page markup uses (they are token-based) plus the styles.ts constants for the new controls.

- [ ] **Step 4: Run to verify it passes**

Run: `cd webapp && npx vitest run src/components/PermissionPicker.test.tsx`
Expected: PASS (7 tests).

- [ ] **Step 5: Commit**

```bash
git add webapp/src/components/PermissionPicker.tsx webapp/src/components/PermissionPicker.test.tsx
git commit -m "feat(webapp): PermissionPicker — tri-state sections, select-all, filter, orphan chips"
```

---

### Task 3: Copy-from sources in `PermissionPicker`

**Files:**
- Modify: `webapp/src/components/PermissionPicker.tsx`
- Modify: `webapp/src/components/PermissionPicker.test.tsx`

**Interfaces:**
- Consumes: Task 2's component + `apply` funnel.
- Produces: exported type `PermissionCopySource { key: string; label: string; permissions: string[] }` and optional prop `copySources?: PermissionCopySource[]`. `key` doubles as the `<option value>`; `permissions` is copied as-is (pages pre-compute effective sets for user sources — Task 1's helper). Tasks 4/5 construct these.

- [ ] **Step 1: Write the failing tests** (append to `PermissionPicker.test.tsx`):

  1. *copy replaces + hint* — `copySources=[{ key: 'role:admin', label: 'admin', permissions: ['devices:read','users:write'] }]`, `value=['devices:read']` (partial overlap — merge would keep both): select the option → `onChange` called with EXACTLY `['devices:read','users:write']` (replace, not merge/union) and the hint `Copied 2 permissions from admin — review and save` renders; the select resets to the `Copy from…` placeholder.
  2. *manual edit clears hint* — after a copy, toggle any row checkbox → `onChange` fires (normal path) and the hint text is gone from the DOM.
  3. *no sources → no control* — render without `copySources` (and with `copySources=[]`): no element with the `Copy from…` option exists.

- [ ] **Step 2: Run to verify the new tests fail**

Run: `cd webapp && npx vitest run src/components/PermissionPicker.test.tsx`
Expected: the 3 new tests FAIL (`PermissionCopySource` not exported / no select rendered); Task 2's 7 still pass.

- [ ] **Step 3: Implement**

- Export `PermissionCopySource`; add `copySources?: PermissionCopySource[]` to props.
- Toolbar gains a native `<select>` (`fieldCompactCls` — house precedent: `CaInvitesPanel.tsx:255`) rendered only when `copySources` is non-empty: first option `value=""` → `Copy from…`, then one `<option key={s.key} value={s.key}>{s.label}</option>`.
- On change: find source by value → call `onChange(source.permissions)` DIRECTLY (bypasses the hint-clearing `apply`), then set local hint state `Copied ${source.permissions.length} permissions from ${source.label} — review and save`, then reset the select to `""`. `apply` clears the hint (set it to `null` at the top of `apply`).
- Hint renders next to the toolbar (`text-xs text-secondary`), own text node.

- [ ] **Step 4: Run to verify all pass**

Run: `cd webapp && npx vitest run src/components/PermissionPicker.test.tsx`
Expected: PASS (10 tests).

- [ ] **Step 5: Commit**

```bash
git add webapp/src/components/PermissionPicker.tsx webapp/src/components/PermissionPicker.test.tsx
git commit -m "feat(webapp): PermissionPicker copy-from sources with replace semantics"
```

---

### Task 4: Roles page integration

**Files:**
- Modify: `webapp/src/pages/Roles.tsx` (fieldset body ~lines 214-259; imports line 8; queries near line 25)
- Modify: `webapp/src/pages/Roles.permissions.test.tsx` (mock list + new tests)

**Interfaces:**
- Consumes: `PermissionPicker`, `PermissionCopySource` from `../components/PermissionPicker`; `effectivePermissionIds` from `../auth/permissions`; `api.users()` (exists: `apiFetch<User[]>('/users')`, server-gated on `users:read`); `User`/`Role` types from `../api/client`.
- Produces: nothing for later tasks except the working page.

- [ ] **Step 1: Extend the page-test scaffolding first (RED infrastructure)** — in `Roles.permissions.test.tsx`: add `users: fn()` to the `apiMock` object AND to the typed key union; in `beforeEach` add `apiMock.users.mockResolvedValue([{ id: 'u1', username: 'alice', roles: [], permissions: ['devices:read'], twoFactorEnabled: false } as User]);` (import `type User`). No test changes yet — this just keeps the existing suite green once the page calls `api.users`.

- [ ] **Step 2: Write the failing integration tests** (append to `Roles.permissions.test.tsx`):

  1. *copy menu lists roles and users* — click `New role` → a `Copy from…` select exists; `getByRole('option', { name: 'operator' })` (the fixture role) and `getByRole('option', { name: 'alice' })` are present.
  2. *degrades to roles-only when users fetch fails* — `apiMock.users.mockRejectedValue(new Error('403'))` → after the form opens, the select exists, `operator` is listed, `alice` is NOT, and no error text about users renders (the roles list and picker still work).
  3. *excludes the role being edited* — click `Edit operator` → the select lists `alice` but NOT an `operator` option.

- [ ] **Step 3: Run to verify they fail**

Run: `cd webapp && npx vitest run src/pages/Roles.permissions.test.tsx`
Expected: the 3 new tests FAIL (no copy select yet); the 4 pre-existing tests still PASS.

- [ ] **Step 4: Integrate** in `Roles.tsx`:

- Add `const usersQuery = useQuery({ queryKey: ['users'], queryFn: api.users });` (same key as Users.tsx — dedupe; default retry policy from `queryPolicy` applies; a rejected query simply yields `undefined` data → roles-only menu, no error surface).
- Build the sources memo: roles from `rolesQuery.data ?? []` filtered `r.name !== editingName`, mapped to `{ key: `role:${r.name}`, label: r.name, permissions: r.permissions }`; users from `usersQuery.data ?? []` mapped to `{ key: `user:${u.id}`, label: u.username, permissions: effectivePermissionIds(u, catalog?.roles) }`. Type: `PermissionCopySource[]`.
- Replace the fieldset's inner content (scroll div + sections + orphan block) with `<PermissionPicker value={draftPermissions} onChange={setDraftPermissions} catalog={catalog.permissions} copySources={copySources} />`; keep the `<fieldset>`, legend, and helper paragraph.
- Imports: ADD `PermissionPicker`, `type PermissionCopySource`, `effectivePermissionIds`; REMOVE `groupPermissionCatalog`, `findOrphanPermissions` from the `../auth/permissions` import (the component owns them now — `tsconfig` has `noUnusedLocals: false`, the build will NOT catch a leftover).
- The user fixture in the copy sources uses `effectivePermissionIds` — pin with one assertion inside test 1 if convenient (alice's copied set = her explicit grants ∪ role grants; with `roles: []` that's just her explicit list — the component test already pins replace semantics, so no extra component-level pin needed).

- [ ] **Step 5: Run the file to verify**

Run: `cd webapp && npx vitest run src/pages/Roles.permissions.test.tsx`
Expected: PASS (7 tests: 4 pre-existing + 3 new).

- [ ] **Step 6: Commit**

```bash
git add webapp/src/pages/Roles.tsx webapp/src/pages/Roles.permissions.test.tsx
git commit -m "feat(webapp): Roles page uses PermissionPicker with role/user copy sources"
```

---

### Task 5: Users page integration (create + edit forms)

**Files:**
- Modify: `webapp/src/pages/Users.tsx` (create fieldset ~lines 424-446; edit fieldset ~lines 670-700; local `effectivePermissions` helper ~line 203; imports line 11)
- Modify: `webapp/src/pages/Users.test.tsx` (new tests)

**Interfaces:**
- Consumes: `PermissionPicker`, `PermissionCopySource`, `effectivePermissionIds` (Task 1); `usersQuery` + `catalog.roles` (both already on the page).
- Produces: nothing for later tasks except the working page.

- [ ] **Step 1: Write the failing integration tests** (append to `Users.test.tsx`; fixtures already include `groupScopedUser` alice with role `viewer`, `bypassUser` bob with role `admin`, and `catalog.roles` viewer/admin):

  1. *edit form: picker + self-excluding copy menu* — click `getByRole('button', { name: 'Edit alice' })` (aria-label pinned at Users.tsx:305) → the edit dialog shows the picker (row checkbox `/devices:read/` findable) and the `Copy from…` select lists options `viewer`, `admin`, `bob` but NOT `alice` (self excluded).
  2. *create form lists everyone* — open the create form via the new-user control (verify its accessible name in the DOM first — the `canCreate && !showCreate` block at ~line 362) → the select lists `alice` and `bob` (nothing is being edited, no exclusion).
  3. *user source copies the effective set* — in the edit dialog, select `bob` in the copy menu → `updateUser` is NOT called yet (draft state), but the picker's checked checkboxes now reflect bob's EFFECTIVE set: explicit `[]` ∪ his `admin` role grants = `devices:read`, `devices:all`, `users:read`, `users:write` — exactly four checked checkboxes (NOT his empty explicit list). Pin via per-id `toBeChecked` on the catalog ids — implementer picks the exact query; the assertion is the checked SET, not the mechanism.

- [ ] **Step 2: Run to verify they fail**

Run: `cd webapp && npx vitest run src/pages/Users.test.tsx`
Expected: the 3 new tests FAIL (inline markup has no copy select); the 2 pre-existing scope tests still PASS.

- [ ] **Step 3: Integrate** in `Users.tsx`:

- Replace the local `effectivePermissions` helper BODY with a delegation: `new Set(effectivePermissionIds(row, catalog?.roles))` (keep the wrapper — its `Set` return feeds `isServiceOnly`/`isDeviceRestricted`/the service-only hint unchanged).
- Build one `copySources` list for the page: roles from `catalog?.roles ?? []` → `{ key: `role:${r.name}`, label: r.name, permissions: r.permissions }`; users from `usersQuery.data ?? []` → `{ key: `user:${u.id}`, label: u.username, permissions: effectivePermissionIds(u, catalog?.roles) }`. In the EDIT form filter out `u.id === editingId` (roles need no exclusion — roles are never "being edited" here); the CREATE form uses the unfiltered list.
- Both fieldsets swap their inner content for `<PermissionPicker value={createPermissions} onChange={setCreatePermissions} …/>` (create) and `<PermissionPicker value={draftPermissions} onChange={setDraftPermissions} …/>` (edit); keep legend + the edit form's service-only hint block OUTSIDE the picker (it reads `effectivePermissions(editingUser)` — unchanged).
- Imports: ADD `PermissionPicker`, `type PermissionCopySource`, `effectivePermissionIds`; REMOVE `groupPermissionCatalog`, `findOrphanPermissions` IF unused after the swap (grep the file — `toggleInList` stays, the roles checkboxes at ~line 419 still use it).

- [ ] **Step 4: Run the file to verify**

Run: `cd webapp && npx vitest run src/pages/Users.test.tsx`
Expected: PASS (5 tests: 2 pre-existing + 3 new).

- [ ] **Step 5: Commit**

```bash
git add webapp/src/pages/Users.tsx webapp/src/pages/Users.test.tsx
git commit -m "feat(webapp): Users page create/edit use PermissionPicker with copy sources"
```

---

### Task 6: Dead-code gate, full suite, build gate

**Files:**
- None created; verification-only (fix commits only if a gate fails — explicit paths, conventional message).

**Interfaces:**
- Consumes: everything above.
- Produces: the verified branch.

- [ ] **Step 1: Dead-code gate** — grep for symbols the integration orphaned:

Run from repo root: `grep -rn "groupPermissionCatalog\|findOrphanPermissions" webapp/src/pages/ ; grep -n "noUnusedLocals" webapp/tsconfig.json`
Expected: NO matches under `webapp/src/pages/` (both helpers live only in `components/PermissionPicker.tsx` + `auth/permissions.ts` + tests now). Any leftover import in an edited page → remove it and amend that task's commit scope into a small fix commit. (`noUnusedLocals: false` confirmed — the build will not catch these.)

- [ ] **Step 2: Full webapp suite, sequentially** (contention rule — default parallelism flakes on this box):

Run: `cd webapp && npx vitest run --maxWorkers=1`
Expected: all green, including `Roles.permissions.test.tsx` (7), `Users.test.tsx` (5), `PermissionPicker.test.tsx` (10), `permissions.effective.test.ts` (2) UNCHANGED. Isolate-and-rerun any file the diff never touched that flakes (house rule: re-run in isolation, then note it).

- [ ] **Step 3: Typecheck/build gate** (vitest does not typecheck):

Run: `cd webapp && npx tsc --noEmit` then `npm run build` — capture the real exit code (`out=$(cmd 2>&1); rc=$?`); if the terminal guard refuses `npm run build` as a long-lived process, rerun with `background=true` + log file and read the verdict from the log (house rule 22 — a refused one-shot build is not a broken build).
Expected: exit 0, no TS errors in touched files.

- [ ] **Step 4: Tree hygiene** — `git status` in the worktree: `package-lock.json` restored (`git checkout -- webapp/package-lock.json` if npm rewrote it), no stray files, nothing unstaged that belongs to this plan.

- [ ] **Step 5: Report** — fresh gate numbers for the batch record (per house rule: quoted from THIS run, never copied): suite totals, the four new/updated test files, build verdict. Do NOT commit the report anywhere unless authorized.

---

## Out of scope (unchanged from the spec)

- Wildcard/`*` grant semantics, role presets, live permission resolution, auto-backfill of new plugin permissions into non-admin roles, any API/OpenAPI change, DeviceScope changes.