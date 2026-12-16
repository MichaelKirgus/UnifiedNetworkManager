# Delete revoked EAP-TLS client certificates — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (native, per user's "plan it and implement") to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let admins permanently delete a revoked EAP-TLS client certificate (freeing its name for re-enrollment and destroying its key material), gated by a new dedicated permission through the 2FA-gated plan workflow.

**Architecture:** New plan action `ca.client-cert.delete` (input `{serial}`) registered in `systemActions.ts`, mapped to a new permission `ca:certs:delete`, executed by a new `deleteWifiCert(serial)` in `ca/mutations.ts` inside one transaction. The serial deliberately stays in `revoked_serials` (FreeRADIUS per-auth enforcement). Webapp gets a Delete button on revoked rows of the Radius page cert table.

**Tech Stack:** TypeScript, Express + drizzle/pg (api), React + vitest + @testing-library (webapp), OpenAPI 3.1 spec (hand-edited via Python script).

**Spec:** `docs/superpowers/specs/2026-12-16-delete-revoked-client-certs-design.md`

## Global Constraints

- No direct REST route for delete — plan workflow only (repo convention for cert mutations).
- `revoked_serials` must NEVER be written (no INSERT/UPDATE/DELETE) by the delete path — negative-asserted in tests.
- Delete refuses any cert whose `status !== 'revoked'`.
- Commits only on explicit user authorization — the plan's commit steps are NOT executed autonomously; stages are reported instead.
- Work happens in worktree `/opt/data/UnifiedNetworkManager-wt/delete-revoked-certs` (branch `feat/delete-revoked-certs`); node_modules copied from the main checkout per the unm-dev-stack skill.
- OpenAPI spec edits: Python insertion script (patch tool's YAML validation rejects the pre-existing file), verified with `node validate-openapi.cjs`.
- api tests: `cd api && npx jest <suite> --runInBand`; gates: `npx tsc --noEmit` + `npx jest` in `api/`, `npx tsc --noEmit` + `npx vitest run` in `webapp/`.

## Review Focus

- Deleting a cert that is NOT revoked must fail cleanly (no partial delete) — pinned by mutations test.
- The deleted serial must remain in `revoked_serials` so FreeRADIUS keeps rejecting the old cert — pinned by the negative SQL assertion in the mutations test.
- Case: serial stored UPPERCASE by step-ca, caller passes lowercase (and vice versa) — pinned by the case-insensitive lookup test.
- Mid-transaction failure (e.g. profile delete throws) must roll back the whole delete — pinned by the rollback test.
- Pending enrollment invites for the deleted serial must not dead-end at redemption — pinned by the invites-revoked assertion.
- Webapp: Delete button must NOT render for issued rows or without `ca:certs:delete` — pinned by the panel test.

---

### Task 1: Permission + executor `deleteWifiCert` (TDD)

**Files:**
- Modify: `api/src/auth/permissions.ts` (after the `ca:passwords:read` entry, ~line 164)
- Modify: `api/src/ca/mutations.ts` (append after `revokeWifiCerts`)
- Test: `api/src/ca/mutations.delete.test.ts` (create)

**Interfaces:**
- Produces: `deleteWifiCert(serial: string): Promise<{ serial: string; name: string; profileDeleted: boolean; invitesRevoked: number }>` (Task 2 imports this); permission id `'ca:certs:delete'` in `PERMISSION_DESCRIPTIONS` (Task 2 maps to it).

- [x] **Step 1: Write the failing test** — `api/src/ca/mutations.delete.test.ts`, pool-mocked (pattern: `revokeReconcile.test.ts`; `jest.mock('uuid')` not needed — mutations.ts imports no uuid; mock `../db` with `{ pool: { query, connect }, db: ... }` and `./stepCaAdmin` with `{ revokeCertificate: jest.fn() }`). Cases:
  1. `rejects a non-revoked cert`: SELECT returns a row with `status:'issued'` → rejects with `/not revoked/`; no DELETE issued.
  2. `deletes a revoked cert + mirrors`: SELECT returns `{id:'r1', name:'alice-phone', cn:'alice', serial:'AB12', status:'revoked'}` → resolves `{serial:'ab12', name:'alice-phone', profileDeleted:true, invitesRevoked:1}`; recorded SQL includes `DELETE FROM wifi_client_certs`, `DELETE FROM ca_certificates`, `DELETE FROM radius_user_profiles`, `UPDATE wifi_cert_invites` with `status = 'revoked'` + reason `certificate deleted`; all inside BEGIN/COMMIT on a dedicated client.
  3. `never touches revoked_serials`: every recorded SQL statement (client + pool) must not match `/revoked_serials/i`.
  4. `throws on unknown serial`: SELECT returns `[]` → rejects `/No WiFi client certificate/`.
  5. `matches serial case-insensitively`: input `'AB12'` finds row stored as `'ab12'` (assert the bind param is lowercase).
  6. `rolls back on failure`: the profile DELETE throws → client gets ROLLBACK, promise rejects.
- [x] **Step 2: Run to verify FAIL** — `cd api && npx jest src/ca/mutations.delete.test.ts --runInBand` → "deleteWifiCert is not a function"/import error.
- [x] **Step 3: Implement** — add `'ca:certs:delete'` to `PERMISSION_DESCRIPTIONS` (description verbatim from spec); add `deleteWifiCert` to `mutations.ts`: hex validation (`/^[0-9a-fA-F]{1,64}$/`), `pool.connect()` client, `BEGIN`, SELECT row (`SELECT * FROM wifi_client_certs WHERE lower(serial) = $1`), status guard, the four statements from the test, `COMMIT`, `release()` in `finally`, `ROLLBACK` on error. Return shape per Interfaces.
- [x] **Step 4: Run to verify PASS** — same jest command; then `npx tsc --noEmit` in `api/`.
- [ ] **Step 5: Commit** (ONLY on user authorization): `feat(ca): add deleteWifiCert mutation for revoked client certs` — stage `api/src/auth/permissions.ts api/src/ca/mutations.ts api/src/ca/mutations.delete.test.ts`.

### Task 2: Plan-action wiring

**Files:**
- Modify: `api/src/plans/systemActions.ts` (constants ~line 51, LOCAL_ACTION_IDS, requiredDomainPermission, systemPlanLabel, runLocalMutationStep)
- Test: `api/src/plans/systemActions.test.ts` (create)

**Interfaces:**
- Consumes: `deleteWifiCert` (Task 1), `'ca:certs:delete'` (Task 1).
- Produces: `ACTION_CA_CLIENT_DELETE = 'ca.client-cert.delete'` — the id the webapp (Task 3) and the spec (Task 4) reference.

- [x] **Step 1: Write the failing test** — `api/src/plans/systemActions.test.ts` (mock `../ca/mutations` with `{ deleteWifiCert: jest.fn(), enrollWifiCert: jest.fn(), revokeWifiCert: jest.fn(), revokeWifiCerts: jest.fn() }`): `isLocalMutationAction('ca.client-cert.delete')` is true; `requiredDomainPermission('ca.client-cert.delete') === 'ca:certs:delete'`; label is `'Delete EAP-TLS client certificate'`; `runLocalMutationStep('ca.client-cert.delete', { serial: ' AB12 ' })` calls `deleteWifiCert('AB12')`… (executor trims + lowercases like revoke does: `{ serial: input.serial.trim().toLowerCase() }` prepended to the result is the revoke pattern — here pass the raw serial and let deleteWifiCert normalize; assert `deleteWifiCert` called with `'AB12'`); missing/blank serial → rejects `/"serial" is required/`.
- [x] **Step 2: Run to verify FAIL.**
- [x] **Step 3: Implement** — mirror the revoke wiring exactly: constant, LOCAL_ACTION_IDS entry, `case ACTION_CA_CLIENT_DELETE: return 'ca:certs:delete';` in requiredDomainPermission (grouped with the CA cases), label case, executor case `if (typeof input.serial !== 'string' || !input.serial.trim()) throw new Error('"serial" is required'); return await deleteWifiCert(input.serial);`.
- [x] **Step 4: Run to verify PASS** + `npx tsc --noEmit`.
- [ ] **Step 5: Commit** (only on authorization): `feat(plans): add ca.client-cert.delete system action gated by ca:certs:delete`.

### Task 3: Webapp — Delete button on revoked rows

**Files:**
- Modify: `webapp/src/pages/Radius.tsx` (`WifiCertsPanel` ~lines 353-955: export it for tests like `CaSection`; `doDelete` next to `doRevoke` ~line 519; Actions column ~lines 671-693; confirm dialog)
- Test: `webapp/src/pages/RadiusWifiCertsPanel.test.tsx` (create; pattern: `RadiusCaSection.test.tsx` — partial api mock, controllable `can` mock, executionMode mock, ResizeObserver/MutationObserver stubs)

**Interfaces:**
- Consumes: action id `'ca.client-cert.delete'` (Task 2), permission `'ca:certs:delete'` (Task 1), `createAndExecuteSystemPlan` (existing, `webapp/src/executionMode.tsx`).
- Produces: nothing downstream (final UI task).

- [x] **Step 1: Write the failing test** — render `WifiCertsPanel` with `radiusLoaded` true; api mock: `caWifiCerts` → one issued row + one revoked row; `can` mock reads a mutable permission set. Cases: (1) revoked row shows a button with `title`/`aria-label` matching /delete/i and issued row does not; (2) with `ca:certs:delete` absent, no delete button even on the revoked row; (3) clicking Delete opens the confirm (window.confirm mocked true) → `createAndExecuteSystemPlan` called with `('ca.client-cert.delete', { serial: <revoked serial> }, 'execute')`; (4) confirm cancelled → not called.
- [x] **Step 2: Run to verify FAIL** (`WifiCertsPanel` not exported).
- [x] **Step 3: Implement** — `export function WifiCertsPanel`; `const canDelete = can('ca:certs:delete');`; `doDelete` mirroring `doRevoke` (plan-mode notice text: `Delete of ${label} saved as a plan — it was NOT executed. Open the Plans center to run it later (or schedule it).`; reauth label `Delete ${label}`; onSuccess invalidate `['caWifiCerts']` + notice `Deleted ${label} — the name is free for a new enrollment.`); Actions column: render for `canManage || canDelete`; issued rows unchanged (download+revoke when canManage); revoked rows → Delete button (Trash2 icon, `text-secondary hover:bg-danger hover:text-danger-fg`, aria-label `Delete certificate ${row.name}`, title "Delete this revoked certificate permanently (name becomes available)"); confirm text from the spec (record + key destroyed, name freed, serial stays revoked, profile + pending invites removed). Import `Trash2` from lucide-react (check it's not already imported; no navItems collision concern — that's nav only).
- [x] **Step 4: Run to verify PASS** — `cd webapp && npx vitest run src/pages/RadiusWifiCertsPanel.test.tsx`; then `npx tsc --noEmit` + full `npx vitest run` (webapp gate).
- [ ] **Step 5: Commit** (only on authorization): `feat(webapp): delete action for revoked EAP-TLS client certificates`.

### Task 4: OpenAPI spec + docs

**Files:**
- Modify: `openapi/unified-network-manager.openapi.yaml` (intentActionId description ~line 2760-2772; NOTE comment block ~line 11741-11746)
- Test: none (spec gate: `node validate-openapi.cjs` → "OK — spec valid")

**Interfaces:**
- Consumes: action id + permission id (Tasks 1-2).

- [x] **Step 1: Insert via Python script** (write_file + run; anchors asserted unique): extend the intentActionId description with `ca.client-cert.delete takes { serial }` and the permission note `(`radius:write`, `ca:manage` or `ca:certs:delete`)`; add a NOTE comment after the revoke NOTE: delete is plan-gated via `ca.client-cert.delete`, requires `ca:certs:delete` + fresh 2FA, refuses non-revoked serials, keeps the serial in the RADIUS enforcement list.
- [x] **Step 2: Verify** — `node validate-openapi.cjs` in repo root → "OK — spec valid"; `git diff --stat` shows only the two regions changed.
- [ ] **Step 3: Commit** (only on authorization): `docs(spec): document ca.client-cert.delete system action`.

### Task 5: Full gates + report

- [x] **Step 1:** `cd api && npx tsc --noEmit && npx jest` (full api suite; OOM → rerun killed suite `--runInBand`).
- [x] **Step 2:** `cd webapp && npx tsc --noEmit && npx vitest run`.
- [x] **Step 3:** `node validate-openapi.cjs`.
- [x] **Step 4:** Report: files changed, gate results, the security invariants (revoked_serials untouched, revoke-before-delete enforced), and what is NOT done (no commit/push/deploy without explicit authorization; prod deployment needs a release tag).