# Automate UNM Self-Backup via Actions & Schedules — Implementation Plan

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task.

**Goal:** Remove the hard-coded auto-backup worker + its five `autoBackup*` settings, and make scheduled backups of UNM's own database a first-class citizen of the Actions & Schedules page — with full parity to every option the manual backup form offers today.

**Architecture:** The automation engine already has an `internal`/`backup` action (preset, sections, destination, providerId) with executor, dry-run and tests. This plan (a) closes the remaining parity gaps (explicit-sections UI, custom name, secrets+passphrase), (b) provisions the secrets passphrase as a real UNM secret instead of plaintext in the rule JSON, (c) deletes the worker + settings + onboarding step, and (d) documents that admins must create the schedule manually — D4 (config migration) was REJECTED by the user; wizard auto-creation is planned for a later release.

**Tech Stack:** TypeScript (Express API + Drizzle/pg, React webapp), jest (API), vitest (webapp), OpenAPI spec parity gate.

---

## Global Constraints

- **Commits/push only on explicit user authorization**; stage files explicitly by path (never `git add -A`).
- Implement in a **separate git worktree** — the shared checkout `/opt/data/UnifiedNetworkManager` sits on `feat/gateway-groups-health` (another session); never switch its branch. Plan doc lands at `docs/superpowers/plans/2026-12-28-automation-backup.md` on the feature branch, committed first (with authorization).
- **OpenAPI parity is CI-enforced** (`validate-openapi.cjs`, plugin-tests.yml): every request/response shape change in `api/src` must be mirrored in `openapi/unified-network-manager.openapi.yaml`. House schema style: `{ type: string, nullable: true }`.
- Container is 8 GiB: `jest --maxWorkers=2`, vitest `--maxWorkers=1`.
- TDD per task (RED → GREEN → commit-gate). House test pattern for automation actions: `jest.mock` of db/broker/backup/secretsProvider boundaries, exercising `executeAction`/`simulateAction` as exported seams (see `actions.backupDestination.test.ts`).
- Do not renumber or reuse `LEADER_KEYS` entries of other workers; leader election is pg advisory-lock based (no persisted rows), so dropping key 9017 is state-safe.

---

## Current State (recon, origin/main @ 899a6888, 2026-12-28)

### The hard-coded feature to remove
| Piece | Location |
|---|---|
| Worker (60 s beat, stateless due-check on name prefix `auto-backup-<preset>-<date>`) | `api/src/workers/autoBackup.ts` (delete whole file) |
| Startup wiring | `api/src/index.ts:97` (import), `:512-513` (`runAsLeader(LEADER_KEYS.autoBackup, …)`) |
| Leader key | `api/src/workers/leader.ts:52` — `autoBackup: 9017` |
| Settings descriptors (rendered generically by the Settings page) | `api/src/systemSettings.ts` — `autoBackupEnabled`, `autoBackupIntervalMinutes` (15…10080, def 1440), `autoBackupPreset` (`config|planned|all`), `autoBackupDestination` (`local|repo`), `autoBackupProviderId` (`pluginCapability: 'fileRepo'`) — contiguous block ~lines 130–195 |
| First-run wizard step | `webapp/src/pages/OnboardingPage.tsx` — `STEPS[3]` "Auto backup", state `autoEnabled/autoInterval/autoPreset/autoDestination/autoProviderId`, `saveAutoBackup` mutation (~:163-176), UI block (~:663-760) |
| Docs/comment references | `openapi/…yaml:11445` (comment cites `autoBackupProviderId` as a `pluginCapability` example), `docs/PLANS-AUTOMATIONS.md:29` ("same path as the auto-backup worker") |

No tests reference `autoBackup` (verified by grep). No other consumers of `readAutoBackupConfig`/`runAutoBackup`/`AUTO_BACKUP_NAME_PREFIX`.

### What already exists on the automation side
- `InternalAction` (`api/src/automations/types.ts`): `kind: 'backup' | 'replicationSync' | 'retentionSweep'`; backup carries `preset?`, `sections?`, `destination?`, `providerId?`.
- Executor (`api/src/automations/actions.ts`, `case 'internal'`): mirrors `POST /backups` exactly — sections override preset, store-bytes-first-then-insert-row ordering, provider-computed content identity for repo, strict providerId (no sibling fallback).
- Dry-run (`simulateAction`): predicts repo-without-providerId error and names the provider instance.
- Validation (`validateAutomationDraft` in `engine.ts`): preset enum, sections non-empty. **No** section-key validation, **no** passphrase concept, **no** save-time providerId requirement.
- Webapp editor (`InternalActionEditor` in `webapp/src/pages/RuleBuilderDialog.tsx` ~:892): Operation / Preset / Destination / file-repo picker (stale-id convention). **No** section checkboxes, **no** name, **no** passphrase.
- Tests: `actions.backupDestination.test.ts` (repo binding), `engine.test.ts` (validation incl. internal backup case at :170).
- Template catalog (`templates.ts`): built-ins exist for update automation + a synthesized *device* config-backup rule; **nothing** for UNM's own database backup.

### Manual backup option set (the parity target)
From `webapp/src/pages/Backups.tsx` (create-backup card) + `POST /backups` (`api/src/routes/backups.ts`):

| Option | Manual UI | Automation today |
|---|---|---|
| Preset (`config`/`planned`/`all`) | buttons | ✅ field + UI |
| Explicit section checkboxes (any of 9 `SECTION_KEYS`, incl. `secrets`) | checkboxes; manual toggles override preset | ⚠️ field exists, **no UI**; unknown keys fail only at fire time |
| Destination `local`/`repo` | select | ✅ field + UI |
| File-repo instance (online-only radio) | radio, stale handling | ✅ field + UI |
| Optional custom name (default `backup-<scope>-<date>`) | text input | ❌ hardcoded `automation-backup-<preset>-<date>` |
| Secrets passphrase (required when `secrets` selected; scrypt+AES-256-GCM envelope; never stored by design) | password field, shown only when `secrets` checked | ❌ missing — `buildArchive` throws, so a secrets rule fails at fire time today |

### Prod state (read-only MCP probe, 2026-12-28) — broken since ~Nov; D4 rejected, docs must carry the message
- `autoBackupEnabled=true`, `autoBackupIntervalMinutes=1440`, `autoBackupPreset='all'`, `autoBackupDestination='repo'`, **`autoBackupProviderId=''`**.
- That combination throws `autoBackupDestination is "repo" but autoBackupProviderId is empty` in `runAutoBackup` on **every beat** — errors are console-logged only, never surfaced.
- `GET /backups` confirms: last `auto-backup-*` row is **2026-10-31** (source `local`); the only recent backup is a manual one (2026-12-19). Prod's "daily full backup" has been silently failing for ~2 months.
- Consequence: a pure deletion stops what prod *thinks* is running — but it has produced nothing since 2026-10-31. D4 (migration) was REJECTED; the docs task states the manual-schedule requirement instead.

---

## Flagged Decisions (proposed defaults — approval is one read)

**D1 — Secrets passphrase storage: provision as a real UNM secret; the rule stores only its id.**
When a rule is saved with a secrets passphrase, the API creates a secret via `secretsProvider.createSecret({ type: 'automation_backup_passphrase', fields: { passphrase }, label: 'Automation backup passphrase (<rule name>)', userId: <rule creator> })` and persists `secretsPassphraseSecretId` on the action block. Re-sending a passphrase on PATCH updates the secret **in place** (`updateSecret`, same id). At fire time: `getSecret(id)` → `fields.passphrase` → `buildArchive(sections, { passphrase })`. Rule delete (or section removal) deletes the secret when no other rule references it (reference-scan pattern of `deletePlanWithSecrets`).
*Why:* rule JSON is served wholesale by `GET /automations` to anyone with `automations:read` — an inline passphrase would leak there and sit plaintext at rest in `automations.actions`. The secrets provider encrypts at rest and is the established home for machine-provisioned credentials (plan `secretRefs` precedent, `schema.ts:3017`).
*Rejected alternative:* inline `secretsPassphrase` field with strip-on-serve (the `replication_targets.secretsPassphrase` precedent) — fragile stripping, plaintext at rest.
*Cost if wrong:* one more secret row per rule; secret-management UI shows these entries (label makes them identifiable). Cheap to change later (id-based reference stays).

**D2 — Permission gate: saving a rule containing an `internal`/`backup` action additionally requires `instance:backup`.**
Manual backup requires `instance:backup`; today rule creation only requires `automations:write`, so a user without backup rights could schedule instance backups (incl. secrets envelopes). Enforcement: conditional check inside `POST/PATCH /automations` using `resolveUserEffectivePermissions` (`api/src/auth/livePermissions.ts`) → 403 when missing.
*Cost if wrong:* an admin without `instance:backup` cannot delegate scheduled backups — intentional tightening, one-line relax if it bites.

**D3 — Onboarding: delete step 4 ("Auto backup") entirely; wizard goes 6 → 5 steps.**
The built-in template (Task 4) + Automations page cover the need; a one-line pointer on the Done step ("Tip: schedule automatic database backups under Actions & Schedules.") preserves discoverability.
*Alternative:* repurpose the step as a deep-link card — more code, same outcome. *Cost if wrong:* none material.

**D4 — REJECTED by user (2026-12-28): no migration.** The `autoBackup*` settings and worker are simply removed. Consequence: instances with auto-backup enabled stop scheduled backups at upgrade. Prod is unaffected in practice — its pipeline is already broken (`repo` + empty `providerId` throws every beat; no archive since 2026-10-31) — but the docs (Task 8) must state that admins need to create the schedule manually under Actions & Schedules. The initial setup wizard auto-creating that schedule is planned for a later release (user). The orphan-row cleanup in Task 6 stays as plain housekeeping.

**D5 — Custom name: optional `nameTemplate` rendered with the existing `{{…}}` token engine.**
`nameTemplate?: string` on the backup action, rendered via `renderTemplate(nameTemplate, vars)` (token engine keys are dotted: `{{run.at}}`, `{{trigger.type}}`, `{{automation.name}}`, `{{device.name}}`, … — NOT the templateVarsFor parameter names); absent → today's default `automation-backup-<preset>-YYYY-MM-DD`. Rendered result trimmed + sliced to 256 (matches the manual name header cap). A literal name (no tokens) is just a template — superset of the manual free-text field, consistent with webhook/notification house style.

---

## File Structure

**Modify (API):**
- `api/src/automations/types.ts` — `InternalAction` += `nameTemplate?`, `secretsPassphraseSecretId?`; input-only `secretsPassphrase?` documented (stripped before persist).
- `api/src/automations/engine.ts` — `validateAutomationDraft`: section-key validation vs `SECTION_KEYS`, secrets→passphrase-secret requirement, repo→providerId required at save time, `nameTemplate` length cap.
- `api/src/automations/actions.ts` — executor: passphrase fetch + `buildArchive(sections, { passphrase })`, name rendering, secret-error isolation; `simulateAction` summaries.
- `api/src/automations/passphraseSecrets.ts` (new) — provisioning/update/orphan-cleanup helpers (D1), unit-testable seams.
- `api/src/automations/templates.ts` — built-in "Daily backup of the UNM database" template.
- `api/src/routes/automations.ts` — POST/PATCH: D2 permission check + passphrase provisioning before validation/persist; DELETE: orphan-secret cleanup.
- `api/src/index.ts` — remove worker wiring; add D4 migration hook.
- `api/src/workers/leader.ts` — drop `autoBackup: 9017`.
- `api/src/systemSettings.ts` — drop the five descriptors.
- `api/src/db.ts` — one-shot defensive cleanup of orphan `autoBackup*` setting rows (for installs that never hit the migration path, e.g. feature already removed manually).

**Delete (API):** `api/src/workers/autoBackup.ts`.

**Modify (webapp):**
- `webapp/src/api/client.ts` — internal-action type += `nameTemplate?`, `secretsPassphraseSecretId?`, input-only `secretsPassphrase?`.
- `webapp/src/pages/RuleBuilderDialog.tsx` — `InternalActionEditor`: section checkboxes (shared `['backupMeta']` query), secrets+passphrase write-only field, name-template input; client-side pre-validation mirroring the API.
- `webapp/src/pages/Automations.tsx` — action summary line (`backup <preset>` → include sections/destination/secrets markers).
- `webapp/src/pages/OnboardingPage.tsx` — remove step 4 + renumber.

**Modify (spec/docs):** `openapi/unified-network-manager.openapi.yaml` (`AutomationInternalAction` schema + `:11445` comment), `docs/PLANS-AUTOMATIONS.md` (`:29` rewording + new-fields section), `docs/BACKUP-REPLICATION.md` (auto-backup section rewritten for the new surface).

---

## Tasks

### Task 1: API — types + draft validation
**Objective:** `InternalAction` carries the new fields; `validateAutomationDraft` enforces the full backup contract at save time.

**Files:**
- Modify: `api/src/automations/types.ts` (InternalAction, ~:340-360)
- Modify: `api/src/automations/engine.ts` (`case 'internal'` backup branch, ~:212-215)
- Test: `api/src/automations/engine.test.ts` (extend existing internal-backup cases ~:164-170)

**Steps:**
1. RED — add failing cases to `engine.test.ts`:
   - `sections: ['nope']` → error naming the unknown key (validate against `SECTION_KEYS` imported from `../backup`).
   - `sections: ['secrets']` without `secretsPassphraseSecretId` → error `secrets section requires a passphrase (set one in the builder)`.
   - `sections: ['secrets']` **with** `secretsPassphraseSecretId` → valid.
   - `destination: 'repo'` without `providerId` → error (moved from fire-time to save-time; fire-time check stays as defense).
   - `nameTemplate` longer than 256 → error; absent/short → valid.
2. Run `npx jest src/automations/engine.test.ts --maxWorkers=2` → FAIL.
3. GREEN — extend `InternalAction` (types.ts) and the validator branch (engine.ts). Keep all new fields optional → existing rules stay valid (backward compatible).
4. Re-run → PASS. Commit gate: `feat(automations): validate full backup action contract at save time`.

### Task 2: API — executor + dry-run parity
**Objective:** The backup action reproduces every manual option at fire time.

**Files:**
- Modify: `api/src/automations/actions.ts` (`case 'internal'` backup branch ~:431-475; `simulateAction` internal branch ~:430-450 of the simulate section)
- Modify: `api/src/automations/passphraseSecrets.ts` (new — `readBackupPassphrase(action): Promise<string | undefined>`, thin wrapper over `getSecret` with actionable errors)
- Test: `api/src/automations/actions.backupSecrets.test.ts` (new; house jest.mock seam pattern) + extend `actions.backupDestination.test.ts` for name cases

**Steps:**
1. RED — failing tests:
   - sections incl. `secrets` + `secretsPassphraseSecretId` → `buildArchive` called with `{ passphrase }` from mocked `getSecret`; row inserted; success.
   - `secrets` selected, secret id set but `getSecret` throws → `{ ok: false, error }` naming the secret id; **no** store, **no** insert (store-first ordering preserved).
   - `nameTemplate: 'unm-{{run.at}}'` → rendered name on the row; absent → `automation-backup-<preset>-<date>` (regression); rendered name > 256 chars → sliced.
   - dry-run: summary includes sections override + `secrets (passphrase set)` / `secrets (MISSING passphrase secret)` error prediction + custom-name note; existing local/repo summaries unchanged (regression).
2. Run jest (both files) → FAIL.
3. GREEN — implement in `actions.ts`: passphrase read → `buildArchive(sections, passphrase ? { passphrase } : {})`; name rendering via existing `renderTemplate`/`vars`; extend `simulateAction` internal/backup branch.
4. Re-run → PASS. Commit: `feat(automations): backup action name template + secrets passphrase`.

### Task 3: API — route wiring (provisioning, cleanup, permission gate)
**Objective:** Passphrases enter as transient request fields, leave as secret ids; rule deletion reclaims secrets; D2 gate enforced.

**Files:**
- Create: `api/src/automations/passphraseSecrets.ts` — `provisionPassphraseSecrets(draft, userId)` (create-or-update-in-place per action; returns sanitized draft + provisioned ids), `collectPassphraseSecretIds(draft)`, `deleteOrphanedPassphraseSecret(secretId, { exceptAutomationId })` (reference scan over `automations.actions` JSON — `deletePlanWithSecrets` pattern).
- Modify: `api/src/routes/automations.ts` — POST (:191) & PATCH (:227): after `requireAuth`+`requirePermission('automations:write')`, (a) D2 check: draft contains `internal`/`backup` action → `resolveUserEffectivePermissions(req.user.id)` must include `instance:backup` else 403; (b) run `provisionPassphraseSecrets` **before** `validateAutomationDraft`, persist sanitized draft only; PATCH additionally deletes passphrases orphaned by section removal; DELETE (:271): after row delete, `deleteOrphanedPassphraseSecret` for the rule's ids.
- Test: `api/src/automations/passphraseSecrets.test.ts` (jest.mock `../secretsProvider`, `../db`) — create-on-first-send, update-in-place-on-resend (same id), sanitize (transient field never in output), orphan-scan finds/skips/deletes correctly.

**Steps:** RED (helper tests + a route-level assertion that a draft with transient `secretsPassphrase` persists without it — via the helper seam, no supertest, house pattern) → GREEN → PASS. Commit: `feat(automations): provision backup passphrase secrets + instance:backup gate`.

### Task 4: API — built-in template
**Objective:** One-click starting point replacing the old onboarding/auto-backup UX.

**Files:**
- Modify: `api/src/automations/templates.ts` — append to `BUILTIN_TEMPLATES`: `{ id: 'builtin-unm-db-backup-daily', name: 'Daily backup of the UNM database', description: '…', draft: { schedule trigger dailyAt 02:30 + internal backup action (preset config, destination local) } }`. 02:30 deliberately offsets the 03:00 device-config-backup template.
- Test: new `templates.test.ts` (or extend engine.test.ts) — the built-in draft passes `validateAutomationDraft` (mirrors `normalizeAutomationTemplates`' own gate).

RED → GREEN → PASS. Commit: `feat(automations): built-in daily UNM database backup template`.

### Task 5: Webapp — types + rule builder editor
**Objective:** Every manual option is editable in the builder.

**Files:**
- Modify: `webapp/src/api/client.ts` (~:5110-5118 internal action type)
- Modify: `webapp/src/pages/RuleBuilderDialog.tsx` (`InternalActionEditor` ~:892-990)
- Modify: `webapp/src/pages/Automations.tsx` (summary ~:94-95)
- Test: `webapp/src/pages/RuleBuilderDialog.test.tsx` (extend)

**Editor changes (mirror Backups.tsx semantics):**
1. Section checkboxes from `useQuery(['backupMeta'], api.backupMeta)` (same cache key as Backups page — one fetch). Preset select sets `sections` to the preset bundle; toggling a checkbox edits `sections` explicitly (engine semantics: non-empty sections override preset — show a hint line "explicit sections override the preset"; no `custom` value is sent, the preset enum stays `config|planned|all`).
2. `secrets` checkbox styled like Backups (`border-warning/60`, credentials title); when checked → password input, **write-only**: placeholder `Set — leave blank to keep` when `secretsPassphraseSecretId` is present, `Required` otherwise; non-empty value sent as transient `secretsPassphrase`, then cleared.
3. Name-template input (optional) with token hint (`{{run.at}}` etc.).
4. Client-side pre-validation mirroring Task 1 rules (repo→provider, secrets→passphrase-on-create) so the Save button disables with visible reasons.
5. `Automations.tsx` summary: `backup config → repo (name), secrets` style.

RED → GREEN → PASS (`npx vitest run src/pages/RuleBuilderDialog.test.tsx --maxWorkers=1`). Commit: `feat(webapp): full backup options in automation rule builder`.

### Task 6: API — delete the hard-coded feature
**Objective:** Worker, settings, wiring, leader key gone; no dangling references.

**Files:**
- Delete: `api/src/workers/autoBackup.ts`
- Modify: `api/src/index.ts` (remove :97 import + :512-513 wiring), `api/src/workers/leader.ts` (drop `autoBackup: 9017`), `api/src/systemSettings.ts` (drop the five descriptors ~:130-195), `api/src/db.ts` (defensive one-shot: `DELETE FROM system_settings WHERE key LIKE 'autoBackup%'` — house defensive-migration pattern; covers installs whose rows predate the D4 path)
- Modify: `openapi/unified-network-manager.openapi.yaml:11445` comment — replace the `autoBackupProviderId` example with a current `pluginCapability` key (webFetch `:1619` or fileRepo `:1633`)
- Modify: `docs/PLANS-AUTOMATIONS.md:29` — "same path as the auto-backup worker" → "the API-local backup volume"

**Steps:** delete → `npx tsc --noEmit` (catches dangling imports) → grep gate: `git grep -in 'autobackup\|auto-backup' -- api webapp openapi docs | grep -v 'docs/superpowers'` returns only historical plan docs. Commit: `feat(api)!: remove hard-coded auto-backup worker and settings` (BREAKING CHANGE noted in body).

### Task 7: Webapp — onboarding step removal
**Objective:** Wizard drops "Auto backup" (D3), renumbered cleanly.

**Files:**
- Modify: `webapp/src/pages/OnboardingPage.tsx` — `STEPS` array (:27-34), state (:70-75), `saveAutoBackup` (:162-176), step-3 UI (:663-760), renumber `setStep` targets + "Step N" comments; add the Done-step tip line.
- Test: check for an Onboarding test file first (`git ls-files webapp/src | grep -i onboarding`); if present, update; else vitest suite must stay green.

Commit: `feat(webapp): drop auto-backup onboarding step`.

### Task 8: Docs — admin guidance for scheduled backups
**Objective:** The removal is documented where admins look: automatic backups are now an Actions & Schedules rule the admin creates manually; wizard auto-creation is noted as future.

**Files:**
- Modify: `docs/BACKUP-REPLICATION.md` — replace the settings-driven auto-backup description with: create a rule under Actions & Schedules (built-in "Daily backup of the UNM database" template or a custom one), option parity with the manual backup form, secrets passphrase stored as a UNM secret; note that a future UNM release will offer wizard auto-creation of the schedule.
- Modify: `docs/PLANS-AUTOMATIONS.md` — the `:29` rewording already lands in Task 6; add the new action fields (`nameTemplate`, `secretsPassphraseSecretId`, save-time validation) to the internal-backup description.

**Steps:** read both docs' current auto-backup sections; rewrite; grep gate that no doc still presents the `autoBackup*` settings as current (historical plan docs under `docs/superpowers/` are exempt). No tests. Commit: `docs: auto-backup is now an Actions & Schedules rule`.

### Task 9: OpenAPI + verification gates
**Objective:** Spec parity + full suite green.

**Files:**
- Modify: `openapi/unified-network-manager.openapi.yaml` — `AutomationInternalAction` (:19984): add `nameTemplate` (`{ type: string, maxLength: 256, nullable: true }`), `secretsPassphraseSecretId` (`{ type: string, nullable: true }`, description: provisioned secret holding the envelope passphrase; transient input-only `secretsPassphrase` accepted on write, never served), update `sections` description (keys validated against SECTION_KEYS; `secrets` requires a passphrase), `providerId` description (required at save time for repo).
- Run: `node api/scripts/validate-openapi.cjs` (locate exact path via `git ls-files | grep validate-openapi`), `npx tsc --noEmit` in api + webapp, `npx jest --maxWorkers=2` (api), `npx vitest run --maxWorkers=1` (webapp).
- Manual (dev stack, skill `unm-dev-stack`): create rule via builder with sections+secrets passphrase → dry-run predicts correctly → `/test` fire → row appears in Backups with custom name + `secretsEncrypted` manifest; delete rule → secret reclaimed; Settings page shows no `autoBackup*`; onboarding = 5 steps.

Commit: `chore: openapi parity for automation backup fields + gates green`.

---

## Out of Scope

- Restore wizard, replication (already has its own `replicationSync` automation kind), file-repo retention sweep (existing kind).
- Initial-setup-wizard auto-creation of the backup schedule — later release (user, after this lands).
- Device-configuration backups (plugin intent actions / the 03:00 synthesized template) — untouched.
- Existing `auto-backup-*` rows in the backups table — user data, left as-is.
- Auto-migrating a secrets passphrase — the old worker never backed up secrets, so there is nothing to carry (D4 note).
- Replicating the old self-healing due-check ("create if none within window"): automation schedule triggers are the platform cadence primitive; `cooldownSec` prevents burst re-fires. Accepted behavior difference, documented here so a reviewer doesn't "fix" it.

## Risk Notes

- **Backward compat:** all new action fields optional → existing rules (incl. prod's, if any) validate and run unchanged.
- **Store-first ordering** must survive Task 2 edits — a failed store leaves no orphan `backups` row (pinned by existing destination tests; new secrets tests extend the same assertion).
- **Secret lifecycle:** the only new failure mode is a dangling/ reclaimed passphrase secret; Task 3's orphan scan + Task 8's no-secrets migration bound it.
- Prod's currently-broken config (repo + empty providerId) means **no working auto-backup exists to interrupt** — it has produced nothing since 2026-10-31. D4 (migration) rejected: the docs task states the manual-schedule requirement; the admin creates the rule in the new surface.
