# Backup retention + passphrase secret selection — Design

## Intent and why

Two gaps around the Actions & Schedules backup action (and manual backups):

1. **Passphrase is a text field.** The backup action's `secrets` section encrypts the
   secrets envelope with a passphrase typed into the rule builder. On save the API
   provisions it as a real secret (`api/src/automations/passphraseSecrets.ts`, type
   `automation_backup_passphrase`, field `passphrase`) and the rule keeps only
   `secretsPassphraseSecretId` — but that type is **not** in the secrets-provider's
   `SECRET_TYPES`, so it is invisible and unmanageable on the Secrets page, and the UI
   cannot select a *pre-existing* secret. Users cannot reuse or rotate a backup
   passphrase from the Secrets page.
2. **Backups have no retention.** Retention policies (`api/src/fileRepoRetention.ts`,
   table `repo_retention_policies`) bind only to `repo_files` rows. Automation backups
   and manual `POST /backups` write to the **`backups`** table + content-addressed
   blobs (`storeRepoBackup` → `storeBlobViaProvider` creates no `repo_files` row).
   Nothing prunes `backups`: the only deletion path is manual `DELETE /backups/:id`.
   Scheduled backups accumulate forever. The builder's "File retention sweep" action
   kind exists but only sweeps `repo_files`.

User decisions (2026-12-29 conversation): extend the policy system to `backups`
(approach A), add the policy picker to the Backups page too, and create a new
dedicated secret type for backup passphrases.

## Goals

1. New secret type `backupPassphrase` — single `passphrase` field, manageable on the
   Secrets page (create/edit/generate) via the provider's type schema.
2. Rule builder backup action: passphrase **picker** (existing secrets of the backup
   type + "create new" escape hatch preserving today's save-time provisioning),
   replacing the free-text field.
3. `backups.retentionPolicyId` + retention-policy picker in the rule builder's backup
   block and the Backups page create dialog.
4. The existing retention sweep enforces policies on backups — hourly worker, manual
   sweep route, and the `retentionSweep` automation action all benefit unchanged.

## Non-goals / anti-goals

- Restore flow keeps its free-text passphrase (an archive's passphrase may predate
  UNM or be typed from off-instance memory). No picker there. The archive format and
  envelope crypto are unchanged — every existing archive stays restorable; the new
  secret type only changes where the passphrase string comes from.
- Restore is policy-unaware: a retention sweep CAN now delete a backup a restore
  targets (today only manual deletion could). Same race class as before — the repo
  path already tolerates bytes-gone (404→null) and rows delete via the same strict
  helper; policies are opt-in per backup and keepLatest ≥ 1 always keeps the newest
  N. Accepted, not engineered around.
- Replication target sync passphrase (`secretsPassphrase` on the target row) stays a
  free-text field this round — same picker pattern can follow later.
- No new policy dimensions; reuse `maxAgeDays` + `keepLatestPerDevice`.
- No implicit/default policy assignment for backups: the `fileRepoDefaultRetentionPolicyId`
  setting stays scoped to plugin uploads (`routes/files.ts POST /plugin/files`).
- No changes to the secrets crypto, the secrets broker API, or the backup archive format.

## Constraints

- Fire-time contract: `readBackupPassphrase()` requires a non-empty `fields.passphrase`
  string; it reads the secret by id and does **not** check the type — legacy
  `automation_backup_passphrase` secrets keep working without data migration.
- Provider `POST /secrets` accepts any type string (no schema validation at create);
  `SECRET_TYPES` drives the Secrets page form and the UI type list; `GENERATABLE_TYPES`
  (keyed registry) drives `POST /secrets/generate`. Adding a type needs no provider
  crypto change.
- Policy validation (`fileRepoRetention.ts`): at least one of maxAgeDays /
  keepLatestPerDevice; sweep iterates **enabled** policies only and touches only rows
  whose `retentionPolicyId` matches.
- Sweep deletion for backups must go through the existing strict paths: local
  `BACKUP_PATH` unlink, or `resolveBoundProvider(providerId)` + `deleteRepoBackup`
  (no sibling-instance fallback) — same ordering guarantees as `DELETE /backups/:id`.
- `GET /secrets` returns metadata only (id, label, type, …), no type filter param —
  the picker filters client-side from `api.secrets()`.
- Webapp: extend `RuleBuilderDialog.tsx` + `Backups.tsx`; no new page/route. Reuse
  `api.listRetentionPolicies()` (existing fetcher; the Settings page already renders a
  policy combobox from it via the `retentionPolicyPicker` setting descriptor).
- Schema changes apply via the house drizzle procedure (`api/drizzle.config.ts`,
  `out: './drizzle'` — no committed migrations folder; follow current push practice).
- Shared-checkout rule: all recon/implementation grounds on `origin/main`.

## Approaches considered

- **Retention — A (chosen): extend the policy system to `backups`.** New
  `backups.retentionPolicyId` column; picker in builder + Backups page; sweep extended
  to delete violators. One retention mental model, policies reusable across both
  tables, all three sweep triggers covered for free.
- **B: per-action retention fields** (`keepLatest`/`maxAgeDays` on the action block,
  executor prunes its own old backups). Self-contained but creates a second retention
  mechanism that will drift from the policy system. Rejected.
- **C: route automation backups through `repo_files`.** Existing machinery applies
  verbatim, but the restore flow reads `backups`, not `repo_files` — biggest refactor.
  Rejected.
- **Passphrase — strict (chosen): dedicated type + picker.** vs an allowlist of
  single-field secret types (`tunnelPsk`/`wireguardPsk`/`apiKeyNoSecret`) with a
  per-type field mapping in the reader. Strict keeps the reader contract unchanged
  (`fields.passphrase`), needs no field-mapping ambiguity, and the generatable
  `backupPassphrase` type covers the "strong random material" use case the allowlist
  was reaching for. Rejected: allowlist.

## Design

### 1. Secret type `backupPassphrase` (plugins/secrets-provider — `SECRET_TYPES` in `src/index.ts`, `GENERATABLE_TYPES` in `src/keygen.ts`)

- Add to `SECRET_TYPES`:
  `{ type: 'backupPassphrase', label: 'Backup Passphrase', generatable: true,
     fields: [{ name: 'passphrase', label: 'Passphrase', input: 'password',
                secret: true, required: true }] }`
  → the Secrets page create/edit form renders automatically (single-field precedents:
  `apiKeyNoSecret`, `scpRefreshToken`, `tunnelPsk`).
- Add a `GENERATABLE_TYPES` entry: `crypto.randomBytes` → urlsafe base64, 32 chars
  default; optional context field `length` (integer, clamped 16–128).
- Legacy `automation_backup_passphrase` stays valid but is **not** added to
  `SECRET_TYPES` (no manual create form for it — new secrets use the new type only;
  existing provisioned ones remain readable by id, which is all the fire-time reader
  needs).
- `api/src/automations/passphraseSecrets.ts`: provisioning on rule save switches to
  type `backupPassphrase`; export the type list (`backupPassphrase` + legacy
  `automation_backup_passphrase`) for the webapp picker filter and any type checks.
  Rotation (update in place, id preserved) and orphan reclamation unchanged.

### 2. Passphrase picker (webapp/src/pages/RuleBuilderDialog.tsx)

- New shared component (e.g. `components/BackupPassphrasePicker.tsx`) used by the rule
  builder and the Backups create dialog:
  - `<select>`: "Create new…" (default when nothing set) + every secret whose `type`
    is in the backup-passphrase list, labeled `label` (fallback: type + short id).
  - Choosing "Create new…" reveals a password input bound to the transient
    `secretsPassphrase` (existing save-time provisioning flow, now typed
    `backupPassphrase`); choosing an existing secret sets `secretsPassphraseSecretId`
    and clears the transient.
- Rule builder backup block (current password input ~line 1027) is replaced by the
  picker. Validation rule unchanged (~line 185): `secrets` section selected requires
  either an existing secret id or new-passphrase text. Kind-switch clearing (~line
  1271) unchanged.
- `routes/automations.ts` save path: provisioning call sites switch type; the
  sanitized-draft contract (`secretsPassphrase` stripped, never served) unchanged.

### 3. Retention for backups (api)

- `db/schema.ts` `backups` table: add
  - `retentionPolicyId: text('retentionPolicyId')` (nullable; index
    `idx_backups_retention_policy`, same pattern as `repo_files`),
  - `automationId: text('automationId')` (nullable — producer key for the count
    dimension + provenance display; automation-created backups carry the rule id,
    manual ones null),
  - `secretsPassphraseSecretId: text('secretsPassphraseSecretId')` (nullable — D9;
    picker-created backups record the secret holding their envelope passphrase,
    manual and automation alike — the link can never be backfilled later).
- New shared `deleteBackupRow(id)` helper in `api/src/backup.ts` (owns
  `storeLocalBackup`/`storeRepoBackup`): delete row + bytes (local unlink, or
  `resolveBoundProvider` + `deleteRepoBackup` for `source='repo'`). Extracted from the
  `DELETE /backups/:id` handler in `routes/backups.ts`, which switches to it — route
  and sweep then cannot drift.
- `fileRepoRetention.ts` `sweepFileRepoRetention()`: per enabled policy, after the
  files loop, load `backups` rows with that policy id and apply:
  - age dimension: identical ISO-lexicographic `createdAt` cutoff;
  - count dimension: group by producer key `automationId ?? 'manual'`, newest N per
    group survive (the "device key" analogue for backups);
  - delete via `deleteBackupRow`, per-row tolerant try/catch (same posture as files:
    row stays for retry on failure).
  - `category`/`namePattern` matchers do **not** apply to backups (they gate file
    auto-assignment/backfill only) — code comment pins this.
  - `RetentionSweepResult`/`PolicySweepOutcome` gain backup-deleted counts; worker log
    line, `routes/files.ts` sweep response, and the `retentionSweep` action's
    `simulateAction`/run summary updated to mention backups.
- Policy-deleted semantics unchanged: sweep only fetches rows whose policy id matches
  an **enabled** policy, so rows referencing a deleted policy are kept forever —
  identical to today's `repo_files` contract.
- Fire-time dangling reference (policy deleted between rule save and fire): the
  executor stores the backup with `retentionPolicyId = null` and sets the NEW optional
  `ActionResult.warning?: string` (rendered in the run summary / dry-run output) — a
  backup is never failed over retention metadata.
- Save-time validation: rule save and `POST /backups` reject an unknown
  `retentionPolicyId` with 400 (same strictness as `providerId`).

### 4. Pickers in builder + Backups page (webapp + api surface)

- `api/src/automations/types.ts` `InternalAction`: add `retentionPolicyId?: string`.
  `engine.ts` internal-action validation: optional non-empty string.
- `actions.ts` backup executor: both insert branches (repo + local) add
  `retentionPolicyId` (resolved per §3), `automationId` (the automation id already
  passed into `executeAction`), and `secretsPassphraseSecretId` (D9 — when the action
  carries one).
- `RuleBuilderDialog.tsx` backup block: "Retention policy" `<select>` —
  "No policy (keep forever)" + **enabled** policies from `api.listRetentionPolicies()`
  labeled `name (maxAgeDays · keepLatestPerDevice summary)` — disabled policies are
  filtered out of the options (assigning one would silently mean "never swept until
  re-enabled"; the explicit keep-forever option is "No policy"); query enabled only for
  `kind === 'backup'` (same pattern as `providersQuery`/`metaQuery` ~lines 906–908);
  value stored on the action block.
- `routes/backups.ts` `POST /backups`: accept `retentionPolicyId` (validate → insert)
  and the D8 passphrase contract — `secretsPassphraseSecretId` (existing secret, read
  server-side at creation) OR transient `secretsPassphrase` (route provisions a
  `backupPassphrase` secret, mirroring the automations save flow); the legacy
  plaintext `passphrase` field keeps working for scripts/MCP callers. Picker-created
  backups record `secretsPassphraseSecretId` (D9) on the row.
- `webapp/src/api/client.ts`: `createBackup` body + `retentionPolicyId`; `Backup` row
  mirror + `retentionPolicyId`/`automationId`; `InternalAction` mirror +
  `retentionPolicyId` (field-for-field parity per webapp convention).
- `Backups.tsx` create dialog: the same retention select (options built from the same
  fetcher); passphrase field switches to the shared picker from §2 (see decision D6).
- Optional nicety, left to builder: policy chip / producer column in the Backups table.
- OpenAPI spec (`openapi/unified-network-manager.openapi.yaml`) updated in the same
  change — house convention (CI `validate-openapi.cjs` + runtime validator; undocumented
  schemas 404): `BackupCreateRequest` (retentionPolicyId + the D8 passphrase fields),
  `BackupEntry` (retentionPolicyId/automationId/secretsPassphraseSecretId),
  `AutomationInternalAction` (retentionPolicyId; fix the stale description that
  hardcodes `automation_backup_passphrase`), `RetentionSweepResult` (backup counts).

### 5. Tests

- **api**
  - `fileRepoRetention` sweep: age + count dimensions on backups, producer grouping
    (`automationId` vs `manual`), tolerant per-row failure, enabled-policy-only fetch,
    result counts.
  - `actions.backupSecrets.test.ts` style: executor stores `retentionPolicyId` +
    `automationId`; dangling policy → stored with null + warning; passphrase
    provisioning type (`passphraseSecrets`): new saves provision `backupPassphrase`,
    legacy secret ids still read.
  - `routes/backups.ts`: `POST /backups` 400 on unknown policy id; `DELETE` behavior
    unchanged through the extracted helper.
- **webapp**
  - `RuleBuilderDialog.test.tsx`: picker renders create-new + existing options;
    secrets-section validation still fires with neither; retention select persists the
    id into the block; kind-switch clears transient.
  - Backups page test: create-dialog policy select; picker integration.
  - Picker component test (options filtering by type, create-new reveal).
- **secrets-provider**: `/generate` for `backupPassphrase` (length clamp); Secrets
  page form renders the single-field type (existing form machinery).
- OpenAPI parity: `validate-openapi.cjs` passes locally before push (CI gate).
- `ActionResult.warning` rendering in the run summary (webapp/engine test);
  `POST /backups` contract tests for all three passphrase input shapes (D8).

## Flagged decisions (proposed defaults — approve or override)

- **D1 — type id `backupPassphrase`** (vs promoting the legacy
  `automation_backup_passphrase` id into `SECRET_TYPES`). Cost if wrong: cheap — the
  reader is type-agnostic and secrets are referenced by id, not type.
- **D2 — generatable**: provider mints a 32-char crypto-random passphrase by default
  (context `length`, clamped 16–128).
- **D3 — dangling policy at fire time**: store backup with null policy + set the new
  optional `ActionResult.warning` (rendered in the run summary) — vs failing the
  action. Backups are precious; never fail a build over retention metadata.
- **D4 — producer key** for `keepLatestPerDevice`: `automationId ?? 'manual'` — each
  rule keeps its newest N; all manual backups form one global group.
- **D5 — no default-policy auto-assignment** for backups; explicit picker only
  (`fileRepoDefaultRetentionPolicyId` stays file-upload scoped).
- **D6 — passphrase picker also on the Backups create dialog** (manual backups get the
  same recoverable-secret treatment; "create new" provisions a `backupPassphrase`
  secret instead of a one-shot plaintext). Replication target + restore stay free text.
- **D7 — policy deleted ⇒ assigned backups kept forever** (matches today's
  `repo_files` contract; no reassignment machinery).
- **D8 — POST /backups passphrase contract** (builder-check, high): the route accepts
  `secretsPassphraseSecretId` (existing secret — read server-side at creation) OR the
  transient `secretsPassphrase` (route provisions a `backupPassphrase` secret,
  mirroring the automations save flow); the legacy plaintext `passphrase` field keeps
  working (no silent break for scripts/MCP callers). Rationale: users without
  secrets permissions keep today's behavior (POST /backups needs only
  `instance:backup`; they type a fresh passphrase), while picker users get
  recoverable secrets.
- **D9 — link column**: nullable `secretsPassphraseSecretId` on `backups` — every
  picker-created backup (manual + automation) records which secret holds its
  passphrase, so a restore can be traced to the secret and revealed on the Secrets
  page. Adding it later would require another schema push and can never backfill
  interim rows.

## Left to the builder

- Picker component name/placement and exact option formatting (label vs label+type).
- Migration push procedure details per current house practice.
- Backups table column/chip presentation for policy + producer.
- Wording of the extended `retentionSweep` action summary and sweep-route response.
