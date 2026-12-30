# Backup Retention + Passphrase Secrets — Implementation Plan

> **Required sub-skill:** using **superpowers:executing-plans** (native, in-session) OR **superpowers:subagent-driven-development** — execution mode chosen by the user at handoff.
> **Spec:** `docs/superpowers/specs/2026-12-29-backup-retention-passphrase-secrets-design.md` (approved 2026-12-29, decisions D1–D9).

**Goal:** backups get real retention (extend the existing `repo_retention_policies` system to the `backups` table) and the secrets-envelope passphrase becomes a first-class, generatable, Secrets-page-manageable secret (`backupPassphrase`) selectable from a picker in the rule builder and the Backups page — instead of an invisible plaintext text field.

**Architecture:** new provider secret type `backupPassphrase` (single `passphrase` field, generatable); `passphraseSecrets.ts` switches to it while staying readable for legacy `automation_backup_passphrase` secrets; `backups` gains `retentionPolicyId`/`automationId`/`secretsPassphraseSecretId`; `sweepFileRepoRetention()` extends to prune backups (pure planner function + delete via a new shared `deleteBackupRow`); `POST /backups` gains the D8 passphrase contract (existing secret id OR transient → provisioned, legacy plaintext kept); the backup action executor binds/resolves the policy at fire time (dangling → keep + `ActionResult.warning` persisted on the run row); webapp pickers in RuleBuilderDialog + Backups.tsx; OpenAPI + client mirrors updated in lockstep.

**Tech stack:** TypeScript — Express/pg/drizzle API (jest, structural tests only — no HTTP layer), React/vitest webapp, secrets-provider plugin (tsc-verified; plugin jest toolchain gap is pre-existing).

**Base:** worktree `/opt/data/UnifiedNetworkManager-wt/backup-retention-passphrase`, branch `feat/backup-retention-passphrase` @ `origin/main` (1233e327). Provisioned per unm-local-dev (Task 0). Design doc already lives in this worktree at the spec path above.

## Global Constraints

- **Commits are user-gated.** Standing rule: no commit without explicit authorization (e.g. standalone "Commit."). Commit steps below are checkpoints — **ask before executing them**; until then leave changes in the working tree. Never `git add -A`; stage explicitly by path. Check `git status` for lockfile churn before any commit (`npm install` can dirty `package-lock.json` — `git checkout -- <lockfile>` install-induced changes; never fold them into a feature commit).
- **The main checkout `/opt/data/UnifiedNetworkManager` belongs to other work** (dirty tree, foreign branch) — all work happens in this worktree only; never switch branches or write in the main checkout.
- **Tests:** api = jest ONLY (`npx vitest` inside `api/` fails "describe is not defined"). Focused: `cd api && npx jest src/<path>`; full sweep `cd api && npx jest --passWithNoTests --maxWorkers=2` (8 GiB cgroup — never default workers). webapp = vitest: focused `cd webapp && npx vitest run src/<path> --maxWorkers=1`; full `cd webapp && npx vitest run --maxWorkers=1`. Commands must carry their own `cd` (run from worktree root otherwise). Typecheck per package: `cd <pkg> && npx tsc --noEmit`. OpenAPI validator (repo-root script, worktree lacks root node_modules): `NODE_PATH=/opt/data/UnifiedNetworkManager/node_modules node validate-openapi.cjs`.
- **No HTTP test layer** (house reality): route/wiring changes verified via exported seams + fake req/res, `jest.mock` of db/broker modules, and source-text guards (`fs.readFileSync` + assert key lines — cf. `api/src/automations/passphraseSecrets.test.ts`, `api/src/routes/devices.execGate.test.ts` gate-chain pins).
- **Schema changes:** edit `api/src/db/schema.ts` only — NO migration files (house: drizzle push, `api/drizzle.config.ts` → `out: './drizzle'` uncommitted). Additive changes apply automatically: dev `setup.sh` re-runs `drizzle-kit push`; prod API bootstraps at boot (`api/src/schemaBootstrap.ts`). No `--force` needed (nothing data-lossy). Do not run `drizzle-kit push` locally unless a reachable dev Postgres exists.
- **secrets-provider plugin has no runnable jest** (no test files; plugin ts-jest toolchain gap is pre-existing — do NOT fix it in this change). Verify with `cd plugins/secrets-provider && npx tsc --noEmit` + a throwaway node harness against the compiled/`ts-node`-loaded generator if desired; delete harnesses after.
- **Establish the baseline BEFORE any code change** (Task 0) and compare full-suite counts after — the delta must equal exactly the tests added; only NEW failures vs baseline are ours to fix. Rotating failing-suite sets = worker-OOM contention, not regression (re-run with capped workers).
- **Never break:** the restore flow (`POST /backups/restore/apply` keeps its plaintext `passphrase` contract), the archive format (`buildArchive`/`gzipArchive`/`wrapSecrets`/`unwrapSecrets` untouched — existing archives stay restorable), the replication sync path, or the bytes-before-row insert ordering in the backup executor.
- **Secret hygiene (unchanged invariants):** plaintext passphrase never persisted in rule JSON, never in a response; `publicFields` echoes only non-secret generated material; fire-time secret reads use `getSecretFresh` (uncached).
- Prefer house patterns: drizzle `db.select()/insert().values()` chains; `RetentionError`/`BackupError` status-carrying errors; `res.status(...).json({ error })`; webapp `useQuery` + `fieldCls`/`labelCls` styling; client.ts mirror interfaces commented field-for-field with the API.

## Review focus (failure modes most likely to bite)

1. **Legacy secret compat.** Rules saved before this change carry `automation_backup_passphrase` secrets: fire-time read must accept both types, provisioning must create the NEW type, and orphan reclamation (type-agnostic `%secretId%` scan over `automations.actions`) must keep working for both. — Task 2 (tests).
2. **Sweep delete discipline.** Delete bytes THEN row (mirror of insert ordering); a repo provider returning 409/404 must never fail the sweep (row stays, retried next sweep); a backup is never failed over retention metadata. — Task 5 (planner + tolerate tests), Task 7 (executor dangling-policy test).
3. **D8 permission shape.** `POST /backups` requires only `instance:backup` — a user without secrets permissions must still create secrets-section backups via the transient passphrase (no secrets-permission gate added to the route); webapp pickers must degrade gracefully (query 403/empty → transient input mode) instead of breaking the dialog. — Task 6 (contract tests + gate pin), Tasks 10–11 (degradation tests).
4. **Mirror parity.** webapp `client.ts` mirrors (AutomationInternalAction, BackupEntry, AutomationRun, createBackup body) must match the API + OpenAPI field-for-field (house CI drift-checks pin mirrors). — Tasks 8–9.
5. **Picker correctness.** Options filtered by type (`backupPassphrase` + legacy `automation_backup_passphrase`); selecting an existing secret clears the transient field; save still strips transients; validation still accepts secretId OR transient. — Tasks 10–11 (tests).
6. **OpenAPI parity.** New request/response fields land in the spec in the same change (runtime `validateRequests` rejects unknown body fields; CI `validate-openapi.cjs` gates). — Task 8.

---

### Task 0: Provision the worktree + record the baseline

**Files:** none (environment only).

**Interfaces:** none consumed/produced.

- [ ] **Step 1: Provision deps (unm-local-dev fast recipe).** From the worktree root:
  ```bash
  for p in api webapp packages/plugin-sdk plugins/secrets-provider; do
    cp -al /opt/data/UnifiedNetworkManager/$p/node_modules $p/node_modules
  done
  rm -rf api/node_modules/@unm/plugin-sdk webapp/node_modules/@unm/plugin-sdk plugins/secrets-provider/node_modules/@unm/plugin-sdk
  ln -s ../../../packages/plugin-sdk api/node_modules/@unm/plugin-sdk
  ln -s ../../../packages/plugin-sdk webapp/node_modules/@unm/plugin-sdk
  ln -s ../../../../packages/plugin-sdk plugins/secrets-provider/node_modules/@unm/plugin-sdk
  cd packages/plugin-sdk && npm run build
  ```
  Verify: `readlink api/node_modules/@unm/plugin-sdk` prints the relative target; `node -e "console.log(require.resolve('@unm/plugin-sdk',{paths:['<wt>/api/src']}))"` resolves inside the worktree's `packages/plugin-sdk/dist`. Spot-check one pinned devDep's installed version against the lockfile (main checkout may carry install skew). If `npm install` dirties any lockfile: `git checkout -- <lockfile>`.
- [ ] **Step 2: Record the baseline.** `cd api && npx jest --passWithNoTests --maxWorkers=2 > /tmp/brp-baseline-api.log 2>&1; echo "RC=$?"` — record suite/test counts + any pre-existing failures. Then `cd webapp && npx vitest run --maxWorkers=1 > /tmp/brp-baseline-webapp.log 2>&1; echo "RC=$?"` — same. Write both summaries into the task report (not committed). Known load flakes (Diagnostics/Firewall/Plugins xterm timeouts, pkcs12 tmpdir scan, login tests) — isolated re-run decides.
- [ ] **Step 3: No commit.** Environment only.

---

### Task 1: `backupPassphrase` secret type (secrets-provider)

**Files:**
- Modify: `plugins/secrets-provider/src/keygen.ts`
- Modify: `plugins/secrets-provider/src/index.ts`

**Interfaces:**
- Produces (consumed by Tasks 2, 6):
  ```ts
  // keygen.ts
  export function generateBackupPassphrase(): { passphrase: string };  // crypto.randomBytes(32).toString('hex') — 64 chars, house precedent generateTunnelPsk (keygen.ts:47-49)
  // GENERATABLE_TYPES entry (keygen.ts, alongside tunnelPsk):
  backupPassphrase: { type: 'backupPassphrase', generate: () => generateBackupPassphrase() },
  ```
  ```ts
  // index.ts — SECRET_TYPES entry (field shape mirrors the wled `apiKey` entry, index.ts:60-68):
  { type: 'backupPassphrase', label: 'Backup passphrase', fields: [{ name: 'passphrase', secret: true, label: 'Passphrase' }] }
  ```

- [ ] **Step 1: Add the generator + GENERATABLE_TYPES entry** in `keygen.ts` — JSDoc: passphrase for backup secrets-section envelopes; regenerated in place by `POST /regenerate`/`POST /secrets/:id/regenerate` without external input.
- [ ] **Step 2: Add the SECRET_TYPES entry** in `index.ts` — placement next to the other single-field types; the Secrets page create/edit form renders single-field types automatically (precedents: `apiKeyNoSecret`, `scpRefreshToken`, `tunnelPsk` — NOT wled, that precedent does not exist).
- [ ] **Step 3: Verify** — `cd plugins/secrets-provider && npx tsc --noEmit`. Optional throwaway harness exercising `generateBackupPassphrase()` + the GENERATABLE_TYPES lookup (delete after). No jest (plugin toolchain gap — do not fix).
- [ ] **Step 4: Commit checkpoint (user-gated)** — stage `plugins/secrets-provider/src/keygen.ts plugins/secrets-provider/src/index.ts docs/superpowers/specs/2026-12-29-backup-retention-passphrase-secrets-design.md docs/superpowers/plans/2026-12-29-backup-retention-passphrase.md` (the spec + plan ride the first code commit — house pattern); message `feat(secrets): backupPassphrase secret type (generatable single-field)`. **Ask the user first.**

---

### Task 2: `passphraseSecrets` type switch + legacy read

**Files:**
- Modify: `api/src/automations/passphraseSecrets.ts`
- Test: `api/src/automations/passphraseSecrets.test.ts` (existing)

**Interfaces:**
- Produces (consumed by Tasks 6, 7):
  ```ts
  export const PASSPHRASE_SECRET_TYPE = '***';        // was 'automation_backup_passphrase' (:17)
  export const LEGACY_PASSPHRASE_SECRET_TYPE = 'automation_backup_passphrase';
  ```
  `readBackupPassphrase(action)` — unchanged signature (:31) — accepts secrets of EITHER type; error messages unchanged (pinned by existing tests).
  `provisionPassphraseSecrets` — unchanged signature (:84); creates NEW secrets with `PASSPHRASE_SECRET_TYPE` (the createSecret call at ~:105 picks the constant up automatically).
  `collectPassphraseSecretIds` (:48) + `deleteOrphanedPassphraseSecret` (:131) — UNCHANGED: both are type-agnostic (they scan the `secretsPassphraseSecretId` field / `%secretId%` substring over `automations.actions` JSON). Add a JSDoc note saying so.

- [ ] **Step 1: Update the tests FIRST (RED)** — `api/src/automations/passphraseSecrets.test.ts`: provisioned-type assertions flip to `backupPassphrase`; ADD: (a) `getSecretFresh` mock returning `{ type: 'automation_backup_passphrase', fields: { passphrase: 'legacy' } }` → `readBackupPassphrase` returns `'legacy'`; (b) a NEW-type secret reads the same way; (c) provisioning a draft with a transient passphrase creates a secret of type `backupPassphrase` (mock `createSecret` call args).
- [ ] **Step 2: Run to verify RED** — `cd api && npx jest src/automations/passphraseSecrets.test.ts` → new cases fail (type still legacy / legacy read rejected).
- [ ] **Step 3: Implement (GREEN)** — switch the constant, add `LEGACY_PASSPHRASE_SECRET_TYPE`, widen the type check in `readBackupPassphrase` to both, add the type-agnostic JSDoc notes. Run the focused suite → green; then `cd api && npx jest src/automations/ src/routes/ 2>/dev/null || true` sanity (full-suite delta comes in Task 13).
- [ ] **Step 4: Commit checkpoint (user-gated)** — stage the two files; message `feat(automations): provision backupPassphrase secrets, keep legacy automation_backup_passphrase readable`. **Ask first.**

---

### Task 3: Schema columns (backups + automation_runs)

**Files:**
- Modify: `api/src/db/schema.ts`

**Interfaces:**
- Produces (consumed by Tasks 5–7, 9): `backups.retentionPolicyId`, `backups.automationId`, `backups.secretsPassphraseSecretId` (all nullable text); `automationRuns.warning` (nullable text).

- [ ] **Step 1: Extend the `backups` table** (`schema.ts:3553-3575`) — after `providerId`:
  ```ts
  retentionPolicyId: text('retentionPolicyId'),   // NULL = keep forever (same contract as repo_files)
  automationId: text('automationId'),             // producer key — the rule that created it; null = manual
  secretsPassphraseSecretId: text('secretsPassphraseSecretId'), // picker-created backups: secret holding the envelope passphrase
  ```
  plus an index `idx_backups_retention_policy` on `retentionPolicyId` (mirror the `idx_repo_files_retention_policy` pattern at `schema.ts:3478`).
- [ ] **Step 2: Extend `automationRuns`** (`schema.ts:3814+`) — `warning: text('warning')` (nullable; non-fatal advisory from a firing, e.g. dangling retention policy).
- [ ] **Step 3: Verify** — `cd api && npx tsc --noEmit`. No `drizzle-kit push` locally (no guaranteed dev DB); additive columns apply via dev `setup.sh` / prod boot bootstrap. Keep composite-PK constraint names equal to live Postgres (no PK change here).
- [ ] **Step 4: Commit checkpoint (user-gated)** — stage `api/src/db/schema.ts`; message `feat(db): backups retention/producer/passphrase-secret columns + run warning`. **Ask first.**

---

### Task 4: `deleteBackupRow` extraction (shared delete path)

**Files:**
- Modify: `api/src/backup.ts` (add export)
- Modify: `api/src/routes/backups.ts` (DELETE handler reuses it)
- Test: source-text guard inside the Task 5 test file (no separate file)

**Interfaces:**
- Produces (consumed by Tasks 5, 6):
  ```ts
  // api/src/backup.ts
  export async function deleteBackupRow(
    row: Pick<typeof schema.backups.$inferSelect, 'id' | 'source' | 'providerId' | 'sha256'>,
  ): Promise<void>;
  // repo source: deleteRepoBackup(await resolveBoundProvider(row.providerId), row.sha256) — throws BackupError(409) when the instance is gone
  // local source: deleteLocalBackup(row.id)
  // THEN db.delete(schema.backups).where(eq(schema.backups.id, row.id)) — bytes first, row second (mirrors insert ordering)
  ```

- [ ] **Step 1: Add `deleteBackupRow`** to `api/src/backup.ts` (it owns `deleteLocalBackup`/`deleteRepoBackup`/`resolveBoundProvider` + the `db` import — no new imports needed; verify `schema` is imported there, else add).
- [ ] **Step 2: Refactor the DELETE route** (`routes/backups.ts:223-244`) — keep: select row → `404 { error: 'Backup not found' }` when absent → `await deleteBackupRow(row)` → `200 { deleted: true }`; error mapping via `sendError` unchanged. The route keeps its `requireAuth` + `requirePermission('instance:backup')` chain EXACTLY as-is.
- [ ] **Step 3: Verify** — `cd api && npx tsc --noEmit`; behavior pinned by Task 5's guard + the existing manual-delete flow (no HTTP layer — review the diff carefully; it must be a pure extraction).
- [ ] **Step 4: Commit checkpoint (user-gated)** — stage the two files; message `refactor(backups): shared deleteBackupRow (bytes then row) for route + sweep`. **Ask first.**

---

### Task 5: Retention sweep extension — prune backups (TDD)

**Files:**
- Modify: `api/src/fileRepoRetention.ts`
- Create: `api/src/fileRepoRetention.backups.test.ts`

**Interfaces:**
- Produces (consumed by Task 13 verification; wired into the existing worker + manual sweep route):
  ```ts
  // PolicySweepOutcome (fileRepoRetention.ts:74-78) gains:
  backupsDeleted?: number;   // files-only rows omit it; totalDeleted now counts files + backups

  // Pure decision function (unit-testable, house "structural tests only"):
  export function planBackupSweepDeletions(
    backups: { id: string; createdAt: string; automationId: string | null; retentionPolicyId: string }[],
    policies: Pick<RetentionPolicy, 'id' | 'maxAgeDays' | 'keepLatestPerDevice'>[],
    now: Date,
  ): Map<string /*policyId*/, string[] /*backupIds to delete*/>;
  ```
  Semantics (pinned in spec D4/D7): age cutoff `createdAt < now - maxAgeDays*86400e3` via ISO-lexicographic compare (same trick as the file sweep); count dimension groups by producer `automationId ?? 'manual'`, keeps the newest `keepLatestPerDevice` per producer ordered by `createdAt` DESC with `id` DESC tiebreak; a policy with neither dimension deletes nothing; rows whose `retentionPolicyId` is not in `policies` are never returned (caller passes ENABLED policies only; null-policy rows are never queried).

- [ ] **Step 1: Write the failing tests (RED)** — `api/src/fileRepoRetention.backups.test.ts`. Mocks per house pattern (`fileRepoRetention.upload.test.ts`): `jest.mock('./db', () => ({ db: { select: ..., ... }, pool: { query: jest.fn() } }))` covering EVERY named export the module imports (`./db` exports `db` + `pool`; also mock `./backup` → `{ deleteBackupRow: jest.fn() }`, `./systemSettings`, `./fileRepo` as the module graph requires — the factory must include every named import or the suite breaks at load). Planner cases (each a focused `it`):
  1. age-only policy deletes backups older than the cutoff, keeps younger;
  2. count-only policy keeps newest N per producer — two automations' backups interleaved by date, only the oldest per producer group goes; `'manual'` (null automationId) is its own producer;
  3. both dimensions: age applies first, count applies to survivors (per producer);
  4. policy with `maxAgeDays: null, keepLatestPerDevice: null` → empty;
  5. tie stability: equal `createdAt` → `id` DESC decides which survives;
  6. rows with unknown/absent policy ids are never returned;
  7. wiring source-guards: `sweepFileRepoRetention` queries `schema.backups` filtered by the ENABLED policy ids only, calls `planBackupSweepDeletions`, deletes via `deleteBackupRow` inside a per-row `try/catch` (failure → counted nowhere, row stays for the next sweep), tallies `backupsDeleted` per policy, and adds backup deletions to `totalDeleted`.
- [ ] **Step 2: Run to verify RED** — `cd api && npx jest src/fileRepoRetention.backups.test.ts` → planner missing (import error) / wiring guards fail.
- [ ] **Step 3: Implement (GREEN)** — add `inArray` to the drizzle-orm import (`fileRepoRetention.ts:27`); implement `planBackupSweepDeletions` (pure); extend `sweepFileRepoRetention` (:376): after the per-policy file loop, one `db.select().from(schema.backups).where(inArray(schema.backups.retentionPolicyId, enabledPolicyIds))` (skip the query when there are no enabled policies), plan, delete each via `deleteBackupRow(row)` in try/catch, tally. `RetentionSweepResult.totalDeleted` = files + backups; `PolicySweepOutcome.backupsDeleted` set for policies that swept backups (omit for files-only? — set it whenever the backups dimension ran, 0 included; builder's call, pin whichever in tests). Run → green. `cd api && npx tsc --noEmit`.
- [ ] **Step 4: Commit checkpoint (user-gated)** — stage the two files; message `feat(retention): prune backups by policy (age + keep-newest-per-producer)`. **Ask first.**

---

### Task 6: `POST /backups` — D8 passphrase contract + retention binding

**Files:**
- Modify: `api/src/routes/backups.ts`
- Create: `api/src/routes/backups.passphrase.test.ts`

**Interfaces:**
- Produces (consumed by Tasks 9–11):
  ```ts
  // routes/backups.ts — exported seam (no HTTP layer; testable directly):
  export async function resolveBackupPassphrase(
    body: Record<string, unknown>,
    opts: { userId: string; secretLabel?: string },
  ): Promise<{ passphrase?: string; secretId?: string | null }>;
  // Precedence (pinned):
  // 1. body.secretsPassphraseSecretId (non-empty string) → getSecretFresh(id) must exist with a
  //    non-empty fields.passphrase, else BackupError(400) naming the id (wording mirrors
  //    passphraseSecrets.readBackupPassphrase); → { passphrase, secretId: id }.
  // 2. else body.secretsPassphrase (non-empty) → createSecret({ type: 'backupPassphrase',
  //    fields: { passphrase }, label: opts.secretLabel ?? 'Backup passphrase (manual)', userId })
  //    → { passphrase, secretId: created.id }.
  // 3. else body.passphrase (non-empty) — LEGACY → { passphrase, secretId: null }.
  // Both 1+2 present → secretId wins, transient ignored. None → { } (caller's existing
  // sections-vs-passphrase behavior unchanged).
  ```
  Handler changes in `POST /backups` (:138-183): parse optional `retentionPolicyId` (non-empty string → `getRetentionPolicy` from `../fileRepoRetention` → unknown id = `BackupError(400, ...)`; DISABLED policies are accepted — assignment semantics match `PATCH /files/:id/retention`); call `resolveBackupPassphrase(req.body, { userId: req.user?.sub ?? '', secretLabel: name ? \`Backup passphrase (${name})\` : 'Backup passphrase (manual)' })`; pass `resolved.passphrase` into `buildArchive` exactly as today; `insertBackupRow` gains `retentionPolicyId` + `secretsPassphraseSecretId` parameters (nullable, persisted on the row — D9). **Permission chain untouched:** `requireAuth` + `requirePermission('instance:backup')` — no secrets permission added (D8 rationale).

- [ ] **Step 1: Write the failing tests (RED)** — `api/src/routes/backups.passphrase.test.ts`; mocks: `jest.mock('../secretsProvider', () => ({ getSecretFresh: jest.fn(), createSecret: jest.fn(), deleteSecret: jest.fn() }))`, `jest.mock('../fileRepoRetention', () => ({ getRetentionPolicy: jest.fn() }))`, `jest.mock('../db', ...)` + `../backup` as the import graph requires (factory must include every named export used). Cases:
  1. `secretsPassphraseSecretId` + readable secret → passphrase from server-side read, `createSecret` NOT called, `secretId` echoed;
  2. unreadable/missing secret → BackupError 400 naming the id;
  3. transient `secretsPassphrase` → `createSecret` called with type `backupPassphrase` + label + userId; result carries `secretId`;
  4. legacy `passphrase` → no secret module touched, `secretId: null`;
  5. secretId + transient both present → secretId wins (no `createSecret` call);
  6. empty/garbage values fall through (empty string transient → legacy/none);
  7. handler wiring source-guards: `POST /backups` chain still exactly `requireAuth, requirePermission('instance:backup')` (no `secrets:*` gate); handler calls `resolveBackupPassphrase` + `getRetentionPolicy`; `insertBackupRow` persists both new fields;
  8. unknown `retentionPolicyId` → 400 (via the exported helper or source-guard on the route's policy check).
- [ ] **Step 2: Run to verify RED** — `cd api && npx jest src/routes/backups.passphrase.test.ts`.
- [ ] **Step 3: Implement (GREEN)** — add `resolveBackupPassphrase` + wire the handler + extend `insertBackupRow` (:186-203). Run → green; `cd api && npx tsc --noEmit`.
- [ ] **Step 4: Commit checkpoint (user-gated)** — stage the two files; message `feat(backups): D8 passphrase contract (secret id / transient / legacy) + retention binding on create`. **Ask first.**

---

### Task 7: Automation executor — policy binding, dangling warning, run persistence (TDD)

**Files:**
- Modify: `api/src/automations/types.ts` (`InternalAction` :314-344, `AutomationRun` :376-387)
- Modify: `api/src/automations/engine.ts` (internal-action validation :212-232)
- Modify: `api/src/automations/actions.ts` (`ActionResult` :32-39, backup executor :152-209)
- Modify: `api/src/workers/automations.ts` (firing loop :91-156 — warning collection + run-row persistence)
- Create: `api/src/automations/actions.backupRetention.test.ts`
- Modify: `api/src/automations/engine.test.ts` (add validation cases)

**Interfaces:**
- Produces (consumed by Tasks 9, 12):
  ```ts
  // types.ts
  InternalAction.retentionPolicyId?: string | null;  // null/absent = keep forever; a DISABLED policy keeps the binding (backups kept until re-enabled)
  AutomationRun.warning?: string | null;             // non-fatal advisory persisted on the run row
  // actions.ts
  ActionResult.warning?: string;                     // non-fatal advisory — the run stays 'succeeded'
  ```
  Engine validation (backup kind, alongside the existing checks): `retentionPolicyId !== undefined && !== null && (typeof !== 'string' || !trim())` → `` `${where}: retentionPolicyId must be a non-empty string or null` ``.
  Executor (BOTH insert branches, repo + local): resolve before insert —
  ```ts
  let policyId: string | null = action.retentionPolicyId ?? null;
  let warning: string | undefined;
  if (policyId) {
    const p = await getRetentionPolicy(policyId);       // from '../fileRepoRetention'
    if (!p) { policyId = null; warning = `Retention policy ${action.retentionPolicyId} no longer exists — backup kept forever (no policy assigned)`; }
  }
  // insert += { retentionPolicyId: policyId, automationId, secretsPassphraseSecretId: action.secretsPassphraseSecretId ?? null }
  // return { ok: true, planIds: [], warning }
  ```
  D3 pinned: a dangling policy NEVER fails the action (ok stays true). `automationId` is already passed into `executeAction` — no plumbing.
  Firing loop (`workers/automations.ts`): collect `res.warning` across action results; join unique non-empty warnings with `'; '`; persist on the run insert as `warning: joined || null`; run `status` computation UNCHANGED (warnings never flip status).

- [ ] **Step 1: Write the failing tests (RED)** — `actions.backupRetention.test.ts` modeled on `actions.backupSecrets.test.ts` (mock `../db` insert chain, `./passphraseSecrets` → `readBackupPassphrase`, `../backup` helpers, `../fileRepoRetention` → `getRetentionPolicy`). Cases:
  1. existing policy → row carries `retentionPolicyId` + `automationId` + `secretsPassphraseSecretId`, `ok: true`, no warning (repo AND local branch);
  2. dangling policy → row `retentionPolicyId: null`, `warning` set (names the missing id), `ok: true` — the action does NOT fail;
  3. `retentionPolicyId: null`/absent → row null, no policy lookup performed (`getRetentionPolicy` not called), no warning;
  4. disabled policy (getRetentionPolicy returns it — enabled flag irrelevant at fire time) → binding kept;
  5. engine validation: non-string/blank `retentionPolicyId` → the pinned error; `null`/absent → no error (add to `engine.test.ts` following its existing case style);
  6. firing-loop wiring source-guards: warning collection + `warning` on the run insert + status untouched (house source-text guard pattern).
- [ ] **Step 2: Run to verify RED** — `cd api && npx jest src/automations/actions.backupRetention.test.ts src/automations/engine.test.ts`.
- [ ] **Step 3: Implement (GREEN)** across the five production files per the interfaces above. Run focused suites → green; `cd api && npx jest src/automations/ && npx tsc --noEmit`.
- [ ] **Step 4: Commit checkpoint (user-gated)** — stage the listed files; message `feat(automations): backup actions bind retention policies, dangling → keep+warning persisted on run`. **Ask first.**

---

### Task 8: OpenAPI schemas

**Files:**
- Modify: `openapi/unified-network-manager.openapi.yaml`

**Interfaces:** four schema updates (house style `{ type: string, nullable: true }`):
- `BackupCreateRequest` (:19851): += `retentionPolicyId: { type: string, nullable: true, description: "Assigned retention policy (unknown id → 400; disabled policies accepted — kept until re-enabled)" }`, `secretsPassphraseSecretId: { type: string, description: "Existing backupPassphrase secret to use for the secrets envelope (read server-side)" }`, `secretsPassphrase: { type: string, description: "TRANSIENT, write-only — provisions a backupPassphrase secret; never stored, never returned" }`; extend the `passphrase` description with "(legacy — prefer secretsPassphraseSecretId/secretsPassphrase)".
- `BackupEntry` (:19865): += `retentionPolicyId`, `automationId`, `secretsPassphraseSecretId` (all `{ type: string, nullable: true }`, with producer/passphrase-link descriptions).
- `AutomationInternalAction` (:20255): += `retentionPolicyId: { type: string, nullable: true, description: "backup only — assigned retention policy; null/absent = keep forever; dangling id at fire time → backup kept + run warning" }`; FIX the stale `secretsPassphraseSecretId` description (hardcodes `automation_backup_passphrase`) → "type `backupPassphrase` (legacy `automation_backup_passphrase` secrets remain readable and reclaimable)".
- `RetentionSweepResult` (:18413): perPolicy items += `backupsDeleted: { type: integer }`; `totalDeleted` description → "files + backups deleted".
- `AutomationRun` (:20379): += `warning: { type: string, nullable: true, description: "Non-fatal advisory from the firing (e.g. dangling retention policy); status stays succeeded" }`.

- [ ] **Step 1: Edit the five schemas.**
- [ ] **Step 2: Validate** — `cd /opt/data/UnifiedNetworkManager-wt/backup-retention-passphrase && NODE_PATH=/opt/data/UnifiedNetworkManager/node_modules node validate-openapi.cjs; echo "RC=$?"` → RC=0 (CI gate `plugin-tests.yml:46` runs the same).
- [ ] **Step 3: Commit checkpoint (user-gated)** — stage the yaml; message `feat(openapi): backup retention + passphrase-secret contract`. **Ask first.**

---

### Task 9: Webapp client mirrors

**Files:**
- Modify: `webapp/src/api/client.ts`

**Interfaces:** field-for-field parity with the API + OpenAPI (house CI drift-checks pin mirrors):
- `AutomationInternalAction` (:5227-5244) += `retentionPolicyId?: string | null;` (JSDoc mirroring the API comment).
- `BackupEntry` (:3895-3909) += `retentionPolicyId: string | null; automationId: string | null; secretsPassphraseSecretId: string | null;` (with the producer/passphrase-link JSDoc).
- `AutomationRun` (:5293-5303) += `warning?: string | null;`.
- `createBackup` (:6413-6415) body type += `retentionPolicyId?: string; secretsPassphraseSecretId?: string; secretsPassphrase?: string;` (transient doc-comment); `passphrase` doc-comment marked legacy.

- [ ] **Step 1: Edit the four mirror sites.**
- [ ] **Step 2: Verify** — `cd webapp && npx tsc --noEmit`. Cross-check each field against the Task 8 yaml (names, nullability).
- [ ] **Step 3: Commit checkpoint (user-gated)** — stage `webapp/src/api/client.ts`; message `feat(webapp): mirror backup retention + passphrase-secret fields`. **Ask first.**

---

### Task 10: RuleBuilderDialog — retention select + passphrase picker (TDD)

**Files:**
- Modify: `webapp/src/pages/RuleBuilderDialog.tsx`
- Test: `webapp/src/pages/RuleBuilderDialog.test.tsx` (existing)

**Interfaces:**
- Retention select in the backup block (after the destination/provider controls, before Sections):
  - `useQuery({ queryKey: ['retentionPolicies'], queryFn: api.listRetentionPolicies, enabled: <any internal backup block exists> })`;
  - options: `"No policy (keep forever)"` (value `''`) + **enabled** policies only (`p.enabled` filter — disabled ones are NOT offered), labeled `` `${p.name} (${p.maxAgeDays ? p.maxAgeDays + 'd' : 'no age'} · keep ${p.keepLatestPerDevice ?? '∞'}/producer)` ``;
  - `onChange` → `onChange({ ...block, retentionPolicyId: value || undefined })`.
- Passphrase picker (replaces the bare password input at :1023-1033, shown when `effectiveSections(block).includes('secrets')`):
  - `useQuery({ queryKey: ['secrets'], queryFn: api.secrets, enabled: <same> })` — **degradation pinned:** query error/403 (users without `secrets:read`/`self-write`) → picker hidden, transient input shown alone (today's behavior);
  - options: disabled placeholder "Select an existing secret…", then secrets with `type === 'backupPassphrase' || type === 'automation_backup_passphrase'` (label + type chip), then "＋ Create new…";
  - selecting an existing secret → `{ ...block, secretsPassphraseSecretId: id, secretsPassphrase: undefined }`;
  - "Create new…" → reveals the existing transient password input (markup at :1025-1032 reused, `autoComplete="new-password"`, placeholder "Required");
  - when `block.secretsPassphraseSecretId` is set and no transient is typed → keep the existing "Set — leave blank to keep" affordance (a small chip/label naming the bound secret is fine; builder's call).
- UNCHANGED: client validation (:179-188 — already accepts secretId OR transient), transient strip on save (:1268-1270).

- [ ] **Step 1: Write the failing tests (RED)** — extend `RuleBuilderDialog.test.tsx` (jsdom + `vi.mock('../api/client')` house pattern): retention select lists enabled policies only with the pinned label format; selection writes `retentionPolicyId`; `''` clears it; picker lists `backupPassphrase` + legacy secrets and excludes other types; selecting existing sets `secretsPassphraseSecretId` AND clears `secretsPassphrase`; "Create new…" reveals the input; `api.secrets` rejection → input-only mode with no crash; save strips transients (existing pin must still pass).
- [ ] **Step 2: Run to verify RED** — `cd webapp && npx vitest run src/pages/RuleBuilderDialog.test.tsx --maxWorkers=1`.
- [ ] **Step 3: Implement (GREEN)**; re-run → green; `cd webapp && npx tsc --noEmit`.
- [ ] **Step 4: Commit checkpoint (user-gated)** — stage the two files; message `feat(webapp): rule-builder passphrase picker + retention policy select`. **Ask first.**

---

### Task 11: Backups page — retention select + passphrase picker (TDD)

**Files:**
- Modify: `webapp/src/pages/Backups.tsx`
- Create: `webapp/src/pages/Backups.test.tsx` (focused — no page test exists today)

**Interfaces:**
- State: `retentionPolicyId: string`, `passphraseSecretId: string` ('' = none), existing `secretsPassphrase` (transient/new mode).
- Retention select next to Destination/Name (compact `fieldCompactCls`): same options/labels as Task 10 (enabled only, "No policy (keep forever)").
- Passphrase area (shown when `includesSecrets`): same picker pattern as Task 10 — existing `backupPassphrase`/legacy secrets + "＋ Create new…" → transient input; `api.secrets` failure → input-only mode (D8: `instance:backup`-only users keep working).
- Create button disable condition (:349) becomes `(includesSecrets && !passphraseSecretId && secretsPassphrase === '')`.
- Create body (:350-353): += `retentionPolicyId: retentionPolicyId || undefined`; += `passphraseSecretId ? { secretsPassphraseSecretId: passphraseSecretId } : includesSecrets ? { secretsPassphrase: secretsPassphrase } : {}`; legacy `passphrase` spread kept ONLY as the input-mode fallback (same transient field — do not send both).
- Help text (:360-364): when a secret is used → "Stored as a UNM secret (find it on the Secrets page) — you'll need it to restore the secrets section."; input mode keeps today's text.

- [ ] **Step 1: Write the failing tests (RED)** — `Backups.test.tsx` (jsdom + `vi.mock('../api/client')`): create with a picked secret → body carries `secretsPassphraseSecretId` and NO plaintext; create-new mode → body carries `secretsPassphrase`; retention picked → body carries `retentionPolicyId`; disable logic for each mode; `api.secrets` rejection → input-only, create still possible.
- [ ] **Step 2: Run to verify RED** — `cd webapp && npx vitest run src/pages/Backups.test.tsx --maxWorkers=1`.
- [ ] **Step 3: Implement (GREEN)**; re-run → green; `cd webapp && npx tsc --noEmit`.
- [ ] **Step 4: Commit checkpoint (user-gated)** — stage the two files; message `feat(webapp): backups page passphrase picker + retention policy select`. **Ask first.**

---

### Task 12: Run-warning rendering

**Files:**
- Modify: `webapp/src/pages/Automations.tsx`
- Test: source-text guard (Automations.tsx has no page test file; the render is a one-line chip — guard + review, house pattern for wiring without a pure function). If a cheap jsdom render test is practical without heavy query mocking, add it; otherwise the guard suffices (documented deviation).

**Interfaces:**
- Run row (:150-153 area): when `run.warning` is set and `run.status === 'succeeded'` → render `⚠ {run.warning}` in `text-status-warning` (title tooltip = the warning text) next to the status; on non-succeeded statuses the warning renders alongside the existing error text. Status coloring logic unchanged.

- [ ] **Step 1: Write the failing guard (RED)** — read `Automations.tsx`, assert the run-row render references `run.warning` with warning styling.
- [ ] **Step 2: Implement (GREEN)**; guard passes; `cd webapp && npx tsc --noEmit`.
- [ ] **Step 3: Commit checkpoint (user-gated)** — stage the file; message `feat(webapp): surface run warnings (dangling retention policy etc.)`. **Ask first.**

---

### Task 13: Final verification

**Files:** none (gates only; fixes go back through the owning task's commit checkpoint).

- [ ] **Step 1: Full gates** (idle machine; rc-captured, never piped):
  ```bash
  cd api && npx jest --passWithNoTests --maxWorkers=2 > /tmp/brp-final-api.log 2>&1; echo "RC=$?"
  cd webapp && npx vitest run --maxWorkers=1 > /tmp/brp-final-webapp.log 2>&1; echo "RC=$?"
  cd api && npx tsc --noEmit; cd webapp && npx tsc --noEmit; cd plugins/secrets-provider && npx tsc --noEmit
  NODE_PATH=/opt/data/UnifiedNetworkManager/node_modules node validate-openapi.cjs; echo "RC=$?"
  ```
  Compare api/webapp suite+test counts against the Task 0 baseline: delta = exactly the added tests; only NEW failures are ours. Rotating failure sets = contention → re-run capped.
- [ ] **Step 2: E2E skip-ledger.** No local stack → record SKIP + re-run commands; hand the user the manual E2E checklist: (a) Backups page: create a secrets-section backup with a picked new secret → row shows the passphrase secret + retention binding; (b) rule builder: backup action with retention policy → save → trigger → `backups` row carries policy + automationId + secret id; (c) delete the policy → re-fire → backup kept + run shows the warning; (d) hourly/manual sweep prunes per policy (age + per-producer count), repo-409 tolerated; (e) restore with the secret's passphrase (unchanged flow); (f) legacy rule with an `automation_backup_passphrase` secret still fires.
- [ ] **Step 3: Report** — per-task commit list, gate outputs, ledger deviations. Push only on explicit instruction.

---

## Out of scope

- Restore-flow picker / restore-side passphrase changes (free-text stays — D-non-goal; archive format + envelope crypto untouched).
- Replication sync secrets path (target row keeps its own `secretsPassphrase`).
- Default-policy auto-assignment for backups; reassignment machinery on policy deletion (null = keep forever, matching `repo_files`).
- `RetentionPolicy.fileCount` semantics on the policy list (stays repo-files-only — display only).
- Backups-table policy/producer chip column (optional nicety, builder's call — NOT committed work).
- secrets-provider plugin jest toolchain fix (pre-existing gap).
- Migration files / `--force` drizzle runs (additive-only change).