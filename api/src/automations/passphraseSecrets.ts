/**
 * Passphrase secret lifecycle for automation backup actions.
 *
 * The secrets-envelope passphrase is provisioned as a real UNM secret when the
 * rule is saved (routes/automations.ts) — the rule block stores only
 * `secretsPassphraseSecretId`, so GET /automations never serves plaintext.
 * This module owns both sides: provisioning + orphan reclamation at save time,
 * and the fire-time read below.
 */
import { createSecret, deleteSecret, getSecretFresh, updateSecret } from '../secretsProvider';
import { db } from '../db';
import * as schema from '../db/schema';
import { and, like, ne } from 'drizzle-orm';
import type { ActionBlock, AutomationDraft, InternalAction } from './types';

/**
 * Secret conventions for automation backup passphrase secrets.
 *
 * `backupPassphrase` is the CURRENT type — byte-identical to the type the
 * secrets-provider plugin generates (plugins/secrets-provider/src/keygen.ts).
 * Secrets created before the switch carry the legacy type and stay readable
 * forever: the fire-time read keys off the `passphrase` field only, so both
 * types work with no migration.
 */
export const PASSPHRASE_SECRET_TYPE = 'backupPassphrase';
export const LEGACY_PASSPHRASE_SECRET_TYPE = 'automation_backup_passphrase';
const PASSPHRASE_SECRET_LABEL = 'Automation backup passphrase';

/**
 * Reads the passphrase for a backup action that selected the `secrets` section.
 *
 * - No passphrase secret on the action → undefined (the executor treats
 *   `secrets` selected without one as a hard failure before building).
 * - Secret gone or malformed → throws naming the secret id, so the automation
 *   run surfaces an actionable error instead of a confusing archive failure.
 *
 * Fresh read (no TTL cache): a rotated passphrase must take effect on the very
 * next backup, and backups are low-frequency — cache hits are worthless here.
 *
 * Type-agnostic by design: accepts secrets of EITHER `PASSPHRASE_SECRET_TYPE`
 * (current) or `LEGACY_PASSPHRASE_SECRET_TYPE` (pre-switch rules). The read
 * keys off the `passphrase` field only — no type check is applied, so both
 * types work unchanged and the error messages below stay exactly as pinned.
 */
export async function readBackupPassphrase(action: Pick<InternalAction, 'secretsPassphraseSecretId'>): Promise<string | undefined> {
  const id = typeof action.secretsPassphraseSecretId === 'string' ? action.secretsPassphraseSecretId.trim() : '';
  if (!id) return undefined;
  let secret;
  try {
    secret = await getSecretFresh(id);
  } catch (err) {
    throw new Error(`Backup passphrase secret ${id} could not be read: ${(err as Error).message}`);
  }
  const passphrase = secret?.fields?.passphrase;
  if (typeof passphrase !== 'string' || !passphrase) {
    throw new Error(`Backup passphrase secret ${id} has no "passphrase" field`);
  }
  return passphrase;
}

/**
 * All passphrase secret ids referenced by the backup actions of a draft.
 *
 * Type-agnostic: scans the `secretsPassphraseSecretId` field of backup
 * actions — the referenced secret's type (current or legacy) is irrelevant.
 */
export function collectPassphraseSecretIds(draft: Pick<AutomationDraft, 'actions'>): string[] {
  const ids: string[] = [];
  for (const a of Array.isArray(draft.actions) ? draft.actions : []) {
    if (!(a?.type === 'internal' && a.kind === 'backup')) continue;
    const id = (a as InternalAction).secretsPassphraseSecretId;
    if (typeof id === 'string' && id.trim()) ids.push(id.trim());
  }
  return ids;
}

export interface ProvisionResult {
  /** Sanitized draft — the transient `secretsPassphrase` never survives into it. */
  draft: AutomationDraft;
  /** Ids of secrets NEWLY CREATED by this call — the rollback set for validation failures. */
  createdIds: string[];
  /** All passphrase secret ids the sanitized draft references after provisioning. */
  provisionedIds: string[];
}

/**
 * Provisions passphrase secrets for backup actions carrying a transient
 * `secretsPassphrase` and returns the sanitized draft with only
 * `secretsPassphraseSecretId` references.
 *
 * - Transient passphrase + action already bound → the secret is updated IN
 *   PLACE (same id — every reference keeps working, the id never churns).
 * - Transient passphrase + unbound action → a new secret is created and its id
 *   bound to the action.
 * - The transient field is always stripped from the returned draft: the
 *   plaintext must never ride into the persisted rule JSON.
 * - An action with a bound id but no new passphrase keeps the existing secret
 *   ("leave blank to keep" semantics).
 *
 * Callers must run this BEFORE validateAutomationDraft (the validator requires
 * the id binding) and roll back `createdIds` when validation then fails.
 */
export async function provisionPassphraseSecrets(draft: AutomationDraft, userId: string): Promise<ProvisionResult> {
  const actions = Array.isArray(draft.actions) ? draft.actions : [];
  const createdIds: string[] = [];
  const nextActions: ActionBlock[] = [];
  for (const a of actions) {
    if (!(a?.type === 'internal' && a.kind === 'backup')) {
      nextActions.push(a);
      continue;
    }
    const block: InternalAction = a;
    const transient = typeof block.secretsPassphrase === 'string' ? block.secretsPassphrase : '';
    // Sanitize first: the transient plaintext must never ride along.
    const sanitized: InternalAction = { ...block };
    delete sanitized.secretsPassphrase;
    if (!transient) {
      nextActions.push(sanitized);
      continue;
    }
    const existingId = typeof block.secretsPassphraseSecretId === 'string' && block.secretsPassphraseSecretId.trim()
      ? block.secretsPassphraseSecretId.trim()
      : '';
    if (existingId) {
      await updateSecret(existingId, { fields: { passphrase: transient } });
      nextActions.push({ ...sanitized, secretsPassphraseSecretId: existingId });
    } else {
      const created = await createSecret({
        type: PASSPHRASE_SECRET_TYPE,
        fields: { passphrase: transient },
        label: PASSPHRASE_SECRET_LABEL,
        userId,
      });
      createdIds.push(created.id);
      nextActions.push({ ...sanitized, secretsPassphraseSecretId: created.id });
    }
  }
  const sanitizedDraft: AutomationDraft = { ...draft, actions: nextActions };
  return { draft: sanitizedDraft, createdIds, provisionedIds: collectPassphraseSecretIds(sanitizedDraft) };
}

/**
 * Deletes a passphrase secret when no other rule references it. The reference
 * scan runs over the automations.actions JSON (same pattern as
 * deletePlanWithSecrets). `exceptAutomationId` excludes one rule from the scan
 * — pass it when the row still exists; post-delete cleanup needs no exclusion.
 *
 * Never throws: reclamation is best-effort and must not fail the route.
 *
 * Type-agnostic: the reference scan matches the `%secretId%` substring over
 * the automations.actions JSON — works for secrets of either type
 * (current `backupPassphrase` or legacy `automation_backup_passphrase`).
 */
export async function deleteOrphanedPassphraseSecret(secretId: string, opts: { exceptAutomationId?: string } = {}): Promise<boolean> {
  try {
    const conds = [like(schema.automations.actions, `%${secretId}%`)];
    if (opts.exceptAutomationId) conds.push(ne(schema.automations.id, opts.exceptAutomationId));
    const refs = await db.select({ id: schema.automations.id }).from(schema.automations).where(and(...conds));
    if (refs.length > 0) return false; // still referenced by another rule — shared-passphrase edge
    await deleteSecret(secretId);
    return true;
  } catch {
    return false;
  }
}
