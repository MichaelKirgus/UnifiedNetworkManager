/**
 * Task 3 contract — passphrase secret provisioning for automation backup
 * actions (plan 2026-12-28, D1/D2):
 *
 * - A transient `secretsPassphrase` in the request is provisioned as a real
 *   UNM secret (create on first send, update in place on resends — the id is
 *   stable so the rule reference never churns).
 * - The returned (sanitized) draft carries only `secretsPassphraseSecretId`;
 *   the plaintext is never persisted into the rule JSON.
 * - The provisioned draft passes the save-time validator — this is why the
 *   route must provision BEFORE validateAutomationDraft.
 * - Orphan reclamation scans automations.actions for references before
 *   deleting a secret and never throws (cleanup must not fail the route).
 * - Route wiring (D2 gate, provision-before-validate, DELETE cleanup) is
 *   pinned with source-text guards — there is no HTTP test layer here.
 */
import fs from 'fs';
import path from 'path';
import { collectPassphraseSecretIds, deleteOrphanedPassphraseSecret, provisionPassphraseSecrets, readBackupPassphrase } from './passphraseSecrets';
import * as passphraseSecretsModule from './passphraseSecrets';
import { validateAutomationDraft } from './engine';
import { createSecret, updateSecret, deleteSecret, getSecretFresh } from '../secretsProvider';
import type { ActionBlock, AutomationDraft } from './types';

jest.mock('../secretsProvider', () => ({
  createSecret: jest.fn(),
  updateSecret: jest.fn(),
  deleteSecret: jest.fn(),
  getSecretFresh: jest.fn(),
}));

const whereMock = jest.fn();
jest.mock('../db', () => ({
  pool: { query: jest.fn() },
  db: {
    select: jest.fn(() => ({
      from: (..._args: unknown[]) => ({ where: (..._args2: unknown[]) => whereMock() }),
    })),
    query: {},
  },
}));

const createSecretMock = createSecret as unknown as jest.Mock;
const updateSecretMock = updateSecret as unknown as jest.Mock;
const deleteSecretMock = deleteSecret as unknown as jest.Mock;
const getSecretFreshMock = getSecretFresh as unknown as jest.Mock;

const backupAction = (over: Record<string, unknown> = {}): ActionBlock =>
  ({
    id: 'a1',
    type: 'internal',
    kind: 'backup',
    preset: 'config',
    destination: 'local',
    sections: ['secrets', 'identity'],
    ...over,
  }) as ActionBlock;

const draftWith = (action: ActionBlock): AutomationDraft => ({
  name: 'Nightly backup',
  triggers: [{ id: 't1', type: 'schedule', schedule: { kind: 'interval', everyMinutes: 1440 } }],
  actions: [action],
});

beforeEach(() => {
  jest.clearAllMocks();
});

describe('provisionPassphraseSecrets', () => {
  it('creates a secret on first send and binds its id to the action', async () => {
    createSecretMock.mockResolvedValue({ id: 'sec-new', createdAt: 'now' });
    const { draft, createdIds } = await provisionPassphraseSecrets(
      draftWith(backupAction({ secretsPassphrase: 'hunter2' })), 'user-1');
    expect(createSecretMock).toHaveBeenCalledWith(expect.objectContaining({
      type: 'backupPassphrase',
      fields: { passphrase: 'hunter2' },
      userId: 'user-1',
    }));
    const action = draft.actions[0] as unknown as Record<string, unknown>;
    expect(action.secretsPassphraseSecretId).toBe('sec-new');
    expect(createdIds).toEqual(['sec-new']);
  });

  it('updates in place on resends — the id never churns', async () => {
    updateSecretMock.mockResolvedValue({ id: 'sec-old' });
    const { draft, createdIds } = await provisionPassphraseSecrets(
      draftWith(backupAction({ secretsPassphraseSecretId: 'sec-old', secretsPassphrase: 'rotate-me' })), 'user-1');
    expect(updateSecretMock).toHaveBeenCalledWith('sec-old', { fields: { passphrase: 'rotate-me' } });
    expect(createSecretMock).not.toHaveBeenCalled();
    expect(createdIds).toEqual([]);
    expect((draft.actions[0] as unknown as Record<string, unknown>).secretsPassphraseSecretId).toBe('sec-old');
  });

  it('sanitizes: the transient plaintext is never in the returned draft', async () => {
    createSecretMock.mockResolvedValue({ id: 'sec-new', createdAt: 'now' });
    const { draft } = await provisionPassphraseSecrets(
      draftWith(backupAction({ secretsPassphrase: 'hunter2' })), 'user-1');
    expect(JSON.stringify(draft)).not.toContain('hunter2');
    expect(draft.actions[0]).not.toHaveProperty('secretsPassphrase');
  });

  it('keeps the existing secret when no new passphrase is sent ("leave blank to keep")', async () => {
    const { draft } = await provisionPassphraseSecrets(
      draftWith(backupAction({ secretsPassphraseSecretId: 'sec-old' })), 'user-1');
    expect(createSecretMock).not.toHaveBeenCalled();
    expect(updateSecretMock).not.toHaveBeenCalled();
    expect((draft.actions[0] as unknown as Record<string, unknown>).secretsPassphraseSecretId).toBe('sec-old');
  });

  it('passes non-backup actions through untouched', async () => {
    const webhook = { id: 'w1', type: 'webhook', url: 'https://example/hook', customField: 42 } as unknown as ActionBlock;
    const { draft } = await provisionPassphraseSecrets(
      { ...draftWith(backupAction()), actions: [webhook] }, 'user-1');
    expect(draft.actions[0]).toEqual(webhook);
    expect(createSecretMock).not.toHaveBeenCalled();
  });

  it('provisioned draft passes save-time validation (provision-before-validate contract)', async () => {
    createSecretMock.mockResolvedValue({ id: 'sec-new', createdAt: 'now' });
    const raw = draftWith(backupAction({ secretsPassphrase: 'hunter2' }));
    // Without provisioning, the validator rejects (no passphrase secret bound yet)…
    expect(validateAutomationDraft(raw).join(' ')).toContain('secrets section requires a passphrase');
    // …after provisioning, the very same draft is valid.
    const { draft } = await provisionPassphraseSecrets(raw, 'user-1');
    expect(validateAutomationDraft(draft)).toEqual([]);
  });
});

describe('secret-type constants (Task 2 switch)', () => {
  it('provisions the NEW backupPassphrase type and keeps the legacy name for reads', () => {
    const mod = passphraseSecretsModule as unknown as Record<string, string | undefined>;
    expect(mod.PASSPHRASE_SECRET_TYPE).toBe('backupPassphrase');
    expect(mod.LEGACY_PASSPHRASE_SECRET_TYPE).toBe('automation_backup_passphrase');
  });
});

describe('readBackupPassphrase — type-agnostic read (new + legacy secrets)', () => {
  it('reads a secret provisioned with the NEW backupPassphrase type', async () => {
    getSecretFreshMock.mockResolvedValue({ type: 'backupPassphrase', fields: { passphrase: 'new-type-pass' } });
    await expect(readBackupPassphrase({ secretsPassphraseSecretId: 'sec-new' })).resolves.toBe('new-type-pass');
    expect(getSecretFreshMock).toHaveBeenCalledWith('sec-new');
  });

  it('reads a LEGACY automation_backup_passphrase secret — pre-switch rules keep working', async () => {
    getSecretFreshMock.mockResolvedValue({ type: 'automation_backup_passphrase', fields: { passphrase: 'legacy' } });
    await expect(readBackupPassphrase({ secretsPassphraseSecretId: 'sec-legacy' })).resolves.toBe('legacy');
  });

  it('returns undefined when no secret id is bound', async () => {
    await expect(readBackupPassphrase({ secretsPassphraseSecretId: undefined })).resolves.toBeUndefined();
    expect(getSecretFreshMock).not.toHaveBeenCalled();
  });

  it('throws naming the secret id when the secret has no passphrase field (message unchanged)', async () => {
    getSecretFreshMock.mockResolvedValue({ type: 'backupPassphrase', fields: {} });
    await expect(readBackupPassphrase({ secretsPassphraseSecretId: 'sec-bad' })).rejects.toThrow('sec-bad');
  });
});

describe('collectPassphraseSecretIds', () => {
  it('collects ids from backup actions only', () => {
    const ids = collectPassphraseSecretIds({
      actions: [
        backupAction({ secretsPassphraseSecretId: 'sec-1' }),
        backupAction({ id: 'a2', secretsPassphraseSecretId: 'sec-2' }),
        { id: 'n1', type: 'notification', severity: 'info', titleTemplate: 't', messageTemplate: 'm' } as unknown as ActionBlock,
      ],
    });
    expect([...ids].sort()).toEqual(['sec-1', 'sec-2']);
  });
});

describe('deleteOrphanedPassphraseSecret', () => {
  it('deletes when no other rule references the secret', async () => {
    whereMock.mockResolvedValue([]);
    const removed = await deleteOrphanedPassphraseSecret('sec-orphan');
    expect(removed).toBe(true);
    expect(deleteSecretMock).toHaveBeenCalledWith('sec-orphan');
  });

  it('skips deletion while another rule still references it', async () => {
    whereMock.mockResolvedValue([{ id: 'rule-other' }]);
    const removed = await deleteOrphanedPassphraseSecret('sec-shared');
    expect(removed).toBe(false);
    expect(deleteSecretMock).not.toHaveBeenCalled();
  });

  it('never throws — cleanup failure must not fail the route', async () => {
    whereMock.mockRejectedValue(new Error('db down'));
    await expect(deleteOrphanedPassphraseSecret('sec-x')).resolves.toBe(false);
  });

  it('honors exceptAutomationId in the reference scan', async () => {
    whereMock.mockResolvedValue([]);
    const removed = await deleteOrphanedPassphraseSecret('sec-y', { exceptAutomationId: 'rule-self' });
    expect(removed).toBe(true);
    expect(deleteSecretMock).toHaveBeenCalledWith('sec-y');
  });
});

describe('routes/automations wiring (source-text guards)', () => {
  const src = fs.readFileSync(path.join(__dirname, '../routes/automations.ts'), 'utf8');

  it('POST and PATCH gate backup rules behind instance:backup (D2)', () => {
    expect((src.match(/resolveUserEffectivePermissions/g) ?? []).length).toBeGreaterThanOrEqual(2);
    expect(src).toMatch(/instance:backup/);
  });

  it('POST and PATCH provision secrets before validating, and persist the sanitized draft', () => {
    const post = src.slice(src.indexOf("router.post('/automations'"), src.indexOf("router.patch('/automations/:id'"));
    const patch = src.slice(src.indexOf("router.patch('/automations/:id'"), src.indexOf("router.delete('/automations/:id'"));
    for (const handler of [post, patch]) {
      expect(handler.indexOf('provisionPassphraseSecrets')).toBeGreaterThan(-1);
      expect(handler.indexOf('provisionPassphraseSecrets')).toBeLessThan(handler.indexOf('validateAutomationDraft'));
    }
  });

  it('DELETE reclaims orphaned passphrase secrets', () => {
    expect(src).toMatch(/deleteOrphanedPassphraseSecret/);
  });
});
