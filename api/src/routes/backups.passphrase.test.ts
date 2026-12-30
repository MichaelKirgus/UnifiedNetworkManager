/**
 * D8 passphrase-contract tests for POST /backups (backup-retention-passphrase
 * Task 6). No HTTP layer exists for routes in this house — the verification
 * surface is the exported `resolveBackupPassphrase` seam (driven directly with
 * the secrets/retention modules mocked) plus source guards over
 * routes/backups.ts pinning the handler wiring: the permission chain, the
 * seam + retention-policy calls, insertBackupRow's new persisted fields, and
 * the transient-secret rollback on the failure path (house pattern:
 * applications.test.ts / diagnostics.permissions.test.ts).
 *
 * Mocks: ../db is mocked so the ESM `uuid` package inside db.ts is never
 * required under Jest's CJS runtime; radius/mutations.ts imports uuid
 * directly, so uuid is stubbed too. ../secretsProvider and
 * ../fileRepoRetention are mocked with EVERY named export the module graph
 * pulls in (routes/backups.ts + backup.ts import sites).
 */

jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

const mockGetSecretFresh = jest.fn();
const mockCreateSecret = jest.fn();
const mockDeleteSecret = jest.fn();
const mockGetSecret = jest.fn();
const mockListSecretProviders = jest.fn();
jest.mock('../secretsProvider', () => ({
  // Used by the resolveBackupPassphrase seam (routes/backups.ts).
  getSecretFresh: mockGetSecretFresh,
  createSecret: mockCreateSecret,
  deleteSecret: mockDeleteSecret,
  // Used by ../backup.ts at module load / runtime — must exist in the factory.
  getSecret: mockGetSecret,
  listSecretProviders: mockListSecretProviders,
  SECRETS_PROVIDER_UUID: '00000000-0000-4000-8000-000000000002',
}));

const mockGetRetentionPolicy = jest.fn();
jest.mock('../fileRepoRetention', () => ({
  getRetentionPolicy: mockGetRetentionPolicy,
}));

const mockInsert = jest.fn();
jest.mock('../db', () => ({
  db: {
    insert: mockInsert,
    select: jest.fn(),
    update: jest.fn(),
    delete: jest.fn(),
    query: {},
  },
  pool: { query: jest.fn(), connect: jest.fn() },
  poolTelemetry: { query: jest.fn() },
  // db.ts exports these as module-level constants — the mock must match.
  isTelemetrySplit: false,
  DEFAULT_CONNECTION_TIMEOUT_MS: 5000,
  DEFAULT_POOL_MAX: 20,
}));

import { readFileSync } from 'fs';
import { join } from 'path';
import { resolveBackupPassphrase } from './backups';
import { BackupError } from '../backup';

const SRC = readFileSync(join(__dirname, 'backups.ts'), 'utf8');

/** The POST /backups handler region: route line through the end of the handler. */
function postHandlerSource(): string {
  const start = SRC.indexOf("backupsRouter.post('/backups',");
  const end = SRC.indexOf('function defaultName', start);
  expect(start).toBeGreaterThan(-1);
  expect(end).toBeGreaterThan(start);
  return SRC.slice(start, end);
}

/** The insertBackupRow function region. */
function insertBackupRowSource(): string {
  const start = SRC.indexOf('async function insertBackupRow(');
  const end = SRC.indexOf('// GET /backups — list stored backups', start);
  expect(start).toBeGreaterThan(-1);
  expect(end).toBeGreaterThan(start);
  return SRC.slice(start, end);
}

/** Asserts a rejected promise carried a 400 BackupError whose message names `idPart`. */
async function expect400Naming(p: Promise<unknown>, idPart: string): Promise<void> {
  let err: unknown;
  try {
    await p;
  } catch (e) {
    err = e;
  }
  expect(err).toBeDefined();
  expect(err).toBeInstanceOf(BackupError);
  expect((err as BackupError).status).toBe(400);
  expect((err as Error).message).toContain(idPart);
}

beforeEach(() => {
  jest.clearAllMocks();
});

describe('resolveBackupPassphrase — precedence 1: picker secret id', () => {
  it('reads the secret server-side and echoes the id; createSecret is NOT called', async () => {
    mockGetSecretFresh.mockResolvedValue({ type: 'backupPassphrase', fields: { passphrase: 'from-the-vault' } });
    const out = await resolveBackupPassphrase({ secretsPassphraseSecretId: 'sec-alpha' }, { userId: 'u1' });
    expect(mockGetSecretFresh).toHaveBeenCalledWith('sec-alpha');
    expect(mockCreateSecret).not.toHaveBeenCalled();
    expect(out).toEqual({ passphrase: 'from-the-vault', secretId: 'sec-alpha' });
  });

  it('a secret that cannot be read → 400 BackupError naming the id', async () => {
    mockGetSecretFresh.mockRejectedValue(new Error('provider offline'));
    await expect400Naming(
      resolveBackupPassphrase({ secretsPassphraseSecretId: 'sec-gone' }, { userId: 'u1' }),
      'sec-gone',
    );
  });

  it('a missing/empty secret (no passphrase field) → 400 BackupError naming the id', async () => {
    mockGetSecretFresh.mockResolvedValue(undefined);
    await expect400Naming(
      resolveBackupPassphrase({ secretsPassphraseSecretId: 'sec-empty' }, { userId: 'u1' }),
      'sec-empty',
    );
    mockGetSecretFresh.mockResolvedValue({ type: 'backupPassphrase', fields: {} });
    await expect400Naming(
      resolveBackupPassphrase({ secretsPassphraseSecretId: 'sec-empty' }, { userId: 'u1' }),
      'sec-empty',
    );
  });
});

describe('resolveBackupPassphrase — precedence 2: transient passphrase', () => {
  it('provisions a backupPassphrase secret with the given label + userId; result carries the new id', async () => {
    mockCreateSecret.mockResolvedValue({ id: 'sec-new', createdAt: '2026-12-29T00:00:00.000Z' });
    const out = await resolveBackupPassphrase(
      { secretsPassphrase: 'transient-value' },
      { userId: 'user-42', secretLabel: 'Backup passphrase (nightly)' },
    );
    expect(mockCreateSecret).toHaveBeenCalledWith({
      type: 'backupPassphrase',
      fields: { passphrase: 'transient-value' },
      label: 'Backup passphrase (nightly)',
      userId: 'user-42',
    });
    expect(out).toEqual({ passphrase: 'transient-value', secretId: 'sec-new' });
  });

  it('falls back to the default label when opts.secretLabel is absent', async () => {
    mockCreateSecret.mockResolvedValue({ id: 'sec-new2', createdAt: '2026-12-29T00:00:00.000Z' });
    await resolveBackupPassphrase({ secretsPassphrase: 'transient-value' }, { userId: 'user-42' });
    expect(mockCreateSecret.mock.calls[0][0].label).toBe('Backup passphrase (manual)');
  });
});

describe('resolveBackupPassphrase — precedence 3: legacy plaintext', () => {
  it('uses body.passphrase as-is with secretId null; no secret module is touched', async () => {
    const out = await resolveBackupPassphrase({ passphrase: 'legacy-value' }, { userId: 'u1' });
    expect(out).toEqual({ passphrase: 'legacy-value', secretId: null });
    expect(mockGetSecretFresh).not.toHaveBeenCalled();
    expect(mockCreateSecret).not.toHaveBeenCalled();
    expect(mockDeleteSecret).not.toHaveBeenCalled();
  });
});

describe('resolveBackupPassphrase — precedence + fall-through', () => {
  it('secret id AND transient both present → secret id wins, transient ignored', async () => {
    mockGetSecretFresh.mockResolvedValue({ type: 'backupPassphrase', fields: { passphrase: 'from-the-vault' } });
    const out = await resolveBackupPassphrase(
      { secretsPassphraseSecretId: 'sec-alpha', secretsPassphrase: 'transient-value' },
      { userId: 'u1' },
    );
    expect(out).toEqual({ passphrase: 'from-the-vault', secretId: 'sec-alpha' });
    expect(mockCreateSecret).not.toHaveBeenCalled();
  });

  it('empty-string transient falls through to legacy', async () => {
    const out = await resolveBackupPassphrase({ secretsPassphrase: '', passphrase: 'legacy-value' }, { userId: 'u1' });
    expect(out).toEqual({ passphrase: 'legacy-value', secretId: null });
    expect(mockCreateSecret).not.toHaveBeenCalled();
  });

  it('whitespace-only secret id trims to empty and falls through', async () => {
    mockGetSecretFresh.mockResolvedValue({ type: 'backupPassphrase', fields: { passphrase: 'x' } });
    const out = await resolveBackupPassphrase(
      { secretsPassphraseSecretId: '   ', passphrase: 'legacy-value' },
      { userId: 'u1' },
    );
    expect(out).toEqual({ passphrase: 'legacy-value', secretId: null });
    expect(mockGetSecretFresh).not.toHaveBeenCalled();
  });

  it('nothing usable → {} (caller sections-vs-passphrase behavior unchanged)', async () => {
    expect(await resolveBackupPassphrase({}, { userId: 'u1' })).toEqual({});
    expect(
      await resolveBackupPassphrase({ secretsPassphraseSecretId: '', secretsPassphrase: '', passphrase: '' }, { userId: 'u1' }),
    ).toEqual({});
    // Non-string garbage is ignored, same as the handler's other body parses.
    expect(
      await resolveBackupPassphrase({ secretsPassphraseSecretId: 42, secretsPassphrase: null, passphrase: { nope: true } }, { userId: 'u1' }),
    ).toEqual({});
  });
});

describe('source guards — POST /backups handler wiring', () => {
  it('permission chain is EXACTLY requireAuth + instance:backup (no secrets:* gate — D8)', () => {
    expect(SRC).toContain(
      "backupsRouter.post('/backups', requireAuth, requirePermission('instance:backup'), async (req, res) => {",
    );
    const handler = postHandlerSource();
    expect(handler).not.toMatch(/requirePermission\('secrets/);
    expect(SRC).not.toMatch(/requirePermission\('secrets/);
  });

  it('handler calls resolveBackupPassphrase and getRetentionPolicy', () => {
    const handler = postHandlerSource();
    expect(handler).toContain('resolveBackupPassphrase(');
    expect(handler).toContain('getRetentionPolicy(');
  });

  it('unknown retentionPolicyId is rejected with a 400 BackupError; DISABLED policies are accepted (no enabled gate)', () => {
    const handler = postHandlerSource();
    // The policy check must reject unknown ids and must NOT gate on policy.enabled
    // (assignment semantics match PATCH /files/:id/retention).
    expect(handler).toMatch(/if \(!policy\) throw new BackupError/);
    expect(handler).not.toMatch(/policy\.enabled/);
  });

  it('insertBackupRow persists BOTH new fields and both call sites pass them', () => {
    const fn = insertBackupRowSource();
    expect(fn).toMatch(/retentionPolicyId: string \| null/);
    expect(fn).toMatch(/secretsPassphraseSecretId: string \| null/);
    expect(fn).toMatch(/^\s*retentionPolicyId,$/m);
    expect(fn).toMatch(/^\s*secretsPassphraseSecretId,$/m);
    const handler = postHandlerSource();
    const calls = handler.match(/insertBackupRow\([^\n]*\)/g) ?? [];
    expect(calls).toHaveLength(2);
    for (const call of calls) {
      expect(call).toContain('retentionPolicyId');
      expect(call).toContain('resolved.secretId');
    }
  });

  it('failure path rolls back a transient-created secret via deleteSecret (never a picker-supplied id)', () => {
    const handler = postHandlerSource();
    // Rollback lives in the handler's catch, AFTER provisioning, keyed off the
    // created-only id — and must not mask the original error (swallowed catch).
    expect(handler).toMatch(/deleteSecret\(createdSecretId\)\.catch\(\(\) => undefined\)/);
    expect(handler).not.toMatch(/deleteSecret\(resolved\.secretId\)/);
    expect(handler.indexOf('resolveBackupPassphrase(')).toBeLessThan(handler.indexOf('deleteSecret('));
    expect(handler).toContain('sendError(res, err)');
  });
});