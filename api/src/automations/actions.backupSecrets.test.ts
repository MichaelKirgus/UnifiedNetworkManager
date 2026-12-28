/**
 * Task 2 — automation internal backups reach full parity with the manual
 * backup form: the secrets-section passphrase (stored as a UNM secret, read
 * fire-time via the passphrase helper) and the optional nameTemplate.
 * Pins, through the exported executeAction/simulateAction seams (house
 * pattern — same skeleton as actions.backupDestination.test.ts):
 *
 *   1. `secrets` selected + passphrase secret → buildArchive receives
 *      { passphrase } from the secret; row stored normally;
 *   2. unreadable/gone passphrase secret → action fails naming the secret id;
 *      no build, no store, no insert (store-first ordering preserved);
 *   3. `secrets` selected WITHOUT a passphrase secret (explicit sections or
 *      via preset 'all') → hard failure before building — the archive builder
 *      would throw anyway;
 *   4. nameTemplate renders with {{…}} tokens, literals pass through, an
 *      over-long render is sliced to 256, an empty render falls back to the
 *      default `automation-backup-<preset>-<date>` name;
 *   5. dry-run predicts sections/secrets/name and the missing-passphrase
 *      failure; summaries without the new fields are unchanged (regression).
 */

jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('../db', () => ({
  pool: { query: jest.fn() },
  db: {
    query: {
      devices: { findMany: jest.fn() },
      devicePlugins: { findMany: jest.fn() },
      plans: { findMany: jest.fn() },
    },
    insert: jest.fn(),
    update: jest.fn(),
    delete: jest.fn(),
  },
}));

jest.mock('../notifications', () => ({ emitNotification: jest.fn() }));
jest.mock('../fileRepoRetention', () => ({ sweepFileRepoRetention: jest.fn() }));
jest.mock('../utils/createPlanCore', () => ({
  catalogDeviceCount: jest.fn(),
  createPlanCore: jest.fn(),
  PlanBuildError: class PlanBuildError extends Error {},
}));
jest.mock('../workers/planExecutor', () => ({ enqueuePlanExecution: jest.fn() }));
jest.mock('../backup', () => ({
  // 'all' includes secrets HERE so the preset-expansion path is testable.
  PRESETS: { config: ['identity', 'settings'], planned: ['identity'], all: ['identity', 'settings', 'devices', 'secrets'] },
  buildArchive: jest.fn(),
  gzipArchive: jest.fn(),
  scopeForSections: jest.fn(),
  storeLocalBackup: jest.fn(),
  resolveBoundProvider: jest.fn(),
  storeRepoBackup: jest.fn(),
}));
jest.mock('../replication', () => ({ runTargetSync: jest.fn() }));
jest.mock('../secretsProvider', () => ({ deleteSecret: jest.fn(), getSecretFresh: jest.fn() }));
jest.mock('../fileRepoBroker', () => ({ listFileRepoProviders: jest.fn() }));

import { db } from '../db';
import * as backup from '../backup';
import { getSecretFresh } from '../secretsProvider';
import { executeAction, simulateAction } from './actions';
import type { InternalAction, TriggerContext } from './types';

const insertMock = db.insert as unknown as jest.Mock;
let insertValues: jest.Mock;

/** Benign placeholder fixtures — no real endpoints, ids, or bytes. */
const GZ = Buffer.from('placeholder-gzip-bytes');
const LOCAL_SHA = 'a'.repeat(64);

const ctx: TriggerContext = {
  trigger: { id: 't1', type: 'schedule', schedule: { kind: 'interval', everyMinutes: 5 } },
};
const backupAction: InternalAction = { id: 'a1', type: 'internal', kind: 'backup', preset: 'config' };

const asMock = (fn: unknown) => fn as unknown as jest.Mock;
const insertedName = () => (insertValues.mock.calls[0]?.[0] as { name: string }).name;

beforeEach(() => {
  jest.resetAllMocks();
  insertValues = jest.fn().mockResolvedValue(undefined);
  insertMock.mockReturnValue({ values: insertValues });
  asMock(backup.buildArchive).mockResolvedValue({ manifest: {}, tables: {} });
  asMock(backup.gzipArchive).mockReturnValue({ buffer: GZ, sha256: LOCAL_SHA, sizeBytes: 7 });
  asMock(backup.scopeForSections).mockReturnValue('mixed');
  asMock(backup.storeLocalBackup).mockResolvedValue(undefined);
  asMock(getSecretFresh).mockResolvedValue({ type: 'automation_backup_passphrase', fields: { passphrase: 'placeholder-passphrase' } });
});

describe('executeAction — backup secrets passphrase', () => {
  it("passes the secret's passphrase to buildArchive when secrets is selected", async () => {
    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, sections: ['secrets', 'identity'], secretsPassphraseSecretId: 'sec-1' }, ctx);

    expect(res.ok).toBe(true);
    expect(asMock(getSecretFresh)).toHaveBeenCalledWith('sec-1');
    expect(asMock(backup.buildArchive)).toHaveBeenCalledWith(['secrets', 'identity'], { passphrase: 'placeholder-passphrase' });
    expect(asMock(backup.storeLocalBackup)).toHaveBeenCalledTimes(1);
    expect(insertValues).toHaveBeenCalledTimes(1);
  });

  it('an unreadable passphrase secret fails the action naming the secret id — no build, no store, no insert', async () => {
    asMock(getSecretFresh).mockRejectedValue(new Error('secret not found'));

    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, sections: ['secrets'], secretsPassphraseSecretId: 'sec-gone' }, ctx);

    expect(res.ok).toBe(false);
    expect(res.error).toContain('sec-gone');
    expect(asMock(backup.buildArchive)).not.toHaveBeenCalled();
    expect(asMock(backup.storeLocalBackup)).not.toHaveBeenCalled();
    expect(insertValues).not.toHaveBeenCalled();
  });

  it('a malformed secret (no passphrase field) fails naming the secret id', async () => {
    asMock(getSecretFresh).mockResolvedValue({ type: 'automation_backup_passphrase', fields: {} });

    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, sections: ['secrets'], secretsPassphraseSecretId: 'sec-bad' }, ctx);

    expect(res.ok).toBe(false);
    expect(res.error).toContain('sec-bad');
    expect(insertValues).not.toHaveBeenCalled();
  });

  it('secrets selected without a passphrase secret fails before building', async () => {
    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, sections: ['secrets'] }, ctx);

    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/passphrase/i);
    expect(asMock(getSecretFresh)).not.toHaveBeenCalled();
    expect(asMock(backup.buildArchive)).not.toHaveBeenCalled();
    expect(insertValues).not.toHaveBeenCalled();
  });

  it("preset 'all' (secrets via preset expansion) without a passphrase secret fails the same way", async () => {
    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, preset: 'all' }, ctx);

    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/passphrase/i);
    expect(asMock(backup.buildArchive)).not.toHaveBeenCalled();
    expect(insertValues).not.toHaveBeenCalled();
  });

  it('secrets NOT selected never touches the secrets provider even if an id lingers', async () => {
    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, sections: ['identity'], secretsPassphraseSecretId: 'sec-1' }, ctx);

    expect(res.ok).toBe(true);
    expect(asMock(getSecretFresh)).not.toHaveBeenCalled();
    expect(asMock(backup.buildArchive)).toHaveBeenCalledWith(['identity'], {});
  });
});

describe('executeAction — backup nameTemplate', () => {
  it('renders {{…}} tokens into the backups row name', async () => {
    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, nameTemplate: 'unm-{{run.at}}' }, ctx);

    expect(res.ok).toBe(true);
    expect(insertedName()).toMatch(/^unm-\d{4}-\d{2}-\d{2}T/);
  });

  it('a literal template is used as-is', async () => {
    await executeAction('auto-1', 'Nightly backup', { ...backupAction, nameTemplate: 'nightly-full' }, ctx);

    expect(insertedName()).toBe('nightly-full');
  });

  it('a rendered name longer than 256 chars is sliced to the column cap', async () => {
    await executeAction('auto-1', 'Nightly backup', { ...backupAction, nameTemplate: 'x'.repeat(300) }, ctx);

    expect(insertedName()).toHaveLength(256);
  });

  it('an empty render falls back to the default automation name', async () => {
    await executeAction('auto-1', 'Nightly backup', { ...backupAction, nameTemplate: '   ' }, ctx);

    expect(insertedName()).toMatch(/^automation-backup-config-\d{4}-\d{2}-\d{2}$/);
  });
});

describe('simulateAction — backup sections, secrets and custom name', () => {
  it('names the explicit sections and the passphrase state', async () => {
    const sim = await simulateAction('auto-1', 'Nightly backup', { ...backupAction, sections: ['secrets', 'identity'], secretsPassphraseSecretId: 'sec-1' }, ctx);

    expect(sim.status).toBe('would-run');
    expect(sim.summary).toContain('secrets, identity');
    expect(sim.summary).toMatch(/passphrase set/i);
  });

  it('predicts the failure when secrets is selected without a passphrase secret', async () => {
    const sim = await simulateAction('auto-1', 'Nightly backup', { ...backupAction, sections: ['secrets'] }, ctx);

    expect(sim.status).toBe('error');
    expect(`${sim.summary} ${sim.detail ?? ''}`).toMatch(/passphrase/i);
  });

  it("predicts the failure when preset 'all' pulls in secrets without a passphrase secret", async () => {
    const sim = await simulateAction('auto-1', 'Nightly backup', { ...backupAction, preset: 'all' }, ctx);

    expect(sim.status).toBe('error');
    expect(`${sim.summary} ${sim.detail ?? ''}`).toMatch(/passphrase/i);
  });

  it('previews the rendered archive name in the detail', async () => {
    const sim = await simulateAction('auto-1', 'Nightly backup', { ...backupAction, nameTemplate: 'unm-{{run.at}}' }, ctx);

    expect(sim.status).toBe('would-run');
    expect(sim.detail).toMatch(/name: unm-\d{4}/);
  });

  it('summaries without the new fields are unchanged (regression)', async () => {
    const local = await simulateAction('auto-1', 'Nightly backup', backupAction, ctx);
    expect(local.summary).toBe('local backup (config)');
    expect(local.detail ?? null).toBeNull();
  });
});
