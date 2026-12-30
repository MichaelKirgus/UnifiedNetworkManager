/**
 * Task 7 — automation backup actions bind retention policies, with a
 * dangling-policy fallback that NEVER fails the action (D3 pin):
 *
 *   1. existing policy → the backups row carries retentionPolicyId +
 *      automationId + secretsPassphraseSecretId; ok true, no warning
 *      (repo AND local insert branches);
 *   2. dangling policy → row keeps the backup with retentionPolicyId null
 *      and a warning naming the missing id; the action stays ok;
 *   3. retentionPolicyId null/absent → row null, getRetentionPolicy NOT
 *      called, no warning (keep forever, no lookup);
 *   4. a DISABLED policy still keeps the binding at fire time (the enabled
 *      flag is irrelevant here — backups are kept until re-enabled);
 *   5. firing-loop wiring source-guards: res.warning is collected across
 *      action results, joined with '; ', persisted on the run insert, and
 *      the status computation is untouched (warnings never flip status).
 *
 * House pattern — same mock skeleton as actions.backupSecrets.test.ts.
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
jest.mock('../fileRepoRetention', () => ({
  sweepFileRepoRetention: jest.fn(),
  getRetentionPolicy: jest.fn(),
}));
jest.mock('../utils/createPlanCore', () => ({
  catalogDeviceCount: jest.fn(),
  createPlanCore: jest.fn(),
  PlanBuildError: class PlanBuildError extends Error {},
}));
jest.mock('../workers/planExecutor', () => ({ enqueuePlanExecution: jest.fn() }));
jest.mock('../backup', () => ({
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

import { readFileSync } from 'fs';
import { join } from 'path';
import { db } from '../db';
import * as backup from '../backup';
import { getRetentionPolicy } from '../fileRepoRetention';
import { executeAction } from './actions';
import type { InternalAction, TriggerContext } from './types';

const insertMock = db.insert as unknown as jest.Mock;
let insertValues: jest.Mock;

const GZ = Buffer.from('placeholder-gzip-bytes');
const LOCAL_SHA = 'a'.repeat(64);

const ctx: TriggerContext = {
  trigger: { id: 't1', type: 'schedule', schedule: { kind: 'interval', everyMinutes: 5 } },
};
const backupAction: InternalAction = { id: 'a1', type: 'internal', kind: 'backup', preset: 'config' };

const asMock = (fn: unknown) => fn as unknown as jest.Mock;
const insertedRow = () => insertValues.mock.calls[0]?.[0] as Record<string, unknown>;

beforeEach(() => {
  jest.resetAllMocks();
  insertValues = jest.fn().mockResolvedValue(undefined);
  insertMock.mockReturnValue({ values: insertValues });
  asMock(backup.buildArchive).mockResolvedValue({ manifest: {}, tables: {} });
  asMock(backup.gzipArchive).mockReturnValue({ buffer: GZ, sha256: LOCAL_SHA, sizeBytes: 7 });
  asMock(backup.scopeForSections).mockReturnValue('mixed');
  asMock(backup.storeLocalBackup).mockResolvedValue(undefined);
  asMock(backup.resolveBoundProvider).mockResolvedValue({ id: 'repo-1' });
  asMock(backup.storeRepoBackup).mockResolvedValue({ sizeBytes: 7, sha256: LOCAL_SHA });
});

describe('executeAction — backup retention-policy binding (local destination)', () => {
  it('an existing policy is bound onto the row together with automationId + passphrase secret id', async () => {
    asMock(getRetentionPolicy).mockResolvedValue({ id: 'pol-1', enabled: true });

    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, retentionPolicyId: 'pol-1', secretsPassphraseSecretId: 'sec-1' }, ctx);

    expect(res.ok).toBe(true);
    expect(res.warning ?? null).toBeNull();
    expect(asMock(getRetentionPolicy)).toHaveBeenCalledWith('pol-1');
    expect(insertedRow()).toMatchObject({
      retentionPolicyId: 'pol-1',
      automationId: 'auto-1',
      secretsPassphraseSecretId: 'sec-1',
      source: 'local',
    });
  });

  it('an existing policy is bound onto the row on the REPO branch too', async () => {
    asMock(getRetentionPolicy).mockResolvedValue({ id: 'pol-1', enabled: true });

    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, destination: 'repo', providerId: 'repo-1', retentionPolicyId: 'pol-1' }, ctx);

    expect(res.ok).toBe(true);
    expect(res.warning ?? null).toBeNull();
    expect(insertedRow()).toMatchObject({
      retentionPolicyId: 'pol-1',
      automationId: 'auto-1',
      secretsPassphraseSecretId: null,
      source: 'repo',
      providerId: 'repo-1',
    });
  });

  it('a DISABLED policy still keeps the binding at fire time (kept until re-enabled)', async () => {
    asMock(getRetentionPolicy).mockResolvedValue({ id: 'pol-off', enabled: false });

    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, retentionPolicyId: 'pol-off' }, ctx);

    expect(res.ok).toBe(true);
    expect(res.warning ?? null).toBeNull();
    expect(insertedRow().retentionPolicyId).toBe('pol-off');
  });

  it('a dangling policy NEVER fails the action — row kept forever + warning naming the missing id', async () => {
    asMock(getRetentionPolicy).mockResolvedValue(null);

    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, retentionPolicyId: 'pol-gone' }, ctx);

    expect(res.ok).toBe(true);
    expect(res.warning).toContain('pol-gone');
    expect(res.warning).toMatch(/kept forever/i);
    expect(insertedRow()).toMatchObject({ retentionPolicyId: null, automationId: 'auto-1' });
  });

  it('retentionPolicyId null/absent → no lookup at all, row null, no warning', async () => {
    const res = await executeAction('auto-1', 'Nightly backup', backupAction, ctx);

    expect(res.ok).toBe(true);
    expect(res.warning ?? null).toBeNull();
    expect(asMock(getRetentionPolicy)).not.toHaveBeenCalled();
    expect(insertedRow().retentionPolicyId).toBeNull();
  });
});

describe('fireRule wiring — warning collection + persistence source-guards', () => {
  const SRC = readFileSync(join(__dirname, '..', 'workers', 'automations.ts'), 'utf8');
  const fnStart = SRC.indexOf('export async function fireRule');

  it('fireRule collects res.warning across action results', () => {
    expect(fnStart).toBeGreaterThan(-1);
    const fnSrc = SRC.slice(fnStart, SRC.indexOf('// ── Metric triggers', fnStart));
    expect(fnSrc).toContain('res.warning');
    // Collected into a warnings list, de-duplicated, joined with '; '.
    expect(fnSrc).toMatch(/new Set\(/);
    expect(fnSrc).toContain("'; '");
  });

  it('the joined warning is persisted on the automation_runs insert', () => {
    const insertIdx = SRC.indexOf('db.insert(schema.automationRuns)');
    expect(insertIdx).toBeGreaterThan(-1);
    const insertSrc = SRC.slice(insertIdx, SRC.indexOf('});', insertIdx));
    expect(insertSrc).toContain('warning:');
    expect(insertSrc).toContain('|| null');
  });

  it('the status computation is untouched — warnings never flip run status', () => {
    const statusIdx = SRC.indexOf('const status = failCount === 0');
    expect(statusIdx).toBeGreaterThan(-1);
    const statusLine = SRC.slice(statusIdx, SRC.indexOf('\n', statusIdx));
    expect(statusLine).not.toContain('warning');
    // The failure notification stays gated on failCount only.
    const notifIdx = SRC.indexOf('if (failCount > 0)');
    expect(notifIdx).toBeGreaterThan(statusIdx);
  });
});