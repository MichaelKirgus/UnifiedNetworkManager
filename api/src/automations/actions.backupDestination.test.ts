/**
 * Task 6 — automation internal backups honor `destination: 'repo'` with a
 * strict `providerId` binding. Pins the executor half of the file-repo
 * instance selection:
 *
 *   1. destination 'repo' + a resolvable providerId → bytes go through the
 *      bound provider (storeRepoBackup) and the backups row carries
 *      source: 'repo' + the provider's id, with the PROVIDER-computed content
 *      identity (same trust rule as POST /backups);
 *   2. destination 'repo' without providerId (or whitespace-only — the trim
 *      semantics of routes/backups.ts) → hard failure mentioning providerId,
 *      no store, no insert;
 *   3. an unresolvable providerId → the failure names the instance id, no
 *      store, no insert (store-first-then-insert ordering: a failed store
 *      leaves no orphan row);
 *   4. destination absent or 'local' → the existing local path byte-for-byte
 *      (regression);
 *   5. dry-run summary: repo destination names destination + provider (unknown
 *      id → the raw id), a missing providerId predicts the runtime failure,
 *      the local summary is unchanged.
 *
 * House pattern (fileRepo.provider.test.ts): jest.mock of the db/broker/backup
 * boundaries — executeAction/simulateAction are the exported seams, no
 * supertest.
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
  PRESETS: { config: ['identity', 'settings'], planned: ['identity'], all: ['identity', 'settings', 'devices'] },
  buildArchive: jest.fn(),
  gzipArchive: jest.fn(),
  scopeForSections: jest.fn(),
  storeLocalBackup: jest.fn(),
  resolveBoundProvider: jest.fn(),
  storeRepoBackup: jest.fn(),
}));
jest.mock('../replication', () => ({ runTargetSync: jest.fn() }));
jest.mock('../secretsProvider', () => ({ deleteSecret: jest.fn() }));
jest.mock('../fileRepoBroker', () => ({ listFileRepoProviders: jest.fn() }));

import { db } from '../db';
import * as backup from '../backup';
import { listFileRepoProviders } from '../fileRepoBroker';
import { executeAction, simulateAction } from './actions';
import type { InternalAction, TriggerContext } from './types';

const insertMock = db.insert as unknown as jest.Mock;
let insertValues: jest.Mock;

/** Benign placeholder fixtures — no real endpoints, ids, or bytes. */
const GZ = Buffer.from('placeholder-gzip-bytes');
const LOCAL_SHA = 'a'.repeat(64);
const REPO_IDENTITY = { sha256: 'b'.repeat(64), sizeBytes: 99 };
const PROVIDER = {
  id: 'p-1',
  name: 'Site A',
  endpoint: 'http://file-repo-placeholder.invalid:9100',
  capabilities: ['fileRepo'],
  lastSeenAt: null,
};

const ctx: TriggerContext = {
  trigger: { id: 't1', type: 'schedule', schedule: { kind: 'interval', everyMinutes: 5 } },
};
const backupAction: InternalAction = { id: 'a1', type: 'internal', kind: 'backup', preset: 'config' };

const asMock = (fn: unknown) => fn as unknown as jest.Mock;

beforeEach(() => {
  jest.resetAllMocks();
  insertValues = jest.fn().mockResolvedValue(undefined);
  insertMock.mockReturnValue({ values: insertValues });
  asMock(backup.buildArchive).mockResolvedValue({ manifest: {}, tables: {} });
  asMock(backup.gzipArchive).mockReturnValue({ buffer: GZ, sha256: LOCAL_SHA, sizeBytes: 7 });
  asMock(backup.scopeForSections).mockReturnValue('mixed');
  asMock(backup.storeLocalBackup).mockResolvedValue(undefined);
  asMock(backup.resolveBoundProvider).mockResolvedValue(PROVIDER);
  asMock(backup.storeRepoBackup).mockResolvedValue(REPO_IDENTITY);
  asMock(listFileRepoProviders).mockResolvedValue([]);
});

describe('executeAction — internal backup, destination repo', () => {
  it('stores via the bound provider and inserts a source:repo row with the provider identity', async () => {
    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, destination: 'repo', providerId: 'p-1' }, ctx);

    expect(res.ok).toBe(true);
    expect(res.planIds).toEqual([]);
    expect(asMock(backup.resolveBoundProvider)).toHaveBeenCalledWith('p-1');
    expect(asMock(backup.storeRepoBackup)).toHaveBeenCalledTimes(1);
    const [provider, buffer] = asMock(backup.storeRepoBackup).mock.calls[0];
    expect(provider).toBe(PROVIDER);
    expect(buffer).toBe(GZ); // the gzipped archive passes through byte-for-byte
    expect(asMock(backup.storeLocalBackup)).not.toHaveBeenCalled();

    expect(insertValues).toHaveBeenCalledTimes(1);
    expect(insertValues).toHaveBeenCalledWith(expect.objectContaining({
      source: 'repo',
      providerId: 'p-1',
      sha256: REPO_IDENTITY.sha256, // provider-computed identity wins over the local hash
      sizeBytes: REPO_IDENTITY.sizeBytes,
      name: expect.stringMatching(/^automation-backup-config-\d{4}-\d{2}-\d{2}$/),
    }));
  });

  it('fails mentioning providerId when destination is repo and no providerId is set', async () => {
    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, destination: 'repo' }, ctx);

    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/providerId/i);
    expect(asMock(backup.resolveBoundProvider)).not.toHaveBeenCalled();
    expect(asMock(backup.storeRepoBackup)).not.toHaveBeenCalled();
    expect(asMock(backup.storeLocalBackup)).not.toHaveBeenCalled();
    expect(insertValues).not.toHaveBeenCalled();
  });

  it('treats a whitespace-only providerId as missing (trim semantics of POST /backups)', async () => {
    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, destination: 'repo', providerId: '   ' }, ctx);

    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/providerId/i);
    expect(asMock(backup.storeRepoBackup)).not.toHaveBeenCalled();
    expect(insertValues).not.toHaveBeenCalled();
  });

  it('an unresolvable providerId fails naming the instance id — no store, no insert', async () => {
    asMock(backup.resolveBoundProvider).mockRejectedValue(
      new Error('File-repo instance "p-gone" is not registered or online — its backup bytes cannot be reached'),
    );
    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, destination: 'repo', providerId: 'p-gone' }, ctx);

    expect(res.ok).toBe(false);
    expect(res.error).toContain('p-gone');
    expect(asMock(backup.storeRepoBackup)).not.toHaveBeenCalled();
    // store-first-then-insert: a failed store must leave NO backups row behind.
    expect(insertValues).not.toHaveBeenCalled();
  });
});

describe('executeAction — local destination is unchanged', () => {
  it('destination absent: stores locally and inserts source:local with providerId null', async () => {
    const res = await executeAction('auto-1', 'Nightly backup', backupAction, ctx);

    expect(res.ok).toBe(true);
    expect(asMock(backup.resolveBoundProvider)).not.toHaveBeenCalled();
    expect(asMock(backup.storeRepoBackup)).not.toHaveBeenCalled();
    expect(asMock(backup.storeLocalBackup)).toHaveBeenCalledTimes(1);
    const [id, buffer] = asMock(backup.storeLocalBackup).mock.calls[0];
    expect(typeof id).toBe('string');
    expect(buffer).toBe(GZ); // byte-for-byte passthrough
    expect(insertValues).toHaveBeenCalledWith(expect.objectContaining({
      source: 'local',
      providerId: null,
      sha256: LOCAL_SHA,
      sizeBytes: 7,
    }));
  });

  it('destination "local" behaves exactly like absent', async () => {
    const res = await executeAction('auto-1', 'Nightly backup', { ...backupAction, destination: 'local' }, ctx);

    expect(res.ok).toBe(true);
    expect(asMock(backup.resolveBoundProvider)).not.toHaveBeenCalled();
    expect(asMock(backup.storeRepoBackup)).not.toHaveBeenCalled();
    expect(asMock(backup.storeLocalBackup)).toHaveBeenCalledTimes(1);
    expect(insertValues).toHaveBeenCalledWith(expect.objectContaining({
      source: 'local',
      providerId: null,
    }));
  });
});

describe('simulateAction — dry-run summary for internal backups', () => {
  it('repo destination names the provider; an unknown id falls back to the raw id', async () => {
    asMock(listFileRepoProviders).mockResolvedValue([
      { id: 'p-1', name: 'Site A', endpoint: 'http://file-repo-placeholder.invalid', online: true },
    ]);

    const known = await simulateAction('auto-1', 'Nightly backup', { ...backupAction, destination: 'repo', providerId: 'p-1' }, ctx);
    expect(known.status).toBe('would-run');
    expect(known.summary).toContain('repo');
    expect(known.summary).toContain('Site A');
    expect(known.summary).not.toMatch(/^local backup/);

    const unknown = await simulateAction('auto-1', 'Nightly backup', { ...backupAction, destination: 'repo', providerId: 'p-gone' }, ctx);
    expect(unknown.status).toBe('would-run');
    expect(unknown.summary).toContain('p-gone');
  });

  it('repo destination without providerId predicts the runtime failure', async () => {
    const sim = await simulateAction('auto-1', 'Nightly backup', { ...backupAction, destination: 'repo' }, ctx);

    expect(sim.status).toBe('error');
    expect(`${sim.summary} ${sim.detail ?? ''}`).toMatch(/providerId/i);
  });

  it('local summary is unchanged', async () => {
    const sim = await simulateAction('auto-1', 'Nightly backup', backupAction, ctx);

    expect(sim.status).toBe('would-run');
    expect(sim.summary).toBe('local backup (config)');
  });
});