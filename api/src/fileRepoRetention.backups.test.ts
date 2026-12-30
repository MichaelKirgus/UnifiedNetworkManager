/**
 * Task 5 — backup pruning inside the retention sweep (TDD).
 *
 * Pins the two halves of the extension:
 *
 *   1. `planBackupSweepDeletions` — the PURE planner (no db): the age cutoff
 *      via ISO-lexicographic compare (strict `<`, same trick as the file
 *      sweep), the count dimension grouped by producer
 *      (`automationId ?? 'manual'`), newest-`keepLatestPerDevice` per producer
 *      surviving (createdAt DESC, id DESC tiebreak), AGE APPLIED FIRST with
 *      the count dimension running on the age survivors, no-dimension policies
 *      deleting nothing, and rows whose retentionPolicyId is not among the
 *      passed policies never returned (the caller passes ENABLED policies
 *      only; null-policy rows are never queried).
 *
 *   2. the `sweepFileRepoRetention` wiring: one SELECT over `schema.backups`
 *      filtered by the ENABLED policy ids (inArray — pinned by rendering the
 *      WHERE with drizzle's PgDialect, house pattern from
 *      diagnosticRetention.test.ts), deletion via `deleteBackupRow` inside a
 *      per-row try/catch (a failing row is counted NOWHERE and stays for the
 *      next sweep), per-policy `backupsDeleted` tallies — ALWAYS present as a
 *      number, 0 included (controller ruling: stable shape for the OpenAPI
 *      schema + webapp client mirror; never omitted, even for files-only
 *      rows) — and backup deletions folded into `totalDeleted` (files +
 *      backups). The query is skipped entirely when there are no enabled
 *      policies.
 *
 * House pattern (fileRepoRetention.upload.test.ts): jest.mock of './db'
 * (db + pool), './backup' → { deleteBackupRow }, './fileRepo',
 * './systemSettings' — the factory for each mocked module includes EVERY
 * named import the module graph pulls in, or the suite breaks at load.
 * Source-text guards for the wiring follow workers/flows.sql-comments.test.ts.
 */

jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('./db', () => ({
  pool: { query: jest.fn() },
  db: {
    query: {
      repoFiles: { findFirst: jest.fn(), findMany: jest.fn() },
      repoRetentionPolicies: { findFirst: jest.fn(), findMany: jest.fn() },
      systemSettings: { findMany: jest.fn() },
    },
    select: jest.fn(),
    insert: jest.fn(),
    update: jest.fn(),
    delete: jest.fn(),
  },
}));

jest.mock('./backup', () => ({ deleteBackupRow: jest.fn() }));

// fileRepoRetention.ts imports exactly { deleteRepoFile } from './fileRepo'.
jest.mock('./fileRepo', () => ({ deleteRepoFile: jest.fn() }));

// fileRepoRetention.ts imports exactly { getEffectiveSettingValue, updateSetting }.
jest.mock('./systemSettings', () => ({
  getEffectiveSettingValue: jest.fn(),
  updateSetting: jest.fn(),
}));

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { PgDialect } from 'drizzle-orm/pg-core';
import { deleteBackupRow } from './backup';
import { db } from './db';
import * as schema from './db/schema';
import { deleteRepoFile } from './fileRepo';
import { planBackupSweepDeletions, sweepFileRepoRetention } from './fileRepoRetention';

const policyFindMany = db.query.repoRetentionPolicies.findMany as jest.Mock;
const filesFindMany = db.query.repoFiles.findMany as jest.Mock;
const selectMock = db.select as jest.Mock;
const mockDeleteBackupRow = deleteBackupRow as jest.Mock;
const mockDeleteRepoFile = deleteRepoFile as jest.Mock;

const dialect = new PgDialect();

const NOW = new Date('2026-12-29T00:00:00.000Z');
const daysAgo = (n: number): string => new Date(Date.now() - n * 86400e3).toISOString();

interface BakInput {
  id: string;
  createdAt: string;
  automationId: string | null;
  retentionPolicyId: string;
}

function bak(id: string, createdAt: string, automationId: string | null, retentionPolicyId = 'pol-1'): BakInput {
  return { id, createdAt, automationId, retentionPolicyId };
}

function pol(id: string, maxAgeDays: number | null, keepLatestPerDevice: number | null): {
  id: string;
  maxAgeDays: number | null;
  keepLatestPerDevice: number | null;
} {
  return { id, maxAgeDays, keepLatestPerDevice };
}

/** A production-shaped repoRetentionPolicies row for the mocks. */
function policyRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: 'pol-1',
    name: 'Keep 30 days',
    description: null,
    category: null,
    namePattern: null,
    maxAgeDays: 30,
    keepLatestPerDevice: null,
    enabled: true,
    createdAt: '2026-12-01T00:00:00.000Z',
    updatedAt: '2026-12-01T00:00:00.000Z',
    ...overrides,
  };
}

/** A production-shaped backups row for the select mock. */
function backupRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: 'bk-1',
    name: 'nightly',
    scope: 'all',
    sections: '[]',
    sizeBytes: 1,
    sha256: 'a'.repeat(64),
    source: 'local',
    providerId: null,
    retentionPolicyId: 'pol-1',
    automationId: null,
    secretsPassphraseSecretId: null,
    createdAt: '2026-12-01T00:00:00.000Z',
    ...overrides,
  };
}

/** Stubs the db.select().from(schema.backups).where(…) chain; returns the where mock. */
function stubBackupsSelect(rows: Record<string, unknown>[]): jest.Mock {
  const where = jest.fn().mockResolvedValue(rows);
  const from = jest.fn().mockReturnValue({ where });
  selectMock.mockReturnValue({ from });
  return where;
}

beforeEach(() => {
  jest.resetAllMocks();
  policyFindMany.mockResolvedValue([]);
  filesFindMany.mockResolvedValue([]);
  mockDeleteBackupRow.mockResolvedValue(undefined);
  mockDeleteRepoFile.mockResolvedValue(undefined);
  stubBackupsSelect([]);
  jest.spyOn(console, 'log').mockImplementation(() => {});
});

afterEach(() => {
  jest.restoreAllMocks();
});

// ── 1. the pure planner ──────────────────────────────────────────────────────

describe('planBackupSweepDeletions — age dimension', () => {
  it('deletes backups older than the cutoff and keeps younger ones (ISO-lexicographic, strict <)', () => {
    // NOW - 30d = 2026-11-29T00:00:00.000Z.
    const backups = [
      bak('bk-young', '2026-12-28T00:00:00.000Z', null),
      bak('bk-boundary', '2026-11-29T00:00:00.000Z', null), // exactly AT the cutoff → kept
      bak('bk-old', '2026-11-01T00:00:00.000Z', null),
    ];
    const plan = planBackupSweepDeletions(backups, [pol('pol-1', 30, null)], NOW);
    expect(plan.get('pol-1')).toEqual(['bk-old']);
  });
});

describe('planBackupSweepDeletions — count dimension', () => {
  it('keeps the newest N per producer — two automations interleaved by date, manual (null) as its own producer', () => {
    const backups = [
      bak('bk-a1', '2026-12-20T00:00:00.000Z', 'auto-1'),
      bak('bk-b1', '2026-12-19T00:00:00.000Z', 'auto-2'),
      bak('bk-m1', '2026-12-18T00:00:00.000Z', null),
      bak('bk-a2', '2026-12-10T00:00:00.000Z', 'auto-1'),
      bak('bk-b2', '2026-11-15T00:00:00.000Z', 'auto-2'),
      bak('bk-m2', '2026-11-02T00:00:00.000Z', null),
      bak('bk-a3', '2026-11-01T00:00:00.000Z', 'auto-1'),
      bak('bk-m3', '2026-10-01T00:00:00.000Z', null),
    ];
    const plan = planBackupSweepDeletions(backups, [pol('pol-1', null, 2)], NOW);
    // auto-1: keep a1,a2 → a3 goes. auto-2: keep b1,b2 → none. manual: keep m1,m2 → m3 goes.
    // Output order is the input-row order (deterministic contract).
    expect(plan.get('pol-1')).toEqual(['bk-a3', 'bk-m3']);
  });
});

describe('planBackupSweepDeletions — both dimensions', () => {
  it('applies age FIRST, then the count dimension to the age survivors (per producer)', () => {
    // Cutoff 2026-11-29: v1/v2 are age violators. keepLatestPerDevice=3 ≥ the
    // 2 survivors — a count-on-ALL-rows reading would "keep" v1 (the newest
    // violator) inside the top-3; the pinned age-first semantics delete BOTH
    // violators. That difference is the pin.
    const backups = [
      bak('bk-s1', '2026-12-20T00:00:00.000Z', 'auto-1'),
      bak('bk-s2', '2026-12-10T00:00:00.000Z', 'auto-1'),
      bak('bk-v1', '2026-11-01T00:00:00.000Z', 'auto-1'),
      bak('bk-v2', '2026-10-01T00:00:00.000Z', 'auto-1'),
    ];
    const plan = planBackupSweepDeletions(backups, [pol('pol-1', 30, 3)], NOW);
    expect(plan.get('pol-1')).toEqual(['bk-v1', 'bk-v2']);
  });
});

describe('planBackupSweepDeletions — degenerate policies', () => {
  it('a policy with maxAgeDays: null AND keepLatestPerDevice: null deletes nothing (entry present, empty)', () => {
    const backups = [
      bak('bk-1', '2020-01-01T00:00:00.000Z', null),
      bak('bk-2', '2026-12-01T00:00:00.000Z', 'auto-1'),
    ];
    const plan = planBackupSweepDeletions(backups, [pol('pol-1', null, null)], NOW);
    expect([...plan.keys()]).toEqual(['pol-1']);
    expect(plan.get('pol-1')).toEqual([]);
  });
});

describe('planBackupSweepDeletions — tie stability', () => {
  it('equal createdAt → id DESC decides which survives', () => {
    const backups = [
      bak('bk-a', '2026-12-15T00:00:00.000Z', 'auto-1'),
      bak('bk-b', '2026-12-15T00:00:00.000Z', 'auto-1'),
    ];
    const plan = planBackupSweepDeletions(backups, [pol('pol-1', null, 1)], NOW);
    // createdAt tie → id DESC: 'bk-b' > 'bk-a' → bk-b is newest, survives.
    expect(plan.get('pol-1')).toEqual(['bk-a']);
  });
});

describe('planBackupSweepDeletions — policy scoping', () => {
  it('never returns rows whose retentionPolicyId is not among the passed policies', () => {
    const backups = [
      bak('bk-ghost', '2020-01-01T00:00:00.000Z', null, 'pol-ghost'), // unknown policy
      bak('bk-disabled', '2020-01-01T00:00:00.000Z', null, 'pol-2'), // policy exists but NOT passed (disabled)
      bak('bk-real', '2020-01-01T00:00:00.000Z', null, 'pol-1'),
    ];
    const plan = planBackupSweepDeletions(backups, [pol('pol-1', 30, null)], NOW);
    expect([...plan.keys()]).toEqual(['pol-1']);
    expect(plan.get('pol-1')).toEqual(['bk-real']);
    for (const ids of plan.values()) {
      expect(ids).not.toContain('bk-ghost');
      expect(ids).not.toContain('bk-disabled');
    }
  });
});

// ── 2. the sweepFileRepoRetention wiring ─────────────────────────────────────

describe('sweepFileRepoRetention — backups wiring', () => {
  it('selects schema.backups WHERE retentionPolicyId IN (enabled policy ids) — PgDialect render pin', async () => {
    policyFindMany.mockResolvedValue([policyRow({ id: 'pol-1' }), policyRow({ id: 'pol-2', name: 'Two' })]);
    const where = stubBackupsSelect([]);

    await sweepFileRepoRetention();

    expect(selectMock).toHaveBeenCalledTimes(1);
    const from = (selectMock.mock.results[0].value as { from: jest.Mock }).from;
    expect(from).toHaveBeenCalledWith(schema.backups);
    const rendered = dialect.sqlToQuery(where.mock.calls[0][0]);
    expect(rendered.sql).toContain('"retentionPolicyId"');
    expect(rendered.sql).toMatch(/\bin\b\s*\(/);
    expect(rendered.params).toEqual(['pol-1', 'pol-2']);
  });

  it('skips the backups query entirely when there are no enabled policies', async () => {
    policyFindMany.mockResolvedValue([]);

    const result = await sweepFileRepoRetention();

    expect(selectMock).not.toHaveBeenCalled();
    expect(mockDeleteBackupRow).not.toHaveBeenCalled();
    expect(result.totalDeleted).toBe(0);
    expect(result.perPolicy).toEqual([]);
  });

  it('deletes each planned backup via deleteBackupRow with the full row; a failing row is counted nowhere and does not wedge the sweep', async () => {
    policyFindMany.mockResolvedValue([policyRow({ id: 'pol-1' })]);
    filesFindMany.mockResolvedValue([]);
    stubBackupsSelect([
      backupRow({ id: 'bk-old1', createdAt: daysAgo(400) }),
      backupRow({ id: 'bk-old2', createdAt: daysAgo(300) }),
      backupRow({ id: 'bk-young', createdAt: daysAgo(1) }),
    ]);
    mockDeleteBackupRow.mockImplementation(async (row: { id: string }) => {
      if (row.id === 'bk-old2') throw new Error('repo provider gone');
    });

    const result = await sweepFileRepoRetention();

    expect(mockDeleteBackupRow).toHaveBeenCalledTimes(2);
    expect(mockDeleteBackupRow).toHaveBeenCalledWith(
      expect.objectContaining({ id: 'bk-old1', source: 'local', sha256: 'a'.repeat(64) }),
    );
    expect(mockDeleteBackupRow).toHaveBeenCalledWith(expect.objectContaining({ id: 'bk-old2' }));
    expect(result.perPolicy[0]).toMatchObject({ policyId: 'pol-1', deleted: 0, backupsDeleted: 1 });
    expect(result.totalDeleted).toBe(1); // the FAILED row is counted NOWHERE
  });

  it('tallies backupsDeleted per policy — ALWAYS present as a number, 0 included (files-only row)', async () => {
    policyFindMany.mockResolvedValue([policyRow({ id: 'pol-1' }), policyRow({ id: 'pol-2', name: 'No backups here' })]);
    filesFindMany.mockResolvedValue([]);
    stubBackupsSelect([
      backupRow({ id: 'bk-1', retentionPolicyId: 'pol-1', createdAt: daysAgo(400) }),
      backupRow({ id: 'bk-2', retentionPolicyId: 'pol-1', createdAt: daysAgo(350) }),
      // pol-2 has NO backups assigned → the backups dimension ran but found
      // nothing for it → its outcome must still carry backupsDeleted: 0.
    ]);

    const result = await sweepFileRepoRetention();

    expect(result.perPolicy).toHaveLength(2);
    const [p1, p2] = result.perPolicy;
    expect(p1).toMatchObject({ policyId: 'pol-1', backupsDeleted: 2 });
    expect('backupsDeleted' in p2).toBe(true);
    expect(typeof p2.backupsDeleted).toBe('number');
    expect(p2.backupsDeleted).toBe(0);
    expect(result.totalDeleted).toBe(2);
  });

  it('folds backup deletions into totalDeleted on top of file deletions (files + backups)', async () => {
    policyFindMany.mockResolvedValue([policyRow({ id: 'pol-1' })]);
    filesFindMany.mockResolvedValue([{ id: 'file-old', name: 'old.bin', createdAt: daysAgo(400) }]);
    stubBackupsSelect([
      backupRow({ id: 'bk-1', createdAt: daysAgo(400) }),
      backupRow({ id: 'bk-2', createdAt: daysAgo(300) }),
    ]);

    const result = await sweepFileRepoRetention();

    expect(mockDeleteRepoFile).toHaveBeenCalledWith('file-old');
    expect(mockDeleteBackupRow).toHaveBeenCalledTimes(2);
    expect(result.perPolicy[0]).toMatchObject({ deleted: 1, backupsDeleted: 2 });
    expect(result.totalDeleted).toBe(3); // 1 file + 2 backups
  });
});

// ── 3. source-text guards (house precedent: flows.sql-comments.test.ts) ─────

describe('wiring source guards (fileRepoRetention.ts)', () => {
  const src = readFileSync(path.join(__dirname, 'fileRepoRetention.ts'), 'utf8');

  it('queries schema.backups filtered by inArray over the enabled policy ids', () => {
    expect(src).toContain('inArray(schema.backups.retentionPolicyId');
  });

  it('plans via planBackupSweepDeletions and deletes via deleteBackupRow inside a per-row try/catch', () => {
    expect(src).toContain('planBackupSweepDeletions(');
    expect(src).toContain('deleteBackupRow(row)');
    const idx = src.indexOf('deleteBackupRow(row)');
    expect(src.slice(Math.max(0, idx - 200), idx)).toContain('try {');
    expect(src.slice(idx, idx + 400)).toContain('} catch');
  });

  it('tallies backupsDeleted per policy and folds it into totalDeleted', () => {
    expect(src).toContain('backupsDeleted');
    expect(src).toMatch(/totalDeleted\s*\+=/);
  });
});
