/**
 * Built-in settings profiles + JSON export/import.
 *
 * The settings table is mocked; no real DB is touched. The shipped
 * api/config/profiles.json is loaded for real (it is the source of truth for
 * the built-in profiles).
 */
import { loadBuiltInProfiles } from './profiles';
import {
  SETTING_DESCRIPTORS,
  invalidateSystemSettingsCache,
  listProfiles,
  applyProfile,
  exportSettings,
  importSettings,
} from './systemSettings';
import { db } from './db';

const mockDb = db as unknown as {
  query: { systemSettings: { findMany: jest.Mock } };
  select: jest.Mock;
  transaction: jest.Mock;
  __mockTx: {
    delete: jest.Mock;
    insert: jest.Mock;
  };
};

jest.mock('./db', () => {
  const mockTx = {
    delete: jest.fn(async () => undefined),
    insert: jest.fn(() => ({
      values: jest.fn(() => ({
        onConflictDoUpdate: jest.fn(async () => undefined),
      })),
    })),
  };
  const mockSelectResult: { key: string; value: string }[] = [];
  return {
    db: {
      query: { systemSettings: { findMany: jest.fn(async () => [] as { key: string; value: string }[]) } },
      select: jest.fn(() => ({ from: jest.fn(async () => mockSelectResult) })),
      transaction: jest.fn(async (cb: (tx: unknown) => Promise<void>) => cb(mockTx)),
      __mockTx: mockTx,
    },
    pool: { connect: jest.fn(), query: jest.fn() },
    DEFAULT_CONNECTION_TIMEOUT_MS: 5000,
  };
});

/** Rows seen by the mocked insert chain — shape { key, value, updatedAt }. */
function insertRows(): { key: string; value: string }[] {
  const out: { key: string; value: string }[] = [];
  for (const result of mockDb.__mockTx.insert.mock.results) {
    const call = result.value as { values: jest.Mock };
    for (const valuesCall of call.values.mock.calls) {
      out.push(valuesCall[0] as { key: string; value: string });
    }
  }
  return out;
}

beforeEach(() => {
  jest.clearAllMocks();
  invalidateSystemSettingsCache();
  delete process.env.TELEMETRY_POLL_INTERVAL_MS;
  mockDb.query.systemSettings.findMany.mockResolvedValue([]);
});

afterAll(() => {
  delete process.env.TELEMETRY_POLL_INTERVAL_MS;
});

describe('shipped profiles file (api/config/profiles.json)', () => {
  it('exposes the three built-in profiles', () => {
    const profiles = loadBuiltInProfiles();
    expect(Object.keys(profiles).sort()).toEqual(['default', 'high-performance', 'low-performance']);
    expect(listProfiles().map((p) => p.key).sort()).toEqual(['default', 'high-performance', 'low-performance']);
  });

  it('references only registered settings, with correctly-typed values', () => {
    for (const profile of Object.values(loadBuiltInProfiles())) {
      for (const [key, value] of Object.entries(profile.settings)) {
        const d = SETTING_DESCRIPTORS.find((x) => x.key === key);
        if (!d) throw new Error(`unknown key "${key}" in profile "${profile.key}"`);
        if (d!.type === 'integer') {
          expect(typeof value).toBe('number');
          expect(value).toBeGreaterThanOrEqual(d!.min ?? -Infinity);
          expect(value).toBeLessThanOrEqual(d!.max ?? Infinity);
        } else if (d!.type === 'boolean') {
          expect(typeof value).toBe('boolean');
        } else {
          expect(typeof value).toBe('string');
        }
      }
    }
  });
});

describe('applyProfile', () => {
  it('default profile wipes stored rows and writes only the marker', async () => {
    const out = await applyProfile('default');
    expect(out.profile).toBe('default');
    expect(out.applied).toEqual(['activeProfile']);
    expect(mockDb.__mockTx.delete).toHaveBeenCalled();
    expect(insertRows().map((r) => r.key)).toEqual(['activeProfile']);
  });

  it('low-performance profile writes every profiled key + the marker', async () => {
    const out = await applyProfile('low-performance');
    expect(out.profile).toBe('low-performance');
    expect(out.applied).toContain('activeProfile');
    expect(out.applied).toContain('telemetryPollIntervalMs');
    expect(out.applied).toContain('logRetentionDays');
    expect(out.applied.length).toBeGreaterThan(20);
    expect(insertRows().map((r) => r.key)).toContain('geoipEnabled');
  });

  it('high-performance profile writes its tuning keys', async () => {
    const out = await applyProfile('high-performance');
    expect(out.profile).toBe('high-performance');
    expect(out.applied).toContain('telemetryMaxConcurrency');
    expect(out.applied).toContain('workerStartStaggerMs');
  });

  it('rejects an unknown profile name without writing anything', async () => {
    await expect(applyProfile('nope')).rejects.toThrow(/Unknown settings profile/);
    expect(mockDb.__mockTx.delete).not.toHaveBeenCalled();
  });
});

describe('exportSettings', () => {
  it('all mode exports every registry key with its effective value', async () => {
    const doc = await exportSettings('all');
    expect(doc.version).toBe(1);
    expect(doc.profile).toBe('default');
    expect(doc.settings).toHaveProperty('activeProfile');
    expect(doc.settings).toHaveProperty('telemetryPollIntervalMs');
  });

  it('non-default mode keeps only keys that differ from the default', async () => {
    mockDb.query.systemSettings.findMany.mockResolvedValue([
      { key: 'telemetryPollIntervalMs', value: '90000' },
    ]);
    invalidateSystemSettingsCache();
    const doc = await exportSettings('non-default');
    expect(doc.settings.telemetryPollIntervalMs).toBe(90000);
    expect(doc.settings.logRetentionDays).toBeUndefined();
  });
});

describe('importSettings', () => {
  it('rejects unknown keys with failures and writes nothing', async () => {
    await expect(importSettings({ bogusKey: 1, telemetryPollIntervalMs: 40000 })).rejects.toMatchObject({
      status: 400,
    });
    expect(mockDb.__mockTx.insert).not.toHaveBeenCalled();
  });

  it('reports each invalid key as a failure (all-or-nothing)', async () => {
    let caught: { failures?: { key: string; reason: string }[] } | null = null;
    try {
      await importSettings({
        bogusKey: 1,
        telemetryPollIntervalMs: 'not-a-number',
        logRetentionDays: 14,
      });
    } catch (err) {
      caught = err as { failures?: { key: string; reason: string }[] };
    }
    expect(caught).not.toBeNull();
    const failures = caught!.failures ?? [];
    expect(failures.map((f) => f.key).sort()).toEqual(['bogusKey', 'telemetryPollIntervalMs']);
    expect(mockDb.__mockTx.insert).not.toHaveBeenCalled();
  });

  it('writes the export shape in one transaction', async () => {
    const out = await importSettings({
      version: 1,
      profile: 'default',
      settings: { telemetryPollIntervalMs: 60000, activeProfile: 'low-performance' },
    });
    expect(out.applied.sort()).toEqual(['activeProfile', 'telemetryPollIntervalMs']);
    const keys = insertRows().map((r) => r.key).sort();
    expect(keys).toEqual(['activeProfile', 'telemetryPollIntervalMs']);
  });

  it('writes a flat { key: value } document too', async () => {
    const out = await importSettings({ telemetryPollIntervalMs: 60000 });
    expect(out.applied).toEqual(['telemetryPollIntervalMs']);
  });
});
