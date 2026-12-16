/**
 * Flows default settings — flowsDefaultTimeRange + flowsDefaultSiteId.
 *
 * The registry is the source of truth; the settings table is mocked; no real
 * DB is touched. The site validate path is probed via the mocked db.query.sites.
 */
import { SETTING_DESCRIPTORS, invalidateSystemSettingsCache, updateSetting, listAllSettings } from './systemSettings';
import { db } from './db';

const mockDb = db as unknown as {
  query: {
    systemSettings: { findMany: jest.Mock };
    sites: { findFirst: jest.Mock };
  };
  select: jest.Mock;
  transaction: jest.Mock;
  __mockPoolQuery: jest.Mock;
};

jest.mock('./db', () => {
  const mockPoolQuery = jest.fn(async () => ({ rows: [] }));
  const mockTx = {
    delete: jest.fn(async () => undefined),
    insert: jest.fn(() => ({
      values: jest.fn(() => ({
        onConflictDoUpdate: jest.fn(async () => undefined),
      })),
    })),
  };
  return {
    db: {
      query: {
        systemSettings: { findMany: jest.fn(async () => [] as { key: string; value: string }[]) },
        sites: { findFirst: jest.fn(async () => null as unknown) },
      },
      select: jest.fn(() => ({ from: jest.fn(async () => [] as { key: string; value: string }[]) })),
      transaction: jest.fn(async (cb: (tx: unknown) => Promise<void>) => cb(mockTx)),
      __mockPoolQuery: mockPoolQuery,
    },
    pool: { connect: jest.fn(), query: mockPoolQuery },
    DEFAULT_CONNECTION_TIMEOUT_MS: 5000,
  };
});

/** Rows written by updateSetting — the raw INSERT argument. */
function insertedValues(): { key: string; value: string }[] {
  const out: { key: string; value: string }[] = [];
  for (const call of mockDb.__mockPoolQuery.mock.calls) {
    if (!Array.isArray(call[1])) continue;
    out.push({ key: call[1][0] as string, value: call[1][1] as string });
  }
  return out;
}

const TIME_RANGE = SETTING_DESCRIPTORS.find((d) => d.key === 'flowsDefaultTimeRange');
const DEFAULT_SITE = SETTING_DESCRIPTORS.find((d) => d.key === 'flowsDefaultSiteId');

beforeEach(() => {
  jest.clearAllMocks();
  invalidateSystemSettingsCache();
  delete process.env.FLOWS_DEFAULT_TIME_RANGE;
  delete process.env.FLOWS_DEFAULT_SITE_ID;
  mockDb.query.systemSettings.findMany.mockResolvedValue([]);
  mockDb.query.sites.findFirst.mockResolvedValue(null);
});

describe('descriptor metadata', () => {
  it('exposes both new Flows descriptors with sane defaults', () => {
    expect(TIME_RANGE).toBeDefined();
    expect(TIME_RANGE?.category).toBe('Flows');
    // 24h was the old hard-coded default — the new default is smaller for big networks.
    expect(TIME_RANGE?.default).toBe('6h');
    expect(TIME_RANGE?.pattern).toBe('^(all|15m|1h|6h|24h|7d|30d)$');
    expect(TIME_RANGE?.envVar).toBe('FLOWS_DEFAULT_TIME_RANGE');

    expect(DEFAULT_SITE).toBeDefined();
    expect(DEFAULT_SITE?.category).toBe('Flows');
    expect(DEFAULT_SITE?.default).toBe('');
    expect(DEFAULT_SITE?.sitePicker).toBe(true);
    expect(DEFAULT_SITE?.envVar).toBe('FLOWS_DEFAULT_SITE_ID');
  });

  it('listAllSettings carries sitePicker / pattern through for the UI', async () => {
    const list = await listAllSettings();
    const range = list.find((s) => s.key === 'flowsDefaultTimeRange');
    const site = list.find((s) => s.key === 'flowsDefaultSiteId');
    expect(range?.pattern).toBe('^(all|15m|1h|6h|24h|7d|30d)$');
    expect(site?.sitePicker).toBe(true);
    expect(site?.defaultValue).toBe('');
  });
});

describe('flowsDefaultTimeRange', () => {
  it.each(['all', '15m', '1h', '6h', '24h', '7d', '30d'])('accepts the preset "%s"', async (preset) => {
    await updateSetting('flowsDefaultTimeRange', preset);
    expect(insertedValues().find((r) => r.key === 'flowsDefaultTimeRange')?.value).toBe(preset);
  });

  it('rejects a bogus preset with a 400', async () => {
    await expect(updateSetting('flowsDefaultTimeRange', '12h')).rejects.toMatchObject({
      status: 400,
    });
  });
});

describe('flowsDefaultSiteId', () => {
  it('accepts the empty string (all sites)', async () => {
    await updateSetting('flowsDefaultSiteId', '');
    expect(insertedValues().find((r) => r.key === 'flowsDefaultSiteId')?.value).toBe('');
  });

  it('accepts an existing site id', async () => {
    mockDb.query.sites.findFirst.mockResolvedValue({ id: 'site-abc' });
    await updateSetting('flowsDefaultSiteId', 'site-abc');
    expect(insertedValues().find((r) => r.key === 'flowsDefaultSiteId')?.value).toBe('site-abc');
    expect(mockDb.query.sites.findFirst).toHaveBeenCalledTimes(1);
  });

  it('rejects an unknown site id with a 400', async () => {
    mockDb.query.sites.findFirst.mockResolvedValue(null);
    await expect(updateSetting('flowsDefaultSiteId', 'site-nope')).rejects.toMatchObject({
      status: 400,
    });
  });
});
