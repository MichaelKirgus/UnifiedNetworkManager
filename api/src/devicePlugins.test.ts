/**
 * Device plugin broker tests — addAssignment secretId sentinel parity.
 *
 * Follow-up to PR #370 (final whole-branch review, ledger item 6): the app
 * broker normalizes an empty-string secretId to NULL (applicationPlugins.ts
 * `input.secretId || null`); the device broker must do the same so '' never
 * persists on device_plugins (it would defeat `WHERE secretId IS NULL`
 * queries and diverge from the app-side contract). updateAssignment already
 * treats '' as a clear — addAssignment now matches.
 *
 * DB-mocking conventions follow applicationPlugins.test.ts (db module mocked
 * so db.ts never loads; no supertest).
 */

jest.mock('./db', () => ({
  db: {
    query: {
      devices: { findFirst: jest.fn() },
      plugins: { findFirst: jest.fn(), findMany: jest.fn() },
      secrets: { findFirst: jest.fn(), findMany: jest.fn() },
      devicePlugins: { findFirst: jest.fn(), findMany: jest.fn() },
    },
    insert: jest.fn(),
    update: jest.fn(),
    delete: jest.fn(),
    transaction: jest.fn(),
  },
  dbTelemetry: {},
  poolTelemetry: {},
}));

jest.mock('uuid', () => ({ v4: () => '11111111-1111-4111-8111-111111111111' }));

import { db } from './db';
import { addAssignment } from './devicePlugins';

const mockDb = db as unknown as {
  query: {
    devices: { findFirst: jest.Mock };
    plugins: { findFirst: jest.Mock; findMany: jest.Mock };
    secrets: { findFirst: jest.Mock; findMany: jest.Mock };
    devicePlugins: { findFirst: jest.Mock; findMany: jest.Mock };
  };
  insert: jest.Mock;
  update: jest.Mock;
  delete: jest.Mock;
  transaction: jest.Mock;
};

let valuesFn: jest.Mock;

/** Fresh-device stubs: device+plugin exist, no siblings, no duplicate. */
function stubFreshDevice() {
  mockDb.query.devices.findFirst.mockResolvedValue({ id: 'd1' });
  mockDb.query.plugins.findFirst.mockResolvedValue({ id: 'p1', name: 'p', credentialSlots: null });
  mockDb.query.devicePlugins.findMany.mockResolvedValue([]);
}

const finalRow = (secretId: string | null) => ({
  id: 'a1',
  deviceId: 'd1',
  pluginId: 'p1',
  secretId,
  extraCredentials: null,
  isPrimary: true,
  order: 0,
  createdAt: '2026-12-25T00:00:00.000Z',
});

beforeEach(() => {
  jest.clearAllMocks();
  valuesFn = jest.fn();
  mockDb.insert.mockImplementation(() => ({ values: valuesFn }));
});

describe('addAssignment secretId sentinel', () => {
  it('normalizes an empty-string secretId to NULL on insert (parity with the app broker)', async () => {
    stubFreshDevice();
    mockDb.query.devicePlugins.findFirst
      .mockResolvedValueOnce(null)
      .mockResolvedValue(finalRow(null));

    await addAssignment({ deviceId: 'd1', pluginId: 'p1', secretId: '' });

    expect(valuesFn).toHaveBeenCalledTimes(1);
    const inserted = valuesFn.mock.calls[0][0];
    expect(inserted.secretId).toBeNull();
    // '' is a falsy sentinel: it must normalize BEFORE validation, never
    // triggering a secret lookup.
    expect(mockDb.query.secrets.findFirst).not.toHaveBeenCalled();
  });

  it('stores NULL when no secretId is given', async () => {
    stubFreshDevice();
    mockDb.query.devicePlugins.findFirst
      .mockResolvedValueOnce(null)
      .mockResolvedValue(finalRow(null));

    await addAssignment({ deviceId: 'd1', pluginId: 'p1' });

    expect(valuesFn).toHaveBeenCalledTimes(1);
    expect(valuesFn.mock.calls[0][0].secretId).toBeNull();
    expect(mockDb.query.secrets.findFirst).not.toHaveBeenCalled();
  });

  it('stores a provided secretId after confirming the secret exists', async () => {
    stubFreshDevice();
    mockDb.query.secrets.findFirst.mockResolvedValue({ id: 's1', type: 'usernamePassword' });
    mockDb.query.devicePlugins.findFirst
      .mockResolvedValueOnce(null)
      .mockResolvedValue(finalRow('s1'));

    const result = await addAssignment({ deviceId: 'd1', pluginId: 'p1', secretId: 's1' });

    expect(mockDb.query.secrets.findFirst).toHaveBeenCalled();
    expect(valuesFn.mock.calls[0][0].secretId).toBe('s1');
    expect(result.secretId).toBe('s1');
  });
});