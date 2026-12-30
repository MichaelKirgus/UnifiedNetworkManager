/**
 * Unit pins for resolvePrimaryAssignment (devicePlugins.ts) — the
 * "which plugin serves this device" lookup extracted (task 10e) from four
 * byte-identical copies: GET /devices/:id/state, GET /devices/:id/probe and
 * POST /devices/:id/filesystem (routes/devices.ts) and
 * resolveConsoleTarget (deviceConsole.ts).
 *
 * Preserved semantics: an explicit non-empty pluginId wins WITHOUT a db
 * query; otherwise the isPrimary row wins, else the first row; no
 * assignments → null (each caller keeps its own 400 "Device has no plugin
 * assignment" error shape — res.status(400).json in the routes,
 * DeviceConsoleError(400, …) in the console broker).
 */
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('./db', () => {
  const devicePluginsFindMany = jest.fn(async (_opts?: unknown) => []);
  return {
    __mock: { devicePluginsFindMany },
    pool: { query: jest.fn(), connect: jest.fn() },
    poolTelemetry: { query: jest.fn() },
    dbTelemetry: {},
    db: {
      query: {
        devicePlugins: { findMany: devicePluginsFindMany },
      },
    },
  };
});

import { resolvePrimaryAssignment } from './devicePlugins';

interface DbMocks {
  devicePluginsFindMany: jest.Mock;
}
const mocks = (jest.requireMock('./db') as { __mock: DbMocks }).__mock;

const assignment = (pluginId: string, isPrimary = false) => ({ pluginId, isPrimary });

describe('resolvePrimaryAssignment', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('returns an explicit pluginId without touching the db', async () => {
    await expect(resolvePrimaryAssignment('dev-a', 'plug-x')).resolves.toBe('plug-x');
    expect(mocks.devicePluginsFindMany).not.toHaveBeenCalled();
  });

  it('treats an empty-string pluginId as not provided', async () => {
    mocks.devicePluginsFindMany.mockResolvedValue([assignment('plug-a'), assignment('plug-b', true)]);
    await expect(resolvePrimaryAssignment('dev-a', '')).resolves.toBe('plug-b');
    expect(mocks.devicePluginsFindMany).toHaveBeenCalledTimes(1);
  });

  it('prefers the isPrimary row over the first row', async () => {
    mocks.devicePluginsFindMany.mockResolvedValue([assignment('plug-a'), assignment('plug-b', true)]);
    await expect(resolvePrimaryAssignment('dev-a')).resolves.toBe('plug-b');
  });

  it('falls back to the first row when none is primary', async () => {
    mocks.devicePluginsFindMany.mockResolvedValue([assignment('plug-a'), assignment('plug-b')]);
    await expect(resolvePrimaryAssignment('dev-a')).resolves.toBe('plug-a');
  });

  it('returns null when the device has no assignments', async () => {
    mocks.devicePluginsFindMany.mockResolvedValue([]);
    await expect(resolvePrimaryAssignment('dev-a')).resolves.toBeNull();
  });
});
