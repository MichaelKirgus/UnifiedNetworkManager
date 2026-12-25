/**
 * Application-scoped action dispatch (Task 4) + the execute-route seam.
 *
 * The route's behavior is pinned through the exported `executePluginAction`
 * seam with fake req/res (the repo has no supertest — the plan's test
 * doctrine), and the dispatch through a fake plugin transport (pluginAxios)
 * that captures the POST /config body.
 *
 * F1 is the point of these tests: app-scoped dispatch resolves credentials
 * ONLY from the application_plugins binding — never from the device's
 * assignment. The no-binding case must fail explicitly rather than silently
 * fall back to a device secret (which could authenticate against the WRONG
 * instance on a multi-instance host — the bug this feature exists to kill).
 * The fixtures seed a device assignment carrying a DIFFERENT secret so any
 * leak is observable.
 */

jest.mock('uuid', () => ({ v4: () => '99999999-9999-4999-8999-999999999999' }));

jest.mock('../db', () => {
  const devicesFindFirst = jest.fn();
  const devicePluginsFindFirst = jest.fn();
  const pluginsFindFirst = jest.fn();
  const applicationsFindFirst = jest.fn();
  const applicationPluginsFindFirst = jest.fn();
  const containersFindFirst = jest.fn();
  return {
    __mock: {
      devicesFindFirst,
      devicePluginsFindFirst,
      pluginsFindFirst,
      applicationsFindFirst,
      applicationPluginsFindFirst,
      containersFindFirst,
    },
    pool: { query: jest.fn(), connect: jest.fn() },
    poolTelemetry: { query: jest.fn() },
    isTelemetrySplit: false,
    dbTelemetry: {},
    db: {
      insert: jest.fn(),
      query: {
        devices: { findFirst: devicesFindFirst },
        devicePlugins: { findFirst: devicePluginsFindFirst },
        plugins: { findFirst: pluginsFindFirst },
        applications: { findFirst: applicationsFindFirst },
        applicationPlugins: { findFirst: applicationPluginsFindFirst },
        containers: { findFirst: containersFindFirst },
      },
    },
  };
});
jest.mock('../utils/pluginHttp', () => ({ pluginAxios: jest.fn() }));
jest.mock('../secretsProvider', () => ({
  getSecretFresh: jest.fn(),
  getSecret: jest.fn(),
  getRequiredSecretTypes: jest.fn(),
}));
jest.mock('../pluginSettings', () => ({
  settingsHeaders: jest.fn(),
  SettingsValidationError: class SettingsValidationError extends Error {},
  getPluginOptions: jest.fn(),
  resetPluginSettings: jest.fn(),
  upsertPluginSettings: jest.fn(),
}));
// Both named exports are needed: getEffectiveSettingValue by the dispatch
// timeout, getEffectiveValues transitively by the workers/appObservability
// import chain (leader → startStagger).
jest.mock('../systemSettings', () => ({
  getEffectiveSettingValue: jest.fn(),
  getEffectiveValues: jest.fn(),
}));

import type { Request, Response } from 'express';
import { executePluginAction } from './plugins';
import { pluginAxios } from '../utils/pluginHttp';
import { getSecretFresh } from '../secretsProvider';
import { settingsHeaders } from '../pluginSettings';
import { getEffectiveSettingValue } from '../systemSettings';

interface PluginsDbMocks {
  devicesFindFirst: jest.Mock;
  devicePluginsFindFirst: jest.Mock;
  pluginsFindFirst: jest.Mock;
  applicationsFindFirst: jest.Mock;
  applicationPluginsFindFirst: jest.Mock;
  containersFindFirst: jest.Mock;
}
const mocks = (jest.requireMock('../db') as { __mock: PluginsDbMocks }).__mock;

const NOW = '2026-12-24T00:00:00.000Z';

const DEVICE = {
  id: 'dev-1',
  name: 'truenas-01',
  managementAddress: '10.0.0.50',
  model: null,
};

const PLUGIN = {
  id: 'plug-1',
  endpoint: 'http://plugin-host:9100',
  actionDescriptors: JSON.stringify([
    { id: 'read.compose', riskLevel: 'read', deviceCount: 1 },
    { id: 'write.compose', riskLevel: 'write', deviceCount: 1 },
  ]),
};

const WRITE_ONLY_PLUGIN = {
  id: 'plug-1',
  endpoint: 'http://plugin-host:9100',
  actionDescriptors: JSON.stringify([{ id: 'write.compose', riskLevel: 'write', deviceCount: 1 }]),
};

const APP = {
  id: 'app-1',
  name: 'nextcloud',
  profileId: 'nextcloud',
  sourceKind: 'container',
  sourceDeviceId: 'dev-1',
  sourcePluginId: 'plug-truenas',
  sourceLocator: 'nextcloud',
  image: 'nextcloud:28',
  status: 'RUNNING',
  healthReasons: '[]',
  lastSeenAt: NOW,
  staleSince: null,
  extra: '{}',
  createdAt: NOW,
  updatedAt: NOW,
};

const BINDING = {
  id: 'bind-1',
  applicationId: 'app-1',
  pluginId: 'plug-1',
  secretId: 'sec-binding',
  extraCredentials: '{}',
  isPrimary: false,
  order: 0,
  createdAt: NOW,
};

// F1 trap: the DEVICE assignment carries a DIFFERENT secret. App-scoped
// dispatch must never consult it — a silent fallback could authenticate
// against the wrong instance on a multi-instance host.
const DEVICE_ASSIGNMENT = {
  id: 'asg-1',
  deviceId: 'dev-1',
  pluginId: 'plug-1',
  secretId: 'sec-device',
  extraCredentials: '{}',
  order: 0,
  createdAt: NOW,
};

const CONTAINER = {
  deviceId: 'dev-1',
  pluginId: 'plug-truenas',
  name: 'nextcloud',
  state: 'RUNNING',
  image: 'nextcloud:28',
  version: '28.0.0',
  upgradeAvailable: false,
  startedAt: NOW,
  extra: JSON.stringify({ ips: ['172.16.5.10'], ports: [8080, 443] }),
  collectedAt: NOW,
};

// Fake secret material — never a real credential. The non-secret-shaped field
// name keeps the fixture away from secret-field redaction tooling.
const BINDING_SECRET_FIELDS: Record<string, string> = { fixtureField: 'fixture-binding-value' };
const DEVICE_SECRET_FIELDS: Record<string, string> = { fixtureField: 'fixture-device-value' };

/** Fake res: the status/json surface the route touches. */
function mockRes() {
  const state: { statusCode: number; body: unknown } = { statusCode: 200, body: undefined };
  const res = {
    status(code: number) {
      state.statusCode = code;
      return res;
    },
    json(payload: unknown) {
      state.body = payload;
      return res;
    },
  };
  return { res: res as unknown as Response, state };
}

function mockReq(params: Record<string, string>, body: unknown): Request {
  return { params, body, user: { sub: 'user-1' } } as unknown as Request;
}

/** Fake plugin transport capturing the POST /config call. */
function fakePluginPost(result: Record<string, unknown> = { details: { compose: 'yaml-here' } }) {
  const post = jest.fn().mockResolvedValue({ data: { success: true, result } });
  (pluginAxios as jest.Mock).mockReturnValue({ post });
  return post;
}

beforeEach(() => {
  jest.clearAllMocks();
  (getSecretFresh as jest.Mock).mockImplementation(async (id: string) =>
    id === 'sec-binding'
      ? { type: 'apiToken', fields: BINDING_SECRET_FIELDS }
      : { type: 'apiToken', fields: DEVICE_SECRET_FIELDS }
  );
  (settingsHeaders as jest.Mock).mockResolvedValue({ 'x-unm-settings': '{}' });
  (getEffectiveSettingValue as jest.Mock).mockResolvedValue(undefined);
  mocks.devicesFindFirst.mockResolvedValue(DEVICE);
  mocks.devicePluginsFindFirst.mockResolvedValue(DEVICE_ASSIGNMENT);
  mocks.pluginsFindFirst.mockResolvedValue(PLUGIN);
  mocks.applicationsFindFirst.mockResolvedValue(APP);
  mocks.applicationPluginsFindFirst.mockResolvedValue(BINDING);
  mocks.containersFindFirst.mockResolvedValue(CONTAINER);
});

describe('executePluginAction — scope validation (exactly one of deviceId / applicationId)', () => {
  it('400s when BOTH deviceId and applicationId are given', async () => {
    const post = fakePluginPost();
    const { res, state } = mockRes();
    await executePluginAction(
      mockReq({ id: 'plug-1' }, { deviceId: 'dev-1', applicationId: 'app-1', actionId: 'read.compose' }),
      res
    );
    expect(state.statusCode).toBe(400);
    expect(post).not.toHaveBeenCalled();
    expect(mocks.applicationsFindFirst).not.toHaveBeenCalled();
  });

  it('400s when NEITHER deviceId nor applicationId is given', async () => {
    const post = fakePluginPost();
    const { res, state } = mockRes();
    await executePluginAction(mockReq({ id: 'plug-1' }, { actionId: 'read.compose' }), res);
    expect(state.statusCode).toBe(400);
    expect(post).not.toHaveBeenCalled();
  });

  it('400s when actionId is missing', async () => {
    const post = fakePluginPost();
    const { res, state } = mockRes();
    await executePluginAction(mockReq({ id: 'plug-1' }, { deviceId: 'dev-1' }), res);
    expect(state.statusCode).toBe(400);
    expect(post).not.toHaveBeenCalled();
  });
});

describe('executePluginAction — application-scoped dispatch', () => {
  it('502s with an explicit error naming the plugin when there is NO binding — F1: never falls back to the device secret', async () => {
    const post = fakePluginPost();
    mocks.applicationPluginsFindFirst.mockResolvedValue(undefined);
    const { res, state } = mockRes();
    await executePluginAction(mockReq({ id: 'plug-1' }, { applicationId: 'app-1', actionId: 'read.compose' }), res);

    expect(state.statusCode).toBe(502);
    expect(String((state.body as { error?: string }).error)).toContain('plug-1');
    // F1 audit: no credential resolution and no device-assignment lookup
    // happened — the device secret was never even reachable.
    expect(getSecretFresh as jest.Mock).not.toHaveBeenCalled();
    expect(mocks.devicePluginsFindFirst).not.toHaveBeenCalled();
    expect(post).not.toHaveBeenCalled();
  });

  it('502s explicitly when the application has no source device (host gone)', async () => {
    const post = fakePluginPost();
    mocks.applicationsFindFirst.mockResolvedValue({ ...APP, sourceDeviceId: null });
    const { res, state } = mockRes();
    await executePluginAction(mockReq({ id: 'plug-1' }, { applicationId: 'app-1', actionId: 'read.compose' }), res);
    expect(state.statusCode).toBe(502);
    expect(getSecretFresh as jest.Mock).not.toHaveBeenCalled();
    expect(post).not.toHaveBeenCalled();
  });

  it("POSTs /config with the application context from the containers join and the BINDING's fresh credentials", async () => {
    const post = fakePluginPost();
    const { res, state } = mockRes();
    await executePluginAction(
      mockReq({ id: 'plug-1' }, { applicationId: 'app-1', actionId: 'read.compose', input: { foo: 'bar' } }),
      res
    );

    expect(state.statusCode).toBe(200);
    expect(state.body).toEqual({ details: { compose: 'yaml-here' } });

    const [path, body, opts] = post.mock.calls[0] as [string, Record<string, unknown>, Record<string, unknown>];
    expect(path).toBe('/config');
    // Application context: identity from the row, ips/ports from the
    // containers join on (sourceDeviceId, sourcePluginId, sourceLocator).
    expect(body['application']).toEqual({
      id: 'app-1',
      name: 'nextcloud',
      locator: 'nextcloud',
      ips: ['172.16.5.10'],
      ports: ['8080', '443'], // numeric ports stringified by parseContainerExtra
    });
    expect(body['deviceId']).toBe('dev-1'); // the app's SOURCE device
    expect(body['managementAddress']).toBe('10.0.0.50');
    expect(body['input']).toEqual({ foo: 'bar' });
    // F1 audit: credentials come from the BINDING's secret — fresh — and the
    // device assignment (a DIFFERENT secret) is never consulted.
    expect(body['credentials']).toEqual(BINDING_SECRET_FIELDS);
    expect(getSecretFresh as jest.Mock).toHaveBeenCalledWith('sec-binding');
    expect(getSecretFresh as jest.Mock).not.toHaveBeenCalledWith('sec-device');
    expect(mocks.devicePluginsFindFirst).not.toHaveBeenCalled();
    // Settings stay device-scoped.
    expect(settingsHeaders as jest.Mock).toHaveBeenCalledWith('plug-1', 'dev-1');
    expect(opts['timeout']).toBe(30_000);
  });

  it('still dispatches with empty ips/ports when no containers inventory row exists', async () => {
    const post = fakePluginPost();
    mocks.containersFindFirst.mockResolvedValue(undefined);
    const { res, state } = mockRes();
    await executePluginAction(mockReq({ id: 'plug-1' }, { applicationId: 'app-1', actionId: 'read.compose' }), res);
    expect(state.statusCode).toBe(200);
    const [, body] = post.mock.calls[0] as [string, Record<string, unknown>];
    expect(body['application']).toMatchObject({ id: 'app-1', ips: [], ports: [] });
  });
});

describe('executePluginAction — device-scoped dispatch (unchanged wire)', () => {
  it('uses the device assignment credentials and sends NO application key', async () => {
    const post = fakePluginPost();
    const { res, state } = mockRes();
    await executePluginAction(mockReq({ id: 'plug-1' }, { deviceId: 'dev-1', actionId: 'read.compose' }), res);
    expect(state.statusCode).toBe(200);
    const [path, body] = post.mock.calls[0] as [string, Record<string, unknown>];
    expect(path).toBe('/config');
    expect(body).not.toHaveProperty('application');
    expect(body['credentials']).toEqual(DEVICE_SECRET_FIELDS);
    expect(getSecretFresh as jest.Mock).toHaveBeenCalledWith('sec-device');
    expect(mocks.applicationsFindFirst).not.toHaveBeenCalled();
  });
});

describe('executePluginAction — read gate (persisted catalog, shared by both scopes)', () => {
  it('403s a write action before dispatching, on the application path too', async () => {
    const post = fakePluginPost();
    mocks.pluginsFindFirst.mockResolvedValue(WRITE_ONLY_PLUGIN);
    const { res, state } = mockRes();
    await executePluginAction(mockReq({ id: 'plug-1' }, { applicationId: 'app-1', actionId: 'write.compose' }), res);
    expect(state.statusCode).toBe(403);
    expect(post).not.toHaveBeenCalled();
  });
});