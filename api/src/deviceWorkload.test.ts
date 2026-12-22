/**
 * Unit tests for the deviceWorkload broker (app observability, Plan 2 Task 5).
 *
 * House pattern per routes/flows.ipHistory.test.ts / appAutoSeed.test.ts:
 * jest.mock('../db') with hand-rolled db.query fakes + a fake pluginAxios —
 * no supertest, no live network. What is pinned: the capability gate (501),
 * device/assignment/plugin resolution (404/400), the FRESH credential merge
 * (getSecretFresh called + merged credentials forwarded), the secondary-IP
 * list, the timeout policy (resolve 10 s; exec = timeoutMs + 5 s headroom,
 * capped at 60 s), upstream error mapping — plugin 404 WITH a JSON error body
 * passes through as 404 (unknown container, per the Task 2–4 route contract);
 * a 404 without one (route absent) maps to 501 — and
 * resolveWorkloadForApplication (404 / 410 null-host / happy path).
 */

jest.mock('./db', () => {
  const db = {
    query: {
      devices: { findFirst: jest.fn() },
      devicePlugins: { findFirst: jest.fn() },
      plugins: { findFirst: jest.fn() },
      deviceIps: { findMany: jest.fn() },
      applications: { findFirst: jest.fn() },
    },
  };
  return { db };
});

jest.mock('./utils/pluginHttp', () => ({
  pluginAxios: jest.fn(),
}));

jest.mock('./secretsProvider', () => ({
  getSecretFresh: jest.fn(),
}));

jest.mock('./pluginSettings', () => ({
  settingsHeaders: jest.fn(async () => ({})),
}));

import { db } from './db';
import { pluginAxios } from './utils/pluginHttp';
import { getSecretFresh } from './secretsProvider';
import {
  DeviceWorkloadError,
  fetchWorkloadExec,
  fetchWorkloadFiles,
  fetchWorkloadLogs,
  fetchWorkloadResolve,
  resolveWorkloadForApplication,
} from './deviceWorkload';

const DEVICE = { id: 'd1', managementAddress: '192.168.1.10', model: 'TRUENAS', firmwareVersion: '24.10' };
const ASSIGNMENT = { deviceId: 'd1', pluginId: 'docker', secretId: 'sec1', extraCredentials: null };
const PLUGIN = { id: 'docker', endpoint: 'http://127.0.0.1:4080', capabilities: JSON.stringify(['monitoring', 'workloadAccess']) };

const mockDbQuery = (db as unknown as { query: Record<string, Record<string, jest.Mock>> }).query;
const postMock = jest.fn();

function setup(opts: {
  device?: unknown;
  assignment?: unknown;
  plugin?: unknown;
  ips?: unknown[];
  app?: unknown;
} = {}) {
  mockDbQuery.devices.findFirst.mockResolvedValue(opts.device === undefined ? DEVICE : opts.device);
  mockDbQuery.devicePlugins.findFirst.mockResolvedValue(opts.assignment === undefined ? ASSIGNMENT : opts.assignment);
  mockDbQuery.plugins.findFirst.mockResolvedValue(opts.plugin === undefined ? PLUGIN : opts.plugin);
  mockDbQuery.deviceIps.findMany.mockResolvedValue(opts.ips ?? []);
  mockDbQuery.applications.findFirst.mockResolvedValue(opts.app);
  (getSecretFresh as jest.Mock).mockResolvedValue({ type: 'password', fields: { username: 'u', password: 'p' } });
  postMock.mockReset();
  (pluginAxios as jest.Mock).mockReturnValue({ post: postMock });
}

async function expectStatus(promise: Promise<unknown>): Promise<number> {
  try {
    await promise;
  } catch (err) {
    expect(err).toBeInstanceOf(DeviceWorkloadError);
    return (err as DeviceWorkloadError).status;
  }
  throw new Error('expected DeviceWorkloadError, resolved instead');
}

// --- fetchWorkloadResolve -----------------------------------------------------------

describe('fetchWorkloadResolve', () => {
  it('forwards locator + fresh credentials + secondary IPs; returns the result', async () => {
    setup({ ips: [{ address: '10.0.0.5' }] });
    postMock.mockResolvedValue({ data: { ips: ['172.18.0.2'], ports: ['80'], volumeMounts: [] } });

    const result = await fetchWorkloadResolve('d1', 'docker', 'web');

    expect(result).toEqual({ ips: ['172.18.0.2'], ports: ['80'], volumeMounts: [] });
    expect(getSecretFresh).toHaveBeenCalledWith('sec1');
    expect(pluginAxios).toHaveBeenCalledWith('http://127.0.0.1:4080');
    const [path, body, config] = postMock.mock.calls[0] as [string, Record<string, unknown>, { timeout: number }];
    expect(path).toBe('/workload/resolve');
    expect(body).toMatchObject({
      deviceId: 'd1',
      managementAddress: '192.168.1.10',
      ipAddresses: [
        { address: '192.168.1.10', isPrimary: true },
        { address: '10.0.0.5', isPrimary: false },
      ],
      credentials: { username: 'u', password: 'p' },
      locator: 'web',
    });
    expect(config.timeout).toBe(10_000);
  });

  it('device not found → 404', async () => {
    setup({ device: null });
    expect(await expectStatus(fetchWorkloadResolve('d1', 'docker', 'web'))).toBe(404);
  });

  it('no assignment → 400', async () => {
    setup({ assignment: null });
    expect(await expectStatus(fetchWorkloadResolve('d1', 'docker', 'web'))).toBe(400);
  });

  it('plugin without endpoint → 404', async () => {
    setup({ plugin: { id: 'docker', endpoint: null, capabilities: '[]' } });
    expect(await expectStatus(fetchWorkloadResolve('d1', 'docker', 'web'))).toBe(404);
  });

  it('capability gate: plugin without workloadAccess → 501, no HTTP call', async () => {
    setup({ plugin: { id: 'docker', endpoint: 'http://127.0.0.1:4080', capabilities: JSON.stringify(['monitoring']) } });
    expect(await expectStatus(fetchWorkloadResolve('d1', 'docker', 'web'))).toBe(501);
    expect(postMock).not.toHaveBeenCalled();
  });

  it('plugin 404 WITH a JSON error body (unknown container) → 404 passthrough', async () => {
    setup();
    postMock.mockRejectedValue({ response: { status: 404, data: { error: 'No such container: web' } } });
    try {
      await fetchWorkloadResolve('d1', 'docker', 'web');
      throw new Error('should have thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(DeviceWorkloadError);
      expect((err as DeviceWorkloadError).status).toBe(404);
      expect((err as DeviceWorkloadError).message).toContain('No such container: web');
    }
  });

  it('plugin 404 WITHOUT a JSON error body (route absent) → 501', async () => {
    setup();
    postMock.mockRejectedValue({ response: { status: 404, data: '<html>Not Found</html>' } });
    expect(await expectStatus(fetchWorkloadResolve('d1', 'docker', 'web'))).toBe(501);
  });

  it('plugin 500 with an error field → 502 forwarding the message', async () => {
    setup();
    postMock.mockRejectedValue({ response: { status: 500, data: { error: 'daemon exploded' } } });
    try {
      await fetchWorkloadResolve('d1', 'docker', 'web');
      throw new Error('should have thrown');
    } catch (err) {
      expect((err as DeviceWorkloadError).status).toBe(502);
      expect((err as DeviceWorkloadError).message).toContain('daemon exploded');
    }
  });

  it('malformed resolve result → 502', async () => {
    setup();
    postMock.mockResolvedValue({ data: { ips: 'not-an-array', ports: [], volumeMounts: [] } });
    expect(await expectStatus(fetchWorkloadResolve('d1', 'docker', 'web'))).toBe(502);
  });
});

// --- fetchWorkloadExec --------------------------------------------------------------

describe('fetchWorkloadExec', () => {
  it('forwards command + timeoutMs; transport timeout = timeoutMs + 5 s headroom', async () => {
    setup();
    postMock.mockResolvedValue({ data: { exitCode: 0, stdout: 'ok', stderr: '', truncated: false } });

    const result = await fetchWorkloadExec('d1', 'docker', 'web', ['nginx', '-t'], 8_000);

    expect(result).toEqual({ exitCode: 0, stdout: 'ok', stderr: '', truncated: false });
    const [path, body, config] = postMock.mock.calls[0] as [string, Record<string, unknown>, { timeout: number }];
    expect(path).toBe('/workload/exec');
    expect(body).toMatchObject({ locator: 'web', command: ['nginx', '-t'], timeoutMs: 8_000 });
    expect(config.timeout).toBe(13_000);
  });

  it('exec transport timeout capped at 60 s', async () => {
    setup();
    postMock.mockResolvedValue({ data: { exitCode: 0, stdout: '', stderr: '', truncated: false } });
    await fetchWorkloadExec('d1', 'docker', 'web', ['true'], 100_000);
    const [, , config] = postMock.mock.calls[0] as [string, unknown, { timeout: number }];
    expect(config.timeout).toBe(60_000);
  });

  it('no timeoutMs → default 10 s + headroom = 15 s', async () => {
    setup();
    postMock.mockResolvedValue({ data: { exitCode: 0, stdout: '', stderr: '', truncated: false } });
    await fetchWorkloadExec('d1', 'docker', 'web', ['true']);
    const [, , config] = postMock.mock.calls[0] as [string, unknown, { timeout: number }];
    expect(config.timeout).toBe(15_000);
  });

  it('malformed exec result (exitCode not a number) → 502', async () => {
    setup();
    postMock.mockResolvedValue({ data: { exitCode: 'zero', stdout: '', stderr: '', truncated: false } });
    expect(await expectStatus(fetchWorkloadExec('d1', 'docker', 'web', ['true']))).toBe(502);
  });
});

// --- resolveWorkloadForApplication ----------------------------------------------------

describe('resolveWorkloadForApplication', () => {
  it('returns the broker coordinates for a hosted application', async () => {
    setup({ app: { id: 'a1', sourceDeviceId: 'd1', sourcePluginId: 'docker', sourceLocator: 'web' } });
    await expect(resolveWorkloadForApplication('a1')).resolves.toEqual({
      deviceId: 'd1',
      pluginId: 'docker',
      locator: 'web',
    });
  });

  it('application not found → 404', async () => {
    setup({ app: null });
    expect(await expectStatus(resolveWorkloadForApplication('nope'))).toBe(404);
  });

  it('null host → 410', async () => {
    setup({ app: { id: 'a1', sourceDeviceId: null, sourcePluginId: 'docker', sourceLocator: 'web' } });
    try {
      await resolveWorkloadForApplication('a1');
      throw new Error('should have thrown');
    } catch (err) {
      expect((err as DeviceWorkloadError).status).toBe(410);
      expect((err as DeviceWorkloadError).message).toBe('application host is gone');
    }
  });
});

// --- fetchWorkloadLogs / fetchWorkloadFiles (Plan 3 Task 5) ----------------------

describe('fetchWorkloadLogs', () => {
  it('forwards locator + tail + sinceMs; transport timeout 15 s', async () => {
    setup();
    postMock.mockResolvedValue({ data: { lines: ['a', 'b'], truncated: false } });

    const result = await fetchWorkloadLogs('d1', 'docker', 'web', { tail: 500, sinceMs: 1797880899000 });

    expect(result).toEqual({ lines: ['a', 'b'], truncated: false });
    const [path, body, config] = postMock.mock.calls[0] as [string, Record<string, unknown>, { timeout: number }];
    expect(path).toBe('/workload/logs');
    expect(body).toMatchObject({ locator: 'web', tail: 500, sinceMs: 1797880899000 });
    expect(config.timeout).toBe(15_000);
  });

  it('omits undefined tail/sinceMs from the request body', async () => {
    setup();
    postMock.mockResolvedValue({ data: { lines: [], truncated: false } });
    await fetchWorkloadLogs('d1', 'docker', 'web');
    const [, body] = postMock.mock.calls[0] as [string, Record<string, unknown>];
    expect(body).not.toHaveProperty('tail');
    expect(body).not.toHaveProperty('sinceMs');
  });

  it('malformed logs result → 502', async () => {
    setup();
    postMock.mockResolvedValue({ data: { lines: 'not-an-array', truncated: false } });
    expect(await expectStatus(fetchWorkloadLogs('d1', 'docker', 'web'))).toBe(502);
  });

  it('capability gate applies to logs too → 501, no HTTP call', async () => {
    setup({ plugin: { id: 'docker', endpoint: 'http://127.0.0.1:4080', capabilities: JSON.stringify(['monitoring']) } });
    expect(await expectStatus(fetchWorkloadLogs('d1', 'docker', 'web'))).toBe(501);
    expect(postMock).not.toHaveBeenCalled();
  });

  it('plugin 404 with JSON error body → 404 passthrough', async () => {
    setup();
    postMock.mockRejectedValue({ response: { status: 404, data: { error: 'No such container: web' } } });
    expect(await expectStatus(fetchWorkloadLogs('d1', 'docker', 'web'))).toBe(404);
  });
});

describe('fetchWorkloadFiles', () => {
  it('forwards locator + path + cursor fields; transport timeout 15 s', async () => {
    setup();
    postMock.mockResolvedValue({
      data: { content: 'x', truncated: false, inode: 12345, size: 8192, nextOffset: 4096 },
    });

    const result = await fetchWorkloadFiles('d1', 'docker', 'web', '/var/log/app.log', {
      offset: 4096,
      inode: 12345,
      maxBytes: 65536,
    });

    expect(result).toEqual({ content: 'x', truncated: false, inode: 12345, size: 8192, nextOffset: 4096 });
    const [path, body, config] = postMock.mock.calls[0] as [string, Record<string, unknown>, { timeout: number }];
    expect(path).toBe('/workload/files');
    expect(body).toMatchObject({
      locator: 'web',
      path: '/var/log/app.log',
      offset: 4096,
      inode: 12345,
      maxBytes: 65536,
    });
    expect(config.timeout).toBe(15_000);
  });

  it('omits undefined cursor fields from the request body', async () => {
    setup();
    postMock.mockResolvedValue({ data: { content: '', truncated: false } });
    await fetchWorkloadFiles('d1', 'docker', 'web', '/var/log/app.log');
    const [, body] = postMock.mock.calls[0] as [string, Record<string, unknown>];
    expect(body).not.toHaveProperty('offset');
    expect(body).not.toHaveProperty('inode');
    expect(body).not.toHaveProperty('maxBytes');
  });

  it('optional result fields survive validation; missing ones stay absent', async () => {
    setup();
    postMock.mockResolvedValue({ data: { content: 'abc', truncated: true } });
    const result = await fetchWorkloadFiles('d1', 'docker', 'web', '/p');
    expect(result).toEqual({ content: 'abc', truncated: true });
    expect(result).not.toHaveProperty('inode');
  });

  it('malformed files result → 502', async () => {
    setup();
    postMock.mockResolvedValue({ data: { content: 42, truncated: false } });
    expect(await expectStatus(fetchWorkloadFiles('d1', 'docker', 'web', '/p'))).toBe(502);
  });

  it('capability gate applies to files too → 501, no HTTP call', async () => {
    setup({ plugin: { id: 'docker', endpoint: 'http://127.0.0.1:4080', capabilities: JSON.stringify([]) } });
    expect(await expectStatus(fetchWorkloadFiles('d1', 'docker', 'web', '/p'))).toBe(501);
    expect(postMock).not.toHaveBeenCalled();
  });
});