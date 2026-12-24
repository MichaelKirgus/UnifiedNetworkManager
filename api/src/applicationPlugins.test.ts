/**
 * Application binding broker tests (task 1).
 *
 * RED coverage per the task brief:
 * - buildBindingView purity: slot chips bound/unbound, secret label, null plugin/secret
 * - addBinding: duplicate (applicationId, pluginId) → 409
 * - addBinding: slot bound to a secret of the wrong type → 400 naming the allowed types
 * - addBinding: STALE application is allowed (durable identity)
 * - removeBinding: unknown binding → 404
 *
 * DB-mocking conventions follow routes/applications.test.ts (handler seams,
 * no supertest; the db module is mocked so db.ts never loads).
 */

jest.mock('./db', () => ({
  db: {
    query: {
      applications: { findFirst: jest.fn() },
      plugins: { findFirst: jest.fn(), findMany: jest.fn() },
      secrets: { findFirst: jest.fn(), findMany: jest.fn() },
      applicationPlugins: { findFirst: jest.fn(), findMany: jest.fn() },
    },
    insert: jest.fn(),
    update: jest.fn(),
    delete: jest.fn(),
  },
}));

jest.mock('uuid', () => ({ v4: () => '11111111-1111-4111-8111-111111111111' }));

import { db } from './db';
import { addBinding, buildBindingView, removeBinding } from './applicationPlugins';

const mockDb = db as unknown as {
  query: {
    applications: { findFirst: jest.Mock };
    plugins: { findFirst: jest.Mock; findMany: jest.Mock };
    secrets: { findFirst: jest.Mock; findMany: jest.Mock };
    applicationPlugins: { findFirst: jest.Mock; findMany: jest.Mock };
  };
  insert: jest.Mock;
  update: jest.Mock;
  delete: jest.Mock;
};

beforeEach(() => {
  jest.clearAllMocks();
});

/** Minimal application row — the broker never inspects status (STALE included). */
const appRow = (status = 'HEALTHY') => ({ id: 'app1', name: 'nextcloud', status });

describe('buildBindingView (pure)', () => {
  const binding = {
    id: 'b1',
    applicationId: 'app1',
    pluginId: 'p1',
    secretId: 's1',
    extraCredentials: { token: 's2' },
    createdAt: '2026-12-24T00:00:00.000Z',
  };
  const slotDescriptors = [
    { name: 'token', secretTypes: ['apiKey'] },
    { name: 'extra', secretTypes: ['usernamePassword'] },
  ];

  it('marks declared slots bound/unbound from the binding slot map', () => {
    const view = buildBindingView(binding, undefined, undefined, slotDescriptors);
    expect(view.slots).toEqual([
      { name: 'token', secretLabel: null, bound: true },
      { name: 'extra', secretLabel: null, bound: false },
    ]);
  });

  it('resolves plugin name and secret label from the rows', () => {
    const plugin = { id: 'p1', name: 'nginxproxymanager' } as never;
    const secret = { id: 's1', label: 'prod creds' } as never;
    const view = buildBindingView(binding, plugin, secret, []);
    expect(view.pluginName).toBe('nginxproxymanager');
    expect(view.secretLabel).toBe('prod creds');
  });

  it('nulls pluginName and secretLabel when the rows are missing', () => {
    const view = buildBindingView(binding, undefined, undefined, []);
    expect(view.pluginName).toBeNull();
    expect(view.secretLabel).toBeNull();
  });

  it('does not mutate its inputs', () => {
    const bindingBefore = JSON.parse(JSON.stringify(binding));
    const slotsBefore = JSON.parse(JSON.stringify(slotDescriptors));
    buildBindingView(binding, undefined, undefined, slotDescriptors);
    expect(binding).toEqual(bindingBefore);
    expect(slotDescriptors).toEqual(slotsBefore);
  });
});

describe('addBinding', () => {
  it('rejects a duplicate (applicationId, pluginId) with 409', async () => {
    mockDb.query.applications.findFirst.mockResolvedValueOnce(appRow());
    mockDb.query.plugins.findFirst.mockResolvedValueOnce({ id: 'p1', name: 'p', credentialSlots: null });
    mockDb.query.applicationPlugins.findFirst.mockResolvedValueOnce({ id: 'existing' });

    await expect(addBinding('app1', 'p1', {})).rejects.toMatchObject({ status: 409 });
  });

  it('rejects a slot bound to a secret of the wrong type with 400 naming the allowed types', async () => {
    mockDb.query.applications.findFirst.mockResolvedValueOnce(appRow());
    mockDb.query.plugins.findFirst
      .mockResolvedValueOnce({ id: 'p1', name: 'p', credentialSlots: null })
      .mockResolvedValueOnce({
        id: 'p1',
        name: 'p',
        credentialSlots: JSON.stringify([{ name: 'token', secretTypes: ['apiKey'] }]),
      });
    mockDb.query.secrets.findFirst.mockResolvedValueOnce({ id: 's1', type: 'usernamePassword', label: 'wrong-kind' });

    const err = await addBinding('app1', 'p1', { extraCredentials: { token: 's1' } }).catch((e) => e);
    expect(err).toBeInstanceOf(Error);
    expect(err.status).toBe(400);
    expect(err.message).toContain('apiKey');
  });

  it('allows binding to a STALE application (durable identity)', async () => {
    mockDb.query.applications.findFirst.mockResolvedValueOnce(appRow('STALE'));
    mockDb.query.plugins.findFirst.mockResolvedValueOnce({ id: 'p1', name: 'p', credentialSlots: null });
    mockDb.query.applicationPlugins.findFirst
      .mockResolvedValueOnce(undefined) // duplicate check — clear
      .mockResolvedValueOnce({
        id: '11111111-1111-4111-8111-111111111111',
        applicationId: 'app1',
        pluginId: 'p1',
        secretId: null,
        extraCredentials: '{}',
        isPrimary: false,
        order: 0,
        createdAt: '2026-12-24T00:00:00.000Z',
      });
    mockDb.insert.mockReturnValue({ values: jest.fn().mockResolvedValue(undefined) });

    await expect(addBinding('app1', 'p1', {})).resolves.toMatchObject({
      applicationId: 'app1',
      pluginId: 'p1',
    });
  });

  it('normalizes an empty-string secretId to NULL without validating it', async () => {
    mockDb.query.applications.findFirst.mockResolvedValueOnce(appRow());
    mockDb.query.plugins.findFirst.mockResolvedValueOnce({ id: 'p1', name: 'p', credentialSlots: null });
    mockDb.query.applicationPlugins.findFirst
      .mockResolvedValueOnce(undefined) // duplicate check — clear
      .mockResolvedValueOnce({
        id: '11111111-1111-4111-8111-111111111111',
        applicationId: 'app1',
        pluginId: 'p1',
        secretId: null,
        extraCredentials: '{}',
        isPrimary: false,
        order: 0,
        createdAt: '2026-12-24T00:00:00.000Z',
      });
    const values = jest.fn().mockResolvedValue(undefined);
    mockDb.insert.mockReturnValue({ values });

    const binding = await addBinding('app1', 'p1', { secretId: '' });

    // '' is the no-credentials sentinel: it must persist as NULL, never as
    // an empty string (same normalization updateBinding applies).
    expect(values).toHaveBeenCalledWith(expect.objectContaining({ secretId: null }));
    // An empty string must never be treated as a real secret reference.
    expect(mockDb.query.secrets.findFirst).not.toHaveBeenCalled();
    expect(binding.secretId).toBeNull();
  });
});

describe('removeBinding', () => {
  it('rejects an unknown binding with 404', async () => {
    mockDb.query.applications.findFirst.mockResolvedValueOnce(appRow());
    mockDb.query.applicationPlugins.findFirst.mockResolvedValueOnce(undefined);

    await expect(removeBinding('app1', 'p1')).rejects.toMatchObject({ status: 404 });
  });
});