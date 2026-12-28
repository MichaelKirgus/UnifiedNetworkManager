/**
 * Phase-2 post-apply verification tests for ix-truenas write actions.
 *
 * One representative action per distinct read-back shape added in phase 2; each
 * asserts BOTH the confirming and the denying branch (state-aware stub client):
 *   - delete-loop gone-verification     shares.smb.delete
 *   - dataset mount-state read-back     storage.mount
 *   - boot-environment list re-read     bootenv.destroy
 *   - share-update field re-read        shares.smb.update / shares.nfs.update
 *   - quota value re-read               storage.quota-set
 *   - app-survival re-read              containers.update
 *
 * Soft-miss contract: a denying re-read yields verified:false while success
 * stays true (the executor marks the plan step unverified, never fails it).
 *
 * The stub client serves each middlewared method either as a fixed value or as
 * a function of the per-method call index — the latter lets an action that
 * queries the SAME method in a pre-check and in the verify re-read observe a
 * different state on each pass (share present, then gone). src/index is mocked
 * so importing the action registry never starts the plugin's HTTP server.
 */
import { registry } from '../src/actions';
import type { TruenasActionContext } from '../src/actions';
import type { TruenasClient, TruenasCredentials } from '../src/client/truenasClient';

jest.mock('../src/index', () => ({
  fsSftpPool: { closeAll: () => undefined },
}));

function ctxFor(client: TruenasClient): TruenasActionContext {
  return {
    client,
    creds: {} as TruenasCredentials,
    host: '10.0.0.9',
    deviceId: 'dev-1',
    deviceName: 'nas-test',
  };
}

/** Stub appliance keyed by middlewared method name (value, or fn of call index). */
function fakeClient(handlers: Record<string, unknown>): TruenasClient {
  const counts: Record<string, number> = {};
  return {
    call: async (method: string): Promise<unknown> => {
      if (method in handlers) {
        const h = handlers[method];
        const idx = counts[method] ?? 0;
        counts[method] = idx + 1;
        return typeof h === 'function' ? (h as (i: number) => unknown)(idx) : h;
      }
      throw new Error(`unexpected middlewared call in test: ${method}`);
    },
  } as unknown as TruenasClient;
}

describe('phase-2 delete-loop gone-verification (shares.smb.delete)', () => {
  it('reports verified:true when the re-read confirms the share is gone', async () => {
    const client = fakeClient({
      'sharing.smb.delete': null,
      // pre-check sees the share; the verify re-read sees it gone.
      'sharing.smb.query': (i: number) => (i === 0 ? [{ id: 1, name: 'testshare' }] : []),
    });
    const r = await registry.getAction('shares.smb.delete')!.execute(ctxFor(client), { names: ['testshare'] });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect(r.details).toMatchObject({ deleted: 1, confirmed: 1 });
  });

  it('reports verified:false when the share is still present after the delete', async () => {
    const client = fakeClient({
      'sharing.smb.delete': null,
      // the share never disappears — the delete did not take.
      'sharing.smb.query': () => [{ id: 1, name: 'testshare' }],
    });
    const r = await registry.getAction('shares.smb.delete')!.execute(ctxFor(client), { names: ['testshare'] });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
    expect(r.details).toMatchObject({ deleted: 1, confirmed: 0 });
  });
});

describe('phase-2 dataset mount-state verification (storage.mount)', () => {
  it('reports verified:true when the dataset re-read shows it mounted', async () => {
    const client = fakeClient({
      'pool.dataset.mount': null,
      'pool.dataset.query': [{ mountpoint: '/mnt/tank/data' }],
    });
    const r = await registry.getAction('storage.mount')!.execute(ctxFor(client), { names: ['tank/data'] });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('reports verified:false when the dataset re-read shows it unmounted', async () => {
    const client = fakeClient({
      'pool.dataset.mount': null,
      'pool.dataset.query': [{ mountpoint: 'unmounted' }],
    });
    const r = await registry.getAction('storage.mount')!.execute(ctxFor(client), { names: ['tank/data'] });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
  });
});

describe('phase-2 boot-environment destroy re-read (bootenv.destroy)', () => {
  it('reports verified:true when the re-read no longer lists the environment', async () => {
    const client = fakeClient({
      'boot.environment.destroy': null,
      // pre-check lists it; the verify re-read no longer does.
      'boot.environment.query': (i: number) => (i === 0 ? [{ id: '25.10.4', activated: false, active: false }] : []),
    });
    const r = await registry.getAction('bootenv.destroy')!.execute(ctxFor(client), { id: '25.10.4' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('reports verified:false when the environment is still listed after destroy', async () => {
    const client = fakeClient({
      'boot.environment.destroy': null,
      'boot.environment.query': () => [{ id: '25.10.4', activated: false, active: false }],
    });
    const r = await registry.getAction('bootenv.destroy')!.execute(ctxFor(client), { id: '25.10.4' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
  });
});

describe('phase-2 share-update field verification (shares.smb.update)', () => {
  it('reports verified:true when the re-read shows the updated path', async () => {
    const client = fakeClient({
      'sharing.smb.update': null,
      'sharing.smb.query': [{ id: 1, name: 'testshare', path: '/mnt/tank/new' }],
    });
    const r = await registry.getAction('shares.smb.update')!.execute(ctxFor(client), { name: 'testshare', path: '/mnt/tank/new' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('reports verified:false when the re-read still shows the old path', async () => {
    const client = fakeClient({
      'sharing.smb.update': null,
      'sharing.smb.query': [{ id: 1, name: 'testshare', path: '/mnt/tank/old' }],
    });
    const r = await registry.getAction('shares.smb.update')!.execute(ctxFor(client), { name: 'testshare', path: '/mnt/tank/new' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
  });
});

describe('phase-2 NFS update read-only verification (shares.nfs.update)', () => {
  it('reports verified:true when the re-read shows ro matching the request', async () => {
    const client = fakeClient({
      'sharing.nfs.update': null,
      'sharing.nfs.query': [{ id: 1, path: '/mnt/tank/nfs', ro: true }],
    });
    const r = await registry.getAction('shares.nfs.update')!.execute(ctxFor(client), { path: '/mnt/tank/nfs', readOnly: true });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('reports verified:false when the re-read shows ro differing from the request', async () => {
    const client = fakeClient({
      'sharing.nfs.update': null,
      'sharing.nfs.query': [{ id: 1, path: '/mnt/tank/nfs', ro: false }],
    });
    const r = await registry.getAction('shares.nfs.update')!.execute(ctxFor(client), { path: '/mnt/tank/nfs', readOnly: true });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
  });
});

describe('phase-2 quota-set value verification (storage.quota-set)', () => {
  it('reports verified:true when the re-read quota matches the requested value', async () => {
    const client = fakeClient({
      'pool.dataset.update': null,
      'pool.dataset.query': [{ quota: 10737418240 }],
    });
    const r = await registry.getAction('storage.quota-set')!.execute(ctxFor(client), { name: 'tank/data', quota: '10737418240' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('reports verified:false when the re-read quota differs from the requested value', async () => {
    const client = fakeClient({
      'pool.dataset.update': null,
      'pool.dataset.query': [{ quota: 5368709120 }],
    });
    const r = await registry.getAction('storage.quota-set')!.execute(ctxFor(client), { name: 'tank/data', quota: '10737418240' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
  });
});

describe('phase-2 container-update app-survival verification (containers.update)', () => {
  const input = { name: 'myapp', composeString: 'services:\n  web:\n    image: nginx' };

  it('reports verified:true when the app is still present after the update', async () => {
    const client = fakeClient({
      'app.update': {},
      'app.query': [{ name: 'myapp', state: 'RUNNING' }],
    });
    const r = await registry.getAction('containers.update')!.execute(ctxFor(client), input);
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('reports verified:false when the app is gone after the update', async () => {
    const client = fakeClient({
      'app.update': {},
      'app.query': [],
    });
    const r = await registry.getAction('containers.update')!.execute(ctxFor(client), input);
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
  });
});