/**
 * Unit tests for post-apply verification (the top-level `verified` flag) on
 * ix-truenas write actions that opted into dispatchWrite's success-path
 * verification (`verifyOnSuccess`).
 *
 * Contract under test: after the write RPC returns, the action re-reads device
 * state via its existing `verify` callback and must surface a top-level
 * `verified`:
 *   - re-read CONFIRMS the change  -> verified: true   (executor: step succeeded)
 *   - re-read DENIES the change    -> verified: false  (soft: success stays true,
 *                          the executor marks the plan step unverified rather than
 *                          failing it — the safest first-pass semantics)
 *
 * The appliance side is a stub TruenasClient keyed by middlewared method name:
 * it serves the write method and the re-read query independently, so each test
 * controls exactly whether the read-back confirms or denies. src/index is mocked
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

/** Stub appliance: every middlewared method the action touches, keyed by name. */
function fakeClient(handlers: Record<string, unknown>): TruenasClient {
  return {
    call: async (method: string): Promise<unknown> => {
      if (method in handlers) return handlers[method];
      throw new Error(`unexpected middlewared call in test: ${method}`);
    },
  } as unknown as TruenasClient;
}

describe('shares.smb.create — success-path verification (findShareId re-read)', () => {
  it('reports verified:true when the re-read finds the share', async () => {
    const client = fakeClient({
      'sharing.smb.create': { id: 1 },
      'sharing.smb.query': [{ id: 1, name: 'testshare' }],
    });
    const r = await registry.getAction('shares.smb.create')!.execute(ctxFor(client), { name: 'testshare', path: '/mnt/tank/pub' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('reports verified:false (soft) when the re-read does NOT find the share', async () => {
    const client = fakeClient({
      'sharing.smb.create': { id: 1 },
      'sharing.smb.query': [],
    });
    const r = await registry.getAction('shares.smb.create')!.execute(ctxFor(client), { name: 'testshare', path: '/mnt/tank/pub' });
    expect(r.success).toBe(true);   // the write was dispatched
    expect(r.verified).toBe(false); // but the device state does not confirm it
  });
});

describe('shares.nfs.create — success-path verification (findShareId re-read by path)', () => {
  it('reports verified:true when the export re-read matches by path', async () => {
    const client = fakeClient({
      'sharing.nfs.create': { id: 1 },
      'sharing.nfs.query': [{ id: 1, path: '/mnt/tank/nfs' }],
    });
    const r = await registry.getAction('shares.nfs.create')!.execute(ctxFor(client), { path: '/mnt/tank/nfs' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('reports verified:false (soft) when the export is absent on re-read', async () => {
    const client = fakeClient({
      'sharing.nfs.create': { id: 1 },
      'sharing.nfs.query': [],
    });
    const r = await registry.getAction('shares.nfs.create')!.execute(ctxFor(client), { path: '/mnt/tank/nfs' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
  });
});

describe('system.timezone.set — success-path verification (system.general.config re-read)', () => {
  it('reports verified:true when the re-read echoes the new timezone', async () => {
    const client = fakeClient({
      'system.general.update': {},
      'system.general.config': { timezone: 'Europe/Berlin' },
    });
    const r = await registry.getAction('system.timezone.set')!.execute(ctxFor(client), { timezone: 'Europe/Berlin' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('reports verified:false (soft) when the re-read timezone differs', async () => {
    const client = fakeClient({
      'system.general.update': {},
      'system.general.config': { timezone: 'UTC' },
    });
    const r = await registry.getAction('system.timezone.set')!.execute(ctxFor(client), { timezone: 'Europe/Berlin' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
  });
});

describe('update.profile.set — success-path verification (update.config re-read)', () => {
  it('reports verified:true when the re-read echoes the new profile', async () => {
    const client = fakeClient({
      'update.update': {},
      'update.config': { profile: 'GENERAL' },
    });
    const r = await registry.getAction('update.profile.set')!.execute(ctxFor(client), { profile: 'GENERAL' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('reports verified:false (soft) when the re-read profile differs', async () => {
    const client = fakeClient({
      'update.update': {},
      'update.config': { profile: 'DEVELOPER' },
    });
    const r = await registry.getAction('update.profile.set')!.execute(ctxFor(client), { profile: 'GENERAL' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
  });
});