/**
 * Verification read-back tests for the mikrotik-routeros write/dangerous actions.
 *
 * Every patched action re-reads device state after applying the write and reports
 * a TOP-LEVEL `ActionResult.verified`. These tests drive the actions against a
 * STATE-AWARE fake RouterOS client — an in-memory table store that `put`/`patch`/
 * `delete` actually mutate — and assert all three outcomes the campaign cares
 * about:
 *
 *   PASS  — the re-read confirms the write        -> success:true, verified:true
 *   FAIL  — the write is silently dropped (a RouterOS "silent miss"): the re-read
 *           still shows the OLD state             -> success:false + a
 *           'Verification failed …' error, and NEVER `retryable` (a verification
 *           miss must not be blindly re-dispatched — the device disagreed).
 *   SKIP  — the desired state was already present/absent (idempotent no-op that
 *           CONFIRMED it)                         -> applied:false, verified:true.
 *
 * The FAIL branch is the point of the whole exercise: before read-back existed,
 * these actions returned `success:true` on a silent miss and the plan executor
 * marked the step `unverified`. `gateway.delete` is the one action that gained
 * NEW verification logic (its predicate asserts the removed next-hop is actually
 * gone); the rest surface the `verified:true` their existing re-read + hard-fail
 * already computed.
 *
 * The fake mirrors RouterOS semantics that the actions rely on: every field value
 * is a STRING (RouterOS returns numbers/booleans as strings), lists are arrays of
 * rows keyed by `.id`, and a write targets `<table>/<id>`.
 */
import { gatewayDeleteAction, dnsHostDeleteAction } from './actions/network';
import {
  firewallRuleToggleAction,
  firewallRuleUpdateAction,
  firewallRuleDeleteAction,
} from './actions/firewall';
import { wireguardServerSetAction } from './actions/vpn';
import { systemUserDeleteAction } from './actions/system';
import { firmwareUpdateAction } from './actions/firmware';
import type { ActionContext } from './actions/types';
import type { RouterOsClient } from './routerosClient';

type Row = Record<string, unknown>;

const clone = <T,>(o: T): T => JSON.parse(JSON.stringify(o)) as T;

/** Splits `<table>/<id>` into its table path + decoded id segment. */
function splitTableId(path: string): [string, string] {
  const i = path.lastIndexOf('/');
  return [path.slice(0, i), decodeURIComponent(path.slice(i + 1))];
}

/** RouterOS stores/returns every value as a string. */
function stringifyBody(body: Record<string, unknown> | undefined): Row {
  const out: Row = {};
  for (const [k, v] of Object.entries(body ?? {})) out[k] = v === undefined || v === null ? '' : String(v);
  return out;
}

interface FakeOpts {
  /** Initial rows per table path. */
  tables?: Record<string, Row[]>;
  /** false → put/patch/delete do NOT mutate the store (simulates a RouterOS silent miss). */
  applyWrites?: boolean;
  /** Canned POST responses keyed by exact path (e.g. the firmware update check). */
  postReturns?: Record<string, unknown>;
}

/**
 * State-aware fake RouterOS client. `get` serves the live store; `put`/`patch`/
 * `delete` mutate it (unless `applyWrites:false`, which reproduces the silent-miss
 * failure mode the verification predicates exist to catch). Every call is recorded
 * so tests can assert the exact write that was attempted.
 */
class FakeClient {
  readonly tables: Record<string, Row[]>;
  readonly calls: Array<{ method: string; path: string; body?: unknown }> = [];
  private readonly applyWrites: boolean;
  private readonly postReturns: Record<string, unknown>;
  private nextId = 100;

  constructor(opts: FakeOpts = {}) {
    this.tables = clone(opts.tables ?? {});
    this.applyWrites = opts.applyWrites !== false;
    this.postReturns = opts.postReturns ?? {};
  }

  async get<T>(path: string): Promise<T> {
    this.calls.push({ method: 'GET', path });
    const rows = this.tables[path];
    return (rows ? clone(rows) : []) as unknown as T;
  }

  async put<T>(path: string, body?: Record<string, unknown>): Promise<T> {
    this.calls.push({ method: 'PUT', path, body });
    const row: Row = { '.id': `*${this.nextId++}`, ...stringifyBody(body) };
    if (this.applyWrites) (this.tables[path] ??= []).push(clone(row));
    return clone(row) as unknown as T;
  }

  async patch<T>(path: string, body?: Record<string, unknown>): Promise<T> {
    this.calls.push({ method: 'PATCH', path, body });
    if (!this.applyWrites) return {} as unknown as T;
    const [table, id] = splitTableId(path);
    const rows = this.tables[table] ?? [];
    const row = rows.find((r) => String(r['.id'] ?? '') === id || String(r['name'] ?? '') === id);
    if (row) Object.assign(row, stringifyBody(body));
    return (row ? clone(row) : {}) as unknown as T;
  }

  async delete(path: string): Promise<unknown> {
    this.calls.push({ method: 'DELETE', path });
    if (!this.applyWrites) return undefined;
    const [table, id] = splitTableId(path);
    const rows = this.tables[table];
    if (rows) {
      const i = rows.findIndex((r) => String(r['.id'] ?? '') === id || String(r['name'] ?? '') === id);
      if (i >= 0) rows.splice(i, 1);
    }
    return undefined;
  }

  async post<T>(path: string, body?: Record<string, unknown>): Promise<T> {
    this.calls.push({ method: 'POST', path, body });
    return (path in this.postReturns ? this.postReturns[path] : {}) as unknown as T;
  }
}

function makeCtx(client: FakeClient): ActionContext {
  return {
    // RouterOsClient is a concrete class; the fake is structurally compatible for
    // the get/put/patch/delete/post surface these actions use, so cast across.
    client: client as unknown as RouterOsClient,
    address: 'https://192.0.2.1',
    host: '192.0.2.1',
    credentials: { username: 'admin', password: '***' },
    sshPool: {} as unknown as ActionContext['sshPool'],
    sftpPool: {} as unknown as ActionContext['sftpPool'],
  };
}

// --- gateway.delete (network.ts) — the ONE action with NEW verification logic ----------------

describe('gateway.delete verification', () => {
  const routeTable = (gw: string): Record<string, Row[]> => ({
    '/ip/route': [{ '.id': '*1', 'dst-address': '0.0.0.0/0', gateway: gw, protocol: 'static' }],
    '/ipv6/route': [],
  });

  it('confirms removal — re-read shows the next-hop gone → verified:true', async () => {
    const client = new FakeClient({ tables: routeTable('192.0.2.1') });
    const res = await gatewayDeleteAction.execute(makeCtx(client), { gateway: '192.0.2.1' });
    expect(res.success).toBe(true);
    expect(res.applied).toBe(true);
    expect(res.verified).toBe(true);
    expect(client.calls.some((c) => c.method === 'DELETE' && c.path === '/ip/route/*1')).toBe(true);
  });

  it('HARD-FAILS on a silent miss — delete ignored, route still present → success:false, never retryable', async () => {
    const client = new FakeClient({ applyWrites: false, tables: routeTable('192.0.2.1') });
    const res = await gatewayDeleteAction.execute(makeCtx(client), { gateway: '192.0.2.1' });
    expect(res.success).toBe(false);
    expect(res.verified).not.toBe(true);
    expect(res.error).toMatch(/v4 default gateway via 192\.0\.2\.1 still present/);
    expect(res.retryable).toBeUndefined(); // a verification miss must NOT be re-dispatched
  });

  it('idempotent skip — no matching route → applied:false, verified:true', async () => {
    const client = new FakeClient({ tables: routeTable('198.51.100.9') });
    const res = await gatewayDeleteAction.execute(makeCtx(client), { gateway: '192.0.2.1' });
    expect(res.success).toBe(true);
    expect(res.applied).toBe(false);
    expect(res.verified).toBe(true);
    expect(res.details?.skipped).toBeDefined();
  });
});

// --- dns.host.delete (network.ts) — delete + re-read absent ----------------------------------

describe('dns.host.delete verification', () => {
  const hosts = (name: string, address: string): Record<string, Row[]> => ({
    '/ip/dns/static': [{ '.id': '*7', name, address }],
  });

  it('confirms removal → verified:true', async () => {
    const client = new FakeClient({ tables: hosts('host.example', '192.0.2.50') });
    const res = await dnsHostDeleteAction.execute(makeCtx(client), { name: 'host.example' });
    expect(res.success).toBe(true);
    expect(res.applied).toBe(true);
    expect(res.verified).toBe(true);
  });

  it('HARD-FAILS on a silent miss — record still present → success:false, never retryable', async () => {
    const client = new FakeClient({ applyWrites: false, tables: hosts('host.example', '192.0.2.50') });
    const res = await dnsHostDeleteAction.execute(makeCtx(client), { name: 'host.example' });
    expect(res.success).toBe(false);
    expect(res.verified).not.toBe(true);
    expect(res.error).toMatch(/still present/);
    expect(res.retryable).toBeUndefined();
  });
});

// --- firewall.rule.toggle (firewall.ts) -------------------------------------------------------

describe('firewall.rule.toggle verification', () => {
  const rule = (disabled: string): Record<string, Row[]> => ({
    '/ip/firewall/filter': [{ '.id': '*1', chain: 'input', action: 'drop', comment: 'test', disabled }],
    '/ip/firewall/nat': [],
  });

  it('confirms the new state → verified:true, and patches disabled=true', async () => {
    const client = new FakeClient({ tables: rule('false') });
    const res = await firewallRuleToggleAction.execute(makeCtx(client), { vendorRuleId: '*1', enabled: false });
    expect(res.success).toBe(true);
    expect(res.applied).toBe(true);
    expect(res.verified).toBe(true);
    const patch = client.calls.find((c) => c.method === 'PATCH');
    expect(patch?.path).toBe('/ip/firewall/filter/*1');
    expect((patch?.body as Row | undefined)?.disabled).toBe(true);
  });

  it('HARD-FAILS when the state is unchanged → success:false, never retryable', async () => {
    const client = new FakeClient({ applyWrites: false, tables: rule('false') });
    const res = await firewallRuleToggleAction.execute(makeCtx(client), { vendorRuleId: '*1', enabled: false });
    expect(res.success).toBe(false);
    expect(res.verified).not.toBe(true);
    expect(res.error).toMatch(/rule state unchanged/);
    expect(res.retryable).toBeUndefined();
  });

  it('idempotent skip — already in the desired state → applied:false, verified:true', async () => {
    const client = new FakeClient({ tables: rule('true') });
    const res = await firewallRuleToggleAction.execute(makeCtx(client), { vendorRuleId: '*1', enabled: false });
    expect(res.success).toBe(true);
    expect(res.applied).toBe(false);
    expect(res.verified).toBe(true);
  });
});

// --- firewall.rule.update (firewall.ts) — field-level verification ---------------------------

describe('firewall.rule.update verification', () => {
  const rule = (): Record<string, Row[]> => ({
    '/ip/firewall/filter': [{ '.id': '*1', chain: 'input', action: 'accept', comment: 'test', disabled: 'false', protocol: 'tcp' }],
    '/ip/firewall/nat': [],
  });

  it('confirms the patched field on re-read → verified:true', async () => {
    const client = new FakeClient({ tables: rule() });
    const res = await firewallRuleUpdateAction.execute(makeCtx(client), { vendorRuleId: '*1', action: 'drop' });
    expect(res.success).toBe(true);
    expect(res.applied).toBe(true);
    expect(res.verified).toBe(true);
  });

  it('HARD-FAILS when the field did not change → success:false, never retryable', async () => {
    const client = new FakeClient({ applyWrites: false, tables: rule() });
    const res = await firewallRuleUpdateAction.execute(makeCtx(client), { vendorRuleId: '*1', action: 'drop' });
    expect(res.success).toBe(false);
    expect(res.verified).not.toBe(true);
    expect(res.error).toMatch(/Verification failed/);
    expect(res.retryable).toBeUndefined();
  });
});

// --- firewall.rule.delete (firewall.ts) --------------------------------------------------------

describe('firewall.rule.delete verification', () => {
  const rules = (): Record<string, Row[]> => ({
    '/ip/firewall/filter': [{ '.id': '*1', chain: 'input', action: 'drop', comment: 'test', disabled: 'false' }],
    '/ip/firewall/nat': [],
  });

  it('confirms absence → verified:true', async () => {
    const client = new FakeClient({ tables: rules() });
    const res = await firewallRuleDeleteAction.execute(makeCtx(client), { vendorRuleId: '*1' });
    expect(res.success).toBe(true);
    expect(res.applied).toBe(true);
    expect(res.verified).toBe(true);
  });

  it('HARD-FAILS on a silent miss — rule still present → success:false, never retryable', async () => {
    const client = new FakeClient({ applyWrites: false, tables: rules() });
    const res = await firewallRuleDeleteAction.execute(makeCtx(client), { vendorRuleId: '*1' });
    expect(res.success).toBe(false);
    expect(res.verified).not.toBe(true);
    expect(res.error).toMatch(/rule still present/);
    expect(res.retryable).toBeUndefined();
  });

  it('idempotent skip — unknown rule → applied:false, verified:true', async () => {
    const client = new FakeClient({ tables: { '/ip/firewall/filter': [], '/ip/firewall/nat': [] } });
    const res = await firewallRuleDeleteAction.execute(makeCtx(client), { vendorRuleId: '*999' });
    expect(res.success).toBe(true);
    expect(res.applied).toBe(false);
    expect(res.verified).toBe(true);
  });
});

// --- wireguard.server.set (vpn.ts) — create/update + re-read; secrets never in predicates -----

describe('wireguard.server.set verification', () => {
  it('create — re-read finds the interface → verified:true', async () => {
    const client = new FakeClient({ tables: { '/interface/wireguard': [] } });
    const res = await wireguardServerSetAction.execute(makeCtx(client), { name: 'wg0', listenPort: 51820 });
    expect(res.success).toBe(true);
    expect(res.applied).toBe(true);
    expect(res.verified).toBe(true);
    expect(client.calls.some((c) => c.method === 'PUT' && c.path === '/interface/wireguard')).toBe(true);
  });

  it('create HARD-FAILS when the interface is not present after put → success:false, never retryable', async () => {
    const client = new FakeClient({ applyWrites: false, tables: { '/interface/wireguard': [] } });
    const res = await wireguardServerSetAction.execute(makeCtx(client), { name: 'wg0' });
    expect(res.success).toBe(false);
    expect(res.verified).not.toBe(true);
    expect(res.error).toMatch(/not present after create/);
    expect(res.retryable).toBeUndefined();
  });

  it('update re-key — verification matches on NAME; the private key is written, never compared', async () => {
    const client = new FakeClient({
      tables: { '/interface/wireguard': [{ '.id': '*5', name: 'wg0', 'public-key': 'PUBKEY' }] },
    });
    const res = await wireguardServerSetAction.execute(makeCtx(client), { name: 'wg0', privateKey: 'NEWPRIV' });
    expect(res.success).toBe(true);
    expect(res.verified).toBe(true);
    // The re-read predicate locates the row by name — the secret is not a match key.
    const patch = client.calls.find((c) => c.method === 'PATCH');
    expect(patch?.path).toBe('/interface/wireguard/*5');
  });
});

// --- system.user.delete (system.ts) -----------------------------------------------------------

describe('system.user.delete verification', () => {
  const users = (): Record<string, Row[]> => ({
    '/user': [
      { '.id': '*1', name: 'admin', group: 'full', disabled: 'false' },
      { '.id': '*2', name: 'tempuser', group: 'read', disabled: 'false' },
    ],
  });

  it('confirms absence → verified:true', async () => {
    const client = new FakeClient({ tables: users() });
    const res = await systemUserDeleteAction.execute(makeCtx(client), { name: 'tempuser' });
    expect(res.success).toBe(true);
    expect(res.applied).toBe(true);
    expect(res.verified).toBe(true);
  });

  it('HARD-FAILS on a silent miss — user still present → success:false, never retryable', async () => {
    const client = new FakeClient({ applyWrites: false, tables: users() });
    const res = await systemUserDeleteAction.execute(makeCtx(client), { name: 'tempuser' });
    expect(res.success).toBe(false);
    expect(res.verified).not.toBe(true);
    expect(res.error).toMatch(/still present/);
    expect(res.retryable).toBeUndefined();
  });

  it('lockout guard — refuses to delete the only full-access account (no write attempted)', async () => {
    const client = new FakeClient({ tables: { '/user': [{ '.id': '*1', name: 'admin', group: 'full', disabled: 'false' }] } });
    const res = await systemUserDeleteAction.execute(makeCtx(client), { name: 'admin' });
    expect(res.success).toBe(false);
    expect(res.error).toMatch(/only enabled full-access account/);
    expect(client.calls.some((c) => c.method === 'DELETE')).toBe(false);
  });
});

// --- firmware.update (firmware.ts) — idempotent "already latest" skip ------------------------

describe('firmware.update verification', () => {
  it('no update available → applied:false, verified:true (idempotent confirm)', async () => {
    const client = new FakeClient({
      postReturns: {
        '/system/package/update/check-for-updates': [
          { status: 'RouterOS is up to date', 'installed-version': '7.21', 'latest-version': '7.21', channel: 'stable' },
        ],
      },
    });
    const res = await firmwareUpdateAction.execute(makeCtx(client), {});
    expect(res.success).toBe(true);
    expect(res.applied).toBe(false);
    expect(res.verified).toBe(true);
    expect(res.details?.skipped).toMatch(/no update available/);
  });
});