/**
 * Action-layer tests for the netcup DNS record writes (dnszone.record.*).
 *
 * The mock client is STATE-AWARE: it applies the ops to an in-memory record
 * list and returns the resulting list — exactly what the legacy CCP response
 * carries — so verification semantics (applied/verified/skipped) are exercised
 * for real, and every outgoing op body is pinned (user ruling Q4: the wire
 * body is pinned in unit tests; the live canary is deferred to prod deploy).
 */

import type { NetcupDnsClient, RecordData, DnsRecordOp } from './client/netcupDnsClient';
import { NetcupDnsApiError } from './client/netcupDnsClient';
import { registry, type NetcupDnsActionContext } from './actions';

interface MockOptions {
  records?: RecordData[];
  /** Force the updateDnsRecords response (default: the ops applied to `records`). */
  responseOverride?: RecordData[];
  fail?: { on: 'login' | 'info' | 'update'; err: unknown };
}

interface MockClient extends NetcupDnsClient {
  calls: { method: string; args: unknown[] }[];
  ops: DnsRecordOp[];
  logoutCalls: number;
}

function makeMock(opts: MockOptions = {}): MockClient {
  let records: RecordData[] = (opts.records ?? []).map((r) => ({ ...r }));
  let nextId = 900;
  const calls: { method: string; args: unknown[] }[] = [];
  const ops: DnsRecordOp[] = [];
  let logoutCalls = 0;

  const maybeFail = (on: string) => {
    if (opts.fail && opts.fail.on === on) throw opts.fail.err;
  };

  const mock: MockClient = {
    calls,
    ops,
    get logoutCalls() {
      return logoutCalls;
    },
    async login() {
      calls.push({ method: 'login', args: [] });
      maybeFail('login');
      return 'sid-1';
    },
    async logout(sessionId: string) {
      logoutCalls += 1;
      calls.push({ method: 'logout', args: [sessionId] });
    },
    async infoDnsZone(sessionId: string, domain: string) {
      calls.push({ method: 'infoDnsZone', args: [sessionId, domain] });
      maybeFail('info');
      return { name: domain, ttl: 300, serial: '1', refresh: '1', retry: '1', expire: '1', dnssecstatus: 'unsigned' } as never;
    },
    async infoDnsRecords(sessionId: string, domain: string) {
      calls.push({ method: 'infoDnsRecords', args: [sessionId, domain] });
      maybeFail('info');
      return records.map((r) => ({ ...r }));
    },
    async updateDnsRecords(sessionId: string, domain: string, opList: DnsRecordOp[]) {
      calls.push({ method: 'updateDnsRecords', args: [sessionId, domain, opList] });
      maybeFail('update');
      ops.push(...opList);
      if (opts.responseOverride) return opts.responseOverride.map((r) => ({ ...r }));
      for (const op of opList) {
        if (op.deleterecord === 'TRUE') {
          records = records.filter((r) => r.id !== op.id);
        } else if (op.id === '') {
          nextId += 1;
          records.push({ ...op, id: String(nextId), deleterecord: false });
        } else {
          records = records.map((r) =>
            r.id === op.id
              ? { ...r, hostname: op.hostname, type: op.type, priority: op.priority, destination: op.destination }
              : r,
          );
        }
      }
      return records.map((r) => ({ ...r }));
    },
  } as MockClient;
  return mock;
}

function rec(overrides: Partial<RecordData> = {}): RecordData {
  return {
    id: '111',
    hostname: 'www.',
    type: 'A',
    priority: '',
    destination: '203.0.113.10',
    deleterecord: false,
    state: 'yes',
    ...overrides,
  };
}

function ctxFor(mock: MockClient, domains = ['example.org']): NetcupDnsActionContext {
  return { client: mock, settings: {}, domains };
}

const add = registry.getAction('dnszone.record.add')!;
const update = registry.getAction('dnszone.record.update')!;
const del = registry.getAction('dnszone.record.delete')!;

describe('netcup DNS action registry', () => {
  it('exposes exactly the three dnszone.record actions with the ruled risk levels + permissions', () => {
    expect(registry.listCatalog().map((a) => a.id).sort()).toEqual([
      'dnszone.record.add',
      'dnszone.record.delete',
      'dnszone.record.update',
    ]);
    expect(add.riskLevel).toBe('write');
    expect(add.requiredPermission).toBe('dnszone:write');
    expect(update.riskLevel).toBe('write');
    expect(update.requiredPermission).toBe('dnszone:write');
    expect(del.riskLevel).toBe('dangerous');
    expect(del.requiredPermission).toBe('dnszone:dnszone.record.delete');
  });

  it('action schemas omit ttl — netcup legacy records have no per-record TTL', () => {
    for (const a of [add, update, del]) {
      expect(a.inputSchema['ttl']).toBeUndefined();
    }
  });
});

describe('dnszone.record.add', () => {
  it('writes the acme.sh-pinned op body (id:"", deleterecord:"false", state:"yes") and verifies against the returned list', async () => {
    const mock = makeMock({ records: [] });
    const result = await add.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: '_acme-challenge',
      type: 'TXT',
      destination: 'token123',
    });
    expect(result).toMatchObject({ success: true, applied: true, verified: true });
    expect(mock.ops).toHaveLength(1);
    expect(mock.ops[0]).toEqual({
      id: '',
      hostname: '_acme-challenge',
      type: 'TXT',
      priority: '',
      destination: 'token123',
      deleterecord: 'false',
      state: 'yes',
    });
    expect(result.details).toMatchObject({ recordId: '901' });
    expect(mock.logoutCalls).toBe(1); // session always released
  });

  it('carries an explicit priority when provided', async () => {
    const mock = makeMock({ records: [] });
    const result = await add.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: '@',
      type: 'MX',
      destination: 'mail.example.org',
      priority: 10,
    });
    expect(result.success).toBe(true);
    expect(mock.ops[0]).toMatchObject({ priority: '10', type: 'MX' });
  });

  it('is idempotent — an identical record already present is a verified no-op (no write call)', async () => {
    const mock = makeMock({ records: [rec({ hostname: 'www.', type: 'A', destination: '203.0.113.10' })] });
    const result = await add.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: 'www', // normalized match: trailing dot / case insensitive
      type: 'a',
      destination: '203.0.113.10',
    });
    expect(result).toMatchObject({ success: true, applied: false, verified: true });
    expect(result.details).toMatchObject({ skipped: 'already-exists', recordId: '111' });
    expect(mock.calls.some((c) => c.method === 'updateDnsRecords')).toBe(false);
  });

  it('refuses zones outside the configured domains (no blind writes)', async () => {
    const mock = makeMock({ records: [] });
    const result = await add.execute(ctxFor(mock), { domain: 'other.org', hostname: 'www', type: 'A', destination: '1.2.3.4' });
    expect(result).toMatchObject({ success: false });
    expect(String(result.error)).toContain('not in the plugin\'s configured domains');
    expect(mock.calls.some((c) => c.method === 'login')).toBe(false);
  });

  it('refuses a provided ttl instead of silently dropping it', async () => {
    const mock = makeMock({ records: [] });
    const result = await add.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: 'www',
      type: 'A',
      destination: '1.2.3.4',
      ttl: 300,
    });
    expect(result).toMatchObject({ success: false });
    expect(String(result.error)).toContain('no per-record TTL');
  });

  it('reports verified:false when the response omits the new record', async () => {
    const mock = makeMock({ records: [], responseOverride: [] });
    const result = await add.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: 'www',
      type: 'A',
      destination: '1.2.3.4',
    });
    expect(result).toMatchObject({ success: true, applied: true, verified: false });
    expect(String(result.details?.note)).toContain('verify in the netcup CCP');
  });

  it('classifies API errors: auth/notfound final, transient retryable; transport retryable', async () => {
    const auth = await add.execute(
      ctxFor(makeMock({ fail: { on: 'login', err: new NetcupDnsApiError('auth', 5002, 'Authentication failed') } })),
      { domain: 'example.org', hostname: 'www', type: 'A', destination: '1.2.3.4' },
    );
    expect(auth).toMatchObject({ success: false, error: 'Authentication failed' });
    expect(auth.retryable).toBeUndefined();

    const transient = await add.execute(
      ctxFor(makeMock({ fail: { on: 'login', err: new NetcupDnsApiError('transient', 0, 'timeout') } })),
      { domain: 'example.org', hostname: 'www', type: 'A', destination: '1.2.3.4' },
    );
    expect(transient).toMatchObject({ success: false, retryable: true });

    const transport = await add.execute(
      ctxFor(makeMock({ fail: { on: 'login', err: Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' }) } })),
      { domain: 'example.org', hostname: 'www', type: 'A', destination: '1.2.3.4' },
    );
    expect(transport).toMatchObject({ success: false, retryable: true });
  });

  it('releases the session even when the write fails', async () => {
    const mock = makeMock({ records: [], fail: { on: 'update', err: new NetcupDnsApiError('notfound', 5028, 'domain not found') } });
    const result = await add.execute(ctxFor(mock), { domain: 'example.org', hostname: 'www', type: 'A', destination: '1.2.3.4' });
    expect(result.success).toBe(false);
    expect(mock.logoutCalls).toBe(1);
  });
});

describe('dnszone.record.update', () => {
  it('writes only the provided field, echoing the READ hostname form (identity consistency)', async () => {
    const mock = makeMock({ records: [rec()] }); // hostname 'www.' (with trailing dot)
    const result = await update.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: 'www', // caller form — differs from the read form
      type: 'A',
      destination: '203.0.113.11',
    });
    expect(result).toMatchObject({ success: true, applied: true, verified: true });
    expect(mock.ops[0]).toEqual({
      id: '111',
      hostname: 'www.', // echoed from the read, NOT the caller's trimmed form
      type: 'A',
      priority: '', // unchanged — absent-fields-not-written
      destination: '203.0.113.11',
      deleterecord: 'false',
      state: 'yes',
    });
  });

  it('prefers vendorRecordId when provided', async () => {
    const mock = makeMock({ records: [rec({ id: '111' }), rec({ id: '222', destination: '203.0.113.99' })] });
    const result = await update.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: 'ignored-because-id-wins',
      type: 'A',
      vendorRecordId: '222',
      destination: '203.0.113.50',
    });
    expect(result).toMatchObject({ success: true, applied: true, verified: true });
    expect(mock.ops[0]).toMatchObject({ id: '222', destination: '203.0.113.50' });
  });

  it('refuses a stale vendorRecordId', async () => {
    const mock = makeMock({ records: [rec()] });
    const result = await update.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: 'www',
      type: 'A',
      vendorRecordId: '999',
      destination: '1.2.3.4',
    });
    expect(result).toMatchObject({ success: false });
    expect(String(result.error)).toContain('No record with vendor id "999"');
  });

  it('refuses ambiguous targets with the candidate list', async () => {
    const mock = makeMock({
      records: [rec({ id: '111', destination: '203.0.113.10' }), rec({ id: '222', destination: '203.0.113.11' })],
    });
    const result = await update.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: 'www',
      type: 'A',
      destination: '9.9.9.9',
    });
    expect(result).toMatchObject({ success: false });
    expect(String(result.error)).toContain('2 A records');
    expect(String(result.error)).toContain('203.0.113.10, 203.0.113.11');
  });

  it('oldDestination disambiguates same-triple candidates', async () => {
    const mock = makeMock({
      records: [rec({ id: '111', destination: '203.0.113.10' }), rec({ id: '222', destination: '203.0.113.11' })],
    });
    const result = await update.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: 'www',
      type: 'A',
      oldDestination: '203.0.113.11',
      destination: '9.9.9.9',
    });
    expect(result).toMatchObject({ success: true, applied: true, verified: true });
    expect(mock.ops[0]).toMatchObject({ id: '222', destination: '9.9.9.9' });
  });

  it('refuses missing targets', async () => {
    const mock = makeMock({ records: [rec()] });
    const result = await update.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: 'nope',
      type: 'A',
      destination: '1.2.3.4',
    });
    expect(result).toMatchObject({ success: false });
    expect(String(result.error)).toContain('No A record for "nope"');
  });

  it('no-changes is a verified no-op (no write call)', async () => {
    const mock = makeMock({ records: [rec()] });
    const result = await update.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: 'www',
      type: 'A',
      destination: '203.0.113.10', // identical to current
    });
    expect(result).toMatchObject({ success: true, applied: false, verified: true });
    expect(result.details).toMatchObject({ skipped: 'no-changes' });
    expect(mock.calls.some((c) => c.method === 'updateDnsRecords')).toBe(false);
  });

  it('priority-only change keeps the read priority form when untouched', async () => {
    const mock = makeMock({ records: [rec({ hostname: '@', type: 'MX', priority: '10', destination: 'mail.example.org' })] });
    const result = await update.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: '@',
      type: 'MX',
      priority: 20,
    });
    expect(result).toMatchObject({ success: true, applied: true, verified: true });
    expect(mock.ops[0]).toMatchObject({ priority: '20', destination: 'mail.example.org' });
  });

  it('reports verified:false when the returned record does not match', async () => {
    const mock = makeMock({ records: [rec()], responseOverride: [rec({ destination: 'stale-value' })] });
    const result = await update.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: 'www',
      type: 'A',
      destination: '203.0.113.11',
    });
    expect(result).toMatchObject({ success: true, applied: true, verified: false });
  });
});

describe('dnszone.record.delete', () => {
  it('writes the acme.sh-pinned delete op (id + deleterecord:"TRUE") echoing the read record verbatim', async () => {
    const mock = makeMock({ records: [rec()] });
    const result = await del.execute(ctxFor(mock), { domain: 'example.org', hostname: 'www', type: 'A' });
    expect(result).toMatchObject({ success: true, applied: true, verified: true });
    expect(mock.ops[0]).toEqual({
      id: '111',
      hostname: 'www.',
      type: 'A',
      priority: '',
      destination: '203.0.113.10',
      deleterecord: 'TRUE',
      state: 'yes',
    });
    expect(mock.logoutCalls).toBe(1);
  });

  it('destination disambiguates same-triple candidates', async () => {
    const mock = makeMock({
      records: [rec({ id: '111', destination: '203.0.113.10' }), rec({ id: '222', destination: '203.0.113.11' })],
    });
    const result = await del.execute(ctxFor(mock), {
      domain: 'example.org',
      hostname: 'www',
      type: 'A',
      destination: '203.0.113.11',
    });
    expect(result).toMatchObject({ success: true, applied: true, verified: true });
    expect(mock.ops[0]).toMatchObject({ id: '222' });
  });

  it('reports verified:false when the record still appears in the returned list', async () => {
    const mock = makeMock({ records: [rec()], responseOverride: [rec()] });
    const result = await del.execute(ctxFor(mock), { domain: 'example.org', hostname: 'www', type: 'A' });
    expect(result).toMatchObject({ success: true, applied: true, verified: false });
    expect(String(result.details?.note)).toContain('still appears');
  });

  it('refuses unconfigured zones like the other actions', async () => {
    const mock = makeMock({ records: [] });
    const result = await del.execute(ctxFor(mock), { domain: 'evil.org', hostname: 'www', type: 'A' });
    expect(result).toMatchObject({ success: false });
    expect(mock.calls.some((c) => c.method === 'login')).toBe(false);
  });
});