/**
 * Unit tests for the dns.set / dns.delete intent actions — the unbound
 * host-override wire contract.
 *
 * The 2027-01-01 prod failure: the DNS form put the FQDN into `name` with an
 * empty `domain`, so addHostRecord sent `hostname: "unm01.kirgus-it.de"` +
 * `domain: ""` — OPNsense's unbound controller REJECTED the dotted hostname
 * with a bare {"result":"failed"} (no reason), and the plan step errored with
 * no actionable message. The fix pins:
 *
 *  1. FQDN auto-split (unbound only): when `name` carries dots and no explicit
 *     `domain` was given, split at the FIRST dot into hostname + domain. An
 *     explicit `domain` always wins (name passes through verbatim).
 *  2. dnsmasq untouched: no domain field exists there — names pass verbatim.
 *  3. Idempotency survives the split: an FQDN input matches an existing
 *     bare-name+domain entry (sameEntry) and skips instead of duplicating.
 *  4. Bare-failure hint: when unbound answers a rejected add with the bare
 *     {"result":"failed"}, the error gains an actionable hint (dnsmasq gets
 *     none — the hint is unbound-specific).
 *
 * The appliance is a stateful recording axios stand-in: a successful add
 * registers the row so the action's verify read finds it (same flow as the
 * real controller).
 */
import type { AxiosInstance } from 'axios';
import { dnsSetAction } from './dnsIntents';
import type { ActionContext } from './types';
import type { DnsBackend } from '../client/dns';

interface FakeOpts {
  backend: DnsBackend;
  /** Pre-seed host rows (the idempotency check reads them). */
  rows?: Array<Record<string, unknown>>;
  /** Force the add response (default: success + register the row). */
  addResponse?: { status: number; data: unknown };
}

function fakeAppliance(opts: FakeOpts): { client: AxiosInstance; rows: Array<Record<string, unknown>>; posts: Array<{ url: string; body: unknown }> } {
  const rows: Array<Record<string, unknown>> = [...(opts.rows ?? [])];
  const posts: Array<{ url: string; body: unknown }> = [];
  const isUnbound = opts.backend === 'unbound';
  const searchUrl = isUnbound ? 'search_host_override' : 'search_host';
  const addUrl = isUnbound ? 'add_host_override' : 'add_host';
  const client = {
    async get(url: string) {
      if (url.includes(searchUrl)) return { status: 200, data: { rows } };
      return { status: 200, data: {} };
    },
    async post(url: string, body: unknown) {
      posts.push({ url, body });
      if (url.includes(addUrl)) {
        if (opts.addResponse) return opts.addResponse;
        const b = (body ?? {}) as { item?: Record<string, unknown>; name?: string; ip?: string };
        if (isUnbound) {
          const item = b.item ?? {};
          rows.push({ hostname: item['hostname'], domain: item['domain'] ?? '', server: item['server'], rr: item['rr'], uuid: `uuid-${rows.length + 1}` });
        } else {
          rows.push({ name: b.name, ip: b.ip, uuid: `uuid-${rows.length + 1}` });
        }
        return { status: 200, data: { result: 'success' } };
      }
      // reconfigure + everything else: success.
      return { status: 200, data: { result: 'success' } };
    },
  };
  return { client: client as unknown as AxiosInstance, rows, posts };
}

function ctxFor(client: AxiosInstance, backend: DnsBackend): ActionContext {
  return { client, host: 'gw01', credentials: {}, edition: 'ce', dnsBackend: backend, dhcpBackend: 'isc' } as unknown as ActionContext;
}

describe('dns.set — unbound FQDN auto-split', () => {
  test('an FQDN name with no explicit domain splits into hostname + domain on the wire', async () => {
    const fake = fakeAppliance({ backend: 'unbound' });
    const res = await dnsSetAction.execute(ctxFor(fake.client, 'unbound'), { name: 'unm01.kirgus-it.de', ip: '10.110.1.100' });
    expect(res.success).toBe(true);
    expect(res.verified).toBe(true);
    const add = fake.posts.find((p) => p.url.includes('add_host_override'));
    expect(add).toBeDefined();
    expect((add as { body: { item: Record<string, unknown> } }).body.item).toMatchObject({
      hostname: 'unm01',
      domain: 'kirgus-it.de',
      rr: 'A',
      server: '10.110.1.100',
    });
  });

  test('a trailing dot is stripped before splitting (gw01.home. → gw01 + home)', async () => {
    const fake = fakeAppliance({ backend: 'unbound' });
    await dnsSetAction.execute(ctxFor(fake.client, 'unbound'), { name: 'gw01.home.', ip: '10.0.0.1' });
    const add = fake.posts.find((p) => p.url.includes('add_host_override')) as { body: { item: Record<string, unknown> } };
    expect(add.body.item).toMatchObject({ hostname: 'gw01', domain: 'home' });
  });

  test('an explicit domain wins — the name passes through verbatim (no split)', async () => {
    const fake = fakeAppliance({ backend: 'unbound' });
    await dnsSetAction.execute(ctxFor(fake.client, 'unbound'), { name: 'unm01.kirgus-it.de', ip: '10.110.1.100', domain: 'other.zone' });
    const add = fake.posts.find((p) => p.url.includes('add_host_override')) as { body: { item: Record<string, unknown> } };
    expect(add.body.item).toMatchObject({ hostname: 'unm01.kirgus-it.de', domain: 'other.zone' });
  });

  test('a bare name is untouched (hostname only, empty domain)', async () => {
    const fake = fakeAppliance({ backend: 'unbound' });
    await dnsSetAction.execute(ctxFor(fake.client, 'unbound'), { name: 'unm01', ip: '10.110.1.100' });
    const add = fake.posts.find((p) => p.url.includes('add_host_override')) as { body: { item: Record<string, unknown> } };
    expect(add.body.item).toMatchObject({ hostname: 'unm01', domain: '' });
  });

  test('dnsmasq keeps the name verbatim (no domain field exists there)', async () => {
    const fake = fakeAppliance({ backend: 'dnsmasq' });
    const res = await dnsSetAction.execute(ctxFor(fake.client, 'dnsmasq'), { name: 'unm01.kirgus-it.de', ip: '10.110.1.100' });
    expect(res.success).toBe(true);
    const add = fake.posts.find((p) => p.url.includes('add_host')) as { body: Record<string, unknown> };
    expect(add.body).toEqual({ name: 'unm01.kirgus-it.de', ip: '10.110.1.100' });
  });
});

describe('dns.set — idempotency across the split', () => {
  test('an FQDN input matches an existing bare-name+domain entry and skips (no duplicate add)', async () => {
    const fake = fakeAppliance({
      backend: 'unbound',
      rows: [{ hostname: 'unm01', domain: 'kirgus-it.de', server: '10.110.1.100', rr: 'A', uuid: 'u-existing' }],
    });
    const res = await dnsSetAction.execute(ctxFor(fake.client, 'unbound'), { name: 'unm01.kirgus-it.de', ip: '10.110.1.100' });
    expect(res.success).toBe(true);
    expect(res.verified).toBe(true);
    expect(res.details?.skipped).toBeDefined();
    expect(fake.posts.filter((p) => p.url.includes('add_host_override'))).toHaveLength(0);
  });
});

describe('dns.set — bare-failure hint', () => {
  test('unbound bare {"result":"failed"} gains the actionable hostname/domain hint', async () => {
    const fake = fakeAppliance({ backend: 'unbound', addResponse: { status: 200, data: { result: 'failed' } } });
    const res = await dnsSetAction.execute(ctxFor(fake.client, 'unbound'), { name: 'unm01.kirgus-it.de', ip: '10.110.1.100' });
    expect(res.success).toBe(false);
    expect(res.error).toMatch(/failed/);
    expect(res.error).toMatch(/bare hostname|hostname.*domain/i);
  });

  test('dnsmasq bare failure gets NO unbound-specific hint', async () => {
    const fake = fakeAppliance({ backend: 'dnsmasq', addResponse: { status: 200, data: { result: 'failed' } } });
    const res = await dnsSetAction.execute(ctxFor(fake.client, 'dnsmasq'), { name: 'unm01', ip: '10.110.1.100' });
    expect(res.success).toBe(false);
    expect(res.error).toMatch(/failed/);
    expect(res.error).not.toMatch(/bare hostname/i);
  });
});