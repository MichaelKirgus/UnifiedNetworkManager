/**
 * Unit tests for the shared security-notification hostname enrichment util.
 *
 * The util is the single seam every security worker uses to resolve display
 * names for notification IPs: documented_hosts (curated) > hosts (live
 * inventory) > reverse DNS (cache-first, rdnsEnabled-gated). Both external
 * dependencies are mocked here — ../db (inventory SQL) and ./reverseDns
 * (the rDNS pipeline) — so every case is deterministic and DNS-free.
 */
import {
  resolveNotificationHostnames,
  applyHostnamesToContext,
  enrichNotificationNames,
  formatIpLabel,
  formatSubjectLabel,
  formatClientLabel,
  type NotificationHostname,
} from './notificationHostnames';

jest.mock('../db', () => ({
  pool: { query: jest.fn() },
  poolTelemetry: { query: jest.fn() },
}));
jest.mock('./reverseDns', () => ({
  resolveHostnames: jest.fn(),
}));

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { pool } = jest.requireMock('../db') as { pool: { query: jest.Mock } };
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { resolveHostnames } = jest.requireMock('./reverseDns') as { resolveHostnames: jest.Mock };

/** Documented-host JOIN row shape (dnsNames is a JSON array string). */
function docRow(address: string, dnsNames: unknown, friendlyName: unknown = null) {
  return { address, dnsNames, friendlyName };
}

function hostRow(ip: string, hostname: string) {
  return { ip, hostname };
}

beforeEach(() => {
  pool.query.mockReset();
  resolveHostnames.mockReset();
  // Default: nothing in inventory, nothing resolvable — stages opt in per test.
  pool.query.mockResolvedValue({ rows: [], rowCount: 0 });
  resolveHostnames.mockResolvedValue(new Map());
});

describe('resolveNotificationHostnames', () => {
  it('prefers the documented-host name over inventory and rDNS', async () => {
    pool.query.mockImplementation(async (sql: string) => {
      if (sql.includes('documented_host_ips')) {
        return { rows: [docRow('10.0.0.5', '["finance-pc1.lab"]', 'Finance PC')], rowCount: 1 };
      }
      return { rows: [hostRow('10.0.0.5', 'old-inventory-name')], rowCount: 1 };
    });
    resolveHostnames.mockResolvedValue(new Map([['10.0.0.5', 'ptr.example.net']]));

    const result = await resolveNotificationHostnames(['10.0.0.5']);

    expect(result.get('10.0.0.5')).toEqual({ hostname: 'finance-pc1.lab', source: 'documented-host' });
    // Nothing left unresolved → the rDNS pipeline is not touched at all.
    expect(resolveHostnames).not.toHaveBeenCalled();
  });

  it('falls back to friendlyName when dnsNames has no usable entry', async () => {
    pool.query.mockImplementation(async (sql: string) => {
      if (sql.includes('documented_host_ips')) {
        return {
          rows: [
            docRow('10.0.0.5', '[]', 'Finance PC'), // empty array
            docRow('10.0.0.6', 'not json at all', 'Printer'), // malformed JSON
          ],
          rowCount: 2,
        };
      }
      return { rows: [], rowCount: 0 };
    });

    const result = await resolveNotificationHostnames(['10.0.0.5', '10.0.0.6']);

    expect(result.get('10.0.0.5')).toEqual({ hostname: 'Finance PC', source: 'documented-host' });
    expect(result.get('10.0.0.6')).toEqual({ hostname: 'Printer', source: 'documented-host' });
  });

  it('uses the hosts table when no documented host matches (newest wins)', async () => {
    pool.query.mockImplementation(async (sql: string) => {
      if (sql.includes('documented_host_ips')) return { rows: [], rowCount: 0 };
      // Two rows for one IP — the query is ORDER BY lastSeenAt DESC, first wins.
      return {
        rows: [hostRow('10.0.0.5', 'finance-pc1'), hostRow('10.0.0.5', 'stale-name')],
        rowCount: 2,
      };
    });

    const result = await resolveNotificationHostnames(['10.0.0.5']);

    expect(result.get('10.0.0.5')).toEqual({ hostname: 'finance-pc1', source: 'hosts' });
    expect(resolveHostnames).not.toHaveBeenCalled();
  });

  it('passes IPs unresolved by inventory to resolveHostnames with a bounded budget', async () => {
    pool.query.mockResolvedValue({ rows: [], rowCount: 0 });
    resolveHostnames.mockResolvedValue(
      new Map([
        ['198.51.100.23', 'cdn.example.net'],
        ['203.0.113.9', null], // negative — must be skipped
      ]),
    );

    const result = await resolveNotificationHostnames(['198.51.100.23', '203.0.113.9']);

    // Budget = number of unresolved IPs (capped at 8 internally).
    expect(resolveHostnames).toHaveBeenCalledWith(['198.51.100.23', '203.0.113.9'], 2);
    expect(result.get('198.51.100.23')).toEqual({ hostname: 'cdn.example.net', source: 'reverse-dns' });
    expect(result.has('203.0.113.9')).toBe(false);
  });

  it('honors an explicit budget override', async () => {
    pool.query.mockResolvedValue({ rows: [], rowCount: 0 });
    resolveHostnames.mockResolvedValue(new Map());

    await resolveNotificationHostnames(['198.51.100.23', '203.0.113.9'], { budget: 1 });

    expect(resolveHostnames).toHaveBeenCalledWith(['198.51.100.23', '203.0.113.9'], 1);
  });

  it('returns inventory names only when rDNS is disabled (empty rDNS map)', async () => {
    pool.query.mockImplementation(async (sql: string) => {
      if (sql.includes('documented_host_ips')) return { rows: [], rowCount: 0 };
      return { rows: [hostRow('10.0.0.5', 'finance-pc1')], rowCount: 1 };
    });
    resolveHostnames.mockResolvedValue(new Map()); // rdnsEnabled=false control

    const result = await resolveNotificationHostnames(['10.0.0.5']);

    expect(result.get('10.0.0.5')).toEqual({ hostname: 'finance-pc1', source: 'hosts' });
    for (const entry of result.values()) expect(entry.source).not.toBe('reverse-dns');
  });

  it('drops empty and invalid literals before any SQL or lookup', async () => {
    pool.query.mockResolvedValue({ rows: [], rowCount: 0 });
    resolveHostnames.mockResolvedValue(new Map());

    await resolveNotificationHostnames(['', '  ', 'not-an-ip', '10.0.0.0/24', '10.0.0.5', '10.0.0.5']);

    // Only the one valid literal survives, deduped — it is what SQL receives.
    const documentedCall = pool.query.mock.calls.find((c) => String(c[0]).includes('documented_host_ips'));
    expect(documentedCall?.[1]).toEqual([['10.0.0.5']]);
    // An all-invalid input never reaches the rDNS pipeline.
    const emptyRun = await resolveNotificationHostnames(['', 'not-an-ip']);
    expect(emptyRun.size).toBe(0);
    expect(resolveHostnames).not.toHaveBeenCalledWith([], expect.anything());
  });

  it('caps the input at 8 unique IPs, keeping the given order', async () => {
    pool.query.mockResolvedValue({ rows: [], rowCount: 0 });
    resolveHostnames.mockResolvedValue(new Map());

    const many = Array.from({ length: 10 }, (_, i) => `198.51.100.${i + 1}`);
    await resolveNotificationHostnames(many);

    const documentedCall = pool.query.mock.calls.find((c) => String(c[0]).includes('documented_host_ips'));
    expect(documentedCall?.[1][0]).toHaveLength(8);
    expect(documentedCall?.[1][0]).toEqual(many.slice(0, 8));
  });

  it('isolates stages: a failing documented lookup still yields hosts + rDNS names', async () => {
    pool.query.mockImplementation(async (sql: string) => {
      if (sql.includes('documented_host_ips')) throw new Error('documented read down');
      return { rows: [hostRow('10.0.0.5', 'finance-pc1')], rowCount: 1 };
    });
    resolveHostnames.mockResolvedValue(new Map());

    const result = await resolveNotificationHostnames(['10.0.0.5']);

    expect(result.get('10.0.0.5')).toEqual({ hostname: 'finance-pc1', source: 'hosts' });
  });

  it('isolates stages: a failing hosts lookup still yields rDNS names', async () => {
    pool.query.mockImplementation(async (sql: string) => {
      if (sql.includes('documented_host_ips')) return { rows: [], rowCount: 0 };
      throw new Error('hosts read down');
    });
    resolveHostnames.mockResolvedValue(new Map([['198.51.100.23', 'cdn.example.net']]));

    const result = await resolveNotificationHostnames(['198.51.100.23']);

    expect(result.get('198.51.100.23')).toEqual({ hostname: 'cdn.example.net', source: 'reverse-dns' });
  });

  it('isolates stages: a throwing rDNS pipeline still yields inventory names, and never rejects', async () => {
    pool.query.mockImplementation(async (sql: string) => {
      if (sql.includes('documented_host_ips')) return { rows: [], rowCount: 0 };
      return { rows: [hostRow('10.0.0.5', 'finance-pc1')], rowCount: 1 };
    });
    resolveHostnames.mockRejectedValue(new Error('resolver exploded'));

    const result = await resolveNotificationHostnames(['10.0.0.5']);

    expect(result.get('10.0.0.5')).toEqual({ hostname: 'finance-pc1', source: 'hosts' });
  });
});

describe('label formatters', () => {
  it('formatIpLabel renders "ip (hostname)" or the bare IP', () => {
    expect(formatIpLabel('1.2.3.4', 'cdn.example')).toBe('1.2.3.4 (cdn.example)');
    expect(formatIpLabel('1.2.3.4', null)).toBe('1.2.3.4');
    expect(formatIpLabel('1.2.3.4', undefined)).toBe('1.2.3.4');
    expect(formatIpLabel('1.2.3.4', '')).toBe('1.2.3.4');
  });

  it('formatSubjectLabel renders hostname-first or the bare IP', () => {
    expect(formatSubjectLabel('1.2.3.4', 'laptop')).toBe('laptop');
    expect(formatSubjectLabel('1.2.3.4', null)).toBe('1.2.3.4');
  });

  it('formatClientLabel passes hostnames through and labels IPs', () => {
    expect(formatClientLabel('laptop.lab', 'anything')).toBe('laptop.lab');
    expect(formatClientLabel('10.0.0.5', 'finance-pc1')).toBe('10.0.0.5 (finance-pc1)');
    expect(formatClientLabel('10.0.0.5', null)).toBe('10.0.0.5');
  });
});

describe('applyHostnamesToContext', () => {
  it('writes only the sides present in the resolved map, with source tags', () => {
    const resolved = new Map<string, NotificationHostname>([
      ['10.0.0.5', { hostname: 'finance-pc1', source: 'documented-host' }],
    ]);
    const context: Record<string, unknown> = { estBytes: 123, srcHostname: 'seeded' };

    applyHostnamesToContext(context, resolved, { srcIp: '10.0.0.5', dstIp: '198.51.100.23' });

    expect(context.srcHostname).toBe('finance-pc1');
    expect(context.srcHostnameSource).toBe('documented-host');
    expect(context.dstHostname).toBeUndefined(); // unresolved side untouched
    expect(context.dstHostnameSource).toBeUndefined();
    expect(context.estBytes).toBe(123); // other keys preserved
  });

  it('leaves a seeded side alone when the resolver could not name it', () => {
    const context: Record<string, unknown> = { srcHostname: 'seeded-from-flow' };

    applyHostnamesToContext(context, new Map(), { srcIp: '10.0.0.5' });

    expect(context.srcHostname).toBe('seeded-from-flow');
    expect(context.srcHostnameSource).toBeUndefined();
  });
});

describe('enrichNotificationNames', () => {
  it('overwrites a seeded side only when a name resolved; returns both labels', async () => {
    pool.query.mockImplementation(async (sql: string) => {
      if (sql.includes('documented_host_ips')) {
        return { rows: [docRow('198.51.100.23', '["cdn.example.net"]')], rowCount: 1 };
      }
      return { rows: [hostRow('10.0.0.5', 'finance-pc1')], rowCount: 1 };
    });
    resolveHostnames.mockResolvedValue(new Map());

    const context: Record<string, unknown> = { srcHostname: 'stale-seed' };
    const out = await enrichNotificationNames(context, '10.0.0.5', '198.51.100.23');

    expect(context.srcHostname).toBe('finance-pc1'); // helper result beats the seed
    expect(context.dstHostname).toBe('cdn.example.net');
    expect(out.srcLabel).toBe('finance-pc1'); // subject-style
    expect(out.dstLabel).toBe('198.51.100.23 (cdn.example.net)'); // ip-style
  });

  it('keeps the seeded label when nothing resolves', async () => {
    pool.query.mockResolvedValue({ rows: [], rowCount: 0 });
    resolveHostnames.mockResolvedValue(new Map());

    const context: Record<string, unknown> = { srcHostname: 'seeded' };
    const out = await enrichNotificationNames(context, '10.0.0.5', '198.51.100.23');

    expect(out.srcLabel).toBe('seeded');
    expect(out.dstLabel).toBe('198.51.100.23'); // bare IP — no empty parens
  });

  it('resolves extraIps into the returned map without writing them to context', async () => {
    pool.query.mockResolvedValue({ rows: [], rowCount: 0 });
    resolveHostnames.mockResolvedValue(new Map([['1.2.3.4', 'listed.example']]));

    const context: Record<string, unknown> = {};
    const out = await enrichNotificationNames(context, '10.0.0.5', null, ['1.2.3.4']);

    expect(out.resolved.get('1.2.3.4')).toEqual({ hostname: 'listed.example', source: 'reverse-dns' });
    expect(context.srcHostname).toBeUndefined();
    expect(context.dstHostname).toBeUndefined();
    expect(out.srcLabel).toBe('10.0.0.5');
    expect(out.dstLabel).toBe(''); // no dst side
  });

  it('handles null sides without querying', async () => {
    const context: Record<string, unknown> = {};
    const out = await enrichNotificationNames(context, null, null);

    expect(pool.query).not.toHaveBeenCalled();
    expect(resolveHostnames).not.toHaveBeenCalled();
    expect(out).toEqual({ srcLabel: '', dstLabel: '', resolved: new Map() });
  });
});