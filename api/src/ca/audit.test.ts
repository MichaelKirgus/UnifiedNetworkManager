/**
 * Unit tests for the CA security audit trail (audit.ts).
 *
 * recordCaAudit is best-effort by contract: a failing db write must NEVER
 * propagate into the request path (a lost audit row is bad, a 500'd reveal is
 * worse). listCaAudit is a plain newest-first read with clamped paging.
 * The db layer is mocked (repo pattern: mock pool.query, assert SQL + binds).
 */

jest.mock('../db', () => {
  const mockPoolQuery = jest.fn(async () => ({ rows: [] }));
  return { pool: { query: mockPoolQuery }, db: {}, pgErrorCode: () => undefined, __mockPoolQuery: mockPoolQuery };
});

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { pool } = require('../db') as { pool: { query: jest.Mock } };
const mockPoolQuery: jest.Mock = pool.query;

import { listCaAudit, recordCaAudit } from './audit';

beforeEach(() => {
  mockPoolQuery.mockClear();
  mockPoolQuery.mockImplementation(async () => ({ rows: [] }));
});

describe('recordCaAudit', () => {
  it('inserts the entry (fields + JSON detail) into ca_security_audit', async () => {
    await recordCaAudit({
      actor: 'user-123',
      action: 'password-reveal',
      targetType: 'wifi-cert',
      targetId: 'abc123',
      detail: { via: 'admin-ui' },
      ip: '10.0.0.5',
      userAgent: 'curl/8',
    });

    expect(mockPoolQuery).toHaveBeenCalledTimes(1);
    const [sql, params] = mockPoolQuery.mock.calls[0] as [string, unknown[]];
    expect(sql).toMatch(/INSERT INTO ca_security_audit/i);
    // Quoted camelCase columns per repo convention (tsMs/userAgent are mixed case).
    expect(sql).toContain('"tsMs"');
    expect(sql).toContain('"userAgent"');
    expect(params).toHaveLength(9);
    expect(params[2]).toBe('user-123'); // actor
    expect(params[3]).toBe('password-reveal'); // action
    expect(params[4]).toBe('wifi-cert'); // targetType
    expect(params[5]).toBe('abc123'); // targetId
    expect(JSON.parse(params[6] as string)).toEqual({ via: 'admin-ui' });
    expect(params[7]).toBe('10.0.0.5');
    expect(params[8]).toBe('curl/8');
  });

  it('never throws when the db write fails (best-effort contract)', async () => {
    mockPoolQuery.mockRejectedValueOnce(new Error('db down'));
    await expect(
      recordCaAudit({ actor: 'a', action: 'password-reveal', targetType: 'wifi-cert', targetId: 'x' }),
    ).resolves.toBeUndefined();
  });

  it('stores a NULL detail/ip/userAgent when absent', async () => {
    await recordCaAudit({ actor: 'a', action: 'invite-created', targetType: 'invite', targetId: 'inv-1' });
    const [, params] = mockPoolQuery.mock.calls[0] as [string, unknown[]];
    expect(params[6]).toBeNull();
    expect(params[7]).toBeNull();
    expect(params[8]).toBeNull();
  });
});

describe('listCaAudit', () => {
  it('reads newest-first with clamped paging', async () => {
    mockPoolQuery.mockImplementation(async () => ({
      rows: [{ id: 'r1', tsMs: 2, actor: 'a', action: 'x', targetType: 'invite', targetId: 't', detail: null, ip: null, userAgent: null }],
    }));
    const rows = await listCaAudit({ limit: 10, offset: 20 });
    expect(rows).toHaveLength(1);
    expect(rows[0].id).toBe('r1');

    const [sql, params] = mockPoolQuery.mock.calls[0] as [string, unknown[]];
    expect(sql).toMatch(/FROM ca_security_audit/i);
    expect(sql).toMatch(/ORDER BY "tsMs" DESC/i);
    expect(params).toEqual([10, 20]);
  });

  it('clamps an oversized limit to 200 and a negative offset to 0', async () => {
    await listCaAudit({ limit: 9999, offset: -5 });
    const [, params] = mockPoolQuery.mock.calls[0] as [string, unknown[]];
    expect(params).toEqual([200, 0]);
  });
});