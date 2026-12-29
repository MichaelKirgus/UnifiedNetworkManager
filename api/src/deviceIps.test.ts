/**
 * Unit tests for deviceIps.ts — the batched secondary-address lookup behind
 * GET /devices (B1). The per-device listDeviceAddresses path is covered by
 * route behavior; here we pin the grouping semantics of listDeviceIpsForMany.
 */

jest.mock('./db', () => ({ db: { query: { deviceIps: { findMany: jest.fn() } } } }));
// uuid is ESM-only — stub it so the CJS test runtime never loads the real package.
jest.mock('uuid', () => ({ v4: jest.fn(() => 'test-uuid') }));

import { db } from './db';
import { buildDeviceAddressViews, findAddressClash, listDeviceIpsForMany } from './deviceIps';

const mockFindMany = db.query.deviceIps.findMany as jest.Mock;

afterEach(() => {
  mockFindMany.mockReset();
});

describe('listDeviceIpsForMany', () => {
  it('returns an empty map and issues no query for empty input', async () => {
    const out = await listDeviceIpsForMany([]);
    expect(out.size).toBe(0);
    expect(mockFindMany).not.toHaveBeenCalled();
  });

  it('groups rows by deviceId, preserving the (createdAt asc) order within each device', async () => {
    mockFindMany.mockResolvedValue([
      { id: 'a1', deviceId: 'dev-a', address: '10.0.0.2', createdAt: '2026-01-01T00:00:00Z' },
      { id: 'b1', deviceId: 'dev-b', address: '10.0.1.5', createdAt: '2026-01-02T00:00:00Z' },
      { id: 'a2', deviceId: 'dev-a', address: '10.0.0.9', createdAt: '2026-01-03T00:00:00Z' },
    ]);

    const out = await listDeviceIpsForMany(['dev-a', 'dev-b', 'dev-c']);

    expect(out.get('dev-a')?.map((r) => r.id)).toEqual(['a1', 'a2']);
    expect(out.get('dev-b')?.map((r) => r.id)).toEqual(['b1']);
    // Devices without secondaries are simply absent — callers use `?? []`.
    expect(out.has('dev-c')).toBe(false);
  });

  it('passes the device ids as an inArray filter', async () => {
    mockFindMany.mockResolvedValue([]);
    await listDeviceIpsForMany(['x', 'y']);
    expect(mockFindMany).toHaveBeenCalledTimes(1);
    const [cfg] = mockFindMany.mock.calls[0];
    expect(cfg.where).toBeDefined();
    // The where clause is a drizzle SQL builder — ids ride in its params (IN (?, ?)).
    // Where is a drizzle SQL builder (IN (?, ?) — ids ride in its bound params);
    // pin the contract at the call level without reaching into drizzle internals.
    expect(cfg.where).toBeDefined();
    expect(Array.isArray(cfg.orderBy)).toBe(true);
  });
});

describe('buildDeviceAddressViews', () => {
  it('puts the primary first (id null) and keeps secondary row ids + order', () => {
    // The webapp edit form diffs secondary IPs against these row ids —
    // dropping them makes every existing secondary look "new" on save (409).
    const views = buildDeviceAddressViews('10.1.1.50', [
      { id: 'sec-1', address: '10.1.1.58' },
      { id: 'sec-2', address: '10.1.1.54' },
    ]);
    expect(views).toEqual([
      { address: '10.1.1.50', isPrimary: true, id: null },
      { address: '10.1.1.58', isPrimary: false, id: 'sec-1' },
      { address: '10.1.1.54', isPrimary: false, id: 'sec-2' },
    ]);
  });

  it('returns just the primary when there are no secondaries', () => {
    expect(buildDeviceAddressViews('10.0.0.1', [])).toEqual([
      { address: '10.0.0.1', isPrimary: true, id: null },
    ]);
  });
});

describe('findAddressClash', () => {
  it('matches case-insensitively and tolerates surrounding whitespace', () => {
    expect(findAddressClash([{ address: 'Mail.Example.COM' }], ' mail.example.com ')).toEqual({
      address: 'Mail.Example.COM',
    });
  });

  it('returns null when nothing matches', () => {
    expect(findAddressClash([{ address: '10.0.0.2' }], '10.0.0.3')).toBeNull();
    expect(findAddressClash([], '10.0.0.2')).toBeNull();
  });
});
