/**
 * mutations.nas.test.ts — NAS-client write-path pins for the multi-BSSID
 * change (docs/superpowers/specs/2026-12-30-nas-multi-bssid-design.md):
 *
 *   1. create serializes the bssids array into the JSON column (deduped by
 *      parseNasBssids), absent/empty clears to null;
 *   2. the legacy single-`bssid` field is REJECTED loudly on both create and
 *      update (plan-step inputs bypass the OpenAPI request-body validator, so
 *      mutations.ts is the enforcement point — a silent ignore would drop the
 *      BSSIDs without the caller noticing);
 *   3. update patch presence semantics: `bssids` present replaces the whole
 *      list, `[]` clears to null, absent leaves the column untouched;
 *   4. malformed entries throw through from the parser (field-named errors).
 *
 * House pattern — same mock skeleton as actions.backupRetention.test.ts.
 */

jest.mock('uuid', () => ({ v4: () => '11111111-1111-4111-8111-111111111111' }));

jest.mock('../db', () => ({
  pool: { query: jest.fn() },
  db: {
    query: {
      radiusNasClients: { findFirst: jest.fn() },
      secrets: { findFirst: jest.fn() },
    },
    insert: jest.fn(),
    update: jest.fn(),
    delete: jest.fn(),
  },
}));

jest.mock('./radiusConfig', () => ({ writeRadiusConfig: jest.fn() }));

import { db } from '../db';
import { createNasClient, updateNasClient } from './mutations';

const nasFindFirst = db.query.radiusNasClients.findFirst as jest.Mock;
const insertMock = db.insert as jest.Mock;
const updateMock = db.update as jest.Mock;

beforeEach(() => {
  jest.clearAllMocks();
  nasFindFirst.mockResolvedValue(undefined); // no IP clash / no current row by default
});

/** Wire db.insert(...).values(...) and return the values mock. */
function mockInsert() {
  const values = jest.fn().mockResolvedValue(undefined);
  insertMock.mockReturnValue({ values });
  return values;
}

/** Wire db.update(...).set(...).where(...) and return the set mock. */
function mockUpdate() {
  const where = jest.fn().mockResolvedValue(undefined);
  const set = jest.fn().mockReturnValue({ where });
  updateMock.mockReturnValue({ set });
  return set;
}

describe('createNasClient — bssids', () => {
  it('serializes the array into the JSON column', async () => {
    const values = mockInsert();
    await createNasClient({
      ip: '10.99.1.2',
      name: 'AP_TriBand',
      bssids: ['02-12-34-56-78-9A', '02-12-34-56-78-9B', '0212.3456.789C'],
    });
    expect(values).toHaveBeenCalledWith(
      expect.objectContaining({
        bssids: '["02-12-34-56-78-9A","02-12-34-56-78-9B","0212.3456.789C"]',
      })
    );
  });

  it('dedupes normalized-equal entries before storing (first spelling wins)', async () => {
    const values = mockInsert();
    await createNasClient({ ip: '10.99.1.2', bssids: ['02-12-34-56-78-9A', '02123456789a'] });
    expect(values).toHaveBeenCalledWith(expect.objectContaining({ bssids: '["02-12-34-56-78-9A"]' }));
  });

  it('absent, null and empty arrays clear the column to null', async () => {
    for (const input of [{ ip: '10.99.1.2' }, { ip: '10.99.1.2', bssids: null }, { ip: '10.99.1.2', bssids: [] }]) {
      nasFindFirst.mockResolvedValue(undefined);
      const values = mockInsert();
      await createNasClient(input);
      expect(values).toHaveBeenCalledWith(expect.objectContaining({ bssids: null }));
    }
  });

  it('rejects the legacy single-bssid field loudly', async () => {
    await expect(createNasClient({ ip: '10.99.1.2', bssid: '02-12-34-56-78-9A' })).rejects.toThrow(
      /"bssid" was replaced by "bssids"/
    );
    expect(insertMock).not.toHaveBeenCalled();
  });

  it('throws field-named errors for malformed entries', async () => {
    await expect(createNasClient({ ip: '10.99.1.2', bssids: '02-12-34-56-78-9A' })).rejects.toThrow(/"bssids"/);
    await expect(createNasClient({ ip: '10.99.1.2', bssids: ['hello'] })).rejects.toThrow(/"bssids"/);
  });
});

describe('updateNasClient — bssids', () => {
  const CURRENT = { id: 'n1', name: 'AP_TriBand', ip: '10.99.1.2', bssids: '["02-12-34-56-78-9A"]' };

  it('present `bssids` replaces the whole list (JSON string)', async () => {
    nasFindFirst.mockResolvedValue(CURRENT);
    const set = mockUpdate();
    await updateNasClient('n1', { bssids: ['02-12-34-56-78-9A', '02-12-34-56-78-9B'] });
    expect(set).toHaveBeenCalledWith(expect.objectContaining({ bssids: '["02-12-34-56-78-9A","02-12-34-56-78-9B"]' }));
  });

  it('empty array clears the column to null', async () => {
    nasFindFirst.mockResolvedValue(CURRENT);
    const set = mockUpdate();
    await updateNasClient('n1', { bssids: [] });
    expect(set).toHaveBeenCalledWith({ bssids: null });
  });

  it('absent `bssids` leaves the column untouched', async () => {
    nasFindFirst.mockResolvedValue(CURRENT);
    const set = mockUpdate();
    await updateNasClient('n1', { name: 'Renamed' });
    expect(set).toHaveBeenCalledWith({ name: 'Renamed' });
  });

  it('rejects the legacy single-bssid field loudly', async () => {
    nasFindFirst.mockResolvedValue(CURRENT);
    await expect(updateNasClient('n1', { bssid: '02-12-34-56-78-9A' })).rejects.toThrow(
      /"bssid" was replaced by "bssids"/
    );
    expect(updateMock).not.toHaveBeenCalled();
  });

  it('throws field-named errors for malformed entries', async () => {
    nasFindFirst.mockResolvedValue(CURRENT);
    await expect(updateNasClient('n1', { bssids: ['not-a-mac'] })).rejects.toThrow(/"bssids"/);
  });
});