import { computeBsDeltas, resetCounterState } from '../src/counters';
import type { DectBsRow } from '../src/gigasetMib';

const HOST = '10.0.0.5';
const MAC = '00:11:22:33:44:55';

function row(over: Partial<DectBsRow> = {}): DectBsRow {
  return {
    slot: 1,
    mac: MAC,
    name: 'Gigaset N610',
    rpn: 'N610-1234',
    cluster: 1,
    syncLevel: 0,
    since: '2026-12-13 00:00:00',
    until: '2026-12-13 01:00:00',
    conn: 10,
    hoIn: 1,
    hoOut: 1,
    callDrop: 0,
    syncLoss: 0,
    busy: 0,
    dpcOff: 0,
    ...over,
  };
}

const NULL_RATES = {
  callSetupRate: null,
  callDropRate: null,
  lanDropRate: null,
  syncLossRate: null,
};

beforeEach(() => resetCounterState());

describe('computeBsDeltas', () => {
  test('first poll yields null rates and empty deltas', () => {
    const d = computeBsDeltas(HOST, [row()], 1000).get(MAC)!;
    expect(d.reset).toBe(false);
    expect(d.deltas).toEqual({});
    expect(d.rates).toEqual(NULL_RATES);
  });

  test('computes per-second deltas and rates on the second poll', () => {
    computeBsDeltas(HOST, [row()], 1000);
    const d = computeBsDeltas(
      HOST,
      [row({ conn: 25, hoIn: 4, hoOut: 2, callDrop: 2, syncLoss: 3, busy: 1, dpcOff: 1 })],
      61000,
    ).get(MAC)!;
    expect(d.reset).toBe(false);
    expect(d.deltas).toEqual({ conn: 15, hoIn: 3, hoOut: 1, callDrop: 2, syncLoss: 3, busy: 1, dpcOff: 1 });
    // 60 s window: conn 15, callDrop 2, dpcOff 1, syncLoss 3
    expect(d.rates.callSetupRate).toBeCloseTo(15 / 60);
    expect(d.rates.callDropRate).toBeCloseTo(2 / 60);
    expect(d.rates.lanDropRate).toBeCloseTo(1 / 60);
    expect(d.rates.syncLossRate).toBeCloseTo(3 / 60);
  });

  test('marks reset and skips verdict on counter decrease', () => {
    computeBsDeltas(HOST, [row({ callDrop: 5 })], 1000);
    const d = computeBsDeltas(HOST, [row({ callDrop: 2 })], 2000).get(MAC)!;
    expect(d.reset).toBe(true);
    expect(d.deltas).toEqual({});
    expect(d.rates).toEqual(NULL_RATES);
  });

  test('marks reset when the statistics window changed (since)', () => {
    computeBsDeltas(HOST, [row({ conn: 10 })], 1000);
    // counters increased, but the window rolled over — deltas would be meaningless
    const d = computeBsDeltas(HOST, [row({ since: '2026-12-13 01:00:00', conn: 99 })], 2000).get(MAC)!;
    expect(d.reset).toBe(true);
    expect(d.deltas).toEqual({});
    expect(d.rates).toEqual(NULL_RATES);
  });

  test('tracks base stations independently (keyed by host + mac)', () => {
    const mac2 = '66:77:88:99:AA:BB';
    computeBsDeltas(HOST, [row(), row({ mac: mac2, conn: 100 })], 1000);
    const out = computeBsDeltas(HOST, [row({ conn: 25 }), row({ mac: mac2, conn: 150 })], 2000);
    expect(out.get(MAC)!.deltas.conn).toBe(15);
    expect(out.get(mac2)!.deltas.conn).toBe(50);
    // different host, same MAC — separate state
    const other = computeBsDeltas('10.0.0.6', [row({ conn: 7 })], 2000).get(MAC)!;
    expect(other.reset).toBe(false);
    expect(other.deltas).toEqual({});
  });
});