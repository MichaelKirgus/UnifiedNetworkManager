import { evaluateDect, snmpFailureVerdict } from '../src/health';
import type { BsDeltas } from '../src/counters';
import type { DectBsRow } from '../src/gigasetMib';

const MAC = '00:11:22:33:44:55';
const MAC2 = '66:77:88:99:AA:BB';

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

function deltaEntry(
  mac: string,
  deltas: Partial<BsDeltas['deltas']>,
  reset = false,
): [string, BsDeltas] {
  return [
    mac,
    {
      reset,
      deltas,
      rates: { callSetupRate: null, callDropRate: null, lanDropRate: null, syncLossRate: null },
    },
  ];
}

describe('evaluateDect', () => {
  test('no rows is critical — SNMP answered but reported no base stations', () => {
    const v = evaluateDect([], new Map());
    expect(v.health).toBe('critical');
    expect(v.healthReasons).toEqual([
      "no base-station statistics reported — check the device's SNMP manager configuration",
    ]);
  });

  test('ok when counters are quiet', () => {
    const v = evaluateDect([row()], new Map([deltaEntry(MAC, { conn: 5 })]));
    expect(v).toEqual({ health: 'ok', healthReasons: [] });
  });

  test('delta matrix — one warning entry per affected BS listing all its counters', () => {
    const v1 = evaluateDect([row()], new Map([deltaEntry(MAC, { dpcOff: 2 })]));
    expect(v1.health).toBe('warning');
    expect(v1.healthReasons).toEqual([`${MAC}: LAN/TCP-IP drops: 2`]);

    const v2 = evaluateDect(
      [row()],
      new Map([deltaEntry(MAC, { syncLoss: 1, callDrop: 3, dpcOff: 2 })]),
    );
    expect(v2.health).toBe('warning');
    expect(v2.healthReasons).toEqual([
      `${MAC}: LAN/TCP-IP drops: 2, DECT sync lost: 1, calls dropped: 3`,
    ]);
  });

  test('traffic counters (conn/hoIn/hoOut/busy) never warn on their own', () => {
    const v = evaluateDect(
      [row()],
      new Map([deltaEntry(MAC, { conn: 9, hoIn: 2, hoOut: 1, busy: 4 })]),
    );
    expect(v.health).toBe('ok');
  });

  test('reset BS is skipped in verdicts', () => {
    const v = evaluateDect([row()], new Map([deltaEntry(MAC, { dpcOff: 5 }, true)]));
    expect(v.health).toBe('ok');
  });

  test('multi-BS: one reason entry per affected BS, in row order', () => {
    const v = evaluateDect(
      [row(), row({ mac: MAC2 })],
      new Map([deltaEntry(MAC, { callDrop: 1 }), deltaEntry(MAC2, { dpcOff: 1 })]),
    );
    expect(v.health).toBe('warning');
    expect(v.healthReasons).toEqual([`${MAC}: calls dropped: 1`, `${MAC2}: LAN/TCP-IP drops: 1`]);
  });
});

describe('snmpFailureVerdict', () => {
  test('maps authentication errors to critical', () => {
    const v = snmpFailureVerdict(new Error('SNMP v3 authentication failed (bad authPassword)'));
    expect(v.health).toBe('critical');
    expect(v.healthReasons).toEqual(['SNMP authentication failed']);
  });

  test('maps timeouts and connection errors to unreachable', () => {
    expect(snmpFailureVerdict(new Error('request timeout')).healthReasons).toEqual([
      'base station unreachable',
    ]);
    expect(
      snmpFailureVerdict(Object.assign(new Error('send failed'), { code: 'ECONNREFUSED' }))
        .healthReasons,
    ).toEqual(['base station unreachable']);
  });

  test('everything else is a generic critical with the message', () => {
    const v = snmpFailureVerdict(new Error('weird boom'));
    expect(v.health).toBe('critical');
    expect(v.healthReasons).toEqual(['SNMP collection failed: weird boom']);
  });

  test('handles non-Error throws', () => {
    const v = snmpFailureVerdict('string failure');
    expect(v.health).toBe('critical');
    expect(v.healthReasons).toEqual(['SNMP collection failed: string failure']);
  });
});