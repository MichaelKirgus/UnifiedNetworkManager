import type { SnmpValue } from '@unm/snmp-client';
import {
  parseStatisticsWalk,
  decodeMacIndex,
  isGigasetObjectId,
} from '../src/gigasetMib';

const ROOT = '1.3.6.1.4.1.32775.1.1';

/** Raw-octet index arcs for MAC 00:11:22:33:44:55 (0x00,0x11,0x22,0x33,0x44,0x55). */
const RAW_IDX = '0.17.34.51.68.85';
/** Length-prefixed encoding of the same MAC (first arc = byte count). */
const LEN_IDX = '6.0.17.34.51.68.85';
/** 12-char ASCII hex "001122334455" as character-code arcs. */
const HEX_IDX = '48.48.49.49.50.50.51.51.52.52.53.53';

type Entry = { oid: string; value: SnmpValue };

/** One N610-shaped statistics row: 14 MIB columns at `slot`, indexed by `idx`. */
function rowEntries(slot: number, idx: string, mac = '00:11:22:33:44:55'): Entry[] {
  const c = (k: number, value: SnmpValue): Entry => ({
    oid: `${ROOT}.${slot}.1.${k}.${idx}`,
    value,
  });
  return [
    c(1, mac),                              // bsMAC   (index)
    c(2, '2026-12-13 00:00:00'),            // bsFrom  (window start, OCTET STRING)
    c(3, '2026-12-13 01:00:00'),            // bsTo    (window stop, OCTET STRING)
    c(4, 'N610-1234'),                      // bsRPN   (OCTET STRING)
    c(5, 'Gigaset N610'),                   // bsName
    c(6, 1),                                // bsCl    (cluster; 1 on singlecell)
    c(7, 0),                                // bsLv    (sync level)
    c(8, 42),                               // bsConn  (connection setups = calls)
    c(9, 3),                                // bsHoIn
    c(10, 2),                               // bsHoOut
    c(11, 1),                               // bsCallDrop
    c(12, 0),                               // bsAsync (lost DECT over-air sync)
    c(13, 0),                               // bsBusy  (max connections hit)
    c(14, 0),                               // bsDpcOff (lost LAN/TCP-IP to BS)
  ];
}

function singleRowEntries(idx = RAW_IDX): Entry[] {
  return rowEntries(1, idx);
}

describe('parseStatisticsWalk', () => {
  test('parses a single BS row (N610 singlecell)', () => {
    const rows = parseStatisticsWalk(singleRowEntries());
    expect(rows).toHaveLength(1);
    expect(rows[0]).toEqual({
      slot: 1,
      mac: '00:11:22:33:44:55',
      name: 'Gigaset N610',
      rpn: 'N610-1234',
      cluster: 1,
      syncLevel: 0,
      since: '2026-12-13 00:00:00',
      until: '2026-12-13 01:00:00',
      conn: 42,
      hoIn: 3,
      hoOut: 2,
      callDrop: 1,
      syncLoss: 0,
      busy: 0,
      dpcOff: 0,
    });
  });

  test('parses multiple slots (N870 multicell shape)', () => {
    const idx2 = '102.119.136.153.170.187'; // 66:77:88:99:AA:BB
    const entries = [
      ...rowEntries(1, RAW_IDX),
      ...rowEntries(37, idx2, '66:77:88:99:AA:BB'),
    ];
    const rows = parseStatisticsWalk(entries);
    expect(rows).toHaveLength(2);
    expect(rows.map((r) => r.slot)).toEqual([1, 37]);
    expect(rows[1].mac).toBe('66:77:88:99:AA:BB');
  });

  test('returns empty for an empty walk', () => {
    expect(parseStatisticsWalk([])).toEqual([]);
  });

  test('decodes every MAC index encoding', () => {
    expect(parseStatisticsWalk(singleRowEntries(RAW_IDX))[0].mac).toBe('00:11:22:33:44:55');
    expect(parseStatisticsWalk(singleRowEntries(LEN_IDX))[0].mac).toBe('00:11:22:33:44:55');
    expect(parseStatisticsWalk(singleRowEntries(HEX_IDX))[0].mac).toBe('00:11:22:33:44:55');
  });

  test('recognises Gigaset sysObjectID prefixes', () => {
    expect(isGigasetObjectId('1.3.6.1.4.1.32775.1.1')).toBe(true);
    expect(isGigasetObjectId('.1.3.6.1.4.1.32775.2.1')).toBe(true);
    expect(isGigasetObjectId('1.3.6.1.4.1.9.1.2345')).toBe(false);
    expect(isGigasetObjectId('1.3.6.1.2.1.1.1.0')).toBe(false);
    expect(isGigasetObjectId(null)).toBe(false);
  });

  test('ignores unknown columns and slots', () => {
    const entries: Entry[] = [
      ...singleRowEntries(),
      { oid: `${ROOT}.1.1.15.${RAW_IDX}`, value: 99 },  // column beyond the 2017 MIB
      { oid: `${ROOT}.99.1.8.${RAW_IDX}`, value: 7 },   // slot outside the MIB range (1-61)
      { oid: '1.3.6.1.2.1.1.1.0', value: 'sysDescr' },  // outside the enterprise tree
    ];
    const rows = parseStatisticsWalk(entries);
    expect(rows).toHaveLength(1);
    expect(rows[0].slot).toBe(1);
  });

  test('tolerates missing columns', () => {
    // missing numeric counter (bsBusy) defaults to 0
    const busyCol = `${ROOT}.1.1.13.${RAW_IDX}`;
    const rows = parseStatisticsWalk(singleRowEntries().filter((e) => e.oid !== busyCol));
    expect(rows).toHaveLength(1);
    expect(rows[0].busy).toBe(0);

    // missing identity string (bsName) becomes null
    const nameCol = `${ROOT}.1.1.5.${RAW_IDX}`;
    const rows2 = parseStatisticsWalk(singleRowEntries().filter((e) => e.oid !== nameCol));
    expect(rows2).toHaveLength(1);
    expect(rows2[0].name).toBeNull();
  });
});

describe('decodeMacIndex', () => {
  test('decodes raw, length-prefixed and ASCII-hex index suffixes', () => {
    expect(decodeMacIndex(RAW_IDX)).toBe('00:11:22:33:44:55');
    expect(decodeMacIndex(LEN_IDX)).toBe('00:11:22:33:44:55');
    expect(decodeMacIndex(HEX_IDX)).toBe('00:11:22:33:44:55');
  });

  test('returns null for undecodable index suffixes', () => {
    expect(decodeMacIndex('1.2.3')).toBeNull();
    expect(decodeMacIndex('7.1.2')).toBeNull(); // length prefix 7, only 2 value arcs
  });
});