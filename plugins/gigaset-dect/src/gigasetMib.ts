import type { SnmpValue } from '@unm/snmp-client';

/** Gigaset Communications enterprise identifier (ein2MIB). */
export const GIGASET_ENTERPRISE_OID = '1.3.6.1.4.1.32775';

/** Root of the per-base-station statistics tables (bsStatistics). */
export const BS_STATISTICS_ROOT = '1.3.6.1.4.1.32775.1.1';

/** One parsed DECT base-station statistics row (ein2MIB bsStatistics-NN entry). */
export interface DectBsRow {
  /** Statistics-table slot (1-61); one BS per slot on singlecell, one per BS on multicell. */
  slot: number;
  /** Base-station MAC, decoded from the table index (authoritative). */
  mac: string;
  name: string | null;
  rpn: string | null;
  cluster: number | null;
  syncLevel: number | null;
  /** Statistics window start (bsFrom, OCTET STRING on the wire). */
  since: string | null;
  /** Statistics window stop (bsTo, OCTET STRING on the wire). */
  until: string | null;
  /** bsConn — DECT MAC layer connection setup counter (calls). */
  conn: number;
  /** bsHoIn — handover setup counter. */
  hoIn: number;
  /** bsHoOut — handover release counter. */
  hoOut: number;
  /** bsCallDrop — active call drops counter. */
  callDrop: number;
  /** bsAsync — lost DECT over-air sync counter. */
  syncLoss: number;
  /** bsBusy — busy state (max connections hit) counter. */
  busy: number;
  /** bsDpcOff — lost TCP/IP (LAN) connection counter. */
  dpcOff: number;
}

/** Instance OID: <bsStatistics root>.<slot>.1.<column>.<index…> */
const STAT_ROW_RE = /^1\.3\.6\.1\.4\.1\.32775\.1\.1\.(\d+)\.1\.(\d+)\.(.+)$/;

/** MIB-defined slot range (bsStatistics-01 … bsStatistics-61). */
const MIN_SLOT = 1;
const MAX_SLOT = 61;

/** OCTET STRING columns → row fields (2-5; column 1 is the bsMAC index). */
const STRING_COLUMNS: Record<number, 'since' | 'until' | 'rpn' | 'name'> = {
  2: 'since',
  3: 'until',
  4: 'rpn',
  5: 'name',
};

/** INTEGER columns → row fields (6-14). */
const NUMERIC_COLUMNS: Record<
  number,
  'cluster' | 'syncLevel' | 'conn' | 'hoIn' | 'hoOut' | 'callDrop' | 'syncLoss' | 'busy' | 'dpcOff'
> = {
  6: 'cluster',
  7: 'syncLevel',
  8: 'conn',
  9: 'hoIn',
  10: 'hoOut',
  11: 'callDrop',
  12: 'syncLoss',
  13: 'busy',
  14: 'dpcOff',
};

/**
 * Parse a walked bsStatistics subtree into per-BS rows.
 *
 * Lenient by design: unknown columns, out-of-range slots, non-Gigaset OIDs and
 * undecodable MAC indexes are skipped — firmware may serve OIDs beyond the
 * 2017 MIB. Missing numeric counters default to 0; missing identity strings to null.
 */
export function parseStatisticsWalk(
  entries: Iterable<{ oid: string; value: SnmpValue }>,
): DectBsRow[] {
  const byKey = new Map<string, DectBsRow>();
  for (const entry of entries) {
    const match = STAT_ROW_RE.exec(entry.oid.startsWith('.') ? entry.oid.slice(1) : entry.oid);
    if (!match) continue;
    const slot = Number(match[1]);
    const column = Number(match[2]);
    const index = match[3];
    if (slot < MIN_SLOT || slot > MAX_SLOT) continue;
    if (column < 1 || column > 14) continue;
    const mac = decodeMacIndex(index);
    if (!mac) continue; // cannot key a base station we cannot identify

    const key = `${slot}|${index}`;
    let row = byKey.get(key);
    if (!row) {
      row = {
        slot,
        mac,
        name: null,
        rpn: null,
        cluster: null,
        syncLevel: null,
        since: null,
        until: null,
        conn: 0,
        hoIn: 0,
        hoOut: 0,
        callDrop: 0,
        syncLoss: 0,
        busy: 0,
        dpcOff: 0,
      };
      byKey.set(key, row);
    }

    const stringField = STRING_COLUMNS[column];
    if (stringField) {
      row[stringField] = valueToString(entry.value);
      continue;
    }
    const numericField = NUMERIC_COLUMNS[column];
    if (numericField) {
      const n = valueToNumber(entry.value);
      if (n !== null) row[numericField] = n;
    }
    // column 1 (bsMAC): the decoded index is authoritative — value ignored.
  }
  return [...byKey.values()];
}

/**
 * Decode a bsMAC table-index suffix (the OID arcs after the column prefix)
 * into `AA:BB:CC:DD:EE:FF`.
 *
 * The ein2MIB declares bsMAC as OCTET STRING SIZE(0|12), so the on-wire index
 * encoding is device-dependent. Tried in order: length-prefixed arcs, raw
 * octet arcs (6 bytes), 12-char ASCII hex. Returns null when undecodable.
 */
export function decodeMacIndex(index: string): string | null {
  const arcs = index.split('.').map(Number);
  if (arcs.length === 0 || arcs.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }

  // 1) Length-prefixed: first arc equals the number of remaining arcs.
  if (arcs.length >= 2 && arcs[0] === arcs.length - 1) {
    const mac = macFromBytes(arcs.slice(1));
    if (mac) return mac;
  }

  // 2) Raw octet arcs (a plain 6-byte MAC).
  const raw = macFromBytes(arcs);
  if (raw) return raw;

  // 3) 12-character ASCII hex representation ("001122334455" as char codes).
  if (
    arcs.length === 12 &&
    arcs.every((n) => (n >= 48 && n <= 57) || (n >= 65 && n <= 70) || (n >= 97 && n <= 102))
  ) {
    const hex = arcs.map((n) => String.fromCharCode(n)).join('');
    return macFromHex(hex);
  }

  return null;
}

/** True when `objectId` sits under the Gigaset enterprise tree (dotted, ± leading dot). */
export function isGigasetObjectId(objectId: string | null): boolean {
  if (!objectId) return false;
  const oid = objectId.startsWith('.') ? objectId.slice(1) : objectId;
  return oid === GIGASET_ENTERPRISE_OID || oid.startsWith(`${GIGASET_ENTERPRISE_OID}.`);
}

function macFromBytes(bytes: number[]): string | null {
  if (bytes.length !== 6) return null;
  return bytes.map((b) => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
}

function macFromHex(hex: string): string | null {
  if (!/^[0-9a-fA-F]{12}$/.test(hex)) return null;
  const bytes: number[] = [];
  for (let i = 0; i < 12; i += 2) bytes.push(parseInt(hex.slice(i, i + 2), 16));
  return macFromBytes(bytes);
}

function valueToString(value: SnmpValue): string | null {
  if (typeof value === 'string') return value;
  if (Buffer.isBuffer(value)) return value.toString('utf8');
  if (typeof value === 'number' || typeof value === 'bigint' || typeof value === 'boolean') {
    return String(value);
  }
  return null;
}

function valueToNumber(value: SnmpValue): number | null {
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'bigint') return Number(value);
  if (typeof value === 'string') {
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}