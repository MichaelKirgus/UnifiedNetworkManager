import { snmpWalk } from '@unm/snmp-client';
import type { SnmpCredentials, SnmpValue } from '@unm/snmp-client';
import { BS_STATISTICS_ROOT, parseStatisticsWalk } from './gigasetMib';
import type { DectBsRow } from './gigasetMib';

/** Transport options for the Gigaset walks (subset of snmp-client's TransportOptions). */
export interface GigasetWalkOptions {
  port: number;
  timeoutMs: number;
  retries: number;
}

/** SNMPv2-MIB system-group facts (best-effort — fields null when the device skips them). */
export interface SystemFacts {
  description: string | null;
  name: string | null;
  objectId: string | null;
  uptimeSeconds: number | null;
}

/** SNMPv2-MIB system group. */
const SYSTEM_OID = '1.3.6.1.2.1.1';

function toStringValue(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (Buffer.isBuffer(value)) return value.toString('utf8');
  if (typeof value === 'number' || typeof value === 'bigint' || typeof value === 'boolean') {
    return String(value);
  }
  return null;
}

function toNumberValue(value: unknown): number | null {
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'bigint') return Number(value);
  return null;
}

/**
 * Walk the ein2MIB base-station statistics tables (bsStatistics-01..61) and
 * parse them into per-BS rows. Throws on transport errors — the monitoring
 * wiring maps those to health verdicts.
 */
export async function walkDectStatistics(
  host: string,
  creds: SnmpCredentials,
  opts: GigasetWalkOptions,
): Promise<DectBsRow[]> {
  const walked = await snmpWalk(host, creds, [BS_STATISTICS_ROOT], opts);
  const entries: Array<{ oid: string; value: SnmpValue }> = [];
  for (const [oid, value] of walked) {
    entries.push({ oid: oid.startsWith('.') ? oid.slice(1) : oid, value });
  }
  return parseStatisticsWalk(entries);
}

/**
 * Walk the SNMPv2-MIB system group. Throws on transport errors; the wiring
 * treats a failed system walk as "all fields null" and keeps going (the DECT
 * statistics walk is the authoritative one).
 */
export async function walkSystem(
  host: string,
  creds: SnmpCredentials,
  opts: GigasetWalkOptions,
): Promise<SystemFacts> {
  const walked = await snmpWalk(host, creds, [SYSTEM_OID], opts);
  const scalars = new Map<string, unknown>();
  for (const [rawOid, value] of walked) {
    let oid = rawOid.startsWith('.') ? rawOid.slice(1) : rawOid;
    if (oid.startsWith(`${SYSTEM_OID}.`)) oid = oid.slice(SYSTEM_OID.length + 1);
    scalars.set(oid, value); // e.g. "1.0" sysDescr, "2.0" sysObjectID, "3.0" sysUpTime, "5.0" sysName
  }
  const ticks = toNumberValue(scalars.get('3.0'));
  return {
    description: toStringValue(scalars.get('1.0')),
    objectId: toStringValue(scalars.get('2.0')),
    name: toStringValue(scalars.get('5.0')),
    uptimeSeconds: ticks !== null ? Math.floor(ticks / 100) : null, // timeticks = 1/100 s
  };
}