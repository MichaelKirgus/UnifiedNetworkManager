import type { Health } from '@unm/plugin-sdk';
import type { BsDeltas } from './counters';
import type { DectBsRow } from './gigasetMib';

export interface HealthVerdict {
  health: Health;
  healthReasons: string[];
}

/** Counters that degrade the verdict, with their human labels (checked in this order). */
const WARNING_COUNTERS: Array<[keyof BsDeltas['deltas'], string]> = [
  ['dpcOff', 'LAN/TCP-IP drops'],
  ['syncLoss', 'DECT sync lost'],
  ['callDrop', 'calls dropped'],
];

/**
 * Health verdict for one poll of a Gigaset DECT base station.
 *
 * - No statistics rows → critical (SNMP answered, but the device reports no
 *   base stations — typically the SNMP manager configuration is wrong).
 * - Any non-reset BS with dpcOff/syncLoss/callDrop deltas → one warning entry
 *   per affected BS listing all its non-zero counters.
 * - Otherwise ok. Traffic counters (conn/hoIn/hoOut/busy) are metrics only.
 */
export function evaluateDect(rows: DectBsRow[], deltas: Map<string, BsDeltas>): HealthVerdict {
  if (rows.length === 0) {
    return {
      health: 'critical',
      healthReasons: [
        "no base-station statistics reported — check the device's SNMP manager configuration",
      ],
    };
  }

  const healthReasons: string[] = [];
  for (const [mac, d] of deltas) {
    if (d.reset) continue; // window rollover / counter wrap — no verdict this cycle
    const parts: string[] = [];
    for (const [field, label] of WARNING_COUNTERS) {
      const n = d.deltas[field] ?? 0;
      if (n > 0) parts.push(`${label}: ${n}`);
    }
    if (parts.length > 0) healthReasons.push(`${mac}: ${parts.join(', ')}`);
  }

  return healthReasons.length > 0
    ? { health: 'warning', healthReasons }
    : { health: 'ok', healthReasons };
}

/**
 * Map a transport/collection error to a critical verdict.
 * Authentication problems and unreachable devices get distinct wording;
 * everything else carries the raw message.
 */
export function snmpFailureVerdict(err: unknown): HealthVerdict {
  const message = err instanceof Error ? err.message : String(err);
  const code = (err as { code?: unknown })?.code;
  const hay = `${message} ${typeof code === 'string' ? code : ''}`;

  if (/auth|security|authentication/i.test(hay)) {
    return { health: 'critical', healthReasons: ['SNMP authentication failed'] };
  }
  if (/timeout|ECONNREFUSED|ENETUNREACH|EHOSTUNREACH|no response|noAnswer/i.test(hay)) {
    return { health: 'critical', healthReasons: ['base station unreachable'] };
  }
  return { health: 'critical', healthReasons: [`SNMP collection failed: ${message}`] };
}