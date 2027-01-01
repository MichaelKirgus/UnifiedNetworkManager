/**
 * Health-check catalog (device-health-catalog §7, icmp pilot) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load.
 */
import type { Health, HealthCheckDescriptor, HealthCheckResult, HealthReason } from '@unm/plugin-sdk';
import type { PingResult } from './ping';

export const ICMP_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  {
    id: 'icmp-replies',
    label: 'ICMP echo replies',
    description:
      'Partial packet loss at or above the configured warning threshold — the host answers, but the path is degrading.',
    defaultSeverity: 'warning',
  },
  {
    id: 'icmp-unreachable',
    label: 'ICMP reachability',
    description:
      'No ICMP echo replies at all (100% packet loss), or the ping run itself failed — the host is down or the path is broken.',
    defaultSeverity: 'critical',
  },
];

/** Aggregate health + catalog checks + tooltip reasons for one ping result. */
export interface DerivedChecks {
  health: Health;
  checks: HealthCheckResult[];
  reasons: HealthReason[];
}

/**
 * PURE mapping from a ping result to the aggregate health verdict, the fired
 * catalog checks, and the human-readable tooltip reasons (the latter two carry
 * the checkId so the UI can link a reason to its check). Strictly additive:
 * the health/reason verdicts are byte-identical to the pre-catalog
 * healthFromPing() this replaces — a check fires only when the verdict already
 * moved off ok, so sub-threshold partial loss stays background noise (0.2.0
 * churn fix) and emits nothing.
 */
export function deriveChecks(ping: PingResult, warnThresholdPct: number): DerivedChecks {
  if (ping.error) {
    // The ping binary itself failed (spawn error, timeout kill, unparseable
    // output): no measurement exists, so the device is treated as unreachable.
    const message = `Ping failed — ${String(ping.error).slice(0, 160)}`;
    return {
      health: 'critical',
      checks: [{ id: 'icmp-unreachable', status: 'critical', message }],
      reasons: [{ severity: 'critical', message, checkId: 'icmp-unreachable' }],
    };
  }
  if (!ping.reachable) {
    const message = 'No ICMP replies (100% packet loss)';
    return {
      health: 'critical',
      checks: [{ id: 'icmp-unreachable', status: 'critical', message }],
      reasons: [{ severity: 'critical', message, checkId: 'icmp-unreachable' }],
    };
  }
  if (ping.lossPercent >= warnThresholdPct) {
    const message = `High packet loss — ${ping.lossPercent}% of echo requests lost`;
    return {
      health: 'warning',
      checks: [{ id: 'icmp-replies', status: 'warning', message }],
      reasons: [{ severity: 'warning', message, checkId: 'icmp-replies' }],
    };
  }
  return { health: 'ok', checks: [], reasons: [] };
}
