/**
 * Health-check catalog (device-health-catalog wave 4, opnsense) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * `frr-session` is deliberately ONE check for the whole FRR/OSPF/BGP condition
 * set: deriveFrrConditions yields per-neighbor/per-peer lines with no stable
 * literal to bind per-condition checks to, so the condition set itself is the
 * stable unit and the check reports the worst active condition. Muting a single
 * noisy neighbor, if ever needed, goes through the pattern dimension, not a
 * catalog id.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** The monitoring poll collected nothing from the appliance — it is unreachable at the transport level, or the request was rejected. */
export const OPNSENSE_API_REACHABILITY: HealthCheckDescriptor = {
  id: 'api-reachability',
  label: 'OPNsense API reachability',
  description:
    'The monitoring poll collected nothing from the appliance — it is unreachable at the transport level, or the request was rejected.',
  defaultSeverity: 'critical',
};

/** FRR/OSPF/BGP state: dead daemon, neighbor not Full, zero routes learned, or BGP peers down — reported worst-of over the active conditions. */
export const OPNSENSE_FRR_SESSION: HealthCheckDescriptor = {
  id: 'frr-session',
  label: 'FRR routing session',
  description:
    'FRR/OSPF/BGP state: dead daemon, neighbor not Full, zero routes learned, or BGP peers down — reported worst-of over the active conditions.',
  defaultSeverity: 'warning',
};

/** The appliance's own self-status (metadata.system.status) is not ok — 2=ok, 1=warning, 0/other=critical. */
export const OPNSENSE_APPLIANCE_STATUS: HealthCheckDescriptor = {
  id: 'appliance-status',
  label: 'Appliance self-status',
  description:
    'The appliance reports a non-ok self-status via metadata.system.status (2=ok, 1=warning, 0/other=critical) — check the appliance dashboard for the underlying condition.',
  defaultSeverity: 'critical',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-4 plan. Order is part of the contract. */
export const OPNSENSE_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  OPNSENSE_API_REACHABILITY,
  OPNSENSE_FRR_SESSION,
  OPNSENSE_APPLIANCE_STATUS,
];