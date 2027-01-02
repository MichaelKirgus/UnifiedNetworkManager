/**
 * Health-check catalog (device-health-catalog wave 4, generic-snmp) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Greenfield catalog (wave-4 task 3): generic-snmp had NO catalog before —
 * the five conditions below mirror the sites where /monitoring already
 * degraded `health`, so emitted checks ride alongside byte-identical verdicts.
 *
 * The counter-walk cache fallback (a failed fast-path counter walk silently
 * served from the cached table) is deliberately NOT a check: it is invisible
 * on an ok verdict. Parked as a follow-up candidate, not a wave-4 check.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** No device management address is configured — the plugin cannot build an SNMP target, so no polling can happen. */
export const GENERIC_SNMP_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'generic-snmp-address-configured',
  label: 'SNMP host configured',
  description:
    'No device management address is configured — the plugin cannot build an SNMP target, so no polling can happen.',
  defaultSeverity: 'critical',
};

/** SNMP credentials are missing or rejected (v1/v2c community or v3 USM validation failed) — polling cannot authenticate. */
export const GENERIC_SNMP_CREDENTIALS: HealthCheckDescriptor = {
  id: 'generic-snmp-credentials',
  label: 'SNMP credentials',
  description:
    'SNMP credentials are missing or rejected (v1/v2c community or v3 USM validation failed) — polling cannot authenticate against the device.',
  defaultSeverity: 'critical',
};

/** The full SNMP walk failed — the device is unreachable, timed out, or rejected the protocol; no snapshot could be collected. */
export const GENERIC_SNMP_WALK: HealthCheckDescriptor = {
  id: 'generic-snmp-walk',
  label: 'SNMP walk',
  description:
    'The full SNMP walk failed — the device is unreachable, timed out, or rejected the protocol; no snapshot could be collected.',
  defaultSeverity: 'critical',
};

/** The walk produced only partial data (no system group, no interfaces, or a subtree walk error) — emitted metrics are incomplete. */
export const GENERIC_SNMP_DATA_QUALITY: HealthCheckDescriptor = {
  id: 'generic-snmp-data-quality',
  label: 'SNMP data quality',
  description:
    'The walk produced only partial data (no system group, no interfaces, or a subtree walk error) — emitted metrics are incomplete.',
  defaultSeverity: 'warning',
};

/** The monitoring poll threw before any verdict could be produced — collection failed generically (unexpected device response, internal error, …). */
export const GENERIC_SNMP_COLLECTION: HealthCheckDescriptor = {
  id: 'generic-snmp-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll threw before any verdict could be produced — collection failed generically (unexpected device response, internal error, …).',
  defaultSeverity: 'critical',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-4 plan. Order is part of the contract. */
export const GENERIC_SNMP_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  GENERIC_SNMP_ADDRESS_CONFIGURED,
  GENERIC_SNMP_CREDENTIALS,
  GENERIC_SNMP_WALK,
  GENERIC_SNMP_DATA_QUALITY,
  GENERIC_SNMP_COLLECTION,
];