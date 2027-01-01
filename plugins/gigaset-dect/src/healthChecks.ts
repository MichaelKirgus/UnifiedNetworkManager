/**
 * Health-check catalog (device-health-catalog wave 3, gigaset-dect) — declared
 * in /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** No management address bound to the device — the plugin cannot even attempt a poll. */
export const GIGASET_DECT_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'gigaset-dect-address-configured',
  label: 'Address configured',
  description:
    'The device has no management address configured — monitoring cannot reach the base station until one is set (device settings → management address).',
  defaultSeverity: 'critical',
};

/** The bound SNMP secret is missing or malformed — the DECT walk cannot authenticate. */
export const GIGASET_DECT_SNMP_CREDENTIALS: HealthCheckDescriptor = {
  id: 'gigaset-dect-snmp-credentials',
  label: 'SNMP credentials',
  description:
    'The SNMP credentials bound to this device are missing or invalid — re-bind a valid SNMP secret (the Nx70 speaks SNMPv3 authPriv: username + auth/priv passwords) to the assignment.',
  defaultSeverity: 'critical',
};

/** The agent answered but sits outside the Gigaset enterprise tree — wrong device family for this plugin. */
export const GIGASET_DECT_DEVICE_IDENTIFICATION: HealthCheckDescriptor = {
  id: 'gigaset-dect-device-identification',
  label: 'Device identification',
  description:
    'The device answered but is not a Gigaset DECT system (sysObjectID outside the Gigaset enterprise tree) — this plugin is assigned to the wrong device family. Re-assign it to a Gigaset Nx70.',
  defaultSeverity: 'critical',
};

/** The monitoring poll itself threw (transport/walk failure) — no fresh data this cycle. */
export const GIGASET_DECT_COLLECTION: HealthCheckDescriptor = {
  id: 'gigaset-dect-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting data from the device — no fresh metrics were gathered on this cycle.',
  defaultSeverity: 'critical',
};

/** SNMP answered but no bsStatistics rows came back — typically a wrong SNMP manager configuration on the device. */
export const GIGASET_DECT_BASE_STATIONS: HealthCheckDescriptor = {
  id: 'gigaset-dect-base-stations',
  label: 'Base station statistics',
  description:
    'The device reported no base-station statistics — check the device\'s SNMP manager configuration (the ein2MIB bsStatistics table must be readable with the bound credentials).',
  defaultSeverity: 'critical',
};

/** A base station reported dpcOff/syncLoss/callDrop deltas this cycle — degraded DECT operation. */
export const GIGASET_DECT_COUNTERS: HealthCheckDescriptor = {
  id: 'gigaset-dect-counters',
  label: 'DECT counters',
  description:
    'A base station reported warning counters this cycle (LAN/TCP-IP drops, DECT sync lost, or calls dropped) — check the DECT link quality and the wired uplink.',
  defaultSeverity: 'warning',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-3 plan. Order is part of the contract. */
export const GIGASET_DECT_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  GIGASET_DECT_ADDRESS_CONFIGURED,
  GIGASET_DECT_SNMP_CREDENTIALS,
  GIGASET_DECT_DEVICE_IDENTIFICATION,
  GIGASET_DECT_COLLECTION,
  GIGASET_DECT_BASE_STATIONS,
  GIGASET_DECT_COUNTERS,
];