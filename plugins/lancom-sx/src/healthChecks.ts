/**
 * Health-check catalog (device-health-catalog wave 3, lancom-sx) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** No management address bound to the device — the plugin cannot even attempt a poll. */
export const LANCOM_SX_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'lancom-sx-address-configured',
  label: 'Address configured',
  description:
    'The device has no management address configured — monitoring cannot reach the switch until one is set (device settings → management address).',
  defaultSeverity: 'critical',
};

/** The bound SNMP secret is missing or malformed — the LCOS-SX walk cannot authenticate. */
export const LANCOM_SX_SNMP_CREDENTIALS: HealthCheckDescriptor = {
  id: 'lancom-sx-snmp-credentials',
  label: 'SNMP credentials',
  description:
    'The SNMP credentials bound to this device are missing or invalid — re-bind a valid SNMP secret (v1/v2c community or v3 USM) to the assignment.',
  defaultSeverity: 'critical',
};

/** The monitoring poll itself threw (unexpected walk/parse failure) — no fresh data this cycle. */
export const LANCOM_SX_COLLECTION: HealthCheckDescriptor = {
  id: 'lancom-sx-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting data from the device — no fresh metrics were gathered on this cycle.',
  defaultSeverity: 'critical',
};

/** No usable LCOS-SX MIB tree came back — the plugin may be assigned to the wrong device type. */
export const LANCOM_SX_DEVICE_IDENTIFICATION: HealthCheckDescriptor = {
  id: 'lancom-sx-device-identification',
  label: 'Device identification',
  description:
    'The device did not return a usable LCOS-SX MIB tree — it may not be a LANCOM SX-series switch, or its SNMP configuration does not expose the MIB. Verdict stays unknown, not critical: a wrong device assignment must not escalate as an outage.',
  defaultSeverity: 'warning',
};

/** System identity scalars (name/firmwareVersion) came back empty — the walk reached the device but the system subtree is unreadable. */
export const LANCOM_SX_SYSTEM_SCALARS: HealthCheckDescriptor = {
  id: 'lancom-sx-system-scalars',
  label: 'System scalars',
  description:
    'The system identity scalars (name, firmware version) are unavailable — the SNMP walk reached the device but the system subtree returned nothing usable.',
  defaultSeverity: 'warning',
};

/** No switch ports were reported — the device exposes no port data through the MIB. */
export const LANCOM_SX_PORT_DATA: HealthCheckDescriptor = {
  id: 'lancom-sx-port-data',
  label: 'Port data',
  description:
    'The device reported no ports — port monitoring has no data to show. Check that the LCOS-SX MIB port subtrees are readable with the bound SNMP credentials.',
  defaultSeverity: 'warning',
};

/** The inventory walk reported a partial failure — some subtrees are empty, the snapshot is degraded. */
export const LANCOM_SX_INVENTORY: HealthCheckDescriptor = {
  id: 'lancom-sx-inventory',
  label: 'Inventory',
  description:
    'The inventory walk failed partially — the snapshot is usable but some subtrees (ports, VLANs, PoE, LAG, neighbors) came back empty or errored.',
  defaultSeverity: 'warning',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-3 plan. Order is part of the contract. */
export const LANCOM_SX_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  LANCOM_SX_ADDRESS_CONFIGURED,
  LANCOM_SX_SNMP_CREDENTIALS,
  LANCOM_SX_COLLECTION,
  LANCOM_SX_DEVICE_IDENTIFICATION,
  LANCOM_SX_SYSTEM_SCALARS,
  LANCOM_SX_PORT_DATA,
  LANCOM_SX_INVENTORY,
];