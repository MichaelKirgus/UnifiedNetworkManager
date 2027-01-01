/**
 * Health-check catalog (device-health-catalog wave 2, lancom-lcos) — declared in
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
export const LANCOM_LCOS_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'lancom-lcos-address-configured',
  label: 'Management address configured',
  description:
    'The device has no management address configured — monitoring cannot reach the router until one is set (device settings → management address).',
  defaultSeverity: 'critical',
};

/** The bound SNMP secret is missing or malformed — the LCOS walk cannot authenticate. */
export const LANCOM_LCOS_SNMP_CREDENTIALS: HealthCheckDescriptor = {
  id: 'lancom-lcos-snmp-credentials',
  label: 'SNMP credentials',
  description:
    'The SNMP credentials bound to this device are missing or invalid — re-bind a valid SNMP secret (v1/v2c community or v3 USM) to the assignment.',
  defaultSeverity: 'critical',
};

/** No usable LCOS MIB tree came back — the plugin may be assigned to the wrong device type. */
export const LANCOM_LCOS_MIB_DATA: HealthCheckDescriptor = {
  id: 'lancom-lcos-mib-data',
  label: 'LCOS MIB data',
  description:
    'The device did not return a usable LCOS MIB tree — it may not be a LANCOM LCOS router, or its SNMP configuration does not expose the MIB. Verdict stays unknown, not critical: a wrong device assignment must not escalate as an outage.',
  defaultSeverity: 'warning',
};

/** The monitoring poll itself threw (unexpected walk/parse failure) — no fresh data this cycle. */
export const LANCOM_LCOS_COLLECTION: HealthCheckDescriptor = {
  id: 'lancom-lcos-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting data from the device — no fresh metrics were gathered on this cycle.',
  defaultSeverity: 'critical',
};

/** System identity scalars (name/swVersion) came back empty — the walk reached the device but the system subtree is unreadable. */
export const LANCOM_LCOS_SYSTEM_SCALARS: HealthCheckDescriptor = {
  id: 'lancom-lcos-system-scalars',
  label: 'System scalars',
  description:
    'The system identity scalars (name, firmware version) are unavailable — the SNMP walk reached the device but the system subtree returned nothing usable.',
  defaultSeverity: 'warning',
};

/** Neither LAN ports nor WAN interfaces were reported — the device exposes no port/interface data through the MIB. */
export const LANCOM_LCOS_RADIO_PORT_DATA: HealthCheckDescriptor = {
  id: 'lancom-lcos-radio-port-data',
  label: 'Radio and port data',
  description:
    'The device reported neither LAN ports nor WAN interfaces (and no radio data) — port/WLAN monitoring has no data to show. Check that the LCOS MIB subtrees are readable with the bound SNMP credentials.',
  defaultSeverity: 'warning',
};

/** The inventory walk reported a partial failure — some subtrees are empty, the snapshot is degraded. */
export const LANCOM_LCOS_INVENTORY: HealthCheckDescriptor = {
  id: 'lancom-lcos-inventory',
  label: 'Inventory fetch',
  description:
    'The inventory walk failed partially — the snapshot is usable but some subtrees (networks, VPN, temperature, routes) came back empty or errored.',
  defaultSeverity: 'warning',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-2 plan. Order is part of the contract. */
export const LANCOM_LCOS_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  LANCOM_LCOS_ADDRESS_CONFIGURED,
  LANCOM_LCOS_SNMP_CREDENTIALS,
  LANCOM_LCOS_MIB_DATA,
  LANCOM_LCOS_COLLECTION,
  LANCOM_LCOS_SYSTEM_SCALARS,
  LANCOM_LCOS_RADIO_PORT_DATA,
  LANCOM_LCOS_INVENTORY,
];