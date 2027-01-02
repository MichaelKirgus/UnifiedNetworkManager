/**
 * Health-check catalog (device-health-catalog wave 3, generic-ipmi) — declared
 * in /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it —
 * index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** No BMC management address bound to the device — the plugin cannot even attempt a poll. */
export const GENERIC_IPMI_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'generic-ipmi-address-configured',
  label: 'Address configured',
  description:
    'The device has no management address (BMC IP) configured — the plugin cannot reach the BMC until one is set (device settings → management address).',
  defaultSeverity: 'critical',
};

/** The RMCP+ RAKP handshake cannot authenticate without a complete username/password secret. */
export const GENERIC_IPMI_CREDENTIALS: HealthCheckDescriptor = {
  id: 'generic-ipmi-credentials',
  label: 'Credentials',
  description:
    'The BMC username/password secret is missing or incomplete — the RMCP+ RAKP handshake cannot authenticate. Bind a "Username & Password" secret to this device.',
  defaultSeverity: 'critical',
};

/**
 * One id, three firing sites (distinguished by message, never by id): the BMC
 * connect failed, the chassis-status read failed, or the monitoring poll
 * crashed before any metrics were gathered.
 */
export const GENERIC_IPMI_COLLECTION: HealthCheckDescriptor = {
  id: 'generic-ipmi-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll collected nothing from the BMC — a connect failure, a chassis-status read failure, or a crashed poll. No fresh metrics were gathered on this cycle.',
  defaultSeverity: 'critical',
};

/** A powered-off server is a state, not a fault — but it IS worth surfacing. */
export const GENERIC_IPMI_POWER_STATE: HealthCheckDescriptor = {
  id: 'generic-ipmi-power-state',
  label: 'Power state',
  description:
    'The server behind the BMC is powered off — a state, not a fault, but worth surfacing while it lasts.',
  defaultSeverity: 'warning',
};

/**
 * DYNAMIC check: one id, two statuses. Critical sensor violations fire it as
 * `critical`; warning-level violations fire it as `warning` — mutually
 * exclusive per poll. The defaultSeverity warning is the common case.
 */
export const GENERIC_IPMI_SENSORS: HealthCheckDescriptor = {
  id: 'generic-ipmi-sensors',
  label: 'Sensors',
  description:
    'One or more sensors report a threshold violation — critical violations escalate the device health; warning-level ones degrade it. Check cooling, power supplies, and sensor calibration.',
  defaultSeverity: 'warning',
};

/** Sub-read failures (FRU, SEL, LAN config, …) degrade to warning, never critical. */
export const GENERIC_IPMI_PARTIAL_DATA: HealthCheckDescriptor = {
  id: 'generic-ipmi-partial-data',
  label: 'Partial data',
  description:
    'One or more sub-reads (sensors, FRU, SEL, LAN config) failed while the core poll succeeded — the snapshot is usable but incomplete; sub-read failures never escalate to critical.',
  defaultSeverity: 'warning',
};

// Pinned catalog — exact ids, labels and default severities per the wave-3
// plan (task 6). Order is part of the contract.
export const GENERIC_IPMI_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  GENERIC_IPMI_ADDRESS_CONFIGURED,
  GENERIC_IPMI_CREDENTIALS,
  GENERIC_IPMI_COLLECTION,
  GENERIC_IPMI_POWER_STATE,
  GENERIC_IPMI_SENSORS,
  GENERIC_IPMI_PARTIAL_DATA,
];
