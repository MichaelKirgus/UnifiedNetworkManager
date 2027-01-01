/**
 * Health-check catalog (device-health-catalog wave 2, mikrotik-swos) —
 * declared in /discover and persisted by the API on the plugin row;
 * per-device override rules bind to these ids. The ids are a contract:
 * never rename without a migration note.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** No management address bound to the device — the plugin cannot even attempt a poll. */
export const MIKROTIK_SWOS_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'mikrotik-swos-address-configured',
  label: 'Management address configured',
  description:
    'The device has no management address configured — monitoring cannot reach the switch until one is set (device settings → management address).',
  defaultSeverity: 'critical',
};

/** The assigned username/password secret is missing or unusable — no poll can be attempted. */
export const MIKROTIK_SWOS_CREDENTIALS: HealthCheckDescriptor = {
  id: 'mikrotik-swos-credentials',
  label: 'API credentials',
  description:
    'The device assignment carries no usable SwOS API credentials (username required; the password may be empty) — monitoring cannot authenticate until they are set.',
  defaultSeverity: 'critical',
};

/** The switch rejected the credentials (HTTP 401 after the full Digest exchange). */
export const MIKROTIK_SWOS_AUTHENTICATION: HealthCheckDescriptor = {
  id: 'mikrotik-swos-authentication',
  label: 'SwOS authentication',
  description:
    'The switch rejected the assigned username/password (Digest authentication failed) — check the secret bound to the device assignment.',
  defaultSeverity: 'critical',
};

/** The endpoint answered but is not a recognized SwOS device — likely a wrong device-type assignment. */
export const MIKROTIK_SWOS_DEVICE_IDENTIFICATION: HealthCheckDescriptor = {
  id: 'mikrotik-swos-device-identification',
  label: 'Device identification',
  description:
    'The endpoint did not identify as a recognized SwOS/SwOS Lite device — the plugin may be assigned to the wrong device type, or the web API is unavailable. Reported as unknown, not critical: a wrong assignment must not escalate as an outage.',
  defaultSeverity: 'warning',
};

/** The monitoring poll itself threw (unexpected client/parse failure) — collection failed. */
export const MIKROTIK_SWOS_COLLECTION: HealthCheckDescriptor = {
  id: 'mikrotik-swos-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting data from the switch — no fresh metrics were gathered on this cycle.',
  defaultSeverity: 'critical',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-2 plan. Order is part of the contract. */
export const MIKROTIK_SWOS_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  MIKROTIK_SWOS_ADDRESS_CONFIGURED,
  MIKROTIK_SWOS_CREDENTIALS,
  MIKROTIK_SWOS_AUTHENTICATION,
  MIKROTIK_SWOS_DEVICE_IDENTIFICATION,
  MIKROTIK_SWOS_COLLECTION,
];
