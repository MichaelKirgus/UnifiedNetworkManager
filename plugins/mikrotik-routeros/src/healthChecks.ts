/**
 * Health-check catalog (device-health-catalog wave 3, mikrotik-routeros) —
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
export const MIKROTIK_ROUTEROS_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'mikrotik-routeros-address-configured',
  label: 'Address configured',
  description:
    'The device has no management address configured — monitoring cannot reach the router until one is set (device settings → management address).',
  defaultSeverity: 'critical',
};

/** The assigned username/password secret is missing or unusable — no poll can be attempted. */
export const MIKROTIK_ROUTEROS_CREDENTIALS: HealthCheckDescriptor = {
  id: 'mikrotik-routeros-credentials',
  label: 'Credentials',
  description:
    'The device assignment carries no usable REST credentials (a username is required; the password may be empty) — monitoring cannot authenticate until they are set.',
  defaultSeverity: 'critical',
};

/** The router rejected the credentials (HTTP 401 on the REST API). */
export const MIKROTIK_ROUTEROS_AUTHENTICATION: HealthCheckDescriptor = {
  id: 'mikrotik-routeros-authentication',
  label: 'Authentication',
  description:
    'The router rejected the assigned username/password (REST API authentication failed) — check the secret bound to the device assignment.',
  defaultSeverity: 'critical',
};

/** The endpoint answered but is not a recognized RouterOS device — likely a wrong device-type assignment. */
export const MIKROTIK_ROUTEROS_DEVICE_IDENTIFICATION: HealthCheckDescriptor = {
  id: 'mikrotik-routeros-device-identification',
  label: 'Device identification',
  description:
    'The endpoint did not identify as a recognized RouterOS device — the plugin may be assigned to the wrong device type, or the REST API is unavailable. Reported as unknown, not critical: a wrong assignment must not escalate as an outage.',
  defaultSeverity: 'warning',
};

/** The monitoring poll itself threw (unexpected client/parse/transport failure) — collection failed. */
export const MIKROTIK_ROUTEROS_COLLECTION: HealthCheckDescriptor = {
  id: 'mikrotik-routeros-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting data from the router — no fresh metrics were gathered on this cycle.',
  defaultSeverity: 'critical',
};

/** A degraded poll — stale snapshot, or a router that reports no interfaces and no identity. */
export const MIKROTIK_ROUTEROS_DATA: HealthCheckDescriptor = {
  id: 'mikrotik-routeros-data',
  label: 'Data',
  description:
    'The poll completed but degraded — the snapshot is stale, or the router reported no interfaces and no identity, so part of the metric set is missing or outdated on this cycle.',
  defaultSeverity: 'warning',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-3 plan. Order is part of the contract. */
export const MIKROTIK_ROUTEROS_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  MIKROTIK_ROUTEROS_ADDRESS_CONFIGURED,
  MIKROTIK_ROUTEROS_CREDENTIALS,
  MIKROTIK_ROUTEROS_AUTHENTICATION,
  MIKROTIK_ROUTEROS_DEVICE_IDENTIFICATION,
  MIKROTIK_ROUTEROS_COLLECTION,
  MIKROTIK_ROUTEROS_DATA,
];