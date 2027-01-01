/**
 * Health-check catalog (device-health-catalog wave 3, fbox) — declared in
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
export const FBOX_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'fbox-address-configured',
  label: 'Address configured',
  description:
    'The device has no management address configured — monitoring cannot reach it until one is set (device settings → management address).',
  defaultSeverity: 'critical',
};

/** The username/password secret is missing or unusable — the web-UI session login cannot even be attempted. */
export const FBOX_CREDENTIALS: HealthCheckDescriptor = {
  id: 'fbox-credentials',
  label: 'Credentials',
  description:
    'No usable username/password is bound to the device — bind a usernamePassword secret (password-only boxes may leave the username empty) before monitoring can log in.',
  defaultSeverity: 'critical',
};

/** The box rejected the login (bad credentials, locked account, or a session-handshake failure) — FBoxAuthError / FBoxTr064AuthError. */
export const FBOX_AUTHENTICATION: HealthCheckDescriptor = {
  id: 'fbox-authentication',
  label: 'Authentication',
  description:
    'The box refused the monitoring login — the bound credentials were rejected or the session handshake failed. Check the username/password on the device (and its web-UI login protections).',
  defaultSeverity: 'critical',
};

/** The box is reachable but does not identify itself as a supported F!Box (no system data, or an unsupported target) — emitted as 'unknown', mirroring LANCOM/SwOS semantics. */
export const FBOX_DEVICE_IDENTIFICATION: HealthCheckDescriptor = {
  id: 'fbox-device-identification',
  label: 'Device identification',
  description:
    'The box answered but reported no system data — or does not look like a supported router at all. Check the query-method and transport options, and that this plugin is assigned to the right device.',
  defaultSeverity: 'warning',
};

/** A degraded poll — individual data pages timed out or came back empty (e.g. no systeminfo64.json), so part of the metric set is missing. */
export const FBOX_DATA: HealthCheckDescriptor = {
  id: 'fbox-data',
  label: 'Data',
  description:
    'The poll completed but degraded: at least one data page timed out or was missing, so part of the metric set could not be gathered on this cycle.',
  defaultSeverity: 'warning',
};

/** The monitoring poll itself threw (unexpected client/parse/transport failure) — collection failed, no fresh metrics were gathered. */
export const FBOX_COLLECTION: HealthCheckDescriptor = {
  id: 'fbox-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting data from the device — no fresh metrics were gathered on this cycle.',
  defaultSeverity: 'critical',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-3 plan. Order is part of the contract. */
export const FBOX_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  FBOX_ADDRESS_CONFIGURED,
  FBOX_CREDENTIALS,
  FBOX_AUTHENTICATION,
  FBOX_DEVICE_IDENTIFICATION,
  FBOX_DATA,
  FBOX_COLLECTION,
];