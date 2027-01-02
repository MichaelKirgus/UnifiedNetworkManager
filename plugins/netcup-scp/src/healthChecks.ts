/**
 * Health-check catalog (device-health-catalog wave 3, netcup-scp) — declared in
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
export const NETCUP_SCP_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'netcup-scp-address-configured',
  label: 'Address configured',
  description:
    'The device has no management address configured — monitoring cannot reach the SCP API until one is set (device settings → management address; the baseUrl option is only the multi-instance fallback).',
  defaultSeverity: 'critical',
};

/** The bound SCP credential is missing or unusable — no API call can even be attempted. */
export const NETCUP_SCP_CREDENTIALS: HealthCheckDescriptor = {
  id: 'netcup-scp-credentials',
  label: 'Credentials',
  description:
    'No usable SCP credential is bound to the device — bind either an "API Key (without secret)" holding a static access token, or an "OAuth2 Refresh Token" secret (preferred: it auto-refreshes and only lapses after ~30 days of non-use).',
  defaultSeverity: 'critical',
};

/** The SCP REST API did not answer the unauthenticated liveness ping — the panel host is unreachable. */
export const NETCUP_SCP_REACHABLE: HealthCheckDescriptor = {
  id: 'netcup-scp-reachable',
  label: 'API reachable',
  description:
    'The SCP REST API did not answer the unauthenticated liveness ping — the panel host is unreachable from UNM (network path, DNS, or the SCP API itself is down).',
  defaultSeverity: 'critical',
};

/** The SCP API rejected the bound credential (401/403 or an invalid/expired-token error). */
export const NETCUP_SCP_AUTHENTICATION: HealthCheckDescriptor = {
  id: 'netcup-scp-authentication',
  label: 'Authentication',
  description:
    'The SCP API rejected the bound credential (HTTP 401/403 or an invalid/expired-token error). netcup Keycloak realms are per-host: a token minted against one host is rejected by the other — set the management address to the same host you logged in with.',
  defaultSeverity: 'critical',
};

/** The server-list request failed for a non-authentication reason even though the credential passed. */
export const NETCUP_SCP_SERVER_LIST: HealthCheckDescriptor = {
  id: 'netcup-scp-server-list',
  label: 'Server list',
  description:
    'The SCP API answered the liveness ping and the credential passed, but listing the account servers failed for a non-authentication reason — check the account API access and the SCP service status.',
  defaultSeverity: 'critical',
};

/** A degraded poll — per-server detail, task-list, or firewall-policy reads failed, so part of the inventory is missing. */
export const NETCUP_SCP_DATA: HealthCheckDescriptor = {
  id: 'netcup-scp-data',
  label: 'Server data',
  description:
    'The poll completed but degraded: at least one per-server detail, task-list, or firewall-policy read failed, so part of the inventory (server detail, recent tasks, firewall rules) could not be gathered on this cycle.',
  defaultSeverity: 'warning',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-3 plan. Order is part of the contract. */
export const NETCUP_SCP_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  NETCUP_SCP_ADDRESS_CONFIGURED,
  NETCUP_SCP_CREDENTIALS,
  NETCUP_SCP_REACHABLE,
  NETCUP_SCP_AUTHENTICATION,
  NETCUP_SCP_SERVER_LIST,
  NETCUP_SCP_DATA,
];