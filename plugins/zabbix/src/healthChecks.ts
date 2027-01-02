/**
 * Health-check catalog (device-health-catalog wave 3, zabbix) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** No management address bound to the device — the plugin cannot even attempt an API poll. */
export const ZABBIX_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'zabbix-address-configured',
  label: 'Address configured',
  description:
    'The device has no management address configured — monitoring cannot reach the Zabbix frontend until one is set (device settings → management address).',
  defaultSeverity: 'critical',
};

/** No usable API token or username/password secret is bound — the JSON-RPC calls cannot even be attempted. */
export const ZABBIX_CREDENTIALS: HealthCheckDescriptor = {
  id: 'zabbix-credentials',
  label: 'Credentials',
  description:
    'No usable Zabbix credentials are bound to the device — bind an "API Key (without secret)" (Zabbix API token) or a Username/Password secret to the assignment before monitoring can poll.',
  defaultSeverity: 'critical',
};

/** The frontend rejected the login (API token invalid or user.login failed) — the version() probe surfaced it as an auth error. */
export const ZABBIX_AUTHENTICATION: HealthCheckDescriptor = {
  id: 'zabbix-authentication',
  label: 'Authentication',
  description:
    'The Zabbix frontend refused the monitoring login — the bound API token was rejected or the user.login call failed. Check the credentials on the Zabbix side (token validity, user permissions).',
  defaultSeverity: 'critical',
};

/** The Zabbix frontend could not be reached at all (transport failure, wrong host/port/base path) — no API response. */
export const ZABBIX_REACHABLE: HealthCheckDescriptor = {
  id: 'zabbix-reachable',
  label: 'API reachable',
  description:
    'The Zabbix API is unreachable — the frontend did not answer the JSON-RPC probe. Check the management address, the transport/port options and the frontend base path.',
  defaultSeverity: 'critical',
};

/** The host.list read failed this cycle (non-auth) — the monitored-host table is stale or missing. */
export const ZABBIX_HOSTS: HealthCheckDescriptor = {
  id: 'zabbix-hosts',
  label: 'Host list',
  description:
    'The monitored-host list could not be read this cycle — the host table metric is missing or stale. The rest of the poll still rides along; a persistent failure usually means a Zabbix permission or timeout problem.',
  defaultSeverity: 'warning',
};

/** The problem.get read failed this cycle (non-auth) — the active-problem table is stale and notification mirroring is skipped for this cycle. */
export const ZABBIX_PROBLEMS: HealthCheckDescriptor = {
  id: 'zabbix-problems',
  label: 'Problem list',
  description:
    'The active-problem list could not be read this cycle — the problem table metric is missing or stale, and problem mirroring into UNM was skipped for this poll. A persistent failure usually means a Zabbix permission or timeout problem.',
  defaultSeverity: 'warning',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-3 plan. Order is part of the contract. */
export const ZABBIX_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  ZABBIX_ADDRESS_CONFIGURED,
  ZABBIX_CREDENTIALS,
  ZABBIX_AUTHENTICATION,
  ZABBIX_REACHABLE,
  ZABBIX_HOSTS,
  ZABBIX_PROBLEMS,
];