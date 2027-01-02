/**
 * Health-check catalog (device-health-catalog wave 4, nginxproxymanager) —
 * declared in /discover and persisted by the API on the plugin row;
 * per-device override rules bind to these ids. The ids are a contract: never
 * rename without a migration note.
 *
 * Greenfield catalog (wave-4 task 7): nginxproxymanager had NO catalog before
 * — the five conditions below mirror the sites where /monitoring already
 * degraded `health`, so emitted checks ride alongside byte-identical verdicts.
 *
 * This plugin's health model is binary: there is NO warning tier — every
 * degraded verdict is critical (the local criticalPoll helper), so every
 * check here is defaultSeverity 'critical'.
 *
 * The certificate-list failure path is deliberately NOT a check: fetching the
 * cert inventory is best-effort (a failure never fails the poll and never
 * wipes existing rows), so it is invisible on an ok verdict.
 *
 * Kept in a module of its own so the catalog can be imported without side
 * effects. Pure module: no imports beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** No NPM management address is configured — the plugin cannot build an API target, so no polling can happen. */
export const NGINX_PROXY_MANAGER_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'nginxproxymanager-address-configured',
  label: 'Address configured',
  description:
    'No NPM management address is configured — the plugin cannot build an API target, so no polling can happen.',
  defaultSeverity: 'critical',
};

/** The NPM login (email identity + password) is missing or incomplete — the token request cannot be made, so polling cannot authenticate. */
export const NGINX_PROXY_MANAGER_CREDENTIALS: HealthCheckDescriptor = {
  id: 'nginxproxymanager-credentials',
  label: 'API credentials',
  description:
    'The NPM login (email identity + password) is missing or incomplete — the token request cannot be made, so polling cannot authenticate.',
  defaultSeverity: 'critical',
};

/** The bound NPM account has 2FA enabled — UNM does not implement the NPM TOTP flow; use a dedicated non-2FA API account for this plugin (ruling C4). */
export const NGINX_PROXY_MANAGER_TWO_FACTOR: HealthCheckDescriptor = {
  id: 'nginxproxymanager-two-factor',
  label: '2FA account',
  description:
    'The bound NPM account has 2FA enabled — UNM does not implement the NPM TOTP flow; use a dedicated non-2FA API account for this plugin (ruling C4).',
  defaultSeverity: 'critical',
};

/** The NPM API rejected the bound credentials (invalid email/password) — polling cannot authenticate against the device. */
export const NGINX_PROXY_MANAGER_AUTHENTICATION: HealthCheckDescriptor = {
  id: 'nginxproxymanager-authentication',
  label: 'Authentication',
  description:
    'The NPM API rejected the bound credentials (invalid email/password) — polling cannot authenticate against the device.',
  defaultSeverity: 'critical',
};

/** Monitoring collection failed — the NPM API is unreachable, timed out, or answered with a transport error, or the poll crashed before any verdict could be produced; no snapshot could be collected. */
export const NGINX_PROXY_MANAGER_COLLECTION: HealthCheckDescriptor = {
  id: 'nginxproxymanager-collection',
  label: 'Monitoring collection',
  description:
    'Monitoring collection failed — the NPM API is unreachable, timed out, or answered with a transport error, or the poll crashed before any verdict could be produced; no snapshot could be collected.',
  defaultSeverity: 'critical',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-4 plan. Order is part of the contract. */
export const NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  NGINX_PROXY_MANAGER_ADDRESS_CONFIGURED,
  NGINX_PROXY_MANAGER_CREDENTIALS,
  NGINX_PROXY_MANAGER_TWO_FACTOR,
  NGINX_PROXY_MANAGER_AUTHENTICATION,
  NGINX_PROXY_MANAGER_COLLECTION,
];