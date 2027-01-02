/**
 * Health-check catalog (device-health-catalog wave 3, litellm) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it —
 * index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types, zero side effects.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** No management address configured — the plugin cannot derive a proxy URL. */
export const LITELLM_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'litellm-address-configured',
  label: 'Address configured',
  description: 'The device management address is missing or malformed — the plugin cannot derive a proxy URL until one is set (device settings → management address).',
  defaultSeverity: 'critical',
};

/** No admin key bound — cannot authenticate to the proxy. */
export const LITELLM_ADMIN_KEY: HealthCheckDescriptor = {
  id: 'litellm-admin-key',
  label: 'Admin key',
  description: 'No LiteLLM admin key is bound to this device — bind an apiKeyNoSecret secret (field `apiKey`) so the plugin can authenticate.',
  defaultSeverity: 'critical',
};

/** The proxy rejected the admin key (HTTP 401/403). */
export const LITELLM_AUTHENTICATION: HealthCheckDescriptor = {
  id: 'litellm-authentication',
  label: 'Authentication',
  description: 'The LiteLLM proxy rejected the bound admin key — check the secret binding and whether the key has expired or been revoked.',
  defaultSeverity: 'critical',
};

/** The proxy is unreachable (connection refused, timeout, DNS failure). */
export const LITELLM_REACHABLE: HealthCheckDescriptor = {
  id: 'litellm-reachable',
  label: 'Proxy reachable',
  description: 'The LiteLLM proxy could not be reached — check the management address, network connectivity, and whether the proxy is running.',
  defaultSeverity: 'critical',
};

/** The readiness probe failed, returned an unexpected payload, or reported unhealthy status. */
export const LITELLM_READINESS: HealthCheckDescriptor = {
  id: 'litellm-readiness',
  label: 'Readiness',
  description: 'The readiness endpoint did not report healthy — the proxy or its database may be degraded.',
  defaultSeverity: 'warning',
};

/** One or more deployments report unhealthy (blocked deployments excluded — ruling A). */
export const LITELLM_DEPLOYMENTS: HealthCheckDescriptor = {
  id: 'litellm-deployments',
  label: 'Deployments',
  description: 'At least one deployment reports unhealthy — blocked deployments are intentional state and do not fire this check (ruling A).',
  defaultSeverity: 'warning',
};

/** The monitoring poll failed with an internal error (collector bug, not proxy). */
export const LITELLM_COLLECTION: HealthCheckDescriptor = {
  id: 'litellm-collection',
  label: 'Monitoring collection',
  description: 'The monitoring poll failed with an internal error — this is a plugin bug, not a proxy issue.',
  defaultSeverity: 'critical',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-3 plan. Order is part of the contract. */
export const LITELLM_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  LITELLM_ADDRESS_CONFIGURED,
  LITELLM_ADMIN_KEY,
  LITELLM_AUTHENTICATION,
  LITELLM_REACHABLE,
  LITELLM_READINESS,
  LITELLM_DEPLOYMENTS,
  LITELLM_COLLECTION,
];