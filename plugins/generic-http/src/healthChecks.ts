/**
 * Health-check catalog (device-health-catalog wave 4, generic-http) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Greenfield catalog (wave-4 task 4): generic-http had NO catalog before —
 * the four conditions below mirror the sites where /monitoring already
 * degraded `health`, so emitted checks ride alongside byte-identical verdicts.
 *
 * There is no credentials condition: the plugin is credential-free
 * (requiredSecretType is null) — plain HTTP(S) probes need no secrets.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** No device management address is configured, or it cannot be parsed into a probe target — the plugin has nothing to probe, so no HTTP check can run. */
export const GENERIC_HTTP_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'generic-http-address-configured',
  label: 'Address configured',
  description:
    'No device management address is configured, or it cannot be parsed into a probe target — the plugin has nothing to probe, so no HTTP check can run.',
  defaultSeverity: 'critical',
};

/** The web service is not responding — no endpoint answered the probe (dead, filtered, or timed out); reachability and response-time data cannot be collected. */
export const GENERIC_HTTP_REACHABILITY: HealthCheckDescriptor = {
  id: 'generic-http-reachability',
  label: 'Endpoint reachability',
  description:
    'The web service is not responding — no endpoint answered the probe (dead, filtered, or timed out); reachability and response-time data cannot be collected.',
  defaultSeverity: 'critical',
};

/** The endpoint answered but returned a 4xx/5xx status — the web service is up but erroring; response time and status are still reported. */
export const GENERIC_HTTP_ERROR_STATUS: HealthCheckDescriptor = {
  id: 'generic-http-error-status',
  label: 'HTTP error status',
  description:
    'The endpoint answered but returned a 4xx/5xx status — the web service is up but erroring; response time and status are still reported.',
  defaultSeverity: 'warning',
};

/** The monitoring poll threw before any verdict could be produced — collection failed generically (unexpected error, internal failure, …). */
export const GENERIC_HTTP_COLLECTION: HealthCheckDescriptor = {
  id: 'generic-http-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll threw before any verdict could be produced — collection failed generically (unexpected error, internal failure, …).',
  defaultSeverity: 'critical',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-4 plan. Order is part of the contract. */
export const GENERIC_HTTP_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  GENERIC_HTTP_ADDRESS_CONFIGURED,
  GENERIC_HTTP_REACHABILITY,
  GENERIC_HTTP_ERROR_STATUS,
  GENERIC_HTTP_COLLECTION,
];