/**
 * Health-check catalog (device-health-catalog wave 4, docker) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Greenfield catalog (wave-4 task 8): docker had NO catalog before — the four
 * conditions below mirror the sites where /monitoring already degraded
 * `health`, so emitted checks ride alongside byte-identical verdicts. The
 * plugin's health verdict is effectively binary ok/critical: every check here
 * is critical and there are NO warning checks in this catalog.
 *
 * Deliberately NOT checks (pinned in the plan, do not add):
 *   - the metrics-only 0/0 degradation (a failed /containers/json on a
 *     metrics-only poll answers ok with zeroed gauges) — invisible on an ok
 *     verdict; parked as a cross-cutting follow-up candidate;
 *   - container exited/dead states — they deliberately do NOT degrade health
 *     (notification-center mirror only), so there is no check for them.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** No device management address is configured and the transport is not the local socket — the plugin has no Docker endpoint to reach, so no polling can happen. */
export const DOCKER_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'docker-address-configured',
  label: 'Address configured',
  description:
    'No device management address is configured and the transport is not the local socket — the plugin has no Docker endpoint to reach, so no polling can happen.',
  defaultSeverity: 'critical',
};

/** The Docker Engine could not be reached on any transport (TCP/TLS/local socket) — the version/liveness probe failed, so no monitoring data could be collected. */
export const DOCKER_ENGINE_REACHABLE: HealthCheckDescriptor = {
  id: 'docker-engine-reachable',
  label: 'Engine reachable',
  description:
    'The Docker Engine could not be reached on any transport (TCP/TLS/local socket) — the version/liveness probe failed, so no monitoring data could be collected.',
  defaultSeverity: 'critical',
};

/** The /containers/json list call failed on a full poll — the container inventory could not be read, so no container rows were emitted this cycle. */
export const DOCKER_CONTAINER_LIST: HealthCheckDescriptor = {
  id: 'docker-container-list',
  label: 'Container list',
  description:
    'The /containers/json list call failed on a full poll — the container inventory could not be read, so no container rows were emitted this cycle.',
  defaultSeverity: 'critical',
};

/** The monitoring poll threw before any verdict could be produced — collection failed generically (unexpected Engine response, internal error, …). */
export const DOCKER_COLLECTION: HealthCheckDescriptor = {
  id: 'docker-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll threw before any verdict could be produced — collection failed generically (unexpected Engine response, internal error, …).',
  defaultSeverity: 'critical',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-4 plan. Order is part of the contract. */
export const DOCKER_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  DOCKER_ADDRESS_CONFIGURED,
  DOCKER_ENGINE_REACHABLE,
  DOCKER_CONTAINER_LIST,
  DOCKER_COLLECTION,
];