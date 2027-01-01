/**
 * Health-check catalog (device-health-catalog wave 2, wled) — declared in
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
export const WLED_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'wled-address-configured',
  label: 'Management address configured',
  description:
    'The device has no management address configured — monitoring cannot reach it until one is set (device settings → management address).',
  defaultSeverity: 'critical',
};

/** GET /json/info did not answer (connection refused/timeout/bad response) — the controller is down or unreachable. */
export const WLED_REACHABLE: HealthCheckDescriptor = {
  id: 'wled-reachable',
  label: 'WLED device reachable',
  description:
    "The controller's JSON API (GET /json/info) did not answer within the poll budget — the device is offline, mis-addressed, or the network path is broken.",
  defaultSeverity: 'critical',
};

/** The monitoring poll itself threw (unexpected client/parse failure) — collection failed, verdict unknown-to-critical by site. */
export const WLED_COLLECTION: HealthCheckDescriptor = {
  id: 'wled-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting data from the device — no fresh metrics were gathered on this cycle.',
  defaultSeverity: 'critical',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-2 plan. Order is part of the contract. */
export const WLED_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  WLED_ADDRESS_CONFIGURED,
  WLED_REACHABLE,
  WLED_COLLECTION,
];