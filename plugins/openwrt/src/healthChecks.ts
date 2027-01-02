/**
 * Health-check catalog (device-health-catalog wave 3, openwrt) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 *
 * Deliberately minimal: openwrt has ONE verdict tier. Every monitoring
 * failure rides a single try/catch that renders critical, and the only other
 * verdict branch is "empty metrics → critical" (see monitoring.ts). No
 * warning tier exists — do not invent one.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** Catch-all collection failure — the /monitoring route's single try/catch
 * renders every failure (transport, poll, cert pinning, auth, missing
 * management address) as critical. ONE check covers all of them; the message
 * carries the specifics (ids are never derived from message text). */
export const OPENWRT_COLLECTION: HealthCheckDescriptor = {
  id: 'openwrt-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting data from the device — no fresh metrics were gathered on this cycle. Covers transport, certificate-pinning, authentication and poll failures alike; the error message carries the specifics.',
  defaultSeverity: 'critical',
};

/** Zero metrics collected — the poll produced no readable data at all.
 * Mirrors the empty-metrics → critical verdict branch in monitoring.ts. */
export const OPENWRT_METRICS: HealthCheckDescriptor = {
  id: 'openwrt-metrics',
  label: 'Collected metrics',
  description:
    'No metrics were collected — the poll produced no readable data from the device on this cycle.',
  defaultSeverity: 'critical',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-3 plan. Order is part of the contract. */
export const OPENWRT_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  OPENWRT_COLLECTION,
  OPENWRT_METRICS,
];