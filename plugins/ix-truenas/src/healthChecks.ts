/**
 * Health-check catalog (device-health-catalog wave 4, ix-truenas) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * `appliance-alerts` is deliberately ONE check for the whole alert loop: the
 * alert `klass` is appliance-supplied (no stable literal to bind per-alert
 * checks to), so the loop itself is the stable unit and the check reports the
 * worst active alert. Replication-specific muting, if ever needed, goes
 * through the pattern dimension, not a catalog id.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** The monitoring poll could not collect: the appliance is unreachable or rejecting credentials, or credentials / management address are missing — monitoring cannot proceed. */
export const IX_TRUENAS_API_REACHABILITY: HealthCheckDescriptor = {
  id: 'api-reachability',
  label: 'TrueNAS API reachability',
  description:
    'All three core API calls (system.info, pool.query, alert.list) failed — the appliance is unreachable or rejecting credentials, or credentials / management address are missing — monitoring cannot proceed.',
  defaultSeverity: 'critical',
};

/** A storage pool reports OFFLINE — its data is inaccessible. */
export const IX_TRUENAS_POOL_OFFLINE: HealthCheckDescriptor = {
  id: 'pool-offline',
  label: 'Pool offline',
  description: 'A storage pool reports OFFLINE — its data is inaccessible.',
  defaultSeverity: 'critical',
};

/** A storage pool is DEGRADED or FAULTED (kept separate from pool-offline so muting degradation can never hide an offline pool). */
export const IX_TRUENAS_POOL_STATE: HealthCheckDescriptor = {
  id: 'pool-state',
  label: 'Pool state',
  description:
    'A storage pool is DEGRADED or FAULTED (kept separate from pool-offline so muting degradation can never hide an offline pool).',
  defaultSeverity: 'warning',
};

/** Active TrueNAS alerts (SMART, replication, …), reported worst-of over the alert loop. */
export const IX_TRUENAS_APPLIANCE_ALERTS: HealthCheckDescriptor = {
  id: 'appliance-alerts',
  label: 'Appliance alerts',
  description: 'Active TrueNAS alerts (SMART, replication, …), reported worst-of over the alert loop.',
  defaultSeverity: 'critical',
};

/** At least one core API call failed while others succeeded — metrics may be incomplete. */
export const IX_TRUENAS_MONITORING_PARTIAL: HealthCheckDescriptor = {
  id: 'monitoring-partial',
  label: 'Monitoring partial',
  description: 'At least one core API call failed while others succeeded — metrics may be incomplete.',
  defaultSeverity: 'warning',
};

/** pool.dataset.query failed — dataset rows may be stale until a later poll succeeds. */
export const IX_TRUENAS_DATASET_INVENTORY: HealthCheckDescriptor = {
  id: 'dataset-inventory',
  label: 'Dataset inventory',
  description: 'pool.dataset.query failed — dataset rows may be stale until a later poll succeeds.',
  defaultSeverity: 'warning',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-4 plan. Order is part of the contract. */
export const IX_TRUENAS_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  IX_TRUENAS_API_REACHABILITY,
  IX_TRUENAS_POOL_OFFLINE,
  IX_TRUENAS_POOL_STATE,
  IX_TRUENAS_APPLIANCE_ALERTS,
  IX_TRUENAS_MONITORING_PARTIAL,
  IX_TRUENAS_DATASET_INVENTORY,
];