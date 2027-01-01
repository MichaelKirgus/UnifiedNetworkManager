/**
 * Health-check catalog (device-health-catalog wave 2, generic-ssh) — declared
 * in /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** No SSH credential (usernamePassword or sshKeyPair) bound to the device — no poll can be attempted. */
export const GENERIC_SSH_CREDENTIALS: HealthCheckDescriptor = {
  id: 'generic-ssh-credentials',
  label: 'SSH credential',
  description:
    'The device has no SSH credential bound — assign a usernamePassword or sshKeyPair secret to this device so monitoring can connect.',
  defaultSeverity: 'critical',
};

/** The monitoring poll itself threw (SSH/parse/unexpected failure) — no fresh data this cycle. */
export const GENERIC_SSH_COLLECTION: HealthCheckDescriptor = {
  id: 'generic-ssh-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting data from the device — no fresh metrics were gathered on this cycle.',
  defaultSeverity: 'critical',
};

/** Zero metrics collected — the box answered SSH but yielded no readable data at all. */
export const GENERIC_SSH_METRICS: HealthCheckDescriptor = {
  id: 'generic-ssh-metrics',
  label: 'Metrics collected',
  description:
    'No metrics were collected — the SSH session produced no readable /proc or /sys data. The device may be severely restricted or the collection paths broken.',
  defaultSeverity: 'critical',
};

/** Neither cpu.percent nor memory.total was collected — core system metrics unavailable. */
export const GENERIC_SSH_CORE_METRICS: HealthCheckDescriptor = {
  id: 'generic-ssh-core-metrics',
  label: 'Core system metrics',
  description:
    'The core system metrics (cpu.percent, memory.total) are unavailable — some data was collected, but CPU and memory could not be read.',
  defaultSeverity: 'warning',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-2 plan. Order is part of the contract. */
export const GENERIC_SSH_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  GENERIC_SSH_CREDENTIALS,
  GENERIC_SSH_COLLECTION,
  GENERIC_SSH_METRICS,
  GENERIC_SSH_CORE_METRICS,
];
