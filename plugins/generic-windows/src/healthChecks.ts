/**
 * Health-check catalog (device-health-catalog wave 4, generic-windows) — declared
 * in /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Greenfield catalog (wave-4 task 5): generic-windows had NO catalog before —
 * the five conditions below mirror the sites where /monitoring already degraded
 * `health`, so emitted checks ride alongside byte-identical verdicts. The id
 * family mirrors the shipped generic-ssh catalog (same verdict rule: zero
 * metrics → critical, cpu+memory both missing → warning, else ok).
 *
 * Inventory/BOM/WUA failures never degrade health and are deliberately NOT
 * checks here — they keep the previous cache and leave the verdict untouched.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it —
 * index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** No (or unparseable) device management address — the plugin cannot build a WinRM target, so no polling can happen. */
export const GENERIC_WINDOWS_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'generic-windows-address-configured',
  label: 'Address configured',
  description:
    'No device management address is configured or it cannot be parsed — the plugin cannot build a WinRM target, so no polling can happen.',
  defaultSeverity: 'critical',
};

/** No WinRM credential (usernamePassword) bound to the device — no poll can be attempted. */
export const GENERIC_WINDOWS_CREDENTIALS: HealthCheckDescriptor = {
  id: 'generic-windows-credentials',
  label: 'WinRM credential',
  description:
    'The device has no WinRM credential bound — assign a usernamePassword secret so monitoring can connect over WinRM.',
  defaultSeverity: 'critical',
};

/** The monitoring poll itself failed (monitor-script exit, WinRM/NTLM/shell failure) — no fresh data this cycle. */
export const GENERIC_WINDOWS_COLLECTION: HealthCheckDescriptor = {
  id: 'generic-windows-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting data from the device (monitor script exit, WinRM/NTLM/shell failure) — no fresh metrics were gathered on this cycle.',
  defaultSeverity: 'critical',
};

/** Zero metrics collected — the box answered WinRM but yielded no readable data at all. */
export const GENERIC_WINDOWS_METRICS: HealthCheckDescriptor = {
  id: 'generic-windows-metrics',
  label: 'Metrics collected',
  description:
    'No metrics were collected — the WinRM session produced no readable data. The device may be severely restricted or the collection paths broken.',
  defaultSeverity: 'critical',
};

/** Neither cpu.percent nor memory.total was collected — core system metrics unavailable. */
export const GENERIC_WINDOWS_CORE_METRICS: HealthCheckDescriptor = {
  id: 'generic-windows-core-metrics',
  label: 'Core system metrics',
  description:
    'The core system metrics (cpu.percent, memory.total) are unavailable — some data was collected, but CPU and memory could not be read.',
  defaultSeverity: 'warning',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-4 plan. Order is part of the contract. */
export const GENERIC_WINDOWS_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  GENERIC_WINDOWS_ADDRESS_CONFIGURED,
  GENERIC_WINDOWS_CREDENTIALS,
  GENERIC_WINDOWS_COLLECTION,
  GENERIC_WINDOWS_METRICS,
  GENERIC_WINDOWS_CORE_METRICS,
];