/**
 * Health-check catalog (device-health-catalog §7) — declared in /discover and
 * persisted by the API on the plugin row; per-device override rules bind to
 * these ids. The ids are a contract: never rename without a migration note.
 *
 * Shelly emits no healthReasons today; the catalog turns its aggregate
 * fallback noise (spec §7: 11 of 16 critical devices in the field are
 * Shelly) into targetable, per-device-overridable conditions. Severities are
 * pinned by the task-11 brief: unreachable/auth failures stay critical; a
 * failed collection (no target address, or the device answering with a
 * non-auth HTTP error) degrades to warning.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load.
 */
import type { HealthCheckDescriptor, HealthCheckResult } from '@unm/plugin-sdk';
import type { ShellyErrorKind } from './client';

/** The three catalog ids — stable contract (see header). */
export type ShellyHealthCheckId = 'device-unreachable' | 'auth-failed' | 'collection-failed';

export const SHELLY_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  {
    id: 'device-unreachable',
    label: 'Device unreachable',
    description: 'The device did not answer its probes or the monitoring poll — powered off, wrong address, or network path down.',
    defaultSeverity: 'critical',
  },
  {
    id: 'auth-failed',
    label: 'Authentication failed',
    description: 'The device rejected the bound local-login credentials (HTTP 401/403) — monitoring cannot proceed until they are fixed.',
    defaultSeverity: 'critical',
  },
  {
    id: 'collection-failed',
    label: 'Collection failed',
    description: 'The monitoring poll could not run — no target address set, or the device answered with a non-auth HTTP error.',
    defaultSeverity: 'warning',
  },
];

const SEVERITY: Record<ShellyHealthCheckId, HealthCheckResult['status']> = {
  'device-unreachable': 'critical',
  'auth-failed': 'critical',
  'collection-failed': 'warning',
};

/**
 * Maps a transport-level failure classification to its catalog check id
 * (pinned mapping, task-11 brief): auth rejection → auth-failed; unreachable
 * → device-unreachable; anything else (a non-auth HTTP error the device
 * answered, or no classification at all) → collection-failed.
 */
export function classifyFailureCheckId(errorKind: ShellyErrorKind | undefined): ShellyHealthCheckId {
  if (errorKind === 'auth-rejected') return 'auth-failed';
  if (errorKind === 'unreachable') return 'device-unreachable';
  return 'collection-failed';
}

/**
 * Builds one checks[] entry — status is the catalog defaultSeverity (the API's
 * outcome derivation makes the emitted status decisive for the assignment
 * verdict), message capped at 160 chars like the ix-truenas pilot.
 */
export function healthCheckFor(id: ShellyHealthCheckId, message?: string): HealthCheckResult {
  const check: HealthCheckResult = { id, status: SEVERITY[id] };
  if (message) check.message = message.slice(0, 160);
  return check;
}
