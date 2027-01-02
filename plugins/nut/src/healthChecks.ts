/**
 * Health-check catalog (device-health-catalog wave 3, nut) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** The upsName option is unset — the plugin does not know which UPS to query. */
export const NUT_UPS_NAME_CONFIGURED: HealthCheckDescriptor = {
  id: 'nut-ups-name-configured',
  label: 'UPS name configured',
  description:
    'The upsName device option is not set — monitoring cannot query upsd until the option names this UPS as configured in ups.conf.',
  defaultSeverity: 'critical',
};

/** The management address yields no parseable upsd target — the plugin cannot even attempt a connection. */
export const NUT_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'nut-address-configured',
  label: 'Address configured',
  description:
    'The management address does not parse into an upsd target — set it to the NUT server host (optionally host:port, IPv6 bracketed) before monitoring can connect.',
  defaultSeverity: 'critical',
};

/** upsd rejected the bound upsd.users login (UpsdError code 'auth'). */
export const NUT_AUTHENTICATION: HealthCheckDescriptor = {
  id: 'nut-authentication',
  label: 'Authentication',
  description:
    'upsd refused the bound upsd.users login — check the username/password in the optional upsd credential slot (and the upsd.users ACL for this UPS).',
  defaultSeverity: 'critical',
};

/** upsd could not be reached at all (UpsdError codes connect/timeout). */
export const NUT_UPSD_UNREACHABLE: HealthCheckDescriptor = {
  id: 'nut-upsd-unreachable',
  label: 'upsd unreachable',
  description:
    'The NUT server (upsd) did not answer — connection refused or timed out. Check that upsd is running and reachable at the management address and port.',
  defaultSeverity: 'critical',
};

/** Collection failed without a verdict — unknown UPS on upsd, protocol error, or an unexpected failure in the poll (UpsdError codes notfound/protocol, plus the route catch-all). */
export const NUT_COLLECTION: HealthCheckDescriptor = {
  id: 'nut-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting data from the UPS — no fresh metrics were gathered on this cycle. Covers unknown-UPS and upsd protocol errors as well as unexpected poll failures; the error message carries the specifics.',
  defaultSeverity: 'critical',
};

/**
 * The UPS's own status — DYNAMIC severity: critical when a fault flag
 * (FAIL/ALARM/FSD/SHUTDOWN) is present, warning on degrade flags
 * (OB/LB/BYPASS/COMORB) or a missing ups.status. defaultSeverity is the
 * common case (warning); the emitted status mirrors the verdict
 * evaluateUps computed from the same flag evaluation.
 */
export const NUT_UPS_STATUS: HealthCheckDescriptor = {
  id: 'nut-ups-status',
  label: 'UPS status',
  description:
    'The UPS reports a degraded or faulty status — critical on fault flags (FAIL, ALARM, FSD, SHUTDOWN), warning on battery/bypass conditions (OB, LB, BYPASS, COMORB) or when ups.status is not reported.',
  defaultSeverity: 'warning',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-3 plan. Order is part of the contract. */
export const NUT_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  NUT_UPS_NAME_CONFIGURED,
  NUT_ADDRESS_CONFIGURED,
  NUT_AUTHENTICATION,
  NUT_UPSD_UNREACHABLE,
  NUT_COLLECTION,
  NUT_UPS_STATUS,
];