/**
 * Health-check catalog (device-health-catalog wave 3, generic-ntp) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/**
 * The target address is unusable — no management address is set at all, or the
 * address cannot be parsed into an NTP target (host[:port]). ONE check at TWO
 * sites: both mean "target address unusable"; the emission sites distinguish
 * them by message only.
 */
export const GENERIC_NTP_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'generic-ntp-address-configured',
  label: 'Address configured',
  description:
    'The device has no management address configured, or the address cannot be parsed into an NTP target (host[:port]) — monitoring cannot send an NTP query until a usable address is set (device settings → management address).',
  defaultSeverity: 'critical',
};

/** No NTP/SNTP service answered the query — no well-formed reply on udp/host:port (timeout, refused, or malformed packet). */
export const GENERIC_NTP_REACHABLE: HealthCheckDescriptor = {
  id: 'generic-ntp-reachable',
  label: 'NTP service reachable',
  description:
    'No NTP/SNTP service responded to the query — check that a time service is running on the target port (default 123) and that firewalls allow UDP from the UNM host.',
  defaultSeverity: 'critical',
};

/**
 * The server answers but is NOT synchronized — stratum 0 (kiss-o'-death) or 15
 * (unsynchronized), or a leap indicator of 3 (alarm). Derived from the same
 * structured stratum/leap-indicator fields the verdict uses — never by
 * re-parsing display strings.
 */
export const GENERIC_NTP_SYNCHRONIZATION: HealthCheckDescriptor = {
  id: 'generic-ntp-synchronization',
  label: 'Clock synchronization',
  description:
    'The NTP server answered but is not synchronized to a reference clock (stratum 0/15 or an alarm leap indicator) — its served time must not be trusted until it resynchronizes upstream.',
  defaultSeverity: 'warning',
};

/** The monitoring poll itself threw (unexpected query/parse failure) — no fresh data this cycle. */
export const GENERIC_NTP_COLLECTION: HealthCheckDescriptor = {
  id: 'generic-ntp-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting data from the device — no fresh metrics were gathered on this cycle.',
  defaultSeverity: 'critical',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-3 plan. Order is part of the contract. */
export const GENERIC_NTP_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  GENERIC_NTP_ADDRESS_CONFIGURED,
  GENERIC_NTP_REACHABLE,
  GENERIC_NTP_SYNCHRONIZATION,
  GENERIC_NTP_COLLECTION,
];