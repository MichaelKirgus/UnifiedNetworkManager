/**
 * Health-check catalog (device-health-catalog wave 3, mailcow) — declared in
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
export const MAILCOW_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'mailcow-address-configured',
  label: 'Address configured',
  description:
    'The device has no management address configured — monitoring cannot reach the mailcow API until one is set (device settings → management address).',
  defaultSeverity: 'critical',
};

/** The mailcow API key is missing — no credentials body or bound key, so no API call can be made. */
export const MAILCOW_CREDENTIALS: HealthCheckDescriptor = {
  id: 'mailcow-credentials',
  label: 'API key',
  description:
    'No mailcow API key is bound to the device — bind an "API Key (without secret)" secret to the assignment before monitoring can query the mailcow API.',
  defaultSeverity: 'critical',
};

/** The API rejected the key (HTTP 401) or answered without data (some mailcow releases return 200 + empty body for an invalid key or a non-whitelisted host). */
export const MAILCOW_AUTHENTICATION: HealthCheckDescriptor = {
  id: 'mailcow-authentication',
  label: 'Authentication',
  description:
    'The mailcow API rejected the bound API key or did not answer with data — the key is invalid or the host is not on the instance API whitelist. Check the key and the mailcow API whitelist.',
  defaultSeverity: 'critical',
};

/** The monitoring poll itself threw (unexpected transport/parse failure) — no fresh data this cycle. */
export const MAILCOW_COLLECTION: HealthCheckDescriptor = {
  id: 'mailcow-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting data from the device — no fresh metrics were gathered on this cycle.',
  defaultSeverity: 'critical',
};

/** The domains list read failed (non-auth) — the mailDomains table was not refreshed this cycle. */
export const MAILCOW_DOMAINS: HealthCheckDescriptor = {
  id: 'mailcow-domains',
  label: 'Domains',
  description:
    'The domains list could not be read from the mailcow API — the domain table was not refreshed on this cycle (the previous rows survive; a failed read never wipes them).',
  defaultSeverity: 'warning',
};

/** The mailboxes list read failed (non-auth) — the mailMailboxes table was not refreshed this cycle. */
export const MAILCOW_MAILBOXES: HealthCheckDescriptor = {
  id: 'mailcow-mailboxes',
  label: 'Mailboxes',
  description:
    'The mailboxes list could not be read from the mailcow API — the mailbox table was not refreshed on this cycle (the previous rows survive; a failed read never wipes them).',
  defaultSeverity: 'warning',
};

/** The aliases list read failed (non-auth) — the mailAliases table was not refreshed this cycle. */
export const MAILCOW_ALIASES: HealthCheckDescriptor = {
  id: 'mailcow-aliases',
  label: 'Aliases',
  description:
    'The aliases list could not be read from the mailcow API — the alias table was not refreshed on this cycle (the previous rows survive; a failed read never wipes them).',
  defaultSeverity: 'warning',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-3 plan. Order is part of the contract. */
export const MAILCOW_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  MAILCOW_ADDRESS_CONFIGURED,
  MAILCOW_CREDENTIALS,
  MAILCOW_AUTHENTICATION,
  MAILCOW_COLLECTION,
  MAILCOW_DOMAINS,
  MAILCOW_MAILBOXES,
  MAILCOW_ALIASES,
];