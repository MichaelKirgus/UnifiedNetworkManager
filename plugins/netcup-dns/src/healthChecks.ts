/**
 * Health-check catalog (device-health-catalog wave 3, netcup-dns) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** No domains configured — the legacy CCP API cannot enumerate zones, so nothing can be ingested. */
export const NETCUP_DNS_DOMAINS_CONFIGURED: HealthCheckDescriptor = {
  id: 'netcup-dns-domains-configured',
  label: 'Domains configured',
  description:
    'No domains are configured — the legacy netcup CCP API cannot enumerate zones, so monitoring cannot ingest anything until at least one FQDN is listed in the "domains" option.',
  defaultSeverity: 'critical',
};

/** The API key/password secret or the customer number is missing — the login cannot even be attempted. */
export const NETCUP_DNS_CREDENTIALS: HealthCheckDescriptor = {
  id: 'netcup-dns-credentials',
  label: 'Credentials',
  description:
    'The netcup credentials are incomplete — bind an "apiKey" secret (API-KEY + API-PASSWORT) and set the customer number (Kundennummer) before monitoring can log in.',
  defaultSeverity: 'critical',
};

/** netcup rejected the login — bad API key/password or wrong customer number. */
export const NETCUP_DNS_AUTHENTICATION: HealthCheckDescriptor = {
  id: 'netcup-dns-authentication',
  label: 'Authentication',
  description:
    'netcup refused the monitoring login — the bound API key/password or customer number was rejected. Check the credentials in the CCP.',
  defaultSeverity: 'critical',
};

/** The monitoring poll itself threw (unexpected client/parse/transport failure) — no fresh snapshot was gathered. */
export const NETCUP_DNS_COLLECTION: HealthCheckDescriptor = {
  id: 'netcup-dns-collection',
  label: 'Monitoring collection',
  description:
    'The monitoring poll failed while collecting DNS data from netcup — no fresh snapshot was gathered on this cycle (a last-good snapshot may still be served when one exists).',
  defaultSeverity: 'critical',
};

/** The served snapshot is stale — collection failed and/or the data is older than 24 h, so zones/records lag the real account state. */
export const NETCUP_DNS_FRESHNESS: HealthCheckDescriptor = {
  id: 'netcup-dns-freshness',
  label: 'Data freshness',
  description:
    'The served DNS snapshot is stale — collection failed or the data is older than 24 h, so the zones and records shown may lag the real netcup account state.',
  defaultSeverity: 'warning',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-3 plan. Order is part of the contract. */
export const NETCUP_DNS_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  NETCUP_DNS_DOMAINS_CONFIGURED,
  NETCUP_DNS_CREDENTIALS,
  NETCUP_DNS_AUTHENTICATION,
  NETCUP_DNS_COLLECTION,
  NETCUP_DNS_FRESHNESS,
];