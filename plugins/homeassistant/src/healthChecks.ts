/**
 * Health-check catalog (device-health-catalog wave 4, homeassistant) — declared in
 * /discover and persisted by the API on the plugin row; per-device override
 * rules bind to these ids. The ids are a contract: never rename without a
 * migration note.
 *
 * Greenfield catalog (wave-4 task 6): homeassistant had NO catalog before —
 * the six conditions below mirror the sites where /monitoring already
 * degraded `health`, so emitted checks ride alongside byte-identical verdicts.
 *
 * `homeassistant-entity-bound` is the series' ONLY unknown-status check: the
 * no-entity site verdicts 'unknown' (nothing is bound yet — a configuration
 * gap, not an outage), and the emitted result keeps status 'unknown' (wave-4
 * rule 4: never launder to warning/critical). The descriptor's
 * defaultSeverity is 'warning' because the SDK/API contract allows only
 * 'warning' | 'critical' there (the API silently drops any other value) —
 * the unknown lives on the EMITTED result's status, which the API accepts
 * (same resolution as the shipped lancom-sx/fbox device-identification
 * checks).
 *
 * Kept in a module of its own (not index.ts) so the jest suite can import it
 * — index.ts starts the plugin server at module load. Pure module: no imports
 * beyond the SDK types.
 */
import type { HealthCheckDescriptor } from '@unm/plugin-sdk';

/** The /monitoring request carries no device id, or the configured URL cannot be parsed — the plugin cannot address the HA instance. */
export const HOMEASSISTANT_ADDRESS_CONFIGURED: HealthCheckDescriptor = {
  id: 'homeassistant-address-configured',
  label: 'Address configured',
  description:
    'The monitoring request carries no device id, or the configured Home Assistant URL cannot be parsed — the plugin cannot address the HA instance, so no polling can happen.',
  defaultSeverity: 'critical',
};

/** No HA API token is bound (apiKeyNoSecret secret, field `apiKey`) — polling cannot authenticate. */
export const HOMEASSISTANT_CREDENTIALS: HealthCheckDescriptor = {
  id: 'homeassistant-credentials',
  label: 'Home Assistant token',
  description:
    'No Home Assistant API token is bound (apiKeyNoSecret secret, field `apiKey`) — polling cannot authenticate against the HA instance.',
  defaultSeverity: 'critical',
};

/** Home Assistant rejected the token (HTTP 401/403) — the bound secret is missing, invalid or not permitted. */
export const HOMEASSISTANT_AUTHENTICATION: HealthCheckDescriptor = {
  id: 'homeassistant-authentication',
  label: 'Authentication',
  description:
    'Home Assistant rejected the API token (HTTP 401/403) — the bound secret is missing, invalid or not permitted. Check the token and the HA user it belongs to.',
  defaultSeverity: 'critical',
};

/** The snapshot fetch failed (HA unreachable / timeout) or the poll threw internally — no monitoring data could be collected. */
export const HOMEASSISTANT_COLLECTION: HealthCheckDescriptor = {
  id: 'homeassistant-collection',
  label: 'Monitoring collection',
  description:
    'The snapshot fetch failed (Home Assistant unreachable, timeout) or the poll threw internally — no monitoring data could be collected for this cycle.',
  defaultSeverity: 'critical',
};

/** No control entity is bound to the device — nothing can be monitored yet. Emitted with status 'unknown' (the series' only unknown-status check): an unbound device is a configuration gap, not an outage. */
export const HOMEASSISTANT_ENTITY_BOUND: HealthCheckDescriptor = {
  id: 'homeassistant-entity-bound',
  label: 'Entity bound',
  description:
    'No control entity is bound to this device, so there is nothing to monitor. The emitted result keeps status unknown — an unbound device is a configuration gap, not an outage, and must never be laundered to warning or critical. Bind a control entity to start monitoring.',
  defaultSeverity: 'warning',
};

/** The bound control entity is not registered in HA, or its state is unavailable/unknown — HA cannot currently report the entity. */
export const HOMEASSISTANT_ENTITY_STATE: HealthCheckDescriptor = {
  id: 'homeassistant-entity-state',
  label: 'Entity state',
  description:
    'The bound control entity is not registered in Home Assistant, or its state is unavailable or unknown — the binding points at an entity Home Assistant cannot currently report.',
  defaultSeverity: 'warning',
};

/** Pinned catalog — exact ids, labels and default severities per the wave-4 plan. Order is part of the contract. */
export const HOMEASSISTANT_HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  HOMEASSISTANT_ADDRESS_CONFIGURED,
  HOMEASSISTANT_CREDENTIALS,
  HOMEASSISTANT_AUTHENTICATION,
  HOMEASSISTANT_COLLECTION,
  HOMEASSISTANT_ENTITY_BOUND,
  HOMEASSISTANT_ENTITY_STATE,
];