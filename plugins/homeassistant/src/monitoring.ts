/**
 * Task 3.1 — the /monitoring collector for the Home Assistant plugin.
 *
 * The HA client is INJECTED (HaClient or a test stub) and the binding store is
 * read via getBinding()'s optional-store DI, so this module is unit-testable
 * without a live HA instance.
 *
 * Contract rules (plan "Global Constraints" #4):
 *  - /monitoring ALWAYS answers HTTP 200 — `health` carries the verdict.
 *  - `metrics['updates']` present-but-empty is authoritative; the key is
 *    OMITTED on transport failure (never wipe stored rows) and when no update
 *    entity is bound (task 4.2 — emitted at the marked insertion point).
 *  - `system.swVersion` deviation (decision 8) is intentional, see below.
 *
 * Health rules (plan L96-97, implemented EXACTLY):
 *  - HA unreachable / AuthError (401/403) -> 'critical' (+ clear message);
 *    no ha.* metrics; the 'updates' key stays OMITTED.
 *  - Bound control entity missing from snapshot -> 'warning'
 *    ("not registered in HA").
 *  - Bound entity state 'unavailable'/'unknown' -> 'warning'.
 *  - No binding at all -> 'unknown' ("no entity bound"); the three ha.*
 *    metrics are still emitted with '—' placeholders (plan L98).
 *  - Else -> 'ok' with ha.state (formatted), ha.friendlyName, ha.lastChanged.
 */

import { Health, HealthCheckResult, MetricDescriptor } from '@unm/plugin-sdk';
import { AuthError, HaStateObject } from './client';
import { getBinding } from './bindings';
import { updateRowsForBinding } from './updates';
import { HOMEASSISTANT_AUTHENTICATION, HOMEASSISTANT_COLLECTION, HOMEASSISTANT_ENTITY_BOUND, HOMEASSISTANT_ENTITY_STATE } from './healthChecks';

/**
 * The collector only needs one method from HaClient — declared structurally so
 * tests can inject a stub client without importing the full transport.
 */
export interface MonitoringClient {
  getSnapshot(): Promise<HaStateObject[]>;
}

/** One monitoring payload piece, ready for the route to wrap into the response. */
export interface MonitoringResult {
  health: Health;
  /** Verdict message for non-ok health (route surfaces it as `error` + healthReason). */
  message?: string;
  metrics: Record<string, unknown>;
  metricDescriptors: MetricDescriptor[];
  /** Fired (non-ok) catalog checks for this poll (device-health-catalog) —
   *  ADVISORY and additive: only the checks whose condition actually fired
   *  are attached, and a clean ok poll attaches none. index.ts spreads this
   *  into the /monitoring response only when non-empty. The no-entity branch
   *  emits status 'unknown' — the verdict's own state, never laundered
   *  (wave-4 rule 4; the series' only unknown-status check). */
  checks?: HealthCheckResult[];
}

/**
 * Metric descriptors for everything this plugin emits (SDK MetricDescriptor
 * shape, shelly-style). The webapp renders from these — no per-plugin UI code.
 *
 * `system.swVersion` follows plan decision 8 (R3): entity devices have no
 * intrinsic firmware version, so the metric is emitted ONLY when a bound
 * `update.*` entity reports `installed_version` (then it IS the firmware
 * version of the thing behind the entity); otherwise the key is omitted and
 * the Updates/Devices column shows its placeholder. This is the "genuinely
 * cannot determine" escape hatch of docs §5c — an intentional, documented
 * deviation.
 */
export const HA_METRIC_DESCRIPTORS: MetricDescriptor[] = [
  { key: 'system.swVersion', label: 'Firmware version', type: 'string', visualization: 'text', group: 'System' },
  { key: 'ha.state', label: 'Entity state', type: 'string', visualization: 'text', group: 'Home Assistant' },
  { key: 'ha.friendlyName', label: 'Entity name', type: 'string', visualization: 'text', group: 'Home Assistant' },
  { key: 'ha.lastChanged', label: 'Last changed', type: 'string', visualization: 'text', group: 'Home Assistant' },
];

/** Format an entity state for display: on+brightness -> 'on · N%', else raw. */
export function formatEntityState(entity: HaStateObject): string {
  if (entity.state === 'on') {
    const brightness = entity.attributes?.brightness;
    if (typeof brightness === 'number' && Number.isFinite(brightness)) {
      const pct = Math.round((brightness / 255) * 100);
      return `on · ${pct}%`;
    }
    return 'on';
  }
  // 'off' and every other state (playing, locked, 21.5, …) pass through as-is.
  return entity.state;
}

/**
 * Collect the monitoring payload for one device.
 *
 * @param client            injected HA client (HaClient or a stub).
 * @param deviceId          UNM device id — the binding-store key.
 * @param managementAddress the device's address (surfaced in failure messages).
 * @param settings          readSettings() result incl. options (reserved for
 *                          future per-device logic; not read today).
 * @param store             optional binding store (DI for tests; defaults to
 *                          the plugin store via getBinding()).
 */
export async function collectDeviceMetrics(
  client: MonitoringClient,
  deviceId: string,
  managementAddress: string,
  settings: Record<string, unknown>,
  store?: Parameters<typeof getBinding>[1],
): Promise<MonitoringResult> {
  // The snapshot fetch is UNCONDITIONAL: instance health gates EVERY verdict,
  // including for devices with no binding (HA down/auth-rejected is critical
  // even when nothing is bound — plan L96-97).
  let snapshot: HaStateObject[];
  try {
    snapshot = await client.getSnapshot();
  } catch (err) {
    const target = managementAddress ? ` (${managementAddress})` : '';
    if (err instanceof AuthError) {
      return {
        health: 'critical',
        message: `Home Assistant rejected the API token (HTTP ${err.status})${target} — check the bound secret.`,
        // No ha.* metrics; 'updates' key OMITTED (never wipe stored rows).
        metrics: {},
        metricDescriptors: HA_METRIC_DESCRIPTORS,
        // Additive fired check (device-health-catalog): rides alongside the
        // byte-identical verdict above — status mirrors `health`.
        checks: [{ id: HOMEASSISTANT_AUTHENTICATION.id, status: 'critical', message: `Home Assistant rejected the API token (HTTP ${err.status}).` }],
      };
    }
    const detail = err instanceof Error ? err.message : String(err);
    return {
      health: 'critical',
      message: `Home Assistant unreachable${target}: ${detail}`,
      metrics: {},
      metricDescriptors: HA_METRIC_DESCRIPTORS,
      // Additive fired check (device-health-catalog): the fetch-exception
      // site rides the collection check (ssh merge precedent) — status
      // mirrors `health`.
      checks: [{ id: HOMEASSISTANT_COLLECTION.id, status: 'critical', message: `Home Assistant unreachable${target}: ${detail}`.slice(0, 300) }],
    };
  }

  // Binding: {} when unbound (getBinding never throws).
  const binding = await getBinding(deviceId, store);

  const metrics: Record<string, unknown> = {};

  // system.swVersion — decision 8 (R3): emitted ONLY when the device has a
  // bound UPDATE entity whose snapshot state carries installed_version.
  // Otherwise the metric key is omitted (the webapp shows its placeholder).
  if (binding.updateEntityId) {
    const update = snapshot.find((s) => s.entity_id === binding.updateEntityId);
    const installed = update?.attributes?.installed_version;
    if (update && typeof installed === 'string' && installed !== '') {
      metrics['system.swVersion'] = installed;
    }
  }

  // >>> PHASE 4.2 — metrics['updates'] (UpdateRow[]) <<<
  // Emission semantics (plan L115):
  //  - update entity BOUND -> emit rows; an EMPTY array is the authoritative
  //    "checked, nothing to report" (the API wipes stored rows on
  //    present-but-empty, so [] must only ride on a healthy snapshot).
  //  - no update binding -> key OMITTED (the API keeps previously stored rows).
  //  - snapshot fetch failed -> already returned above with metrics {} (key
  //    OMITTED — a transport failure must never wipe stored rows).
  // The lookup resolves from the SAME snapshot fetched above (plan decision
  // 6): building the entity_id→state map costs no additional HTTP.
  if (binding.updateEntityId) {
    const byEntityId = new Map(snapshot.map((s) => [s.entity_id, s]));
    metrics['updates'] = updateRowsForBinding(binding, (id) => byEntityId.get(id) ?? null);
  }

  if (!binding.controlEntityId) {
    // No control entity bound at all: 'unknown' + placeholder ha.* metrics
    // (plan L98: "emit the three ha.* metrics with —/note values"). The
    // '—' em-dash is visually distinct from any real HA state, friendly name
    // or ISO timestamp, and matches the plan's chosen placeholder.
    // (system.swVersion may still be emitted above if an update entity is
    // bound — that is independent of the control-entity verdict. So is
    // metrics['updates']: an update-only binding still emits its rows here.)
    return {
      health: 'unknown',
      message: 'No entity bound for this device — bind a control entity to monitor it.',
      metrics: {
        ...metrics,
        'ha.state': '—',
        'ha.friendlyName': '—',
        'ha.lastChanged': '—',
      },
      metricDescriptors: HA_METRIC_DESCRIPTORS,
      // Additive fired check (device-health-catalog) — the series' ONLY
      // unknown-status check: status 'unknown' mirrors the verdict above
      // (wave-4 rule 4: never launder to warning/critical — an unbound device
      // is a configuration gap, not an outage).
      checks: [{ id: HOMEASSISTANT_ENTITY_BOUND.id, status: 'unknown', message: 'No entity bound for this device — bind a control entity to monitor it.' }],
    };
  }

  const control = snapshot.find((s) => s.entity_id === binding.controlEntityId);
  if (!control) {
    return {
      health: 'warning',
      message: `Bound entity ${binding.controlEntityId} is not registered in HA.`,
      metrics,
      metricDescriptors: HA_METRIC_DESCRIPTORS,
      // Additive fired check (device-health-catalog): rides alongside the
      // byte-identical verdict above — status mirrors `health`.
      checks: [{ id: HOMEASSISTANT_ENTITY_STATE.id, status: 'warning', message: `Bound entity ${binding.controlEntityId} is not registered in HA.` }],
    };
  }

  if (control.state === 'unavailable' || control.state === 'unknown') {
    // Entity exists but HA cannot report its state. Still emit ha.* metrics
    // (the entity IS registered — the state itself is the warning).
    return {
      health: 'warning',
      message: `Bound entity ${binding.controlEntityId} state is ${control.state}.`,
      metrics: {
        ...metrics,
        'ha.state': control.state,
        'ha.friendlyName': control.attributes?.friendly_name ?? binding.controlEntityId,
        'ha.lastChanged': control.last_changed,
      },
      metricDescriptors: HA_METRIC_DESCRIPTORS,
      // Additive fired check (device-health-catalog): rides alongside the
      // byte-identical verdict above — status mirrors `health`.
      checks: [{ id: HOMEASSISTANT_ENTITY_STATE.id, status: 'warning', message: `Bound entity ${binding.controlEntityId} state is ${control.state}.` }],
    };
  }

  return {
    health: 'ok',
    metrics: {
      ...metrics,
      'ha.state': formatEntityState(control),
      'ha.friendlyName': control.attributes?.friendly_name ?? binding.controlEntityId,
      'ha.lastChanged': control.last_changed,
    },
    metricDescriptors: HA_METRIC_DESCRIPTORS,
  };
}