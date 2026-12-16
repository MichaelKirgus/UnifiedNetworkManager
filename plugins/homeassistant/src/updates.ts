/**
 * Task 4.1 — pure Home Assistant update-entity → UpdateRow mapping.
 *
 * One bound HA update entity ('update.*' domain) maps to ONE UpdateRow when
 * and only when its state is exactly 'on' (HA's authoritative availability
 * signal — decision 4; version math is never consulted). Every other case —
 * no updateEntityId in the binding, entity missing from the snapshot, or
 * state 'off'/'unavailable'/'unknown' — yields [] (an authoritative empty).
 *
 * Emission semantics (plan L115): bound+on → one row; bound+off → [];
 * no binding / fetch failure → the CALLER's concern (monitoring, task 4.2);
 * this function just returns [].
 *
 * Pure function: no HTTP, no store, no side effects. Optional fields are
 * OMITTED (key absent) when the source attribute is missing — never
 * empty strings or nulls.
 */

import type { UpdateRow } from '@unm/plugin-sdk';
import type { HaEntityBinding } from './bindings';
import type { HaStateObject } from './client';

/** Max chars of release_summary propagated into UpdateRow.releaseNotes. */
const RELEASE_NOTES_MAX_CHARS = 2048;

/** Catalog action id for installing an HA update (this plugin's catalog). */
export const HA_UPDATE_INSTALL_ACTION_ID = 'ha.update.install';

/** Read a string attribute, or undefined when absent/non-string (never ''). */
function strAttr(attributes: Record<string, unknown>, key: string): string | undefined {
  const v = attributes[key];
  return typeof v === 'string' && v !== '' ? v : undefined;
}

/** Read a boolean attribute, or undefined when absent/non-boolean. */
function boolAttr(attributes: Record<string, unknown>, key: string): boolean | undefined {
  const v = attributes[key];
  return typeof v === 'boolean' ? v : undefined;
}

/**
 * Map the device's bound HA update entity to Updates-page rows.
 *
 * @param binding  the device's HaEntityBinding (src/bindings.ts)
 * @param getState resolves one entity from the CURRENT snapshot; null when
 *                 the entity is missing (no extra HTTP is ever performed)
 */
export function updateRowsForBinding(
  binding: HaEntityBinding,
  getState: (id: string) => HaStateObject | null,
): UpdateRow[] {
  const entityId = binding?.updateEntityId;
  if (typeof entityId !== 'string' || entityId === '') return [];

  const state = getState(entityId);
  if (!state) return []; // entity missing from the snapshot

  // HA is authoritative (decision 4): only state 'on' means an update is
  // available. Anything else (off/unavailable/unknown) emits nothing.
  if (state.state !== 'on') return [];

  const attrs = state.attributes ?? {};
  const latestVersion = strAttr(attrs, 'latest_version');

  // kind: 'firmware' when device_class === 'firmware', else the device_class
  // string, else 'app' (plan mapping table).
  const deviceClass = strAttr(attrs, 'device_class');
  const kind: UpdateRow['kind'] =
    deviceClass === 'firmware' ? 'firmware' : (deviceClass ?? 'app');

  // extra: {title, skippedVersion?, inProgress?, updatePercentage?, autoUpdate?}
  // — omit undefined members; omit extra entirely when nothing is present.
  // SOURCE attribute keys are HA's snake_case wire format (plan mapping
  // table / HA REST API); OUTPUT keys stay camelCase per the SDK's extra.
  const extra: Record<string, unknown> = {};
  const title = strAttr(attrs, 'title');
  if (title !== undefined) extra['title'] = title;
  const skippedVersion = strAttr(attrs, 'skipped_version');
  if (skippedVersion !== undefined) extra['skippedVersion'] = skippedVersion;
  const inProgress = boolAttr(attrs, 'in_progress');
  if (inProgress !== undefined) extra['inProgress'] = inProgress;
  const updatePercentage = attrs['update_percentage'];
  if (typeof updatePercentage === 'number') extra['updatePercentage'] = updatePercentage;
  const autoUpdate = boolAttr(attrs, 'auto_update');
  if (autoUpdate !== undefined) extra['autoUpdate'] = autoUpdate;

  const releaseSummary = strAttr(attrs, 'release_summary');
  const releaseUrl = strAttr(attrs, 'release_url');
  const installedVersion = strAttr(attrs, 'installed_version');

  const row: UpdateRow = {
    name: state.entity_id, // stable identity
    // Plan mapping table passes device_class strings through verbatim; the
    // SDK's UpdateRow.kind is `UpdateKind | (string & {})` so arbitrary
    // strings type-check without a cast (unknown classes are NOT coerced
    // to 'app').
    kind,
    available: true, // state === 'on' — checked above
    // Conservative: HA does not report whether an update needs a reboot.
    rebootRequired: true,
    // applyActionId ONLY when available AND latest_version is present;
    // applyInput carries the entity id explicitly (Updates page prefill).
    ...(latestVersion !== undefined
      ? {
          applyActionId: HA_UPDATE_INSTALL_ACTION_ID,
          applyInput: { entityId: state.entity_id },
        }
      : {}),
    ...(installedVersion !== undefined ? { currentVersion: installedVersion } : {}),
    ...(latestVersion !== undefined ? { latestVersion } : {}),
    ...(releaseSummary !== undefined
      ? { releaseNotes: releaseSummary.slice(0, RELEASE_NOTES_MAX_CHARS) }
      : {}),
    ...(releaseUrl !== undefined ? { releaseNotesUrl: releaseUrl } : {}),
    ...(Object.keys(extra).length > 0 ? { extra } : {}),
  };

  return [row];
}