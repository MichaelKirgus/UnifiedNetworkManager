/**
 * Task 4.1 — pure HA-update-entity → UpdateRow mapping tests (src/updates.ts).
 *
 * No HTTP, no mocks: updateRowsForBinding is a pure function fed a binding
 * and a getState callback over in-memory HaStateObject fixtures.
 *
 * Emission semantics (plan L115 + ruling): bound + state 'on' → exactly one
 * row; state anything else ('off'/'unavailable'/'unknown'), missing entity
 * (getState → null) or no updateEntityId in the binding → []. Availability
 * comes from HA's state, NEVER from version math (decision 4).
 */

import type { UpdateRow } from '@unm/plugin-sdk';
import type { HaEntityBinding } from '../src/bindings';
import type { HaStateObject } from '../src/client';
import { updateRowsForBinding } from '../src/updates';

// --- Fixtures ------------------------------------------------------------------

const ENTITY_ID = 'update.espressif_ota';

function makeState(overrides: Partial<HaStateObject> & { attributes?: Record<string, unknown> }): HaStateObject {
  return {
    entity_id: ENTITY_ID,
    state: 'on',
    attributes: {},
    last_changed: '2026-12-05T12:00:00+00:00',
    last_updated: '2026-12-05T12:00:00+00:00',
    ...overrides,
  };
}

function makeBinding(updateEntityId?: string): HaEntityBinding {
  const b: HaEntityBinding = {};
  if (updateEntityId !== undefined) b.updateEntityId = updateEntityId;
  return b;
}

/** getState over a single-entity snapshot map; unknown id → null. */
function stateFor(states: HaStateObject[]): (id: string) => HaStateObject | null {
  return (id) => states.find((s) => s.entity_id === id) ?? null;
}

// --- Tests ---------------------------------------------------------------------

describe('updateRowsForBinding', () => {
  it('maps an on-state entity to one fully-populated row', () => {
    const state = makeState({
      attributes: {
        device_class: 'firmware',
        installed_version: '1.4.2',
        latest_version: '1.5.0',
        release_summary: 'Fixes OTA retry logic',
        release_url: 'https://example.invalid/releases/1.5.0',
        title: 'Espressif OTA 1.5.0',
        skipped_version: '1.4.5',
        in_progress: false,
        update_percentage: 0,
        auto_update: true,
      },
    });

    const rows = updateRowsForBinding(makeBinding(ENTITY_ID), stateFor([state]));

    expect(rows).toHaveLength(1);
    const row: UpdateRow = rows[0];
    expect(row.name).toBe(ENTITY_ID);
    expect(row.kind).toBe('firmware');
    expect(row.currentVersion).toBe('1.4.2');
    expect(row.latestVersion).toBe('1.5.0');
    expect(row.available).toBe(true);
    expect(row.rebootRequired).toBe(true);
    expect(row.releaseNotes).toBe('Fixes OTA retry logic');
    expect(row.releaseNotesUrl).toBe('https://example.invalid/releases/1.5.0');
    expect(row.extra).toEqual({
      title: 'Espressif OTA 1.5.0',
      skippedVersion: '1.4.5',
      inProgress: false,
      updatePercentage: 0,
      autoUpdate: true,
    });
    expect(row.applyActionId).toBe('ha.update.install');
    expect(row.applyInput).toEqual({ entityId: ENTITY_ID });
  });

  it('lets state beat version math: installed 2.0 / latest 1.9 + state on → available:true with applyActionId', () => {
    const state = makeState({
      attributes: { installed_version: '2.0', latest_version: '1.9' },
    });

    const rows = updateRowsForBinding(makeBinding(ENTITY_ID), stateFor([state]));

    expect(rows).toHaveLength(1);
    expect(rows[0].available).toBe(true); // version math would wrongly say false
    expect(rows[0].currentVersion).toBe('2.0');
    expect(rows[0].latestVersion).toBe('1.9');
    expect(rows[0].applyActionId).toBe('ha.update.install');
    expect(rows[0].applyInput).toEqual({ entityId: ENTITY_ID });
  });

  it('returns [] for the SAME version fixture with state off (authoritative empty)', () => {
    const state = makeState({
      state: 'off',
      attributes: { installed_version: '2.0', latest_version: '1.9' },
    });

    expect(updateRowsForBinding(makeBinding(ENTITY_ID), stateFor([state]))).toEqual([]);
  });

  it.each(['off', 'unavailable', 'unknown'])('returns [] for state %s', (s) => {
    const state = makeState({
      state: s,
      attributes: { installed_version: '1.0', latest_version: '2.0' },
    });
    expect(updateRowsForBinding(makeBinding(ENTITY_ID), stateFor([state]))).toEqual([]);
  });

  it('returns [] when the entity is missing from the snapshot (getState → null)', () => {
    expect(updateRowsForBinding(makeBinding(ENTITY_ID), stateFor([]))).toEqual([]);
  });

  it('returns [] when the binding has no updateEntityId', () => {
    const state = makeState({ attributes: { installed_version: '1.0', latest_version: '2.0' } });
    expect(updateRowsForBinding(makeBinding(undefined), stateFor([state]))).toEqual([]);
  });

  describe('kind mapping', () => {
    function rowFor(deviceClass?: unknown): UpdateRow {
      const attrs: Record<string, unknown> = { installed_version: '1.0', latest_version: '2.0' };
      if (deviceClass !== undefined) attrs['device_class'] = deviceClass;
      const state = makeState({ attributes: attrs });
      const rows = updateRowsForBinding(makeBinding(ENTITY_ID), stateFor([state]));
      expect(rows).toHaveLength(1);
      return rows[0];
    }

    it("device_class 'firmware' → 'firmware'", () => {
      expect(rowFor('firmware').kind).toBe('firmware');
    });

    it("arbitrary device_class strings pass through (plan table; SDK kind accepts custom strings)", () => {
      // 'system' is not in the SDK union — UpdateRow.kind is
      // `UpdateKind | (string & {})`, so it is accepted verbatim.
      expect(rowFor('system').kind).toBe('system');
    });

    it('absent device_class → app', () => {
      expect(rowFor(undefined).kind).toBe('app');
    });

    it('non-string device_class → app', () => {
      expect(rowFor(42).kind).toBe('app');
    });
  });

  it('truncates release_summary to exactly 2048 chars', () => {
    const state = makeState({
      attributes: {
        installed_version: '1.0',
        latest_version: '2.0',
        release_summary: 'x'.repeat(3000),
      },
    });

    const rows = updateRowsForBinding(makeBinding(ENTITY_ID), stateFor([state]));

    expect(rows).toHaveLength(1);
    expect(rows[0].releaseNotes).toHaveLength(2048);
    expect(rows[0].releaseNotes).toBe('x'.repeat(2048));
  });

  it('gates applyActionId: on + no latest_version → row without applyActionId/applyInput', () => {
    const state = makeState({
      attributes: { installed_version: '1.4.2', release_summary: 'notes' },
    });

    const rows = updateRowsForBinding(makeBinding(ENTITY_ID), stateFor([state]));

    expect(rows).toHaveLength(1);
    expect(rows[0].available).toBe(true); // state on still means available
    expect(rows[0].applyActionId).toBeUndefined();
    expect('applyActionId' in rows[0]).toBe(false); // key absent, not undefined-valued
    expect('applyInput' in rows[0]).toBe(false);
  });

  it('gates applyActionId: on + latest_version → applyActionId + applyInput {entityId}', () => {
    const state = makeState({
      attributes: { installed_version: '1.4.2', latest_version: '1.5.0' },
    });

    const rows = updateRowsForBinding(makeBinding(ENTITY_ID), stateFor([state]));

    expect(rows).toHaveLength(1);
    expect(rows[0].applyActionId).toBe('ha.update.install');
    expect(rows[0].applyInput).toEqual({ entityId: ENTITY_ID });
  });

  it('omits absent optional fields entirely (no empty strings, no nulls, no undefined members)', () => {
    const state = makeState({ attributes: { title: 'Bare update' } });

    const rows = updateRowsForBinding(makeBinding(ENTITY_ID), stateFor([state]));

    expect(rows).toHaveLength(1);
    const row = rows[0];
    expect('currentVersion' in row).toBe(false);
    expect('latestVersion' in row).toBe(false);
    expect('releaseNotes' in row).toBe(false);
    expect('releaseNotesUrl' in row).toBe(false);
    expect(row.extra).toEqual({ title: 'Bare update' });
  });

  it('extra omits undefined members (skippedVersion/inProgress/updatePercentage/autoUpdate absent)', () => {
    const state = makeState({
      attributes: {
        title: 'Espressif OTA',
        skipped_version: '1.4.5',
        // in_progress / update_percentage / auto_update deliberately absent
      },
    });

    const rows = updateRowsForBinding(makeBinding(ENTITY_ID), stateFor([state]));

    expect(rows).toHaveLength(1);
    expect(rows[0].extra).toEqual({ title: 'Espressif OTA', skippedVersion: '1.4.5' });
  });

  it('maps HA snake_case attribute keys to camelCase extra members (real wire shape)', () => {
    // HA's wire format is snake_case (plan mapping table / REST API); the
    // UpdateRow extra members are camelCase. This fixture proves the
    // snake_case → camelCase translation explicitly.
    const state = makeState({
      attributes: {
        latest_version: '2.0',
        skipped_version: '1.9',
        in_progress: true,
        update_percentage: 42,
        auto_update: true,
      },
    });

    const rows = updateRowsForBinding(makeBinding(ENTITY_ID), stateFor([state]));

    expect(rows).toHaveLength(1);
    expect(rows[0].extra).toEqual({
      skippedVersion: '1.9',
      inProgress: true,
      updatePercentage: 42,
      autoUpdate: true,
    });
  });

  it('omits extra entirely when no extra member is present', () => {
    const state = makeState({
      attributes: { installed_version: '1.0', latest_version: '2.0' },
    });

    const rows = updateRowsForBinding(makeBinding(ENTITY_ID), stateFor([state]));

    expect(rows).toHaveLength(1);
    expect('extra' in rows[0]).toBe(false);
  });
});