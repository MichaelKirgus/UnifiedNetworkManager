/**
 * WLAN drift engine (Task 5 — plan 2026-12-18 wlan-ssid-surface-phase0).
 *
 * diffSnapshots compares two consecutive canonical snapshots (wlan/types.ts)
 * and produces a WlanDriftDiff: added/removed objects by identity id plus
 * field-level changes for objects present in both. The import service turns
 * each diff entry into an append-only wlanDriftEvents row.
 *
 * Identity ids (spec §5 — "the id a read emits is the id a future write path
 * would parse"):
 *   - SSID:          vendorSsidId (`wlan:<plugin>:<objectType>:<name>`)
 *   - radio profile: name
 *   - assignment:    composite `targetType|targetRef` (exported helper —
 *                    the DB unique key is (deviceId, targetType, targetRef),
 *                    so within one device snapshot the pair is the identity)
 *
 * The field-level skip list is purely defensive: the canonical record
 * interfaces carry no importedAt/updatedAt fields at all (those live on the
 * DB rows), and the snapshot-level capturedAt is never part of a family
 * diff. The list is word-list membership — no regex literals (write-pipeline
 * sanitizer rule).
 */

import type {
  WlanAssignmentRecord,
  WlanConfigSnapshot,
  WlanDriftDiff,
  WlanDriftFieldChange,
  WlanDriftItem,
  WlanRadioProfileRecord,
  WlanSsidRecord,
} from './types';

export type WlanDriftObjectType = WlanDriftFieldChange['objectType'];

/** Bookkeeping fields excluded from the field-level diff (defensive only). */
const SKIP_FIELDS = new Set(['importedAt', 'updatedAt', 'capturedAt']);

/** Assignment identity key — the within-snapshot half of the DB unique key. */
export function assignmentIdentityKey(
  record: Pick<WlanAssignmentRecord, 'targetType' | 'targetRef'>,
): string {
  return `${record.targetType}|${record.targetRef}`;
}

function ssidIdentity(record: WlanSsidRecord): string {
  return record.vendorSsidId;
}

function radioIdentity(record: WlanRadioProfileRecord): string {
  return record.name;
}

function ssidName(record: WlanSsidRecord): string {
  return record.name;
}

function radioName(record: WlanRadioProfileRecord): string {
  return record.name;
}

function assignmentName(record: WlanAssignmentRecord): string {
  return record.targetLabel ?? record.targetRef;
}

/**
 * Deep equality for record field values (primitives, string[], and flat
 * Record<string, string>). Object key order is not significant.
 */
function valuesEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((item, i) => valuesEqual(item, b[i]));
  }
  if (
    a !== null &&
    b !== null &&
    typeof a === 'object' &&
    typeof b === 'object' &&
    !Array.isArray(a) &&
    !Array.isArray(b)
  ) {
    const aRec = a as Record<string, unknown>;
    const bRec = b as Record<string, unknown>;
    const aKeys = Object.keys(aRec);
    if (aKeys.length !== Object.keys(bRec).length) return false;
    return aKeys.every(
      (k) => Object.prototype.hasOwnProperty.call(bRec, k) && valuesEqual(aRec[k], bRec[k]),
    );
  }
  return false;
}

/** Render a field value for the drift log (before/after are string|null). */
function stringifyValue(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string') return value;
  return JSON.stringify(value);
}

interface DiffSink {
  added: WlanDriftItem[];
  removed: WlanDriftItem[];
  changed: WlanDriftFieldChange[];
}

function diffFamily<T extends object>(
  prevRows: readonly T[],
  nextRows: readonly T[],
  objectType: WlanDriftObjectType,
  identity: (row: T) => string,
  displayName: (row: T) => string,
  sink: DiffSink,
): void {
  const prevById = new Map<string, T>();
  for (const row of prevRows) prevById.set(identity(row), row);
  const nextById = new Map<string, T>();
  for (const row of nextRows) nextById.set(identity(row), row);

  for (const [id, row] of nextById) {
    if (!prevById.has(id)) sink.added.push({ id, name: displayName(row) });
  }
  for (const [id, row] of prevById) {
    if (!nextById.has(id)) sink.removed.push({ id, name: displayName(row) });
  }
  for (const [id, prevRow] of prevById) {
    const nextRow = nextById.get(id);
    if (!nextRow) continue;
    const prevRec = prevRow as Record<string, unknown>;
    const nextRec = nextRow as Record<string, unknown>;
    const fields = new Set([...Object.keys(prevRec), ...Object.keys(nextRec)]);
    for (const field of fields) {
      if (SKIP_FIELDS.has(field)) continue;
      const before = prevRec[field];
      const after = nextRec[field];
      if (!valuesEqual(before, after)) {
        sink.changed.push({
          objectType,
          objectName: displayName(nextRow),
          field,
          before: stringifyValue(before),
          after: stringifyValue(after),
        });
      }
    }
  }
}

/**
 * Diff two consecutive WLAN snapshots.
 *
 * `total` = added + removed + changed (changed counts individual field
 * changes), matching the wlanImports.drift summary semantics.
 *
 * First import: pass an empty snapshot as `prev` (the import service does
 * this when no prior successful import exists) and everything lands in
 * `added`.
 */
export function diffSnapshots(prev: WlanConfigSnapshot, next: WlanConfigSnapshot): WlanDriftDiff {
  const sink: DiffSink = { added: [], removed: [], changed: [] };
  diffFamily(prev.ssids, next.ssids, 'ssid', ssidIdentity, ssidName, sink);
  diffFamily(prev.radioProfiles, next.radioProfiles, 'radioProfile', radioIdentity, radioName, sink);
  diffFamily(
    prev.assignments,
    next.assignments,
    'assignment',
    assignmentIdentityKey,
    assignmentName,
    sink,
  );
  return {
    added: sink.added,
    removed: sink.removed,
    changed: sink.changed,
    total: sink.added.length + sink.removed.length + sink.changed.length,
  };
}

/**
 * Resolve the family for an added/removed drift item.
 *
 * WlanDriftItem carries only { id, name } (frozen Task 4 type), but
 * wlanDriftEvents.objectType requires the family. Membership against the two
 * snapshots the diff was computed from is deterministic: SSID ids are
 * namespaced (`wlan:...`), assignment ids are `targetType|targetRef` pairs,
 * everything else is a radio profile.
 */
export function driftItemObjectType(
  id: string,
  prev: WlanConfigSnapshot,
  next: WlanConfigSnapshot,
): WlanDriftObjectType {
  const inSsids =
    prev.ssids.some((row) => row.vendorSsidId === id) ||
    next.ssids.some((row) => row.vendorSsidId === id);
  if (inSsids) return 'ssid';
  const inAssignments =
    prev.assignments.some((row) => assignmentIdentityKey(row) === id) ||
    next.assignments.some((row) => assignmentIdentityKey(row) === id);
  if (inAssignments) return 'assignment';
  return 'radioProfile';
}