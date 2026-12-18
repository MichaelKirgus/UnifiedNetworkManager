/**
 * WLAN import service (Task 5 — plan 2026-12-18 wlan-ssid-surface-phase0).
 *
 * runWlanImport reads a device's LANCOM WLC WLAN configuration through the
 * lancom-lcos plugin (`wlan.wlc.read` — read-only; phase 0 never writes
 * device config), maps it with the Task 4 mapper, and mirrors it into the
 * canonical wlan_* tables inside ONE transaction:
 *
 *   1. in-flight guard (module-level Map keyed by deviceId; a duplicate call
 *      for the same device rejects while an import is running);
 *   2. resolve the lancom-lcos plugin by NAME from the device's assignments
 *      (plan rule: never hardcode a plugin UUID);
 *   3. dispatchPluginAction(deviceId, pluginId, 'wlan.wlc.read', {}, 120_000);
 *   4. mapWlcReadDetails → transaction: upsert each family, delete rows for
 *      the device absent from the new read, insert the wlanImports row
 *      (snapshot = full canonical payload = drift baseline), insert
 *      wlanDriftEvents from diffSnapshots(prev, next);
 *   5. return { importId, status, counts, drift, capturedAt } (+ error).
 *
 * Failure semantics: dispatch failure, empty payload, or an unexpected
 * exception → a wlanImports row with status 'failed' + sanitized error text
 * (class/ids only — never payload material); canonical tables untouched.
 * Logs carry counts/ids only — never payloads (repo rule: never log secrets).
 *
 * Storage note: wlanImports.drift stores the WlanDriftDiff shape from
 * wlan/types.ts per the Task 5 brief ruling (the schema's local
 * WlanDriftSummary alias stays untouched; the jsonb column accepts the
 * value via a localized cast — recorded as a deviation in the report).
 */

import { and, asc, eq, inArray, notInArray, sql } from 'drizzle-orm';
import { v4 as uuidv4 } from 'uuid';

import { db } from '../db';
import * as schema from '../db/schema';
import { dispatchPluginAction } from '../utils/pluginDispatch';
import { mapWlcReadDetails, type WlcWlanReadDetails } from './lancomMapper';
import type { WlanConfigSnapshot, WlanDriftDiff } from './types';
import { assignmentIdentityKey, diffSnapshots, driftItemObjectType } from './drift';

const READ_ACTION = 'wlan.wlc.read';
const READ_TIMEOUT_MS = 120_000;

/**
 * Word-list membership markers for the LANCOM LCOS plugin name — no regex
 * literals (write-pipeline sanitizer rule). The stored plugins.name is the
 * advertised display name and multi-instance names carry a " (instanceId)"
 * suffix, so matching is containment-based; the marker pair also excludes
 * sibling families (LX-Series, SX-Series).
 */
const WLAN_PLUGIN_NAME_MARKERS = ['lancom', 'lcos'] as const;

export interface WlanImportSummary {
  importId: string;
  status: 'ok' | 'failed';
  /** Per-family row counts; null on failed imports. */
  counts: { ssids: number; radioProfiles: number; assignments: number } | null;
  /** Drift vs. the previous successful import (WlanDriftDiff shape); null on failed imports. */
  drift: WlanDriftDiff | null;
  capturedAt: string | null;
  /** Sanitized failure text (class/ids only); null on success. */
  error: string | null;
}

type WlanImportsInsert = typeof schema.wlanImports.$inferInsert;
type DriftEventRow = typeof schema.wlanDriftEvents.$inferInsert;

const inFlight = new Map<string, Promise<WlanImportSummary>>();

/**
 * Import the device's WLAN configuration from its LANCOM WLC.
 *
 * Rejects (without touching the DB) if an import for the same deviceId is
 * already in flight. Every other failure resolves with status 'failed' —
 * the returned summary always describes a persisted wlanImports row.
 */
export function runWlanImport(input: {
  deviceId: string;
  actor?: string | null;
}): Promise<WlanImportSummary> {
  const { deviceId } = input;
  if (inFlight.has(deviceId)) {
    return Promise.reject(new Error(`wlan import already in flight for device ${deviceId}`));
  }
  const run = doRunWlanImport(input);
  inFlight.set(deviceId, run);
  const settled = run.finally(() => {
    if (inFlight.get(deviceId) === run) inFlight.delete(deviceId);
  });
  return settled;
}

async function doRunWlanImport(input: {
  deviceId: string;
  actor?: string | null;
}): Promise<WlanImportSummary> {
  const { deviceId, actor } = input;
  const importId = uuidv4();
  try {
    // 1. Resolve the LANCOM LCOS plugin assigned to this device (by name).
    const pluginId = await resolveWlanPluginId(deviceId);
    if (!pluginId) {
      return await persistFailure(
        deviceId,
        importId,
        actor,
        `no lancom-lcos plugin assignment for device ${deviceId}`,
      );
    }

    // 2. Read-only dispatch — best-effort helper, never throws.
    const res = await dispatchPluginAction(deviceId, pluginId, READ_ACTION, {}, READ_TIMEOUT_MS);
    if (!res.ok) {
      return await persistFailure(
        deviceId,
        importId,
        actor,
        `${READ_ACTION} dispatch failed for device ${deviceId}`,
      );
    }

    // 3. Map the plugin details into the canonical snapshot.
    const details = extractWlcReadDetails(res.result);
    const snapshot = mapWlcReadDetails(deviceId, details);
    if (
      snapshot.ssids.length === 0 &&
      snapshot.radioProfiles.length === 0 &&
      snapshot.assignments.length === 0
    ) {
      // Broken-read protection: never mirror-wipe the canonical tables on an
      // empty payload.
      return await persistFailure(
        deviceId,
        importId,
        actor,
        `${READ_ACTION} returned an empty WLAN snapshot for device ${deviceId}`,
      );
    }
    if (details.warnings.length > 0) {
      // Table-level read problems are informational; log the count only.
      console.warn(
        `[wlan-import] device=${deviceId} import=${importId} read warnings: ${details.warnings.length}`,
      );
    }

    // 4. Drift baseline: the most recent successful import for this device.
    const prevSnapshot = await loadPrevSnapshot(deviceId);
    const baseline = prevSnapshot ?? emptySnapshot(deviceId);
    const drift = diffSnapshots(baseline, snapshot);

    // 5. Single transaction: upserts + stale deletes + import row + events.
    await persistSuccess(deviceId, importId, actor, snapshot, baseline, drift);

    // 6. Success — counts/ids only, never payloads.
    console.log(
      `[wlan-import] device=${deviceId} import=${importId} status=ok ` +
        `ssids=${snapshot.ssids.length} radioProfiles=${snapshot.radioProfiles.length} ` +
        `assignments=${snapshot.assignments.length} ` +
        `drift=+${drift.added.length}/-${drift.removed.length}/~${drift.changed.length}`,
    );
    return {
      importId,
      status: 'ok',
      counts: {
        ssids: snapshot.ssids.length,
        radioProfiles: snapshot.radioProfiles.length,
        assignments: snapshot.assignments.length,
      },
      drift,
      capturedAt: snapshot.capturedAt || null,
      error: null,
    };
  } catch (err) {
    // Class/ids only — never embed the raw message (DB errors can echo row
    // values) and never payload material.
    return await persistFailure(
      deviceId,
      importId,
      actor,
      `wlan import failed for device ${deviceId}: ${errorClassOf(err)}`,
    );
  }
}

/**
 * Resolve the lancom-lcos plugin id from the device's assignments — by NAME
 * (plan rule: never hardcode a plugin UUID), mirroring the diagnostics
 * broker's device → assignments → plugins idiom. Returns null when the
 * device has no matching assignment.
 */
async function resolveWlanPluginId(deviceId: string): Promise<string | null> {
  const assignments = await db.query.devicePlugins.findMany({
    where: eq(schema.devicePlugins.deviceId, deviceId),
    orderBy: [asc(schema.devicePlugins.order), asc(schema.devicePlugins.createdAt)],
  });
  if (assignments.length === 0) return null;
  const pluginRows = await db.query.plugins.findMany({
    where: inArray(schema.plugins.id, assignments.map((a) => a.pluginId)),
  });
  for (const row of pluginRows) {
    const lower = row.name.toLowerCase();
    if (WLAN_PLUGIN_NAME_MARKERS.every((marker) => lower.includes(marker))) {
      return row.id;
    }
  }
  return null;
}

/**
 * The dispatch result carries the plugin's ActionResult; wlan.wlc.read nests
 * the payload under `details` (same convention as the automations container
 * reads). Accept a bare payload defensively — the mapper is total by
 * contract, so a wrong shape yields an empty snapshot that the empty-payload
 * guard turns into a failed import, never a wipe.
 */
function extractWlcReadDetails(result: Record<string, unknown> | undefined): WlcWlanReadDetails {
  const nested = (result as { details?: unknown } | undefined)?.details;
  const candidate = nested ?? result;
  return (candidate ?? {}) as WlcWlanReadDetails;
}

/** Most recent successful import's snapshot for this device, or null. */
async function loadPrevSnapshot(deviceId: string): Promise<WlanConfigSnapshot | null> {
  const rows = await db.query.wlanImports.findMany({
    where: and(
      eq(schema.wlanImports.deviceId, deviceId),
      eq(schema.wlanImports.status, 'ok'),
    ),
  });
  let best: { importedAt: number; snapshot: WlanConfigSnapshot } | null = null;
  for (const row of rows) {
    const parsed = parseSnapshot(row.snapshot);
    if (!parsed) continue;
    if (!best || row.importedAt > best.importedAt) {
      best = { importedAt: row.importedAt, snapshot: parsed };
    }
  }
  return best?.snapshot ?? null;
}

function parseSnapshot(raw: unknown): WlanConfigSnapshot | null {
  if (!raw || typeof raw !== 'object') return null;
  const candidate = raw as { ssids?: unknown; radioProfiles?: unknown; assignments?: unknown };
  if (
    !Array.isArray(candidate.ssids) ||
    !Array.isArray(candidate.radioProfiles) ||
    !Array.isArray(candidate.assignments)
  ) {
    return null;
  }
  return raw as WlanConfigSnapshot;
}

function emptySnapshot(deviceId: string): WlanConfigSnapshot {
  return {
    deviceId,
    source: READ_ACTION,
    capturedAt: '',
    ssids: [],
    radioProfiles: [],
    assignments: [],
  };
}

/** Persist a failed import row (outside any transaction) + summary. */
async function persistFailure(
  deviceId: string,
  importId: string,
  actor: string | null | undefined,
  error: string,
): Promise<WlanImportSummary> {
  try {
    await db.insert(schema.wlanImports).values({
      id: importId,
      deviceId,
      importedAt: Date.now(),
      importedBy: actor ?? null,
      status: 'failed',
      counts: null,
      snapshot: null,
      drift: null,
      error,
    });
  } catch (err) {
    // Never let failure-persistence mask the original failure; class only.
    console.error(
      `[wlan-import] device=${deviceId} import=${importId} failed-row persistence error: ${errorClassOf(err)}`,
    );
  }
  console.error(`[wlan-import] device=${deviceId} import=${importId} status=failed error="${error}"`);
  return { importId, status: 'failed', counts: null, drift: null, capturedAt: null, error };
}

/** The one transaction: upserts + stale deletes + import row + drift events. */
async function persistSuccess(
  deviceId: string,
  importId: string,
  actor: string | null | undefined,
  snapshot: WlanConfigSnapshot,
  baseline: WlanConfigSnapshot,
  drift: WlanDriftDiff,
): Promise<void> {
  const nowMs = Date.now();
  const keptSsidIds = snapshot.ssids.map((s) => s.vendorSsidId);
  const keptRadioNames = snapshot.radioProfiles.map((r) => r.name);
  const keptAssignmentKeys = snapshot.assignments.map((a) => assignmentIdentityKey(a));
  // Composite assignment key — mirrors drift.ts assignmentIdentityKey and
  // the DB unique key (deviceId, targetType, targetRef).
  const assignmentKeySql = sql`${schema.wlanAssignments.targetType} || '|' || ${schema.wlanAssignments.targetRef}`;

  await db.transaction(async (tx) => {
    // --- SSIDs: upsert on (deviceId, vendorSsidId), then delete stale. ---
    if (snapshot.ssids.length > 0) {
      await tx
        .insert(schema.wlanSsids)
        .values(
          snapshot.ssids.map((s) => ({
            id: uuidv4(),
            deviceId,
            vendorSsidId: s.vendorSsidId,
            name: s.name,
            enabled: s.enabled,
            hidden: s.hidden,
            bands: s.bands,
            vlanMode: s.vlanMode,
            vlanId: s.vlanId,
            tunnelMode: s.tunnelMode,
            security: s.security,
            wpaVersions: s.wpaVersions,
            radiusProfile: s.radiusProfile,
            clientIsolation: s.clientIsolation,
            maxClients: s.maxClients,
            minRssi: s.minRssi,
            disassocRssi: s.disassocRssi,
            timeframe: s.timeframe,
            rawName: s.rawName,
            vendorExt: s.vendorExt,
            importedAt: nowMs,
            updatedAt: nowMs,
          })),
        )
        .onConflictDoUpdate({
          target: [schema.wlanSsids.deviceId, schema.wlanSsids.vendorSsidId],
          set: {
            name: sql`excluded."name"`,
            enabled: sql`excluded."enabled"`,
            hidden: sql`excluded."hidden"`,
            bands: sql`excluded."bands"`,
            vlanMode: sql`excluded."vlanMode"`,
            vlanId: sql`excluded."vlanId"`,
            tunnelMode: sql`excluded."tunnelMode"`,
            security: sql`excluded."security"`,
            wpaVersions: sql`excluded."wpaVersions"`,
            radiusProfile: sql`excluded."radiusProfile"`,
            clientIsolation: sql`excluded."clientIsolation"`,
            maxClients: sql`excluded."maxClients"`,
            minRssi: sql`excluded."minRssi"`,
            disassocRssi: sql`excluded."disassocRssi"`,
            timeframe: sql`excluded."timeframe"`,
            rawName: sql`excluded."rawName"`,
            vendorExt: sql`excluded."vendorExt"`,
            importedAt: sql`excluded."importedAt"`,
            updatedAt: sql`excluded."updatedAt"`,
          },
        });
      await tx
        .delete(schema.wlanSsids)
        .where(
          and(
            eq(schema.wlanSsids.deviceId, deviceId),
            notInArray(schema.wlanSsids.vendorSsidId, keptSsidIds),
          ),
        );
    } else {
      // Mirror semantics: the read is authoritative for the device.
      await tx.delete(schema.wlanSsids).where(eq(schema.wlanSsids.deviceId, deviceId));
    }

    // --- Radio profiles: upsert on (deviceId, name), then delete stale. ---
    if (snapshot.radioProfiles.length > 0) {
      await tx
        .insert(schema.wlanRadioProfiles)
        .values(
          snapshot.radioProfiles.map((r) => ({
            id: uuidv4(),
            deviceId,
            name: r.name,
            country: r.country,
            channelProfile: r.channelProfile,
            mgmtVlanId: r.mgmtVlanId,
            clientSteering: r.clientSteering,
            txPower: r.txPower,
            bandsEnabled: r.bandsEnabled,
            rawName: r.rawName,
            vendorExt: r.vendorExt,
            importedAt: nowMs,
          })),
        )
        .onConflictDoUpdate({
          target: [schema.wlanRadioProfiles.deviceId, schema.wlanRadioProfiles.name],
          set: {
            country: sql`excluded."country"`,
            channelProfile: sql`excluded."channelProfile"`,
            mgmtVlanId: sql`excluded."mgmtVlanId"`,
            clientSteering: sql`excluded."clientSteering"`,
            txPower: sql`excluded."txPower"`,
            bandsEnabled: sql`excluded."bandsEnabled"`,
            rawName: sql`excluded."rawName"`,
            vendorExt: sql`excluded."vendorExt"`,
            importedAt: sql`excluded."importedAt"`,
          },
        });
      await tx
        .delete(schema.wlanRadioProfiles)
        .where(
          and(
            eq(schema.wlanRadioProfiles.deviceId, deviceId),
            notInArray(schema.wlanRadioProfiles.name, keptRadioNames),
          ),
        );
    } else {
      await tx
        .delete(schema.wlanRadioProfiles)
        .where(eq(schema.wlanRadioProfiles.deviceId, deviceId));
    }

    // --- Assignments: upsert on (deviceId, targetType, targetRef). ---
    if (snapshot.assignments.length > 0) {
      await tx
        .insert(schema.wlanAssignments)
        .values(
          snapshot.assignments.map((a) => ({
            id: uuidv4(),
            deviceId,
            targetType: a.targetType,
            targetRef: a.targetRef,
            targetLabel: a.targetLabel,
            profileName: a.profileName,
            ssidRefs: a.ssidRefs,
            radioProfileName: a.radioProfileName,
            apActive: a.apActive,
            importedAt: nowMs,
          })),
        )
        .onConflictDoUpdate({
          target: [
            schema.wlanAssignments.deviceId,
            schema.wlanAssignments.targetType,
            schema.wlanAssignments.targetRef,
          ],
          set: {
            targetLabel: sql`excluded."targetLabel"`,
            profileName: sql`excluded."profileName"`,
            ssidRefs: sql`excluded."ssidRefs"`,
            radioProfileName: sql`excluded."radioProfileName"`,
            apActive: sql`excluded."apActive"`,
            importedAt: sql`excluded."importedAt"`,
          },
        });
      await tx
        .delete(schema.wlanAssignments)
        .where(
          and(
            eq(schema.wlanAssignments.deviceId, deviceId),
            notInArray(assignmentKeySql, keptAssignmentKeys),
          ),
        );
    } else {
      await tx
        .delete(schema.wlanAssignments)
        .where(eq(schema.wlanAssignments.deviceId, deviceId));
    }

    // --- wlanImports row: the drift baseline + counts + drift summary. ---
    await tx.insert(schema.wlanImports).values({
      id: importId,
      deviceId,
      importedAt: nowMs,
      importedBy: actor ?? null,
      status: 'ok',
      counts: {
        ssids: snapshot.ssids.length,
        radioProfiles: snapshot.radioProfiles.length,
        assignments: snapshot.assignments.length,
      },
      snapshot: snapshot as unknown as WlanImportsInsert['snapshot'],
      drift: drift as unknown as WlanImportsInsert['drift'],
      error: null,
    });

    // --- wlanDriftEvents: append-only, one row per diff entry. ---
    const eventRows: DriftEventRow[] = [];
    for (const item of drift.added) {
      eventRows.push({
        id: uuidv4(),
        tsMs: nowMs,
        deviceId,
        importId,
        kind: 'added',
        objectType: driftItemObjectType(item.id, baseline, snapshot),
        objectName: item.name,
        field: null,
        before: null,
        after: null,
      });
    }
    for (const item of drift.removed) {
      eventRows.push({
        id: uuidv4(),
        tsMs: nowMs,
        deviceId,
        importId,
        kind: 'removed',
        objectType: driftItemObjectType(item.id, baseline, snapshot),
        objectName: item.name,
        field: null,
        before: null,
        after: null,
      });
    }
    for (const change of drift.changed) {
      eventRows.push({
        id: uuidv4(),
        tsMs: nowMs,
        deviceId,
        importId,
        kind: 'changed',
        objectType: change.objectType,
        objectName: change.objectName,
        field: change.field,
        before: change.before,
        after: change.after,
      });
    }
    if (eventRows.length > 0) {
      await tx.insert(schema.wlanDriftEvents).values(eventRows);
    }
  });
}

function errorClassOf(err: unknown): string {
  if (err instanceof Error) return err.name || 'Error';
  return 'unknown';
}