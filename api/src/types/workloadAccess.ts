/**
 * Workload-access descriptor contract (capability 'workloadAccess').
 *
 * The descriptor lives in @unm/plugin-sdk (WorkloadAccessDescriptor) —
 * re-exported here so API modules import from one types/ location, the
 * credentialSlots.ts pattern. Discovery caches the descriptor verbatim in
 * plugins.workloadAccessDescriptor, but only after
 * normalizeWorkloadAccessDescriptor has confirmed it is well-formed: a
 * malformed /discover advertisement (non-boolean primitives) must not poison
 * the cache, and (via the caller's only-overwrite-when-valid guard) must not
 * wipe a previously valid descriptor either.
 */
export type { WorkloadAccessDescriptor } from '@unm/plugin-sdk';
import type { WorkloadAccessDescriptor } from '@unm/plugin-sdk';

const PRIMITIVES = ['resolve', 'logs', 'files', 'exec'] as const;

/** Defensively normalizes a raw `workloadAccess` object from /discover.
 *  Returns null when the descriptor is malformed (not a plain object, or any
 *  of the four primitive flags a non-boolean). Missing flags default to
 *  false — a plugin advertising only `resolve` is valid. */
export function normalizeWorkloadAccessDescriptor(raw: unknown): WorkloadAccessDescriptor | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  for (const key of PRIMITIVES) {
    if (r[key] !== undefined && typeof r[key] !== 'boolean') return null;
  }
  return {
    resolve: r.resolve === true,
    logs: r.logs === true,
    files: r.files === true,
    exec: r.exec === true,
  };
}