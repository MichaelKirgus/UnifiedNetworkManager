/**
 * Normalization pin for the workload-access descriptor (App Observability
 * Plan 2, Task 1): the /discover `workloadAccess` advertisement must be
 * well-formed before discovery caches it in plugins.workloadAccessDescriptor
 * — a malformed descriptor (non-boolean primitive) is rejected (normalized to
 * absent), so garbage never enters the cache and never wipes a previously
 * valid one (the caller's only-overwrite-when-valid guard). Mirrors the
 * normalizeCredentialSlots house pattern; pure function test — no DB, no HTTP.
 */
import { normalizeWorkloadAccessDescriptor } from '../types/workloadAccess';

describe('normalizeWorkloadAccessDescriptor', () => {
  it('normalizes a well-formed descriptor (the docker/ix-truenas/generic-ssh advertisement)', () => {
    expect(normalizeWorkloadAccessDescriptor({ resolve: true, logs: false, files: false, exec: true }))
      .toEqual({ resolve: true, logs: false, files: false, exec: true });
  });

  it('defaults missing flags to false (a resolve-only plugin is valid)', () => {
    expect(normalizeWorkloadAccessDescriptor({ resolve: true }))
      .toEqual({ resolve: true, logs: false, files: false, exec: false });
  });

  it('rejects a non-boolean primitive (the whole descriptor → absent)', () => {
    expect(normalizeWorkloadAccessDescriptor({ resolve: 'yes', logs: false, files: false, exec: true })).toBeNull();
    expect(normalizeWorkloadAccessDescriptor({ resolve: true, logs: 0, files: false, exec: true })).toBeNull();
  });

  it('rejects non-object advertisements (array/string/null/number → absent)', () => {
    expect(normalizeWorkloadAccessDescriptor([{ resolve: true }])).toBeNull();
    expect(normalizeWorkloadAccessDescriptor('workloadAccess')).toBeNull();
    expect(normalizeWorkloadAccessDescriptor(null)).toBeNull();
    expect(normalizeWorkloadAccessDescriptor(undefined)).toBeNull();
    expect(normalizeWorkloadAccessDescriptor(42)).toBeNull();
  });
});