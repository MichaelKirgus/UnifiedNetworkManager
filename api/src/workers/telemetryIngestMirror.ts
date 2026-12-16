/**
 * Skip-if-unchanged mirror for the per-poll wholesale inventory rewrites
 * (device_packages, device_updates — see telemetry.ts).
 *
 * Both ingest functions run on EVERY poll and replace the entire row set of a
 * (deviceId, pluginId) pair — even when nothing changed. On a host with ~20k
 * packages that is ~41 statements per 30 s poll (~270 stmt/s at 200 devices)
 * for data that is almost always identical to the previous poll.
 *
 * The mirror keeps, per key, a hash of the last WRITTEN content plus when it
 * was written. A poll whose content hash matches the last write is skipped
 * entirely UNLESS the rows are older than `touchMs` — then the caller rewrites
 * to refresh `collectedAt`, so the telemetry stale-inventory sweep keeps the
 * rows alive (the sweep prunes on collectedAt).
 *
 * Contracts preserved:
 *  - ABSENT key = no-op: callers handle this before reaching the mirror.
 *  - PRESENT-BUT-EMPTY = authoritative wipe: the empty set hashes differently
 *    from any previous non-empty write, so the wipe always runs (and vice
 *    versa — a re-appearance after a wipe is a hash change).
 *  - touchMs = 0 disables the skip entirely (legacy per-poll rewrite).
 */

/** FNV-1a 32-bit over a string → 8-char hex (same algorithm as telemetry.ts stableHash). */
export function fnv1a(input: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, '0');
}

/**
 * Key-order-insensitive JSON — plugins may emit the same `extra`/`applyInput`
 * object with different key orders across polls (server-rendered JSON); plain
 * JSON.stringify would then read as a "change" every poll. Also used for the
 * STORED form of those fields so stored rows are stable across polls too.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

/**
 * Hash of a WHOLE row set — order-insensitive (plugin emission order may
 * vary between polls for identical content). `tuples` must already be
 * normalized per-row strings; they are sorted before hashing.
 */
export function setHash(tuples: readonly string[]): string {
  return fnv1a([...tuples].sort().join('\u0001'));
}

interface MirrorEntry {
  hash: string;
  writtenAtMs: number;
}

/** Opportunistic bound — one entry per (device, plugin) pair. */
const MIRROR_MAX_KEYS = 20_000;

export class IngestMirror {
  private store = new Map<string, MirrorEntry>();

  /**
   * Returns the previous entry when a SKIP is warranted (content unchanged
   * AND younger than `touchMs`), else null — the caller must write:
   *  - no previous write            → first poll, must establish the rows
   *  - hash differs from last write → content changed (or empty↔non-empty)
   *  - touchMs === 0                → legacy per-poll rewrite (skip disabled)
   *  - unchanged but stale          → touch rewrite to refresh collectedAt
   */
  checkSkip(key: string, hash: string, touchMs: number, nowMs: number): MirrorEntry | null {
    const prev = this.store.get(key);
    if (!prev) return null;
    if (prev.hash !== hash) return null;
    if (touchMs > 0 && nowMs - prev.writtenAtMs < touchMs) return prev;
    return null; // stale — rewrite to keep collectedAt fresh for the retention sweep
  }

  /** Records a completed write (call only after the DB mutation succeeded). */
  recordWrite(key: string, hash: string, nowMs: number): void {
    this.store.set(key, { hash, writtenAtMs: nowMs });
    if (this.store.size > MIRROR_MAX_KEYS) this.store.clear(); // rare; a cheap full reset
  }

  /** Test hook. */
  clear(): void {
    this.store.clear();
  }

  get size(): number {
    return this.store.size;
  }
}
