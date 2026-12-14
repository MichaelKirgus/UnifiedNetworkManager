/**
 * chainImport — API-side helpers for the external CA chain-import feature.
 *
 * The API drives the CA container through three plain files on the shared
 * /data/ca volume (the same mechanism the re-bootstrap flow already uses for
 * rebootstrap-request / rebootstrap-status):
 *
 *   import-request   one-line JSON trigger written by the API, consumed by
 *                    ca/entrypoint.sh:
 *                    {"secretId":"<uuid>","providerEndpoint":"http://…:4080",
 *                     "requestedBy":"<userId>","requestedAt":"<ISO>"}
 *   import-status    written by the entrypoint while/after an import:
 *                    'running' | 'done[ WARNING root expired]' |
 *                    'failed <detail>' (transient; request kept for retry) |
 *                    'failed-validation <detail>' (permanent; request
 *                    removed). Absent = idle.
 *   import-mode      durable keyless marker written on success — its presence
 *                    IS import mode:
 *                    {"secretId","providerEndpoint","importedAt",
 *                     "rootFingerprint","rootNotAfter","hasRootKey"[,"note"]}
 *
 * NO key material ever touches these files — ids, endpoint, and public
 * metadata only (PEM fields live in /pki and the provider's encrypted
 * store). The parser/marker reader stay GENERIC: the entrypoint owns the
 * reason vocabulary; the API must not hardcode it.
 *
 * Path helpers resolve their directory PER CALL from UNM_CA_IMPORT_DIR
 * (default /data/ca). Module-level process.env constants would be untestable
 * — the lesson recorded against serverCert.ts.
 */

import * as fs from 'fs';
import * as path from 'path';

/** One-line JSON trigger payload (exactly the four contract keys). */
export interface ImportTrigger {
  secretId: string;
  providerEndpoint: string;
  requestedBy: string;
  requestedAt: string;
}

/**
 * Parsed /data/ca/import-status content. `state` is the first whitespace-
 * separated token, `detail` the remainder (empty when absent). The known
 * states are listed for autocomplete; the entrypoint may evolve, so any
 * other token is passed through rather than rejected — callers wait on
 * anything that is not a terminal state.
 */
export type ImportStatusState =
  | 'idle'
  | 'running'
  | 'done'
  | 'failed'
  | 'failed-validation'
  | (string & {});

export interface ImportStatus {
  state: ImportStatusState;
  detail: string;
}

/** The durable /data/ca/import-mode marker (keyless — public metadata only). */
export interface CaImportMarker {
  secretId: string;
  providerEndpoint: string;
  importedAt: string;
  rootFingerprint: string;
  rootNotAfter: string;
  hasRootKey: boolean;
  /** Present only when the imported root was already expired on import. */
  note?: string;
}

/** How often the import route polls the status file. */
export const IMPORT_POLL_INTERVAL_MS = 2_000;

/**
 * How long the import route waits before giving up. NOTE: the entrypoint
 * retries a kept request every 300 s, so a timeout here with the request
 * still queued is CORRECT behavior — the route reports requestPending and
 * the CA side finishes on its own. Do not extend this to cover the retry.
 */
export const IMPORT_POLL_DEADLINE_MS = 150_000;

// --- path helpers (per-call env overrides) --------------------------------------

/** Directory holding the import request/status/marker files. */
function importDir(): string {
  return process.env.UNM_CA_IMPORT_DIR ?? '/data/ca';
}

/** Path of the trigger file the API writes to request an import. */
export function importTriggerPath(): string {
  return path.join(importDir(), 'import-request');
}

/** Path of the status file the entrypoint writes while/after an import. */
export function importStatusPath(): string {
  return path.join(importDir(), 'import-status');
}

/** Path of the durable import-mode marker (presence = externally managed). */
export function importMarkerPath(): string {
  return path.join(importDir(), 'import-mode');
}

// --- trigger payload builder -------------------------------------------------------

/**
 * Build the single-line JSON trigger payload. JSON.stringify guarantees one
 * line and proper escaping — a corrupt request file makes the entrypoint
 * write 'failed-validation corrupt-request' and remove it, so this must
 * always emit valid JSON for any input values.
 */
export function buildImportTriggerPayload(input: {
  secretId: string;
  providerEndpoint: string;
  requestedBy: string;
}): string {
  const trigger: ImportTrigger = {
    secretId: input.secretId,
    providerEndpoint: input.providerEndpoint,
    requestedBy: input.requestedBy,
    requestedAt: new Date().toISOString(),
  };
  return JSON.stringify(trigger);
}

// --- status parser -------------------------------------------------------------------

/**
 * Parse import-status file content. Split on the FIRST space: state = first
 * token, detail = remainder (trimmed; empty when absent). Never exact-matches
 * 'done' — the entrypoint writes the variant 'done WARNING root expired' for
 * an expired-but-importable root (an expired imported root succeeds by
 * design). Empty/whitespace content (which also covers a missing file via the
 * caller's catch) maps to { state: 'idle', detail: '' }.
 */
export function parseImportStatus(raw: string): ImportStatus {
  const text = raw.trim();
  if (text === '') return { state: 'idle', detail: '' };
  const sp = text.indexOf(' ');
  if (sp === -1) return { state: text, detail: '' };
  return { state: text.slice(0, sp), detail: text.slice(sp + 1).trim() };
}

// --- marker reader --------------------------------------------------------------------

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Read and validate the import-mode marker. Returns null when the file is
 * absent, unreadable, corrupt JSON, or not a marker-shaped object — never
 * throws (callers use the result as a boolean 'is import mode on?' signal).
 * Unknown/extra keys are tolerated and dropped; only the known fields are
 * returned. `note` is carried through when present (expired-root warning).
 */
export function readImportMarker(): CaImportMarker | null {
  let raw: string;
  try {
    raw = fs.readFileSync(importMarkerPath(), 'utf8');
  } catch {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!isPlainObject(parsed)) return null;
  const { secretId, providerEndpoint, importedAt, rootFingerprint, rootNotAfter, hasRootKey, note } = parsed;
  if (
    typeof secretId !== 'string' ||
    typeof providerEndpoint !== 'string' ||
    typeof importedAt !== 'string' ||
    typeof rootFingerprint !== 'string' ||
    typeof rootNotAfter !== 'string' ||
    typeof hasRootKey !== 'boolean'
  ) {
    return null;
  }
  const marker: CaImportMarker = {
    secretId,
    providerEndpoint,
    importedAt,
    rootFingerprint,
    rootNotAfter,
    hasRootKey,
  };
  if (typeof note === 'string') marker.note = note;
  return marker;
}
