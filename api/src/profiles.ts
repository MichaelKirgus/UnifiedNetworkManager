/**
 * Built-in settings profiles — the source of truth is the JSON file shipped at
 * api/config/profiles.json (data, not code). The Settings page renders the
 * profile list from here and applies a profile via POST /settings/profiles/apply.
 *
 * This module is intentionally dependency-free (fs + path only): it must not
 * import the settings registry, or the two modules would form an import cycle.
 * Registry-side validation (unknown keys / wrong types) happens in
 * systemSettings.ts at apply time — this loader only guarantees the JSON parses
 * and has sane shape.
 */

import { readFileSync } from 'fs';
import * as path from 'path';

export interface BuiltInProfile {
  /** Stable key (matches the JSON object key) — the value stored in activeProfile. */
  key: string;
  label: string;
  description: string;
  /** settings map: setting key → value (see profiles.json for the intended semantics). */
  settings: Record<string, string | number | boolean>;
}

interface RawProfileEntry {
  label?: unknown;
  description?: unknown;
  settings?: unknown;
}

interface RawProfilesFile {
  version?: unknown;
  description?: unknown;
  profiles?: unknown;
}

const PROFILE_KEYS = /^[a-z][a-z0-9-]*$/;

/** Resolves the shipped JSON file. dist/profiles.js → ../config/profiles.json; dev src/profiles.ts → ../config/profiles.json. */
function resolveProfilesFile(): string {
  const candidates = [
    path.join(__dirname, '..', 'config', 'profiles.json'),
    path.join(process.cwd(), 'config', 'profiles.json'),
  ];
  for (const candidate of candidates) {
    try {
      readFileSync(candidate);
      return candidate;
    } catch {
      /* try next */
    }
  }
  throw new Error(
    `Settings profiles file not found. Expected at ${candidates[0]} (or ${candidates[1]}). Ship api/config/profiles.json with the build.`
  );
}

function assertProfileShape(key: string, entry: unknown): BuiltInProfile {
  if (typeof key !== 'string' || !PROFILE_KEYS.test(key)) {
    throw new Error(`Invalid profile key "${String(key)}" — must match ${String(PROFILE_KEYS)}`);
  }
  const e = entry as RawProfileEntry | null | undefined;
  if (!e || typeof e !== 'object' || Array.isArray(e)) {
    throw new Error(`Profile "${key}" is malformed — expected an object`);
  }
  if (typeof e.label !== 'string' || e.label.trim() === '') {
    throw new Error(`Profile "${key}" must define a non-empty string "label"`);
  }
  if (typeof e.description !== 'string') {
    throw new Error(`Profile "${key}" must define a string "description"`);
  }
  if (!e.settings || typeof e.settings !== 'object' || Array.isArray(e.settings)) {
    throw new Error(`Profile "${key}" must define a "settings" object`);
  }
  const settings: Record<string, string | number | boolean> = {};
  for (const [k, v] of Object.entries(e.settings as Record<string, unknown>)) {
    if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') {
      throw new Error(`Profile "${key}" — setting "${k}" has an unsupported value type (${typeof v})`);
    }
    settings[k] = v as string | number | boolean;
  }
  return { key, label: e.label.trim(), description: e.description, settings };
}

let cache: Record<string, BuiltInProfile> | null = null;

/** Loads (and validates) the shipped profiles. Throws if the file is missing or malformed. */
export function loadBuiltInProfiles(): Record<string, BuiltInProfile> {
  if (cache) return cache;
  const file = resolveProfilesFile();
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'));
  } catch (err) {
    throw new Error(`Failed to parse settings profiles from ${file}: ${err instanceof Error ? err.message : String(err)}`);
  }
  const f = raw as RawProfilesFile;
  if (typeof f !== 'object' || f === null || Array.isArray(f)) {
    throw new Error(`Settings profiles file ${file} must be a top-level object`);
  }
  if (!f.profiles || typeof f.profiles !== 'object' || Array.isArray(f.profiles)) {
    throw new Error(`Settings profiles file ${file} must define a "profiles" object`);
  }
  const out: Record<string, BuiltInProfile> = {};
  for (const [key, entry] of Object.entries(f.profiles as Record<string, unknown>)) {
    const profile = assertProfileShape(key, entry);
    out[profile.key] = profile;
  }
  if (Object.keys(out).length === 0) {
    throw new Error('Settings profiles file defines no profiles');
  }
  cache = out;
  return out;
}

/** Test hook — drops the module-level cache (used by tests that swap the file). */
export function resetProfilesCache(): void {
  cache = null;
}

/** All profiles as a sorted-by-key list for the UI (metadata only — no settings map). */
export function listBuiltInProfiles(): { key: string; label: string; description: string; settingCount: number }[] {
  return Object.values(loadBuiltInProfiles())
    .sort((a, b) => a.key.localeCompare(b.key))
    .map((p) => ({ key: p.key, label: p.label, description: p.description, settingCount: Object.keys(p.settings).length }));
}

/** Looks one profile up by key; returns null when it does not exist. */
export function getBuiltInProfile(key: string): BuiltInProfile | null {
  return loadBuiltInProfiles()[key] ?? null;
}

/** Keys of every built-in profile (used for the descriptor pattern + exports). */
export function profileKeys(): string[] {
  return Object.keys(loadBuiltInProfiles());
}
