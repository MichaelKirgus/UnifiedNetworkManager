/**
 * Stack self-versioning for the Updates page's "UNM itself" card.
 *
 * The running API's version is resolved from, in order:
 *   1. UNM_BUILD_TAG — the CI-baked release tag (api/Dockerfile bakes it from the
 *      git ref; e.g. "v0.18.2" for a release, "dev"/branch name otherwise). A
 *      leading "v" is stripped so it lines up with update-feed versions and the
 *      newerThan() comparison in stackUpdates.ts. (This used to be read from
 *      UNM_VERSION, which is never set — so the page always fell through to the
 *      placeholder package.json version "0.1.0".)
 *   2. UNM_VERSION — legacy explicit override (kept for back-compat).
 *   3. the baked-in package.json version (placeholder "0.1.0" — local/dev only).
 *   4. "unknown".
 *
 * Plugin versions are NOT read here; they live in the `plugins` table (upserted by
 * discovery) and are joined on by stackUpdates.ts.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

let cachedVersion: string | null = null;

/** Strip a leading semver "v" so build tags compare consistently with feed versions. */
function normalize(v: string): string {
  return v.trim().replace(/^v/i, '');
}

/**
 * Pure resolution order — exported for unit tests (no process.env or module-cache
 * coupling). `readPkg` is injected so the package.json fallback is testable too.
 */
export function resolveVersion(
  env: NodeJS.ProcessEnv,
  readPkg?: () => string | null,
): string {
  const fromTag = env.UNM_BUILD_TAG?.trim();
  if (fromTag) return normalize(fromTag);
  const fromEnv = env.UNM_VERSION?.trim();
  if (fromEnv) return normalize(fromEnv);
  const pkg = readPkg ? readPkg() : null;
  if (pkg) return pkg;
  return 'unknown';
}

/** Reads the nearest package.json version across the known build layouts. */
function readPackageVersion(): string | null {
  try {
    // Works from both layouts: dist/src/version.js → ../../package.json (Docker,
    // WORKDIR /app/api) and src/version.ts under ts-node-dev → ../package.json.
    for (const candidate of [
      join(__dirname, '..', 'package.json'),
      join(__dirname, '..', '..', 'package.json'),
      join(process.cwd(), 'package.json'),
    ]) {
      try {
        const pkg = JSON.parse(readFileSync(candidate, 'utf8')) as { version?: string };
        if (typeof pkg.version === 'string' && pkg.version) return pkg.version;
      } catch {
        // try next candidate
      }
    }
  } catch {
    // fall through
  }
  return null;
}

/** The running API's version — cached after first resolution. */
export function apiVersion(): string {
  if (cachedVersion) return cachedVersion;
  cachedVersion = resolveVersion(process.env, readPackageVersion);
  return cachedVersion;
}
