// App-profile catalog: image matchers → declared capabilities (health checks,
// log sources, metrics, credential schema). A profile is DATA, not code — the
// observability engine (Plan 2) interprets these declarations. Capability arrays
// are intentionally `unknown[]` here; Plan 2 gives them concrete shapes.
export interface AppProfile {
  id: string;
  name: string;
  kind: 'container' | 'vm' | 'service';
  /** Regex source strings, matched against the normalized image ref AND its basename. */
  imageMatchers: string[];
  healthChecks: unknown[];
  logSources: unknown[];
  metrics: unknown[];
  credentialSchema: unknown[];
  builtin: boolean;
}

/** Lowercase and strip any tag (`:tag`) and digest (`@sha256:…`) from an image ref. */
export function normalizeImageRef(image: string): string {
  return image.toLowerCase().split('@')[0].split(':')[0];
}

/**
 * First profile whose any matcher regex tests true against the normalized image
 * ref OR its basename (so `jc21/nginx-proxy-manager` matches the npm profile).
 * Returns null when nothing matches — the caller skips unmatched images in v1.
 */
export function matchProfile(image: string, profiles: AppProfile[]): AppProfile | null {
  const ref = normalizeImageRef(image);
  const basename = ref.split('/').pop() ?? ref;
  for (const profile of profiles) {
    for (const matcher of profile.imageMatchers) {
      const re = new RegExp(matcher);
      if (re.test(ref) || re.test(basename)) return profile;
    }
  }
  return null;
}

/** Builtin profiles whose id is not yet present — used to seed idempotently
 *  without clobbering user edits to existing rows. */
export function missingBuiltinProfiles(
  existingIds: Set<string>,
  builtin: AppProfile[],
): AppProfile[] {
  return builtin.filter((p) => !existingIds.has(p.id));
}