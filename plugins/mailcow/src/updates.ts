/**
 * Mailcow plugin — stack update detection (capability 'updates').
 *
 * mailcow-dockerized ships monthly CalVer releases (2026-11, 2026-12, …) with
 * security revision suffixes (2026-11a, 2026-11b) that can land days after the
 * monthly tag. The API's `system.swVersion` is `MAILCOW_GIT_VERSION` — a
 * `git describe` form: clean at a tag ("2026-11b"), with a commit tail between
 * tags ("2026-10-3-g1a2b3c").
 *
 * Detection mirrors the wled plugin: one GitHub `releases/latest` lookup for
 * the whole fleet, cached 6 h in memory. Egress invariant: the plugin never
 * queries the internet directly — the feed goes through UNM's web-fetch broker
 * (SDK `webFetchViaApi`). A transport failure THROWS so the caller omits the
 * `updates` metric key entirely (never wiping stored rows on a transient
 * outage); a checked-with-nothing result is an authoritative empty [].
 */

import { TtlCache, compareVersions, firmwareRow, webFetchViaApi } from '@unm/plugin-sdk';
import type { UpdateRow } from '@unm/plugin-sdk';

/** The GitHub repo whose `releases/latest` is the stable-track update source. */
export const MAILCOW_RELEASES_REPO = 'mailcow/mailcow-dockerized';

/** Feed cache window — one fetch per half-day fleet-wide, not one per poll. */
const FEED_TTL_MS = 6 * 60 * 60_000;

/** Release-notes text kept for the Updates page (a few KB max, per SDK contract). */
const RELEASE_NOTES_MAX = 4096;

const feedCache = new TtlCache<Record<string, unknown>>({ isFresh: (v) => !!v && typeof v === 'object' });

/** A parsed mailcow CalVer: year-month, optional revision letter, optional describe tail. */
interface ParsedMailcowVersion {
  /** year * 100 + month — the primary ordering key. */
  ym: number;
  /** Revision suffix ('a', 'b', …) — null when the tag carries none. */
  rev: string | null;
  /** True when a git-describe tail (-N-gHASH) follows: the instance tracks
   * master past the base tag, i.e. it is AT/ABOVE that month's release. */
  describeTail: boolean;
}

/** "2026-11" / "2026-11b" / "2026-10-3-g1a2b3c" — nothing else is a mailcow version. */
const VERSION_RE = /^(\d{4})-(\d{2})(?:([a-z]))?(?:-(\d+)-g[0-9a-f]+)?$/i;

function parseMailcowVersion(v: string): ParsedMailcowVersion | null {
  const m = VERSION_RE.exec(v.trim());
  if (!m) return null;
  const month = Number(m[2]);
  if (month < 1 || month > 12) return null;
  return {
    ym: Number(m[1]) * 100 + month,
    rev: m[3] ? m[3].toLowerCase() : null,
    describeTail: m[4] !== undefined,
  };
}

/**
 * Compares two mailcow versions. Returns -1 when `current` is OLDER (an update
 * is available), 0 when equal or current is newer, 1 when current is newer.
 *
 * Rules (spec §1):
 * - Year-month first; a newer month always wins over revision letters.
 * - Same month: a git-describe tail on current counts as at/above the base
 *   tag ⇒ 0. Instances tracking master between releases must not get a
 *   perpetual false "update available" row (ITTT would loop on it).
 * - Same month, no tail: compare revision letters (none < a < b < …).
 * - Unparseable input on either side ⇒ fall back to the SDK's generic
 *   comparator rather than guessing.
 */
export function compareMailcowVersions(current: string, latest: string): -1 | 0 | 1 {
  const c = parseMailcowVersion(current);
  const l = parseMailcowVersion(latest);
  if (!c || !l) return compareVersions(current, latest);
  if (c.ym !== l.ym) return c.ym < l.ym ? -1 : 1;
  if (c.describeTail) return 0;
  const cr = c.rev ?? '';
  const lr = l.rev ?? '';
  if (cr === lr) return 0;
  return cr < lr ? -1 : 1;
}

/**
 * Fetches the latest stable mailcow release through the web-fetch broker.
 * Throws on any transport failure or malformed feed — callers must treat that
 * as "no data this cycle" (omit), never as "no updates".
 */
async function fetchLatestRelease(): Promise<Record<string, unknown>> {
  const cached = feedCache.get(MAILCOW_RELEASES_REPO, FEED_TTL_MS);
  if (cached) return cached;

  const url = `https://api.github.com/repos/${MAILCOW_RELEASES_REPO}/releases/latest`;
  const { bytes } = await webFetchViaApi({ url, timeoutMs: 30_000, maxBytes: 2 * 1024 * 1024 });
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new Error(`GitHub feed for ${MAILCOW_RELEASES_REPO} returned non-JSON`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`GitHub feed for ${MAILCOW_RELEASES_REPO} has no latest release (repo missing or empty?)`);
  }
  const obj = parsed as Record<string, unknown>;
  if (typeof obj['tag_name'] !== 'string' || (obj['tag_name'] as string).trim() === '') {
    // GitHub's error envelope ({ message: "Not Found" }) — surface it clearly.
    throw new Error(
      `GitHub feed for ${MAILCOW_RELEASES_REPO}: ${typeof obj['message'] === 'string' ? obj['message'] : 'no tag_name in response'}`,
    );
  }
  feedCache.set(MAILCOW_RELEASES_REPO, obj);
  return obj;
}

/**
 * Builds the Updates-page rows for one mailcow device. Returns [] when nothing
 * is available (authoritative wipe) — THROWS on feed transport failure so the
 * caller omits the key instead of wiping.
 */
export async function getMailcowUpdateRows(version: string): Promise<UpdateRow[]> {
  const current = typeof version === 'string' ? version.trim() : '';
  if (!current) return []; // no version reported — nothing to compare against

  const release = await fetchLatestRelease();
  const tag = String(release['tag_name']).trim();
  if (!tag) return []; // defensive — fetchLatestRelease validates tag_name

  if (compareMailcowVersions(current, tag) >= 0) return []; // up to date — authoritative

  const row = firmwareRow(current, tag, {
    rebootRequired: false, // containers recreate during update.sh; the HOST does not reboot
    applyActionId: 'mailcow.stack.update',
    releaseNotesUrl: typeof release['html_url'] === 'string' ? release['html_url'] : null,
    releaseNotes: typeof release['body'] === 'string' ? release['body'].slice(0, RELEASE_NOTES_MAX) : null,
  });
  // The mailcow comparison above is authoritative — it understands revision
  // suffixes and describe tails, which the SDK's generic comparator cannot.
  // Force availability on (same approach as catalogFirmwareRow for static
  // catalogs): by the time we get here compareMailcowVersions said "older".
  row.available = true;
  return [row];
}

/** Test hook. */
export function clearMailcowFeedCache(): void {
  feedCache.clear();
}