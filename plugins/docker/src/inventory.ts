/**
 * Maps raw Docker Engine API data (`/containers/json?all=true`) onto UNM's
 * generic `containers[]` metric contract (docs/PLUGIN-DEVELOPMENT.md §5) so the
 * webapp Containers page renders it with zero changes:
 *
 *   one row per "App"  =  compose project (label com.docker.compose.project);
 *   non-compose containers each become their own single-container row.
 *
 * Row shape: { name, state (UPPERCASE), image?, startedAt?, extra } where extra
 * carries networks[] / ips[] / ports[] / containerCount / containers[] (the
 * per-container detail the expandable tree renders) / volumeMounts[].
 *
 * The row-contract types and the compose grouping/summarize implementation now
 * live in @unm/plugin-sdk (packages/plugin-sdk/src/containerRows.ts) and are
 * re-exported here so existing './inventory' import sites keep working. This
 * plugin reads Engine API list entries, so the SDK DEFAULT netDetail resolver
 * (engineApiNetDetail — IPAMConfig statics / GlobalIPv6Address) is exactly its
 * original behavior; buildContainerRows is therefore called without options.
 *
 * buildImageRows stays LOCAL on purpose: the docker and generic-ssh image-row
 * `extra` contracts diverge (sha256:-prefixed dangling names + tags/digests/
 * containersUsing vs bare 12-hex names + id/tags/containers) and are not
 * unified.
 */

import type { DockerImageRaw, ImageRow } from '@unm/plugin-sdk';

// Shared container-row contract + compose grouping/summarize — the SDK is the
// ONE implementation (re-exported so './inventory' import sites are unchanged).
export { buildContainerRows, summarizeComposeProjects } from '@unm/plugin-sdk';
export type {
  ContainerRow,
  ContainerServiceDetail,
  ContainerVolume,
  DockerContainerRaw,
  DockerImageRaw,
  PortMapping,
  ComposeProjectEntry,
  ComposeProjectSummary,
  ImageRow,
} from '@unm/plugin-sdk';

// --- Image inventory (/images/json → UNM `images[]` metric) -------------------
// LOCAL on purpose — see module docs: the two container plugins emit different
// image-row `extra` contracts.

const NONE_TAG = '<none>:<none>';

/** Maps raw /images/json entries to UNM image rows: one row per IMAGE (not per
 * tag) — the first real tag is the name, all tags/digests ride in `extra`. An
 * image whose only tag is <none>:<none> is dangling and named by its short id. */
export function buildImageRows(raw: DockerImageRaw[]): ImageRow[] {
  const rows: ImageRow[] = [];
  for (const img of raw) {
    if (!img || typeof img !== 'object') continue;
    const tags = Array.isArray(img.RepoTags) ? img.RepoTags.filter((t): t is string => typeof t === 'string' && t.length > 0) : [];
    const realTags = tags.filter((t) => t !== NONE_TAG);
    const dangling = realTags.length === 0;

    let name: string;
    if (!dangling) {
      name = realTags[0];
    } else {
      // Untagged image — identify by short id so the row is stable + readable.
      const id = typeof img.Id === 'string' ? img.Id.replace(/^sha256:/, '') : '';
      name = id ? `sha256:${id.slice(0, 12)}` : 'unknown';
    }

    const sizeBytes = typeof img.Size === 'number' && img.Size > 0
      ? img.Size
      : (typeof img.VirtualSize === 'number' && img.VirtualSize > 0 ? img.VirtualSize : null);
    const createdAt = typeof img.Created === 'number' && Number.isFinite(img.Created)
      ? new Date(img.Created * 1000).toISOString()
      : null;

    rows.push({
      name,
      sizeBytes,
      createdAt,
      updateAvailable: null, // no registry check on plain Docker hosts
      dangling,
      extra: {
        ...(realTags.length > 1 ? { tags: realTags } : {}),
        ...(Array.isArray(img.RepoDigests) && img.RepoDigests.length > 0 ? { digests: img.RepoDigests } : {}),
        ...(typeof img.Containers === 'number' ? { containersUsing: img.Containers } : {}),
      },
    });
  }
  return rows.sort((a, b) => a.name.localeCompare(b.name));
}
