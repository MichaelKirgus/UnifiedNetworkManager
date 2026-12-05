import { useEffect, useState } from 'react';

/**
 * The webapp's own build tag is baked into dist/manifest.json at image build
 * time (webapp/Dockerfile writes it from UNM_BUILD_TAG, which CI sets to the
 * GitHub release tag the image was built on) and served same-origin by
 * proxy.js with Cache-Control: no-cache.
 *
 * The fetch itself must use cache: 'no-store': before 70aa4de the proxy served
 * manifest.json as `immutable, max-age=31536000`, so browsers that visited
 * during that window pinned the old manifest for up to a year and kept showing
 * a stale UI version even though the running image is current. 'no-store'
 * bypasses those pinned entries immediately.
 *
 * In dev mode the file doesn't exist — a 404 simply means "no tag".
 */
export function useWebappBuildTag(): string | null {
  const [tag, setTag] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    fetch('/manifest.json', { cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : null))
      .then((data: { buildTag?: string } | null) => {
        if (!cancelled && typeof data?.buildTag === 'string' && data.buildTag !== '') setTag(data.buildTag);
      })
      .catch(() => {
        // No manifest (dev server / pre-build) — nothing to show.
      });
    return () => {
      cancelled = true;
    };
  }, []);
  return tag;
}
