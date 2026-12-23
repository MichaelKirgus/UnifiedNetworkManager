/**
 * Regression test for the webapp static-server cache headers (proxy.js).
 *
 * Fixed-name files at the dist root — index.html and manifest.json in particular —
 * MUST be served with `no-cache` so browsers revalidate them on every load. Only
 * content-hashed bundles under assets/ may be cached immutable, because their
 * filenames change on each build and a cached copy can never go stale.
 *
 * Previously everything except index.html was served `public, max-age=31536000,
 * immutable`, which pinned an outdated manifest.json (e.g. buildTag "v0.12.1") in the
 * browser for a full year — so the nav showed a stale UI version across releases even
 * though the running image was current.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

let createServer: () => any;
let cacheControlFor: (p: string) => string;
let server: any;
let base = '';
let distRoot = '';

beforeAll(async () => {
  distRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-webapp-dist-'));
  fs.mkdirSync(path.join(distRoot, 'assets'), { recursive: true });
  fs.writeFileSync(path.join(distRoot, 'index.html'), '<html>idx</html>');
  fs.writeFileSync(path.join(distRoot, 'manifest.json'), JSON.stringify({ buildTag: 'v0.18.1' }));
  fs.writeFileSync(path.join(distRoot, 'assets', 'app-abc123.js'), 'console.log(1)');

  // proxy.js captures WEBAPP_DIST at module load — set it before importing.
  process.env.WEBAPP_DIST = distRoot;
  const mod: any = await import('./proxy.js');
  createServer = mod.createServer;
  cacheControlFor = mod.cacheControlFor;

  server = createServer();
  await new Promise<void>((resolve) => server.listen(0, () => resolve()));
  base = `http://127.0.0.1:${server.address().port}`;
});

afterAll(async () => {
  if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe('proxy.js cache-control', () => {
  it('serves root fixed-name files with no-cache', () => {
    expect(cacheControlFor(path.join(distRoot, 'index.html'))).toBe('no-cache');
    expect(cacheControlFor(path.join(distRoot, 'manifest.json'))).toBe('no-cache');
  });

  it('serves hashed assets/* as immutable', () => {
    expect(cacheControlFor(path.join(distRoot, 'assets', 'app-abc123.js'))).toBe(
      'public, max-age=31536000, immutable',
    );
  });

  it('does not pin manifest.json in the browser (live header)', async () => {
    const res = await fetch(`${base}/manifest.json`);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-cache');
    expect(JSON.parse(await res.text()).buildTag).toBe('v0.18.1');
  });

  it('serves hashed assets live with the immutable header', async () => {
    const res = await fetch(`${base}/assets/app-abc123.js`);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
  });

  it('SPA fallback still returns index.html (no-cache) for unknown routes', async () => {
    const res = await fetch(`${base}/some/spa/route`);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-cache');
  });
});
