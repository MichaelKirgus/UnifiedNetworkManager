#!/usr/bin/env node
// Generates the STANDARD docker-compose.yml (end-user deployment) from
// docker-compose.dev.yml: every service that is built locally in the dev compose
// (build:) becomes a pull-from-GHCR image, so `docker compose up -d` needs no
// build step and no Node.js on the host.
//
//   UNM_REGISTRY    registry prefix  (default ghcr.io/michaelkirgus/unifiednetworkmanager)
//   UNM_IMAGE_TAG   image tag        (default dev — main maps to "dev" in CI;
//                                     use a release tag like v0.1.0 for releases)
//
// Port standardization applied on the way out:
//   - webapp is published on host port 8080 (${UNM_WEB_PORT:-8080}:8080) — the
//     image default CMD (proxy.js: static SPA + /v1/* → api) listens on 8080.
//   - mcp gets NO host port by default: it carries an API token with full agent
//     capabilities, so exposing it to all interfaces is opt-in (see header note).
//
// Regenerate after changing docker-compose.dev.yml:
//   node scripts/generate-registry-compose.cjs
// The file is committed on purpose — users must not need Node to run UNM.

const fs = require('node:fs');
const path = require('node:path');

// Resolve `yaml` from the api workspace first (the generator's home), then
// fall back to plain module resolution (works via NODE_PATH in CI jobs that
// don't carry a full api install — see the compose-sync job in ci.yml).
function loadYaml() {
  const candidates = [path.join(__dirname, '..', 'api', 'node_modules', 'yaml'), 'yaml'];
  for (const c of candidates) {
    try { return require(c); } catch { /* try next candidate */ }
  }
  throw new Error("cannot load the 'yaml' package — run `cd api && npm install` first");
}
const YAML = loadYaml();

const root = path.join(__dirname, '..');
const srcPath = path.join(root, 'docker-compose.dev.yml');
const outPath = path.join(root, 'docker-compose.yml');

const doc = YAML.parse(fs.readFileSync(srcPath, 'utf8'));
const services = doc.services || {};

const kept = [];
const skipped = [];
for (const [name, svc] of Object.entries(services)) {
  if (!svc.build) {
    // External images — keep verbatim, except the Postgres services: end users
    // reach them only from inside the compose network (api/mcp), so drop their
    // host port mappings. The dev file keeps loopback-only binds for host-side
    // tooling; re-add a "5432:5432" entry here if you want psql-from-host in an
    // end-user deploy.
    const out = { ...svc };
    if (name === 'postgres' || name === 'postgres-telemetry') delete out.ports;
    kept.push([name, out]);
    continue;
  }
  const out = { ...svc };
  delete out.build;
  // Port standardization for the end-user file (see header):
  if (name === 'webapp' && Array.isArray(out.ports)) {
    out.ports = out.ports.map((p) =>
      // Container port is 8080 (proxy.js default); normalize any legacy :5173
      // mapping so the host-port override keeps working.
      String(p).includes(':5173') || String(p).includes(':8080') ? '${UNM_WEB_PORT:-8080}:8080' : p
    );
  }
  if (name === 'mcp') delete out.ports; // not exposed by default — opt-in via UNM_MCP_PORT
  // Image reference with runtime-overridable registry + tag (see header).
  out.image = `\${UNM_REGISTRY:-ghcr.io/michaelkirgus/unifiednetworkmanager}/${name}:\${UNM_IMAGE_TAG:-dev}`;
  kept.push([name, out]);
  skipped.push(name);
}

const outDoc = { ...doc, services: Object.fromEntries(kept) };

const header = `# UNM — standard deployment compose (END USERS: no local build required).
#
# Generated from docker-compose.dev.yml by scripts/generate-registry-compose.cjs —
# do not edit by hand; change the dev compose and regenerate. Every service that
# is built locally in the dev compose is pulled here as a GHCR image instead
# (same service names, env vars and volumes).
#
#   docker compose up -d
#
# Overrides (.env or environment):
#   UNM_REGISTRY    registry prefix  (default ghcr.io/michaelkirgus/unifiednetworkmanager)
#   UNM_IMAGE_TAG   image tag        (default dev; use a release tag like v0.1.0)
#   UNM_WEB_PORT    webapp host port (default 8080)
#
# The MCP server is NOT published to the host by default — it carries an API
# token with full agent capabilities, so exposing it on all interfaces is a
# deliberate choice. If you need remote MCP access, add your own mapping in .env
# or a reverse proxy (with auth), e.g. UNM_MCP_PORT=8081.
#
# Postgres is likewise NOT published to the host — api/mcp reach it over the
# internal compose network only. Re-add a "5432:5432" ports entry if you need
# psql-from-host (bind 127.0.0.1, not 0.0.0.0).
`;

const body = YAML.stringify(outDoc, { lineWidth: 0 });
const content = header + '\n' + body;

// Compare-only mode (used by scripts/check-compose-sync.cjs / the compose-sync
// CI job): the committed docker-compose.yml must be byte-identical to fresh
// generator output, otherwise the gate fails and names the fix.
if (process.argv.includes('--check')) {
  const existing = fs.existsSync(outPath) ? fs.readFileSync(outPath, 'utf8') : null;
  if (existing === content) {
    console.log('docker-compose.yml is in sync with docker-compose.dev.yml');
    process.exit(0);
  }
  console.error('ERROR: docker-compose.yml is STALE — it does not match fresh generator output.');
  console.error('Fix: run `node scripts/generate-registry-compose.cjs` and commit the result.');
  process.exit(1);
}

fs.writeFileSync(outPath, content);
console.log(`wrote ${path.relative(root, outPath)} — ${skipped.length} services switched to GHCR images`);
for (const n of skipped) console.log('  ' + n);
