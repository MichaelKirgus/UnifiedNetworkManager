#!/usr/bin/env node
// Compose sync gate — run by the `compose-sync` CI job (ci.yml) and usable
// locally / as a pre-commit hook:
//
//   node scripts/check-compose-sync.cjs
//
// Two checks, both mechanical:
//
// 1. DRIFT: docker-compose.yml is GENERATED from docker-compose.dev.yml by
//    scripts/generate-registry-compose.cjs. This check regenerates it in
//    memory (generator --check mode) and fails if the committed file differs
//    — catching both "forgot to regenerate" (shelly, nut, homeassistant) and
//    hand edits to the generated file.
//
// 2. COVERAGE: every plugins/<name>/ directory (except _template) must have a
//    `<name>-plugin` service in BOTH compose files — and every `*-plugin`
//    service must have a matching plugin directory (reverse direction).
//
// Exit 0 = clean. Exit 1 = drift found; each message names the fix.

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');

function loadYaml() {
  const candidates = [path.join(root, 'api', 'node_modules', 'yaml'), 'yaml'];
  for (const c of candidates) {
    try { return require(c); } catch { /* try next candidate */ }
  }
  console.error("ERROR: cannot load the 'yaml' package — run `cd api && npm install` first.");
  process.exit(1);
}

let failed = false;

// ── 1. Generated-file drift ────────────────────────────────────────────────
try {
  execFileSync(process.execPath, [path.join(__dirname, 'generate-registry-compose.cjs'), '--check'], {
    cwd: root,
    stdio: 'inherit',
  });
} catch {
  // Generator --check already printed the reason + fix.
  failed = true;
}

// ── 2. Plugin coverage in both compose files ──────────────────────────────
const YAML = loadYaml();
const composeFiles = ['docker-compose.dev.yml', 'docker-compose.yml'];

const pluginsDir = path.join(root, 'plugins');
const pluginDirs = fs
  .readdirSync(pluginsDir, { withFileTypes: true })
  .filter((d) => d.isDirectory() && !d.name.startsWith('_'))
  .map((d) => d.name);

for (const file of composeFiles) {
  const doc = YAML.parse(fs.readFileSync(path.join(root, file), 'utf8'));
  const services = Object.keys(doc.services || {});
  const svcSet = new Set(services);

  // Forward: every plugin dir needs a service.
  for (const p of pluginDirs) {
    if (!svcSet.has(`${p}-plugin`)) {
      console.error(
        `ERROR: plugins/${p}/ has no \`${p}-plugin\` service in ${file}. ` +
          `Add it to docker-compose.dev.yml, then run ` +
          '`node scripts/generate-registry-compose.cjs`.'
      );
      failed = true;
    }
  }

  // Reverse: every *-plugin service needs a plugin dir.
  for (const s of services) {
    if (!s.endsWith('-plugin')) continue;
    const dir = s.slice(0, -'-plugin'.length);
    if (!pluginDirs.includes(dir)) {
      console.error(`ERROR: service \`${s}\` in ${file} has no matching plugins/${dir}/ directory.`);
      failed = true;
    }
  }
}

if (failed) {
  console.error('\ncompose sync check FAILED — see errors above.');
  process.exit(1);
}
console.log(
  `compose sync check passed: docker-compose.yml in sync; ` +
    `all ${pluginDirs.length} plugins wired in both compose files.`
);