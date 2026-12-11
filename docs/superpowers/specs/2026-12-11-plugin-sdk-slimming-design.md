# Plugin SDK slimming + Docker image diet — design

Date: 2026-12-11
Status: draft for approval
Scope: `packages/plugin-sdk`, all 31 plugins + `_template`, plugin Dockerfiles, `Makefile`, plugin docs.

## Intent & why

The one `@unm/plugin-sdk` package holds the whole shared login surface and makes
plugin development easy — but it drags six runtime dependencies (axios,
bonjour-service, cors, express, ssh2, ws) and a full devDependency tree into
every plugin, and every plugin Docker image ships the SDK's *dev* node_modules
plus the npm cache. Result: 540–740 MB images × 31, and ~2.7 GB of duplicated
SDK trees in local checkouts.

Two goals, in priority order:

1. **Slim the images** — biggest measured win, zero developer-facing change.
2. **Split the SDK surface** — subpath entry point for the SSH/console stack so
   non-SSH plugins never install or load ssh2/ws, and the dependency contract
   is honest about what each plugin actually uses.

Hard constraint from the owner: **plugin development must stay as easy as
today for humans and AI agents** — copy `_template`, declare deps, write code,
`make build`. Nothing may become a two-package puzzle or a versioning exercise.

## Measured facts (2026-12-11, devvm 10.36.3.1, commit 4d31209)

Image anatomy — `unm-plugin-wled-plugin`, 540 MB:

| Layer | Size | Notes |
|---|---|---|
| `/root/.npm` | **132.7 MB** | npm cache baked into every image |
| `/usr` | 130.6 MB | node:24-alpine runtime floor (node binary + npm) |
| `/app/packages/plugin-sdk/node_modules` | **97.7 MB** | SDK deps **with devDeps**: typescript 22.9M, @babel 10.8M, ts-jest 1.9M, jest, @types |
| `/app/plugins/wled/node_modules` | 4.9 MB | plugin's own (already pruned) |
| SDK dist + plugin src/dist | ~150 KB | |

All 31 built plugin images: 540–577 MB, except mailcow 740M, homeassistant
707M, lancom-lx 698M, nut 676M, opnsense 646M. node:24-alpine base: 62.8 MB.

SDK dependency weight:

- Prod-only SDK tree: **736 KB / 90 packages** (clean `--omit=dev` install).
  ssh2 ≈ 1.5 MB, ws ≈ 204 KB of the in-tree footprint — small.
- The image bloat is **not** dependency count. It is devDeps + npm cache.
- Local checkout: the Makefile `build` target does
  `cp -r packages/plugin-sdk plugins/$p/node_modules/@unm/plugin-sdk` —
  copying the SDK's **full node_modules (~88 MB with devDeps) into all 31
  plugins ≈ 2.7 GB** of duplicates.

Who uses what (src-only grep, node_modules excluded):

- `createPluginServer` (→ express, cors, bonjour-service): **all 31 plugins**
  (+ api and mcp import the SDK too, but only pure root symbols — no SSH
  symbols anywhere in api/mcp/webapp).
- axios: 12 plugins import it directly; SDK uses it in apiClient/register/
  fileRepo/tlsIdentity (all core paths).
- ssh2 surface (ssh/sftp/terminal/certificates-ssh): ~16 plugins — docker,
  fbox, generic-http, generic-ipmi, generic-snmp, generic-ssh, ix-truenas,
  lancom-lcos, lancom-lx, lancom-sx, mailcow, mikrotik-routeros,
  mikrotik-swos, openwrt, opnsense.
- ws surface (`makeConsoleUpgrade`/console): 7 plugins — generic-ipmi,
  generic-ssh, ix-truenas, lancom-lcos, lancom-lx, mikrotik-routeros, openwrt.
- `collectDeviceCertificates`: 11 plugins — fbox, generic-http, generic-snmp,
  ix-truenas, lancom-lcos, lancom-lx, lancom-sx, mikrotik-routeros,
  mikrotik-swos, openwrt, opnsense.
- plugin-test-kit and api/mcp: no SSH-surface imports.

Import-graph tangles (why a naive subpath split breaks):

- `http.ts:16` imports **SshError** (a pure Error class) from `./ssh`.
- `fileTail.ts:46` imports **shQuote** (pure string helper) from `./ssh`.
- `gpu.ts:25`, `pinning.ts:46` import **types only** (ExecResult,
  SshFingerprint) from `./ssh`.
- `certificates.ts` imports ssh2 (`Client as Ssh2Client`) **and**
  computeFingerprint from `./ssh`; computeFingerprint itself is pure
  (`crypto.createHash`).
- `index.ts` re-exports the entire ssh/sftp/terminal/consoleWs/certificates
  surface — so today, `require('@unm/plugin-sdk')` statically pulls in ssh2.
- No plugin or package deep-imports SDK internals (`@unm/plugin-sdk/dist/...`
  or `/src/...`): zero occurrences. All consumers use the package root.

Module-resolution experiment (throwaway, npm on this host):

- With npm's `file:` **symlink** layout, code inside the SDK that
  `require('ssh2')` **fails** when ssh2 is a plugin-level peer dep — Node
  resolves symlinks to realpath and walks up from `packages/plugin-sdk`,
  never seeing the plugin's `node_modules`.
- With the **real-copy** layout the Makefile already produces
  (`node_modules/@unm/plugin-sdk` = real directory inside the plugin tree),
  walk-up resolution reaches the plugin's `node_modules` normally.
- The repo's dev flow and Docker both must therefore standardise on the
  copy layout (Dockerfile: explicit `cp -r` after `npm install`, replacing
  npm's symlink — deterministic, npm-version-independent).

## Goals

1. Plugin Docker images ≤ ~180 MB (from 540–740 MB); no npm cache, no
   devDeps, no src/ in runtime images.
2. Non-SSH plugins install and load **no ssh2/ws**; SSH plugins declare them
   explicitly — the dependency contract matches reality.
3. Local checkout shrinks by ~2.5 GB (no SDK node_modules duplication).
4. Developer/agent experience unchanged or better: same `_template` copy-paste
   flow, same `make setup/build/test`, one documented import rule.
5. All 31 plugin contract tests keep passing; api/mcp/webapp unaffected.

## Non-goals / anti-goals

- **Not** splitting into multiple published packages (`@unm/plugin-sdk-ssh`
  etc.) — rejected: versioning/coordination overhead, worse agent DX.
- **Not** bundling the SDK with esbuild — rejected: build-pipeline complexity,
  native-addon (ssh2/cpu-features) risks, harder debugging.
- **Not** introducing npm workspaces — tempting for resolution elegance, but a
  monorepo-wide restructure of 31 plugins + api/mcp/webapp; out of scope.
  (Future option, noted.)
- **Not** changing the SDK's public API for non-SSH consumers: everything
  currently exported from the root (minus the ssh2-dependent surface) stays
  exported from the root.
- **Not** touching plugin business logic.

## Approaches considered

**A. Multiple packages** (`plugin-sdk-core` + `plugin-sdk-ssh`): clean
isolation, but two packages to version, wire, and document; agents must know
which package to import; Docker must copy two packages. Rejected by owner.

**B. Single package, subpath entry points (PICKED)**: keep `@unm/plugin-sdk`,
add `@unm/plugin-sdk/ssh` via package.json `exports` + `typesVersions`; move
ssh2/ws to optional peer dependencies; SSH plugins add them to their own
package.json. One package, one version, one doc story; existing root imports
keep working for the ~15 non-SSH plugins with zero changes.

**C. Bundle the SDK** (esbuild into each plugin): smallest trees, but native
addon fragility (ssh2's optional cpu-features), opaque stack traces, and a new
build stage every plugin must understand. Rejected.

## The design (approach B)

### 1. SDK restructure — untangle, then split

New pure module `src/sshPrimitives.ts` (zero imports beyond node builtins):

- Error classes: `SshError`, `SshAuthError`, `SshHostKeyError`,
  `SshTimeoutError`.
- Pure helpers: `shQuote`, `computeFingerprint`, `normalizeKeyPem`-style
  helpers that don't touch ssh2.
- Pure types: `ExecResult`, `SshFingerprint`, `SshCredentials` and friends.
  (Types must live here so the root `index.d.ts` never references ssh2 types —
  plugin tsconfigs have `skipLibCheck: true`, but agents shouldn't need
  `@types/ssh2` installed to compile a non-SSH plugin.)

Rewired imports (no behaviour change):

- `http.ts` ← sshPrimitives (SshError)
- `fileTail.ts` ← sshPrimitives (shQuote)
- `gpu.ts`, `pinning.ts` ← sshPrimitives (types)
- `certificates.ts` ← sshPrimitives (computeFingerprint); its ssh2 usage
  splits as below.
- `ssh.ts`, `sftp.ts`, `terminal.ts`, `consoleWs.ts` keep importing ssh2/ws
  directly (they are the /ssh surface).

`certificates.ts` split:

- Pure TLS/X.509 parts (parseCertificate, validateChain,
  collectCertificatesForBaseUrl TLS path, describeTlsCert) stay in core.
- SSH host-key probing (the `Ssh2Client` usage) moves behind a lazy
  `require('@unm/plugin-sdk/ssh'`-internal`) guarded by try/catch:
  `collectDeviceCertificates` stays exported from the **root** and degrades to
  TLS-only when the ssh subpath isn't available (i.e. ssh2 not installed).
  Builder must verify current behaviour when SSH credentials are absent and
  make the lazy path match it exactly — the 11 plugins calling
  `collectDeviceCertificates` get **zero import changes**.

Entry points in `packages/plugin-sdk/package.json`:

```json
"main": "dist/index.js",
"types": "dist/index.d.ts",
"exports": {
  ".":        { "types": "./dist/index.d.ts",        "default": "./dist/index.js" },
  "./ssh":    { "types": "./dist/ssh.d.ts",          "default": "./dist/ssh.js" }
},
"typesVersions": {
  "*": { "ssh": ["dist/ssh.d.ts"] }
},
"peerDependencies": { "ssh2": "^1.16.0", "ws": "^8.23.1" },
"peerDependenciesMeta": {
  "ssh2": { "optional": true },
  "ws":   { "optional": true }
},
"devDependencies": { ... "+ ssh2, ws (for the SDK's own tests) ... }
```

- One subpath (`/ssh`) only — console/terminal/ws are SSH-adjacent (console
  sessions *are* SSH), and every console user also has ssh2. Fewer entry
  points = simpler agent story.
- `exports` covers the Node runtime and jest ≥28 resolvers; `typesVersions`
  covers TypeScript's node10 resolution (all 32 plugin/SDK tsconfigs use
  `module: commonjs`; 31 leave `moduleResolution` at its node10 default, nut
  sets `"moduleResolution": "node"` explicitly — same semantics. None may be
  changed to node16/bundler as part of this work). Physical `dist/ssh.js`/`dist/ssh.d.ts` come from the existing
  `src/ssh.ts` build; if a root-level shim proves necessary for some resolver
  in practice, add `ssh.js`/`ssh.d.ts` re-export files — builder verifies with
  one console plugin's jest suite.
- Root `index.ts` **drops** the value re-exports of ssh/sftp/terminal/
  consoleWs (types may remain via sshPrimitives). `require('@unm/plugin-sdk')`
  must not load ssh2 or ws — enforced by a test (below).

### 2. Resolution layout — standardise on the real copy

Both dev and Docker must place the SDK as a **real directory** at
`plugins/<p>/node_modules/@unm/plugin-sdk` (never npm's symlink), because SDK
code resolves ssh2/express by walking up into the plugin's `node_modules`:

- `Makefile` build: existing `rm -rf … && cp -r …`, extended to
  `rm -rf <copy>/node_modules` after the copy (the SDK copy carries
  `package.json`, `dist/`, `src/` — ~2 MB — not the 88 MB dev tree).
- Dockerfiles: after the plugin's `npm install`, replace the symlink with the
  same copy (one deterministic RUN step), then `npm prune --omit=dev` the
  plugin tree.
- Consequence (my call, stated plainly): **every plugin declares the four
  universal deps it uses through the SDK** — `@unm/plugin-sdk`, `express`,
  `cors`, `bonjour-service` (+ `axios` for the 12 that import it directly).
  Most plugins already declare exactly these; the `_template` and docs make it
  a zero-thinking copy. SSH plugins additionally declare `ssh2` (+ `ws` for
  the 7 console plugins). The SDK keeps express/cors/bonjour/axios as its own
  dependencies (api/mcp and the SDK's own build need them), but the in-plugin
  copy no longer ships a node_modules.

### 3. Docker images — multi-stage, per-plugin (phase 1)

```dockerfile
# ---- build stage ----
FROM node:24-alpine AS build
WORKDIR /app
COPY packages/plugin-sdk/package.json packages/plugin-sdk/tsconfig.json packages/plugin-sdk/
COPY packages/plugin-sdk/src/ packages/plugin-sdk/src/
RUN cd packages/plugin-sdk \
 && npm install --legacy-peer-deps --no-audit --no-fund \
 && npm run build \
 && npm prune --omit=dev --legacy-peer-deps      # NEW: SDK devDeps die here
COPY plugins/<p>/package*.json plugins/<p>/tsconfig.json plugins/<p>/
RUN cd plugins/<p> && npm install --legacy-peer-deps --no-audit --no-fund \
 && rm -rf node_modules/@unm/plugin-sdk \
 && cp -r /app/packages/plugin-sdk node_modules/@unm/plugin-sdk   # NEW: copy layout
COPY plugins/<p>/src/ plugins/<p>/src/
RUN cd plugins/<p> && npm run build \
 && node -e "require('/app/plugins/<p>/node_modules/@unm/plugin-sdk')" \
 && node -e "require('/app/plugins/<p>/dist/src/index.js')" \
 && npm prune --omit=dev --legacy-peer-deps

# ---- runtime stage ----
FROM node:24-alpine
WORKDIR /app
COPY --from=build /app/plugins/<p>/dist        plugins/<p>/dist
COPY --from=build /app/plugins/<p>/node_modules plugins/<p>/node_modules
COPY --from=build /app/plugins/<p>/package.json plugins/<p>/
COPY --from=build /app/packages/plugin-sdk/dist      packages/plugin-sdk/dist
COPY --from=build /app/packages/plugin-sdk/package.json packages/plugin-sdk/
COPY plugins/<p>/icons/ plugins/<p>/icons/
COPY plugins/<p>/LICENSE.md plugins/<p>/
COPY plugins/<p>/docs/ plugins/<p>/docs/
COPY scripts/unm-privdrop.js /usr/local/lib/unm-privdrop.js
COPY scripts/docker-entrypoint.sh /usr/local/bin/unm-entrypoint.sh
RUN chmod +x /usr/local/bin/unm-entrypoint.sh \
 && addgroup -g 1001 unm && adduser -u 1001 -G unm -D app \
 && mkdir -p /data/tls && chown -R 1001:1001 /data/tls
ARG UNM_BUILD_TAG=
ENV UNM_BUILD_TAG=***
WORKDIR /app/plugins/<p>
EXPOSE <p>
ENTRYPOINT ["/usr/local/bin/unm-entrypoint.sh"]
CMD ["npm", "start"]
```

What this removes per image: npm cache 132.7 MB (never copied), SDK devDeps
~87 MB (pruned in build stage, dist-only copied), SDK src, plugin src,
typescript/jest/@babel trees. Expected: **~150–180 MB** (node runtime ~130 MB
floor + plugin prod deps ~5–15 MB + docs/icons). The `--no-audit --no-fund`
flags and `npm cache clean --force` are belt-and-braces; multi-stage already
excludes the cache from the runtime stage.

All 31 Dockerfiles + `_template` get rewritten from this one shape, fixing the
existing drift (comment wording, icons COPY position, and the three Dockerfiles
missing `UNM_BUILD_TAG`: `_template`, netcup-scp, shelly). Per-plugin extras
stay: flow-collector `EXPOSE 6343/udp`, syslog-collector `EXPOSE 514`,
file-repo extra data dir, docker's entrypoint path, icmp's `apk add iputils`
(kept in the build stage where needed — builder checks each outlier).

CI: `docker-publish.yml` derives its matrix from compose `build:` blocks and
the compose files are generated — **no CI changes required** as long as
Dockerfile paths stay `plugins/<p>/Dockerfile`.

Phase 2 (optional, later): shared base image (`unm-plugin-base` = node runtime
+ SDK dist + entrypoint scripts) → per-plugin images ~10–20 MB delta and much
smaller registry pulls. Adds a CI build-order step; deliberately deferred so
phase 1 lands without touching the publish pipeline.

### 4. Plugin migration (mechanical)

- **~15 SSH plugins**: add `ssh2` (and `ws` for the 7 console plugins) to
  `dependencies`; change `import { SshClient, … } from '@unm/plugin-sdk'` →
  `'@unm/plugin-sdk/ssh'` for the moved symbols. Pure symbols that stayed in
  the root (SshError family, resolveSshCredentials if it stays pure,
  collectDeviceCertificates) keep their root imports. tsc catches every miss.
- **~15 non-SSH plugins**: remove nothing they need; ensure the four universal
  deps are declared (most already are); delete any stray ssh2/ws declarations.
- **All**: regenerate `package-lock.json` after dep edits.
- Lazy-ssh2 `collectDeviceCertificates` means the 11 cert-consuming plugins
  need **no import changes**.

### 5. Developer/agent experience (the constraint that shapes everything)

- `plugins/_template`: package.json shows the exact dep block to copy
  (universal four; commented ssh2/ws line for SSH plugins), multi-stage
  Dockerfile, README pointer.
- `docs/PLUGIN-DEVELOPMENT.md`: new section "Dependencies you declare"
  (table: universal vs SSH vs console), the one import rule
  (**SSH/console symbols → `@unm/plugin-sdk/ssh`; everything else → root**),
  updated Dockerfile walkthrough, and the SDK-refresh note updated for the new
  copy step.
- `make setup` / `make build` / `make test` / contract kit: same commands, no
  new flags. The build target's SDK-copy step gains the node_modules exclusion.
- Error messages: if an SSH plugin forgets the ssh2 dep, the failure is a
  clear `MODULE_NOT_FOUND 'ssh2'` at startup — the Dockerfile smoke
  `require()` of the plugin entry catches it at build time instead.

## What's left to the builder

- Exact symbol migration list per plugin (grep-driven; tsc-verified).
- Whether `resolveSshCredentials` and friends stay in core or move to /ssh
  (rule: anything not importing ssh2/ws at module scope stays in core).
- jest/ts-node-dev resolution of `@unm/plugin-sdk/ssh` in the 7 console
  plugins' test suites — verify with one plugin; add root-level shim files
  only if a resolver actually fails.
- Per-plugin Dockerfile outliers during the rewrite (listed above).
- npm version differences between dev host and node:24-alpine — the explicit
  `cp -r` copy step makes the layout npm-version-independent by design.

## Verification plan

1. `make build` clean; SDK's own jest suite passes (ssh2/ws added as SDK
   devDeps so SDK tests still run).
2. New SDK test: `require('@unm/plugin-sdk')` in a context **without** ssh2
   installed must not throw (proves the root no longer pulls ssh2).
3. New SDK test: `require('@unm/plugin-sdk/ssh')` works when ssh2 is present.
4. Build + contract-test three representative plugins: **wled** (non-SSH),
   **openwrt** (SSH + console + certs), **ix-truenas** (SSH + console +
   ws-direct + certs). Run each plugin's jest suite.
5. `docker build` those three on devvm; measure sizes (target ≤ 180 MB);
   `docker run` smoke: /healthz, /discover, console WebSocket upgrade on
   openwrt.
6. Full `docker build` sweep of all 31 in CI; size report vs. the 540–740 MB
   baseline above.
7. Local checkout: `du -sh plugins/*/node_modules` before/after (~2.5 GB drop
   expected).

## Rollout & risks

Phases land independently: (1) SDK restructure + tests, (2) plugin dep/import
migration, (3) Dockerfile rewrite, (4) docs/template. Each phase keeps the
repo green; phase 3 is the visible win and can ship right after phase 2.

Risks: subpath resolution quirks in jest/ts-node-dev (mitigated: exports +
typesVersions, verified on a real console plugin before mass migration);
`collectDeviceCertificates` lazy path changing behaviour (mitigated: builder
matches existing no-credentials semantics exactly, contract tests cover cert
collection); Dockerfile rewrite drift (mitigated: one template, CI builds all
31, smoke require() of the plugin entry in every image).

Not committed per repo convention — awaiting explicit go-ahead.