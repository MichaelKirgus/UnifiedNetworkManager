# Plugin SDK Slimming + Docker Image Diet — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cut plugin Docker images from 540–740 MB to ≤180 MB and split the SDK so non-SSH plugins never install or load ssh2/ws — without changing how plugins are developed.

**Architecture:** Single `@unm/plugin-sdk` package gains a `@unm/plugin-sdk/ssh` subpath entry (exports map + typesVersions for node10 TS); pure symbols move to `src/sshPrimitives.ts`; ssh2/ws become optional peerDependencies declared by the ~10 SSH plugins. SDK ships into plugin trees as a real directory copy (never npm's symlink) so walk-up resolution finds plugin-declared deps. Multi-stage Dockerfiles exclude npm cache and devDeps from runtime images.

**Tech Stack:** Node 24 / TypeScript (commonjs, node10 resolution), npm (file: deps), jest, Docker (node:24-alpine), GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-11-plugin-sdk-slimming-design.md`

## Global Constraints

- Repo: `/opt/data/UnifiedNetworkManager`. Work on a feature branch (e.g. `feat/plugin-sdk-slimming`); the tree has unrelated dirty files (network-diagnostics docs) — never stage them.
- **Git hygiene: `git add -A` is forbidden — stage explicit paths. Commits happen ONLY on explicit user authorization — every commit step below is gated: ask the user before running `git commit`.**
- All npm installs use `--legacy-peer-deps` (repo convention).
- Do NOT change any tsconfig's `module`/`moduleResolution` (all are commonjs/node10; the design depends on that).
- Node runtime floor is ~130 MB (node:24-alpine); image target ≤180 MB is measured with `docker images` on devvm (10.36.3.1, user `agent`, key `/opt/data/home/.ssh/id_ed25519_devvm`).
- Public API rule: everything currently exported from the SDK root that does NOT need ssh2/ws at module scope stays exported from the root. Moved symbols: `SshClient`, `createSshPool`, `SftpSession`, `createSftpPool`, `resolvePath`, `SftpPathError`, `SshTerminalSession`, `SshTerminalConnection`, `createTerminalPool`, `makeConsoleUpgrade` (+ their option types).
- Version pins for new plugin deps: `ssh2: "^1.16.0"`, `ws: "^8.23.1"` (match SDK's current ranges).

## Review Focus

Failure modes the spec implies that no single task's unit tests would catch:

1. **Non-SSH plugin requires the SDK root without ssh2 installed** — must not throw `MODULE_NOT_FOUND`. Pinned by Task 1's root-require test and Task 6's wled image run.
2. **SSH plugin still imports a moved symbol from the root** — tsc must fail the build (types) and the grep in Task 3 must come back empty. Pinned by Task 3 + Task 6 contract kit on openwrt/ix-truenas.
3. **`collectDeviceCertificates` behavior drift** — SSH host-key rows must still appear when ssh2 is present, and the function must stay best-effort (never reject) when ssh2 is absent. Pinned by Task 1's lazy-require contract + Task 6 ix-truenas contract run.
4. **Runtime resolution inside Docker** — the SDK copy layout must let SDK code resolve express/cors/bonjour from the plugin tree. Pinned by the Dockerfile smoke `require()` (Task 4) and `docker run` /healthz checks (Task 6).
5. **mcp/api breakage from walk-up resolution** — mcp declares only express of the universal four; its root-require loads server.ts (cors, bonjour-service) and apiClient/register (axios). Pinned by Task 3's dep additions + Task 6 `make build` and mcp smoke start.
6. **jest/ts-node-dev subpath resolution** — console plugins' test suites import `@unm/plugin-sdk/ssh`. Pinned by Task 3 running openwrt's jest suite.

---

## File Structure

**SDK (`packages/plugin-sdk/`):**
- Create: `src/sshPrimitives.ts` — pure SSH symbols (errors, credential resolution, shQuote/wrapSudo/probePrivilege, fingerprint helpers, computeFingerprint, normalizePrivateKey) + their types. Zero imports except node builtins.
- Modify: `src/ssh.ts` — keeps only ssh2-dependent surface (`SshClient`, `SshClientOptions`, `SshPool`, `SshPoolOptions`, `createSshPool`); re-exports `./sshPrimitives` so `/ssh` is one-stop.
- Modify: `src/certificates.ts` — `probeSshHostKey` lazy-requires ssh2 inside the function; module-scope ssh2 import removed.
- Modify: `src/index.ts` — pure ssh symbols re-exported from `./sshPrimitives`; moved symbols removed from root.
- Modify: `package.json` — ssh2/ws → peerDependencies (+ optional meta) + devDependencies; add `exports` + `typesVersions`.
- Create: `src/sshSurface.test.ts` — entry-point contract tests.

**Build (`Makefile`):** SDK copy loops gain a `node_modules` exclusion (plugins + api copies).

**Plugins (31 + `_template`):** `package.json` (dep additions), `src/*.ts` (import rewrites in ~10 plugins), `Dockerfile` (all 32 rewritten multi-stage).

**Consumers:** `mcp/package.json` (+ cors, bonjour-service, axios), `docs/PLUGIN-DEVELOPMENT.md`, `plugins/_template/` (package.json, Dockerfile).

---

### Task 1: SDK restructure — sshPrimitives, /ssh entry, optional peers

**Files:**
- Create: `packages/plugin-sdk/src/sshPrimitives.ts`
- Create: `packages/plugin-sdk/src/sshSurface.test.ts`
- Modify: `packages/plugin-sdk/src/ssh.ts` (lines 58–289 move out; keep 356+ ssh2-dependent surface, re-export primitives)
- Modify: `packages/plugin-sdk/src/certificates.ts` (line 33 import; `probeSshHostKey` at line 544)
- Modify: `packages/plugin-sdk/src/index.ts` (lines 20–23, 112–119 region)
- Modify: `packages/plugin-sdk/package.json`

**Interfaces:**
- Consumes: nothing (first task).
- Produces: `@unm/plugin-sdk/ssh` entry exporting ALL ssh symbols (primitives + client/pool/sftp/terminal/console); root entry exporting pure symbols only; `sshPrimitives.ts` module used by http.ts/fileTail.ts/gpu.ts/pinning.ts indirectly (they keep importing from `./ssh`, which re-exports — no changes needed there).

- [ ] **Step 1: Write the failing entry-point tests** — `src/sshSurface.test.ts`:

```ts
describe('SDK entry points', () => {
  it('root entry loads without ssh2 or ws present', () => {
    jest.resetModules();
    jest.doMock('ssh2', () => { throw new Error('ssh2 must not be loaded by root entry'); });
    jest.doMock('ws', () => { throw new Error('ws must not be loaded by root entry'); });
    jest.isolateModules(() => {
      expect(() => require('./index')).not.toThrow();
      const sdk = require('./index');
      expect(typeof sdk.SshError).toBe('function');          // pure errors stay in root
      expect(typeof sdk.resolveSshCredentials).toBe('function');
      expect(typeof sdk.shQuote).toBe('function');
      expect(typeof sdk.computeFingerprint).toBe('function');
      expect(typeof sdk.collectDeviceCertificates).toBe('function');
      expect(sdk.SshClient).toBeUndefined();                  // ssh2 surface left root
      expect(sdk.makeConsoleUpgrade).toBeUndefined();
    });
  });

  it('/ssh entry exports the full ssh surface when ssh2 is installed', () => {
    jest.resetModules();
    jest.isolateModules(() => {
      const ssh = require('./ssh');
      expect(typeof ssh.SshClient).toBe('function');
      expect(typeof ssh.createSshPool).toBe('function');
      expect(typeof ssh.makeConsoleUpgrade).toBe('function');
      expect(typeof ssh.SftpSession).toBe('function');
      expect(typeof ssh.SshTerminalSession).toBe('function');
      expect(typeof ssh.SshError).toBe('function');           // re-exported primitives
      expect(typeof ssh.resolveSshCredentials).toBe('function');
    });
  });
});
```

If jest's `doMock`-throw idiom misbehaves with the installed jest version, equivalent acceptable form: require root, then assert `Object.keys(require.cache)` contains no path matching `/ssh2/` or `/node_modules/ws/`. The assertion that matters: **root require succeeds and exposes pure symbols but not `SshClient`/`makeConsoleUpgrade`.**

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd packages/plugin-sdk && npx jest sshSurface`
Expected: FAIL — `SshClient` is currently defined on root, root require currently pulls ssh2.

- [ ] **Step 3: Create `src/sshPrimitives.ts`** — move these verbatim from `ssh.ts` (line numbers are current HEAD): `SshError` (58), `SshAuthError` (66), `SshHostKeyError` (69), `SshTimeoutError` (79), `SshCredentials` (86), `ResolveSshOptions` (98), `resolveSshCredentials` (135) + its internal `resolveFromFields` helper, `resolveSlotFields` (152), `resolveRootSlotCredentials` (163), `SudoExecBackend` (174), `PrivilegeMode` (180), `PrivilegeProbe` (183), `shQuote` (191), `wrapSudo` (201), `probePrivilege` (218), `SshFingerprint` (235), `normalizeFingerprint` (244), `fingerprintMatches` (257), `computeFingerprint` (269), `normalizePrivateKey` (289), `ExecResult` (356). File imports only node builtins (crypto for computeFingerprint). Check `updates.ts` for any `./ssh` import that would pull ssh2 types into the root d.ts (`grep -n "from './ssh'" packages/plugin-sdk/src/updates.ts`) — if `SshUpdatesOptions` references moved types, re-point it at `./sshPrimitives`.

- [ ] **Step 4: Trim `src/ssh.ts`** — keep `SshClientOptions` (363), `SshClient` (404), `SshPoolOptions` (669), `SshPool` (677), `createSshPool` (690) and the ssh2 imports (lines 48–49). Add `export * from './sshPrimitives';` at the top so `/ssh` re-exports everything. Update `sftp.ts`/`terminal.ts` imports only if tsc complains (they import `{ SshError }`/types from `./ssh`, which still works via the re-export).

- [ ] **Step 5: Lazy ssh2 in `src/certificates.ts`** — remove the module-scope `import { Client as Ssh2Client } from 'ssh2'` (line 33). Inside `probeSshHostKey` (line 544), wrap the ssh2 access:

```ts
let Ssh2Client: typeof import('ssh2').Client;
try {
  Ssh2Client = require('ssh2').Client;
} catch {
  return Promise.resolve({ error: 'ssh2 not installed — SSH host-key probing unavailable' });
}
```

(the `typeof import('ssh2')` type annotation keeps tsc happy without a runtime import; if it errors under node10 resolution, use `// eslint-disable` style any-cast with a comment — builder's choice, behavior identical). Contract: `probeSshHostKey` and `collectDeviceCertificates` never reject; missing ssh2 degrades to a `{ error }` row-skip exactly like an unreachable host does today.

- [ ] **Step 6: Rewire `src/index.ts`** — replace the ssh export block (current lines ~112–119): export pure symbols from `./sshPrimitives` (SshError family, resolveSshCredentials, resolveSlotFields, resolveRootSlotCredentials, wrapSudo, probePrivilege, shQuote, normalizeFingerprint, fingerprintMatches, computeFingerprint, normalizePrivateKey + types SshCredentials, ExecResult, SshFingerprint, SudoExecBackend, PrivilegeMode, PrivilegeProbe, ResolveSshOptions); DELETE root exports of SshClient, createSshPool, SshClientOptions, SshPool, SshPoolOptions, SftpSession, createSftpPool, resolvePath, SftpPathError (+ sftp types), SshTerminalSession, SshTerminalConnection, createTerminalPool (+ terminal types, lines 20–21), makeConsoleUpgrade (+ consoleWs types, lines 22–23). Certificates exports (all of them) and pinning exports stay untouched.

- [ ] **Step 7: `package.json`** — move `ssh2`/`ws` from `dependencies` to:

```json
"peerDependencies": { "ssh2": "^1.16.0", "ws": "^8.23.1" },
"peerDependenciesMeta": { "ssh2": { "optional": true }, "ws": { "optional": true } },
"devDependencies": { ...existing..., "ssh2": "^1.16.0", "ws": "^8.23.1" },
"exports": {
  ".":      { "types": "./dist/index.d.ts", "default": "./dist/index.js" },
  "./ssh":  { "types": "./dist/ssh.d.ts",   "default": "./dist/ssh.js" }
},
"typesVersions": { "*": { "ssh": ["dist/ssh.d.ts"] } }
```

Keep `main`, `types`, existing `overrides`. Then `cd packages/plugin-sdk && npm install --legacy-peer-deps` (installs ssh2/ws as devDeps for SDK's own tests).

- [ ] **Step 8: Run SDK tests + build**

Run: `cd packages/plugin-sdk && npx jest && npm run build`
Expected: sshSurface tests PASS; full SDK suite passes (ssh2/ws present as devDeps); `dist/ssh.js` + `dist/ssh.d.ts` exist; `dist/index.js` contains no `require("ssh2")` (verify: `grep -c 'require("ssh2")' dist/index.js` → 0).

- [ ] **Step 9: Commit (REQUIRES USER AUTHORIZATION)** — stage `packages/plugin-sdk/` explicitly; message: `feat(sdk): split ssh surface into @unm/plugin-sdk/ssh, ssh2/ws optional peers`.

---

### Task 2: Makefile — slim SDK copies

**Files:**
- Modify: `Makefile` (build target, "Refreshing file:-linked copies" section)

**Interfaces:**
- Consumes: Task 1's SDK layout (copy = package.json + dist/ + src/ + tsconfig.json, no node_modules).
- Produces: every `plugins/*/node_modules/@unm/plugin-sdk` and `api/node_modules/@unm/plugin-sdk` copy without node_modules (~1–2 MB instead of ~90 MB).

- [ ] **Step 1: Add node_modules exclusion after each copy** — in the plugin loop, after `cp -r packages/plugin-sdk plugins/$$p/node_modules/@unm/plugin-sdk`, add `rm -rf plugins/$$p/node_modules/@unm/plugin-sdk/node_modules;`. Same for the api copy (`rm -rf api/node_modules/@unm/plugin-sdk/node_modules`). Leave the snmp-client/lancom-shared loops unchanged (out of scope; note as follow-up candidate in the commit message).

- [ ] **Step 2: Rebuild and measure**

Run: `make build 2>&1 | tail -5 && du -sh plugins/wled/node_modules/@unm/plugin-sdk api/node_modules/@unm/plugin-sdk`
Expected: build succeeds; each SDK copy ≤ ~3 MB (was ~90 MB). If any plugin's build fails on a missing module, that plugin was relying on the copied SDK node_modules — fix by adding the missing dep to that plugin's package.json (walk-up rule), not by restoring the copy.

- [ ] **Step 3: Verify disk drop**

Run: `du -sh plugins/*/node_modules | awk '{s+=$1} END {print s"K total"}'` (compare against pre-change baseline recorded in Step 2's session notes)
Expected: multi-GB drop (baseline was ~2.7 GB of SDK duplication across 31 plugins).

- [ ] **Step 4: Commit (REQUIRES USER AUTHORIZATION)** — stage `Makefile`; message: `build: exclude node_modules from file:-linked SDK copies`.

---

### Task 3: Plugin + consumer migration (deps, imports, lockfiles)

**Files:**
- Modify: 10 plugin `package.json`s (ssh2 dep), 7 of those (ws dep), `mcp/package.json` (+ cors, bonjour-service, axios)
- Modify: ~10 plugin `src/*.ts` (import rewrites — exact list below)
- Modify: affected `package-lock.json`s (regenerated by npm install)

**Interfaces:**
- Consumes: Task 1's `/ssh` entry; Task 2's copy layout.
- Produces: every plugin compiling against the new entries; contract kit green.

**Symbol → entry mapping (the decision — apply mechanically):**

From `@unm/plugin-sdk` root → **`@unm/plugin-sdk/ssh`**: `SshClient`, `createSshPool`, `SshClientOptions`, `SshPool`, `SshPoolOptions`, `SftpSession`, `createSftpPool`, `resolvePath`, `SftpPathError`, `SftpCredentials`, `SftpSessionOptions`, `SftpPool`, `SftpPoolOptions`, `FsEntry`, `FsListResult`, `FsStat`, `SshTerminalSession`, `SshTerminalConnection`, `createTerminalPool`, `TerminalCredentials`, `TerminalPtyOptions`, `TerminalConnectionOptions`, `TerminalPool`, `TerminalPoolOptions`, `makeConsoleUpgrade`, `ConsoleEndpointOptions`, `ConsoleUpgradeHandler`.

**Stay in root (do NOT rewrite):** `SshError`, `SshAuthError`, `SshHostKeyError`, `SshTimeoutError`, `resolveSshCredentials`, `resolveSlotFields`, `resolveRootSlotCredentials`, `wrapSudo`, `probePrivilege`, `shQuote`, `normalizeFingerprint`, `fingerprintMatches`, `computeFingerprint`, `normalizePrivateKey`, `SshCredentials`, `ExecResult`, `SshFingerprint`, `SudoExecBackend`, `PrivilegeMode`, `PrivilegeProbe`, all certificates exports (`parseCertificate`, `validateChain`, `probeTlsEndpoint`, `probeSshHostKey`, `collectDeviceCertificates`, `collectCertificatesForBaseUrl`, `parseProbeTarget` + types), all pinning exports (`dynamicSshHostVerifier`, `makeSshHostVerifier`, etc.).

**Per-plugin work (current-HEAD usage, grep-verified):**

| Plugin | deps to add | import rewrites |
|---|---|---|
| docker | ssh2 | createSshPool → /ssh |
| generic-ipmi | ssh2, ws | SshTerminalSession, makeConsoleUpgrade → /ssh |
| generic-ssh | ssh2, ws | SshClient, createSshPool, SftpSession, createSftpPool, createTerminalPool, makeConsoleUpgrade → /ssh (SshError/SshTimeoutError/collectGpuRows stay root) |
| ix-truenas | ssh2, ws | SshClient, createSshPool, createSftpPool, createTerminalPool, makeConsoleUpgrade → /ssh (direct `ws` import already declared-needed) |
| lancom-lcos | ssh2, ws | SshTerminalSession, createSftpPool, createTerminalPool, makeConsoleUpgrade → /ssh |
| lancom-lx | ssh2, ws | createTerminalPool, makeConsoleUpgrade → /ssh |
| mailcow | ssh2 | createSshPool → /ssh |
| mikrotik-routeros | ssh2, ws | SshClient, createSshPool, SftpSession, createSftpPool, createTerminalPool, makeConsoleUpgrade → /ssh (collectDeviceCertificates/dynamicSshHostVerifier/resolveSshCredentials stay root) |
| openwrt | ssh2, ws | SshClient, createSshPool, createTerminalPool, makeConsoleUpgrade → /ssh |
| opnsense | ssh2 | createSshPool → /ssh |

All other 21 plugins: no import changes; verify they declare the universal four (`@unm/plugin-sdk`, `express`, `cors`, `bonjour-service`; + `axios` for the 12 that import it directly — most already do; add where missing).

- [ ] **Step 1: mcp deps** — add `"cors": "^2.8.5"`, `"bonjour-service": "^1.2.1"`, `"axios": "^1.21.1"` to `mcp/package.json` (its root-require loads server.ts → cors/bonjour, and apiClient/register/tlsIdentity → axios; it currently declares only express). api/package.json already declares all four + ws — verify only.

- [ ] **Step 2: Apply dep additions + import rewrites** per the table. Rewrite only the import specifier line(s), e.g. `import { createSshPool } from '@unm/plugin-sdk'` → `import { createSshPool } from '@unm/plugin-sdk/ssh'`; split mixed imports (some symbols root, some /ssh) into two import statements. Add `"ssh2": "^1.16.0"` / `"ws": "^8.23.1"` to `dependencies`.

- [ ] **Step 3: Regenerate lockfiles + reinstall** — for each touched plugin and mcp: `cd plugins/<p> && npm install --legacy-peer-deps` (updates package-lock.json). Then `make build` (re-copies slim SDK, rebuilds everything).

- [ ] **Step 4: Verify no stray root imports of moved symbols**

Run: `grep -rn --exclude-dir=node_modules --exclude-dir=dist --include='*.ts' -E "from '@unm/plugin-sdk'" plugins/*/src | grep -E "\b(SshClient|createSshPool|SftpSession|createSftpPool|resolvePath|SftpPathError|SshTerminalSession|SshTerminalConnection|createTerminalPool|makeConsoleUpgrade)\b"`
Expected: EMPTY output (exit 1). Any hit = missed rewrite; fix it.

- [ ] **Step 5: Run jest suites of the console plugins that have them**

Run: `cd plugins/openwrt && npm test` (and mailcow, opnsense, generic-ssh, mikrotik-routeros, nut, shelly, web-fetch, homeassistant, lancom-lx, netcup-scp — those with a `test` script)
Expected: PASS. If a suite fails resolving `@unm/plugin-sdk/ssh`, the jest resolver needs the physical shim: create `packages/plugin-sdk/ssh.js` (`module.exports = require('./dist/ssh.js');`) and `packages/plugin-sdk/ssh.d.ts` (`export * from './dist/ssh';`) and re-run. Record which path was needed in the commit message.

- [ ] **Step 6: Run the contract kit**

Run: `node packages/plugin-test-kit/bin/run-all.mjs`
Expected: all plugins pass (CI entry point; same gate docker-publish uses).

- [ ] **Step 7: mcp smoke** — `cd mcp && npm run build` then start it briefly against a stub or `--help`-style check per its existing dev flow; confirm no MODULE_NOT_FOUND at boot. (If mcp has no quick boot mode, `node -e "require('./dist/index.js')"` style smoke per its package.json.)

- [ ] **Step 8: Commit (REQUIRES USER AUTHORIZATION)** — stage the touched plugin/mcp paths explicitly (never `-A`); message: `feat(plugins): migrate to @unm/plugin-sdk/ssh, declare ssh2/ws + universal deps`.

---

### Task 4: Dockerfile rewrite — multi-stage, all 32

**Files:**
- Modify: `plugins/*/Dockerfile` (31 plugins + `_template`)

**Interfaces:**
- Consumes: Tasks 1–3 (SDK layout, deps).
- Produces: runtime images ≤180 MB with identical entrypoint/privdrop/healthcheck behavior.

- [ ] **Step 1: Inventory per-plugin extras before rewriting** — for each plugin Dockerfile record: extra `apk add` packages, extra `COPY` sources (icons/, docs/, data dirs), extra `EXPOSE` (tcp/udp), non-standard entrypoint/CMD, env vars. Known: flow-collector `EXPOSE 6343/udp`; syslog-collector `EXPOSE 514`; file-repo extra data dir; netcup-scp + shelly + _template currently MISSING `UNM_BUILD_TAG` (drift to fix); icons/ COPY present in some (wled) but not others (docker) — copy only when the dir exists.

- [ ] **Step 2: Rewrite from the design doc's template** (`docs/superpowers/specs/2026-12-11-plugin-sdk-slimming-design.md` §3): build stage (SDK install→build→`npm prune --omit=dev`→plugin install→**replace symlink with `rm -rf node_modules/@unm/plugin-sdk && cp -r /app/packages/plugin-sdk node_modules/@unm/plugin-sdk`**→plugin build→smoke `require()` of SDK copy and plugin entry→`npm prune --omit=dev`), runtime stage (node:24-alpine; COPY only plugin dist/node_modules/package.json, SDK dist/package.json, icons/LICENSE/docs when present, privdrop + entrypoint scripts; same uid/gid 1001, UNM_BUILD_TAG ARG/ENV, EXPOSE, ENTRYPOINT, CMD). Use `--no-audit --no-fund` on all installs. Keep the healthcheck contract unchanged (compose defines it, not the Dockerfile).

- [ ] **Step 3: Build the three representative images on devvm**

Run (from repo root, scp/rsync the branch to devvm or build there per the existing dev flow): wled (non-SSH), openwrt (SSH+console+certs), ix-truenas (SSH+console+direct ws+certs).
Expected: all three build; `docker images` shows ≤180 MB each (baseline: 540–577 MB).

- [ ] **Step 4: Smoke-run them**

Run each: `docker run` with the compose service's env shape; check `/healthz` responds, `/discover` returns the plugin descriptor, and for openwrt/ix-truenas the console WebSocket upgrade path initializes (no ssh2 MODULE_NOT_FOUND in logs).
Expected: clean boot, no `MODULE_NOT_FOUND`, healthcheck green.

- [ ] **Step 5: Commit (REQUIRES USER AUTHORIZATION)** — stage `plugins/*/Dockerfile` explicitly; message: `build(plugins): multi-stage Dockerfiles — images 540MB → ~150-180MB`.

---

### Task 5: Docs + _template (the agent-DX deliverable)

**Files:**
- Modify: `docs/PLUGIN-DEVELOPMENT.md`
- Modify: `plugins/_template/package.json`, `plugins/_template/Dockerfile`

**Interfaces:**
- Consumes: everything above.
- Produces: the copy-paste starting point a human or AI agent uses for plugin #32.

- [ ] **Step 1: PLUGIN-DEVELOPMENT.md** — add/update:
  - "Dependencies you declare" table: universal four (`@unm/plugin-sdk`, `express`, `cors`, `bonjour-service`) for every plugin; `axios` when the plugin imports it directly; `ssh2` for SSH-surface plugins; `ws` additionally for console/terminal plugins.
  - The one import rule: **SSH/console symbols (`SshClient`, `createSshPool`, `SftpSession`, `SshTerminalSession`, `createTerminalPool`, `makeConsoleUpgrade`, + option types) → `@unm/plugin-sdk/ssh`; everything else → `@unm/plugin-sdk` root.** Include the moved-vs-stayed symbol list from Task 3.
  - Updated Dockerfile walkthrough pointing at the multi-stage `_template/Dockerfile`.
  - SDK-refresh note: `make build` re-copies the slim SDK (no node_modules) — plugins must declare what they need.

- [ ] **Step 2: `_template`** — package.json: universal four deps + a commented block showing the ssh2/ws lines for SSH plugins; Dockerfile: the multi-stage template with `<p>` placeholders filled for the template name; keep `main: dist/src/index.js`, scripts, overrides as-is.

- [ ] **Step 3: Verify template compiles** — `cp -r plugins/_template /tmp/tpl-check && cd /tmp/tpl-check && sed -i 's/unm-plugin-template/unm-plugin-tplcheck/' package.json && npm install --legacy-peer-deps && npx tsc --noEmit` (or make-build equivalent); clean up /tmp/tpl-check.

- [ ] **Step 4: Commit (REQUIRES USER AUTHORIZATION)** — stage `docs/PLUGIN-DEVELOPMENT.md`, `plugins/_template/`; message: `docs: plugin SDK subpath rules + multi-stage template`.

---

### Task 6: Full verification sweep

**Files:** none (verification only)

- [ ] **Step 1: Full clean build** — `make clean && make setup && make build`; expected: green, no MODULE_NOT_FOUND anywhere.

- [ ] **Step 2: SDK + contract suites** — `cd packages/plugin-sdk && npx jest`; `node packages/plugin-test-kit/bin/run-all.mjs`; expected: all green.

- [ ] **Step 3: Docker sweep** — build all 31 plugin images on devvm (CI does this per-push; run the compose build or the publish workflow's matrix locally). Produce a size table: old (540–740 MB baseline from spec) vs new. Expected: every image ≤180 MB except documented outliers; total host disk drop reported.

- [ ] **Step 4: Spot-run 5 images** — wled (non-SSH), openwrt (SSH+console), ix-truenas (SSH+console+ws), generic-snmp (certs-only consumer, no ssh2 dep), mailcow (SSH, biggest image). Each: boots, /healthz green, no ssh2 errors in logs; ix-truenas/openwrt console upgrade path works.

- [ ] **Step 5: Report** — summarize to the user: size table, contract-kit status, any follow-ups (snmp-client/lancom-shared copy slimming, shared base image phase 2). Do NOT push or merge — user decides.

---

## Self-Review Notes

- Spec coverage: §1 SDK restructure → Task 1; §2 resolution layout → Task 2; §3 Docker → Task 4; §4 plugin migration → Task 3; §5 agent DX → Task 5; verification plan → Task 6. Peer-dep devDeps-for-SDK-tests → Task 1 Step 7. Lazy certificates → Task 1 Step 5. Drift fixes (UNM_BUILD_TAG) → Task 4 Step 1.
- Known builder discretion: jest doMock idiom (Task 1 Step 1 fallback), ssh2 lazy-require typing (Task 1 Step 5), physical shim only if a resolver actually fails (Task 3 Step 5), per-plugin Dockerfile extras (Task 4 Step 1).
- Type consistency: symbol names in the Task 3 mapping table match Task 1's export split exactly (verified against index.ts lines 20–23 + 112–119 and ssh.ts/sftp.ts/terminal.ts/consoleWs.ts export lists at HEAD).