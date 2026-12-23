# Missing App Profiles Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the application-observability gap for the workloads actually running in prod: extend two existing profile matchers and add ~24 new builtin health-only profiles so every significant running container matches an app profile.

**Architecture:** Pure data changes to `api/src/applications/presets.ts` (the builtin `BUILTIN_PROFILES` catalog) plus matcher tests in `presets.test.ts` and a docs table update in `docs/APPS-METRICS.md`. Profiles auto-seed into the `appProfiles` table via the existing `missingBuiltinProfiles` path (idempotent, never clobbers user edits) when the `appMetricCollect` worker runs after the next prod deploy — no migration, no webapp work, no API changes.

**Tech Stack:** TypeScript (api — **Jest** runner: `npx jest`, NOT vitest; vitest is webapp-only), existing `AppProfile`/`AppHealthCheck` types (`applications/catalog.ts`, `applications/health.ts`).

**Spec:** This plan IS the spec — its data source is the prod survey of 2026-12-22 (MCP `get_containers`/`get_storage` against prod, matched against the repo's 17 builtin profiles). The survey table below is the authoritative workload list; prod has no apps routes yet (confirmed by user), so these profiles land in the repo now and take effect at the next prod deploy.

## Global Constraints

- Builtin health checks are conservative network checks only (http/tcp) — **never exec** (exec health is opt-in per device via `appExecHealthEnabled`; see presets.ts header comment).
- **No metrics declarations** for any new profile in this plan — health-only, following the vaultwarden precedent ("Do NOT 'complete' this with fabricated declarations"). Metrics graduate per-profile later, verified against upstream.
- Matchers are regex sources tested (unanchored `re.test`) against the **normalized image ref AND its basename** (`normalizeImageRef` lowercases and strips `:tag`/`@digest`). First matching profile wins — order in `BUILTIN_PROFILES` matters.
- Exact prod image refs come from the 2026-12-22 survey below — tests must use those refs verbatim.
- Docs drift rule: `docs/APPS-METRICS.md` profile table updated in the same commit as the profiles it describes.
- Commit per task; explicit paths only (`git add <files>`), never `-A`. No push/PR without explicit authorization.

## Review Focus

1. **Registry-prefixed images must still match** — `ghcr.io/…`, `docker.litellm.ai/…`, `docker.io/…`, `lscr.io/…` refs normalize to the full path; an anchored `^name$` matcher only hits when the *basename* equals name. Every new matcher is tested against its exact prod ref (task tests do this).
2. **`{port}` resolves to `ports[0]`** (first exposed container port). An app whose health endpoint lives on a non-primary port gets a false critical. Profiles below use `{port}` only where the health endpoint is on the app's primary port; otherwise an explicit port is pinned in the URL.
3. **`expectStatus` is exact-equality; axios follows redirects** — an endpoint that 302s to a 200 page passes with `expectStatus: 200`; one that 401s without auth fails. Every declared endpoint is verified against upstream docs in-task before the declaration is written (task 3 verification step).
4. **Multiple checks are AND-ed** (any failure → critical). Keep one check per profile unless two are independently certain.
5. **Unanchored matchers can shadow** — if any profile needs an unanchored matcher (registry-prefixed refs where the basename is generic, e.g. `bitwarden/lite`), it must be specific enough not to match other images; negative tests cover this.

---

## Prod survey (2026-12-22) — data source

Running containers with **no builtin profile match** (~120), grouped. Matched already: MySQL 33, Redis 11, PostgreSQL 10, Nextcloud 4, nginx 3, NPM 1, Elasticsearch 1 (63 total).

| Family | Exact prod refs (count) | Decision |
|---|---|---|
| Valkey (Redis fork) | `docker.io/valkey/valkey:9-alpine` (1) | Task 1 — extend redis matcher |
| TimescaleDB (PG ext.) | `timescale/timescaledb:2.21.1-pg17` (1) | Task 1 — extend postgres matcher |
| LiteLLM | `docker.litellm.ai/berriai/litellm:latest` (1) | Task 2 |
| Matrix: Synapse | `matrixdotorg/synapse:latest` (12) | Task 2 |
| Home Assistant | `ghcr.io/home-assistant/home-assistant:stable` (2) | Task 2 |
| Paperless-ngx | `ghcr.io/paperless-ngx/paperless-ngx:3.6.0` (1) | Task 2 |
| Plex | `lscr.io/linuxserver/plex:latest` (1) | Task 2 |
| llama.cpp server | `ghcr.io/ggml-org/llama.cpp:server` (1) | Task 2 |
| LibreSpeed | `lscr.io/linuxserver/librespeed:latest` (1) | Task 2 |
| SFTPGo | `drakkan/sftpgo:latest` (1) | Task 2 |
| Zabbix server | `zabbix/zabbix-server-pgsql:7.4.11-alpine` (1) | Task 2 |
| Zabbix web | `zabbix/zabbix-web-nginx-pgsql:7.4.11-alpine` (1) | Task 2 |
| Mastodon | `linuxserver/mastodon:latest` (2) | Task 3 |
| Open WebUI | `ghcr.io/open-webui/open-webui:main-slim` (1) | Task 3 |
| Guacamole | `guacamole/guacamole:latest` (1) + `guacamole/guacd:latest` (1) | Task 3 |
| Apache Tika | `docker.io/apache/tika:3.3.1.0` (1) | Task 3 |
| Gotenberg | `docker.io/gotenberg/gotenberg:8.37` (1) | Task 3 |
| Hibiscus | `iari/hibiscus-server:latest` (1) | Task 3 |
| TubeArchivist | `bbilly1/tubearchivist:latest` (1) | Task 3 |
| Element Web | `vectorim/element-web:latest` (3) | Task 3 |
| Synapse Admin | `awesometechnologies/synapse-admin:latest` (1) | Task 3 |
| Maubot | `dock.mau.dev/maubot/maubot:latest` (1) | Task 3 |
| EasyReservation (custom) | `ghcr.io/michaelkirgus/easyreservation/backend:…` (15), `…/frontend:…` (3) | Task 4 — user input |
| Hermes Agent | `nousresearch/hermes-agent:latest` (1) | Task 4 — user input |
| Bitwarden | `ghcr.io/bitwarden/lite:latest` (1) | Task 4 — user input |
| Legacy PHP | `webdevops/php-apache:8.3` (5) | Task 4 — optional, user decides |
| Backup sidecars | `databack/mysql-backup` (8), `prodrigestivill/postgres-backup-local` (8) | **Skip** — infra |
| Tor fleet | `osminogin/tor-simple` (7), `…/snowflake:latest` (7) | **Skip** — infra |
| Zabbix agents/proxies | `zabbix/zabbix-agent2` (7), `zabbix-agent` (1), `zabbix-proxy-mysql` (22), SRV03 ×6 | **Skip** — monitoring infra (server+web covered in task 2) |
| Utilities | `mlabbe/iperf3` (2), `mikolatero/vlmcsd` (2), `stecklars/dynamic-dns-netcup-api` (2), `dperson/samba` (1), `freeradius/freeradius-server` (1) | **Skip** — freeradius is UDP (tcp check can't validate it); others are utilities |
| UNM's own | `ghcr.io/michaelkirgus/unifiednetworkmanager/ix-truenas-plugin:v0.36.0` (1), `…/unm-radius:v0.36.0` (1) | **Skip** — UNM monitors itself |

---

### Task 1: Extend redis + postgres matchers (valkey, timescaledb)

**Files:**
- Modify: `api/src/applications/presets.ts` (redis profile ~line 102, postgres profile ~line 36)
- Test: `api/src/applications/presets.test.ts`

**Interfaces:**
- Consumes: existing `redis`/`postgres` profile ids (health + metrics declarations unchanged).
- Produces: `matchProfile('docker.io/valkey/valkey:9-alpine', BUILTIN_PROFILES)?.id === 'redis'`; `matchProfile('timescale/timescaledb:2.21.1-pg17', BUILTIN_PROFILES)?.id === 'postgres'`.

- [ ] **Step 1: Write the failing test** — in `presets.test.ts`, add a test `matches fork images to their upstream profiles (2026-12 survey)`:

```ts
expect(matchProfile('docker.io/valkey/valkey:9-alpine', BUILTIN_PROFILES)?.id).toBe('redis');
expect(matchProfile('timescale/timescaledb:2.21.1-pg17', BUILTIN_PROFILES)?.id).toBe('postgres');
```

- [ ] **Step 2: Run to verify RED** — `cd api && npx jest src/applications/presets.test.ts`; expect FAIL (both resolve to `null`).
- [ ] **Step 3: Extend matchers** — redis profile: add `'^valkey$'` to its `imageMatchers` (basename of `docker.io/valkey/valkey` is `valkey`). postgres profile: add `'^timescaledb$'`. Keep existing matchers and array order otherwise unchanged.
- [ ] **Step 4: Run to verify GREEN** — same command; expect PASS (existing match assertions still pass — no shadowing: `valkey`/`timescaledb` are new basename space).
- [ ] **Step 5: Commit** — `git add api/src/applications/presets.ts api/src/applications/presets.test.ts && git commit -m "feat(api): match valkey→redis and timescaledb→postgres profiles (2026-12 prod survey)"`

### Task 2: Batch-1 health-only profiles (high-confidence endpoints)

Ten profiles. **All health-only** (no metrics). Verify each endpoint against upstream docs (web search) before writing its declaration; if an endpoint can't be verified, downgrade that profile to a TCP-only check (port from the table) and note it in the commit message.

**Files:**
- Modify: `api/src/applications/presets.ts` (append before the closing `];` of `BUILTIN_PROFILES`)
- Test: `api/src/applications/presets.test.ts`

**Interfaces:**
- Produces: new profile ids `litellm`, `synapse`, `homeassistant`, `paperlessngx`, `plex`, `llamacpp`, `librespeed`, `sftpgo`, `zabbixserver`, `zabbixweb` — each matching its exact prod ref (tests below) and round-tripping through `parseHealthChecks`.

| id | name | imageMatchers | health check (verify before writing) |
|---|---|---|---|
| `litellm` | LiteLLM Proxy | `['^litellm$']` | `http://{ip}:{port}/health/liveness` expect 200 (port 4000) |
| `synapse` | Matrix Synapse | `['^synapse$']` | `http://{ip}:{port}/health` expect 200 (port 8008) |
| `homeassistant` | Home Assistant | `['^home-assistant$']` | `http://{ip}:{port}/` expect 200 (port 8123) |
| `paperlessngx` | Paperless-ngx | `['^paperless-ngx$']` | `http://{ip}:{port}/` expect 200 (port 8000) |
| `plex` | Plex Media Server | `['^plex$']` | `tcp 32400` (HTTP root redirects — TCP is the honest check) |
| `llamacpp` | llama.cpp Server | `['^llama\\.cpp$']` (escape the dot!) | `http://{ip}:{port}/health` expect 200 (port 8080) |
| `librespeed` | LibreSpeed | `['^librespeed$']` | `http://{ip}:{port}/` expect 200 (port 80) |
| `sftpgo` | SFTPGo | `['^sftpgo$']` | `tcp 8080` (`/api/status` is auth-gated — TCP only) |
| `zabbixserver` | Zabbix Server | `['^zabbix-server-pgsql$', '^zabbix-server-mysql$']` | `tcp 10051` |
| `zabbixweb` | Zabbix Web | `['^zabbix-web-nginx-pgsql$', '^zabbix-web-nginx-mysql$', '^zabbix-web-apache-pgsql$']` | `http://{ip}:{port}/` expect 200 (login page; port 80/8443 — pin explicit port if ports[0] ordering is uncertain) |

- [ ] **Step 1: Write the failing test** — add to `presets.test.ts` a table-driven test `matches batch-1 prod image refs (2026-12 survey)`:

```ts
const batch1: [string, string][] = [
  ['docker.litellm.ai/berriai/litellm:latest', 'litellm'],
  ['matrixdotorg/synapse:latest', 'synapse'],
  ['ghcr.io/home-assistant/home-assistant:stable', 'homeassistant'],
  ['ghcr.io/paperless-ngx/paperless-ngx:3.6.0', 'paperlessngx'],
  ['lscr.io/linuxserver/plex:latest', 'plex'],
  ['ghcr.io/ggml-org/llama.cpp:server', 'llamacpp'],
  ['lscr.io/linuxserver/librespeed:latest', 'librespeed'],
  ['drakkan/sftpgo:latest', 'sftpgo'],
  ['zabbix/zabbix-server-pgsql:7.4.11-alpine', 'zabbixserver'],
  ['zabbix/zabbix-web-nginx-pgsql:7.4.11-alpine', 'zabbixweb'],
];
for (const [ref, id] of batch1) {
  expect(matchProfile(ref, BUILTIN_PROFILES)?.id, ref).toBe(id);
}
```

plus a health round-trip test: for every profile in `batch1`, `parseHealthChecks(JSON.stringify(byId(id)!.healthChecks))` deep-equals the original (import `parseHealthChecks` from `./health`).

- [ ] **Step 2: Run to verify RED** — expect FAIL (10 profiles undefined).
- [ ] **Step 3: Verify endpoints** — web-search each app's health endpoint (litellm `/health/liveness`, synapse `/health`, llama.cpp `/health`, etc.); confirm status-without-auth semantics (redirects followed by axios; 401 fails). Record any downgrades to TCP.
- [ ] **Step 4: Add the 10 profiles** — one `profile(...)` entry each per the table, `healthChecks` only, `metrics` default `[]`. Add a short comment per profile citing the verified endpoint + source date (house style, see vaultwarden/rabbitmq comments).
- [ ] **Step 5: Run to verify GREEN** — `cd api && npx jest src/applications/presets.test.ts`; expect PASS.
- [ ] **Step 6: Commit** — `git add api/src/applications/presets.ts api/src/applications/presets.test.ts && git commit -m "feat(api): batch-1 health-only app profiles (litellm, synapse, HA, paperless, plex, llama.cpp, librespeed, sftpgo, zabbix server/web)"`

### Task 3: Batch-2 profiles (verify-first endpoints)

Eleven profiles (guacamole + guacd are separate because their health surfaces differ). Same rules as task 2; **every profile has an explicit verification step — if verification fails, the profile is downgraded (TCP) or dropped (noted in the commit + PR body)**.

**Files:** same as task 2.

**Interfaces:**
- Produces: ids `mastodon`, `openwebui`, `guacamole`, `guacd`, `tika`, `gotenberg`, `hibiscus`, `tubearchivist`, `elementweb`, `synapseadmin`, `maubot` (11 entries — guacamole+guacd are separate profiles because their health surfaces differ).

| id | name | imageMatchers | health check (verify first) |
|---|---|---|---|
| `mastodon` | Mastodon | `['^mastodon$']` | `http://{ip}:{port}/health` expect 200 — else fallback `tcp 3000` |
| `openwebui` | Open WebUI | `['^open-webui$']` | `http://{ip}:{port}/health` expect 200 — else fallback `http://{ip}:{port}/` expect 200 |
| `guacamole` | Apache Guacamole | `['^guacamole$']` | `http://{ip}:{port}/` expect 200 (axios follows the 302 to login) — else `tcp 8080` |
| `guacd` | Guacamole Daemon | `['^guacd$']` | `tcp 4822` |
| `tika` | Apache Tika | `['^tika$']` | `http://{ip}:{port}/version` expect 200 — else `tcp 9998` |
| `gotenberg` | Gotenberg | `['^gotenberg$']` | `http://{ip}:{port}/health` expect 200 |
| `hibiscus` | Hibiscus Server | `['^hibiscus-server$']` | `http://{ip}:{port}/` expect 200 — else `tcp 5000` (verify default port) |
| `tubearchivist` | TubeArchivist | `['^tubearchivist$']` | `http://{ip}:{port}/` expect 200 (port 8000) |
| `elementweb` | Element Web | `['^element-web$']` | `http://{ip}:{port}/` expect 200 (static) |
| `synapseadmin` | Synapse Admin | `['^synapse-admin$']` | `http://{ip}:{port}/` expect 200 (static) |
| `maubot` | Maubot | `['^maubot$']` | `http://{ip}:{port}/` expect 200 — else `tcp 29316` (verify) |

- [ ] **Step 1: Write the failing test** — table-driven, exact as task 2 step 1, with the batch-2 ref/id pairs from the survey table (`linuxserver/mastodon:latest`→`mastodon`, `ghcr.io/open-webui/open-webui:main-slim`→`openwebui`, `guacamole/guacamole:latest`→`guacamole`, `guacamole/guacd:latest`→`guacd`, `docker.io/apache/tika:3.3.1.0`→`tika`, `docker.io/gotenberg/gotenberg:8.37`→`gotenberg`, `iari/hibiscus-server:latest`→`hibiscus`, `bbilly1/tubearchivist:latest`→`tubearchivist`, `vectorim/element-web:latest`→`elementweb`, `awesometechnologies/synapse-admin:latest`→`synapseadmin`, `dock.mau.dev/maubot/maubot:latest`→`maubot`) + health round-trip.
- [ ] **Step 2: Run to verify RED.**
- [ ] **Step 3: Verify each endpoint** against upstream docs; apply downgrades/drops per the table's fallback column.
- [ ] **Step 4: Add the profiles** (same house style as task 2).
- [ ] **Step 5: Run to verify GREEN.**
- [ ] **Step 6: Commit** — `git add api/src/applications/presets.ts api/src/applications/presets.test.ts && git commit -m "feat(api): batch-2 health-only app profiles (mastodon, open-webui, guacamole, tika, gotenberg, hibiscus, tubearchivist, matrix frontends)"`

### Task 4: User-dependent profiles (easyreservation, hermes-agent, bitwarden/lite, php-apache)

**Blocked on user answers** — ask before implementing (the user owns these deployments):

1. **EasyReservation** (`ghcr.io/michaelkirgus/easyreservation/backend|frontend`): health endpoint path + port for backend and frontend? (One profile each, or one shared `easyreservation` profile with both matchers? — user decides.)
2. **Hermes Agent** (`nousresearch/hermes-agent`): is there a health/port to check, or skip?
3. **Bitwarden** (`ghcr.io/bitwarden/lite`): what is this deployment (official Bitwarden server edition vs Vaultwarden)? If Vaultwarden-compatible → extend the `vaultwarden` profile matcher with an **unanchored** `'bitwarden/lite'` (registry prefix breaks `^…$` anchoring; basename `lite` is too generic to anchor) + a negative test that `bitwarden/lite` doesn't match unrelated images. If it's the official server → its own profile with verified health endpoint.
4. ~~**webdevops/php-apache** (WEB07-11, legacy)~~ — **Ruling: skip** (user, 2026-12-22: "currently more or less legacy"). No profile; recorded in the deferred section.

**Files:** `api/src/applications/presets.ts` + `presets.test.ts` (same pattern: RED test with the exact prod refs → implement → GREEN).
- [ ] **Step 1: Collect answers** (clarify/ask user — do not guess endpoints).
- [ ] **Step 2: RED → implement → GREEN → commit** per the established pattern, one commit.

### Task 5: Docs — APPS-METRICS.md profile table

**Files:**
- Modify: `docs/APPS-METRICS.md` (the `| App | Profile | Endpoint | Required config | Fields |` table ~line 19, and the health-only section per the vaultwarden pattern ~line 102)

- [ ] **Step 1: Read the doc's current structure** and add one row/section per new profile from tasks 1–4: profile id, image matcher, health endpoint, "health-only — metrics graduate later" note where applicable. Update the profile count wherever the doc states it.
- [ ] **Step 2: Verify no drift** — every profile id in `BUILTIN_PROFILES` appears in the doc (grep-based check, like the permissions-table audit).
- [ ] **Step 3: Commit** — `git add docs/APPS-METRICS.md && git commit -m "docs: APPS-METRICS profile table — 2026-12 survey batch"`

### Task 6: Full gate + PR (authorization-gated)

- [ ] **Step 1: Full api suite** — `cd api && npx jest` (expect all green; record fresh numbers for the PR body — never copy).
- [ ] **Step 2: Typecheck/build gate** if the repo's CI runs one for api (check `plugin-tests.yml` / `api` workflow).
- [ ] **Step 3: Push + PR + merge-if-green** only on explicit user authorization (standing rule). PR body: survey summary, per-task profile table, verification notes/downgrades, fresh test numbers.

---

## Explicitly deferred (recorded decisions)

- **Backup sidecars, Tor fleet, Zabbix agents/proxies, iperf3, vlmcsd, dynamic-dns, samba**: infrastructure — the Containers page already lists them; profiles would add noise without observability value. (Zabbix *server+web* are covered — they're the actual monitored service.)
- **freeradius**: RADIUS is UDP; the tcp health check can't validate it. Revisit if a UDP check type ever lands.
- **webdevops/php-apache** (WEB07-11): user ruling 2026-12-22 — legacy, skip.
- **UNM's own containers** (ix-truenas-plugin, unm-radius): UNM monitors itself; self-referential profiles add no value.
- **Metrics for all new profiles**: health-only first (global constraint); metrics graduate per-profile with upstream-verified declarations + fixture-pinned tests, per docs/APPS-METRICS.md.
- **Prod deploy**: profiles auto-seed at the next prod deploy of main (no migration). Prod currently has no apps routes — nothing to do until then.