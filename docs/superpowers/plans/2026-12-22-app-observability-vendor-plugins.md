# Plan 4c — Vendor plugins: nginxproxymanager (app-observability)

**Branch:** `feat/app-observability-vendor-plugins` (off `77dfc14e`, Plan 4b HEAD)
**Spec:** `docs/superpowers/specs/2026-12-21-app-observability-design.md` §10 (vendor plugins) + §14 row "4c — Vendor plugins"
**Plan doc committed:** this file (source of truth; fix forward on drift)
**Ledger:** `.superpowers/sdd/2026-12-22-app-observability-vendor-plugins/progress.md` (untracked session artifact)
**Date:** 2026-12-22

---

## Scope

**In scope:**
1. `plugins/nginxproxymanager` — new vendor plugin: NPM REST API client + token auth, six proxy-host actions (`npm.proxyhost.list/enable/disable/create/update/delete`), plan builder, `/discover` catalog entry, health check, jest suite, docs.
2. API core surface: `npm:write` permission (`api/src/auth/permissions.ts`) + plans.ts domain gate at authoring and execution (`api/src/routes/plans.ts`), mirroring the `firewall:write` precedent exactly.
3. Documentation: plugin `docs/README.md` incl. the "no canonical intents justified" rationale (spec §14: "(documented)").

**Out of scope (explicit):**
- postgres / nextcloud plugins — deferred per spec §14.
- Webapp UI for proxy-host management — spec §10 names no UI; actions are reachable via the generic plan workflow.
- Per-app credential flow via `application_plugins` — see Ruling C1.
- NPM 2FA (TOTP) verification flow — see Ruling C4 (documented limitation).

---

## Grounding (verified 2026-12-22)

**NPM vendor API** — pinned from the vendor's own swagger (`NginxProxyManager/nginx-proxy-manager`, `backend/schema/`, develop branch; copies in `~/profiles/unm-dev/cache/scratch/npm-swagger/`):
- **Auth:** `POST /api/tokens` with `{identity, secret}` → `200 {token, expires}` (JWT Bearer) **or** `200 {requires_2fa: true, challenge_token}` (token-challenge component). Bearer scope for proxy hosts: `proxy_hosts.view` (GET) / `proxy_hosts.manage` (writes).
- **List:** `GET /api/nginx/proxy-hosts?expand=access_list|owner|certificate` → JSON array of proxy-host objects.
- **Create:** `POST /api/nginx/proxy-hosts` — required: `domain_names` (array), `forward_scheme` (enum `http|https`), `forward_host` (string), `forward_port` (int 1–65535).
- **Read/Update/Delete:** `GET|PUT|DELETE /api/nginx/proxy-hosts/{hostID}`.
- **Enable/Disable:** `POST /api/nginx/proxy-hosts/{hostID}/enable` and `.../disable` → `200 true`.
- **Proxy-host object fields:** `id, created_on, modified_on, owner_user_id, domain_names, forward_host, forward_port, access_list_id, certificate_id, ssl_forced, caching_enabled, block_exploits, advanced_config, meta{nginx_online, nginx_err}, allow_websocket_upgrade, http2_support, forward_scheme, enabled, locations[], hsts_enabled, hsts_subdomains, trust_forwarded_proto`.

**Repo contracts (verified):**
- `api/src/routes/plans.ts` domain gate precedent: `requireFirewallWrite` helper (:578) + prefix check at authoring (`intentActionId.startsWith('firewall.')`, :616) and execution re-check (:1328). No other domain gates exist.
- `plugins/mailcow/src/plan.ts`: single-device fan-out via `finalizePlan(actionId, devices, [], rawSteps, isDirtyStep)`; `isDirtyStep = riskLevel !== 'read'`. NPM plan builder mirrors this.
- `api/src/utils/pluginDispatch.ts`: device-scoped action path — credentials resolve from the device's `device_plugins` secret (`getSecretFresh`) + `extraCredentials` slots; POST `/config` with `{deviceId, managementAddress, credentials, actionId, input, …}`. NPM reuses this unchanged.
- `application_plugins` (schema.ts :2554): **schema-only, zero consumers in api/src**; comment: "the per-app credential flow lands later."
- No existing test references `firewall:write`; route-level tests exist (`api/src/routes/applications.test.ts` uses the `request(app)` pattern).

---

## Rulings

- **C1 — Credentials/binding: device-scoped plugin credentials.** Spec §10 names `application_plugins`, but that per-app credential flow does not exist (schema-only, "lands later"). The clarify form timed out; proceeding with the recommended, **reversible** option: the NPM plugin is a normal device-assigned plugin; its credential slots (base URL + NPM identity + secret) live on the host device's `device_plugins` assignment, resolved by the existing dispatch/plan path. **Reversible:** the plugin client is credential-source-agnostic — a future `application_plugins` flow can feed the same slots without plugin rework. Deviation from §10 documented here + in the plugin README. If the user prefers the spec-literal flow, pivot **before push** (push gate is the hard stop). — *Cost if wrong: new binding plumbing later; zero plugin-client rework.*
- **C2 — Action IDs:** `npm.proxyhost.list/enable/disable/create/update/delete` exactly per spec §10. — *Cost if wrong: rename churn across registry/plan/docs.*
- **C3 — Gate breadth:** the plans domain gate covers **all** `npm.proxyhost.*` intents (including `list`). Plans are the write workflow (configs:apply + 2FA already required for any plan); reads go through `/config` dispatch, not plans. Mirrors `firewall.` prefix check exactly. — *Cost if wrong: `list` plans would need `npm:write` unnecessarily; harmless.*
- **C4 — 2FA:** a token-challenge response (`requires_2fa`) raises a clear, actionable `NpmTwoFactorError`; UNM does **not** implement the NPM TOTP verification flow. Documented limitation: the NPM API account must not have 2FA enabled (or use a dedicated non-2FA account). — *Cost if wrong: 2FA-enabled NPM accounts can't authorize the plugin until they disable it.*
- **C5 — No canonical intents (documented):** proxy-host CRUD is NPM-specific; no cross-vendor canonical domain exists for it (unlike firewall rules/DNS records), so no SDK canonical intent is registered. Actions are plugin-specific via the plans route (`intentActionId` = plugin action id, same as mailcow). Rationale recorded here + plugin README per spec §14 "(documented)". — *Cost if wrong: none structural; a canonical intent could be added later without breaking these actions.*
- **C6 — riskLevels:** `list` = `read`; `enable/disable/create/update` = `write`; `delete` = `dangerous`. `isDirtyStep` (plan builder) flags everything ≠ `read`. — *Cost if wrong: plan-step hygiene labels only.*

---

## Tasks

Per-step commits, explicit paths only, continuous execution. TDD Iron Law: RED → verify-fail → GREEN → verify-pass → commit. Gates per task; full sweep at Task 8.

### Task 0 — Plan doc + ledger
- Files: this doc; ledger.
- Commit: `docs: Plan 4c implementation plan (nginxproxymanager vendor plugin)`.

### Task 1 — Plugin scaffold
- Copy the proven shape (mailcow file layout + ix-truenas TS7 jest pattern): `plugins/nginxproxymanager/{package.json, tsconfig.json, jest.config.js, Dockerfile, icons/nginxproxymanager.svg, docs/README.md (stub), src/index.ts (skeleton), src/deviceSupport.ts}`.
- `package.json`: name `unm-plugin-nginxproxymanager`, **new PLUGIN_UUID** (generate `uuidgen`), deps per mailcow/ix-truenas precedent.
- Compose wiring (skill gate): dev-compose entry + generated registry compose + `check-compose-sync` exit 0 + `git check-ignore` clean.
- RED: smoke test asserting the registry/index contract exists (fails until skeleton wired).
- Gate: plugin `tsc` + `jest` smoke green; `check-compose-sync` exit 0.
- Commit: `feat(nginxproxymanager): plugin scaffold (Plan 4c Task 1)`.

### Task 2 — NPM client (`src/client/npmClient.ts`)
- RED (jest, mock HTTP server — house pattern): token auth success → Bearer header on subsequent calls; `requires_2fa` challenge → `NpmTwoFactorError`; 401 → clear `NpmAuthError` (no retry storm); request shapes for list/get/create/update/delete/enable/disable (method + path + body + header) pinned to the vendor swagger shapes above.
- GREEN: client implementation — `npmToken()`, `listProxyHosts()`, `getProxyHost()`, `createProxyHost()`, `updateProxyHost()`, `deleteProxyHost()`, `enableProxyHost()`, `disableProxyHost()`; base URL + identity/secret from credential slots.
- Gate: plugin jest green; plugin tsc green.
- Commit: `feat(nginxproxymanager): NPM API client (Plan 4c Task 2)`.

### Task 3 — Actions registry (`src/actions.ts`)
- Typed `createRegistry` (skill TS7 pattern). Actions per C2/C6: `npm.proxyhost.list` (read, no input), `.enable`/`.disable` (write, `hostId` int), `.create` (write, `domainNames[]/forwardScheme/forwardHost/forwardPort` + validated passthrough), `.update` (write, `hostId` + partial fields), `.delete` (dangerous, `hostId`).
- Input validation before the wire: `forward_scheme` enum, port 1–65535, hostId integer coercion.
- RED: registry tests (ids, riskLevels, input validation rejects bad enums/ports, unknown-action error).
- GREEN: registry implementation.
- Gate: plugin jest green; plugin tsc green.
- Commit: `feat(nginxproxymanager): proxy-host actions registry (Plan 4c Task 3)`.

### Task 4 — Plan builder (`src/plan.ts`)
- Mirror mailcow: `buildPlan` → `finalizePlan(actionId, devices, [], rawSteps, isDirtyStep)`; single-device fan-out; `isDirtyStep = riskLevel !== 'read'` (delete → dirty).
- RED: plan tests (steps fan-out, dirty flags, empty-devices `PlanningError`, unknown-action `PlanningError`).
- GREEN: plan builder.
- Gate: plugin jest green; plugin tsc green.
- Commit: `feat(nginxproxymanager): plan builder (Plan 4c Task 4)`.

### Task 5 — index wiring + /discover + health (`src/index.ts`)
- `/config` route → dispatch to registry (credential slots: `npmBaseUrl`, `npmIdentity`, `npmSecret` — bracket-notation access, redactor rule); `/plan` route → `buildPlan`; `/discover` catalog entry declaring the credential slots (skill: declared type ≠ provided feature — verify catalog wiring); health check: attempt token auth with configured creds → healthy/unhealthy + reason (2FA challenge reported as a distinct unhealthy reason per C4).
- RED: contract-kit tests (`test/config.mjs` house pattern) — route presence, discover catalog shape, health reason mapping.
- GREEN: wiring.
- Gate: plugin jest green; plugin tsc green.
- Commit: `feat(nginxproxymanager): plugin wiring, discover catalog, health (Plan 4c Task 5)`.

### Task 6 — API core surface: `npm:write` + plans gate
- `api/src/auth/permissions.ts`: add `'npm:write': 'Manage nginx proxy manager proxy hosts (plan-workflow write)'` next to the firewall entries.
- `api/src/routes/plans.ts`: `requireNpmWrite` helper (mirror `requireFirewallWrite`) + authoring check `intentActionId.startsWith('npm.proxyhost.')` + execution re-check (mirror :616/:1328).
- RED: route-level gate test following `routes/applications.test.ts` `request(app)` pattern — POST `/plans` with `npm.proxyhost.create` → 403 without `npm:write`, passes with it; execute re-check 403 likewise. If full-route mounting proves disproportionate, fallback ruling: export the gate predicate + unit-test it (record ruling).
- GREEN: permission + gate.
- Gate: api `tsc` green; api jest (gate test + existing route tests) green.
- Commit: `feat(api): npm:write permission + plans domain gate (Plan 4c Task 6)`.

### Task 7 — Documentation
- Plugin `docs/README.md` full: purpose, credential slots, actions table, wire-pin source (vendor swagger), C1 deviation note (device-scoped credentials; `application_plugins` flow deferred), C4 2FA limitation, **C5 no-canonical-intent rationale**.
- Ledger: C5 rationale recorded (spec §14 "(documented)" satisfied).
- Commit: `docs(nginxproxymanager): plugin readme + canonical-intent rationale (Plan 4c Task 7)`.

### Task 8 — Full sweep + close
- Sweep: api tsc; api jest (automations/workers/logRules + new gate test); webapp tsc; webapp vitest full; webapp vite build; SDK jest; plugin tsc + jest; `check-compose-sync` exit 0.
- Known-flaky rule: cold full api run can SIGKILL suites under memory pressure — re-run named suites in isolation; never report green on SIGKILLed suites without isolation re-run.
- Ledger close: "Plan 4c COMPLETE — 9/9"; branch HEAD + **unpushed (push authorization pending)**.
- Commit: none (ledger is untracked); report sweep numbers + commit chain.

---

## Review-focus failure modes (pinned in tests)

1. **2FA challenge** on token request → clear `NpmTwoFactorError`, never a silent hang or misparse (C4).
2. **401/expired token** → clear auth error, no retry storm.
3. **hostId coercion**: string hostId → integer on the wire; unknown hostId → NPM 404 surfaced cleanly.
4. **Create validation**: `forward_scheme` enum + port range rejected before the wire.
5. **Plans gate**: 403 without `npm:write` at authoring AND execution; passes with it (C3 breadth).
6. **Delete risk** = `dangerous` → dirty step in the plan builder.
7. **Missing credential slots** → clear credential-resolution failure (dispatch precedent), not an opaque crash.

## Whole-plan verification

- Every task gate green; final sweep all green (no SIGKILLed suites without isolation re-run).
- `application_plugins` remains untouched (schema-only) — C1 keeps the core surface minimal.
- Webapp/SDK untouched by this plan (their suites must still pass in the sweep).
- Ledger closed; report; **push only with explicit authorization**.