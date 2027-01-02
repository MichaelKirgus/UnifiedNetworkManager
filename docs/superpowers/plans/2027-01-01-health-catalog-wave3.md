# Health Check Catalog — Wave 3 (plugin-side migration, 13 plugins)

**Goal:** Migrate 13 of the 15 device-attached unmigrated plugins to the
plugin-declared health-check catalog (Approach 2, wave 1). After this wave, 124
of 132 fleet device×plugin assignments (20 of 22 in-fleet plugins) are monitored
by a plugin that declares a catalog of health checks with default severities, so
operators can mute/escalate per device × plugin. The remaining 8 assignments —
`opnsense` (6 devices) and `ix-truenas` (2 devices) — were missed by this
wave's scope derivation (verified against live `get_devices` at branch end; they
appear in neither the in-scope nor the zero-fleet list) and are **deferred to
wave 4**, which also picks up the 6 zero-fleet monitoring plugins.

**Architecture:** Unchanged from waves 1–2. Purely plugin-side: each plugin gains
`src/healthChecks.ts` (catalog, pure + DB-free), wires the catalog into its
`/discover` extras, and emits fired-only `checks[]` on its monitoring response
using the conditional-spread idiom. No API/SDK/schema/OpenAPI changes — SDK 0.2.0
already forwards `healthChecks` + `checks[]`.

**Tech stack:** TypeScript plugins, jest (per-plugin harness), tsc build per plugin.

**Spec:** `docs/PLUGIN-DEVELOPMENT.md` §4c; wave-1 design doc +
`docs/superpowers/plans/2027-01-01-health-catalog-wave2.md` (merged, PR #452,
`fac5bb34`). Reference implementations: `plugins/icmp/src/healthChecks.ts`
(pilot), wave-2 plugins `wled`/`lancom-lx`/`lancom-lcos`/`mikrotik-swos`/`generic-ssh`.

---

## Scope

**In (13 plugins, 15 device assignments, 74 checks):**

| # | Plugin | Fleet devices | Checks |
|---|--------|--------------|--------|
| 1 | fbox | 2 | 6 |
| 2 | lancom-sx | 2 | 7 |
| 3 | netcup-dns | 1 | 5 |
| 4 | gigaset-dect | 1 | 6 |
| 5 | litellm | 1 | 7 |
| 6 | generic-ipmi | 1 | 6 |
| 7 | netcup-scp | 1 | 6 |
| 8 | mikrotik-routeros | 1 | 6 |
| 9 | zabbix | 1 | 6 |
| 10 | mailcow | 1 | 7 |
| 11 | openwrt | 1 | 2 |
| 12 | nut | 1 | 6 |
| 13 | generic-ntp | 1 | 4 |

**Out (device-attached, deferred to wave 4):** `opnsense` (6 fleet devices),
`ix-truenas` (2 fleet devices) — scope-derivation slip: neither appeared in the
in-scope 13 nor the zero-fleet list below. Discovered at branch end by
re-verifying the assignment table against live `get_devices`; the fleet-math
claim originally made here (132/132, 22/22) was wrong — true post-merge
coverage is 124/132 assignments, 20/22 plugins.

**Out:** the 14 unmigrated plugins with ZERO fleet device assignments
(basic-auth, basic-notifications, docker, file-repo, flow-collector, freeradius,
generic-http, generic-snmp, generic-windows, homeassistant, nginxproxymanager,
secrets-provider, syslog-collector, web-fetch) and `_template`. Some (generic-http,
generic-snmp, generic-windows, homeassistant, nginxproxymanager, docker) have
monitoring logic but no devices — candidate wave 4 if the user wants full plugin
coverage. Utility plugins (basic-auth, file-repo, secrets-provider, syslog-collector,
web-fetch, basic-notifications) have no device health to catalog — permanently out.

**Fleet math (verified against live `get_devices`, 2027-01-01; corrected at
branch end 2027-01-02):** 63 devices carry 132 device×plugin assignments across
exactly 22 distinct plugins. Waves 1+2 cataloged 117 assignments; wave 3 adds
the remaining 15 (on 15 distinct devices) → **132/132 assignments covered is
WRONG as originally written**: 8 of the 117 "already covered" assignments
belong to `opnsense` (6) and `ix-truenas` (2), which were never migrated. True
post-merge coverage: **124/132 assignments, 20/22 in-fleet plugins**; the 14
zero-fleet plugins correctly have no assignments. Wave-4 roster (user decision
2027-01-02): `opnsense`, `ix-truenas` + the 6 zero-fleet monitoring plugins
(`generic-http`, `generic-snmp`, `generic-windows`, `homeassistant`,
`nginxproxymanager`, `docker`).

---

## Global Constraints (binding on every task)

1. **Catalog shape** — `src/healthChecks.ts` exports a const array of
   `HealthCheckDescriptor` (`{ id, label, description?, defaultSeverity, group? }`),
   typed from `@unm/plugin-sdk`. Pure module: no imports of the plugin's client,
   config, or logger; zero side effects.
2. **IDs are kebab-case, plugin-prefixed, and stable forever.** Never rename a
   shipped id — operators' overrides bind to `(deviceId, pluginId, checkId)`.
3. **Fired-only emission** — emit only non-`ok` checks. Clean success omits
   `checks` entirely. Idiom (wave-2 house shape):
   `...(checks && checks.length > 0 ? { checks } : {})` on the response object,
   with `checks` accumulated as `HealthCheckResult[]` (never declared empty in the
   happy path).
4. **`status` reflects what the site actually emits** — a site that fails with
   `'unknown'` emits `{ status: 'unknown' }` (wave-2 rule: unknown sites keep
   unknown; do not launder to warning/critical). Dynamic-status checks
   (generic-ipmi sensors, nut ups-status) emit the severity the site's logic
   produces.
5. **Verdict byte-identity** — existing health verdicts, `healthVerdict()`,
   `evaluateDect()`, `evaluateUps()`, `clientErrorEvaluation()`, `snmpFailureVerdict()`,
   litellm verdict gates, and all inline `health =` assignments stay BYTE-IDENTICAL.
   `checks` ride alongside; never restructure, reword, or re-order verdict logic.
6. **Legacy `healthReasons` untouched** — plugins that emit `healthReasons`
   (gigaset-dect `string[]`, litellm `[{severity,message}]`, nut `[{severity,message}]`)
   keep their exact shape and content. NO `checkId` stamping into healthReasons
   (wave-2 rule). The gigaset `string[]` anomaly vs the SDK object type is a
   PRE-EXISTING issue — do not fix it in this wave (parked follow-up).
7. **`healthVerdict`-style pure functions stay as-is** — netcup-dns
   `healthVerdict()` (pinned by `src/monitoring.test.ts`), gigaset `evaluateDect()`,
   nut `evaluateUps()`: catalog emission happens at the CALL sites in index.ts,
   not inside these functions.
8. **Additive-only** — pre-existing stale pins, failing tests, or missing devDeps
   are NEVER fixed inside a feature commit; park and report (wave-1/2 rule).
9. **Harness rules** — implementers NEVER run `npm install`. The 8 plugins with
   jest devDeps + `jest.config.js` run their existing suites unchanged. The 5
   without (fbox, lancom-sx, generic-ipmi, zabbix, generic-ntp) get a new
   `jest.config.js` mirroring `plugins/icmp/jest.config.js`, run via the proven
   wave-2 invocation: `plugins/wled/node_modules/.bin/jest --config <plugin>/jest.config.js`
   with `NODE_PATH=<WT>/node_modules:<WT>/packages/plugin-sdk/node_modules`
   (add the git-ignored `@typescript` symlink in the plugin dir only if the run
   fails to resolve typescript — W2-1 precedent). CI does not run per-plugin jest
   (verified: plugin-tests.yml = contract suite, ci.yml = api+webapp), so harness
   work is local-verification-only; do not touch package.json.
10. **Test placement** — follow each plugin's existing convention: colocated
    `src/*.test.ts` for the 8 jest plugins + lancom-sx/generic-ipmi/zabbix (which
    colocate `permissions.test.ts` in src/); `test/healthChecks.test.ts` for
    fbox/generic-ntp (no existing tests; wave-2 wled precedent).
11. **Commits** — one commit per task, conventional message
    `feat(<plugin>): add health check catalog (N checks)`. Stage explicit paths
    only (never `git add -A`). Per-task commits are authorized at plan approval
    (wave-1/2 precedent); push/PR/merge require separate explicit authorization.
12. **Diff hygiene** — plugin files only. No shared/core/SDK/API/schema/OpenAPI
    file, no lockfile, no node_modules, no secrets in any commit.

## Review Focus (whole-branch review checklist)

- Per-commit scope: each commit touches only its plugin's directory.
- Catalog fidelity: 74 ids across 13 plugins exactly as pinned in the task tables
  (ids, labels, defaultSeverities). Cross-check the sums per plugin.
- Wire contract: fired-only; conditional-spread idiom everywhere; `checks` absent
  on clean success; `unknown` preserved at unknown sites.
- Verdict invariance: diff shows no change to verdict functions/assignments
  (byte-identical health logic).
- Legacy healthReasons untouched (byte-identical emission).
- Diff hygiene: no lockfile/node_modules/shared-file drift; conventional messages.

---

## Task 1 — fbox (6 checks)

**Files:** create `plugins/fbox/src/healthChecks.ts`, `plugins/fbox/test/healthChecks.test.ts`,
`plugins/fbox/jest.config.js` (icmp template); modify `plugins/fbox/src/index.ts`.

**Emission pattern:** `fail(health, error)` helper at ~:234 (always-200 shape).
Warning block at ~:266-271 (`health = 'warning'` — per-page timeouts / degraded pages).

| id | label | defaultSeverity | fires at (index.ts ~line) | status |
|----|-------|-----------------|---------------------------|--------|
| fbox-address-configured | Address configured | critical | no management address ~:245 | critical |
| fbox-credentials | Credentials | critical | missing credentials ~:248 | critical |
| fbox-authentication | Authentication | critical | FBoxAuthError / FBoxTr064AuthError ~:323 | critical |
| fbox-device-identification | Device identification | warning | no system data ~:268; FBoxUnsupportedTargetError ~:326 | **unknown** (both sites) |
| fbox-data | Data | warning | warning block ~:266-271 | warning |
| fbox-collection | Monitoring collection | critical | generic monitoring failure ~:331 | critical |

**Notes:** the two device-identification sites emit `fail('unknown', …)` today
(mirrors LANCOM/SwOS semantics) — keep `unknown`, do not launder. `monitoring.ts`
exists separately; checks attach only where the response is rendered (index.ts).
**Run:** existing build + new harness jest; **Commit:** `feat(fbox): add health check catalog (6 checks)`.

## Task 2 — lancom-sx (7 checks)

**Files:** create `plugins/lancom-sx/src/healthChecks.ts`, `plugins/lancom-sx/src/healthChecks.test.ts`
(colocated — permissions.test.ts lives in src/), `plugins/lancom-sx/jest.config.js`
(icmp template, roots covering src/); modify `plugins/lancom-sx/src/index.ts`.

**Emission pattern:** `fail(health, error)` ~:302; warning block ~:530-542;
generic catch ~:580. Family-consistent with lancom-lx/lcos (wave 2).

| id | label | defaultSeverity | fires at (index.ts ~line) | status |
|----|-------|-----------------|---------------------------|--------|
| lancom-sx-address-configured | Address configured | critical | no host ~:317 | critical |
| lancom-sx-snmp-credentials | SNMP credentials | critical | no SNMP creds ~:320 | critical |
| lancom-sx-collection | Monitoring collection | critical | generic error ~:580 | critical |
| lancom-sx-device-identification | Device identification | warning | no LCOS-SX tree → fail('unknown') ~:343 | **unknown** |
| lancom-sx-system-scalars | System scalars | warning | `!sys.name && !sys.firmwareVersion` warning block ~:530 | warning |
| lancom-sx-port-data | Port data | warning | `snapshot.ports.length === 0` ~:530s | warning |
| lancom-sx-inventory | Inventory | warning | `inventory.error` (partial walk failure) | warning |

**Notes:** the SNMPv1 GetBulk advisory rides the same `warnings[]` as the blocks
above — it is an amplifier wording, not a separate check; leave it alone. sx has
no radios (label "Port data", not "Radio and port data").
**Run:** harness jest; **Commit:** `feat(lancom-sx): add health check catalog (7 checks)`.

## Task 3 — netcup-dns (5 checks)

**Files:** create `plugins/netcup-dns/src/healthChecks.ts`, `plugins/netcup-dns/src/healthChecks.test.ts`
(colocated); modify `plugins/netcup-dns/src/index.ts`. jest.config.js exists — run existing suite.

**Emission pattern:** `fail(health, error)` ~:267; catch discriminates
`kind === 'auth'` vs transient. Success path verdict comes from `healthVerdict()`
in `src/monitoring.ts:328` (authFailed→critical, !hasSnapshot→critical,
age>24h→warning) — **byte-identical, pinned by src/monitoring.test.ts**.

| id | label | defaultSeverity | fires at | status |
|----|-------|-----------------|----------|--------|
| netcup-dns-domains-configured | Domains configured | critical | no domains ~:279 (index.ts) | critical |
| netcup-dns-credentials | Credentials | critical | missing apiKey/apiSecret/customerNumber ~:282 | critical |
| netcup-dns-authentication | Authentication | critical | catch `kind==='auth'` | critical |
| netcup-dns-collection | Monitoring collection | critical | catch transient (kind !== 'auth') | critical |
| netcup-dns-freshness | Data freshness | warning | success path: `result.stale` / snapshotAgeMs > 24h | warning |

**Notes:** the freshness check reads the SAME condition healthVerdict already
computed (do not recompute age — consume the existing result). `healthVerdict()`
untouched. Existing suites (monitoring.test.ts, actions.test.ts) must stay green.
**Run:** `npm test` equivalent via harness; **Commit:** `feat(netcup-dns): add health check catalog (5 checks)`.

## Task 4 — gigaset-dect (6 checks)

**Files:** create `plugins/gigaset-dect/src/healthChecks.ts`, `plugins/gigaset-dect/src/healthChecks.test.ts`
(colocated); modify `plugins/gigaset-dect/src/index.ts`. jest exists — run existing suite.

**Emission pattern:** `fail(health, error)` ~:143; `evaluateDect()` verdict in
`src/health.ts` (byte-identical); `snmpFailureVerdict()` ~:244 (byte-identical).

| id | label | defaultSeverity | fires at | status |
|----|-------|-----------------|----------|--------|
| gigaset-dect-address-configured | Address configured | critical | no host ~:154 | critical |
| gigaset-dect-snmp-credentials | SNMP credentials | critical | missing creds ~:157 | critical |
| gigaset-dect-device-identification | Device identification | critical | not a Gigaset DECT device ~:176 (fail('critical') — keep critical, unlike the unknown-family plugins) | critical |
| gigaset-dect-collection | Monitoring collection | critical | catch → snmpFailureVerdict (all branches critical) ~:239 | critical |
| gigaset-dect-base-stations | Base station statistics | critical | `rows.length === 0` inside evaluateDect ("no base-station statistics reported") | critical |
| gigaset-dect-counters | DECT counters | warning | WARNING_COUNTERS deltas (dpcOff/syncLoss/callDrop) inside evaluateDect | warning |

**Notes:** `evaluateDect()` returns `{health, healthReasons: string[]}` — legacy
`string[]` reasons flow to `response.healthReasons` ~:236 and
`metrics['system.error']` ~:216. **Both stay byte-identical** (constraint 6).
Checks emit at index.ts call sites (~:181 verdict, ~:226 success render): when
`verdict.health !== 'ok'`, map evaluateDect's reasons to checks by condition
(rows-empty → base-stations; counter deltas → counters) — derive from the same
inputs evaluateDect saw (rows/deltas), NOT by parsing reason strings.
**Run:** existing suite + new tests; **Commit:** `feat(gigaset-dect): add health check catalog (6 checks)`.

## Task 5 — litellm (7 checks)

**Files:** create `plugins/litellm/src/healthChecks.ts`, `plugins/litellm/src/healthChecks.test.ts`
(colocated); modify `plugins/litellm/src/index.ts` (+ `src/monitoring.ts` ONLY if
a check condition needs a value the route can't see — prefer route-side consumption
of `result` to avoid touching the module). jest exists — run existing suite.

**Emission pattern:** `fail(health, error)` ~:99 (always-200); verdict gates in
`src/monitoring.ts` (AuthError ~:457, transport ~:468, warnings ~:766, ok ~:772,
internal error ~:777) — byte-identical. Route renders `result.health` ~:144 and
attaches legacy `healthReasons` (object form) ~:157 for non-ok — untouched.

| id | label | defaultSeverity | fires at | status |
|----|-------|-----------------|----------|--------|
| litellm-address-configured | Address configured | critical | resolveBaseUrl failure ~:128 (index.ts) | critical |
| litellm-admin-key | Admin key | critical | no apiKey ~:121 | critical |
| litellm-authentication | Authentication | critical | AuthError verdict gate (monitoring.ts ~:457) — route detects via result health/message path | critical |
| litellm-reachable | Proxy reachable | critical | transport verdict gate ~:468 | critical |
| litellm-readiness | Readiness | warning | readiness rejected / bad payload / unhealthy status (warnings[] feed) | warning |
| litellm-deployments | Deployments | warning | unhealthy deployments (blocked EXCLUDED — ruling A preserved) | warning |
| litellm-collection | Monitoring collection | critical | internal-error catch ~:777 / route catch ~:161 | critical |

**Notes:** the no-deviceId site ~:111 is a malformed-request guard, NOT a device
condition — no check (deliberate). Auth/reachable detection: if `result` carries
enough signal (health + message), consume route-side; otherwise extend the result
object additively (new optional field) — do not restructure the gates. `deviceId`
absence stays un-checked.
**Run:** existing suite (`jest --passWithNoTests`) + new tests; **Commit:** `feat(litellm): add health check catalog (7 checks)`.

## Task 6 — generic-ipmi (6 checks)

**Files:** create `plugins/generic-ipmi/src/healthChecks.ts`, `plugins/generic-ipmi/src/healthChecks.test.ts`
(colocated), `plugins/generic-ipmi/jest.config.js` (icmp template); modify
`plugins/generic-ipmi/src/index.ts` (+ possibly `src/monitoring.ts` to surface
sensor/power signals the route needs — additive only).

**Emission pattern:** inline `res.json` in `handleMonitoring` (no fail helper until
after connect): no-address ~:285, no-creds ~:291, `fail()` ~:295, connect failure
~:307, success render ~:323 forwarding `result.health`. Health block in
`src/monitoring.ts:180-205` (chassis fail→critical, powered-off→warning,
critical sensors→critical, warning sensors→warning, partial errors→warning).

| id | label | defaultSeverity | fires at | status |
|----|-------|-----------------|----------|--------|
| generic-ipmi-address-configured | Address configured | critical | no ep.host ~:285 | critical |
| generic-ipmi-credentials | Credentials | critical | no username/password ~:291 | critical |
| generic-ipmi-collection | Monitoring collection | critical | buildClient/connect failure ~:307; chassis-read critical (monitoring.ts ~:185); crash safety net ~:272 | critical |
| generic-ipmi-power-state | Power state | warning | `poweredOn === false` (monitoring.ts ~:189) | warning |
| generic-ipmi-sensors | Sensors | warning | criticalSensors>0 → **critical**; elif warningSensors>0 → warning (monitoring.ts ~:196-199) | dynamic (default warning) |
| generic-ipmi-partial-data | Partial data | warning | `errors.length > 0 && health === 'ok'` (monitoring.ts ~:205) | warning |

**Notes:** the sensors check is DYNAMIC (one id, two statuses, mutually exclusive
per poll) — defaultSeverity warning is the common case. Sub-read failures degrade
to warning "never critical" (index.ts comment) — preserve. The three collection
sites share one check id; messages distinguish (connect vs chassis vs crash).
**Run:** harness jest; **Commit:** `feat(generic-ipmi): add health check catalog (6 checks)`.

## Task 7 — netcup-scp (6 checks)

**Files:** create `plugins/netcup-scp/src/healthChecks.ts`, `plugins/netcup-scp/src/healthChecks.test.ts`
(colocated); modify `plugins/netcup-scp/src/index.ts` (+ `src/monitoring.ts` if
signal surfacing requires — additive only). jest exists — run existing suite.

**Emission pattern:** inline res.json: no-baseUrl ~:272, no-creds ~:278, `fail()`
~:283, success render ~:292. Verdicts in `src/monitoring.ts`: ping fail→critical
~:307, auth fail→critical ~:321, server-list fail (non-auth)→critical ~:323,
`errors.length > 0`→warning ~:432.

| id | label | defaultSeverity | fires at | status |
|----|-------|-----------------|----------|--------|
| netcup-scp-address-configured | Address configured | critical | no ep.baseUrl ~:272 (index.ts) | critical |
| netcup-scp-credentials | Credentials | critical | no token/refreshToken ~:278 | critical |
| netcup-scp-reachable | API reachable | critical | ping failure (monitoring.ts ~:307) | critical |
| netcup-scp-authentication | Authentication | critical | isAuthError on listServers (~:321) | critical |
| netcup-scp-server-list | Server list | critical | listServers non-auth failure (~:323) | critical |
| netcup-scp-data | Server data | warning | `errors.length > 0` (~:432 — per-server detail / firewall read failures) | warning |

**Notes:** the auth-failure hint wording (Keycloak per-host realms) stays
byte-identical. `collectScpMonitoring` result shape may need an additive optional
field (e.g. `errors` is already returned — consume it route-side where possible).
**Run:** existing suite + new tests; **Commit:** `feat(netcup-scp): add health check catalog (6 checks)`.

## Task 8 — mikrotik-routeros (6 checks)

**Files:** create `plugins/mikrotik-routeros/src/healthChecks.ts`, `plugins/mikrotik-routeros/src/healthChecks.test.ts`
(colocated); modify `plugins/mikrotik-routeros/src/index.ts`. jest exists — run existing suite.

**Emission pattern:** `fail(health, error)` ~:638; warning block ~:665-670;
catch sites: auth ~:754, unrecognized RouterOS ~:757 (fail('unknown')), generic
~:763. Family-consistent with mikrotik-swos (wave 2).

| id | label | defaultSeverity | fires at (index.ts ~line) | status |
|----|-------|-----------------|---------------------------|--------|
| mikrotik-routeros-address-configured | Address configured | critical | no address ~:649 | critical |
| mikrotik-routeros-credentials | Credentials | critical | no creds ~:652 | critical |
| mikrotik-routeros-authentication | Authentication | critical | RouterOsAuthError ~:754 | critical |
| mikrotik-routeros-device-identification | Device identification | warning | unrecognized RouterOS ~:757 | **unknown** |
| mikrotik-routeros-collection | Monitoring collection | critical | generic monitoring failure ~:763 | critical |
| mikrotik-routeros-data | Data | warning | warning block ~:665-670 (stale snapshot / no interfaces or identity) | warning |

**Notes:** `src/security.ts` statuses are metric rows, not verdicts — untouched.
Existing 4 test files must stay green.
**Run:** existing suite + new tests; **Commit:** `feat(mikrotik-routeros): add health check catalog (6 checks)`.

## Task 9 — zabbix (6 checks)

**Files:** create `plugins/zabbix/src/healthChecks.ts`, `plugins/zabbix/src/healthChecks.test.ts`
(colocated), `plugins/zabbix/jest.config.js` (icmp template); modify
`plugins/zabbix/src/index.ts`.

**Emission pattern:** inline res.json: no-address ~:326, no-creds ~:332, `fail()`
~:337; version() probe: auth→fail critical ~:347, unreachable→fail critical ~:349;
health starts 'ok' ~:356; hosts read fail (non-auth)→warning ~:366; problems read
fail (non-auth)→warning ~:386.

| id | label | defaultSeverity | fires at (index.ts ~line) | status |
|----|-------|-----------------|---------------------------|--------|
| zabbix-address-configured | Address configured | critical | no host ~:326 | critical |
| zabbix-credentials | Credentials | critical | no creds ~:332 | critical |
| zabbix-authentication | Authentication | critical | version() auth error ~:347 | critical |
| zabbix-reachable | API reachable | critical | API unreachable ~:349 | critical |
| zabbix-hosts | Host list | warning | hostsRes rejected && !isAuthError ~:366 | warning |
| zabbix-problems | Problem list | warning | problemsRes rejected && !isAuthError ~:386 | warning |

**Notes:** hosts/problems checks emit ONLY when `!isAuthError` — mirror the exact
guard the health assignment uses (auth errors on those reads are already covered
by the version() probe; byte-identical health logic). `notifications.ts` severityOf
is metric-row logic — untouched.
**Run:** harness jest; **Commit:** `feat(zabbix): add health check catalog (6 checks)`.

## Task 10 — mailcow (7 checks)

**Files:** create `plugins/mailcow/src/healthChecks.ts`, `plugins/mailcow/src/healthChecks.test.ts`
(colocated); modify `plugins/mailcow/src/index.ts`. jest exists — run existing suite.

**Emission pattern:** inline res.json: no-address ~:400, no-key ~:406; version
probe: empty version→auth/whitelist critical ~:429; three inventory reads
(domains/mailboxes/aliases) fail non-auth→warning ~:460/:467/:474; catch:
isAuthError→critical ~:505, generic→critical ~:514.

| id | label | defaultSeverity | fires at (index.ts ~line) | status |
|----|-------|-----------------|---------------------------|--------|
| mailcow-address-configured | Address configured | critical | no host ~:400 | critical |
| mailcow-credentials | API key | critical | resolveKey failure ~:406 | critical |
| mailcow-authentication | Authentication | critical | empty version (API answered without data) ~:429; catch isAuthError (HTTP 401) ~:505 | critical |
| mailcow-collection | Monitoring collection | critical | catch generic failure ~:514 | critical |
| mailcow-domains | Domains | warning | domainsRes rejected && !isAuthError ~:460 | warning |
| mailcow-mailboxes | Mailboxes | warning | mailboxesRes rejected && !isAuthError ~:467 | warning |
| mailcow-aliases | Aliases | warning | aliasesRes rejected && !isAuthError ~:474 | warning |

**Notes:** the "Invalid key or not whitelisted" wording (both auth sites) stays
byte-identical. Security-checks/netfilter blocks are best-effort (never sink the
poll) — no checks. Existing 6 test files must stay green.
**Run:** existing suite (`jest --passWithNoTests`) + new tests; **Commit:** `feat(mailcow): add health check catalog (7 checks)`.

## Task 11 — openwrt (2 checks)

**Files:** create `plugins/openwrt/src/healthChecks.ts`, `plugins/openwrt/src/healthChecks.test.ts`
(colocated); modify `plugins/openwrt/src/index.ts` (+ `src/monitoring.ts` only if
signal surfacing requires — additive only). jest exists — run existing suite.

**Emission pattern:** openwrt has NO fail helper and NO warning tier — every
failure rides one `try/catch` (index.ts ~:435-497): `throw new Error('Missing
managementAddress')` for no-address, cert-pinning throws, backend/auth throws,
poll throws → catch renders critical. `src/monitoring.ts:218-222`: empty metrics
→ critical, else ok.

| id | label | defaultSeverity | fires at | status |
|----|-------|-----------------|----------|--------|
| openwrt-collection | Monitoring collection | critical | route catch ~:497 (transport/poll/cert/auth/address-missing — all critical today) | critical |
| openwrt-metrics | Collected metrics | critical | `metrics` empty (monitoring.ts ~:220) | critical |

**Notes:** deliberately minimal — openwrt has one verdict tier. The
address-missing throw is a request-config failure that today renders through the
same catch; do NOT split it out via message matching (fragile). No address/creds
pre-flight sites exist — do not invent them. Existing permissions.test.ts must
stay green.
**Run:** existing suite + new tests; **Commit:** `feat(openwrt): add health check catalog (2 checks)`.

## Task 12 — nut (6 checks)

**Files:** create `plugins/nut/src/healthChecks.ts`, `plugins/nut/src/healthChecks.test.ts`
(colocated); modify `plugins/nut/src/index.ts`. jest exists — run existing suite.
`src/health.ts` (`evaluateUps`, `clientErrorEvaluation`) is BYTE-IDENTICAL.

**Emission pattern:** `fail(health, error)` ~:200 (typed `'critical' | 'warning'` —
narrower than Health); `healthReasons` as `{severity,message}[]` ~:205 (legacy
object form — untouched); upsName site ~:216; target-parse site ~:223;
UpsdError path ~:247-258 (clientErrorEvaluation returns its own response shape);
generic failure ~:278; evaluateUps verdict path ~:273.

| id | label | defaultSeverity | fires at (index.ts ~line) | status |
|----|-------|-----------------|---------------------------|--------|
| nut-ups-name-configured | UPS name configured | critical | upsName not configured ~:216 | critical |
| nut-address-configured | Address configured | critical | cannot parse upsd target ~:223 | critical |
| nut-authentication | Authentication | critical | UpsdError code 'auth' (~:247-258 path) | critical |
| nut-upsd-unreachable | upsd unreachable | critical | UpsdError code connect/timeout | critical |
| nut-collection | Monitoring collection | critical | UpsdError notfound/protocol + generic catch ~:278 | critical |
| nut-ups-status | UPS status | warning | CRITICAL_FLAGS present → **critical**; WARNING_FLAGS or missing status → warning (evaluateUps verdict) | dynamic (default warning) |

**Notes:** three response-render paths (fail(), clientErrorEvaluation,
evaluateUps) each need the conditional-spread checks attachment — the checks array
is computed per path from the same inputs those paths used. `fail()`'s narrow
`'critical' | 'warning'` type stays (do not widen it). Existing 2 test files
green.
**Run:** existing suite + new tests; **Commit:** `feat(nut): add health check catalog (6 checks)`.

## Task 13 — generic-ntp (4 checks)

**Files:** create `plugins/generic-ntp/src/healthChecks.ts`, `plugins/generic-ntp/test/healthChecks.test.ts`,
`plugins/generic-ntp/jest.config.js` (icmp template); modify `plugins/generic-ntp/src/index.ts`.

**Emission pattern:** `fail(health, error)` ~:313; sites: no address ~:324,
target unparseable ~:327, no NTP response ~:335, unsynchronized → warning ~:372,
generic ~:380.

| id | label | defaultSeverity | fires at (index.ts ~line) | status |
|----|-------|-----------------|---------------------------|--------|
| generic-ntp-address-configured | Address configured | critical | no address ~:324; target unparseable ~:327 (ONE check, two sites — both "target address unusable") | critical |
| generic-ntp-reachable | NTP service reachable | critical | no NTP/SNTP response ~:335 | critical |
| generic-ntp-synchronization | Clock synchronization | warning | unsynchronized (stratum 0/15 or LI 3) ~:372 | warning |
| generic-ntp-collection | Monitoring collection | critical | generic monitoring failure ~:380 | critical |

**Run:** harness jest; **Commit:** `feat(generic-ntp): add health check catalog (4 checks)`.

---

## Gate (after all 13 tasks)

`wave3-gate.py` (adapted from `wave2-gate.py`) verifies, per plugin: build green;
jest green (existing + new suites; harness-less plugins via the wled-jest NODE_PATH
invocation); catalog ids exactly as pinned (74 = 6+7+5+6+7+6+6+6+6+7+2+6+4);
fired-only emission idiom present; verdict-invariance sweep (git diff of verdict
functions empty); diff hygiene (plugin-only, no lockfile). Then whole-branch
review (independent reviewer, wave-2 checklist), then user decides push/PR/merge.

## Execution Notes

- Tasks are INDEPENDENT (each touches only its plugin dir; no shared files) —
  default sequential SDD (one implementer + one reviewer per task, wave-1/2
  cadence); may be run in parallel batches if the user wants speed.
- Controller pre-work before dispatch: wave-3 worktree root `node_modules`
  (`--no-package-lock --legacy-peer-deps`), build `packages/plugin-sdk`
  (+ `snmp-client`/`lancom-shared` only if a plugin suite imports them),
  git-ignored `@typescript` + `@types/jest` symlinks as needed (W2-1 precedent).
- Never `npm install` inside a plugin; never touch lockfiles; never switch the
  shared checkout's branch.