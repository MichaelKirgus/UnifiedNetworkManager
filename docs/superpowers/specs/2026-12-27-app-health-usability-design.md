# Application health usability — endpoint visibility, port discovery, coverage & state — design

## Intent and why

The Applications page is the least useful surface in UNM today. Health checks
mostly report `UNKNOWN — target has no port`, the pages never show *which
address is actually probed*, and large parts of the container fleet are never
seeded as applications at all. The data to fix this already exists: the
Containers-page enrichment resolves container IPs into `containers.extra`, and
the health/metrics workers already live-join applications to those rows every
60 s. What is missing is (a) port discovery for unpublished workloads, (b)
endpoint visibility in the API/webapp, (c) coverage for multi-service stacks
and zabbix workloads, and (d) state-aware handling of stopped containers.

This spec covers the three approved workstreams — **A** (visibility), **B**
(port discovery), **D** (coverage & state). **C** (reachable-endpoint model:
`managementAddress` + `portMappings` for docker-NAT workloads) is explicitly
deferred to a later phase; every decision below keeps the seam for C open
without building it.

## Scope

- **B — port discovery.** `containers.extra` gains `exposedPorts: number[]`
  (image-`EXPOSE` container-side ports). The target fold
  `ports = published.length ? published : exposedPorts` lands in the shared
  `parseContainerExtra`, so health **and** metrics workers benefit at once.
  Producers: plugin-SDK row builder (generic-ssh) + ix-truenas enrichment
  (SSH `docker inspect` EXPOSE lines, compose `ports`/`expose` fallback).
- **A — visibility.** `SerializedApplication` gains `ips`, `ports`,
  `exposedPorts`, `containerState` (live inventory join in the read routes,
  no persistence). Webapp: Endpoint column + status-reason tooltip on the list
  page; a Probe target block on the detail page. OpenAPI `Application` schema
  updated in the same commit (CI parity gate).
- **D1 — state gate.** Only `RUNNING` containers are probed; every other
  state yields an `UNKNOWN` delta with a state-naming reason instead of
  connection-refused noise.
- **D2 — multi-service seeding.** `image: null` compose rows seed from
  member images in `extra.containers[]` (first matched member wins, capped);
  the health selector then targets the matched member's IP/ports on
  multi-member rows.
- **D3 — new profiles.** `zabbixproxy` (tcp 10051) and `zabbixagent`
  (tcp 10050) — the largest unmatched clusters in the fleet (~35 rows),
  live-verified against prod on 2026-12-27.

Out of scope (see Follow-ups): C (NAT/reachable-endpoint model), per-service
applications, metrics-worker state/member targeting, docker-plugin
`exposedPorts` (Engine-API list payload has no `Config`), digest-only image
resolution, further profiles (mailcow, immich, tor relays, backup sidecars),
Containers-page display of `exposedPorts`.

## Upstream facts (verified 2026-12-27 against origin/main @ 4057819f)

Code:

- `api/src/workers/appObservability.ts:78-94` — `parseContainerExtra(raw)` is
  the **single** target source for both workers (`appMetricCollect.ts` imports
  it). Returns `{ ips, ports }`; malformed JSON → empty lists; numeric ports
  stringified. `selectHealthCandidates` requires: not STALE, profile with ≥1
  check, and a live `containers` row matching `(sourceDeviceId,
  sourcePluginId, sourceLocator)` — **no state filter today**.
- `api/src/applications/health.ts:30-33` — `HealthTarget { ips, ports }`;
  `{ip}` = `ips[0]`, `{port}` = `ports[0]` via
  `substitutePlaceholders` (returns `null` when a referenced placeholder has
  no value → check UNRUNNABLE → `UNKNOWN`). Hard fail → `UNHEALTHY`; nothing
  failed but something unrunnable → `UNKNOWN`; else `HEALTHY`.
- `api/src/workers/appAutoSeed.ts:171-174` — seed gate:
  `if (!c.image) continue;` then `matchProfile(c.image, profiles)`; unmatched
  rows skipped ("v1 seeds only catalog-matched workloads"). New profile ids
  propagate to installs via `missingBuiltinProfiles` (insert-if-absent each
  cycle) — edits to existing profile rows do **not**.
- `api/src/applications/rows.ts:81-138` — `SerializedApplication` has no
  endpoint/IP fields; `serializeApplication(row, { deviceName, profileName })`
  is the single serializer, called from `routes/applications.ts`
  (`nameMaps()` + `serializeWith`, used by list **and** detail).
- `openapi/unified-network-manager.openapi.yaml:20449-20489` — `Application`
  schema, required `[id, name, sourceKind, status, healthReasons]`.
  `webapp/src/api/client.ts:3065-3083` mirrors it ("field-for-field parity").
- `packages/plugin-sdk/src/containerRows.ts` — one `containers[]` row
  contract shared by docker + generic-ssh. `extra` carries
  `networks/ips/ports/portMappings/...`; `serviceDetail()` (:278) returns
  per-service `{ service, image, state, ip, mac, startedAt, volumes }`.
  `DockerContainerRaw.Config` is typed `{ Labels? }` only. `aggregateState`
  (:293) → `RUNNING | RESTARTING | PAUSED | ERROR | STOPPED`.
- `plugins/ix-truenas/src/enrichment.ts:121-210` — the SSH `docker inspect`
  template emits **no port data at all** (`Id|Name|State|StartedAt` + `NET|` +
  `STAT|` lines); `DockerContainerInfo` has no ports field. `ServiceNetDetail`
  (:40-120, compose `app.config` wave) carries hostname/ips/networks/volumes —
  also no ports.
- `plugins/ix-truenas/src/index.ts:1588-1800` — `buildContainerRows`:
  `extra.ports` comes **only** from `aw['used_ports']` (`"host:container"`
  strings yield the host port via `/^(\d+)(?::)/`); no `exposedPorts`, no
  `portMappings`. Per-service `containers[]` entries (:1695-1709) carry
  `service/image/state/mac/ip/startedAt/volumes` + rates.
- `plugins/generic-ssh/src/containers.ts:55-110` — `normalizeContainerRaw`
  derives `Ports[]` from `HostConfig.PortBindings` (published host ports);
  the raw payload is full `docker inspect` JSON, so `Config.ExposedPorts` is
  already on the wire — only the SDK type/extractor is missing.
- `api/src/applications/catalog.ts` — `matchProfile` tests matchers against
  ref **or** basename, first-match-wins. `presets.ts` on main: **41 builtin
  profiles, 18 use `{port}`** (nextcloud, vaultwarden, litellm, synapse,
  homeassistant, paperlessngx, llamacpp, librespeed, mastodon, openwebui,
  tika, gotenberg, tubearchivist, elementweb, synapseadmin, easyreservation,
  hermesagent, bitwardenlite).
- Workers healthy in prod: appAutoSeed/appObservability/appMetricCollect
  leader-elected, 258 beats, 0 beat errors, 60 s cadence.

Fleet (prod MCP probe 2026-12-27, `get_containers`, read-only):

- **222 container rows**: 212 ix-truenas + 10 generic-ssh (docker plugin: 0).
  **213/222 have `extra.ips`**; only **2/222 have `ports`** (both
  generic-ssh) and 2 have `portMappings` → every `{port}` check on the
  TrueNAS fleet is unresolvable today (18 profiles affected; easyreservation
  ×18 included).
- **22 rows have `image: null`** (multi-service compose rows — never seeded);
  **4 rows have >1 member** in `extra.containers[]` (litellm01: litellm +
  postgres; unm01: 38 services; mailcowdockerized ×2). The generic-ssh
  `unifiednetworkmanager` row (AGENT-VM01) carries 37 member services with
  per-service bridge IPs.
- Zabbix inventory: ~25 `zabbix/zabbix-proxy-mysql:alpine-7.4.x` rows (one
  STOPPED: zabbix04-proxy09), ~10 `zabbix-agent2`/`zabbix-agent` rows, all
  with routable macvlan IPs and `ports: []`. The `mysql-zabbix*` DB backends
  are `mysql:9.3.0` rows (already match the mysql profile); zabbix server/web
  rows already match `zabbixserver`/`zabbixweb`.
- Live verification 2026-12-27 (TCP connect from the agent host):
  `10.26.1.2:10051` (zabbix04-proxy01) **OPEN**, `10.26.1.3:10050`
  (zabbix04-agent2-1) **OPEN**, `10.26.1.18:10050` (zabbix04-agent-1)
  **OPEN**. (`10.24.1.18:10051` on SRV03's 10.24.x segment was unreachable
  from the probe host — routing, not a disproof; docs + KIRGUSBANDE probes
  carry the verification.)
- `get_applications` via the prod MCP bridge returns 403
  (`Missing required permission: apps:read`) for the agent token — coverage
  numbers above come from simulating `matchProfile` against live container
  rows, not from reading the applications table.

## §1 Target resolution — `exposedPorts` + fold (B)

**Data contract.** `containers.extra` gains `exposedPorts: number[]` —
container-side listen ports from the image `EXPOSE` (`Config.ExposedPorts`),
sorted ascending, deduped, **always present** (`[]` when the source cannot
know). Distinct from `ports` (published *host* ports) — provenance matters for
the later C phase and for UI honesty.

**Fold (the only core change).** In `parseContainerExtra`:

```
ports = published.length > 0 ? published : exposedPorts
```

Published ports keep winning (today's behavior, no regression for
generic-ssh/docker rows); `exposedPorts` is the fallback for unpublished
workloads — exactly the TrueNAS macvlan case (212/222 rows). The fold lands
in the one function both workers import, so health **and** metrics resolve
`{port}` with zero further changes. `HealthTarget`,
`substitutePlaceholders`, and the check engine are untouched.

**Vantage caveat (documented, not solved).** For bridge+published workloads
the fold still pairs a container IP with a host-published port — the wrong
vantage that phase C (`managementAddress` + `portMappings`) will fix. B does
not make this worse; it only fills the empty-port case.

**Producers.**

1. **plugin-SDK `containerRows.ts`** (covers generic-ssh automatically):
   type `DockerContainerRaw.Config.ExposedPorts?: Record<string, unknown>`;
   `buildContainerRows` extracts per-member ports from keys (`"80/tcp"` → 80,
   ranges/malformed skipped) → per-service `ContainerServiceDetail.exposedPorts`
   + app-level union in `extra.exposedPorts`. Docker-plugin rows (Engine-API
   list payload, no `Config`) get `[]` — documented; resolving them needs
   per-container inspect (Follow-up).
2. **ix-truenas enrichment**: extend the SSH inspect format template with
   `EXPOSE|<port>/<proto>` lines → `parseDockerInspect` →
   `DockerContainerInfo.exposedPorts`; compose fallback parses service
   `ports` (container side of `host:container` / short syntax; ranges
   skipped) + `expose` → `ServiceNetDetail.exposedPorts`; `buildContainerRows` unions SSH ∪ compose per app and per service entry.
   `used_ports` `"host:container"` strings also feed the container side into
   the app-level union.

## §2 API surface — endpoint fields (A)

`SerializedApplication` gains four fields, filled by a **live inventory join**
in the read routes (no persistence, no migration — `applications.extra` stays
unused):

| field | source | empty case |
|---|---|---|
| `ips: string[]` | `containers.extra.ips` | `[]` |
| `ports: string[]` | `containers.extra.ports` (published, raw) | `[]` |
| `exposedPorts: string[]` | `containers.extra.exposedPorts` (raw) | `[]` |
| `containerState: string \| null` | `containers.state` | `null` |

Join: `containers.findMany()` → map keyed
`${deviceId}\u0000${pluginId}\u0000${name}` (same key the workers use),
matched on `(sourceDeviceId, sourcePluginId, sourceLocator)`; apps without a
row (VM/manual sources, removed workloads) degrade to the empty cases.
`serializeApplication` opts gain the four values (defaulted) — backward
compatible. Raw (unfolded) arrays are serialized; the webapp computes the
display endpoint as `ports[0] ?? exposedPorts[0]`, mirroring the engine fold.
The OpenAPI `Application` schema gains the properties in the same commit
(`ips`/`ports`/`exposedPorts` required; `containerState` nullable, house
style). MCP tools derive from the OpenAPI spec — no MCP code change.

## §3 Webapp (A)

- `client.ts` mirror gains the four fields (parity rule).
- **Applications list**: new **Endpoint** column (after Device):
  `ips[0]` + `:` + resolved port, mono; `—` when no ips; `title` tooltip with
  the full ip list + published/exposed breakdown. The Status cell gains a
  `title` with the health-reason messages (reasons are already in the
  payload; today they are invisible).
- **ApplicationDetail**: a **Probe target** block at the top of the Health
  section: container-state chip (when non-null), the resolved target line,
  and the three lists (IPs / published / exposed) with an explicit note when
  ports come from image `EXPOSE` (no host publishing) — this is the
  "what exactly is being probed and why" answer the page owes users.

## §4 Container state gate (D1)

`HealthContainerInput` gains `state: string`. `selectHealthCandidates`
becomes a split: `RUNNING` rows produce candidates as today; **every other
state** (`STOPPED`, `RESTARTING`, `PAUSED`, `ERROR`, `UNKNOWN`, …) produces a
skip delta:

```
{ id, status: 'UNKNOWN', reasons: [{ severity: 'warning',
  message: 'container state <STATE> — health checks skipped' }] }
```

The worker merges skip deltas into the delta list before the write loop
(`healthWriteNeeded` dedupe unchanged). Rationale: probing a stopped
container yields connection-refused → `UNHEALTHY`/critical — false noise for
intentionally-stopped workloads (8 tor relays, zabbix04-proxy09, …). The
status domain is **not** extended (no `STOPPED` status — it would ripple
through StatusBadge/MCP filters/docs); `UNKNOWN` + a state-naming reason
carries the same information. STALE handling is untouched (appAutoSeed owns
it). The metrics worker is deliberately not gated this cycle (Follow-up).

## §5 Multi-service seeding + member-aware targeting (D2)

**D2a — seeder (`appAutoSeed`).** Rows with `image: null` are no longer
skipped outright: member images are read from `extra.containers[]` (pure
exported helper `memberImageRefs`). **First matched member wins** (member
order = inventory order); the app seeds with that member's profile and the
member image ref as `image`. Cap: rows with **more than 4 members are not
seeded** (flagged decision) — a 37-service platform stack seeded under one
member's profile is noise, not signal; those need per-service applications
(Follow-up). Rows with an image set are unchanged.

Prod effect today: `litellm01` seeds as **litellm** (member 1 matches
`^litellm$`, profile exists on main since the litellm-usage work). unm01 /
mailcow / immich rows still do not seed — **no profiles exist for them**
(an earlier claim that mailcow would seed immediately was wrong; corrected
here). The mechanism is what matters: future profiles light up multi-service
stacks automatically.

**D2b — selector targeting (`appObservability`).** Seeding a multi-member row
under one member's profile is only honest if health probes *that member*.
`HealthProfileInput` gains `imageMatchers`; for candidate rows with **>1
member**, the selector re-matches member images against the app's profile
(`matchProfile`, first match with an `ip` wins) and targets
`{ ips: [member.ip], ports: member.exposedPorts ?? app-level fold }`. No
member matches (profile edited after seeding, member data missing) → app-level
target as today. Single-member rows unchanged. The member's IP is a
container-vantage address — same C caveat as §1.

## §6 New profiles — zabbix proxy/agent (D3)

Two health-only profiles (metrics "graduate later", per the zabbixserver
precedent), added to `presets.ts` with verification comments:

- **`zabbixproxy`** — matchers `^zabbix-proxy-mysql$`, `^zabbix-proxy-pgsql$`,
  `^zabbix-proxy-sqlite3$`; check `{ type: 'tcp', port: 10051 }` (proxy
  listener; Zabbix docs default). Live-verified: `10.26.1.2:10051` OPEN
  2026-12-27.
- **`zabbixagent`** — matchers `^zabbix-agent2$`, `^zabbix-agent$`; check
  `{ type: 'tcp', port: 10050 }` (agent `ListenPort` default; Zabbix docs).
  Live-verified: `10.26.1.3:10050`, `10.26.1.18:10050` OPEN 2026-12-27.

Implementation-time verification per the profile recipe (registry image
config `ExposedPorts` from Docker Hub as layer-2 evidence; docs as layer-4
citation; TCP-only — no unauthenticated HTTP surface, same reasoning as
`zabbixserver`). Matcher hygiene is pinned by tests: `mysql:9.3.0` DB
backends must **not** match `zabbixproxy` (basename differs);
`zabbix-server-pgsql` must still match `zabbixserver` (first-match-wins
order unchanged; anchored matchers cannot shadow). New ids → they propagate
to installs via `missingBuiltinProfiles`. Expected prod effect: ~25 proxy +
~10 agent rows seed on the next cycle.

Tor relays are **not** profiled: all 8 relay rows are STOPPED in prod,
ORPorts vary per relay (no single `{port}`), and the snowflake images have no
documented health surface. Backup sidecars (mysql-backup,
postgres-backup-local) have no persistent listen surface. Both documented as
deliberate non-profiles.

## §7 Tests & verification

TDD, RED-first, per task (house rules: api jest `--maxWorkers=2`, webapp
vitest `--maxWorkers=1` — 8 GiB cgroup; docs ship in the same commit as code;
`npm run validate:openapi` before any push that touches response shapes).

- Task 1: `parseContainerExtra` fold tests (published wins; exposed fallback;
  malformed → empty; stringification).
- Task 2: SDK `containerRows.test.ts` — `Config.ExposedPorts` extraction
  (app-level + per-service), list-data → `[]`, range/malformed keys skipped.
- Task 3: new `plugins/ix-truenas/test/enrichment.test.ts` — EXPOSE-line
  parsing, compose `ports`/`expose` parsing (incl. range skip), union helper.
- Task 4: `routes/applications.test.ts` — join emits the four fields;
  no-row apps degrade; `validate-openapi` parity.
- Task 5: `Applications.test.tsx` (endpoint cell, `—`, reason tooltip) +
  `ApplicationDetail.test.tsx` (probe-target block, EXPOSE-fallback note).
- Task 6: selector split tests (RUNNING → candidate; each non-running state →
  skip delta naming the state; mixed rows) + worker merge test.
- Task 7: seeder tests (member match seeds litellm01-shaped row; cap; no
  members; image-set rows unchanged).
- Task 8: selector member-targeting tests (matched member; fallback when no
  member matches; single-member unchanged; member without ip → fallback).
- Task 9: `presets.test.ts` — matcher positives/negatives, literal tcp ports,
  builtin invariant; `APPS-METRICS.md` rows.
- Task 10: full battery + prod verification checklist (post-deploy, gated):
  `{port}` apps flip `UNKNOWN → HEALTHY` (easyreservation ×18), stopped
  workloads show the state reason, litellm01 + zabbix rows appear, detail
  page shows probe targets.

## §8 Rollout

Single PR `feat/app-health-usability` off `origin/main` @ 4057819f, tasks
committed in plan order (docs commit first, on approval). No DB migration, no
new workers/leader keys/settings, no env knobs. Deploy + prod verification
follow the usual release flow (separate authorization); the workers pick up
`exposedPorts` and new profiles on their next cycles with no restart
coordination beyond the normal deploy.

## Flagged decisions (proposed defaults — approval is one read)

1. **Fold semantics**: published ports win; `exposedPorts` is fallback-only
   (no concatenation). Deterministic, no regression for published-port rows.
2. **D2a rule**: first-matched-member-wins **with a 4-member cap** (vs.
   conservative "exactly one distinct profile" which would seed nothing today,
   vs. uncapped which would label 37-service stacks with a random member's
   profile).
3. **Stopped handling**: `UNKNOWN` + state-naming reason; status domain not
   extended.
4. **A serialization shape**: raw `ips`/`ports`/`exposedPorts` +
   `containerState`; no precomputed endpoint string (UI computes the display
   pair; the engine keeps fold ownership).
5. **ix-truenas compose fallback** (parse `ports`/`expose` from compose
   config) ships with B so no-SSH-slot devices still get `exposedPorts`.
6. **Docker plugin** stays without `exposedPorts` this cycle (list payload
   lacks `Config`; zero prod rows today) — Follow-up, not a gap to paper over.

## Follow-ups (not this cycle)

- **C — reachable-endpoint model**: `managementAddress` + `portMappings` so
  NAT'd/bridge workloads probe `hostIP:publishedPort` with correct pairing
  (user-deferred; seams already in place: SDK `extra.portMappings` contract
  exists, `pluginDispatch` carries `device.managementAddress`).
- Per-service applications (one app per compose member) — the real fix for
  large stacks; tied to C's endpoint model.
- Metrics worker: state gate + member-aware targeting (health lands first).
- docker-plugin `exposedPorts` via per-container inspect or
  `/workload/resolve` (also revives the dead `fetchWorkloadResolve` path).
- Profiles: mailcow, immich, tor relays (per-instance ORPort), backup
  sidecars; digest-only image refs (`sha256:…`) resolved via the
  `docker_images` inventory (digest → RepoTags cross-reference in appAutoSeed).
- Containers page: display `exposedPorts` (data exists after B).
- Grant the agent's prod MCP token `apps:read` so application state is
  agent-readable (403 observed 2026-12-27).
