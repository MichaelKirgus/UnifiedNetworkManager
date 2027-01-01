# Reverse-proxy host management — vendor-agnostic CRUD + reactive enrichment joins (design)

## Intent and why

UNM ships an Nginx Proxy Manager plugin with full server-side CRUD
(`npm.proxyhost.list/enable/disable/create/update/delete`, 2026-12-22), but there is
**no webapp surface** (zero references in `webapp/src`) and **no cross-vendor
contract** — proxy settings cannot be viewed, edited, deleted, enabled/disabled or
created from UNM's UI, and a second reverse-proxy vendor would need new UI work.

The user's framing: the magic glue is that a proxy entry's forward target *is* a host
UNM already knows (a discovered application, container, VM or documented host), and
the entry's domains are resolvable in UNM's authoritative DNS-zone data. UNM can
therefore close the loop: resolve every proxy entry to the app/device it fronts, show
its health, check whether the domain actually has a DNS record pointing at the proxy,
and offer one-click fixes — **reactively** (v1 ruling: UNM shows, warns and fixes on
explicit approval; no automated writes).

This is also the first concrete instance of dependency-visibility gap #6 ("no
application↔exposure link" — see the unm-feature-design skill's
dependency-visibility-landscape reference): the proxy entry is an exposure object
that references an application; the design keeps the resolution layer shaped so the
same join can later cover dNat/DNS exposures.

## Goals

- Canonical `reverseproxy.host.*` intent family in `packages/plugin-sdk` +
  `docs/INTENTS.md` (add/update/toggle/delete), vendor-neutral superset schema.
- NPM implements the canonical ids; existing `npm.proxyhost.*` ids remain as thin
  deprecated aliases (persisted-plan compatibility).
- Canonical read model: `reverseProxyHosts` metric → core table `reverse_proxy_hosts`
  (the `firewallRules` precedent), cross-device API endpoint + OpenAPI registration.
- Webapp "Reverse Proxy" page: cross-device list, create/edit dialogs (canonical
  fields + schema-driven vendor extras), per-entry enable/disable, dangerous-gated
  delete.
- Reactive enrichment, computed at read time from existing tables:
  - upstream resolution ladder (container IP/published-port → application, device IP,
    documented host, else "unknown") with health badge + link to the application,
  - per-domain DNS consistency check against `device_dns_records` (no record /
    points elsewhere / ok) with one-click fix via the merged `dnszone.record.*`
    intents,
  - certificate name (+ expiry where joinable) surfaced per entry,
  - orphan panel: zone records pointing at a proxy device with no matching entry.
- Plan/MCP parity: all actions remain usable through the plans system as today.

## Non-goals / anti-goals

- **No UNM-owned desired state / reconciliation** (approach C below). The vendor
  product stays the source of truth. Anti-goal: UNM silently overwriting changes made
  in the vendor UI. A drift *report* is a possible follow-up, not v1.
- **No proactive automation** (auto-create entries when new apps are discovered,
  auto-disable entries when upstream goes unhealthy, DNS edits without approval).
  Reactive v1 never writes outside an explicit user action. Proactive gets its own
  design round with a consent model.
- No canonicalization of TLS-certificate management or access lists — those are
  vendor-shaped (NPM certificate ids, Caddy automatic HTTPS, Traefik certresolvers);
  NPM cert collection + expiry notifications already exist separately.
- No non-NPM plugin implementations in v1 — the contract must be vendor-neutral, but
  Traefik/Caddy/HAProxy plugins are later work.
- No new durable state for the enrichment joins (read-time computation; caching only
  if measured necessary).

## Constraints

- **Layering rule** (unm-feature-design #6): the generic abstraction lives in
  canonical intent schemas + SDK + webapp layer; vendor logic stays in plugins; the
  webapp never sniffs `pluginId` (the Firewall page's stated contract).
- **House write pattern**: plan-backed actions, write-verified by re-read,
  idempotent no-ops for re-runs; dangerous actions declare a per-action permission
  `${prefix}:${actionId}` (SDK validator).
- **OpenAPI parity is mandatory**: new API routes must be added to
  `openapi/unified-network-manager.openapi.yaml` (routes mounted after
  express-openapi-validator 404 otherwise; CI `validate-openapi.cjs` enforces it).
- **Storage tier**: proxy-host rows are low-volume control-plane data (dozens per
  instance) → core pool, plain Drizzle table, delete-on-absent lifecycle (rule 8).
  No tier-2, no partitioning.
- **Collection-coverage honesty**: delete-on-absent tables hold ZERO rows for
  offline/degraded devices. The page must surface staleness (`collectedAt`) and never
  present "no rows" as "no entries configured". (Prod tally 2026-12-29: 19/62 devices
  are not fully online.)
- **NPM specifics carried over**: device-scoped credentials (bound primary secret),
  JWT-with-refresh-once, 2FA accounts → critical/unusable state pointing at a
  non-2FA API account (ruling C4 — unchanged).
- **Permissions are fail-closed**: new canonical action ids need their own grants
  (same shape as the NPM D11 delete migration); admin-role backfill happens on plugin
  re-registration; the JWT-liveness gap is documented, not engineered around.
- **Prod reality (read-only probe 2026-12-29)**: the nginxproxymanager plugin has
  **zero device assignments in prod**; netcup SCP plugin (DNS zones/records) is online;
  TrueNAS plugin on SRV03 + KIRGUSBANDE (container inventory). Rollout must include
  assigning an NPM device (user-side action).

## Approaches considered

- **A. Canonical intent family + stored read model + webapp page + read-time
  enrichment (chosen).** Follows the Firewall page precedent exactly: canonical ids
  drive one webapp code path across vendors; a stored read model gives a cross-device
  view with delete-on-absent freshness; enrichment is computed at request time from
  tables that already exist. Cost: one new table + ingest block + page — all small,
  all precedent-backed.
- **B. Vendor-agnostic UI with per-plugin adapters in the webapp.** Rejected: the
  webapp would sniff `pluginId`, exactly what the layering rule and the Firewall
  design rule out, and every new vendor costs webapp work.
- **C. UNM-owned desired state + reconciliation worker.** Rejected for v1: vendor
  UIs remain write surfaces, so drift is inevitable and the system must handle it
  anyway — that is a much larger build (baseline, diff, conflict policy) for less
  control. Parked as a follow-up drift *report*.
- Sub-choice within A — **stored read model vs on-demand list fan-out**: stored wins.
  The Firewall/DNS/Containers pages all read core tables; a fan-out page would couple
  page load to vendor-API latency and could not show cross-device staleness. Volume
  makes storage trivial.

## Design

### 0. Live probe (step 0, before any code)

Read-only prod probes (recipes: unm-release-prod → references/prod-mcp-access.md;
fallbacks: UNM webapp API with an operator token, or psql on KIRGUSBANDE — user runs
it there):

1. Confirm the nginxproxymanager plugin **container is deployed** in the prod stack
   (compose service) and registered, even though no device is assigned yet.
2. Tally `applications` rows by status; tally `containers.extra.ports[]` /
   `extra.ips[]` fill-rate on the TrueNAS devices — this decides whether the
   resolution ladder reaches port-level or degrades to device-level (the design works
   either way; the probe tells us which experience ships first).
3. Tally `device_dns_records` rows per zone (netcup) — confirm zone data is flowing
   and note which zones exist (the DNS pickers read from here).
4. After the NPM device is assigned: tally `certificates` rows for that device (the
   cert-collection path is already proven) and capture a real `npm.proxyhost.list`
   output as the fixture for the read-model mapping tests.

**Probe results (2026-12-29, prod MCP container tally):** `containers` = 222 rows
across 4 devices (KIRGUSBANDE 202, SRV03 10, AGENT-VM01 9, MAIL04 1);
`extra.ips[]` populated on 213/222, `extra.exposedPorts[]` on 172/222, but
`extra.ports[]` (published) on only **2/222** (~1%). Consequence: rung 1
(published-port) is rarely available in this fleet — the raw container-IP rung
corroborated by `exposedPorts` (78% fill) carries app-level resolution, and
device-level fallback matters more than the design assumed. NPM device still
unassigned → item 4's real-list fixture stays pending until user assignment.

### 1. SDK — canonical intent family (`packages/plugin-sdk/src/intents.ts`)

New ids, registered in `CANONICAL_INTENTS`, with flat superset schemas:

| id | input (required unless noted) | notes |
|---|---|---|
| `reverseproxy.host.add` | `domains: string[]` (FQDNs, min 1), `forwardScheme: 'http'\|'https'`, `forwardHost: string`, `forwardPort: int 1–65535`, `enabled?: bool` (default true) | create |
| `reverseproxy.host.update` | `vendorHostId` + any subset of the above | partial — absent fields are not written |
| `reverseproxy.host.toggle` | `vendorHostId`, `enabled: bool` | enable/disable one entry |
| `reverseproxy.host.delete` | `vendorHostId` | dangerous → per-action permission |

Identity flows the same way as firewall rules deliberately: the **read model supplies
`vendorHostId`** (NPM's numeric host id, as text); writes consume it; the plugin maps
it onto its native id in `execute`.

All four actions declare **`deviceCount: 1`** (the firewall-family precedent —
RouterOS `firewall.rule.*` declares it; NPM's existing actions already do). Proxy-host
writes are inherently single-device and `vendorHostId` is device-scoped; the webapp
scopes each plan step to the row's device so a multi-device submission can never
attempt one host id on several NPM instances.

Vendor-specific extras (NPM's `certificateId`, `accessListId`, `sslForced`,
`http2Support`, `hsts*`, `advancedConfig`, …) ride the **canonical action id itself**:
they are declared in the plugin's own catalog inputSchema for
`reverseproxy.host.add`/`.update` (canonical core fields + vendor-optional extras).
The plugin's declared schema is what plan-time validation and the webapp's SchemaForm
use, and no validator enforces strict subset-hood against the canonical superset
(verified: `CANONICAL_INTENTS` has no runtime consumers beyond tests/re-exports). The
plugin maps extras onto vendor wire fields in `execute`; core never enumerates vendor
fields. Rejected alternatives: submitting vendor-native `npm.proxyhost.*` actions for
extras (breaks the one-code-path contract and makes the webapp sniff vendors) and
"extras editable only in the vendor UI" (fails the change-all-settings-from-UNM goal).

`docs/INTENTS.md`: new family section + implementation-matrix row (NPM ✅, others —).

### 2. Plugin side — NPM (`plugins/nginxproxymanager`)

- Register the four canonical actions delegating to the **same executors** as the
  existing `npm.proxyhost.*` actions (single implementation, two ids). The vendor ids
  become thin deprecated aliases so persisted plans/grants keep working; removal is a
  later release (the plugin's own D11 note sets the precedent for not renaming
  referenced ids).
- Permissions: canonical non-delete writes keep the domain grant `npm:write`;
  `reverseproxy.host.delete` declares `npm:reverseproxy.host.delete`
  (`${prefix}:${actionId}`, dangerous). Existing holders of the old delete permission
  must re-grant — fail-closed by design, documented in the plugin README like D11.
- Inventory emission: on inventory-due polls (the cadence certificates already use),
  emit a new canonical metric key **`reverseProxyHosts`** — full rows:
  `vendorHostId`, `domains[]`, `forwardScheme`, `forwardHost`, `forwardPort`,
  `enabled`, `certificateName` (as NPM reports it), `meta` (cert id/fingerprint where
  available). Keep `npm.proxyHostCount` on monitoring polls.
- List-action output already normalizes `forward_host`/`forward_port`/domains — the
  metric emitter reuses that normalization.
- **Post-write freshness**: the NPM planner (`plan.ts`) appends the reserved
  `unm.inventory.refresh` system step after every write step (create/update/toggle/
  delete) — the homeassistant precedent (reserved system steps in
  `api/src/workers/planExecutor.ts`; `plugins/homeassistant/src/plan.ts` appends
  best-effort `unm.wait` + `unm.inventory.refresh` per updated device). Without it a
  write looks like a no-op for up to a full inventory cycle (~15 min), because the
  stored read model only refreshes on collection.
- **`enabled` at create time**: NPM's create endpoint is NOT verified to accept
  `enabled` (the plugin's current create schema exposes enable/disable only as
  separate actions). The canonical `add` keeps `enabled?` (firewall-family precedent:
  `FIREWALL_RULE_ADD_SCHEMA` carries `enabled` too); the NPM adapter implements
  `add(enabled:false)` as create → disable (both steps individually idempotent, so
  the composition is re-run-safe). Step-0 probe checks whether NPM's POST accepts
  `enabled` directly and collapses to one call if so.

### 3. API side

- **Table** `reverse_proxy_hosts` (`api/src/db/schema.ts`): PK
  `(deviceId, pluginId, vendorHostId)`; columns `domains` (JSON text array, house
  style), `forwardScheme`, `forwardHost`, `forwardPort`, `enabled`,
  `certificateName`, `extra` (JSON), `collectedAt`. Indexes: device, collectedAt.
  Upsert-per-poll + delete-on-absent + 24h sweep — the `firewallRules` lifecycle.
- **Ingest** (`api/src/workers/telemetry.ts`): add `'reverseProxyHosts'` to the
  canonical metric-key list and an upsert/delete block mirroring the firewallRules
  ingest (~lines 1725–1812).
- **Route** `GET /reverse-proxy-hosts` (device/site filters like `/firewall-rules`),
  returning rows **plus read-time enrichment**:
  - `resolvedUpstream`: first ladder rung that matches —
    1. **container+port**: published-port match FIRST — `forwardHost` ∈ `deviceIps`
       AND `forwardPort` ∈ `containers.extra.ports[]` (host IPs are unique per
       device, so this rung is unambiguous); then raw container-IP match —
       `forwardHost` ∈ `containers.extra.ips[]`, corroborated by `forwardPort` ∈
       `containers.extra.exposedPorts[]` (image EXPOSE metadata; 78% fleet fill
       vs ~1% for published ports, per the step-0 probe) — but docker bridge networks reuse
       RFC1918 ranges across devices (172.17.0.x on many hosts), so a raw-IP match
       hitting containers on **multiple** devices resolves as `ambiguous`
       (candidates listed, no auto-badge) and falls through to rung 2. A
       single-device match (either flavor) → the matching `applications` row (join
       `containers(name)` ↔ `applications(sourceDeviceId, sourcePluginId,
       sourceLocator)` — verify the locator join in `applications/rows.ts` during
       the plan) → app name, profile, `status`, `healthReasons`, application id for
       the link;
    2. **device**: `forwardHost` ∈ `deviceIps` → device name + candidate apps on it;
    3. **documented host**: `forwardHost` resolves via `documentedHosts`/`documentedHostIps`
       → host record;
    4. **unknown**: no match → `unknown` (itself a finding: a proxy pointing at
       something UNM does not know).
  - `dnsCheck[]` per domain: match `device_dns_records` by FQDN (record `hostname` +
    `domain`, incl. `@` apex) → `no-record` | `points-elsewhere` (destination ∉ proxy
    **ingress** addresses) | `ok` (destination ∈ proxy **ingress** addresses —
    device addresses ∪ public IPs that dNat to the proxy device: `firewallRules`
    `ruleType='dnat'` rows whose dest maps to the proxy device; a public record
    behind port-forwarding is correct, not stale) — carrying
    `vendorRecordId` + `destination` so the webapp can offer the fix. The payload
    also carries what a safe fix needs: the zone-serving **target `deviceId`/
    `pluginId`** (the DNS-provider device — e.g. netcup — NEVER the proxy device),
    the FQDN decomposed into `(domain, hostname)` by longest-zone-apex suffix match
    against `device_dns_zones` (`hostname='@'` when FQDN == apex), and a suggested
    record type (A for v4 ingress, AAAA for v6; CNAME only when the chosen
    destination is a hostname). FQDNs in no known zone → `not-in-zones`
    (informational; no fix offered).
  - certificate name from the proxy-host row (`certificateName`); the expiry join is
    **deferred** — verified at plan time: NPM proxy-host rows carry `certificate_id`
    and a name resolvable from the cert list the plugin already fetches, but no
    fingerprint, and `certificates` keys on host+fingerprint — no sound join key
    exists in v1.
  - enrichment is computed per request from existing tables; no new stored joins.
- **Read permission**: a new per-page core read permission gating the endpoint and
  the page (PERMISSIONS.md house rule: "each webapp page has its own read permission
  gating its data routes") — `reverseproxy:read` (exact id per PERMISSIONS.md
  convention at implementation); registry + PERMISSIONS.md + built-in admin backfill.
  Write permissions stay plugin-catalog-declared (`npm:write`, per-action delete).
- **OpenAPI**: register the route + schemas (mandatory, CI-enforced). MCP: plans
  already expose the actions; a read tool for this endpoint is optional v1 scope
  (flagged decision — default: skip, page + plans suffice).

### 4. Webapp — "Reverse Proxy" page

Modeled on `Firewall.tsx` (read path, filters, permission gating) + `Dns.tsx`
(capability-driven actions via `hasAction`):

- **Table** across devices: domains, forward target, upstream column (resolved badge
  — app name + health status, linked to `/applications/:id`; device name; or
  "unknown" chip), per-domain DNS status chips, enabled toggle, device/plugin,
  certificate, `collectedAt` staleness indicator.
- **Create dialog**: domain field with autocomplete over `device_dns_records`
  hostnames (zone-aware suggestions); upstream picker — apps on a chosen device
  (app → device → container port suggestions where the probe confirms port data) or
  free host:port; a "vendor options" section rendered by **`SchemaForm`** from the
  plugin's own add-action inputSchema (extras beyond the canonical subset).
- **Edit dialog**: partial canonical fields + the same SchemaForm extras section.
- **Toggle / delete**: per-row plan steps through the existing action-submit hooks;
  delete uses the confirmation pattern (`PlanDeleteButton`) and is gated by the
  per-action permission.
- **DNS one-click fix**: per-domain "Create record" / "Repoint record" builds a
  `dnszone.record.add` / `dnszone.record.update` plan step **targeting the
  zone-serving DNS device carried by `dnsCheck`** (the netcup device — never the
  proxy device); the FQDN arrives pre-split into `(domain, hostname)` from the
  enrichment (§3); record type defaults to A (AAAA when the chosen ingress address
  is IPv6; CNAME only when the destination is a hostname); destination = chosen
  proxy ingress address = an address of the proxy device. The confirm view shows the
  exact record before submit — it writes to the authoritative zone.
- **Orphan panel** (collapsible): zone records whose FQDN resolves to an address of a
  proxy device but have no matching proxy entry → warning rows with a "create entry"
  deep link. Cheap reverse join; droppable if it proves noisy.
- The page never sniffs vendors: it renders whatever plugins advertise the canonical
  ids.

### 5. Tests

- SDK: canonical schema validation (superset rules, toggle/delete identity).
- NPM plugin: canonical-action mapping + alias behavior (extend the existing suite);
  metric-emitter shape against the step-0 fixture.
- API: ingest upsert/delete/sweep; route + enrichment ladder unit cases (each rung,
  unknown, stale rows); OpenAPI validation green locally (`validate-openapi.cjs`).
- Webapp: page render, toggle/delete gating, fix-dialog payload (jest/vitest worker
  caps per the dev-container rule).

### 6. Follow-ups (sketch only — not planned here)

- Drift report (C-lite): snapshot vs vendor re-read diff per device.
- Proactive automation with a consent model (suggest entries for new apps;
  unhealthy-upstream notifications through the automations surface).
- Traefik / Caddy / HAProxy plugin implementations of the family.
- Generalizing the exposure join to dNat/DNS objects (dependency-visibility build
  order step 2).

## Rollout

One feature branch, stacked order: **step-0 probe → SDK + NPM plugin → API (table,
ingest, route, OpenAPI) → webapp page → enrichment + fix dialogs**. The page shows
nothing until an NPM device is assigned in prod (user-side); until then the flow is
validated against fixtures captured in the probe.

## Risks

- **Join data quality** (container port fill-rate; applications↔containers locator
  join): mitigated by the step-0 probe and the ladder's graceful degradation to
  device-level resolution.
- **Permission re-grant friction** (new canonical ids fail closed): documented
  re-grant note (D11 precedent); admin backfill on re-registration; JWT-liveness gap
  documented, not engineered around.
- **Offline devices hold zero rows** (19/62 prod devices not fully online): the page
  surfaces staleness explicitly; "no rows" is never rendered as "no entries".
- **DNS fixes write to the authoritative zone** (netcup): confirm-before-submit shows
  the exact record; the `dnszone.record.*` permissions already gate it.
- **NPM 2FA accounts**: unchanged C4 guidance (critical state + non-2FA account note).
- **NPM absent from prod today**: rollout includes the assignment step; nothing in
  the design depends on prod state beyond the probe.

## Builder check outcomes (2026-12-29)

A fresh-subagent builder check (read-only against origin/main) raised 8 questions;
all resolved from repo facts + house precedent — none required a product decision:

1. **Vendor-extra submission path** (high) → extras ride the canonical action id via
   the plugin's own catalog inputSchema; no validator enforces subset-hood against
   the canonical superset (verified: `CANONICAL_INTENTS` has no runtime consumers
   beyond tests/re-exports). Rejected: vendor-native submission for extras (webapp
   vendor-sniffing) and extras-only-in-vendor-UI (fails the change-all-settings
   goal). Folded into §1.
2. **Post-write read-model freshness** (high) → NPM `plan.ts` appends the reserved
   `unm.inventory.refresh` system step after write steps (homeassistant precedent;
   reserved steps exist in `api/src/workers/planExecutor.ts`). Folded into §2.
3. **DNS-fix mechanics** (high) → `dnsCheck` carries the zone-serving target
   `deviceId`/`pluginId` (DNS device, never the proxy device), the zone-apex FQDN
   split, and a record-type suggestion; fix dialog defaults to A/AAAA by ingress
   family. Folded into §3/§4.
4. **deviceCount fan-out** (medium) → all four canonical actions pin `deviceCount: 1`
   (RouterOS firewall precedent; NPM's existing actions already declare it); the
   webapp scopes plan steps to the row's device. Folded into §1.
5. **`enabled` at NPM create time** (medium) → vendor support unverified; canonical
   `add` keeps `enabled?` (firewall-add precedent), NPM adapter falls back to
   create→disable (both individually idempotent); step-0 probe settles it. Folded
   into §2.
6. **Container-IP collisions across devices** (medium) → published-port match (host
   IPs are unique per device) ranks above raw container-IP match; a multi-device
   raw-IP match resolves `ambiguous` (candidates listed, no auto-badge) and falls
   through to the device rung. Folded into §3.
7. **Read permission for the new endpoint** (medium) → new per-page read permission
   per the PERMISSIONS.md house rule (`reverseproxy:read`, exact id per convention);
   registry + PERMISSIONS.md + built-in admin backfill. Folded into §3.
8. **`validate-openapi.cjs` enforcement** (low) → builder's doubt disproved: the
   script exists at repo root and runs in CI (`plugin-tests.yml`,
   `docker-publish.yml`). The doc citation stands; no change.

## Left to the builder

- Verify join keys against live code: `containers.name` ↔ `applications.sourceLocator`
  (see `api/src/applications/rows.ts`), NPM cert id → `certificates` join (fingerprint
  vs nice_name), `deviceIps` column shape for the ladder.
- Exact nav placement for the page (the read-permission decision is settled — §3).
- Whether `SchemaForm` covers array-typed fields (`domains[]`) or the dialogs hand-roll
  that one control.
- `domains` column type (Postgres `text[]` vs JSON text) — check house style at
  implementation time.
- Alias deprecation timeline for `npm.proxyhost.*` (suggested: one release after the
  canonical ids ship).