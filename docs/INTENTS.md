# Fleet intents — canonical cross-vendor action contract

Fleet **intents** are the cross-vendor abstraction layer for rolling out whole
networks (VLANs, optionally with L3 addresses / DHCP / WLAN SSID) across a site
or tag. One intent maps to ONE canonical action id + input schema per vendor
plugin; every plugin that implements it advertises the SAME id and a COMPATIBLE
subset of the schema in its `/discover` catalog. The UNM plan machinery then
fans the intent out per device (one step per device) unchanged, and the webapp's
Network Rollout dialog can target a site/tag once and let every implementing
plugin pick it up.

- **Machine-readable source of truth:** `packages/plugin-sdk/src/intents.ts` —
  canonical ids (`INTENT_NETWORK_CREATE`, …), the superset input schemas
  (`NETWORK_CREATE_SCHEMA`, `NETWORK_DELETE_SCHEMA`), the `L2Topology` type,
  and the preflight contract. This file is the human reference for it.
- **How to build a plugin:** see [PLUGIN-DEVELOPMENT.md](./PLUGIN-DEVELOPMENT.md).

## Canonical intent ids

| Intent id | SDK constant | Purpose | Fan-out (`deviceCount`) |
|---|---|---|---|
| `network.create` | `INTENT_NETWORK_CREATE` | Create a named VLAN + optional L3 address (+DHCP/SSID on LCOS) | `'N'` — one step per device, any count |
| `network.delete` | `INTENT_NETWORK_DELETE` | Remove the named network's rows (idempotent no-op when absent) | `'N'` |
| `dns.set` | `INTENT_DNS_SET` | Add/update a static DNS host entry (hostname → IP), idempotent upsert | `'N'` — one step per device, any count |
| `dns.delete` | `INTENT_DNS_DELETE` | Remove the named static DNS entry (idempotent no-op when absent) | `'N'` |
| `dnszone.record.add` | `INTENT_DNSZONE_RECORD_ADD` | Add one record to a vendor-managed DNS zone (immediate; idempotent when an identical record exists) | `1` — single-device step (vendor-zone write, not device fan-out) |
| `dnszone.record.update` | `INTENT_DNSZONE_RECORD_UPDATE` | Partially update one vendor-zone record (only destination/priority, only when provided) | `1` |
| `dnszone.record.delete` | `INTENT_DNSZONE_RECORD_DELETE` | Delete one vendor-zone record (dangerous; ambiguous targets refused) | `1` |
| `l2.topology.read` | `INTENT_L2_TOPOLOGY_READ` | Read-only L2 hierarchy — attach-point source for preflight | `1` — single-device read helper, NOT a fan-out intent |
| `containers.image.set` | `INTENT_CONTAINERS_IMAGE_SET` | Point containers at different images (tag bump or full image swap) | `1` — single-device step; in `CANONICAL_INTENTS`, so plan creation fans it out across devices AND the bulk step endpoint accepts multi-device steps |

Reserved (not yet implemented): `tunnel.create`, `tunnel.delete`.

> **`deviceCount` semantics.** `'N'` = the action fans out across a batch
> (one step per device). A numeric count means "exactly N devices" (future
> multi-device intents like tunnels will use e.g. `2`). The API treats canonical
> intent ids as fan-out regardless of a stale persisted number, but plugins MUST
> declare `'N'` for the two network intents and `1` for `l2.topology.read`.
>
> **Single-device canonical intents (`deviceCount: 1`) — `containers.image.set`.**
> The step endpoints only accept actions with `deviceCount === 1`, so a fan-out
> intent that also wants to be addable via "Add step" / the bulk endpoint must
> declare `1` AND register in `CANONICAL_INTENTS` (which exempts it from the
> exact-count check at plan creation). That combination gives both: one-step-per-
> device fan-out across a batch, and multi-device steps through the bulk route.
> (`l2.topology.read` is different — it is NOT in `CANONICAL_INTENTS`, so it
> never fans out.) Plugins that pass their registry catalog verbatim (docker,
> ix-truenas) must declare `1 as const`; opnsense forces this via its custom
> `listCatalog()`.

## Naming conventions (binding)

- **Address fields are family-explicit CIDRs.** IPv4 = `cidr`, IPv6 = `cidrV6`.
  A bare `ip` field is NOT allowed in an intent input — it reads as "the IP"
  next to a v6 sibling and hides the address family. (The legacy `ip`+`netmask`
  alternative pair was removed from all plugins and from the SDK superset schema;
  `cidr` is the only IPv4 form.) Use bare `ip`-style names only in intents that
  are genuinely family-agnostic — today's exception: `dns.set.ip` /
  `dns.delete.ip`, where a single entry may be v4 OR v6 and there is no sibling.
- **Names are unique per device** (`name`, 1..64 chars) and double as the
  idempotency key for create/delete.
- **Optional fields advertise capability.** A plugin MAY implement only a subset
  of an intent's optional fields — its catalog entry advertises exactly what it
  supports via its own `inputSchema` (validated per-plugin at plan time). The SDK
  schemas are the SUPERSET contract; anything not in a plugin's schema is simply
  not offered by that vendor.

## `network.create` — field contract

| Field | Type / constraint | Meaning | Supported by |
|---|---|---|---|
| `name` | string, required, 1..64 | Network name (unique per device; idempotency key) | all 7 |
| `vlanId` | number, 1..4094 | VLAN ID to create/attach. Omit for an L3-only network on an existing interface (LCOS: binds to default VLAN 1). **Required on swos** (L2-only switch). | all 7 |
| `cidr` | string, IPv4 CIDR (`a.b.c.d/p`) | Static IPv4 L3 address. Optional everywhere except where the plugin is L3-capable and nothing else was given. | opnsense, openwrt, lcos, routeros, truenas, generic-ssh (skipped on swos) |
| `cidrV6` | string, IPv6 CIDR (`…/p`) | Optional IPv6 L3 address — dual-stack when set alongside `cidr`. | same as `cidr` (skipped on swos) |
| `interface` | string, ≤64 | Attach point / VLAN parent. Resolved per device in preflight; user can override. Vendor-specific layering: LCOS binds L3 to a BRG-x bridge/BUNDLE, not a physical port. | all 7 |
| `vlanPorts` | string[] (port names) | Explicit logical ports carrying the VLAN tag at L2. When omitted the plugin uses its own convention (LCOS copies an existing VLAN's member list on the same bridge). **swos also accepts 1-based numbers** (coerced at runtime — documented deviation; canonical contract is `string[]`). | lcos, routeros (`switch.vlan`, switch-chip SoCs only), swos |
| `dhcpPool` | object `{ start, end }` (IPv4) | Optional DHCP pool served on this network. | **declared:** lcos · **undeclared but honored:** opnsense (dnsmasq backend; Kea → reported skipped) — see "Known deviations" |
| `ssid` | object `{ name, passphrase?, slot? }` | Optional WLAN SSID on a local radio slot (devices with built-in radios only). generic-ssh reports `ssidSkipped` when passed. | lcos |

A rollout must provide at least one of `vlanId` / `cidr` / `cidrV6` / `ssid`
so there is something to create (swos: `vlanId` alone suffices).

## `network.delete` — field contract

| Field | Type / constraint | Meaning | Supported by |
|---|---|---|---|
| `name` | string, required, 1..64 | Network name to remove. Idempotent: a missing name is a no-op (`skipped`). | all 7 |
| `vlanId` | number, 1..4094 (optional) | **swos only** — takes precedence over the name match when set (switch VLAN rows are id-addressed). | swos |

## `dns.set` / `dns.delete` — field contract

Static DNS host entries (hostname → IP) kept in each device's local resolver
config. UNM groups them by lowercase hostname on the **DNS page**; rollout and
delete fan out like network intents.

| Field | Type / constraint | Meaning | Supported by |
|---|---|---|---|
| `name` | string, required, 1..253 (RFC 1123) | Hostname — the idempotency key for set/delete. UNM stores it lowercase; plugins compare case-insensitively where the vendor upper-cases names. | opnsense, openwrt, routeros, lcos |
| `ip` | string, required (set) / optional (delete), IPv4 or IPv6 | The address the hostname resolves to. Record type is derived from the shape (v4 = A, v6 = AAAA — no separate field). On `dns.set`: an existing entry with the same name but a different address is UPDATED in place. On `dns.delete`: when the name maps to several addresses, only this one is removed; omitted = remove all of them. | opnsense, openwrt, routeros, lcos |
| `ipv6` | string, optional (set), IPv6 | Optional second family — write BOTH v4 and v6 into ONE entry in a single call (**lcos** DNS-List dual row; the table is single-keyed by name with one v4 + one v6 column). When omitted on lcos, the sibling address of an existing row is preserved (a v4-only set never wipes the row's v6, and vice versa). Other vendors keep one record per address and ignore it. | lcos (stored); others (ignored) |
| `domain` | string, optional, ≤253 | Optional domain suffix — only vendors that split a record into bare-hostname + separate domain persist it (**opnsense** unbound host overrides; dnsmasq has no such field). On the DNS page this feeds the Domain column. Never matched on by `dns.delete`. | opnsense/unbound (stored); others (ignored) |
| `description` | string, optional, ≤255 | Free-text note for the entry. Only vendors with a native field persist it — **routeros** stores it in `/ip/dns/static`'s `comment`, **opnsense** unbound in its native description; openwrt / lcos have no such column and ignore it (accepted for contract symmetry). On `dns.delete` it is never matched on. | routeros, opnsense/unbound (stored); others (ignored) |

Vendor storage: OPNsense dnsmasq host records / unbound local-zone overrides
(dual backend auto-detected), OpenWrt UCI `dhcp` package `@host[N]`/`@map[N]`
sections (dnsmasq), RouterOS `/ip/dns/static`, LCOS `Setup/DNS/DNS-List` table
(columns Host-name, Rtg-tag=0, IP-Address, IPV6-Address — CLI over SSH PTY).

## `dns.rename` — field contract

Renames a static DNS entry IN PLACE on every device that holds it (the DNS
page's row-level pencil button fans this out like delete). Every address of the
old name moves to the new name; per-record data is preserved by each vendor's
native mechanism. Idempotent: `name === newName` or an absent old name is a
skip (`verified`). A DIFFERENT record already holding `newName` is a hard error
— merging two logical entries would silently mix their addresses, so the caller
must delete or rename that entry first.

| Field | Type / constraint | Meaning | Supported by |
|---|---|---|---|
| `name` | string, required, 1..253 (RFC 1123) | Current hostname to rename (UNM stores it lowercase). | opnsense, openwrt, routeros, lcos |
| `newName` | string, required, 1..253 (RFC 1123) | New hostname. Compared case-insensitively; stored per vendor convention. | opnsense, openwrt, routeros, lcos |

Per-vendor mechanics: **opnsense** re-adds each record under the new name with
its `domain` + native `description` intact (unbound) or plain (dnsmasq), then
reconfigures; **openwrt** updates the section's hostname option in place
(`name` for `@host`, `hostname` for `@map`) + commit + dnsmasq restart;
**routeros** PUTs each record's `name` by `.id` (the `comment` is untouched);
**lcos** dels the single-keyed row and re-adds it under the new name with BOTH
address families in one CLI command.

## `dnszone.record.*` — field contract

Record writes on **vendor-managed DNS zones** — a different model from `dns.*`
above: `dns.set/delete/rename` maintain each device's *internal static resolver*
entries (hostname → IP, the DNS page), while `dnszone.record.*` writes records
on zones hosted at the vendor (today: netcup, over the legacy CCP
`updateDnsRecords`), surfaced in the DNS page's **Zones** tab. One record op
per step — the legacy API offers no staging to promise atomicity, so
multi-record changes are multiple plan steps.

| Field | Type / constraint | Meaning | Supported by |
|---|---|---|---|
| `domain` | string, required, ≤255 | Zone that owns the record. Writes are REFUSED for zones outside the plugin's configured `domains` option — it never blind-writes a zone it does not ingest. | netcup-dns |
| `hostname` | string, required | Record host **in the form the vendor read path returns** — identity field: update/delete echo it back verbatim; a "rename" is delete+add (two steps). | netcup-dns |
| `type` | string, required, ≤16 | Record type (A, AAAA, CNAME, MX, TXT, PTR, SRV…). Identity field, same echo rule. | netcup-dns |
| `destination` | string, required (add) / optional (update, delete), ≤2048 | Record value (rdata). On update: omit = leave unchanged (absent fields are NOT written). On delete: optional disambiguator when several records share (hostname, type). | netcup-dns |
| `oldDestination` | string, optional, ≤2048 | The record's CURRENT value — the update-side disambiguator when several records share (hostname, type) (the delete schema uses `destination` for that role). | netcup-dns |
| `priority` | number, optional, 0..65535 | MX/SRV priority. On update: omit = leave unchanged. | netcup-dns |
| `vendorRecordId` | string, optional, ≤64 | The opaque vendor record id UNM stores per ingested record — the preferred identity for update/delete when the caller holds it. Otherwise identity is (hostname, type[, destination]): ambiguous or missing targets are REFUSED with the candidate list, never guessed. | netcup-dns |

Semantics (all three intents):

- **Idempotent** — add of an identical existing record, or update with no
  changed field, is a verified no-op (`applied:false`, no write call).
- **Verified** — `verified:true` only when the records array carried by the
  vendor's write RESPONSE shows the target state (update: the returned record
  matches the written fields; delete: the record is gone). A mismatch reports
  `verified:false` with an explanatory note — never a silent success.
- **No per-record TTL** — netcup legacy records have none (the zone TTL
  applies); a provided `ttl` is REFUSED rather than silently dropped (the
  canonical superset keeps `ttl` for future vendors that support it).
- Permissions are plugin-declared: `dnszone:write` (add/update),
  `dnszone:dnszone.record.delete` (delete — `dangerous` risk level, browser
  confirm in the UI).

## `containers.image.set` — field contract

Points one or more containers at a different image reference — a tag bump
(`app:v1.4.2` → `app:v1.4.3`) or an entirely new image (`redis:7` → `valkey:8`).
The Containers page offers it as a row action and a bulk action; the webapp sends
one mapping per container/service (with its current reference as `from`), so the
plugin can match exactly what is running today.

| Field | Type / constraint | Meaning | Supported by |
|---|---|---|---|
| `mappings` | array of objects, required | One entry per container/service to change on THIS device (the step's single target). | docker, ix-truenas |
| `mappings[].name` | string, optional, 1..200 | Scopes the match to one member — the docker name / service key. Omit = every container using `from`. The webapp always sends it (one row per member). | docker, ix-truenas |
| `mappings[].from` | string, required, 2..512 | Current image reference of the target container(s) — the match key. A mapping that matches nothing is reported in `details.missing`, not an error by itself (the step fails only when NOTHING matched). | docker, ix-truenas |
| `mappings[].to` | string, required, 2..512 | New full image reference (tag bump or a different image entirely). | docker, ix-truenas |

Per-vendor mechanics: **docker** matches live containers by exact `Image` (+
optional name), pulls each distinct new ref once, then RECREATES every matched
container via the Engine API — create with the original's full Config/HostConfig
on a temp name, stop+remove the old one (frees static IPs; named volumes are
NEVER touched), re-attach all user-defined networks with their static IPs and
aliases, rename back to the original name, start when it was running. Recreations
run sequentially in compose `depends_on` order so dependencies come up first.
Caveat: this changes what is RUNNING — any compose file on disk is not updated.
**ix-truenas** matches against each app's structured config (`app.query` with
`retrieve_config`) and rewrites the matched services' `image` fields, then
redeploys via `app.update { custom_compose_config_string }` (the same round-trip
the compose editor uses). CATALOG apps have no editable compose — their matches
are reported in `details.skipped`, not failed.

Idempotency & verification: a container/service already at its target ref is
skipped (`details.skipped`); an all-skip run succeeds with `applied: false`.
Docker verifies by polling the live list until each recreated container reports
the new image (and running state when it was running) — otherwise the step lands
in `unverified`. TrueNAS verifies by re-reading every app's config and checking
each rewritten service carries its target.

## `llm.deployment.toggle` / `llm.test_connection` — field contract

Write intents for the LLM gateway fleet (LiteLLM proxy). They ride the same
canonical-intent machinery as the firewall-rule intents: one id everywhere,
flat superset schemas, and identity supplied by the read model (per-row
buttons on the LLM page) — never free-text id fields.

**`llm.deployment.toggle`** — enable/disable an existing LLM deployment.
LiteLLM mapping: `POST /model/block` (`enabled: false`) / `POST /model/unblock`
(`enabled: true`). Documented quirk: blocking removes the deployment from
router selection — it does **NOT** mark the backend unreachable and does
**not** engage fallback chains (blocked ≠ unreachable).

| Field | Type / constraint | Meaning | Supported by |
|---|---|---|---|
| `vendorRuleId` | string, required, 1..256 | Deployment identity from the read model (LiteLLM `model_info.id`). Read/write identity must agree: the value the read model emits is the value the toggle targets. 1..256 (not the firewall's 1..128) because LiteLLM deployment ids can be namespaced strings. | litellm |
| `enabled` | boolean, required | New enabled state — `false` = block, `true` = unblock. | litellm |

**`llm.test_connection`** — proxy-originated backend connectivity probe.
LiteLLM mapping: `POST /health/test_connection`.

| Field | Type / constraint | Meaning | Supported by |
|---|---|---|---|
| `model` | string, required, 1..256 | LiteLLM model/deployment name to probe from the proxy. | litellm |

## Reverse Proxy Hosts — `reverseproxy.host.*` field contract

Write intents for reverse-proxy host management — the cross-vendor abstraction
behind UNM's Reverse Proxy page (Nginx Proxy Manager first). They ride the same
canonical-intent machinery as the firewall-rule and llm intents: one id
everywhere, flat superset schemas, and identity supplied by the read model
(per-row buttons on the page) — never free-text id fields. All four actions are
single-device (`deviceCount: 1`): a proxy host lives on exactly one device and
`vendorHostId` is device-scoped.

| Intent id | SDK constant | Direction | Permission (nginxproxymanager) |
|---|---|---|---|
| `reverseproxy.host.add` | `INTENT_REVERSEPROXY_HOST_ADD` | write | `npm:write` |
| `reverseproxy.host.update` | `INTENT_REVERSEPROXY_HOST_UPDATE` | write | `npm:write` |
| `reverseproxy.host.toggle` | `INTENT_REVERSEPROXY_HOST_TOGGLE` | write | `npm:write` |
| `reverseproxy.host.delete` | `INTENT_REVERSEPROXY_HOST_DELETE` | **dangerous** | `npm:reverseproxy.host.delete` |

Permissions are plugin-prefixed per the house pattern; the dangerous delete
declares its own `${prefix}:${actionId}` grant and never shares the domain-level
`npm:write`.

**`vendorHostId` is TEXT** — the vendor's host id exactly as the read model
emits it (NPM's numeric host id, rendered as a string; ≤64 chars). The read
path emits it, the write paths consume it, and the plugin maps it onto its
native id inside `execute` — callers never parse or cast it. Same identity flow
as the firewall-rule `vendorRuleId`.

**`reverseproxy.host.add`** — create a proxy-host entry: one or more domains
answered by an upstream forward target (scheme + host + port).

| Field | Type / constraint | Meaning | Supported by |
|---|---|---|---|
| `domains` | string[], required, 1..255 chars each | Domains/FQDNs the proxy entry answers for (at least one). | nginxproxymanager |
| `forwardScheme` | string, required, `http` \| `https` | Upstream scheme. | nginxproxymanager |
| `forwardHost` | string, required, 1..255 | Upstream host name or address. | nginxproxymanager |
| `forwardPort` | number, required, 1..65535 | Upstream port. | nginxproxymanager |
| `enabled` | boolean, optional, default `true` | Optional at create. Vendors that cannot disable at create time compose create→disable (idempotent). | nginxproxymanager |

Vendor-specific extras (NPM's certificate, access list, forced-SSL, caching,
exploit-blocking, websocket, HTTP/2, HSTS, trust-forwarded-proto and
advanced-config fields) ride the SAME canonical action ids: the plugin declares
them in its own catalog `inputSchema` — canonical core fields plus
vendor-optional extras. The canonical superset never enumerates vendor fields.

**`reverseproxy.host.update`** — PARTIAL update: `vendorHostId` (string,
required, ≤64) plus any subset of the add fields. Absent fields are NOT written
(the absent-fields-not-written rule — no silent defaults).

**`reverseproxy.host.toggle`** — enable/disable an existing entry:
`vendorHostId` (string, required, ≤64) + `enabled` (boolean, required). Nothing
else.

**`reverseproxy.host.delete`** — remove an existing entry: `vendorHostId`
(string, required, ≤64) only.

## `l2.topology.read` — result contract

Empty input schema. Returns an `L2Topology`
(`packages/plugin-sdk/src/intents.ts`): `physicalPorts[]` (name, assignment,
optional trunk/pvid/vlans), `bridges[]`, `bundles[]`, optional
`l3Interfaces` map and `uplinks[]`. Uplinks are NEVER valid attach points —
plugins that know their WAN interface list it so `suggestL2AttachPoint` skips
it.

## Implementation matrix (as of 2026-09)

| Plugin | create | delete | l2.topology.read | preflight resolver | llm.deployment.toggle | llm.test_connection | reverseproxy.host.* | Notes |
|---|---|---|---|---|---|---|---|---|
| opnsense | ✅ `'N'` write | ✅ `'N'` write | ✅ `1` read | yes | — | — | — | staged REST (26.7+) or SSH fallback; DHCP via dnsmasq only |
| openwrt | ✅ `'N'` write | ✅ `'N'` write | ✅ `1` read | yes | — | — | — | UCI over SSH, one batch + commit + reload |
| lancom-lcos | ✅ `'N'` write | ✅ `'N'` **dangerous** | ✅ `1` read | yes | — | — | — | LCOS CLI tables; only plugin with `dhcpPool`+`ssid`; delete tears down 5 tables |
| mikrotik-routeros | ✅ `'N'` write | ✅ `'N'` write | ✅ `1` read | yes | — | — | — | RouterOS API; `vlanPorts` → `/interface/switch.vlan` (switch-chip SoCs) |
| mikrotik-swos | ✅ `'N'` write (**L2-only**) | ✅ `'N'` write | ✅ `1` read | yes | — | — | — | `vlanId` required; L3 inputs reported `l3Skipped`; delete accepts optional `vlanId` |
| generic-ssh | ✅ `'N'` write | ✅ `'N'` write | ✅ `1` read | yes | — | — | — | iproute2 over SSH + best-effort ifupdown hook persistence |
| ix-truenas | ✅ `'N'` write | ✅ `'N'` write | ✅ `1` read | yes | — | — | — | `interface.assign` upsert (full property set); no DHCP/SSID surface |
| litellm | — | — | — | no | ✅ | ✅ | — | LiteLLM proxy gateway; deployment block/unblock + `/health/test_connection` — see field contract above |
| nginxproxymanager | — | — | — | no | — | — | ✅ `1` write; delete **dangerous** | Nginx Proxy Manager — reverse-proxy host CRUD via the canonical ids — see field contract above |

All seven plugins register a preflight resolver for `network.create`
(`PREFLIGHT_RESOLVERS` in each plugin's `index.ts`).

## Preflight contract (the "smart" half of rollout)

Before planning, the webapp POSTs `/preflight` to every supporting plugin with
`{ intentActionId, inputs, device }` — the same body shape as a single-device
step dispatch, so resolvers may do READ-ONLY live probes. Resolvers MUST NOT
write anything; they return `PreflightResult`:

- `values[]` — suggested input fields keyed by the SAME names as the intent's
  input schema (`interface`, `cidr`, …), each with a confidence + human note.
  The webapp renders them generically and lets the user override any of them;
  overrides ride back in `PlanRequest.deviceInputs`.
- `ports[]` / `interfaces[]` — physical ports (with trunk status) and candidate
  attach interfaces, so the dialog can offer dropdowns/quick-selects.
- `capabilities` — e.g. `{ vlanPorts: false }` when the device has no per-port
  concept.
- `degraded` + `error` — the resolver could not inspect the device (offline, no
  creds); the device can still be planned with defaults.

Typical suggestions: the attach point via `suggestL2AttachPoint(topo)`
(bridge carrying L3 > bundle > direct port > any bridge > active bundle), an
idempotency hint when a network with that name already exists, and per-device
`cidr`/`cidrV6` hints from free-subnet computation.

## Idempotency & verification (binding)

- **Create** is idempotent by `name`: an existing matching network is left
  untouched (`applied: false`, `skipped` detail); a conflicting one is refused,
  never overwritten. Where the platform allows it, missing addresses are topped
  up on an existing interface (truenas).
- **Delete** is idempotent by `name`: absent = no-op success.
- Every write is verified by re-read before reporting success.

## API behavior for canonical intents (`api/src/routes/plans.ts`)

- Fan-out: one step per device, any count — the numeric-count check is skipped
  for canonical intent ids (a stale persisted number never blocks rollout).
- Credential requirement: fan-out steps require a bound secret or credential
  slot on every target device (checked at plan creation).
- Server-side safety net: in "block" mode a `network.create` whose name/subnet/
  VLAN collides with the live inventory is rejected before any plugin call.
- Single-device step endpoints (`addPlanStep`, bulk) accept only actions with
  `deviceCount === 1` — which is why the two network intents (declared `'N'`)
  are added as steps via plan creation fan-out, not via "Add step".

## Known deviations (intentional, documented here on purpose)

1. **opnsense `dhcpPool`** — honored in execute (dnsmasq backend only; Kea →
   `dhcpSkipped`) but NOT declared in its `inputSchema`, so plan-time validation
   and the rollout UI don't surface it. The API's validator ignores undeclared
   fields, so direct-API plans still work. Fix by declaring the field when the
   DHCP surface is promoted to a first-class intent capability.
2. **swos `vlanPorts` numbers** — accepts 1-based port numbers in addition to
   the canonical `string[]`; coerced at runtime (`normalizeVlanPortInput`).
3. **lcos `network.delete` riskLevel `'dangerous'`** — all other deletes are
   `'write'`. LCOS delete removes rows from five tables (incl. DHCP + IPv6);
   the webapp treats `'dangerous'` as "confirm dialog + never a quick action",
   which is the desired behavior for this one.
4. **swos `network.delete` optional `vlanId`** — precedence over name match;
   canonical delete is name-addressed, swos rows are id-addressed.

## Adding / changing an intent

1. Define or extend the canonical schema in `packages/plugin-sdk/src/intents.ts`
   (ids + superset schema + doc comment). The SDK file is the machine-readable
   contract; keep its comments and this page in sync.
2. Implement it per vendor under the SAME id with a compatible subset of fields,
   honoring the naming conventions above (family-explicit CIDRs, `name` as
   idempotency key, `'N'` for fan-out).
3. Register a preflight resolver so rollout can resolve attach points per device.
4. Update the implementation matrix in this file and the plugin's catalog tests.
