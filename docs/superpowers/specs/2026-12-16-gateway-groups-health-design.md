# Gateway groups: membership, member health, rule↔group verdicts — design

Date: 2026-12-16
Status: approved section-by-section in conversation (§1 both metrics, §2 verdicts on
gateway + replyTo, §3 separate verdict columns). RA/PD provenance is the NEXT cycle
(deliberately split — see Scope).

## Intent and why

Live OPNsense problem: "all rules with IPv6 gateway groups are not used at all" —
the rules show no states, and nothing in UNM reveals which gateway/gateway group a
rule references or whether that group's members are alive. The prerequisite fields
(`gateway`/`replyTo` on firewall rules) shipped read-only on 2026-12-16. This design
adds the other half: group inventory with live member health, and a per-rule verdict
that answers "can this rule actually route right now, and why/why not".

## Scope

**This cycle:** gateway group inventory (membership, tiers, trigger) + per-member
health + rule↔group verdicts (both `gateway` and `replyTo` fields).

**Next cycle (separate design):** RA/PD provenance — where client IPv6 addresses come
from (radvd config, Kea DHCPv6, WAN PD-client config + runtime delegated prefix,
NDP/leases cross-reference). Needs its own recon round.

## Upstream facts (verified 2026-12-16 against OPNsense core master)

- **`/api/routing/groupsettings/search`** (`Routing/Api/GroupSettingsController.php`
  → `searchAction`, model `Routing/GatewayGroups.xml`, mount `/gateways/gateway_group`):
  returns `rows[]` = groups (`name`, `uuid`, `trigger`, `poolopts`, `descr`, member
  `item*` fields) **plus** `rows[].gateways[tierIdx][]` = member status objects joined
  live by the controller with `interface gateways status`:
  `{name, address, status, loss, delay, stddev, monitor, status_translated, label}`.
  - `label`: appliance's own rollup — `danger` (status contains "down"), `warning`
    (contains "loss"/"delay"), `success` (contains "none"), else `default`.
  - Members whose gateway is not in the status payload come back as
    `{name, label: 'danger', status_translated: 'Disabled or inactive'}` — the
    appliance itself flags dead references.
  - `tiers`: groups are tiered (failover tiers); the controller exposes the tier
    structure via `$config[name]['tiers']` and fills `rows[].gateways[tier][]`.
  - `trigger` options: `down` / `downloss` / `downlatency` / `downlosslatency`;
    `poolopts`: default / round-robin / round-robin sticky-address.
  - URL module slug derived from the controller filename (`groupsettings`, same
    convention as `settings`/`filter`/`alias`) — **pin against the live appliance
    before trusting** (wire-format rule).
- **Gateway status** (`getGatewayStatus`, already in the plugin; shape verified live:
  `{items: [{name, address, status, loss, delay, stddev, monitor, status_translated}]}`)
  — used today only to enrich route rows.
- **Gateway config** (`searchGateways`, already collected every inventory cycle into
  `snap.gateways`) — used today only internally to derive default-route rows; never
  stored.
- Model fields: `Radvd`/`KeaDhcpv6`/`NetworkInterface.xml` (PD fields) exist upstream —
  noted for the next cycle, not used here.

## §1 Data model & collection (approved)

Two new inventory metrics, collected in the existing inventory cycle:

### `gatewayGroups` — one row per group

- Typed: `name`, `trigger`, `poolopts`, `descr`
- `extra` JSON: `tiers` — array per tier of member objects
  `{name, tier, status, loss, delay, statusTranslated, label}` (normalized; the
  appliance's pre-joined status objects). Members are nested/variable → `extra`,
  same reasoning as firewall-rule alias data.
- Source: `/api/routing/groupsettings/search` — one call, no extra round-trips.
- Table `gateway_groups` (+ read endpoint `GET /gateway-groups`), stale-row sweep on
  ingest like `firewallRules` (deleted groups must disappear).

### `gateways` — one row per configured gateway

- Typed: `name`, `interface`, `gateway` (address), `ipProtocol` (`v4`/`v6`; infer
  from the address literal when the field is absent)
- `extra`: `status`/`loss`/`delay`/`statusTranslated` from the gateway-status
  endpoint (shape already live-verified; the collector calls it once per inventory
  cycle — the route enrichment's call lives in a different flow, so no result
  threading; one lightweight extra call per cycle is the trade).
- Source: `searchGateways` (already collected) + existing status result.
- Table `gateways` (+ read endpoint `GET /gateways`), stale-row sweep on ingest.
- Purpose: verdict fuel — distinguishes "rule references a plain gateway" from
  "rule references a name that exists nowhere" (dangling reference). Approved as a
  metric + endpoint in v1; **no dedicated table view** (follow-up if wanted).

## §2 Verdict model (approved; verdicts on BOTH fields)

New nullable fields on firewall-rules rows, computed in `api/src/utils/firewallEnrichment.ts`
at read time (same place as `sourceResolved`/`destResolved`), **device-scoped** (a
rule's reference resolves against its own device's groups/gateways — unlike address
resolution, which is cross-device):

```ts
gatewayVerdict?: GatewayVerdict | null;    // for the rule's `gateway` field
replyToVerdict?: GatewayVerdict | null;    // for the rule's `replyTo` field
```

```ts
interface GatewayVerdict {
  state: 'ok' | 'degraded' | 'unavailable' | 'empty' | 'unresolved';
  kind: 'group' | 'gateway';        // what the reference resolved to
  note: string;                     // e.g. "1/2 members online; gw2: Disabled or inactive"
  members: Array<{ name: string; tier: number; status: string; loss: number | null;
                   delay: number | null; statusTranslated: string; label: string }>; // capped
}
```

Verdict logic (member health via the same normalization the route enrichment uses:
`status_translated`/`status` → online/offline/unknown):

| Reference resolves to | Condition | State |
|---|---|---|
| group | ≥1 online member, all healthy | `ok` |
| group | ≥1 online, ≥1 unhealthy (offline/disabled) | `degraded` |
| group | 0 online members | `unavailable` |
| group | 0 members | `empty` |
| plain gateway | gateway online | `ok` |
| plain gateway | gateway offline/unknown | `unavailable` |
| neither (dangling) | — | `unresolved`, `kind` per best guess, empty members |

- Rule field empty (`''`) → verdict `null` (column renders '—').
- Generic join: one function `(name, groups, gateways) => verdict` applied to both
  the `gateway` and `replyTo` fields. (OPNsense populates `replyto` from
  `interface gateways list` — plain gateways expected — but the join handles group
  names there too if present.)

## §3 Webapp surface (approved: separate verdict columns)

- **Firewall page:** two new columns — **Gateway health** and **Reply-to health** —
  each rendering the verdict state as a colored badge (ok=green, degraded=amber,
  unavailable/empty=red, unresolved=red/outline, null='—'), with the `note` + member
  breakdown in a native tooltip (`title`). The existing Gateway / Reply-to name
  columns stay as they are. Sorting/filtering by state is a deliberate v1 omission
  (the flat `state` string inside the row supports a column sortAccessor later).
- **Routes page:** new **Gateway Groups** section below the routes table — name,
  trigger, poolopts, members with per-member health badges (tier order), device,
  collectedAt.
- Webapp types: `FirewallRuleRow` gains `gatewayVerdict?`/`replyToVerdict?`; new
  `GatewayGroupRow` / `GatewayRow` client types for the new endpoints.

## Cross-vendor notes

- Canonical row shapes documented in `docs/PLUGIN-DEVELOPMENT.md` as optional
  metrics (`gatewayGroups`, `gateways`). Other vendors may emit later; a RouterOS
  `routing-mark` reference could feed the same verdict from a gateways-style metric
  (follow-up, not this cycle).

## Tests & verification

- Plugin: parser tests for the `groupsettings/search` shape (rows + tiers +
  'Disabled or inactive' members, recorded from the controller source) and the
  gateway-status join; **wire pinned against the live appliance + a recording mock
  before trust** (skill pitfall: green fixtures ≠ wire format). Endpoint slug +
  response shape pinned first.
- API: unit tests for the verdict join as a pure function (all five states × group/
  gateway kind, device-scoping, both fields, null-when-empty, cap behavior).
- Webapp: badge render tests (both columns, null case).
- Gates: plugin `npm test` + build, api build + tests, webapp vitest + build,
  `make test` baseline.

## Rollout

- New tables apply via the API's boot schema-sync (no manual drizzle push needed —
  unm-dev-stack skill).
- Dev-stack verification after deploy (columns/tables present, a rule with a
  group reference shows its verdict, groups section renders); prod at deploy time.
- No commits without explicit user authorization; commit and push separate.

## Follow-ups (not this cycle)

- RA/PD provenance design (next cycle).
- Verdict sorting/filtering on the Firewall page.
- Gateways table view (endpoint exists in v1; view deferred).
- RouterOS `routing-mark` → verdict mapping.
- `replyto` populate-list semantics confirmation (plain gateways vs groups) —
  informational; the join already tolerates both.