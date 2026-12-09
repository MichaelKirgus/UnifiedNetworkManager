# Firewall alias resolution — vendor-neutral design

Date: 2026-12-08 · Status: draft (awaiting approval) · Scope: small–medium

## Intent & why

Firewall rules on OPNsense (and RouterOS, OpenWrt) reference **aliases / address
lists** instead of literal addresses. Today UNM only partially resolves them:

- OPNsense: alias names are expanded to content text for **filter rules only**
  (`extra.resolvedSource/resolvedDest`), single level, inline in the plugin.
- RouterOS: address lists are expanded under a **different contract**
  (`extra.srcAddressLists/dstAddressLists`), filter + NAT.
- OpenWrt: no read-side expansion at all (uci `firewall.alias` sections are
  parsed into the tree but never used).

The API route then merges whatever it finds into one token stream and resolves
against the networks+hosts inventory (`api/src/utils/firewallEnrichment.ts`).
Tokens it cannot classify land in `unresolved` → amber "Unresolved alias" chip
in the Firewall page.

**Goal:** for every rule of every vendor, an operator (and the MCP/AI surface,
which auto-generates tools from the OpenAPI spec — `/firewall-rules` already
carries `sourceResolved`/`destResolved`) can see **which devices/networks are
behind each rule**.

**Constraint (user):** the mechanism must be a shared abstraction, not an
OPNsense-plugin-only fix — other appliances support aliases and will keep doing
so.

## Goals / non-goals

Goals:
- One vendor-neutral alias abstraction in `@unm/plugin-sdk`.
- All rule kinds resolved (filter + dnat/snat/one-to-one/npt), including
  references inside alias content (nested aliases).
- Hostname members (FQDNs in host aliases) matched against the hosts inventory.
- OPNsense fixed now; RouterOS migrated to the shared contract; OpenWrt wired
  up through the same abstraction.

Non-goals:
- No new tables, endpoints, UI, or OpenAPI changes (per-rule resolution only;
  no standalone "what's behind alias X?" inventory — user confirmed).
- No urltable/external-URL expansion (stays `unresolved`; optional future:
  read live pf tables via the existing SSH path — option C from discussion).
- No port-alias resolution in port fields (purpose is devices/networks).
- No pfctl/SSH ground-truth collection.

## Approaches considered

1. **Fix only the OPNsense plugin** — rejected: violates the abstraction
   constraint; the per-plugin expansion contracts would stay divergent.
2. **Shared SDK abstraction + unified extra contract + enrichment upgrades**
   — chosen: vendor plugins keep only the native fetch (they are the only ones
   that know their appliance's alias objects); all expansion mechanics and all
   address semantics live in shared code.
3. **First-class alias inventory (new table + endpoint)** — rejected: more
   machinery, and per-rule resolution is sufficient for the stated purpose.

## Design

### 1. SDK: `packages/plugin-sdk/src/firewallAliases.ts` (new)

```ts
export interface AliasDef {
  name: string;
  /** Member text as stored by the appliance: IPs, CIDRs, hostnames, iface refs… */
  members: string[];
  type?: 'hosts' | 'networks' | 'ports' | 'urltable' | 'unknown';
}

export interface AliasResolver {
  /** Resolve one reference (may itself be a comma list of alias names).
   *  Recursive with cycle guard + depth cap; unknown refs pass through.
   *  Returns comma-joined expanded text, or the original value unchanged. */
  resolveRef(ref: string): string;
}

export function createAliasResolver(defs: AliasDef[], opts?: { maxDepth?: number }): AliasResolver;
```

Mechanics (shared, vendor-free):
- Case-insensitive name lookup (OPNsense/RouterOS names are case-insensitive
  in practice; membership tokens keep their original case).
- Member text is tokenized on `[,;\n]` (OPNsense content is comma/newline
  separated; RouterOS entries are one-per-row).
- Nested references expand recursively; a name already on the current path or
  exceeding `maxDepth` (default 5) stops expansion and passes through.
- The resolver ignores `type` (informational; port aliases never appear in
  address fields of rules we resolve).

### 2. Unified rule-row contract (plugins → API)

Every plugin emits expanded address text for **every rule kind** under the
existing keys:

- `extra.resolvedSource` / `extra.resolvedDest` — expanded text for the
  rule's source/destination address fields (incl. NAT: dnat `target`,
  snat/o2o/npt source/dest).

RouterOS migration: `srcAddressLists/dstAddressLists` are replaced by the
unified keys. The API route **keeps reading the legacy keys** during the
transition (stored rows refresh every poll cycle; legacy readers are cheap and
keep rollback safe). Legacy keys are then dropped in a follow-up.

### 3. Vendor adapters (thin, plugin-local — native knowledge stays local)

- **OPNsense** (`plugins/opnsense/src/firewall.ts`): replace the inline
  `buildAliasMap`/`resolveAlias` with `createAliasResolver`; feed it from
  `searchAliases` rows (name, `content`||`address`, `type`); pass it into all
  five rule mappers; expand source/dest for filter + all NAT kinds, plus dnat
  `target`. Network-type alias content (interface-network refs) is normalized
  to bare interface-name tokens so the existing iface→subnet matching applies
  — **verify the exact content format on the appliance first** (read-only
  `firewall.aliases.read` or dev fixture).
- **RouterOS** (`plugins/mikrotik-routeros/src/monitoring.ts`): group
  `/ip/firewall/address-list` rows by `list` into `AliasDef[]`, use the SDK
  resolver for filter + NAT source/dest; drop the bespoke
  `expandAddressLists` output shape (unified keys instead).
- **OpenWrt** (`plugins/openwrt/src/client/backend.ts`): `parseFirewallUci`
  already parses the whole uci tree — map `firewall.alias` sections
  (name + list/set fields) to `AliasDef[]` and expand rule source/dest the
  same way.

### 4. API enrichment upgrades (`api/src/utils/firewallEnrichment.ts`, shared)

- **Hostname matching:** add `hostname(lower) → mac set` to the inventory
  index; in `enrichFirewallAddress`, tokens that are neither IP/CIDR nor a
  known interface name are matched against known hostnames (exact,
  case-insensitive). Matches yield the same host chips/count as IP matches.
- **Unresolved stays unresolved** for anything else (urltables, unknown
  names) — no behavior change, no new markers.
- No changes to the route's merge logic beyond the legacy-key transition.

### 5. Compatibility

- No DB schema change (`extra` is a passthrough JSON blob), no OpenAPI change
  (`sourceResolved`/`destResolved` already specced), no webapp change — the
  Firewall page and the MCP tool improve automatically.
- Rows not refreshed within 24h are swept; a RouterOS legacy-key gap during
  migration self-heals within one poll cycle.

## What's left to the builder

- Exact OPNsense network-alias content format (verify against a real
  appliance / extend the plugin-test-kit fixture, which currently has no
  alias data).
- Whether OpenWrt alias sections use `list` or `set` semantics per fw4
  version (both should map to members).
- Test-kit fixture updates (opnsenseAppliance fixture: add alias rows +
  nested example).

## Testing

- SDK: unit tests — nested expansion, cycle guard, depth cap, case
  insensitivity, comma-list refs, unknown pass-through.
- OPNsense: mapper tests — filter + all four NAT kinds with alias refs;
  nested alias; network-type normalization.
- RouterOS: regression — unified keys emitted for filter + NAT.
- API: enrichment tests — hostname token → host match; route merge with legacy
  + unified keys.
- Live check (read-only) after deploy: prod OPNsense rules show resolved
  subnets/hosts for alias-referencing rules, NAT included.

## Verification results (2026-12-08)

### Full regression (branch `feat/firewall-alias-resolution` @ 8b69ccf)

- `make build` — exit 0: plugin-sdk, snmp-client, lancom-shared, all 31
  plugins, mcp, api, webapp (file:-linked SDK copies refreshed first).
- `make test` — exit 0:
  - ip-math verify: **130 passed, 0 failed**.
  - plugin-test-kit `run-all.mjs`: **31/31 plugin suites PASS** — 422 checks
    passed, 0 failed, 84 skipped (per-plugin intentional skips; no
    SKIPPED-UNBUILT entries after `make build`).
  - api `npm test`: **67 suites, 847/847 tests passed**.
  - webapp `npm test`: **16 files, 100/100 tests passed**.

### OpenWrt fw4: no alias section type (adapter dropped)

Verified against openwrt/firewall4 master (`root/usr/share/ucode/fw4.uc`):
fw4's `known_types = [ "ipset", "zone", "rule", "forwarding", "redirect",
"nat" ]` — there is **no firewall-alias section type**, and fw4 parses none.
The OpenWrt adapter planned in section 3 was therefore **dropped**: the
plugin's `firewall.alias.add` action writes uci sections fw4 silently ignores,
i.e. it is **inert on fw4**. The "list vs set" question from "What's left to
the builder" is moot. The closest OpenWrt analogue is `config ipset` sections
referenced by rules — not in scope; see Follow-ups.

### Production evidence (read-only probe, 2026-12-08)

Summary of the read-only MCP probe of prod UNM run during planning (see the
plan's "Production evidence" section for per-finding details; no production
queries were made for this addendum):

- **652 rules** across 5 devices (all OPNsense: OPNSENSE01=461, GWBN01=57,
  GWST02=54, GWST03=51, GWST01=29; 531 filter / 105 dnat / 16 snat).
- **194 distinct non-literal tokens** across rule address fields; **403
  already resolved** before this work.
- **NAT refs were unresolved before this work** — `dst='lanip'`,
  `forwardTo='opt15ip'` rows carried no `resolved*` fields; Tasks 2–3 expand
  all rule kinds.
- **Built-in aliases are absent from `search_item`** — `bogons`/`bogonsv6`
  and `wanip`-style interface pseudo-refs never appear in the alias map →
  synthetic `${iface}ip` defs (Task 2); a real alias with the same name always
  wins.
- **Angle-bracketed internal refs** — `<__captiveportal_zone_0>` appears
  verbatim in rule fields → the resolver strips `<>` wrappers.
- **FQDN members unresolved** — e.g. `HG_GWST_WAN01` → a
  `*.management.*` hostname fell into `unresolved` → hostname matching against
  the hosts inventory (Task 4).

### RouterOS multi-row address-list overwrite bug (found + fixed, Task 3)

The old `buildAddressListMap` (`plugins/mikrotik-routeros/src/monitoring.ts`)
did `map.set(name, …)` **per row** — a list with multiple address-list rows
(the normal RouterOS shape: one row per entry) kept only the LAST row's
addresses. Fixed in Task 3 by the grouped `buildAddressListDefs`, which
concatenates every row's members into one `AliasDef`; a unit test pins the
grouping.

### Live `alias_util` verification (Task 2) — PENDING

Appliance not yet queried — user-assisted verification pending; results will
be added to the PR description when run. The two read-only OPNSENSE01 GETs
(`alias/search_item` built-in shapes; `alias_util/list` for `HG_GWST_WAN01` +
`NET_S2S_RALF_INTRANET`) require the user's appliance API access. They verify
real-appliance behavior (synthetic-def assumptions, pf-table deltas); the
implementation itself is gated by unit tests, not by this check.

### Follow-ups

1. **Repo-wide TypeScript/ts-jest inconsistency (latent).** Every package
   declares `typescript ^7.0.2`, but ts-jest 29.4.15 (latest) peer-requires
   `>=4.3 <7` — no ts-jest release supports TS 7. `plugins/mikrotik-routeros`
   was pinned to `~5.9.3` in Task 3; `plugins/openwrt`, `plugins/opnsense`,
   and `packages/plugin-sdk` still declare `^7.0.2` and currently work only
   because their `node_modules` carry a stale pre-bump 5.9.3 — a fresh
   `npm install` in any of them would break ts-jest. Reconcile the
   declarations repo-wide (or move to a TS7-capable test toolchain).
2. **OpenWrt alias support.** fw4 has no alias section type (above), so
   `firewall.alias.add` is inert there. If alias semantics are ever wanted on
   OpenWrt, the candidate route is `config ipset` sections referenced by
   rules — out of scope here. The inert `firewall.alias.add` action could
   alternatively be removed or gated with a clear error.
