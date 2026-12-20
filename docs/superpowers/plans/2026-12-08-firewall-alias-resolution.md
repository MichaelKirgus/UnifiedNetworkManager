# Firewall Alias Resolution — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every firewall rule row — across vendors — carries fully resolved device/network references behind alias/address-list refs, in the unified `extra.resolvedSource`/`extra.resolvedDest` (plus in-place expansion of DNAT `forwardTo` / SNAT `snatAddress`), so the Firewall page and the MCP/AI surface (`get_firewall-rules`) can answer "what sits behind this rule" without further work.

**Architecture:** A vendor-neutral resolver lives in `@unm/plugin-sdk` (`firewallAliases.ts`: `AliasDef` + `createAliasResolver`). Each vendor plugin builds `AliasDef[]` from its own API and passes the resolver to its rule mappers. The API read-time enrichment keeps its shape and gains one upgrade: hostname/FQDN tokens now match the hosts inventory. No schema, OpenAPI, webapp, route, or MCP changes — the existing `sourceResolved`/`destResolved` contract already carries the data.

**Tech Stack:** TypeScript (ts-jest where tests are added), Jest, existing UNM plugin architecture (`@unm/plugin-sdk`, plugin-test-kit mocks).

**Spec:** `docs/superpowers/specs/2026-12-08-firewall-alias-resolution-design.md` (approved 2026-12-08; this plan adds a verification-results addendum in Task 5).

## Scope notes (changes vs. the approved spec — flagged for review)

1. **OpenWrt adapter is DROPPED.** Verified against openwrt/firewall4 master (`root/usr/share/ucode/fw4.uc:836`): `let known_types = [ "ipset", "zone", "rule", "forwarding", "redirect", "nat" ];` — fw4 has **no firewall-alias section type** and parses none. The plugin's `firewall.alias.add` action (`plugins/openwrt/src/actions/firewall.ts:357`, commit `608e6bd`) writes uci sections fw4 silently ignores — inert on fw4. The spec's "list vs set" question is moot. (The closest OpenWrt analogue is `config ipset` sections referenced by rules — **not** in scope; candidate follow-up.)
2. **RouterOS legacy keys:** the plugin stops *emitting* `extra.srcAddressLists`/`dstAddressLists` in favour of unified keys; the API route keeps *reading* them (stored rows self-heal within one 15-min poll cycle — `INVENTORY_INTERVAL_MS`, `packages/plugin-sdk/src/metrics.ts:9`).
3. **Found-and-fixed bug (RouterOS):** `buildAddressListMap` (`plugins/mikrotik-routeros/src/monitoring.ts:416`) does `map.set(name, …)` per row — a list with multiple address-list rows (the normal RouterOS shape: one row per entry) keeps only the LAST row's addresses. The new grouped `buildAddressListDefs` concatenates members; a test pins the fix.

## Production evidence (2026-12-08, read-only MCP probe of prod UNM)

652 rules across 5 devices (all OPNsense: OPNSENSE01=461, GWBN01=57, GWST02=54, GWST03=51, GWST01=29; 531 filter / 105 dnat / 16 snat). Key findings baked into this plan:

- **NAT rules have zero resolution today:** `dst='lanip'`, `forwardTo='opt15ip'` rows carry no `resolved*` fields (only filter rules resolve).
- **Built-in/internal aliases are NOT in `search_item`:** GWBN01 filter rules referencing `bogons`/`bogonsv6` have NO `resolvedSource` — the alias map never contained them. Interface-address pseudo-refs (`wanip`, `lanip`, `opt97ip`, `opt32ip`, `opt15ip`) appear as raw stored tokens → synthetic defs needed (Task 2).
- **Angle-bracketed internal refs exist:** `<__captiveportal_zone_0>` appears verbatim in rule fields → resolver strips `<>` wrappers.
- **FQDN alias members fall into `unresolved`:** e.g. `HG_GWST_WAN01` → `01-static-bonding-gwdemo.management.example.internal` (hostname matching, Task 4).
- **Alias content is newline-separated** (OPNsense core `Alias.php`: `explode("\n", content)`; docs confirm host/range/FQDN networks/CIDR entries, `!` exclusions, first-class nesting incl. network groups). Comma-lists of aliases in rule fields already occur (`NET_S2S_ALEX_INTRANET,NET_S2S_ALEX_IOT,…`).
- **Payload safety:** largest resolved field in prod today is 290 chars, but huge aliases (bogons-scale) are possible → resolver caps output at 500 tokens.

## Global Constraints

- **No schema / OpenAPI / webapp / route / MCP changes.** The `/firewall-rules` response and `sourceResolved`/`destResolved` contract stay as-is (MCP tools are generated from the OpenAPI spec — `mcp/src/specTools.ts`).
- **No alias inventory table; per-rule resolution only** (approved scope).
- **Resolver ignores `AliasDef.type`** (port aliases never land in address fields; urltable content passes through as unresolved tokens).
- **Hostname matching is exact + case-insensitive.** FQDN suffix/domain matching is explicitly NOT in scope (future).
- **Git:** stage files explicitly by path — never `git add -A`. **Commits only on explicit user authorization** (standing rule): each task's commit step needs a go-ahead (or a pre-authorized batch at plan approval). Never push without an explicit push instruction.
- **Tests first (TDD):** write the failing test, run it, then implement.
- **Best-effort everywhere:** alias/interfaces fetch failures must not sink a snapshot (mirror existing `try/catch` + `Promise.allSettled` style in `plugins/opnsense/src/firewall.ts` and `plugins/mikrotik-routeros/src/monitoring.ts`).
- Run tests from the package dir: `cd <pkg> && npm test`. Full regression: `make test` at repo root (ip-math verify + plugin-test-kit suite + api + webapp).

## Review Focus — the five input classes most likely to bite (each gets a pinning test)

1. **Built-in/internal aliases missing from `search_item`** (prod-verified: `bogons` unresolvable; `wanip`/`lanip`/`optNNip` raw tokens) → synthetic `${iface}ip` defs in Task 2; a REAL alias with the same name always wins (no synthetic overwrite).
2. **Angle-bracket wrappers** `<__captiveportal_zone_0>` (prod-verified) → resolver strips `<>` per token; an unknown wrapped ref returns the ORIGINAL text unchanged (no noise written to `extra`).
3. **Huge aliases** (bogons-scale, thousands of members) → resolver truncates expansion to `maxTokens` (default 500); payload stays bounded.
4. **Alias cycles & deep nesting** (OPNsense nesting is first-class; groups can reference each other) → ancestor-path cycle guard + `maxDepth` (default 5); a fully capped chain or pure cycle passes through unchanged; no infinite recursion.
5. **RouterOS multi-row address lists** (existing overwrite bug) → grouped defs concatenate all rows' members.

## File Structure

| Action | Path | Purpose |
|---|---|---|
| Create | `packages/plugin-sdk/src/firewallAliases.ts` | `AliasDef`, `AliasResolver`, `createAliasResolver` |
| Create | `packages/plugin-sdk/src/firewallAliases.test.ts` | Resolver unit tests |
| Modify | `packages/plugin-sdk/src/index.ts` | Export the new module |
| Modify | `plugins/opnsense/src/firewall.ts` | Resolver wiring, all five mappers, synthetic defs |
| Create | `plugins/opnsense/src/firewall.test.ts` | Mapper + def-builder tests |
| Modify | `packages/plugin-test-kit/src/fixtures/opnsenseAppliance.cjs` | Mock alias + filter-rule endpoints |
| Modify | `plugins/mikrotik-routeros/src/monitoring.ts` | Grouped defs, resolver, unified keys |
| Create | `plugins/mikrotik-routeros/src/monitoring.test.ts` | RouterOS unit tests |
| Create | `plugins/mikrotik-routeros/jest.config.js` | Copy of openwrt's config |
| Modify | `plugins/mikrotik-routeros/package.json` | `test` script + jest devDeps |
| Modify | `api/src/utils/firewallEnrichment.ts` | `hostnameToMac` index + matching |
| Create | `api/src/utils/firewallEnrichment.test.ts` | Enrichment unit tests |
| Modify | `docs/superpowers/specs/2026-12-08-firewall-alias-resolution-design.md` | Verification-results addendum |

**Unchanged on purpose:** `api/src/routes/networks.ts` (already merges `extra.resolvedSource/resolvedDest` + legacy RouterOS keys), `openapi/unified-network-manager.openapi.yaml`, `webapp/`, `mcp/`.

---

### Task 1: SDK alias resolver

**Files:**
- Create: `packages/plugin-sdk/src/firewallAliases.ts`
- Create: `packages/plugin-sdk/src/firewallAliases.test.ts`
- Modify: `packages/plugin-sdk/src/index.ts` (add `export * from './firewallAliases';` next to the other module exports)

**Interfaces (produced; consumed by Tasks 2–3):**

```ts
export interface AliasDef {
  /** Alias/list name as it appears in rule references (lookup is case-insensitive). */
  name: string;
  /** Raw member text — may contain newlines/commas and nested alias names. */
  members: string[];
  /** Vendor-reported type; the resolver IGNORES it (documentation only). */
  type?: 'hosts' | 'networks' | 'ports' | 'urltable' | 'unknown';
}

export interface AliasResolver {
  /** Expands one rule-field value (single ref or comma/semicolon/newline list).
   *  Unknown refs pass through unchanged; cycles and runaway nesting are capped. */
  resolveRef(ref: string): string;
}

export const DEFAULT_MAX_DEPTH = 5;
export const DEFAULT_MAX_TOKENS = 500;
export function createAliasResolver(defs: AliasDef[], opts?: { maxDepth?: number; maxTokens?: number }): AliasResolver;
```

**Semantics (pinned by tests — implement exactly):**

- Index: lowercased trimmed name → def; on duplicate names the FIRST def wins.
- Tokenize a value/ref: split on `/[,;\n]+/`, strip leading/trailing `<`/`>` wrappers per token, trim, drop empties, dedupe preserving first-seen order.
- Expansion per token: if the lowercased token is a known alias AND `depth < maxDepth` AND the token is not on the current ancestor path → recurse into `tokenize(def.members.join('\n'))` at `depth + 1`; a token on the ancestor path (cycle) is emitted as-is and counts as expanded; an alias whose expansion yields zero tokens (empty content) falls back to the literal token.
- If NO token expanded → return the original `ref` string **unchanged** (original case/wrapping preserved — callers compare `resolveRef(v) !== v` to decide whether to set `extra`).
- Output: expanded tokens joined with `', '`, truncated to `maxTokens` (default 500, slice from the start).
- Reference implementation (use as the starting point):

```ts
function tokenize(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[,;\n]+/)) {
    const t = raw.replace(/^<+/, '').replace(>+$/, '').trim();
    if (t) out.push(t);
  }
  return out;
}

export function createAliasResolver(defs: AliasDef[], opts?: { maxDepth?: number; maxTokens?: number }): AliasResolver {
  const maxDepth = opts?.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxTokens = opts?.maxTokens ?? DEFAULT_MAX_TOKENS;
  const index = new Map<string, AliasDef>();
  for (const d of defs) {
    const key = d.name.trim().toLowerCase();
    if (key && !index.has(key)) index.set(key, d);
  }

  function expand(tokens: string[], depth: number, path: Set<string>): string[] | null {
    const out: string[] = [];
    const seen = new Set<string>();
    let any = false;
    const push = (t: string): void => {
      const k = t.toLowerCase();
      if (!seen.has(k)) { seen.add(k); out.push(t); }
    };
    for (const token of tokens) {
      const key = token.toLowerCase();
      const def = index.get(key);
      if (def && depth < maxDepth) {
        if (path.has(key)) { push(token); any = true; continue; } // cycle → emit the name
        const child = expand(tokenize(def.members.join('\n')), depth + 1, new Set([...path, key]));
        if (child) { any = true; child.forEach(push); continue; }
        // empty/unresolvable content → fall through as literal below
      }
      push(token);
    }
    return any ? out : null;
  }

  return {
    resolveRef(ref: string): string {
      if (!ref || !ref.trim()) return ref;
      const expanded = expand(tokenize(ref), 0, new Set());
      if (!expanded) return ref;
      const capped = expanded.length > maxTokens ? expanded.slice(0, maxTokens) : expanded;
      return capped.join(', ');
    },
  };
}
```

**Steps:**

- [ ] Write `firewallAliases.test.ts` with these cases (prod-derived where noted):
  1. Simple expansion: `A` members `['10.0.0.1\n10.0.0.2']` → `resolveRef('A')` = `'10.0.0.1, 10.0.0.2'`.
  2. Nested (prod shape: group → member alias + literal): `servers` members `['critical_servers', '10.0.0.9']`, `critical_servers` members `['10.0.0.1', '10.0.0.2']` → `resolveRef('servers')` = `'10.0.0.1, 10.0.0.2, 10.0.0.9'`.
  3. Comma-list ref: `resolveRef('A,B')` expands both, dedupes shared members.
  4. Case-insensitive: def `MyAlias`, ref `myalias` expands.
  5. Unknown passes through: `resolveRef('bogons')` = `'bogons'` (Review Focus #1 context).
  6. Angle brackets: def `__cp_zone` + ref `<__cp_zone>` expands; unknown `<__x>` returns `'<__x>'` unchanged (Review Focus #2).
  7. Cycle guard: `A`↔`B` mutual and `A`→`A` self — both terminate, no hang (Review Focus #4).
  8. Depth cap: 7-alias chain with default `maxDepth` → ref passes through unchanged; a capped chain PLUS a short alias → short alias still expands (per-token partial resolution).
  9. Empty-content alias: `E` members `[]` → `resolveRef('E')` = `'E'`.
  10. Token cap (Review Focus #3): def with 600 literal members → output has exactly 500 tokens; custom `maxTokens` honoured.
  11. Members containing commas/newlines are tokenized: members `['10.0.0.0/24,10.0.1.0/24']` → two output tokens.
  12. Duplicate def names: first wins.
- [ ] Run `cd packages/plugin-sdk && npm test` — confirm the new tests FAIL (module missing).
- [ ] Implement `firewallAliases.ts` (reference implementation above; adapt naming/comments to repo style).
- [ ] Add the export to `packages/plugin-sdk/src/index.ts`.
- [ ] Run `cd packages/plugin-sdk && npm test` — all green.
- [ ] Commit (needs user authorization): stage `packages/plugin-sdk/src/firewallAliases.ts packages/plugin-sdk/src/firewallAliases.test.ts packages/plugin-sdk/src/index.ts` explicitly.

---

### Task 2: OPNsense adapter — resolver across all five rule kinds + synthetic interface-address defs

Depends on: Task 1.

**Files:**
- Modify: `plugins/opnsense/src/firewall.ts`
- Create: `plugins/opnsense/src/firewall.test.ts`
- Modify: `packages/plugin-test-kit/src/fixtures/opnsenseAppliance.cjs`

**Current state (read first):** `buildAliasMap` (line ~177, paginated `searchAliases`, lowercased name → raw content), `resolveAlias` (~195, comma-split refs, `', '` join, `undefined` when unchanged), `mapFilterRule` (~204, the ONLY mapper using aliases), `mapDnatRule` (~245, `target` → `extra.forwardTo`), `mapSourceNatRule` (~276, `target` → `extra.snatAddress`, `'*'`→`'auto'`), `mapOneToOneRule` (~301) / `mapNptRule` (~325) (`external`/`internal` → sourceIp/destIp), `collectFirewallRules` (~355, five `Promise.allSettled` sets + `pushSet`).

**Changes to `firewall.ts`:**

1. Replace `buildAliasMap`/`resolveAlias` with:

```ts
/** Pure: alias rows + interface names → AliasDef[] (incl. synthetic `<iface>ip` defs).
 *  Exported for tests. */
export function buildAliasDefsFromRows(aliasRows: Record<string, unknown>[], interfaceNames: string[]): AliasDef[]
```

   - Per row: `name = str(row, 'name')` (skip if empty); register lowercased name in a `names` set; `content = str(row, 'content') || str(row, 'address')`; skip def creation when content is empty/whitespace (resolver passes such refs through — prod-verified shape for built-ins); `members = content.split('\n').map(m => m.trim()).filter(Boolean)`; `type` mapping: `host`→`'hosts'`, `network`/`networkgroup`→`'networks'`, `port`→`'ports'`, `urltable`/`url`/`urltable_json`→`'urltable'`, anything else (incl. `internal`)→`'unknown'`.
   - Synthetic defs (Review Focus #1, prod-verified): for each non-empty interface name `N`, if no known alias is named `${N}ip` (case-insensitive), push `{ name: `${N}ip`, members: [N], type: 'networks' }`. Rationale comment: OPNsense rules/port-forwards reference interface addresses as `<iface>ip` (`wanip`, `opt15ip`, …); these are NOT returned by `search_item` (prod: `bogons`/`wanip` never resolve), and enrichment already resolves bare interface tokens to subnet + appliance-self hosts.
   - `buildAliasDefs(client)`: best-effort `fetchAllRows((q) => searchAliases(client, q))` + interface names from `getInterfacesInfo(client)` (`plugins/opnsense/src/client/interfaces.ts:14`, `GET /api/interfaces/overview/interfaces_info?details=true`) — mirror the `ifEntries` parsing already done in `plugins/opnsense/src/index.ts` (~line 604 ff.: `pickString(r, ['if_descr','interface','intf','if'])`); on any failure fall back to `[]`/`[]` (never throw). Return `buildAliasDefsFromRows(aliasRows, interfaceNames)`.

2. Mappers take `resolver: AliasResolver` (from `@unm/plugin-sdk`) instead of the alias map; **export all five** (`mapFilterRule`, `mapDnatRule`, `mapSourceNatRule`, `mapOneToOneRule`, `mapNptRule`) for tests. Resolution helper used by each:

```ts
const setResolved = (extra: Record<string, unknown>, key: 'resolvedSource' | 'resolvedDest', value: string, resolver: AliasResolver): void => {
  if (!value) return;
  const resolved = resolver.resolveRef(value);
  if (resolved !== value) extra[key] = resolved; // only when it actually changed (matches old semantics)
};
```

   - `mapFilterRule(row, position, resolver, stats?)`: `setResolved(extra, 'resolvedSource', sourceIp, resolver)` / `'resolvedDest'` with `destIp`. Everything else unchanged.
   - `mapDnatRule(row, position, resolver)`: `setResolved` for source/dest as above; `target` → `extra.forwardTo` stays present but holds the expanded text when different: `const rt = resolver.resolveRef(target); extra['forwardTo'] = rt !== target ? rt : target;` (prod case: `forwardTo='opt15ip'` → `'opt15'`).
   - `mapSourceNatRule(row, position, resolver)`: `setResolved` for source/dest; `snatAddress`: `'*'` → `'auto'` unchanged, otherwise expand in place (`target='wanip'` → `'wan'`).
   - `mapOneToOneRule` / `mapNptRule`: `setResolved` for `external`/`internal` → source/dest.

3. `collectFirewallRules`: `const resolver = createAliasResolver(await buildAliasDefs(client));` and pass it to all five `pushSet` calls (filter keeps `stats`).

**Fixture (`packages/plugin-test-kit/src/fixtures/opnsenseAppliance.cjs`)** — mirror the existing route/response style (see the `/api/diagnostics/firewall/*` routes ~lines 243–270; match pagination envelope `fetchAllRows` expects):

- [ ] Add `GET /api/firewall/alias/search_item` returning rows: `{ name: 'critical_servers', type: 'host', content: '10.0.0.1\n10.0.0.2' }`, `{ name: 'servers', type: 'networkgroup', content: 'critical_servers\n10.0.0.9' }` (nested prod shape).
- [ ] Add `GET /api/firewall/filter/search_item` returning one filter rule row referencing `servers` (uuid, `source_net: 'servers'`, `action: 'pass'`, `interface: 'lan'`, protocol/enabled fields as the fixture's other rows do).

**Steps:**

- [ ] Write `plugins/opnsense/src/firewall.test.ts` (TDD — write first, watch it fail):
  1. `buildAliasDefsFromRows`: newline content split; type mapping (host/networkgroup/port/urltable/internal→unknown); empty-content rows skipped; synthetic `lanip`/`wanip`/`opt15ip` defs added for `interfaceNames=['lan','wan','opt15']`; **no synthetic when a real alias `wanip` exists** (Review Focus #1 — real wins, resolver then returns the real content).
  2. `mapFilterRule`: `source_net='servers'` (nested) → `extra.resolvedSource = '10.0.0.1, 10.0.0.2, 10.0.0.9'`; comma-list ref `'HG_A,HG_B'` both expand; `source_net='<__cp_zone>'` with def → expands; without def → NO `resolvedSource` key; unknown `'bogons'` → no key.
  3. `mapDnatRule`: `destination.address='lanip'` + synthetic defs → `extra.resolvedDest = 'lan'`; `target='opt15ip'` → `extra.forwardTo = 'opt15'`; plain-IP targets unchanged.
  4. `mapSourceNatRule`: `target='wanip'` → `snatAddress='wan'`; `target='*'` → `'auto'`; alias target expands.
  5. `mapOneToOneRule`/`mapNptRule`: alias `external`/`internal` → `resolvedSource`/`resolvedDest`; literals → no keys.
- [ ] Run `cd plugins/opnsense && npm test` — new tests fail.
- [ ] Implement the `firewall.ts` changes above (imports: `createAliasResolver`, `AliasDef`, `AliasResolver` from `@unm/plugin-sdk`; `getInterfacesInfo` from `./client/interfaces`).
- [ ] Run `cd plugins/opnsense && npm test` — green.
- [ ] Run `node packages/plugin-test-kit/bin/run-all.mjs --only opnsense` from repo root — suite passes with the new fixture endpoints (T4 monitoring happy-path exercises the new collection path).
- [ ] **Live read-only verification (user-assisted; record results in the PR description):** ask the user to run (or provide access for) two read-only OPNsense GETs against OPNSENSE01:
  1. `GET /api/firewall/alias/search_item` (all pages) — check whether `wanip`/`lanip`/`opt97ip`/`bogons`/`sshlockout`/`virusprot`/`__captiveportal_zone_0` appear, and with what `content`. (If internal aliases ARE present with content, synthetic defs auto-skip for them — real alias wins.)
  2. `GET /api/firewall/alias_util/list/<name>` for `HG_GWST_WAN01` and `NET_S2S_ALEX_INTRANET` (exact path per `controllers/OPNsense/Firewall/Api/AliasUtilController.php` in opnsense/core — UNVERIFIED, confirm before calling) — compare loaded pf-table contents with the static expansion; note deltas (e.g. appliance-resolved FQDN members). `alias_util` is a VERIFICATION tool only — not wired into the pipeline.
- [ ] Commit (needs user authorization): stage `plugins/opnsense/src/firewall.ts plugins/opnsense/src/firewall.test.ts packages/plugin-test-kit/src/fixtures/opnsenseAppliance.cjs` explicitly.

---

### Task 3: RouterOS adapter — grouped defs, resolver, unified keys (+ jest infra)

Depends on: Task 1. Independent of Task 2.

**Files:**
- Modify: `plugins/mikrotik-routeros/src/monitoring.ts`
- Create: `plugins/mikrotik-routeros/src/monitoring.test.ts`
- Create: `plugins/mikrotik-routeros/jest.config.js`
- Modify: `plugins/mikrotik-routeros/package.json`

**Current state (read first):** `expandAddressLists` (~303), `parseFilterRule(row, position, addrLists?)` (~315) emitting `extra.srcAddressLists`/`dstAddressLists` as `Record<string, string[]>`, `parseNatRule` (~355) likewise, `buildAddressListMap` (~416, **per-row `map.set` overwrite — multi-row lists lose all but the last row's addresses**), `collectSnapshot` (~443; `/ip/firewall/address-list` fetched at ~465 in the 15-endpoint batch).

**Changes:**

1. **Jest infra** (plugin currently has NO test script/deps): add devDeps `jest ^30.5.2`, `ts-jest ^29.4.15`, `@types/jest ^30.0.0` (match `plugins/openwrt/package.json` versions); copy `plugins/openwrt/jest.config.js` verbatim (ts-jest preset, node env, `roots: ['<rootDir>/src']`, `testMatch: ['**/*.test.ts']`); add `"test": "jest"` to scripts; `npm install` in the plugin dir.
2. Replace `buildAddressListMap` with an exported `buildAddressListDefs(raw: unknown): AliasDef[]`:
   - Group rows by lowercased `list` name (first-seen order); skip rows without `list`/`address`.
   - `members` = concatenation of every row's `address.split(',')` (trimmed, empties dropped) — **fixes the multi-row overwrite bug** (Review Focus #5); no type field (RouterOS lists are untyped).
3. `collectSnapshot`: `const aliasResolver = createAliasResolver(buildAddressListDefs(fwAddrListRes…))`; pass the resolver into `parseFirewallRules` → `parseFilterRule`/`parseNatRule` (replace the `addrLists` param).
4. Parsers emit unified keys only: `extra.resolvedSource`/`extra.resolvedDest` via `resolver.resolveRef(src-address-list / dst-address-list)` when the value is non-empty and the result differs; **stop emitting `srcAddressLists`/`dstAddressLists`** (the API route keeps reading them for stored rows — self-heals in one poll cycle). Unknown list names pass through inside the resolved text (resolver semantics).
5. Export `parseFilterRule`, `parseNatRule`, `buildAddressListDefs` for tests.

**Steps:**

- [ ] Add jest infra; run `cd plugins/mikrotik-routeros && npm test` (passes with no tests yet — `--passWithNoTests` not needed once a test file exists; if jest exits non-zero with zero tests, add `--passWithNoTests` to the script).
- [ ] Write `monitoring.test.ts` (TDD — write first, watch it fail):
  1. `buildAddressListDefs`: two rows with `list: 'LAN_LIST'` (`192.168.88.0/24` + `10.0.0.5`) → ONE def with both members (bug-fix pin); row with empty `address` skipped; comma-containing `address` split into members; case-insensitive grouping (`list: 'Lan_List'` merges with `'LAN_LIST'`, first name wins).
  2. `parseFilterRule` + resolver: `src-address-list='LAN_LIST'` → `extra.resolvedSource = '192.168.88.0/24, 10.0.0.5'`; `dst-address-list='GUESTS'` → `extra.resolvedDest`; **no `srcAddressLists`/`dstAddressLists` keys**; mixed `'LAN_LIST,NOPE'` → `'192.168.88.0/24, 10.0.0.5, NOPE'`; no list refs → no resolved keys.
  3. `parseNatRule` + resolver: dstnat `dst-address-list` → `resolvedDest`; srcnat `src-address-list` → `resolvedSource`.
- [ ] Implement the `monitoring.ts` changes; run `npm test` — green.
- [ ] Run `npm run build` (tsc) in the plugin dir — clean.
- [ ] Commit (needs user authorization): stage `plugins/mikrotik-routeros/src/monitoring.ts plugins/mikrotik-routeros/src/monitoring.test.ts plugins/mikrotik-routeros/jest.config.js plugins/mikrotik-routeros/package.json` (+ `package-lock.json` if the plugin has one) explicitly.

---

### Task 4: API enrichment — hostname/FQDN tokens match the hosts inventory

Independent of Tasks 1–3 (can run in parallel).

**Files:**
- Modify: `api/src/utils/firewallEnrichment.ts`
- Create: `api/src/utils/firewallEnrichment.test.ts`

**Current state (read first):** `NetworkIndexRow` (~159), `HostIndexRow` (~168), `buildFirewallInventoryIndex` (~184), `enrichFirewallAddress` (~282) — token classification (CIDR → subnets, exact IP / `(self)` → host lookup, interface name → subnet + self hosts, everything else → `unresolved[]`), `MAX_HOSTS = 50`, `INDEX_TTL_MS = 30_000`.

**Changes:**

1. `FirewallInventoryIndex` gains `hostnameToMac: Map<string, Set<string>>` (key = lowercased hostname).
2. `buildFirewallInventoryIndex` populates it from host rows with a non-empty `hostname` (same lowercasing convention as the rest of the index).
3. `enrichFirewallAddress`: in the non-IP token branch, AFTER the interface-name check (device-scoped, more specific) and BEFORE `unresolved.push(token)`: look up `index.hostnameToMac.get(token.toLowerCase())`; on hit add every MAC to the matched-host set and `continue` (token no longer unresolved). Exact + case-insensitive only (Global Constraint); matched hosts flow through the existing mac→host matching, so `hosts[]`/`hostCount` reflect them and the `networks.ts` gate (`subnets.length > 0 || hostCount > 0`) attaches `sourceResolved`/`destResolved` automatically.

**Steps:**

- [ ] Write `api/src/utils/firewallEnrichment.test.ts` (TDD — write first; follow the style of `api/src/utils/clientIp.test.ts`; construct index rows directly via the exported types):
  1. Index build: host rows with hostnames `NAS01` / `printer-2` → `hostnameToMac` keyed lowercase, multiple MACs per hostname collected in a Set.
  2. `enrichFirewallAddress('nas01', …)` → host matched (case-insensitive), `unresolved` empty.
  3. Prod-shaped FQDN token `01-static-bonding-gwdemo.management.example.internal` with a matching hostname row → matched.
  4. Unknown token `bogons` → still `unresolved` (regression).
  5. Mixed value `'10.0.0.0/24, NAS01'` → subnet + host both resolved.
  6. Token that is an interface name on the device still resolves via the iface path (not hostname) when both could match.
- [ ] Run `cd api && npm test` — new tests fail.
- [ ] Implement; run `npm test` — green.
- [ ] Commit (needs user authorization): stage `api/src/utils/firewallEnrichment.ts api/src/utils/firewallEnrichment.test.ts` explicitly.

---

### Task 5: Full regression + spec addendum

Depends on: Tasks 1–4.

**Steps:**

- [ ] Run `make test` at repo root (ip-math verify + `run-all.mjs` plugin suites + `cd api && npm test` + `cd webapp && npm test`) — all green.
- [ ] Append a **"Verification results (2026-12-08)"** addendum to `docs/superpowers/specs/2026-12-08-firewall-alias-resolution-design.md`: fw4 `known_types` finding (OpenWrt adapter dropped; `firewall.alias.add` inert on fw4 — note as follow-up), prod evidence summary (652 rules; NAT unresolved; `bogons`/`wanip` missing from `search_item`; `<__captiveportal_zone_0>`; FQDN members unresolved), the RouterOS multi-row overwrite bug found + fixed, and the live `alias_util` verification outcome from Task 2 (fill in actual results; if the appliance was not reachable, say so plainly).
- [ ] Commit (needs user authorization): stage `docs/superpowers/specs/2026-12-08-firewall-alias-resolution-design.md` and this plan file `docs/superpowers/plans/2026-12-08-firewall-alias-resolution.md` explicitly (the spec is currently uncommitted; committing both together is the natural first commit — still needs the go-ahead).

**Definition of done (post-deploy, user-assisted — not a repo step):**

- [ ] After deploy, poll once and call MCP `get_firewall-rules`: DNAT rows with `lanip`/`opt15ip` refs show `destResolved`/expanded `forwardTo`; filter rows referencing `HG_*`/`NET_*` aliases show hosts/subnets instead of amber "Unresolved alias" chips where inventory covers them; `bogons`-style internal aliases remain honestly unresolved (or resolved if Task 2's live check found them in `search_item`).

---

## Self-review notes (for the plan author)

- Coverage: every spec goal maps to a task — OPNsense all-kinds resolution (T2), abstraction layer (T1), RouterOS unification + bug fix (T3), hostname matching (T4), OpenWrt descope documented (T5 addendum + Scope notes), no schema/MCP/webapp changes (Global Constraints).
- Type consistency: `AliasDef`/`AliasResolver`/`createAliasResolver` defined once (T1) and consumed verbatim by T2/T3; `extra.resolvedSource`/`resolvedDest` key names match `api/src/routes/networks.ts` and the OpenAPI spec exactly.
- Placeholder scan: none — the only deliberate unknown is the `alias_util` endpoint path, flagged UNVERIFIED in T2 with the recovery route (opnsense/core `AliasUtilController.php`).
- Riskiest seams: interfaces_info parsing in T2 (mirror `index.ts` ifEntries), fixture pagination envelope in T2 (mirror existing fixture routes), RouterOS parser signature ripple in T3 (all callers of `parseFirewallRules`).
