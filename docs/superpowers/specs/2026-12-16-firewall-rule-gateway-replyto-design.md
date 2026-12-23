# Firewall rule gateway + reply-to fields (canonical) — design

Date: 2026-12-16
Status: approved in conversation (user directive: "Ok, first read" — read-only display
first; the RA/PD + gateway-health diagnostics are the follow-up project)

## Intent and why

Debugging an OPNsense IPv6 problem: rules carrying IPv6 gateway groups never match (no
states at all), and clients receive IPv6 addresses of unknown provenance. The rule→routing
link is invisible in UNM today: the opnsense plugin reads OPNsense's per-rule policy-routing
fields from the appliance and **drops them in the mapper**. Operators cannot see which rule
references which gateway/gateway group — the prerequisite for the follow-up IPv6 diagnostics
(rule↔group cross-reference, group health, RA/PD provenance).

## Upstream facts (verified 2026-12-16 against OPNsense core master)

- `models/OPNsense/Firewall/Filter.xml`: filter rules carry
  - `gateway` — `JsonKeyValueStoreField`, populated from `interface gateways list -g`
    (groups included), validation: "matching the networks ip protocol";
  - `replyto` — `JsonKeyValueStoreField`, populated from `interface gateways list`;
  - `disablereplyto` — `BooleanField`, default 0.
- NAT models (`DNat.xml` etc.): **no** gateway/replyto fields — filter rules only.
- Gateway groups are their own model (`Routing/GatewayGroups.xml`) — group inventory/health
  is a separate collection, out of scope here.

## Goals

- Canonical, cross-vendor `gateway` + `replyTo` fields in the firewallRules unified shape:
  DB columns, telemetry ingest, API read, webapp columns, plugin emission.
- opnsense plugin emits both fields from `search_rule` rows.
- Webapp Firewall page shows both columns (next to Scope).

## Non-goals

- Editing gateway/reply-to (RuleFormDialog + canonical `firewall.rule.update` intent) —
  separate follow-up if wanted (pulls in the full write path + wire-format pinning).
- Gateway-group inventory/health + rule↔group cross-reference — part of the IPv6
  diagnostics project (next).
- `disablereplyto` — vendor nuance, not displayed (can go into `extra` on request).
- RouterOS `routing-mark` → `gateway` mapping — follow-up; the canonical field exists,
  the mapping is a separate small change.

## Approach: typed columns, not `extra`

`extra` JSON would need no migration but is the vendor-specific grab-bag — the user
explicitly wants this in UNM's abstraction layer. Typed columns make the fields first-class
cross-vendor like `scope`/`ipVersion`. Chosen: `gateway` + `replyTo` as
`text notNull default ''` (`''` = unset, consistent with `scope`/`description`/`protocol`).
Cost: schema.ts + `drizzle-kit push` + explicit ingest mapping. The read path is a
full-row `findMany` → no route change.

## Changes (the how)

1. `api/src/db/schema.ts` — two columns on `firewallRules` + contract comments.
2. `api/src/workers/telemetry.ts` — values type + mapping (string → trim, absent/non-string
   → `''`) + both fields added to the `onConflictDoUpdate` `set:` list.
3. Migration: `drizzle-kit push` on the dev DB (host-side tooling, no migration files in
   repo); the prod push is a deploy step — flagged in the completion report.
4. `api/src/routes/networks.ts` — no change (full-row select; enrichment untouched).
5. `webapp/src/api/client.ts` — `FirewallRuleRow`: `gateway?: string; replyTo?: string;`.
6. `webapp/src/pages/Firewall.tsx` — "Gateway" + "Reply-to" columns after Scope, `orDash`
   rendering.
7. `webapp/src/pages/Firewall.test.tsx` — column render test.
8. `plugins/opnsense/src/firewall.ts` — `FirewallRuleRow` + `mapFilterRule` maps the raw
   `gateway` / `replyto` keys (vendor spelling) to row fields; string → trim, else `''`.
9. `plugins/opnsense/src/firewall.test.ts` — mapFilterRule tests (set / empty / absent /
   non-string; NAT mappers unaffected).
10. `docs/PLUGIN-DEVELOPMENT.md` (unified-shape line, ~333) — add `gateway?`/`replyTo?`.

## Left to the builder / verification

- Pin the wire value shape against a live appliance: what `search_rule` returns for a rule
  with a gateway/gateway group selected (gateway name string? group name? special values?)
  — verify with a live read + recording mock, never from implementation assumptions
  (known skill pitfall: green fixtures ≠ wire format).
- Gates: plugin `npm test`, webapp vitest, api tests, `make test` baseline.