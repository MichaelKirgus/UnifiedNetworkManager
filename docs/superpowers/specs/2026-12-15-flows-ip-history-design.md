# Flows IP History — Design (2026-12-15)

## Intent and why

An abuse notice about an endpoint (worked example: 116.202.82.204 ↔ 2.56.98.121 on
GWST01) requires answering: *what connections did this IP have, when, how much, and
which device/customer owns it* — across the whole retention we keep. UNM already
collects flow data in three tiers (`flow_micro` 7 d / `flow_agg_5m` 30 d /
`flow_agg_1h` 180 d), but every existing Flows route is an aggregate view
(top-talkers, pairs, internet, inventory, map, security) — none filters flow rows by
a specific IP (`/flows/ports?ip=` returns port aggregates only, no peer/time
history). The data exists; there is no way to query it.

## Goals

- One read route `GET /v1/flows/ip-history` returning the chronological connection
  history of a single IP across the aggregate tiers (full ~180-day reach).
- Filters: required `ip`; optional `peerIp` (exact pair match — the abuse-ticket
  shape "only X ↔ Y"), `direction` (`in`/`out` relative to `ip`), `proto`, `siteId`,
  window `from`/`to`, `limit` (default 100, max 500).
- Per row: bucket time, direction, both endpoints (IP, hostname, country, device
  id + name), proto, L4 ports, reported bytes, estimated bytes, packets.
- Btree indexes `(srcIp, bucket)` / `(dstIp, bucket)` on both aggregate tiers so an
  IP search does not seq-scan the whole time range.
- Webapp: new "IP history" tab on the Flows page (IP + peer inputs, results table).
- Route declared in the OpenAPI spec → MCP tool `get_flows_ip_history` registers
  automatically (tool names derive from spec paths).

## Non-goals (phase 1)

- `flow_micro` raw detail (per-window rows, connection counting) — fast-follow
  ("approach B" in brainstorming; adds 2 indexes on the highest-volume table).
- Firewall-event / DNS-query / log correlation — phase 2 "full IP investigation".
- Absolute-window picker — v1 uses the page-global range/site filters ('all' =
  maximum retention); a dedicated incident-window picker is later polish.
- CSV / evidence export.

## Approaches

- **A. Agg-tier history (chosen).** One route spanning `flow_agg_5m` (window ≤ 31 d)
  / `flow_agg_1h` (longer) — the exact tier-selection convention every existing
  flows route uses. Simple, full-retention reach, enriched attribution
  (device/hostname/country) already stored in the tiers.
- **B. A + micro detail mode.** Rejected for v1: connection-level forensics over
  the last 7 days is polish — the 5 m tier already carries ports and volumes.
- **API-only first.** Rejected: the tab is the feature; the UI work is small.

## Design

**Route** — exported handler seam `flowsIpHistoryHandler` in `api/src/routes/flows.ts`
(test pattern: `routes/diagnostics.runs.test.ts`, `routes/radius.authEnrich.test.ts`),
wired as
`router.get('/flows/ip-history', requireAuth, requirePermission('flows:read'), cachedFlowsRoute('ip-history', flowsIpHistoryHandler))`.

**Validation** — `ip` required; pure literal check via `isIP` (node:net) → 400 before
any query; `direction` ∈ {`in`, `out`} → 400 otherwise; `proto` parsed as integer;
`limit` via `parseLimit(q.limit, 100, 500)`.

**Query** — raw rows at PK granularity (`bucket` × `srcIp` × `dstIp` × `proto`; the
tiers are pre-aggregated, no GROUP BY):

```sql
SELECT bucket, "srcIp", "dstIp", proto, bytes, "estBytes", packets,
       "srcPort", "dstPort", "srcHostname", "dstHostname",
       "srcCountryCode", "dstCountryCode", "srcDeviceId", "dstDeviceId"
FROM <table>
WHERE bucket >= $1 AND bucket < $2
  AND ("srcIp" = $3::inet OR "dstIp" = $3::inet)
  [AND (("srcIp" = $3::inet AND "dstIp" = $4::inet) OR ("srcIp" = $4::inet AND "dstIp" = $3::inet))]  -- peerIp
  [AND "srcIp" = $3::inet]        -- direction=out   (or "dstIp" = $3::inet for in)
  [AND proto = $N]                -- proto
  [siteClause]                    -- resolveSiteFilter(..., both=true), 400 on unknown site
ORDER BY bucket DESC
LIMIT $N
```

**Enrichment** — `loadDeviceNames` over both device-id columns →
`srcDeviceName`/`dstDeviceName`.

**Response** — `{ fromMs, toMs, table, ip, rows: [{ bucket, direction, srcIp, dstIp,
proto, bytes, estBytes, packets, srcPort, dstPort, srcHostname, dstHostname,
srcCountryCode, dstCountryCode, srcDeviceId, dstDeviceId, srcDeviceName,
dstDeviceName }] }`. BIGINTs serialized as `Number` (repo convention), NULLs as
`null`. `direction` = `'out'` when the queried IP is `srcIp`, else `'in'`.

**Indexes** — raw DDL in `api/src/db.ts` `initDb` next to the existing flow-table
indexes (`CREATE INDEX IF NOT EXISTS`): `idx_flow_agg_5m_src_ip_bucket`
(`"srcIp", bucket`), `idx_flow_agg_5m_dst_ip_bucket` (`"dstIp", bucket`),
`idx_flow_agg_1h_src_ip_bucket`, `idx_flow_agg_1h_dst_ip_bucket`. Prod pays a
one-time build on first boot after upgrade; the existing bootstrap instrumentation
makes it visible. (Flow tables are raw-DDL in db.ts by design — drizzle-kit cannot
express their partitioning; indexes follow the same rule as the existing partial
indexes there.)

**OpenAPI** — new `/flows/ip-history` path; OAS 3.1 rules (nullability via
`type: [X, 'null']`, never bare `nullable`); inserted with a Python script (the
patch tool refuses this file — pre-existing YAML the strict validator chokes on),
verified with `node validate-openapi.cjs` + `api/src/openapi.specCompile.test.ts`.

**Webapp** — hand-mirrored types + structured accessor `api.flowsIpHistory(params)`
in `webapp/src/api/client.ts` (never parameterize an existing accessor); new tab
`ipHistory` in `webapp/src/pages/Flows.tsx` via the shared `PageTabs` component
(placed between "Networks" and "Security"): IP input (required — the query is
enabled only once set), peer-IP input, direction select, results in the shared
`DataTable` (time, direction, source IP+host+device, destination IP+host+device,
proto, port, est bytes, packets). Window + site come from the page-global filters
like every other tab.

## Constraints

- `flows:read` permission; `cachedFlowsRoute` TTL convention (cache key covers all
  query params automatically); SQL line comments use `--`, never `//`.
- Gates: `api`: `npx tsc --noEmit` + `npx jest`; `webapp`: `npx tsc --noEmit` +
  `npx vitest run`; `node validate-openapi.cjs`.
- Atomic commits (explicit paths only), repo-local `Hermes Agent` identity;
  squash-merge PR with `(#NN)` suffix in the merge commit title.

## Left to the builder

- Exact DataTable column defs / empty + loading states (mirror the Traffic tab).
- Whether to surface the tier badge (`table`) in the tab — nice-to-have.