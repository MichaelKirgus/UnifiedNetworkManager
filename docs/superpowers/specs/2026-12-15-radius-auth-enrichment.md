# RADIUS Auth-Failure Diagnostics: Inventory Enrichment — Design

**Date:** 2026-12-15 · **Status:** DRAFT for approval · **Size:** small change
**Surface decision (user):** (b) — auth log (API + webapp) AND failure notifications. Read-time join; no snapshots.

## Intent & why

When an EAP-TLS auth fails, today's trail — the `radpostauth` row behind
`GET /radius/auth-log` (Radius page) and the `radiusMonitor` worker's
"Failed RADIUS login" notifications — carries only username, NAS id, client
MAC, and time. The operator must cross-reference the MAC against inventory by
hand to learn which device failed and where. This change makes the trail
self-describing by joining inventory at read time, so a failure reads as a
known device ("kiris-laptop · documented host · Site: Office · on Lobby-AP")
instead of a bare MAC.

## Goals

- Every auth-log row (`GET /radius/auth-log`, `GET /radius/slaves/:id/events`)
  carries best-match inventory identity: client name, match kind, detail line,
  and resolved NAS name.
- The failure-notification message carries the same enrichment (title uses
  clientName when username is empty).
- One shared enrichment helper used by routes + worker; batch lookups per page
  (no per-row queries); any lookup failure degrades to today's output — an
  enrichment error never breaks a route, a notification, or the auth path.
- OpenAPI spec updated for the changed responses (repo hard requirement —
  validate-openapi.cjs 404s undocumented shapes).

## Non-goals

- No schema changes; no snapshot of inventory onto stored event rows (option
  (c) rejected — inventory is the source of truth and stays fresh).
- No FreeRADIUS sidecar / entrypoint / auth-path changes: zero added latency
  and zero API dependency at auth time.
- No "unknown device" alerting (that is a security feature, separate plan if
  ever wanted).
- No new filters or pages beyond the added columns; no client-IP/DHCP join
  (radpostauth does not capture the client IP).
- Dedupe keys, retention/pruning, and notification semantics unchanged.

## Approaches considered

- **(a)** read-time join, log view only — smallest; superseded by the surface
  decision.
- **(b)** read-time join, log view + notifications — **CHOSEN**. One shared
  helper; notifications become nearly free once it exists.
- **(c)** snapshot at ingest — preserves "what we knew at auth time" but
  costs a migration + worker changes for marginal forensic value;
  `documented_hosts.macs` already persists randomized MACs, and live `hosts`
  rows are swept after 24h anyway.

## Join keys (priority order for `clientName`)

1. **Client MAC** (`callingStationId`, normalized) → `documented_host_ips.mac`
   or inside the `documented_hosts.macs` JSON array (permanent, curated —
   already includes synced randomized client MACs) → `friendlyName` or
   `dnsNames[0]`; detail: site name, description, tags.
2. **Client MAC** → live `hosts.mac` (swept after 24h) → `hostname`; detail:
   "seen via {source} on {devices.name}" (+ site via `devices.siteId`).
3. **Username** (`radpostauth.username`) → `wifi_client_certs.cn` (or
   `.name`; both unique) → cert label; detail: cert status. Survives MAC
   randomization when the supplicant sends the CN as identity — the actual
   username format for EAP-TLS rows gets verified on the dev stack as the
   plan's first step; empty/odd usernames simply miss.
4. **NAS** (`calledStationId`) → `radius_nas_clients` (match ip first, then
   name/id) → NAS name.

MAC normalization: reuse the `normalizeMac`/`formatMac` pattern from
`documentedHosts.ts` (lowercase colon form, exactly 12 hex chars); tolerate
dash form and an optional SSID suffix by extracting the leading MAC pattern;
anything else → null (no match).

## Response shape (additive, all nullable)

Per auth-log row: `clientName`, `clientKind`
('documented-host' | 'live-host' | 'cert' | null), `clientDetail`, `nasName`.

Webapp (Radius.tsx, both the local auth-log table and the slave-events table):
new "Client" column rendering name + small kind badge, `clientDetail` in the
tooltip, "—" when null; NAS name appended muted in the existing station cell;
`clientName` included in CSV export.

## Constraints

- Read-time only: enrichment reflects CURRENT inventory (live hosts ~24h
  fresh; documented hosts permanent). Accepted trade of option (b).
- Batched lookups per page: ≤ pageSize distinct MACs → one IN query on
  `hosts`; small tables (`documented_hosts` + `documented_host_ips`,
  `radius_nas_clients`, matched certs) loaded into in-memory maps per request.
- Each lookup individually try/caught → per-source degradation, never a
  failed route; worker enriches only rows about to become notifications
  (new rejects — a handful per 60s tick at most).
- `radius:read` gate unchanged; no new permissions; notification `dedupeKey`
  construction unchanged.

## Rulings (my calls — correctable)

- Slave-events view gets the same enrichment (same trail, same helper).
- Notification titles stay username-based: both notify paths skip rows with an
  empty username (`radiusMonitor.ts:459` local, `:295` slave), so an
  empty-username title can never occur. `dedupeKey`s, refire windows, probe
  exclusion, and retention are frozen.
- Message + title assembly lives in one pure, unit-tested helper function
  (`buildRejectNotification`) so both worker call sites stay thin and the
  exact strings are pinned by tests.
- A documented host with `isActive = false` still matches (diagnostics should
  surface retired hosts); its detail line is marked "retired".
- Join priority is first-match-wins: documented host > live host (only when
  it has a hostname) > cert. No merged/stacked identities.
- Helper lives at `api/src/radius/authEnrich.ts` (next to radiusRender.ts).
- Enrichment applies to all displayed rows (accepts and rejects) — same
  query, no extra cost; notifications remain reject-only as today.

## Left to the builder

- Exact nasClients export/table name; sites-table join for site names.
- Test placement following repo conventions (jest for api, vitest for webapp).
- Dev-stack verification of `radpostauth.username` format for real EAP-TLS
  rows (plan's first task step).