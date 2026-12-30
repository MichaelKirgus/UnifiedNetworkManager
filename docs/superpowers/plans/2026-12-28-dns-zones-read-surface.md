# DNS Zones Read Surface — Implementation Plan

Design: `docs/superpowers/specs/` (DNS page redesign draft, decisions locked 2026-12-28):
tabs inside `/dns` (not a route) · history retention adjustable in Settings · split-horizon correlation ON by default + Settings toggle · DNSSEC badge · device-page metric tables stay.

Scope: **P1 read surface only** (zone/record ingestion + Zones tab + correlation). Write actions are a follow-up.

## Global Constraints

- Layering: plugins emit canonical metric rows; API/webapp stay vendor-agnostic (no `netcup` strings in core).
- Canonical metric keys (house naming, cf. `dnsEntries`/`dhcpLeases`): **`dnsZones`**, **`dnsRecords`** — added to `INVENTORY_METRIC_KEYS` (10-min inventory gate, same lifecycle as `dnsEntries`).
- Ingest contract mirrors `dnsEntries` exactly: present-but-empty = authoritative wipe; absent key = no-op; 24 h stale sweep.
- House schema style `{ type: string, nullable: true }`; migration = `schemaBootstrap.ts` `drizzle-kit push` (no migration files).
- Tests first per task; api jest `--maxWorkers=2`, webapp vitest `--maxWorkers=1` (container RAM).
- No commits without explicit user authorization; stage explicit paths only.

## Data model (api/src/db/schema.ts)

- `deviceDnsZones` — PK `(deviceId, pluginId, domain)`; cols `serial` (text), `ttl`/`refresh`/`retry`/`expire` (int null), `dnssec` (text null), `collectedAt`; index on `collectedAt` (24 h sweep).
- `deviceDnsRecords` — PK `(deviceId, pluginId, domain, hostname, type, destination)`; cols `priority` (int null), `ttl` (int null), `state` (text null), `collectedAt`; index on `collectedAt`. Priority/ttl/state refreshed via SET (pathological same-key/different-priority = last-write-wins, same dedupe philosophy as `updates` kind|name).
- `deviceDnsZoneEvents` — PK `(deviceId, pluginId, domain, detectedAt)`; cols `kind` (`appeared` | `serial-changed` | `disappeared`), `serial` (text null), `previousSerial` (text null); index on `detectedAt` (retention sweep axis).

## Settings (api/src/systemSettings.ts)

- `dnsZoneHistoryRetentionDays` — integer, category `DNS` (new), default 30, min 1, max 365, envVar `DNS_ZONE_HISTORY_RETENTION_DAYS`.
- `dnsCorrelationEnabled` — boolean, category `DNS`, default true, envVar `DNS_CORRELATION_ENABLED`.

## Review Focus

### Task 1: Schema + settings + leader key
Tables above; two settings descriptors; `LEADER_KEYS.dnsZoneRetention`.

### Task 2: Telemetry ingestion (api/src/workers/telemetry.ts)
- `INVENTORY_METRIC_KEYS` += `dnsZones`, `dnsRecords`.
- `dnsZones` block: validate/normalize rows (`domain` lowercased + trailing dot stripped — same as dnsEntries `domain`), dedupe by domain, upsert + delete-on-absent; **serial-diff events**: read previous zone rows, emit `appeared` / `serial-changed` (serial differs) / `disappeared` events (fire-and-forget inserts, one per domain per poll max).
- `dnsRecords` block: validate (`domain`+`hostname`+`type`+`destination` required, else skip), dedupe by PK key, upsert + delete-on-absent.
- `sweepStaleInventory`: add both current-state tables (24 h collectedAt sweep, same as dnsEntries).
- Tests: new ingestion tests mirroring the dnsEntries ones (upsert, wipe-on-empty, absent-key no-op, event emission on serial change/appear/disappear, dedupe).

### Task 3: Zone-event retention worker (api/src/workers/dnsZoneRetention.ts)
Mirror `dnsQueryRetention.ts` exactly: hourly sweep, `BusyGuard`, `batchedDelete`, ISO-text lexicographic cutoff, `dnsZoneHistoryRetentionDays` (default 30), `initWorker`/`trackBeat`/`registerWorkerTrigger`; register in `index.ts` via `runAsLeader(LEADER_KEYS.dnsZoneRetention, ...)`. Tests mirror `dnsQueryRetention.test.ts`.

### Task 4: API routes + OpenAPI (api/src/routes/networks.ts)
- `GET /dns/zones` — `dns:read` + `buildDeviceScopeFilter` (deviceTable deviceDnsZones); rows: domain, serial, ttl/refresh/retry/expire, dnssec, deviceId/pluginId + deviceName/siteName/pluginName enrichment (loadDeviceViews/loadPluginNames as GET /dns), `recordCounts` (by type, computed from deviceDnsRecords), `lastSeenAt`, `stale` (collectedAt older than 24 h), `recentEvents` (last 10, newest first).
- `GET /dns/zones/:domain/records` — `dns:read` + scope; rows: hostname, type, priority, destination, ttl, state, collectedAt.
- OpenAPI: add both paths to `openapi/unified-network-manager.openapi.yaml` (loose response schemas per house rule); run `scripts/validate-openapi` locally before push.
- Tests: route tests mirroring the GET /dns ones (shape, scoping, empty, 401).

### Task 5: netcup-dns plugin — canonical emission (plugins/netcup-dns)
- Emit `dnsZones` (domain, serial, ttl, refresh, retry, expire, dnssec) + `dnsRecords` (domain, hostname, type, priority, destination, state) alongside the existing vendor display metrics (`netcup.dns.zones`/`netcup.dns.records` stay — decision 5).
- Unit tests (monitoring.test.ts) + kit assertion that both canonical keys appear with the documented row shape.

### Task 6: Webapp — Zones tab (webapp/src/pages/Dns.tsx + new ZonesPanel)
- `PageTabs` (house component, cf. Dhcp/Firewall): **Entries** tab = existing content unchanged (default); **Zones** tab = new `ZonesPanel`.
- Zone table columns: Zone (mono) · Provider (DeviceChip: device+plugin) · Serial (with ▲ changed badge vs previous) · Records (count chips by type) · DNSSEC (badge, decision 4) · Last seen (+ stale flag) · expand → drill-down dialog: records DataTable + recent changes list.
- Split-horizon section (decision 3): internal `/dns` rows joined against public zone records by FQDN (name + domain suffix vs zone domain + hostname); rows: FQDN · internal IPs · public IPs · state (match / mismatch / internal-only / public-only). **Mismatch is informational, not alarming** (split-DNS: local clients intentionally use DMZ IPs). Hidden when `dnsCorrelationEnabled` is false (read via `api.systemSettings()`).
- Join logic extracted as a pure function (`correlateDns` in a lib module) + vitest tests; tab-render tests; `storageKey` conventions preserved; time formatting via `useTimeFormat()`.
- api client: `dnsZones()`, `dnsZoneRecords(domain)` fetchers + types.

### Task 7: Verification sweep
api jest (full, --maxWorkers=2) · webapp vitest (--maxWorkers=1) · validate-openapi · netcup-dns jest + kit · tsc builds (plugin + api + webapp) · compose-sync · secret-pattern scan.
