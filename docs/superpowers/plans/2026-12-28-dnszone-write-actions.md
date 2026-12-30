# DNS zone write actions — implementation plan

Branch: `feat/dnszone-write-actions` (worktree `dns-writes`, base `82790aee` = merged read surface).
Design: `/opt/data/.hermes/plans/2026-12-28_dns-write-actions.md` (user decisions 2026-12-28:
`dnszone.record.*` naming; content-addressing PLUS a vendor-id column; CRUD only; wire pinning
deferred to prod deploy; one record op per plan step).

## Global constraints
- Legacy CCP wire format pinned from acme.sh + aellwein (see design doc §1a). Update-in-place
  shape + hostname form (FQDN+dot vs zone-relative) are UNPROVEN — parser stays defensive
  (tolerates both shapes), outgoing body pinned in unit tests against a recording stand-in,
  live canary deferred to prod deploy (user Q4 ruling).
- Absent fields are not written (no silent defaults synthesize values).
- Identity consistency: write-side sends back exactly what the read path returned for the target.
- Permissions are plugin-declared only (`dnszone:write`, per-action `dnszone:record-delete`);
  core never hardcodes them. Delete = `riskLevel:'dangerous'` + per-action permission (user ruling).
- Never `git add -A`; stage explicit paths. No commit without explicit user authorization.
- Verification by re-read: the `updateDnsRecords` RESPONSE carries the updated records array —
  verify against it; `verified:true` only on match.

## Task 1 — SDK canonical intents
Files: `packages/plugin-sdk/src/intents.ts`, `packages/plugin-sdk/src/dnszoneIntents.test.ts`
- `INTENT_DNSZONE_RECORD_ADD/UPDATE/DELETE = 'dnszone.record.add'|'dnszone.record.update'|'dnszone.record.delete'`
- Schemas (flat superset):
  - add: `domain*`, `hostname*`, `type*`, `destination*`, `priority?` (number), `ttl?` (number)
  - update: `domain*`, `hostname*`, `type*`, `oldDestination?`, `destination?`, `priority?`, `ttl?`, `vendorRecordId?`
  - delete: `domain*`, `hostname*`, `type*`, `destination?`, `vendorRecordId?`
- Register in the intent list + schema map (follow `INTENT_FIREWALL_RULE_ADD` wiring).
- Test: registration + schema completeness (mirror `firewallIntents.test.ts`).
Commit msg: `feat(sdk): dnszone.record.* canonical intents (add/update/delete)`

## Task 2 — Core: vendorRecordId column + ingest + route
Files: `api/src/db/schema.ts`, `api/src/db.ts`, `api/src/workers/telemetry.ts`,
`api/src/routes/networks.ts`, tests `telemetry.dnsZones.test.ts`, `networks.dnsZones.test.ts`
- `deviceDnsRecords.vendorRecordId: text('vendorRecordId')` (nullable, opaque vendor record id;
  NOT part of the dedupe conflict target).
- `initDbSteps`: `ALTER TABLE device_dns_records ADD COLUMN IF NOT EXISTS "vendorRecordId" TEXT`.
- Telemetry ingest: pass `vendorRecordId` through from canonical rows (string|null; tolerate
  absent = null).
- `GET /dns/zones/:domain/records` response rows carry `vendorRecordId`.
- Tests: fixture updates + assertions (ingest passthrough, route exposure, absent → null).
Commit msg: `feat(api): vendorRecordId on device_dns_records (ingest + zone-records route)`

## Task 3 — netcup-dns: client write method + canonical vendorRecordId + actions
Files: `plugins/netcup-dns/src/client/netcupDnsClient.ts` (+test), `src/monitoring.ts` (+test),
`src/actions.ts` (new, +test), `src/index.ts`, `src/monitoring.test.ts`
- Client: `updateDnsRecords(sessionId, domain, ops: DnsRecordOp[]): Promise<RecordData[]>` —
  `dnsrecordset.dnsrecords` array; response records parsed like `infoDnsRecords` (defensive:
  tolerate missing/extra keys). Op fields are STRINGS on the wire (`priority:""` when N/A,
  `deleterecord:"false"|"TRUE"`, `state:"yes"`).
- Canonical emission: `RecordRowOut` + `buildCanonicalDnsRows` carry `vendorRecordId: r.id ?? null`.
- `actions.ts`: `NetcupDnsActionContext {client, settings}`; three descriptors (module `DNS`,
  `deviceCount:1`); execute flow: login → `infoDnsRecords` → resolve target
  (vendorRecordId preferred; else `(hostname, type[, destination])` content match —
  ambiguous → refuse with candidate list; missing → refuse) → single-op `updateDnsRecords` →
  verify against returned array → logout. Add-idempotency: identical record exists →
  `{success:true, applied:false, verified:true, details:{skipped:'already-exists'}}`.
  Update with no changed field → same skip shape. Absent-fields-not-written on the op builder.
- `index.ts`: `capabilities: ['monitoring','configuration']`; discovery `actions: registry.listCatalog()`;
  /config dispatch wiring (mirror netcup-scp's route shape).
- Tests: client outgoing-body pin (recording stand-in: exact add/update/delete bodies), actions
  (state-aware mock: resolve/ambiguous/missing/idempotent-skip/verified-fail branches), registry
  shape (exact action ids).
Commit msg: `feat(netcup-dns): dnszone.record.* write actions (legacy CCP updateDnsRecords)`

## Task 4 — Webapp: record management in the zone drill-down
Files: `webapp/src/api/client.ts`, `webapp/src/components/ZonesPanel.tsx`,
`webapp/src/components/RecordFormDialog.tsx` (new) + `RecordFormDialog.test.tsx` (new),
`ZonesPanel.test.tsx`
- `DnsZoneRecordRow` += `vendorRecordId?: string | null`.
- Records section: "Add record" button + per-row Edit/Delete — each gated on its OWN intent's
  `hasAction` (per-button gating audit rule); delete renders the dangerous-risk confirm.
- `RecordFormDialog`: schema-driven fields (type combobox A/AAAA/CNAME/MX/TXT/PTR/SPF+custom,
  priority shown for MX/SRV, destination, optional ttl); edit pre-fills the row; fixtures mirror
  the REAL inputSchema (house rule: one test file per component).
- Save → `createAndExecutePlan(pluginId, intentId, [{deviceId, input}], mode)` → plan tracking →
  invalidate `['dnsZones']`. Entries tab untouched.
Commit msg: `feat(webapp): DNS zone record management (Zones drill-down add/edit/delete)`

## Task 5 — OpenAPI + plugin docs
Files: `openapi/unified-network-manager.openapi.yaml` (record row gains vendorRecordId — keep
loose), `plugins/netcup-dns/docs/README.md` (write-actions section).
Commit msg: `docs: dnszone write actions (openapi row note + netcup-dns README)`

## Task 6 — Verification sweep
api jest full (`--maxWorkers=2`), webapp vitest full (`--maxWorkers=1`), netcup-dns jest +
`npm run build` THEN kit `run-all.mjs --only netcup-dns` (stale-dist trap), tsc ×3
(api/plugin/webapp), `validate-openapi.cjs`, `check-compose-sync.cjs`, secret-pattern scan.

## Out of scope (v1)
- SOA/zone-level editing (`updateDnsZone` — undocumented shape), DNSSEC toggle.
- CloudDNS/REST changesets, revisions, ACME challenges.
- Automation templates / unattended execution.
- Internal `dns.set/delete/rename` surface — unchanged.
