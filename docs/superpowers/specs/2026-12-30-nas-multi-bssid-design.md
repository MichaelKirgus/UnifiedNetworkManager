# RADIUS NAS Clients — Multi-BSSID Design (v1.0 — approved 2026-12-30)

Owner: "Implement A." (2026-12-30), approving the JSON-array approach, clean
replace of the single-`bssid` field, and multi-value dialog input presented in
conversation.

## 1. Intent and why

A multi-radio access point (e.g. tri-band) exposes one BSSID **per radio band**
for the same SSID — three BSSIDs per AP. `radius_nas_clients.bssid` holds a
single MAC, so only the band an admin happened to register resolves during
auth-log/notification enrichment (`authEnrich.ts` joins
`Called-Station-Id` of the form `BSSID:SSID` against the normalized BSSID
map). Clients associating on any other band fall through to the raw
Called-Station-Id with no NAS name — the exact gap dc6dab57 fixed, now
per-band.

## 2. Goals / non-goals

- **Goal:** every radio BSSID of a NAS client resolves the NAS name in
  enrichment; the webapp can enter and show all of them.
- **Non-goal:** BSSID uniqueness across NAS clients — unchanged (the map is
  last-write-wins, as before).
- **Non-goal:** the managed-WLAN SSID surface (`wlan_networks`, scanner) has
  its own AP/BSSID model and is untouched.
- **Non-goal:** clients.conf — the allowlist stays IP-keyed; BSSIDs never feed
  rendered config (unchanged since dc6dab57).

## 3. Approaches considered

- **A. JSON-array column `bssids` (chosen).** One column, one parser, one map
  loop. Nothing queries BSSIDs in SQL (matching is an in-memory map), and the
  row count is tiny — a child table or extra columns would be heavier
  machinery than the data deserves (house rule: low-volume entity attributes
  stay plain columns).
- **B. Child table `radius_nas_bssids`.** Normalized + SQL-queryable, but
  drags in mutation CRUD, backup-list and replication-surface work for a
  fixed ≤6-value attribute. Rejected.
- **C. `bssid2`/`bssid3` extra columns.** Doesn't generalize past three
  radios. Rejected.

## 4. The change

- **Storage:** `radius_nas_clients.bssid` → `bssids` TEXT holding a JSON
  string array (`'["02-…-9A","02-…-9B"]'`). `initDb`: CREATE TABLE carries
  `bssids`; `ADD COLUMN IF NOT EXISTS bssids`; guarded one-time backfill
  (`bssids = json_build_array(bssid)` where the legacy column still exists and
  `bssids IS NULL`), then `DROP COLUMN IF EXISTS bssid` (precedent: devices
  drops in db.ts). Idempotent: after the drop the guard no-ops.
- **Write path:** `parseNasBssids(value): string[] | null` in authEnrich.ts —
  array-only (non-array throws, naming `bssids`); each entry validated by the
  existing MAC-shape rules (colon/dash pairs, Cisco dot, bare 12-hex; stored
  as entered, matched normalized); empty/whitespace entries skipped; dedupe on
  the normalized form (first spelling wins); cap 16 entries (tri-band ×
  multi-SSID + headroom); `null`/`[]` clear to NULL.
- **Legacy field:** clean replace. `createNasClient`/`updateNasClient` reject
  a `bssid` key with an error naming `bssids` (loud, never silent-ignore —
  plan-step inputs bypass the OpenAPI request-body validator).
- **Read path:** `parseJsonArray`-style degrade-to-`[]` (exported as
  `parseStoredBssids`); enrichment puts **every** entry of a row into
  `nasByBssid`; the NAS-clients list view returns `bssids: string[]`.
- **API contract (OpenAPI, same change — CI parity gate):** `RadiusNasClient`,
  `RadiusNasClientCreateRequest`, `RadiusNasClientUpdateRequest` swap
  `bssid: string|null` for `bssids: string[]`. Plan-step inputs reference
  these schemas, so one spec update covers both surfaces.
- **Webapp:** mirror type `bssids: string[]`; NAS dialog field becomes a
  multi-value input (comma/semicolon/newline/whitespace-separated, paste from
  AP config pages), help text names the per-radio-band fact; table column
  "BSSIDs" joins with ", "; the unresolved-NAS tooltip says "add one of its
  BSSIDs".
- **Backup/replication:** no change — `radius_nas_clients` already rides the
  portable `radius` section and the dump is column-generic; the new column is
  additive. Accepted transient: a failover slave on a pre-change build
  receiving rows with the `bssids` key errors on the unknown column until it
  upgrades — same additive risk as the original `bssid` column.

## 5. Test pins

- `authEnrich.test.ts`: parser semantics (forms, trim, skip-empty, dedupe
  cross-style, cap, non-array throws, clear), multi-BSSID enrichment (all
  bands of one AP resolve; mixed separator/case; corrupt stored JSON degrades
  to no match, never throws).
- `mutations.nas.test.ts` (new): JSON serialization on create/update, patch
  presence semantics (`[]` clears), legacy `bssid` rejection on both paths.
- `RadiusDialogs.test.tsx`: multi-value input parses into the plan input
  array; edit mode seeds from the row.

Gates (2026-12-30, worktree `radius-nas-multi-bssid`): api 196/196 suites,
2276/2276 tests; webapp 77/77 files, 598/598 tests; `tsc` ×2 clean; `vite
build` clean; `validate:openapi` OK — paths=307 schemas=365.