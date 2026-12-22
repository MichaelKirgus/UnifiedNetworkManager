# WLAN / SSID Surface — Phase 0 Implementation Plan (Import · Read-only UI · Drift)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to work through this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** UNM imports and mirrors WLC_DEMO's WLAN configuration (logical WLAN networks, physical/radio parameters, channel profiles, WLAN profiles, AP table, RADIUS profiles) into a vendor-neutral canonical store, surfaces it read-only in a new **Managed WLAN** tab on the existing WiFi page, and reports config drift between imports. **No device writes in this phase** — every new plugin action is `riskLevel: 'read'`.

**Architecture:** `lancom-lcos` grows one read-only action `wlan.wlc.read` (LCOS CLI `dir -a` over the WLC menu tree, gapReads pattern) → core dispatches it via `dispatchPluginAction()`, normalizes rows with a core-owned mapper into new `wlan_*` tables, stores a baseline snapshot per import, and diffs successive imports into a dedicated `wlan_drift_events` table → webapp extends `Wifi.tsx` with the shared `PageTabs` component (`Scanner` | `Managed WLAN`).

**Tech Stack:** TypeScript; api = Express 5 + drizzle-orm (postgres.js) + jest; webapp = React + TanStack Query + vitest/@testing-library; plugin = SDK `ActionDescriptor`/`ActionResult` over ssh2 PTY CLI (jest, ts-jest); OpenAPI 3.1 + express-openapi-validator; schema applied by `api/src/schemaBootstrap.ts` (`drizzle-kit push` at container boot — additive tables need no migration file).

**Spec:** `docs/superpowers/specs/2026-12-18-wlan-ssid-surface-design.md` (ratified by owner 2026-12-18; §11 decisions Q1–Q5 are binding; Q5 = extend the existing WiFi page).

**Device under test:** WLC_DEMO — LANCOM, LCOS 10.99.0000DEMO, 10.99.0.20, site HQ SampleCorp, managed by the `lancom-lcos` plugin (registry UUID `00000000-0000-4000-8000-000000000006`). Resolve the device UUID at runtime (`get_devices`, filter `name == 'WLC_DEMO'`); never hardcode it.

---

## Global Constraints

- **NO commits without explicit user authorization** (user rule). Commit steps below are gated: stage explicit paths only, **never `git add -A`**. Commit and push are separate authorizations.
- **Work in a dedicated worktree** — the main checkout `/opt/data/UnifiedNetworkManager` is on another session's branch (`feat/gateway-groups-health`, dirty). Never switch branches there.
- **Phase 0 is read-only against devices.** No action may write device config. All new descriptors: `riskLevel: 'read'`. No 2FA in this phase (no device mutation); import is still permission-gated.
- **Never log or store secrets.** WLC logical networks can carry WPA-PSK passphrases (LCOS `Key` column). Parsers must DROP passphrase-like columns; fixtures must be sanitized before they land in the repo; error messages must never embed row payloads. Verify with a grep sweep over all new files.
- **API type changes mirror by hand into `webapp/src/api/client.ts` in the SAME change** (repo has no codegen). Gate with `npx tsc --noEmit` in `api/` and `webapp/`.
- **Every route must exist in `openapi/unified-network-manager.openapi.yaml`** — the OpenApi validator 404s undocumented paths; mount the router after the validator like `networksRouter`. Gate with `npm run validate:openapi` (repo root).
- **Run tests from the package directory** (`cd api && npx jest …`, `cd webapp && npx vitest run …`, `cd plugins/lancom-lcos && npx jest …`), never repo root.
- **DB house style** (see `diagnosticRuns` in `api/src/db/schema.ts`): plain `text('id').primaryKey()` with `uuidv4()`, **no foreign keys**, `jsonb()` columns + casts at use sites, `bigint(…, { mode: 'number' })` for timestamps, `index`/`uniqueIndex` in the table callback.
- **Device scoping:** `/wlan/*` GET routes honor the same device-scope helper `GET /wifi` uses (`allowedDeviceIds()` in `api/src/routes/networks.ts`).
- **Plugin UUID/name literals:** resolve the `lancom-lcos` plugin by NAME (`LANCOM LCOS`) from the `plugins` table at runtime, not by hardcoded UUID in new scripts.
- **Container egress is flaky** (DNS/HTTP retries needed for git/fetch); fixture captures may need retries.
- TDD: every task writes the failing test first, runs it to see FAIL, implements, runs to see PASS.

## Review Focus (owner — please scrutinize)

1. **Drift storage deviates from spec §5 wording.** Spec said drift → `security_events`; that table is the syslog-ingest stream (`pluginId` + `vendorEventId` dedupe, partitioned). Plan uses a dedicated append-only `wlan_drift_events` table (caSecurityAudit pattern) + WiFi-page badge instead. If you want drift surfaced on the Security page later, that's a small follow-up.
2. **One read action instead of §5's five.** Spec §5 listed `wlan.ssids.read` / `wlan.radioprofiles.read` / `wlan.aptable.read` / `wlan.radius.read` / `wlan.profiles.read`. Plan consolidates into a single `wlan.wlc.read` returning all families in one CLI session (~5–10 s instead of ~30 s across five sessions). The data contract is unchanged; future vendors implement the same "return all WLAN config families" shape.
3. **Import = mirror refresh.** Phase-0 canonical tables mirror the controller: each import upserts what the device reports and deletes what it no longer reports; drift = diff vs the previous baseline snapshot. When UNM becomes authority (phase 1), this flips to push semantics.
4. **Permission split:** GETs → existing `wifi:read`; `POST /wlan/import` → new `wifi:write` (no 2FA yet — nothing mutates the device).
5. **Tab shape:** `PageTabs` (the shared Mail/Firewall/Security tab bar) with `Scanner` (existing content, default, untouched) | `Managed WLAN`. Spec §8 flagged tabs-vs-panel as confirm-during-build; PageTabs is the repo's established pattern, so this is the low-risk choice.

## File Structure

**Create:**
- `plugins/lancom-lcos/jest.config.js` — ts-jest config (copy `plugins/lancom-lx/jest.config.js`)
- `plugins/lancom-lcos/test/fixtures/wlc/*.txt` — captured `dir -a` output (SANITIZED) + `CAPTURE-NOTES.md`
- `plugins/lancom-lcos/src/actions/wlanWlc.ts` — `wlan.wlc.read` action + pure parsers
- `plugins/lancom-lcos/src/actions/wlanWlc.test.ts` — parser/action tests against fixtures
- `api/src/wlan/types.ts` — canonical record types + identity helper
- `api/src/wlan/lancomMapper.ts` — plugin details → canonical snapshot
- `api/src/wlan/lancomMapper.test.ts`
- `api/src/wlan/drift.ts` — snapshot diff engine
- `api/src/wlan/import.ts` — import orchestration (dispatch → map → transaction)
- `api/src/wlan/import.test.ts`
- `api/src/routes/wlan.ts` — `/wlan/*` routes + `WLAN_ROUTE_PERMISSIONS`
- `api/src/routes/wlan.permissions.test.ts`
- `webapp/src/components/WifiManagedWlan.tsx` — Managed WLAN tab content
- `webapp/src/pages/Wifi.test.tsx` — page/tab tests

**Modify:**
- `plugins/lancom-lcos/package.json` — jest devDeps + `test` script
- `plugins/lancom-lcos/src/actions/registry.ts` — register new actions in `ALL_ACTIONS`
- `plugins/lancom-lcos/src/index.ts` — `PLUGIN_VERSION` 0.4.0 → 0.5.0 + changelog comment
- `api/src/db/schema.ts` — 5 new tables
- `api/src/auth/permissions.ts` — add `wifi:write`
- `api/src/index.ts` — import + mount `wlanRouter`
- `openapi/unified-network-manager.openapi.yaml` — 4 new paths
- `docs/PERMISSIONS.md` — `wifi:write` row after `wifi:read` (line ~69)
- `webapp/src/api/client.ts` — wlan types + methods (mirror, same change as routes)
- `webapp/src/pages/Wifi.tsx` — PageTabs wrapper + managed tab

---

## Task 0: Workspace setup (worktree)

**Files:** none (git + installs only).

- [ ] In `/opt/data/UnifiedNetworkManager`: `git fetch origin` (retry on failure — egress flaps). Determine default branch: `git symbolic-ref refs/remotes/origin/HEAD` (expect `origin/main`; if it says otherwise, use that).
- [ ] Create worktree from the default branch (NEVER from `feat/gateway-groups-health`): `git worktree add ../UnifiedNetworkManager-wlan-phase0 -b feat/wlan-ssid-phase0 origin/main`.
- [ ] Install deps in the worktree: `cd <worktree>/api && npm ci`, same for `webapp/` and `plugins/lancom-lcos/` (lancom-lcos deps include file: links to `packages/*` — `npm ci` resolves them; if it fails, `npm install` from repo root workspaces per repo convention).
- [ ] Verify baseline: `cd <worktree>/api && npx tsc --noEmit` passes; `cd <worktree>/webapp && npx tsc --noEmit` passes. If baseline is red on `origin/main`, STOP and report — do not build on a broken base.
- [ ] All subsequent tasks run inside `<worktree>`.

---

## Task 1: Capture WLC_DEMO WLAN tables as fixtures

**Consumes:** live WLC_DEMO (read-only CLI), LCOS 10.94 manual extracts at `/opt/data/profiles/unm-dev/cache/scratch/wlc-docs/` (`aa1311527.txt` = per-SSID parameter surface, `aa1409802.txt` = "Command line: Setup > WLAN", `wlan_stations_radius.txt` = `/Setup/WLAN/RADIUS-Accounting/…`).
**Produces:** `plugins/lancom-lcos/test/fixtures/wlc/*.txt` + `CAPTURE-NOTES.md` (authoritative table paths + column layout for Task 2).

Primary route is agent-executable (console ticket minting verified 2026-12-18); fallback below if the WS session fails.

- [ ] Resolve WLC_DEMO device id at runtime via `bin/mcp_client.py` (`get_devices`, filter name `WLC_DEMO`). Never hardcode the UUID.
- [ ] Mint a console ticket: MCP tool `post_devices_id_console` with `{"id": <wlc-demo>, "context": {"kind": "host"}}`. Ticket is single-use, 60 s — mint a fresh one per WS session. **Never print/log the ticket value.**
- [ ] Drive the console WS `ws(s)://<prod-api-base>/v1/devices/<id>/console/ws?ticket=…` (prod API base from `/opt/data/profiles/unm-dev/.env` or webapp config). Protocol: binary frames = raw terminal I/O; text frames = JSON control (`ready`, `resize`, `exit`, `error`); first proxy frame is a hello. Write a small Node script using the `ws` package already present in `plugins/lancom-lcos/node_modules` (script lives in the cache/scratch dir, NOT in the repo). Send commands, wait for prompt echo, capture output. Remember: ticket TTL is 60 s — if the session drops, mint a new ticket and reconnect.
- [ ] Run the discovery sequence (READ-ONLY — `cd`/`dir` only, never `set`):
  ```
  cd /Setup
  dir
  ```
  Identify the WLAN subtree (manual says `Setup > WLAN`; on WLC-mode devices it may be `WLAN` or `WLAN-Management` — record what actually exists). Then:
  ```
  cd /Setup/<WLAN subtree>
  dir
  ```
  List subtables, then `dir -a <table>` for each of the six families (names as they appear on the device): logical WLAN networks, physical WLAN parameters, channel profiles, WLAN profiles, AP table (access point table), RADIUS profiles.
- [ ] Save each raw capture to `plugins/lancom-lcos/test/fixtures/wlc/<table-slug>.txt` (keep the `[N] <column name>` header lines — parsers derive columns from them).
- [ ] **Sanitize before saving:** redact passphrase/Key columns and any PSK-looking values → `REDACTED-PSK`. Sweep every fixture: `grep -rniE 'passphrase|psk|key *=|secret' plugins/lancom-lcos/test/fixtures/wlc/` and eyeball each hit. Fixtures with live secrets MUST NOT be committed.
- [ ] Write `plugins/lancom-lcos/test/fixtures/wlc/CAPTURE-NOTES.md`: exact menu-tree paths (the strings `cliTableRows` will use, relative form like `WLAN/Logical-Networks` — match the `IP-Router/Firewall/Rules` convention from `gapReads.ts`), per-table column order, row counts, firmware version, capture date, and any pager/quirk notes.
- [ ] **Fallback (if the WS route fails twice):** ask the owner to run the same command list in the webapp console (Devices → WLC_DEMO → Shell) and paste output; sanitize identically. Report the blocker honestly — do not hand-write fixtures from the manual (repo rule: fixtures come from the real device).
- [ ] **Commit (gated):** `git add plugins/lancom-lcos/test/fixtures/wlc/` + commit `test(lancom-lcos): WLC_DEMO WLAN config captures as fixtures` — only with explicit owner authorization.

---

## Task 2: `lancom-lcos` — `wlan.wlc.read` action + parsers + jest scaffold

**Consumes:** Task 1 fixtures + `CAPTURE-NOTES.md`; `src/lcosCli.ts` (`LcosCli`, `runLcosCliCommands`, `stripCommandEcho`, `sshCreds`, `NO_SSH_SLOT_ERROR`); `cliTableRows`/`cliTableRowsBatch` from `src/actions/networkIntents.ts`; `ActionDescriptor`/`ActionContext`/`ActionResult` from `src/actions/types.ts`.
**Produces:** action id `wlan.wlc.read` (module `Wireless`, riskLevel `read`) returning `WlcWlanReadDetails`; registered in `ALL_ACTIONS`; plugin jest harness working.

**Action result shape (pin this — the core mapper consumes it):**
```ts
interface WlcLogicalNetwork { name: string; enabled: boolean; hidden: string | null; bands: string[];
  vlanMode: string | null; vlanId: number | null; tunnelMode: string | null; security: string | null;
  wpaVersions: string[]; radiusProfile: string | null; clientIsolation: boolean | null;
  maxClients: number | null; minRssi: number | null; disassocRssi: number | null;
  timeframe: string | null; rawName: string; vendorExt: Record<string, string>; }
interface WlcRadioProfile { name: string; country: string | null; channelProfile: string | null;
  mgmtVlanId: number | null; clientSteering: string | null; txPower: string | null;
  bandsEnabled: string[]; rawName: string; vendorExt: Record<string, string>; }
interface WlcAssignment { targetType: 'ap' | 'default'; targetRef: string; targetLabel: string | null;
  profileName: string; ssidRefs: string[]; radioProfileName: string | null; apActive: boolean; }
interface WlcWlanReadDetails { capturedAt: string;
  logicalNetworks: WlcLogicalNetwork[]; radioProfiles: WlcRadioProfile[]; assignments: WlcAssignment[];
  channelProfiles: string[][]; wlanProfiles: string[][]; radiusProfiles: string[][];
  warnings: string[]; }  // tables that could not be read
```
Passphrase-like columns (LCOS `Key`, anything matching `/pass|psk|secret|key/i` that is not a profile reference) are **dropped by the parsers** and never appear in `vendorExt`.

- [ ] Scaffold jest: create `plugins/lancom-lcos/jest.config.js` (copy `plugins/lancom-lx/jest.config.js` verbatim: ts-jest preset, node env, `roots: ['<rootDir>/src']`, `testMatch: ['**/*.test.ts']`); add `jest`, `ts-jest`, `@types/jest` to devDependencies and `"test": "jest --passWithNoTests"` to scripts in `plugins/lancom-lcos/package.json`; `npm install` in the plugin dir.
- [ ] Write FAILING tests `src/actions/wlanWlc.test.ts` (follow `generic-ssh/src/firewallRules/parse.test.ts` + the canonical-write-path testing conventions — content-dispatched mocked SSH runner, state-aware):
  - parser goldens per family from the real fixtures: row counts, field extraction (name/enabled/bands/VLAN/security/RADIUS profile/max clients/min RSSI…), `vendorExt` capture of unmapped columns;
  - **security assertion:** no output object contains a passphrase-like key or value from the fixture (assert on `JSON.stringify(details)` not matching `/REDACTED-PSK|passphrase/i` and that no `Key`-column value survives);
  - header-line derivation: column order/count taken from the `[N]` header lines, not assumed (gapReads rule);
  - error branches: missing ssh slot → `NO_SSH_SLOT_ERROR` shape; unreadable table → `[]` + entry in `warnings` (batch contract), not a throw;
  - `WLC_TABLE_PATHS` constants equal the paths recorded in `CAPTURE-NOTES.md`.
- [ ] Run `cd plugins/lancom-lcos && npx jest src/actions/wlanWlc.test.ts` — see FAIL (module missing).
- [ ] Implement `src/actions/wlanWlc.ts`:
  - `export const WLC_TABLE_PATHS` from `CAPTURE-NOTES.md`;
  - exported pure parsers `parseWlcLogicalNetworks`, `parseWlcRadioProfiles`, `parseWlcAssignments` (rows-in → typed-out, following `parseFirewallRuleRows` shape in `gapReads.ts`);
  - descriptor `wlan.wlc.read` — `module: 'Wireless'`, `riskLevel: 'read'`, `timeoutMs: 120_000`, empty `inputSchema`; handler: `sshCreds(ctx)` guard → read the six tables via `cliTableRows` (or `cliTableRowsBatch` if it saves sessions — check its signature in `networkIntents.ts`) → parsers → `WlcWlanReadDetails`. Doc comment must distinguish it from the existing status-plane `wlan.networks.read`/`wlan.radios.read` (SNMP MIB).
- [ ] Register: spread `...WLC_WLAN_ACTIONS` into `ALL_ACTIONS` in `src/actions/registry.ts`; bump `PLUGIN_VERSION` to `'0.5.0'` in `src/index.ts` + add the changelog line to the version-history comment block (mirror the existing entry style); sync `version` in `package.json`.
- [ ] Run `cd plugins/lancom-lcos && npx jest` — see PASS; `npx tsc --noEmit` clean.
- [ ] **Commit (gated):** explicit paths (`jest.config.js`, `package.json`, `src/actions/wlanWlc.ts`, `src/actions/wlanWlc.test.ts`, `src/actions/registry.ts`, `src/index.ts`) + `feat(lancom-lcos): wlan.wlc.read — read-only WLC WLAN config tables (phase 0)`.

---

## Task 3: Core schema — `wlan_*` tables

**Consumes:** Task 2 result shape. **Produces:** five drizzle tables in `api/src/db/schema.ts` (applied by `schemaBootstrap.ts` drizzle-kit push at boot — no migration file).

Pin these columns exactly (house style = `diagnosticRuns`: text ids, no FKs, jsonb + casts, bigint ts):

- [ ] `wlanSsids` (`wlan_ssids`): `id` text pk; `deviceId` text notNull; `vendorSsidId` text notNull (`wlan:lancom-lcos:logical-network:<name>`); `name` text notNull; `enabled` boolean notNull default true; `hidden` text; `bands` jsonb; `vlanMode` text; `vlanId` integer; `tunnelMode` text; `security` text; `wpaVersions` jsonb; `radiusProfile` text; `clientIsolation` boolean; `maxClients` integer; `minRssi` integer; `disassocRssi` integer; `timeframe` text; `rawName` text; `vendorExt` jsonb; `importedAt` bigint notNull; `updatedAt` bigint notNull. Index `deviceId`; unique `(deviceId, vendorSsidId)`.
- [ ] `wlanRadioProfiles` (`wlan_radio_profiles`): `id`; `deviceId`; `name` notNull; `country` text; `channelProfile` text; `mgmtVlanId` integer; `clientSteering` text; `txPower` text; `bandsEnabled` jsonb; `rawName` text; `vendorExt` jsonb; `importedAt` bigint. Unique `(deviceId, name)`; index `deviceId`.
- [ ] `wlanAssignments` (`wlan_assignments`): `id`; `deviceId`; `targetType` text notNull (`ap`|`default`); `targetRef` text notNull (AP MAC or `default`); `targetLabel` text; `profileName` text notNull; `ssidRefs` jsonb; `radioProfileName` text; `apActive` boolean; `importedAt` bigint. Unique `(deviceId, targetType, targetRef)`; index `deviceId`.
- [ ] `wlanImports` (`wlan_imports`): `id`; `deviceId` notNull; `importedAt` bigint notNull; `importedBy` text; `status` text notNull (`ok`|`failed`); `counts` jsonb; `snapshot` jsonb (full canonical payload = drift baseline); `drift` jsonb (summary `{added, removed, changed, total}`); `error` text. Index `(deviceId, importedAt desc)`.
- [ ] `wlanDriftEvents` (`wlan_drift_events`): `id`; `tsMs` bigint notNull; `deviceId` notNull; `importId` text notNull; `kind` text notNull (`added`|`removed`|`changed`); `objectType` text notNull (`ssid`|`radioProfile`|`assignment`); `objectName` text notNull; `field` text; `before` text; `after` text. Index `(deviceId, tsMs desc)`. Append-only — never updated.
- [ ] `cd api && npx tsc --noEmit` — clean.
- [ ] **Commit (gated):** `git add api/src/db/schema.ts` + `feat(api): wlan_* schema — canonical SSID/radio/assignment store, import snapshots, drift events`.

---

## Task 4: Canonical types + LANCOM mapper

**Consumes:** Task 2 `WlcWlanReadDetails`; Task 3 tables. **Produces:** `api/src/wlan/types.ts`, `api/src/wlan/lancomMapper.ts` (+ tests).

- [ ] `types.ts`: `WlanSsidRecord`, `WlanRadioProfileRecord`, `WlanAssignmentRecord` (field-for-field the Task 3 columns minus id/deviceId/timestamps); `WlanConfigSnapshot { deviceId, source: 'wlan.wlc.read', capturedAt, ssids, radioProfiles, assignments }`; `WlanDriftDiff { added: DriftItem[]; removed: DriftItem[]; changed: { objectType, objectName, field, before, after }[]; total: number }`; `wlanVendorSsidId(plugin: string, objectType: string, vendorName: string): string` → `` `wlan:${plugin}:${objectType}:${vendorName}` `` (spec §5 identity convention — read-emitted id == the id a future write path would parse).
- [ ] Write FAILING `lancomMapper.test.ts` with inline minimal row samples **derived from the Task 1 captures** (small literals in the test, not fixture-file imports — avoids cross-package coupling; note the provenance in a comment):
  - full mapping happy path (each family);
  - identity stability: same input → same `vendorSsidId`s; renamed SSID → different id (delete+add, not update);
  - **security:** mapper output for input containing a passphrase-like key drops it (defensive — parser already strips, mapper asserts);
  - malformed/short rows tolerated (skip + no throw);
  - empty families → empty arrays, not undefined.
- [ ] Run `cd api && npx jest src/wlan/lancomMapper.test.ts` — see FAIL.
- [ ] Implement `lancomMapper.ts`: `mapWlcReadDetails(deviceId: string, details: WlcWlanReadDetails): WlanConfigSnapshot` — WLC logical network → `WlanSsidRecord` (id = `wlanVendorSsidId('lancom-lcos', 'logical-network', name)`); physical/radio → `WlanRadioProfileRecord`; AP table + WLAN profiles → `WlanAssignmentRecord`s (`ssidRefs` = ordered logical-network vendorSsidIds referenced by the WLAN profile; unlisted-AP default row → `targetType: 'default'`). Unknown columns → `vendorExt`. Field semantics per spec §3.1 / `aa1311527.txt`.
- [ ] Run — see PASS; `npx tsc --noEmit` clean.
- [ ] **Commit (gated):** `git add api/src/wlan/types.ts api/src/wlan/lancomMapper.ts api/src/wlan/lancomMapper.test.ts` + `feat(api): canonical WLAN types + LANCOM mapper`.

---

## Task 5: Import service + drift engine

**Consumes:** Tasks 3–4; `dispatchPluginAction(deviceId, pluginId, actionId, input, timeoutMs)` from `api/src/utils/pluginDispatch.ts` (best-effort `{ ok, result }`, never throws). **Produces:** `api/src/wlan/drift.ts`, `api/src/wlan/import.ts` (+ tests).

- [ ] `drift.ts`: `diffSnapshots(prev: WlanConfigSnapshot, next: WlanConfigSnapshot): WlanDriftDiff` — added/removed by identity id; changed = field-level diff for matching ids (skip `importedAt`/`updatedAt`/`capturedAt`); first import (no prev) → everything `added`.
- [ ] Write FAILING `import.test.ts` (`jest.mock('../../utils/pluginDispatch')` house pattern; `jest.mock('uuid')` if the module graph needs it — see `diagnostics.permissions.test.ts`):
  - success: dispatch ok → snapshot stored, canonical rows upserted, rows absent from the new read deleted for that device, `wlanImports` row `status: 'ok'` with counts + drift summary;
  - second import with a changed SSID → `wlanDriftEvents` rows with kind/field/before/after;
  - dispatch `ok: false` → `status: 'failed'` + `error` set, canonical tables UNTOUCHED (all-or-nothing);
  - dispatch ok but empty `logicalNetworks` AND empty families → treated as failed (guard against a broken read wiping the mirror);
  - concurrent import for the same device → second call rejected while the first is in flight (in-flight guard keyed by deviceId);
  - error text contains no row payloads (assert no fixture-derived secret strings in stored error).
- [ ] Run — see FAIL.
- [ ] Implement `import.ts`: `runWlanImport({ deviceId, actor }): Promise<WlanImportSummary>` —
  1. in-flight guard (module-level `Map<string, Promise>`; reject duplicates);
  2. resolve the `lancom-lcos` plugin by NAME from `plugins` table (fail with clear error if the device has no assignment);
  3. `dispatchPluginAction(deviceId, pluginId, 'wlan.wlc.read', {}, 120_000)`;
  4. `mapWlcReadDetails` → transaction: upsert families, delete stale rows for the device, insert `wlanImports` (snapshot = full canonical payload), insert `wlanDriftEvents` from `diffSnapshots(prevSnapshot, next)`;
  5. return `{ importId, status, counts, drift, capturedAt }`. Log counts/names only — never payloads.
- [ ] Run — see PASS; `npx tsc --noEmit` clean.
- [ ] **Commit (gated):** `git add api/src/wlan/drift.ts api/src/wlan/import.ts api/src/wlan/import.test.ts` + `feat(api): WLAN import service + drift engine`.

---

## Task 6: `/wlan` routes + permission + OpenAPI + client mirror

**Consumes:** Tasks 4–5. **Produces:** `api/src/routes/wlan.ts`, `wifi:write` permission, 4 OpenAPI paths, webapp client mirror.

- [ ] `api/src/auth/permissions.ts`: add to `PERMISSION_DESCRIPTIONS` — `'wifi:write': 'Import WLAN configuration from controllers into the UNM registry (phase 0: import + drift; device-side changes go through the plan/config workflow)'`. Add the matching row to `docs/PERMISSIONS.md` after `wifi:read` (~line 69): `` | `wifi:write` | Import WLAN configuration from controllers (Managed WLAN tab) | ``.
- [ ] `api/src/routes/wlan.ts` — export the gate map first (DIAGNOSTIC_ROUTE_PERMISSIONS pattern, so it is unit-testable):
  ```ts
  export const WLAN_ROUTE_PERMISSIONS = {
    overview: 'wifi:read', imports: 'wifi:read', drift: 'wifi:read', import: 'wifi:write',
  } as const;
  ```
  Routes (all `requireAuth` + `requirePermission(WLAN_ROUTE_PERMISSIONS.x)` + device-scope like `GET /wifi`):
  - `GET /wlan/overview?deviceId=` → `{ ssids, radioProfiles, assignments, lastImport (summary or null), driftSummary }`;
  - `GET /wlan/imports?deviceId=&limit=10` → import history (id, importedAt, importedBy, status, counts, drift.total);
  - `GET /wlan/drift?deviceId=&limit=50` → drift events newest-first;
  - `POST /wlan/import { deviceId }` → `runWlanImport` (409-shape error while an import for the device is in flight).
- [ ] Write FAILING `wlan.permissions.test.ts`: pin the map keys/values (exactly the four routes above), `jest.mock('uuid')` house pattern so the module graph loads.
- [ ] Run `cd api && npx jest src/routes/wlan.permissions.test.ts` — see FAIL, then implement the router until PASS.
- [ ] Mount: `api/src/index.ts` — import `wlanRouter` and `api.use(wlanRouter)` next to `networksRouter` (after the OpenApi validator, ~line 338).
- [ ] OpenAPI: add `/wlan/overview`, `/wlan/imports`, `/wlan/drift`, `/wlan/import` to `openapi/unified-network-manager.openapi.yaml` following the neighboring `/wifi` entry conventions (responses + `401` + `403`; schemas for the response shapes — keep them loose where the repo does). Run `npm run validate-openapi`… exact script name from root `package.json` (the `validate:openapi` / `validate-openapi.cjs` pair) — must pass.
- [ ] Webapp mirror (`webapp/src/api/client.ts`, SAME change): types `WlanSsidRecord`, `WlanRadioProfileRecord`, `WlanAssignmentRecord`, `WlanImportSummary`, `WlanDriftEvent`, `WlanOverview` near the `WifiOverview` block (~line 2622); methods `wlanOverview`, `wlanImports`, `wlanDrift`, `wlanImport` near the `wifi:` method (~line 5653), following the existing `apiFetch` style. `cd webapp && npx tsc --noEmit` clean; `cd api && npx tsc --noEmit` clean.
- [ ] **Commit (gated):** explicit paths (routes, permissions.ts, index.ts, PERMISSIONS.md, openapi yaml, client.ts, test) + `feat(api,webapp): /wlan routes + wifi:write permission + client mirror`.

---

## Task 7: Web UI — extend the WiFi page (Managed WLAN tab)

**Consumes:** Task 6 client methods. **Produces:** tabbed `Wifi.tsx` + `WifiManagedWlan.tsx` + page tests.

- [ ] `webapp/src/pages/Wifi.tsx`: add `PageTabs` (from `../components/PageTabs`) at the top — tabs `[{ id: 'scanner', label: 'Scanner', icon: <Radar …/> }, { id: 'managed', label: 'Managed WLAN', count: <ssid count>, loading: <query loading> }]`; `useState<'scanner'|'managed'>('scanner')`. Wrap ALL existing content (SSID table, spectrum, neighbor list, splitters) in `{tab === 'scanner' && (…existing JSX unchanged…)}` so the Scanner tab is byte-identical in behavior. Pass per-tab `actions` where the repo pattern puts them (see `Firewall.tsx` ~line 1007).
- [ ] Create `webapp/src/components/WifiManagedWlan.tsx`:
  - header: last import time + importer + `Import from controller` button gated on `can('wifi:write')` (`import { can } from '../auth/permissions'` — same as `DeviceConfig.tsx` line 34); drift badge from `lastImport.drift.total` ("N changes since previous import");
  - Managed SSID `DataTable` (same component/config style as the scanner table in `Wifi.tsx`, distinct `storageKey`): columns Name / Bands / Security / VLAN / RADIUS profile / Max clients / Enabled; row click → detail dialog with every canonical field + `vendorExt` accordion;
  - collapsible sections (page's existing idiom): Radio profiles table; AP assignments matrix (target → WLAN profile → SSID refs); recent imports list (status, counts, drift.total, time);
  - queries: `useQuery(['wlan-overview', deviceId?])`, `['wlan-imports']`, `['wlan-drift']`; import = `useMutation(api.wlanImport)` invalidating all three; empty state: "No WLAN config imported yet — run an import to mirror the controller."
- [ ] Write FAILING `webapp/src/pages/Wifi.test.tsx` following `Routes.test.tsx` exactly (jsdom pragma, mock `../components/Layout`, partial-mock `../api/client` adding `wlanOverview/wlanImport/…` fns, QueryClientProvider, ResizeObserver shim): default tab renders the scanner table; switching to Managed renders the SSID table from mocked `wlanOverview`; import button absent when `can('wifi:write')` is false (mock `../auth/permissions` — check how `DeviceDiagnosticsSection.test.tsx` gates permission-dependent UI and mirror it); empty state renders.
- [ ] Run `cd webapp && npx vitest run src/pages/Wifi.test.tsx` — see FAIL, implement until PASS; then `npx vitest run` (full suite) + `npx tsc --noEmit` clean.
- [ ] **Commit (gated):** explicit paths + `feat(webapp): WiFi page — Managed WLAN tab (import, drift badge, read-only tables)`.

---

## Task 8: Integration verification (gated — owner go-ahead required)

**Consumes:** everything above. **Produces:** verification report; deploy ONLY with explicit owner authorization.

- [ ] Full gates from the worktree: `cd api && npx jest && npx tsc --noEmit`; `cd webapp && npx vitest run && npx tsc --noEmit`; `cd plugins/lancom-lcos && npx jest && npx tsc --noEmit`; root `npm run validate:openapi` (exact script name); secret sweep: `grep -rniE 'passphrase|REDACTED-PSK' ` over all new/changed files returns only the intentional sanitizer assertions.
- [ ] Live smoke (READ-ONLY against WLC_DEMO; requires owner authorization to deploy): prefer the dev stack (`unm-dev-stack` skill, agent-vm01) IF it can reach 10.99.0.20 — otherwise stage per `unm-release-prod` skill with owner sign-off. Run one import of WLC_DEMO; verify: row counts match `CAPTURE-NOTES.md`, first import = everything "added" vs no baseline (verify the summary renders sensibly — its total reflects the added-object count, not 0), second import reports `total: 0` drift, UI tabs render, no passphrase material anywhere in DB rows or logs.
- [ ] Report results to the owner; commit/push only on explicit instruction (separate authorizations).

---

## Out of scope (phase 0 — do NOT build)

Device-side WLAN writes (phase 1, plan-gated `configs:apply` + 2FA), scheduled/periodic drift worker (phase 0 drift is import-triggered), Mikrotik CAPsMAN/OpenWrt adapters (phase 2), `.mobileconfig` generator (`docs/superpowers/specs/2026-12-18-wifi-mobileconfig-design.md`, parked), Security-page drift surfacing, WLC HA/clustering.