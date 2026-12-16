# RADIUS Auth-Failure Diagnostics: Inventory Enrichment — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Join RADIUS auth-log rows and failure notifications against UNM inventory (documented hosts, live hosts, WiFi client certs, NAS clients) so a failed login identifies the device instead of showing a bare MAC.

**Architecture:** Read-time join only — a new shared helper `api/src/radius/authEnrich.ts` batch-resolves inventory identity per row (documented-host MACs → live-host MAC → cert CN/name → NAS name, first match wins) and is consumed by the auth-log routes (all three response shapes) and the radiusMonitor worker's two reject-notification sites. No schema changes, no FreeRADIUS-side changes, zero auth-path latency; every lookup is individually guarded so any failure degrades to today's MAC-only output.

**Tech Stack:** TypeScript (Express API, Drizzle ORM + raw `pg` pool), React webapp, Jest (api — colocated, `jest.mock` house style), Vitest (webapp), OpenAPI 3 spec + `validate-openapi.cjs`.

**Spec:** `docs/superpowers/specs/2026-12-15-radius-auth-enrichment.md` (committed at setup; source currently `cache/scratch/radius-auth-enrichment-design.md`, user-approved 2026-12-15)

**Branch:** `feat/radius-auth-enrich` from `main` @ `747bae1`, fresh worktree (superpowers:using-git-worktrees). Setup commit: spec + this plan under `docs/superpowers/` (commit authorized via execution approval).

## Global Constraints

- No DB schema migrations. No changes to FreeRADIUS-side rendering (`radiusRender.ts` output, `radius-auth-log.sh` argv contract, `radius/entrypoint.sh` frozen). The new helper lives in `api/src/radius/` but must not alter existing files there.
- The helper never throws: every inventory lookup is individually try/catch'd → that source contributes null (`console.warn('authEnrich: <source> lookup failed:', err.message)`); assembly is pure JS. Routes and notifications must be unaffected by enrichment failure.
- Frozen semantics: dedupeKeys (`radius:auth-fail:${username}`, `radius:slave-auth-fail:${target.id}:${username}`), refire windows, probe exclusion, retention deletes, notification severity/source/context payloads, and the skip filter for empty/probe usernames (`radiusMonitor.ts:459` local, `:295` slave). Notification titles stay username-based.
- Enrichment fields are additive and nullable; the legacy (non-paged) auth-log response mode keeps working for existing callers.
- Batched lookups only — never per-row queries. Raw SQL: double-quote every camelCase identifier (Postgres folds unquoted).
- Changed response schemas MUST be documented in `openapi/unified-network-manager.openapi.yaml` (`RadiusAuthLogRow`); `node validate-openapi.cjs` + `api/src/openapi.specCompile.test.ts` must pass.
- Git hygiene: stage explicit paths (never `git add -A`); one commit per task as specified; no force-push; conflicts resolved via `git merge origin/main` into the branch.
- E2E verification on the dev VM stack only (ssh `devvm` permitted; production = user's TrueNAS, never written to, reads only if ever needed).
- `cd api && npx tsc --noEmit -p tsconfig.json` clean after every API task; `cd webapp && npx tsc --noEmit` clean after the webapp task.

## Review Focus

1. **MAC format variants** — APs may send `MAC:SSID` suffixes, dashes, or uppercase; rows must enrich or degrade to null, never mis-join or throw. → Pinned by Task 1 `normalizeClientMac` + batch tests.
2. **Inventory lookup failure mid-request** (DB error on one source) — routes still return 200 with null enrichment; the worker still notifies. → Pinned by Task 1 degradation tests (never-throws contract).
3. **Empty/unusual username** (EAP-TLS identity variance; notify paths skip empty usernames) — cert join misses gracefully; skip filters unchanged. → Pinned by Task 1 empty-username test; Task 3 must not alter the filters.
4. **Reject burst vs refire/dedupe state under batched emit** — no duplicate or lost notifications; `lastFailNotifyAt` still updated in-loop before emit, as today. → Task 3 restructure keeps filter/state order identical (reviewer gate); Task 5 e2e proves a real reject notifies exactly once, enriched.
5. **All three response shapes enriched** — paged envelope (webapp), legacy plain array (scripts), slave-events envelope. → Pinned by Task 2 route tests (all three shapes + internal-field stripping) and Task 5 curl of both auth-log modes.

## File Structure

- Create: `api/src/radius/authEnrich.ts` — MAC normalization, batched lookups, join priority, notification-text assembly.
- Create: `api/src/radius/authEnrich.test.ts` — unit tests (house style: `jest.mock('../db')` pool mock, SQL-substring routing).
- Create: `api/src/routes/radius.authEnrich.test.ts` — route wiring tests (house style: exported handler seams + fake req/res, per `routes/diagnostics.runs.test.ts`).
- Modify: `api/src/routes/radius.ts` — export `authLogHandler`/`slaveEventsHandler` seams; enrich all response shapes; strip internal fields.
- Modify: `api/src/workers/radiusMonitor.ts` — batch enrichment at both reject-notify sites; text via `buildRejectNotification`.
- Modify: `openapi/unified-network-manager.openapi.yaml:17817-17826` — `RadiusAuthLogRow` + 4 nullable properties (feeds auth-log array, paged rows, and slave events via the existing `$ref`s at :5569/:12419).
- Modify: `webapp/src/api/client.ts:3242-3249` — `RadiusAuthLogRow` + 4 optional fields.
- Modify: `webapp/src/pages/Radius.tsx` — shared `clientColumn` + NAS-name append in `logColumns` (:1181-1210) and `eventColumns` (:1373-1402).

---

### Task 1: Enrichment helper (`authEnrich.ts`)

**Files:**
- Create: `api/src/radius/authEnrich.ts`
- Test: `api/src/radius/authEnrich.test.ts`

**Interfaces:**
- Consumes: `pool` from `../db` (node-postgres, same import `workers/radiusMonitor.ts` uses).
- Produces (Tasks 2–3 consume these exactly):

```ts
export type ClientKind = 'documented-host' | 'live-host' | 'cert';

/** Public enrichment shape — exactly what API responses carry. */
export interface AuthEnrichment {
  clientName: string | null;
  clientKind: ClientKind | null;
  clientDetail: string | null;
  nasName: string | null;
}

/** Internal extras for notification text assembly (NOT sent to clients; routes strip). */
export interface AuthMatch extends AuthEnrichment {
  site: string | null;         // resolved site name (documented + live hosts)
  source: string | null;       // live-host discovery source (arp|ndp|dhcp|wlan|mac)
  deviceName: string | null;   // live-host device name
}

export interface EnrichableRow {
  username?: string | null;
  calledStationId?: string | null;
  callingStationId?: string | null;
}

export function normalizeClientMac(value: string | null | undefined): string | null;
export function enrichmentSummary(e: AuthMatch): string | null;

export interface RejectNotificationParts {
  username: string;
  calledStationId: string | null;
  callingStationId: string | null;
  authdateText: string;            // caller-formatted: ISO for local scan, String(authdate) for slave
  enrichment: AuthMatch;
  slaveName?: string | null;       // set => slave variant
}
export function buildRejectNotification(p: RejectNotificationParts): { title: string; message: string };

export async function enrichAuthRows<T extends EnrichableRow>(rows: T[]): Promise<Array<T & AuthMatch>>;
```

- [ ] **Step 1: Write the failing test** — `api/src/radius/authEnrich.test.ts`. House style (per `deviceDiagnostics.test.ts`): mock the db module, route fixture rows by SQL substring.

```ts
jest.mock('../db', () => ({ pool: { query: jest.fn() } }));
import { pool } from '../db';
import { normalizeClientMac, enrichmentSummary, buildRejectNotification, enrichAuthRows, AuthMatch } from './authEnrich';
const q = pool.query as jest.Mock;

// fixtures (prod-shaped)
const DOC = { id: 'h1', friendlyName: 'kiris-laptop', dnsNames: '["laptop.lan"]', description: 'Work laptop',
  siteId: 's1', tags: '["work"]', macs: '["aa:bb:cc:dd:ee:01"]', isActive: true };
const LIVE = { mac: 'aa:bb:cc:dd:ee:02', hostname: 'pixel-9', ip: '10.0.0.5', source: 'wlan', deviceId: 'd1' };
const DEV = { id: 'd1', name: 'AP-Lobby', siteId: 's2' };
const S1 = { id: 's1', name: 'Office' }; const S2 = { id: 's2', name: 'Home' };
const CERT = { cn: 'kiris-laptop', name: 'kiris-laptop', status: 'issued' };
const NAS = { name: 'Lobby-AP', ip: '10.99.0.1' };

/** Route mock responses by SQL fragment; default empty. */
function route(fixtures: Record<string, any[]>) {
  q.mockImplementation(async (sql: string) => {
    for (const frag of Object.keys(fixtures)) if (sql.includes(frag)) return { rows: fixtures[frag] };
    return { rows: [] };
  });
}
const ALL = () => route({ 'FROM documented_hosts': [DOC], 'documented_host_ips': [], 'FROM hosts': [LIVE],
  'FROM devices': [DEV], 'FROM sites': [S1, S2], 'wifi_client_certs': [CERT], 'radius_nas_clients': [NAS] });
```

Test cases (name → key assertions; write each as `it(...)`):

1. `normalizeClientMac: colon form lowercased` — `'AA:BB:CC:DD:EE:FF'` → `'aa:bb:cc:dd:ee:ff'`.
2. `normalizeClientMac: dash form converted` — `'aa-bb-cc-dd-ee-ff'` → `'aa:bb:cc:dd:ee:ff'`.
3. `normalizeClientMac: SSID suffix stripped` — `'aa:bb:cc:dd:ee:ff:KIRGUSNET'` → `'aa:bb:cc:dd:ee:ff'`.
4. `normalizeClientMac: garbage/null rejected` — `'hello'`, `null`, `undefined`, `'aa:bb:cc:dd:ee'` (10 hex) → all `null`.
5. `documented host wins over live host and cert` — ALL(); row `{username: 'someone', calledStationId: '10.99.0.1', callingStationId: 'AA:BB:CC:DD:EE:01'}` → `{clientName: 'kiris-laptop', clientKind: 'documented-host', clientDetail: 'Work laptop · Site: Office · work', nasName: 'Lobby-AP', site: 'Office'}`.
6. `documented host without friendlyName falls back to first dnsName` — DOC with `friendlyName: null` → `clientName === 'laptop.lan'`.
7. `retired documented host is marked in detail` — DOC `isActive: false` → `clientDetail` contains `'retired'`.
8. `live host used when no documented match` — ALL(); `callingStationId: 'aa:bb:cc:dd:ee:02'` → `{clientName: 'pixel-9', clientKind: 'live-host', clientDetail: 'via wlan on AP-Lobby · Site: Home', source: 'wlan', deviceName: 'AP-Lobby'}`.
9. `live host without hostname falls through to cert` — LIVE `hostname: null`; row username `'kiris-laptop'`, no MAC match → `{clientKind: 'cert', clientName: 'kiris-laptop', clientDetail: 'enrolled'}`.
10. `cert match by name; revoked marked` — cert row matched via `name` (cn differs) → `clientKind: 'cert'`; `status: 'revoked'` → `clientDetail === 'enrolled — REVOKED'`.
11. `nasName resolves by ip and by name, case-insensitive` — calledStationId `'10.99.0.1'` → `'Lobby-AP'`; `'lobby-ap'` → `'Lobby-AP'`; `'1.2.3.4'` → `null`.
12. `all lookups failing degrades to nulls and never throws` — `q.mockRejectedValue(new Error('db down'))` → resolves; every row's client fields + nasName all `null`; `console.warn` called.
13. `partial failure keeps other sources` — only `'FROM documented_hosts'` rejects; cert/live/nas still enrich.
14. `batch: one query per source, shared MAC matched once` — two rows sharing `callingStationId` → `q` called exactly once with a SQL containing `'FROM hosts'`, params contain the MAC once; both rows get the same `clientName`.
15. `empty inputs skip queries` — row with no MAC/username/calledStationId → `q` never called with `'FROM hosts'`/`'wifi_client_certs'`; result row enrichment all null.
16. `enrichmentSummary: exact strings` — documented+site → `"kiris-laptop" [documented host, Office]`; documented no site → `"kiris-laptop" [documented host]`; live → `"pixel-9" [discovered host, via wlan on AP-Lobby]`; cert → `"kiris-laptop" [client cert]`; null kind → `null`.
17. `buildRejectNotification: local variant` — parts `{username: 'kiris-laptop', calledStationId: '10.99.0.1', callingStationId: 'aa:bb:cc:dd:ee:01', authdateText: '2026-12-15T10:00:00.000Z', enrichment: <documented match w/ site 'Office', nasName 'Lobby-AP'>}` → title `'Failed RADIUS login: kiris-laptop'`; message exactly `'EAP-TLS authentication was REJECTED from NAS 10.99.0.1 "Lobby-AP" (client aa:bb:cc:dd:ee:01 → "kiris-laptop" [documented host, Office]) at 2026-12-15T10:00:00.000Z. Repeated rejects for the same user are deduplicated.'`. With enrichment all-null → message has no `→` clause and no NAS name: `'EAP-TLS authentication was REJECTED from NAS 10.99.0.1 (client aa:bb:cc:dd:ee:01) at 2026-12-15T10:00:00.000Z. Repeated rejects for the same user are deduplicated.'`.
18. `buildRejectNotification: slave variant` — `slaveName: 'slave-1'` → title `'Failed RADIUS login on slave "slave-1": kiris-laptop'`; message contains `' on failover slave "slave-1".'` before the dedupe sentence.
19. `enrichAuthRows: empty array` → `[]`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd api && npx jest src/radius/authEnrich.test.ts`
Expected: FAIL — cannot find module `./authEnrich`.

- [ ] **Step 3: Implement `api/src/radius/authEnrich.ts`**

`normalizeClientMac`: `value?.match(/([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}/)?.[0]` → lowercase → `-`→`:`; else `null`.

`enrichAuthRows(rows)`: collect distinct normalized MACs, distinct non-empty usernames (lowercased), then run these queries — each in its own try/catch (warn + treat as empty), each skipped when its input set is empty:

| # | SQL (parameterized, `$n`) | Output |
|---|---|---|
| 1 | `SELECT id, "friendlyName", "dnsNames", description, "siteId", tags, macs, "isActive" FROM documented_hosts` (full load — user-curated, bounded) | parse `macs`/`dnsNames`/`tags` JSON per row (try/catch, skip bad) → `docById: Map<id, DocRec>` + `docByMac: Map<macNorm, DocRec>` |
| 2 | `SELECT "hostId", mac FROM documented_host_ips WHERE mac IS NOT NULL` (full load) | applied after #1: `docByMac.set(macNorm, docById.get(hostId))` — ips rows win collisions (more specific) |
| 3 | `SELECT mac, hostname, ip, source, "deviceId" FROM hosts WHERE lower(replace(mac, '-', ':')) = ANY($1::text[])` (form-agnostic expression — `hosts.mac` storage form unverified; table bounded by 24h sweep) | `liveByMac: Map<macNorm, {hostname, ip, source, deviceId}>` (key = `normalizeClientMac(row.mac)`) |
| 4 | `SELECT id, name, "siteId" FROM devices WHERE id = ANY($1::text[])` (distinct deviceIds from #3) | `devById` |
| 5 | `SELECT id, name FROM sites WHERE id = ANY($1::text[])` (distinct siteIds from #1/#2/#4) | `siteById` |
| 6 | `SELECT cn, name, status FROM wifi_client_certs WHERE lower(cn) = ANY($1::text[]) OR lower(name) = ANY($1::text[])` (lowercased usernames) | `certByName`: `name` entries set first, then `cn` entries (cn wins collisions) → `{name, status}` |
| 7 | `SELECT name, ip FROM radius_nas_clients` (full load — few rows) | `nasByIp` + `nasByName`, lowercased keys, null names skipped |

Join per row (first match wins):
1. `macNorm = normalizeClientMac(row.callingStationId)`; `docByMac.has(macNorm)` → documented: `clientName = rec.friendlyName || rec.dnsNames?.[0] || null`; if `clientName` null → fall through. `site = siteById.get(rec.siteId)?.name ?? null`. `clientDetail = [description, site ? `Site: ${site}` : null, tags?.length ? tags.join(', ') : null, rec.isActive === false ? 'retired' : null].filter(Boolean).join(' · ') || null`.
2. else `liveByMac.has(macNorm)` && `hostname` non-null → live: `clientName = hostname`; `deviceName = devById.get(deviceId)?.name ?? null`; `site` via device's siteId; `clientDetail = [`via ${source}`, `deviceName ? `on ${deviceName}` : null, site ? `Site: ${site}` : null].filter(Boolean).join(' · ')`.
3. else `username` non-empty && `certByName.has(username.toLowerCase())` → cert: `clientName = rec.name`; `clientDetail = rec.status === 'revoked' ? 'enrolled — REVOKED' : 'enrolled'`.
4. else all client fields null.

`nasName` (independent of client match): `nasByIp.get(calledStationId?.toLowerCase()) ?? nasByName.get(same) ?? null`. Unmatched rows: `site/source/deviceName = null`.

`enrichmentSummary(e)`: null when `!e.clientName || !e.clientKind`; else documented → `"${clientName}" [documented host${site ? `, ${site}` : ''}]`; live → `"${clientName}" [discovered host${source ? `, via ${source}${deviceName ? ` on ${deviceName}` : ''}` : ''}]`; cert → `"${clientName}" [client cert]`.

`buildRejectNotification(p)`: exact strings from test 17/18 — title `slaveName ? `Failed RADIUS login on slave "${slaveName}": ${username}` : `Failed RADIUS login: ${username}``; message = `EAP-TLS authentication was REJECTED` + (`calledStationId` ? ` from NAS ${calledStationId}${nasName ? ` "${nasName}"` : ''}` : '') + (`callingStationId` ? ` (client ${callingStationId}${summary ? ` → ${summary}` : ''})` : '') + ` at ${authdateText}` + (`slaveName` ? ` on failover slave "${slaveName}"` : '') + `. Repeated rejects for the same user are deduplicated.` where `summary = enrichmentSummary(p.enrichment)`, `nasName = p.enrichment.nasName`.

`enrichAuthRows` never throws: queries individually caught; assembly pure. Return `rows.map((row, i) => ({ ...row, ...match }))`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd api && npx jest src/radius/authEnrich.test.ts`
Expected: PASS (19 tests).

- [ ] **Step 5: Typecheck**

Run: `cd api && npx tsc --noEmit -p tsconfig.json` — Expected: clean.

- [ ] **Step 6: Commit**

```bash
git add api/src/radius/authEnrich.ts api/src/radius/authEnrich.test.ts
git commit -m "feat(api): shared inventory-enrichment helper for RADIUS auth diagnostics"
```

---

### Task 2: Route wiring + OpenAPI spec

**Files:**
- Modify: `api/src/routes/radius.ts` — extract handler seams at `:220-262` (auth-log) and `:338-380` (slave events); import `enrichAuthRows` from `../radius/authEnrich`.
- Modify: `openapi/unified-network-manager.openapi.yaml:17825` — insert 4 properties into `RadiusAuthLogRow` (after `callingStationId`, before `authdate`).
- Test: `api/src/routes/radius.authEnrich.test.ts` (new).

**Interfaces:**
- Consumes: `enrichAuthRows<T extends EnrichableRow>(rows: T[]): Promise<Array<T & AuthMatch>>` (Task 1); `AuthMatch` internal fields `site`/`source`/`deviceName` (stripped before sending).
- Produces: exported `authLogHandler(req, res)` + `slaveEventsHandler(req, res)` (router keeps `requireAuth` + `requirePermission('radius:read')` middleware on the `router.get` lines); response rows carry `clientName`/`clientKind`/`clientDetail`/`nasName` and NOT `site`/`source`/`deviceName`.

- [ ] **Step 1: Write the failing test** — `api/src/routes/radius.authEnrich.test.ts`, house pattern per `routes/diagnostics.runs.test.ts` (no supertest; exported seams + fake req/res; mock `uuid` — the router graph reaches it via auth middleware).

```ts
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));
jest.mock('../db', () => ({ pool: { query: jest.fn() }, db: { query: { /* per handler's actual reads — see radius.ts */ } } }));
jest.mock('../radius/authEnrich', () => ({
  enrichAuthRows: jest.fn(async (rows: any[]) => rows.map(r => ({
    ...r, clientName: 'kiris-laptop', clientKind: 'documented-host',
    clientDetail: 'd', nasName: 'Lobby-AP', site: 'Office', source: null, deviceName: null,
  }))),
}));
import { authLogHandler, slaveEventsHandler } from './radius';
// fakeRes: { statusCode, status(c){...;return this}, json(b){ this.body = b; return this } }
```

Cases:
1. `legacy mode (no page param) returns enriched plain array` — `authLogHandler({ query: {} }, res)` → `Array.isArray(res.body)` && `res.body[0].clientName === 'kiris-laptop'` && `!('site' in res.body[0])` (internal fields stripped).
2. `paged mode returns enriched envelope` — `{ query: { page: '1', pageSize: '50' } }` → `res.body.rows[0].nasName === 'Lobby-AP'` && `typeof res.body.total === 'number'` && `!('source' in res.body.rows[0])`.
3. `slave events envelope enriched` — mock target lookup (push-direction target found) + events query per handler's actual reads → `res.body.targetId` set && `res.body.events[0].clientKind === 'documented-host'`.

(Read `radius.ts:220-262`/`:338-380` for the exact drizzle/pool reads to mock; keep fixtures minimal.)

- [ ] **Step 2: Run test to verify it fails**

Run: `cd api && npx jest src/routes/radius.authEnrich.test.ts`
Expected: FAIL — `authLogHandler`/`slaveEventsHandler` not exported.

- [ ] **Step 3: Extract handler seams + wire enrichment**

Move each inline `router.get` callback body verbatim into an exported `async function authLogHandler(req: Request, res: Response)` / `slaveEventsHandler(req: Request, res: Response)`; `router.get('/auth-log', requireAuth, requirePermission('radius:read'), authLogHandler)` etc. Then enrich at the three response sites:
- legacy: `res.json((await enrichAuthRows(rows.map(toAuthLogView))).map(({ site, source, deviceName, ...pub }) => pub))`
- paged: `rows: (await enrichAuthRows(pageRows.map(toAuthLogView))).map(({ site, source, deviceName, ...pub }) => pub)` — `total`/envelope unchanged.
- slave events: `events: (await enrichAuthRows(mapped.map(...))).map(({ site, source, deviceName, ...pub }) => pub)` — `{ targetId, events }` shape unchanged.
No other behavior changes (filters, limits, 404s, probe exclusion untouched).

- [ ] **Step 4: Run test to verify it passes**

Run: `cd api && npx jest src/routes/radius.authEnrich.test.ts` — Expected: PASS (3 tests).

- [ ] **Step 5: Update the OpenAPI spec** — insert into `RadiusAuthLogRow.properties` (yaml line ~17825):

```yaml
        clientName: { type: string, nullable: true, description: "Best inventory match for the client (documented-host name, discovered hostname, or cert label); null when unmatched or a lookup failed" }
        clientKind: { type: string, enum: [documented-host, live-host, cert], nullable: true, description: "Inventory source that produced clientName" }
        clientDetail: { type: string, nullable: true, description: "Tooltip detail: description/site/tags, discovery source/device/site, or cert status" }
        nasName: { type: string, nullable: true, description: "radius_nas_clients display name for the Called-Station-Id, when known" }
```

Do NOT add to `required`. One schema edit covers all three response shapes (existing `$ref`s).

- [ ] **Step 6: Gates**

Run: `cd api && npx tsc --noEmit -p tsconfig.json` (clean) && `npx jest src/routes/radius.authEnrich.test.ts src/openapi.specCompile.test.ts` (PASS) && `cd .. && node validate-openapi.cjs` (exit 0; if the yaml module is missing in this environment use `NODE_PATH=/tmp/yamldeps/node_modules node validate-openapi.cjs`).

- [ ] **Step 7: Commit**

```bash
git add api/src/routes/radius.ts api/src/routes/radius.authEnrich.test.ts openapi/unified-network-manager.openapi.yaml
git commit -m "feat(api): enrich RADIUS auth-log + slave-events responses with inventory identity"
```

---

### Task 3: Worker notification enrichment

**Files:**
- Modify: `api/src/workers/radiusMonitor.ts` — `scanAuthLog()` reject branch `:461-481` and slave reject notify `:293-314`; import `{ enrichAuthRows, buildRejectNotification }` from `../radius/authEnrich`.

**Interfaces:**
- Consumes: `enrichAuthRows` + `buildRejectNotification(RejectNotificationParts)` (Task 1).
- Produces: nothing downstream (terminal wiring). Notification titles/messages change; dedupeKeys, refire state, context, severity/source frozen.

No new unit tests for the worker itself: `buildRejectNotification`'s exact strings are pinned by Task 1 tests 17–18, the repo has no worker-test precedent, and SQL-routing mocks for `scanAuthLog` would be brittle. The wiring is pinned by the Task 5 dev-stack e2e (a seeded reject must produce exactly one enriched notification).

- [ ] **Step 1: Restructure `scanAuthLog()` reject branch** — keep the loop's skip filter (`!username || PROBE_USERNAME`), refire check, and `lastFailNotifyAt.set` exactly where they are; replace the inline `emitNotification` with collection:

```ts
const toNotify: typeof res.rows = [];   // pool.query rows (any[])
// in-loop, reject branch (:461-476), AFTER refire filter + lastFailNotifyAt.set:
toNotify.push(row);
// accept branch (:477-481) unchanged — inline resolve + lastFailNotifyAt.delete stay as-is
// after the scan loop closes (before the state upsert at :484):
if (toNotify.length > 0) {
  const enriched = await enrichAuthRows(toNotify.map(r => ({
    username: r.username, calledStationId: r.CalledStationId, callingStationId: r.CallingStationId,
  })));
  for (let i = 0; i < toNotify.length; i++) {
    const row = toNotify[i];
    const n = buildRejectNotification({
      username: row.username, calledStationId: row.CalledStationId, callingStationId: row.CallingStationId,
      authdateText: new Date(row.authdate).toISOString(), enrichment: enriched[i],
    });
    await emitNotification({
      severity: 'warning', source: 'system', title: n.title, message: n.message,
      dedupeKey: `radius:auth-fail:${row.username}`,
      context: { username: row.username, calledStationId: row.CalledStationId ?? null, callingStationId: row.CallingStationId ?? null },
    });
  }
}
```

The emit arguments above are verified verbatim against the current call at `:469-476`. The current local message (`:473`) matches `buildRejectNotification`'s local format exactly — the only intended deltas are ` "${nasName}"` after the NAS and ` → ${summary}` inside the client parens.

- [ ] **Step 2: Restructure the slave reject notify** (`:293-314`) — same pattern: collect events passing the per-target refire filter into `toNotify` (state updates in-loop, unchanged; the accept branch `:310-312` — `lastSlaveFailNotifyAt.delete` + resolve — stays in-loop), then one `enrichAuthRows` batch over the collected events (`username: String(e.username ?? '')`, `calledStationId: e.calledStationId`, `callingStationId: e.callingStationId`), then emit per event with `buildRejectNotification({ username, calledStationId, callingStationId, authdateText: String(e.authdate), enrichment, slaveName: target.name })` and `await emitNotification({ severity: 'warning', source: 'system', title: n.title, message: n.message, dedupeKey: `radius:slave-auth-fail:${target.id}:${username}`, context: { targetId: target.id, username, calledStationId: e.calledStationId ?? null, callingStationId: e.callingStationId ?? null } })` — arguments verified against the current call at `:302-309`. The current slave message (`:306`) matches the slave format exactly; the only intended deltas are the same two fragments.

- [ ] **Step 3: Gates**

Run: `cd api && npx tsc --noEmit -p tsconfig.json` (clean) && `npx jest` (full suite — no regressions; expect Task 1/2 tests green).

- [ ] **Step 4: Commit**

```bash
git add api/src/workers/radiusMonitor.ts
git commit -m "feat(api): enrich RADIUS auth-failure notifications with inventory identity"
```

---

### Task 4: Webapp — Client column + NAS name

**Files:**
- Modify: `webapp/src/api/client.ts:3242-3249` — extend `RadiusAuthLogRow`.
- Modify: `webapp/src/pages/Radius.tsx` — `logColumns` (:1181-1210), `eventColumns` (:1373-1402), module-level `clientColumn`.

**Interfaces:**
- Consumes: the four response fields from Tasks 2 (API contract).
- Produces: rendered UI only.

- [ ] **Step 1: Extend the client type** — append inside `RadiusAuthLogRow`:

```ts
  /** Read-time inventory enrichment (null when unmatched or a lookup failed). */
  clientName?: string | null;
  clientKind?: 'documented-host' | 'live-host' | 'cert' | null;
  clientDetail?: string | null;
  nasName?: string | null;
```

- [ ] **Step 2: Add the shared column** — module level in `Radius.tsx` (copy the exact `DataTableColumn` shape and Result-badge classes from the neighboring columns; label map):

```tsx
const CLIENT_KIND_LABEL: Record<string, string> = {
  'documented-host': 'documented', 'live-host': 'discovered', cert: 'cert',
};
const clientColumn: DataTableColumn<RadiusAuthLogRow> = {
  key: 'clientName',
  header: 'Client',
  width: 220,
  render: (r) => r.clientName ? (
    <span title={r.clientDetail ?? undefined}>
      {r.clientName}{' '}
      <span className="/* Result-badge classes */">
        {CLIENT_KIND_LABEL[r.clientKind ?? ''] ?? r.clientKind ?? ''}
      </span>
    </span>
  ) : <span className="text-faint">—</span>,
  exportValue: (r) => r.clientName ?? '',
};
```

- [ ] **Step 3: Insert `clientColumn`** between the Result and NAS/client columns in BOTH `logColumns` and `eventColumns` (same object reused — single definition, both tables).

- [ ] **Step 4: Append NAS name in the NAS/client cell** (both tables) — keep the existing joined render structure, inserting the name faintly after the NAS identifier: `{r.calledStationId}{r.nasName ? <span className="text-faint"> ({r.nasName})</span> : null}{r.callingStationId ? ` / ${r.callingStationId}` : null}` (adapt to the cell's actual markup at :~1200-1210; `exportValue` unchanged).

- [ ] **Step 5: Gates**

Run: `cd webapp && npx tsc --noEmit` (clean) && `npx vitest run` (existing suite green — no new webapp tests; the repo has no page-test precedent for Radius.tsx; visual proof is Task 5).

- [ ] **Step 6: Commit**

```bash
git add webapp/src/api/client.ts webapp/src/pages/Radius.tsx
git commit -m "feat(webapp): show inventory client identity + NAS name in RADIUS auth tables"
```

---

### Task 5: Dev-stack e2e proof

**Files:** none in repo (verification only; all fixtures live in the dev stack's postgres and are removed afterwards).

**Interfaces:**
- Consumes: the full branch deployed on the dev VM stack (reload `unm-dev-stack` skill at execution; ssh `devvm` permitted; production untouched).

- [ ] **Step 1: Deploy** — build + restart ONLY the api and webapp services from the branch (`--no-deps` per service; never whole-stack `up -d --build`). Follow the `unm-dev-stack` skill's build/restart procedure.

- [ ] **Step 2: Seed fixtures** (dev postgres via `docker exec` psql): site `TestSite`; `documented_hosts` row friendlyName `e2e-laptop`, `macs '["aa:bb:cc:dd:ee:01"]'`, `isActive` true, siteId → TestSite; matching `documented_host_ips` row (same MAC); `hosts` row MAC `aa:bb:cc:dd:ee:02`, hostname `e2e-phone`, source `wlan`, deviceId → a `devices` row in TestSite; `radius_nas_clients` row name `E2E-NAS`, ip `10.99.0.1`; two `radpostauth` reject rows (columns `username, reply, calledstationid, callingstationid, authdate`): (a) username `e2e-laptop`, called `10.99.0.1`, calling `aa:bb:cc:dd:ee:01`, reply starting `Access-Reject`; (b) username `e2e-phone`, same called/calling pattern with `...ee:02`. Record all seeded ids for cleanup.

- [ ] **Step 3: Get the scan cursor below the fixtures** — `scanAuthLog`'s first run jumps the cursor to `MAX(id)` and returns (`:439-444`), so fixtures inserted while the cursor is 0 would be skipped forever. Correct sequence: (a) confirm the api has completed at least one scan so `radius_monitor_state."lastAuthLogId"` is non-zero (or set it explicitly to the pre-fixture `SELECT MAX(id) FROM radpostauth` value); (b) THEN insert the fixture rows (their bigserial ids land above the cursor); (c) wait one worker tick (≤60s) or restart api to force an immediate scan. Do NOT set the cursor to 0 — that re-triggers the jump-to-newest.

- [ ] **Step 4: Verify notifications** — query the dev notifications table (or `GET /notifications`): expect exactly one new failure notification whose message contains `→ "e2e-laptop" [documented host, TestSite]`, `from NAS 10.99.0.1 "E2E-NAS"`, and `(client aa:bb:cc:dd:ee:01`; and one for `e2e-phone` containing `[discovered host, via wlan on`. Titles remain `Failed RADIUS login: <username>`.

- [ ] **Step 5: Verify both API modes** — with a dev admin token: `GET /radius/auth-log?page=1&pageSize=50` → fixture rows carry `clientName`/`clientKind`/`clientDetail`/`nasName` and NOT `site`/`source`/`deviceName`; `GET /radius/auth-log` (legacy, no params) → plain array, same fields. Record sample JSON in the ledger.

- [ ] **Step 6: Verify webapp (optional but preferred)** — open the Radius page on the dev stack webapp URL; confirm the Client column renders names + kind badges and the NAS cell shows `(E2E-NAS)`. If no browser path to the dev stack exists, note that tsc/build + API proof stand in.

- [ ] **Step 7: Informational — username format** — `SELECT username FROM radpostauth WHERE username NOT ILIKE '%probe%' ORDER BY id DESC LIMIT 10` on dev; record what real EAP-TLS rows carry (CN vs empty). Non-gating; feeds a later prod observation (prod reads only, via user or MCP, never writes).

- [ ] **Step 8: Cleanup + report** — delete all fixture rows (radpostauth, hosts, devices, documented_hosts, documented_host_ips, radius_nas_clients, sites) and the notifications created; restore `radius_monitor_state` as found. Record results (pass/fail per step, sample JSON, username-format observation) in the SDD ledger. No commit — verification only.
