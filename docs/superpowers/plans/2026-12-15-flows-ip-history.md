# Flows IP History Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `GET /v1/flows/ip-history` — the per-IP flow connection history across the aggregate tiers — with the IP lookup indexes it needs and a Flows-page "IP history" tab.

**Architecture:** A new read route in `api/src/routes/flows.ts` queries `flow_agg_5m` / `flow_agg_1h` (existing ≤31-day tier-selection convention) with IP equality filters backed by four new btree indexes; rows are enriched with device names; the webapp renders them as a new `PageTabs` tab. The OpenAPI declaration auto-registers the MCP tool `get_flows_ip_history`.

**Tech Stack:** TypeScript/Express (api), raw SQL (flow tables are raw-DDL, not drizzle), jest (api), React + react-query + vitest (webapp), OpenAPI 3.1 spec.

**Spec:** `docs/superpowers/specs/2026-12-15-flows-ip-history-design.md`

## Global Constraints

- All work in worktree `/opt/data/UnifiedNetworkManager-flows-ip-history` (branch `feat/flows-ip-history`); never touch the shared main checkout.
- Gates before every commit: `cd api && npx tsc --noEmit` + the touched jest suites; webapp tasks additionally `cd webapp && npx tsc --noEmit` + `npx vitest run`; spec task additionally `node validate-openapi.cjs` (repo root).
- Run jest/tsc from package directories only, never repo root.
- SQL line comments use `--`, never `//` (flows SQL gate convention).
- Quoted camelCase columns everywhere in flow SQL (`"srcIp"`, `"dstIp"`, `"estBytes"`, …).
- Atomic commits, explicit paths only (never `git add -A`); identity is already repo-local (`Hermes Agent <hermes-agent@example.net>`); multi-line commit messages via file + `git commit -F`.
- OAS 3.1 nullability: `type: [X, 'null']`, never bare `nullable`.
- The OpenAPI yaml must be edited with a Python insertion script (the patch tool refuses it), anchor-uniqueness asserted.

## Review Focus

The failure modes most likely to bite a user of this feature, each pinned by a Task 2 test:

1. Garbage `ip` param (e.g. `not-an-ip`) must answer **400 with a clean error**, never a 500 from a deep inet-cast failure — and must not run any flow query.
2. A window straddling the tier boundary must pick the right table: ≤31 days → `flow_agg_5m`, longer → `flow_agg_1h` (a 30-day window queried on the 1h tier, or a 45-day window on the 5m tier, silently loses data).
3. An IPv6 `ip` must work (INET columns, `isIP` accepts v6) and the direction mapping must stay correct for it.
4. Rows whose endpoints are internet-side (NULL device ids / hostnames / countries) must serialize as `null` and render as dashes — no crash, no `undefined` leaking into JSON.
5. `limit` must be clamped (default 100, max 500) — an unbounded "full history" query on a chatty IP is a self-inflicted DoS.

---

### Task 1: IP lookup indexes on the flow aggregate tiers

**Files:**
- Modify: `api/src/db.ts` (initDb, next to the existing `idx_flow_agg_5m_dst_device` / `idx_flow_agg_1h_dst_device` statements)
- Test: `api/src/db.flowIpHistoryIndex.test.ts` (create)

**Interfaces:**
- Produces: four indexes `idx_flow_agg_5m_src_ip_bucket` (`"srcIp", bucket`), `idx_flow_agg_5m_dst_ip_bucket` (`"dstIp", bucket`), `idx_flow_agg_1h_src_ip_bucket` (`"srcIp", bucket`), `idx_flow_agg_1h_dst_ip_bucket` (`"dstIp", bucket`) — Task 2's query relies on them for the `(srcIp = $x OR dstIp = $x)` + bucket-range predicate.

- [ ] **Step 1: Write the failing structural test**

```ts
// api/src/db.flowIpHistoryIndex.test.ts
import { readFileSync } from 'fs';
import { join } from 'path';

const src = readFileSync(join(__dirname, 'db.ts'), 'utf8');

// [index name, table, column list] — the exact shape Task 2's query needs:
// equality on the IP column first, bucket second (serves the range + DESC order).
const EXPECTED: [string, string, string][] = [
  ['idx_flow_agg_5m_src_ip_bucket', 'flow_agg_5m', '"srcIp", bucket'],
  ['idx_flow_agg_5m_dst_ip_bucket', 'flow_agg_5m', '"dstIp", bucket'],
  ['idx_flow_agg_1h_src_ip_bucket', 'flow_agg_1h', '"srcIp", bucket'],
  ['idx_flow_agg_1h_dst_ip_bucket', 'flow_agg_1h', '"dstIp", bucket'],
];

test('flow aggregate tiers carry per-IP (ip, bucket) lookup indexes', () => {
  for (const [name, table, cols] of EXPECTED) {
    const stmt = `CREATE INDEX IF NOT EXISTS ${name} ON ${table} (${cols})`;
    expect(src.includes(stmt), `missing index statement: ${stmt}`).toBe(true);
  }
});
```

- [ ] **Step 2: Run it to verify it fails**

Run: `cd api && npx jest src/db.flowIpHistoryIndex.test.ts`
Expected: FAIL — first missing `CREATE INDEX` statement.

- [ ] **Step 3: Add the four index statements to `api/src/db.ts`**

Insert directly after the `idx_flow_agg_5m_dst_device` statement (and the mirror
pair after `idx_flow_agg_1h_dst_device`), same `await pool.query(...)` style:

```ts
await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_src_ip_bucket ON flow_agg_5m ("srcIp", bucket)`);
await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_dst_ip_bucket ON flow_agg_5m ("dstIp", bucket)`);
// …and the two flow_agg_1h mirrors.
```

- [ ] **Step 4: Run test + typecheck**

Run: `cd api && npx jest src/db.flowIpHistoryIndex.test.ts && npx tsc --noEmit`
Expected: PASS, exit 0.

- [ ] **Step 5: Commit**

```bash
git add api/src/db.ts api/src/db.flowIpHistoryIndex.test.ts
git commit -m "feat(api): add IP lookup indexes on flow aggregate tiers"
```

---

### Task 2: `/flows/ip-history` route + OpenAPI declaration

**Files:**
- Modify: `api/src/routes/flows.ts` (new exported handler + router wiring, placed after the `/flows/ports` route)
- Modify: `openapi/unified-network-manager.openapi.yaml` (new `/flows/ip-history` path, inserted before the `/flows/networks:` block)
- Test: `api/src/routes/flows.ipHistory.test.ts` (create)

**Interfaces:**
- Consumes: Task 1 indexes; existing helpers in `routes/flows.ts` — `resolveWindow(q)`, `parseLimit(v, fallback, max)`, `loadDeviceNames(deviceIds): Promise<Map<string,string>>`, `resolveSiteFilter(params, q, both)`, `cachedFlowsRoute(name, handler)`.
- Produces: `flowsIpHistoryHandler(req, res)` (exported seam for tests); response shape `{ fromMs, toMs, table, ip, rows: FlowIpHistoryRow[] }` where a row is `{ bucket, direction: 'in'|'out', srcIp, dstIp, proto, bytes, estBytes, packets, srcPort, dstPort, srcHostname, dstHostname, srcCountryCode, dstCountryCode, srcDeviceId, dstDeviceId, srcDeviceName, dstDeviceName }` — Task 3 (webapp) mirrors these field names by hand.

- [ ] **Step 1: Write the failing route tests**

House pattern (`routes/radius.authEnrich.test.ts` / `routes/diagnostics.runs.test.ts`): no supertest — `jest.mock('uuid', …)`, `jest.mock('../db', () => ({ pool: { query: jest.fn() }, … }))`, import the exported handler, call it with fake req/res that capture `json()`/`status()`. Route the mocked `pool.query` by SQL substring. Test names and assertions:

```ts
// api/src/routes/flows.ipHistory.test.ts  (sketch — names + core assertions)
// mocks: uuid v4; ../db pool.query; per-query routing by sql.includes('FROM flow_agg_5m' / 'FROM flow_agg_1h' / 'FROM devices' / 'FROM sites').

'answers 400 when ip is missing'            // status 400; pool.query NOT called
'answers 400 for an invalid ip literal'     // ip='not-an-ip' → 400; pool.query NOT called (isIP gate before any query)
'picks flow_agg_5m for windows up to 31 days'   // 20d window → SQL contains 'FROM flow_agg_5m', response.table === 'flow_agg_5m'
'picks flow_agg_1h for windows beyond 31 days'  // 45d window → 'FROM flow_agg_1h'
'filters to the queried IP on either side'      // SQL contains '"srcIp" = $3::inet OR "dstIp" = $3::inet'; bind params include the ip twice… (once)
'applies the peer pair clause when peerIp is given' // SQL contains both pair branches; peerIp bound
'direction out narrows to srcIp only'            // SQL contains '"srcIp" = $3::inet' and NOT a dstIp equality for direction
'direction in narrows to dstIp only'
'orders by bucket descending and clamps the limit'  // SQL contains 'ORDER BY bucket DESC'; limit=9999 → LIMIT bound 500; no limit → 100
'maps rows with direction relative to the queried ip and enriches device names'
//   fake 5m rows: one where srcIp===ip (→ 'out'), one where dstIp===ip (→ 'in');
//   devices table fake returns names; assert response rows: direction, srcDeviceName/dstDeviceName,
//   Number() for bytes/estBytes/packets, null for NULL hostname/country/device columns
'answers 400 for an unknown siteId'          // sites query returns no rows → 400
'accepts an IPv6 literal'                    // ip='2a03:4000:29:153::30' → query runs, no 400
```

- [ ] **Step 2: Run to verify they fail**

Run: `cd api && npx jest src/routes/flows.ipHistory.test.ts`
Expected: FAIL — `flowsIpHistoryHandler` is not exported (undefined is not a function / import error).

- [ ] **Step 3: Implement the handler in `api/src/routes/flows.ts`**

```ts
export async function flowsIpHistoryHandler(req: Request, res: Response): Promise<void> {
  // 1. q = req.query; ip required: typeof string, non-empty, isIP(ip) !== 0 (import { isIP } from 'node:net')
  //    → else res.status(400).json({ error: ... }) and return.
  // 2. direction: q.direction if present must be 'in'|'out' → else 400.
  // 3. window = resolveWindow(q); limit = parseLimit(q.limit, 100, 500);
  //    use5m = toMs - fromMs <= 31 * 86_400_000; table = use5m ? 'flow_agg_5m' : 'flow_agg_1h'.
  // 4. params = [from ISO, to ISO, ip]; build clauses exactly as the spec's query block:
  //    base:  AND ("srcIp" = $3::inet OR "dstIp" = $3::inet)
  //    peer:  AND (("srcIp" = $3::inet AND "dstIp" = $4::inet) OR ("srcIp" = $4::inet AND "dstIp" = $3::inet))
  //    dir out: AND "srcIp" = $3::inet   |  dir in: AND "dstIp" = $3::inet
  //    proto: AND proto = $N  (Number, integer)
  //    site:  resolveSiteFilter(params, q, true) → 400 'unknown site' / clause / empty short-circuit (mirror /flows/pairs).
  // 5. pool.query(SELECT … FROM ${table} WHERE bucket >= $1 AND bucket < $2 <clauses>
  //              ORDER BY bucket DESC LIMIT $N, params)   ← `--` comments only, quoted camelCase.
  // 6. names = await loadDeviceNames([...device ids from rows]);
  //    rows → { bucket: ISO string, direction: srcIp===ip ? 'out' : 'in', …Number(...) for
  //    bytes/estBytes/packets/ports/proto, …?? null for hostname/country/device strings }.
  // 7. res.status(200).json({ fromMs, toMs, table, ip, rows }).
}
```

Wire below the `/flows/ports` route:

```ts
router.get('/flows/ip-history', requireAuth, requirePermission('flows:read'), cachedFlowsRoute('ip-history', flowsIpHistoryHandler));
```

- [ ] **Step 4: Run the new suite + typecheck**

Run: `cd api && npx jest src/routes/flows.ipHistory.test.ts && npx tsc --noEmit`
Expected: PASS, exit 0.

- [ ] **Step 5: Add the OpenAPI path via Python insertion script**

Write a script that asserts the anchor `  /flows/networks:` occurs exactly once, then inserts the new path block before it. Path essentials (mirror the `/flows/pairs` block's style):

```yaml
  /flows/ip-history:
    get:
      tags: [Flows]
      summary: Connection history for a single IP
      description: >-
        Chronological flow rows (bucket × endpoint-pair × proto granularity) where the
        queried IP is source or destination. Auto-picks flow_agg_5m (range ≤ 31 days) or
        flow_agg_1h (longer). …
      parameters:
        - { in: query, name: ip, required: true, schema: { type: string }, description: "IPv4 or IPv6 literal — 400 when missing or invalid" }
        - { in: query, name: from, required: false, schema: { type: string } }
        - { in: query, name: to, required: false, schema: { type: string } }
        - { in: query, name: peerIp, required: false, schema: { type: string }, description: "Exact-peer filter: only rows between ip and peerIp" }
        - { in: query, name: direction, required: false, schema: { type: string, enum: [in, out] }, description: "Relative to ip: out = ip is source, in = ip is destination" }
        - { in: query, name: proto, required: false, schema: { type: integer } }
        - { in: query, name: limit, required: false, schema: { type: integer, default: 100, maximum: 500 } }
        - { in: query, name: siteId, required: false, schema: { type: string }, description: "Filter to rows where either endpoint belongs to a device at this site (400 for an unknown id)" }
      responses:
        '200':
          description: Connection history rows, newest bucket first
          content:
            application/json:
              schema:
                type: object
                properties:
                  fromMs: { type: integer }
                  toMs: { type: integer }
                  table: { type: string, enum: [flow_agg_5m, flow_agg_1h] }
                  ip: { type: string }
                  rows:
                    type: array
                    items:
                      type: object
                      properties:
                        bucket: { type: string }
                        direction: { type: string, enum: [in, out] }
                        srcIp: { type: string }
                        dstIp: { type: string }
                        proto: { type: integer }
                        bytes: { type: integer, format: int64 }
                        estBytes: { type: integer, format: int64 }
                        packets: { type: integer, format: int64 }
                        srcPort: { type: integer }
                        dstPort: { type: integer }
                        srcHostname: { type: [string, 'null'] }
                        dstHostname: { type: [string, 'null'] }
                        srcCountryCode: { type: [string, 'null'] }
                        dstCountryCode: { type: [string, 'null'] }
                        srcDeviceId: { type: [string, 'null'] }
                        dstDeviceId: { type: [string, 'null'] }
                        srcDeviceName: { type: [string, 'null'] }
                        dstDeviceName: { type: [string, 'null'] }
        '400':
          description: Missing/invalid ip, invalid direction, or unknown siteId
        '401':
          description: Authentication required
```

Run: `node validate-openapi.cjs && cd api && npx jest src/openapi.specCompile.test.ts`
Expected: "OK — spec valid"; compile test PASS (ajv accepts the new schema — no bare `nullable`).

- [ ] **Step 6: Full api gate**

Run: `cd api && npx tsc --noEmit && npx jest`
Expected: all suites green (an OOM-killed worker → re-run that suite with `--runInBand`).

- [ ] **Step 7: Commit**

```bash
git add api/src/routes/flows.ts api/src/routes/flows.ipHistory.test.ts openapi/unified-network-manager.openapi.yaml
git commit -m "feat(api): add /flows/ip-history per-IP connection history route"
```

---

### Task 3: Webapp — client accessor + Flows "IP history" tab

**Files:**
- Modify: `webapp/src/api/client.ts` (types near the other Flows types ~line 1468+; accessor next to `flowsPairs` ~line 5839)
- Modify: `webapp/src/pages/Flows.tsx` (tab union + `PageTabs` entry + pane)
- Test: extend an existing Flows page test if one exists (`webapp/src/pages/` — check first); otherwise the gate is tsc + the full vitest suite.

**Interfaces:**
- Consumes: Task 2 response shape (field names mirrored by hand — webapp does NOT import api types).
- Produces: `api.flowsIpHistory(params?: { ip: string; from?: string; to?: string; peerIp?: string; direction?: 'in' | 'out'; limit?: number; siteId?: string }) => Promise<FlowIpHistoryResponse>`; types `FlowIpHistoryRow`, `FlowIpHistoryResponse`.

- [ ] **Step 1: Add types + accessor to `webapp/src/api/client.ts`**

```ts
/** One connection-history row for the queried IP (GET /flows/ip-history). */
export interface FlowIpHistoryRow {
  bucket: string;
  direction: 'in' | 'out';
  srcIp: string; dstIp: string; proto: number;
  bytes: number; estBytes: number; packets: number;
  srcPort: number; dstPort: number;
  srcHostname: string | null; dstHostname: string | null;
  srcCountryCode: string | null; dstCountryCode: string | null;
  srcDeviceId: string | null; dstDeviceId: string | null;
  srcDeviceName: string | null; dstDeviceName: string | null;
}
export interface FlowIpHistoryResponse {
  fromMs: number; toMs: number;
  table: 'flow_agg_5m' | 'flow_agg_1h';
  ip: string;
  rows: FlowIpHistoryRow[];
}
```

Accessor mirrors `flowsPairs` exactly (URLSearchParams, optional params, `apiFetch<FlowIpHistoryResponse>`), with `ip` required.

- [ ] **Step 2: Add the tab to `webapp/src/pages/Flows.tsx`**

- Extend the `tab` state union with `'ipHistory'`; add the `PageTabs` entry between Networks and Security: `{ id: 'ipHistory', label: 'IP history', icon: <Search className="h-3.5 w-3.5" />, … }` (pick a lucide icon not already used in `navItems.ts`/this file; `Search` or `History`).
- Local state: `ipInput` (controlled text), `peerInput`, `dirFilter` ('' | 'in' | 'out'), committed `search` state `{ ip, peerIp, direction } | null` applied by a "Search" button / Enter.
- Query: `useQuery({ queryKey: ['flows', 'ip-history', range, siteId, search], enabled: !!search?.ip, queryFn: () => api.flowsIpHistory({ ip: search!.ip, ...windowIso, peerIp: search.peerIp || undefined, direction: search.direction || undefined, siteId: siteParam() }) })` — no refetchInterval (history is not live-polled).
- Pane: IP + peer inputs, direction select, Search button; results in `DataTable` with columns time (`formatDateTime`), direction (out ↑ / in ↓), source (`ip` + hostname + device name via `orDash`), destination (same), proto, port, est bytes (`formatBytes`), packets (`formatNumber`); empty message "No flows recorded for this IP in this window."; a small header line showing row count + tier (`data.table`) when results exist.

- [ ] **Step 3: Gates**

Run: `cd webapp && npx tsc --noEmit && npx vitest run`
Expected: tsc exit 0; full vitest suite green (a failure in an untouched page → verify on a clean tree before treating as regression).

- [ ] **Step 4: Commit**

```bash
git add webapp/src/api/client.ts webapp/src/pages/Flows.tsx <test file if added>
git commit -m "feat(webapp): add IP history tab to the Flows page"
```

---

### Task 4: Docs commit, push, PR, merge (user-authorized 2026-12-15)

- [ ] **Step 1: Commit the design doc + this plan**

```bash
git add docs/superpowers/specs/2026-12-15-flows-ip-history-design.md docs/superpowers/plans/2026-12-15-flows-ip-history.md
git commit -m "docs: add flows ip-history design and plan"
```

- [ ] **Step 2: Push the branch** — `git push -u origin feat/flows-ip-history` (SSH origin is flaky: 3-attempt retry loop; verify with `git ls-remote origin refs/heads/feat/flows-ip-history`).
- [ ] **Step 3: Open the PR** via GitHub REST (`POST /pulls`, GITHUB_TOKEN from `/opt/data/.env` — validate against `GET /rate_limit` first; core 5000 = authed).
- [ ] **Step 4: Wait for CI green** — check-runs on the head sha (api, webapp, plugin-tests, CodeQL, Analyze ×2; ~3 min; single-shot polls, never a long loop).
- [ ] **Step 5: Squash-merge** — `PUT /pulls/<n>/merge` `{ merge_method: "squash", commit_title: "feat(flows): add per-IP connection history route and Flows tab (#<PR#>)" }`; a timeout = UNKNOWN → re-read state before retrying. Verify `merged: true` + origin/main tip contains the squash commit.
- [ ] **Step 6: Report** — leave branch + worktree in place (cleanup only after user go-ahead per standing rule).