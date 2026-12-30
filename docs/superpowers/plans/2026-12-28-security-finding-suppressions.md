# Security-Finding Suppressions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (inline execution — the user said "Implement." in-session) to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Declarative suppression rules that quiet known-good security findings (Tor relays, snowflake proxies, zabbix agents) across all four detectors, while keeping every suppressed finding stored, counted and auditable.

**Architecture:** Rules live in a new core-pool table `security_suppressions`. Enforcement is one gate inside `upsertFinding` (`api/src/workers/flowSecurity.ts`) — the write chokepoint all four detector workers share — which stamps `"suppressedBy"` on finding rows and returns `isNew=false`, so notifications skip everywhere without touching any caller. CRUD routes live under `/flows/security/suppressions`; the webapp gains a Suppressions manager dialog plus a "Suppress…" bridge on each finding row.

**Tech Stack:** TypeScript, Express + raw pg SQL, jest (api — structural tests only, no HTTP layer), React + Vite + vitest (webapp), OpenAPI 3 spec with CI parity gate (`validate-openapi.cjs`).

**Spec:** `docs/superpowers/specs/2026-12-28-security-finding-suppressions-design.md` (same repo; the binding authority — conflicts resolve against it).

## Global Constraints

- **NO COMMITS this run** — user gates commits explicitly ("Commits only on explicit user authorization"). All work lands uncommitted in the worktree; the review package comes from the working tree. Ledger a Ruling for this once, at setup.
- Never `git add -A`; stage explicitly by path (not that we stage — no commits).
- Never touch `/opt/data/UnifiedNetworkManager` main checkout (another session's dirty branch); all work in `/opt/data/UnifiedNetworkManager-wt/security-finding-suppressions`.
- Additive DDL only, in the `api/src/db.ts` bootstrap: `CREATE TABLE IF NOT EXISTS` + `ALTER TABLE … ADD COLUMN IF NOT EXISTS`. No migration machinery.
- `api` tests: `cd api && npx jest …` (NEVER vitest in api); full sweeps `--maxWorkers=2`. `webapp`: `cd webapp && npx vitest run …`; full sweeps `--maxWorkers=1`; the tsc/build gate is separate (`npm run build`) because vitest does not typecheck.
- OpenAPI validator from the worktree root: `NODE_PATH=/opt/data/UnifiedNetworkManager/node_modules node validate-openapi.cjs`.
- Install with `npm install --legacy-peer-deps --no-audit --no-fund` (never `npm ci` in `file:`-dep workspaces); `npm install` may dirty `package-lock.json` — `git checkout -- <lockfile>` before finishing.
- New table columns: snake_case (`created_at`, `updated_at`, `include_ioc_hits`, …); the TS layer exposes camelCase (`SuppressionRule`). Ruling vs the design doc's camelCase-timestamp note: internal consistency of the new table wins; the doc's point was ISO-TEXT format, which holds. Cost if wrong: none (unshipped detail).
- Kinds list: mirror `FLOW_SECURITY_KINDS` (`api/src/workers/flowSecurity.ts:72`) in `securitySuppressions.ts` as `SUPPRESSION_KINDS` with a house mirror-comment (precedent: `api/src/automations/types.ts:203`) + a parity guard test. `securitySuppressions.ts` must have ZERO runtime imports from `workers/flowSecurity.ts` (flowSecurity imports IT — a runtime cycle); the matcher consumes a structural `SuppressibleFinding` interface instead of importing `FindingInput`.
- webapp: design-language constants from `webapp/src/components/styles.ts` (read `docs/DESIGN-LANGUAGE.md` first); timestamps via `useTimeFormat()`; permission gating via `can()` from `../auth/permissions`; no raw hex; 12px text floor; every test file with renders needs explicit `afterEach(cleanup)`; DialogShell tests need a `ResizeObserver` stub; component-test client mocks keep the REAL `ApiError`.
- Baseline recorded at setup (Task 0): full api jest + full webapp vitest counts at BASE. After all tasks, deltas must equal exactly the tests added.

## Review Focus

The spec implies these input classes / failure modes; each is pinned by a test in the owning task:

1. A kinds-only rule (no identity dimension) must be REJECTED at validation — a fat-fingered "suppress all beacons" would blind the fleet. (Task 2)
2. `ioc-hit`/`dns-ioc-hit` must NOT match a rule with `includeIocHits=false` — a typo'd CIDR can never hide a real IOC match. (Task 2)
3. A row stamped by a rule that is later disabled/deleted must reappear (stamp → NULL) on its next occurrence — visibility always reflects current enabled-rule state. (Task 5)
4. dst-scoped rules must never match port-scan rows (`dstIp` NULL) — documented semantics, pinned not special-cased. (Task 2)
5. Non-canonical IPv6 user input (`2001:0DB8::1`) must match PG-normalized finding IPs — IP dimensions match via CIDR containment (family-suffixed), never string equality. (Tasks 1–2)
6. The automation `securityFinding` trigger must never fire on suppressed findings. (Task 7)
7. Default `GET /flows/security` must exclude suppressed rows; `include`/`only` params work; existing clients (no param) see today's behavior. (Task 6)
8. The seen-set baseline keeps learning suppressed destinations (suppression gates the finding row, never the baseline) — no code change may gate `flow_security_seen_dst` writes. (Task 5 test pins that the gate sits only in `upsertFinding`.)
9. Saving a rule from the "Suppress…" bridge must hide the originating row AT ONCE — including dormant rows that will never be re-observed (bulk reconciliation on mutation, not next-occurrence stamping alone). (Task 4 `reconcileSuppressions` + Task 6 wiring)

---

### Task 0: Setup — worktree provisioning + baseline

**Files:** none (environment only)

- [ ] Copy the spec doc into the worktree: `cp /opt/data/UnifiedNetworkManager/docs/superpowers/specs/2026-12-28-security-finding-suppressions-design.md docs/superpowers/specs/`
- [ ] Provision deps per unm-local-dev fast recipe: spot-check main checkout health (one pinned devDep's installed version vs lockfile), then `cp -al` node_modules for `api`, `webapp`, `packages/plugin-sdk`; REPLACE hardlinked `@unm/plugin-sdk` in api/webapp with relative symlinks (`rm -rf <wt>/api/node_modules/@unm/plugin-sdk && ln -s ../../../packages/plugin-sdk …`); verify `readlink` + `node -e "require.resolve('@unm/plugin-sdk',{paths:['<wt>/api/src']})"` lands inside the worktree's `packages/plugin-sdk/dist`; build SDK (`cd packages/plugin-sdk && npm run build`).
- [ ] sdd workspace + ledger: run the executing-plans `scripts/task-start`-family setup — create `.superpowers/sdd/<plan-basename>/progress.md` with first line `# SDD ledger — plan: docs/superpowers/plans/2026-12-28-security-finding-suppressions.md`; ledger the no-commits Ruling.
- [ ] Baseline: `cd api && npx jest --maxWorkers=2 > /tmp/baseline-api.log 2>&1; echo RC=$?` and `cd webapp && npx vitest run --maxWorkers=1 > /tmp/baseline-webapp.log 2>&1; echo RC=$?` — record suite/test counts in the ledger. (Pre-existing failures, if any, are recorded not fixed.)
- [ ] Pre-flight interface scan (one ledger row): Task 5 consumes Task 4's `getActiveSuppressions/findSuppression/resolveDeviceTags`; Task 6 consumes Task 2's `validateSuppressionInput` + Task 4's CRUD; Task 9 consumes Task 6's route shapes + Task 8's schema; `SUPPRESSION_KINDS` parity guard ties Task 2 to `FLOW_SECURITY_KINDS`. No conflicts expected.

### Task 1: `ipCidr` pure helper

**Files:**
- Create: `api/src/utils/ipCidr.ts`
- Test: `api/src/utils/ipCidr.test.ts`

**Interfaces:**
- Produces: `export function ipInCidr(ip: string, cidr: string): boolean` — never throws; any invalid input → `false`. IPv4 + IPv6 (`::` expansion, IPv4-mapped `::ffff:x.x.x.x` parsed as its v6 bigint; family mismatch v4-ip-vs-v6-cidr → `false`). Host bits in the CIDR are masked off (containment is network-based).
- `export function isValidIp(s: string): boolean`
- `export function isValidCidr(s: string): boolean`

- [ ] **Step 1: Write the failing tests** — cases: v4 containment (`10.1.2.3` in `10.1.0.0/16` true; `10.3.2.3` false), boundaries (`10.1.255.255` in `10.1.0.0/16` true; `/32` exact), non-canonical input (`2001:0DB8::1` in `2001:db8::/32` true — case-insensitive), v6 (`::1` in `::/128` true; `fe80::1` in `2001:db8::/32` false), mapped v6 (`::ffff:192.168.1.1` in `::ffff:192.168.0.0/112` true), family mismatch (`192.168.1.1` in `::ffff:0:0/96` false), invalid strings (`''`, `not-an-ip`, `10.1.2.3/33`, `10.1.2` → `false`/`isValid*` false), host-bits tolerance (`10.1.2.3` in `10.1.2.3/24` true).
- [ ] **Step 2: Run to verify RED** — `cd api && npx jest src/utils/ipCidr.test.ts` → FAIL (module not found).
- [ ] **Step 3: Implement** — parse to `{ family: 4|6, bigint }`; v4 dotted-quad strict (4 octets 0–255, no leading-zero ambiguity: reject `010.1.1.1`); v6 via `::` expansion (at most one `::`, 8 groups of 1–4 hex, embedded v4 tail allowed); CIDR = ip + `/0..32|0..128` (v4: /0–32, v6: /0–128; reject other bits). `ipInCidr` = same family && `(ipBits >> prefix) === (netBits >> prefix)` using BigInt for v6, `>>>` for v4.
- [ ] **Step 4: Run to verify GREEN** — same command → PASS.
- [ ] **Step 5: tsc** — `cd api && npx tsc --noEmit` → clean. Ledger the task line (no commit — user gate).

### Task 2: `securitySuppressions` module — pure core (types, validation, matcher)

**Files:**
- Create: `api/src/securitySuppressions.ts` (pure parts only; cache/CRUD added in Task 4)
- Test: `api/src/securitySuppressions.test.ts`

**Interfaces:**
- Produces (exact names Task 4–6 consume):
```ts
export const SUPPRESSION_KINDS = ['new-destination','port-scan','egress-baseline','beacon','ioc-hit','dns-ioc-hit','dga','dns-tunnel','log-rule'] as const; // mirror of FLOW_SECURITY_KINDS — keep in sync (guard test pins parity)
export interface SuppressionRule { id: string; name: string; enabled: boolean; deviceId: string | null; deviceTag: string | null; srcIp: string | null; srcCidr: string | null; dstIp: string | null; dstCidr: string | null; hostname: string | null; kinds: string[]; includeIocHits: boolean; note: string; createdAt: string; updatedAt: string; }
export interface SuppressionRuleInput { name: string; enabled?: boolean; deviceId?: string | null; deviceTag?: string | null; srcIp?: string | null; srcCidr?: string | null; dstIp?: string | null; dstCidr?: string | null; hostname?: string | null; kinds?: string[]; includeIocHits?: boolean; note?: string; }
export interface SuppressibleFinding { kind: string; srcIp: string | null; dstIp: string | null; deviceId: string | null; context: Record<string, unknown>; }
export function validateSuppressionInput(input: SuppressionRuleInput): { ok: true; rule: SuppressionRuleInput } | { ok: false; error: string };
export function findSuppression(f: SuppressibleFinding, rules: SuppressionRule[], deviceTags: string[] | null): SuppressionRule | null;
```
- Consumes: `ipInCidr`, `isValidIp`, `isValidCidr` (Task 1).

Validation rules (each pinned by a test): name required, trimmed, 1–200 chars; `kinds` defaults `[]`, every entry ∈ SUPPRESSION_KINDS; `srcIp`/`dstIp` must be `isValidIp`; `srcCidr`/`dstCidr` must be `isValidCidr`; **at least one identity dimension** (`deviceId|deviceTag|srcIp|srcCidr|dstIp|dstCidr|hostname` non-null) — kinds-only rejected with an explicit message; `enabled` defaults true; `includeIocHits` defaults false; `deviceId`/`deviceTag`/`hostname` trimmed non-empty or null; `note` trimmed ≤2000; unknown extra keys ignored.

Matcher rules (each pinned): skip `!enabled` rules; `kinds` empty = all kinds, else exact membership; **IOC gate** — `f.kind ∈ {ioc-hit, dns-ioc-hit}` && `!rule.includeIocHits` → rule skipped; AND across dimensions present on the rule: `deviceId` exact; `deviceTag` ∈ `deviceTags` (null/absent list → no match); `srcIp`/`dstIp` via `ipInCidr(f.ip, rule.ip + (/32|/128 by family))` with the finding side required non-null; `srcCidr`/`dstCidr` via `ipInCidr(f.ip, rule.cidr)` non-null required (so dst rules never match port-scan rows); `hostname` — `String(f.context.hostname ?? f.context.srcHostname ?? f.context.client ?? '')` trimmed+lowercased === rule.hostname (lowercased); first match in array order wins (`getActiveSuppressions` orders by `created_at ASC, id` so first-match is deterministic for overlapping rules).

- [ ] **Step 1: RED** — write `securitySuppressions.test.ts` covering every validation rule + matcher rule above (build a `mkRule()` fixture helper; ~20 cases).
- [ ] **Step 2: Run RED** — `cd api && npx jest src/securitySuppressions.test.ts` → FAIL (exports missing).
- [ ] **Step 3: Implement** the pure module (no db import yet).
- [ ] **Step 4: GREEN** — same command → PASS; `npx tsc --noEmit` clean.
- [ ] **Step 5: Parity guard** — add a test in the same file: `fs.readFileSync('src/workers/flowSecurity.ts')`, extract the `FLOW_SECURITY_KINDS = [...]` array literal, assert it equals `SUPPRESSION_KINDS` element-for-element. Ledger.

### Task 3: DDL bootstrap

**Files:**
- Modify: `api/src/db.ts` (bootstrap DDL section — next to the `flow_security_findings` CREATE/ALTER block, ~line 2177)
- Test: `api/src/db.securitySuppressions.test.ts` (source-text guard, house pattern cf. `api/src/radius/caChainReplication.test.ts`)

**Interfaces:**
- Produces: table `security_suppressions` (snake_case cols: `id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled BOOLEAN NOT NULL DEFAULT TRUE, device_id TEXT, device_tag TEXT, src_ip TEXT, src_cidr TEXT, dst_ip TEXT, dst_cidr TEXT, hostname TEXT, kinds TEXT NOT NULL DEFAULT '[]', include_ioc_hits BOOLEAN NOT NULL DEFAULT FALSE, note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL`) + `CREATE INDEX IF NOT EXISTS security_suppressions_enabled_idx ON security_suppressions (enabled)`; and `ALTER TABLE flow_security_findings ADD COLUMN IF NOT EXISTS "suppressedBy" TEXT`.

- [ ] **Step 1: RED** — guard test reads `src/db.ts` and asserts each DDL line is present (CREATE TABLE, index, ALTER).
- [ ] **Step 2: Run RED** → FAIL.
- [ ] **Step 3: Implement** the DDL in the bootstrap (idempotent statements only).
- [ ] **Step 4: GREEN** → PASS; `npx tsc --noEmit` clean. Ledger.

### Task 4: `securitySuppressions` — cache + CRUD (db-backed)

**Files:**
- Modify: `api/src/securitySuppressions.ts`
- Test: extend `api/src/securitySuppressions.test.ts` (add `jest.mock('./db', …)` section per the broker pattern of `api/src/applicationPlugins.test.ts` — factory must include EVERY named export the module imports)

**Interfaces:**
- Produces:
```ts
export async function getActiveSuppressions(): Promise<SuppressionRule[]>; // enabled only; lazy load + 60s TTL cache
export async function reloadSuppressions(): Promise<SuppressionRule[]>;    // force-refresh (mutation routes call this)
export async function listSuppressions(): Promise<SuppressionListing[]>;   // export interface SuppressionListing { rule: SuppressionRule; suppressedCount: number; lastSuppressedAt: string | null; }
export async function createSuppression(input: SuppressionRuleInput): Promise<SuppressionRule>;  // uuid id; timestamps now; does NOT validate (caller did)
export async function updateSuppression(id: string, input: SuppressionRuleInput): Promise<SuppressionRule | null>; // null when no row; updated_at refreshed; does NOT validate
export async function deleteSuppression(id: string): Promise<boolean>;     // deletes the rule row only; stamp clearing is reconcileSuppressions' job (routes call it after)
export async function resolveDeviceTags(deviceId: string): Promise<string[]>; // devices.tags JSON parse, [] on null/parse failure
export async function reconcileSuppressions(): Promise<{ stamped: number; cleared: number }>; // re-evaluate ALL open findings against current rules, batch-UPDATE the stamp diff
```
- Reconciliation is JS-side: ONE sweep query `SELECT f.id, f.kind, f."srcIp", f."dstIp", f."deviceId", f.context, f."suppressedBy", d.tags AS device_tags FROM flow_security_findings f LEFT JOIN devices d ON d.id = f."deviceId" WHERE f.status = 'open'` (device tags joined in the same sweep — no per-row `resolveDeviceTags`), evaluate `findSuppression` per row (parsed device tags; `[]` on null/garbage), diff against current `suppressedBy`, `UPDATE … SET "suppressedBy" = … WHERE id = ANY($1::text[])`. NO SQL inet matching — the matcher stays the single source of truth. Every mutation route (POST/PUT/DELETE) calls it alongside `reloadSuppressions()`. `getActiveSuppressions` orders rules by `created_at ASC, id` so first-match is deterministic for overlapping rules.
- Row mapping: snake_case row → camelCase `SuppressionRule` (`kinds` JSON.parse with try/catch → `[]`); exported for tests: `export function mapSuppressionRow(r: Record<string, unknown>): SuppressionRule`.
- Counts query: `SELECT "suppressedBy" AS rule_id, COUNT(*)::int AS suppressed_count, MAX("lastSeenAt") AS last_suppressed_at FROM flow_security_findings WHERE "suppressedBy" = ANY($1::text[]) GROUP BY 1`.
- Consumes: `pool` from `./db`; Task 2 types.

- [ ] **Step 1: RED** — tests with mocked pool: `mapSuppressionRow` shape + kinds fallback; `getActiveSuppressions` caches (second call within TTL issues no query) and filters `enabled`; `reloadSuppressions` bypasses TTL; `createSuppression` INSERT params (kinds JSON-stringified, include_ioc_hits bool); `updateSuppression` returns null on no rows; `deleteSuppression` deletes the rule row (stamp clearing is reconciliation's job); `resolveDeviceTags` parses `["a","b"]` and returns `[]` for null/garbage; `listSuppressions` merges counts (rule without rows → 0/null); `reconcileSuppressions`: matching open rows land in the stamp UPDATE (by id), no-longer-matching rows in the clear UPDATE, untouched rows in neither, counts returned.
- [ ] **Step 2: Run RED** → FAIL.
- [ ] **Step 3: Implement** (raw SQL via `pool`, house style).
- [ ] **Step 4: GREEN** → PASS; `npx tsc --noEmit` clean. Ledger.

### Task 5: `upsertFinding` gate

**Files:**
- Modify: `api/src/workers/flowSecurity.ts` (`upsertFinding`, ~line 496 — all four SQL sites)
- Test: extend `api/src/workers/flowSecurity.test.ts` (existing mocks: db/uuid/systemSettings/notifications)

**Interfaces:**
- Consumes: `getActiveSuppressions`, `findSuppression`, `resolveDeviceTags` (Task 4); `FindingInput` stays local (structural compatibility with `SuppressibleFinding` — no import).
- Behavior change inside `upsertFinding`: load rules once at the top; if any rule uses `deviceTag` and `f.deviceId` is set → `resolveDeviceTags(f.deviceId)`; `match = findSuppression(f, rules, tags)`; stamp `match?.id ?? null` into ALL four SQL sites (dedupeKey INSERT/UPDATE, IP INSERT/UPDATE — new `"suppressedBy"` column, param appended in a fixed position); return `match ? false : isNew` on every path.
- Explicitly NOT touched: seen-set writes (detector 1 baseline), `notifyFinding`, auto-resolve/retention.

- [ ] **Step 1: RED** — new tests (mock `getActiveSuppressions` via the db mock or module mock — choose the lighter one; rules list is the test input):
  1. matching rule + NEW finding (no dedupeKey path) → INSERT SQL contains `"suppressedBy"`, param carries the rule id, returns `false`;
  2. matching rule + existing open row → UPDATE stamps rule id, returns `false`;
  3. row previously stamped, rules now empty/disabled → UPDATE sets `suppressedBy` NULL, returns `true` (isNew semantics preserved);
  4. `ioc-hit` finding + rule with `includeIocHits:false` → no stamp, returns `true`;
  5. dedupeKey path + matching rule → stamp + `false`;
  6. no rules at all → INSERT/UPDATE still carry the column (NULL) and behavior otherwise unchanged (existing suite must stay green — param-position shifts are updated in the same commit).
- [ ] **Step 2: Run RED** — `cd api && npx jest src/workers/flowSecurity.test.ts` → new tests FAIL, existing pass (or fail only on param-index shifts, fixed in Step 3).
- [ ] **Step 3: Implement** the gate.
- [ ] **Step 4: GREEN** → full file PASS; run the three other writer suites (`threatIntel`, `dnsSecurity`, `logRules`) — they import `upsertFinding`; their tests must stay green. `npx tsc --noEmit` clean. Ledger.

### Task 6: Routes + `flows:write` permission

**Files:**
- Modify: `api/src/routes/flows.ts`, `api/src/auth/permissions.ts`
- Test: `api/src/routes/flows.suppressionsGate.test.ts` (source-text guard, house pattern cf. `api/src/routes/devices.execGate.test.ts`)

**Interfaces:**
- Consumes: `validateSuppressionInput` (Task 2), `listSuppressions/createSuppression/updateSuppression/deleteSuppression/reloadSuppressions/reconcileSuppressions` (Task 4).
- Routes (all inside the existing flows router, `requireAuth` first):
  - `GET /flows/security/suppressions` — `requirePermission('flows:read')` → `{ suppressions: SuppressionListing[] }`
  - `POST /flows/security/suppressions` — `requirePermission('flows:write')` → validate → 400 `{ error }` → create → `reloadSuppressions()` + `reconcileSuppressions()` → 201 `{ suppression }`
  - `PUT /flows/security/suppressions/:id` — `flows:write` → validate (FULL input — UI sends the whole object; "partial" in the spec means partial-visibility of fields, validation stays whole-object) → update → 404 `{ error: 'suppression not found' }` → reload + reconcile → `{ suppression }`
  - `DELETE /flows/security/suppressions/:id` — `flows:write` → delete → 404 or `{ deleted: true }`; then reload + reconcile (reconciliation clears stamps of rows whose rule vanished — no dedicated bulk-clear UPDATE)
  - `GET /flows/security` — new query param `suppressed` ∈ `exclude`(default)|`include`|`only`: exclude → `AND "suppressedBy" IS NULL`; only → `AND "suppressedBy" IS NOT NULL`; include → no clause. SELECT + row mapping gain `suppressedBy: string | null`.
- Permission catalog: `'flows:write': 'Create, edit and delete security-finding suppression rules (Flows → Security)'` placed after `flows:read` with a comment (admin role picks it up automatically).

- [ ] **Step 1: RED** — gate test: regex each suppression `router.<method>(…)` declaration up to its handler; assert `requirePermission('flows:read')` on GET and `requirePermission('flows:write')` on POST/PUT/DELETE; assert every mutation handler calls BOTH `reloadSuppressions()` and `reconcileSuppressions()`; assert the GET /security clause logic contains the three `suppressedBy` variants.
- [ ] **Step 2: Run RED** → FAIL.
- [ ] **Step 3: Implement** routes + permission + param/clause/SELECT/mapping changes.
- [ ] **Step 4: GREEN** → PASS; existing `flows` route tests (if any) stay green; `npx tsc --noEmit` clean. Ledger.

### Task 7: Automation trigger guard

**Files:**
- Modify: `api/src/workers/automations.ts` (`evaluateSecurityFindingTriggers` scan SQL, ~line 1007)
- Test: `api/src/workers/automations.suppressions.test.ts` (source-text guard)

**Interfaces:**
- Change: the scan SQL builder gains `AND "suppressedBy" IS NULL` right after `WHERE status = 'open' AND "firstSeenAt" > $1` (before the optional kinds clause).

- [ ] **Step 1: RED** — guard test: read `src/workers/automations.ts`, regex the securityFinding scan block, assert the guard is present.
- [ ] **Step 2: Run RED** → FAIL. **Step 3: Implement.** **Step 4: GREEN** + existing `automations.*` suites stay green + tsc clean. Ledger.

### Task 8: OpenAPI spec

**Files:**
- Modify: `openapi/unified-network-manager.openapi.yaml`

**Interfaces:**
- New paths: `/flows/security/suppressions` (get, post) and `/flows/security/suppressions/{id}` (put, delete) — tags `[Flows]`; **`{id}` declared `in: path` for EVERY method on the path** (validate-openapi parity — the MCP bridge strips undeclared params); operationId naming copied from the neighboring `/flows/security` operations (check how specTools derives tool names; match the existing convention exactly).
- Schema `SecuritySuppression`: required `[id, name, enabled, kinds, includeIocHits, note, createdAt, updatedAt]`; dimension props `type: string, nullable: true` (house style); `kinds`: array of string with the 9-kind enum; `includeIocHits`/`enabled` boolean. Schema `SecuritySuppressionInput`: required `[name]`, optional dimensions/kinds/includeIocHits/enabled/note. `SecuritySuppressionListing`: rule + `suppressedCount` integer + `lastSuppressedAt` string nullable.
- `GET /flows/security`: new query param `suppressed` (string enum `[exclude, include, only]`, default `exclude`, described); finding-row schema (~line 14892) gains `suppressedBy` string nullable.
- [ ] **Step 1:** write the spec additions.
- [ ] **Step 2:** `NODE_PATH=/opt/data/UnifiedNetworkManager/node_modules node validate-openapi.cjs` → exit 0.
- [ ] **Step 3:** `cd api && npx jest src/openapi.specCompile.test.ts` → PASS. Ledger.

### Task 9: webapp — client, dialog, Flows tab

**Files:**
- Modify: `webapp/src/api/client.ts`, `webapp/src/pages/Flows.tsx`
- Create: `webapp/src/components/SecuritySuppressionsDialog.tsx`, `webapp/src/components/SecuritySuppressionsDialog.test.tsx`

**Interfaces:**
- client.ts: `export interface SecuritySuppression { …SuppressionRule fields… }`, `export interface SecuritySuppressionListing { rule: SecuritySuppression; suppressedCount: number; lastSuppressedAt: string | null }`; methods `flowsSecuritySuppressions()`, `createFlowSecuritySuppression(input)`, `updateFlowSecuritySuppression(id, input)`, `deleteFlowSecuritySuppression(id)`; `flowsSecurity(params)` gains `suppressed?: 'exclude' | 'include' | 'only'`; `FlowSecurityFinding` gains `suppressedBy: string | null`.
- Dialog (DialogShell-based — read `DialogShellProps` + `docs/DESIGN-LANGUAGE.md` + `styles.ts` first; constants not hand-written class strings; `useTimeFormat()` for timestamps; 12px floor; token colors only): props `{ open: boolean; onClose: () => void; onChanged: () => void; canWrite: boolean; prefill?: Partial<SuppressionRuleInput> }`. List mode: rules (name, match-summary line, kinds, enabled switch, IOC badge, "suppressed N (retention window)" count, updated via useTimeFormat) + edit/delete buttons gated on `canWrite` + "New rule" button. Form mode: name, dimension fields (device id, device tag, src ip, src cidr, dst ip, dst cidr, hostname — `fieldCls`/`fieldErrorCls` swap-not-append), kinds checkbox chips (from the client's `FLOW_SECURITY_FINDING_KINDS`), `includeIocHits` checkbox with `helpCls` warning, note textarea; save → create/update → `onChanged()`; delete → confirm → `onChanged()`. Prefill opens the form in create mode with the given fields.
- Flows.tsx Security tab: toolbar gains "Suppressions" button (badge = rule count; `can('flows:read')` surface, dialog itself read-only without `flows:write`) + "Show suppressed" toggle (state → `flowsSecurity({ suppressed: showSuppressed ? 'include' : 'exclude' })`); findings table gains a trailing Actions column with a "Suppress…" button gated `can('flows:write')` → opens the dialog prefilled `{ name: '<hostname ?? srcIp ?? deviceName> <kind label>', kinds: [row.kind], srcIp: row.srcIp ?? null, dstIp: row.dstIp ?? null, deviceId: row.deviceId ?? null, hostname: <context.hostname ?? context.srcHostname ?? context.client ?? null> }` (context is already on the row — extract client-side); suppressed rows render muted (`opacity-60`) with a "suppressed" pill naming the rule (resolved from the suppressions listing; `title` = note). Save/delete → invalidate both queries (follow the page's existing refetch pattern).
- Test (dialog, jsdom): ResizeObserver stub; `vi.hoisted` state + partial `vi.mock('../api/client')` keeping the REAL `ApiError`; `afterEach(cleanup)`; cases: list renders rules + counts; create submits validated form values (assert at the api boundary); edit loads the rule into the form; delete calls the api; `canWrite=false` hides mutation controls. NO page-level Flows test (no existing Flows.test.tsx precedent; tsc + dialog tests carry it — ledger this ruling).

- [ ] **Step 1: RED** — dialog test file (cases above).
- [ ] **Step 2: Run RED** — `cd webapp && npx vitest run src/components/SecuritySuppressionsDialog.test.tsx` → FAIL.
- [ ] **Step 3: Implement** client.ts + dialog + Flows.tsx changes.
- [ ] **Step 4: GREEN** — dialog test PASS; `cd webapp && npx vitest run src/components/SecuritySuppressionsDialog.test.tsx` then full `npx vitest run --maxWorkers=1`; `npm run build` (tsc gate) clean; esbuild per-file sanity on each touched .tsx; grep removed symbols for dead-code (noUnusedLocals is off). Ledger.

### Task 10: Full verification + review package

- [ ] `cd api && npx jest --maxWorkers=2` full suite — compare counts vs Task 0 baseline: delta = exactly the tests added (new files: ipCidr, securitySuppressions, db.securitySuppressions, flows.suppressionsGate, automations.suppressions + extensions to flowSecurity.test.ts). Rotating/SIGKILL failures = contention, re-run capped.
- [ ] `cd api && npx tsc --noEmit` → clean.
- [ ] `cd webapp && npx vitest run --maxWorkers=1` full — delta vs baseline; `npm run build` → clean.
- [ ] `NODE_PATH=/opt/data/UnifiedNetworkManager/node_modules node validate-openapi.cjs` → exit 0.
- [ ] `git status` in the worktree shows ONLY intended files (no lockfile churn, no stray artifacts); restore any `package-lock.json` dirt.
- [ ] Assemble the review package from the WORKING TREE (user-gated commits → no commit range): `git diff` + full contents of untracked new files into `.superpowers/sdd/<plan>/review-package.diff`.
- [ ] Final whole-branch review: dispatch ONE fresh reviewer (subagent) with the package, plan + spec paths, the Review Focus list verbatim, and the ledger's Ruling lines. Apply Critical/Important findings in ONE TDD-verified fix pass; ledger Minors as deferred.
- [ ] Report to the user: what was built, verification numbers, rulings, deferred minors — and ask for commit authorization.

## Self-review notes (written with the plan)

- Spec coverage: §1 data model → Tasks 2–4; §2 enforcement → Tasks 1, 5; §3 API → Tasks 6, 8 (+permission); §4 automations → Task 7; §5 webapp → Task 9; §6 OpenAPI/MCP → Task 8; §7 tests → distributed per task; rollout → Task 10 verification. Gap check: the design's "show suppressed toggle + per-rule counts + pills" all land in Task 9; "Suppress…" bridge in Task 9; retention semantics are existing behavior (no code).
- Type consistency: `SuppressionRule`/`SuppressionRuleInput`/`SuppressibleFinding`/`SuppressionListing` names identical across Tasks 2/4/5/6/9; webapp `SecuritySuppression` mirrors the api schema field-for-field (client.ts parity rule).
- The plan carries no commit steps by design (user gate) — the ledger Ruling at setup covers every task.