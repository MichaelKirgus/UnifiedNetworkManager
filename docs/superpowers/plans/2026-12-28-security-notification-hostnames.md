# Security Notification Hostnames — Implementation Plan

> **Required sub-skill:** using **superpowers:executing-plans** (native, in-session) — user pre-authorized: "Draft an plan then implement." Do NOT dispatch subagents.
> **Spec:** `docs/superpowers/specs/2026-12-28-security-notification-hostnames-design.md`

**Goal:** every security notification (all four families) identifies its IPs by name — documented-host names first, then live-inventory hostnames, then reverse DNS — embedded in message text (the only thing the Notifications UI renders) and in finding `context`.

**Architecture:** one new shared util (`api/src/utils/notificationHostnames.ts`) providing cache-first, best-effort name resolution over `documented_hosts` → `hosts` → `resolveHostnames` (existing rDNS pipeline). Every emitter enriches its finding `context` before `upsertFinding` and renders labels in detail/title strings. `upsertFinding` already refreshes `detail`/`context` on conflict, so ongoing findings stay name-current.

**Tech stack:** TypeScript, Express/pg API (no frontend changes — Security page renders `detail`, which carries the labels automatically).

**Base:** worktree `/opt/data/UnifiedNetworkManager-wt/security-notif-hostnames`, branch `feat/security-notification-hostnames` @ `origin/main` (df66aa04). Provisioned per unm-local-dev (api+sdk node_modules hardlinked, SDK relinked as relative symlink + built).

## Global Constraints

- **Commits are user-gated.** The repo owner's standing rule: no commit without explicit authorization (e.g. standalone "Commit."). Commit steps below are checkpoints — **ask before executing them**; until then leave changes in the working tree. Never `git add -A`; stage explicitly by path. Check `git status` for lockfile churn before any commit (the worktree was provisioned with `cp -al`, no installs should have dirtied locks).
- **Best-effort contract:** enrichment must never throw out of a detector or break a beat. Every SQL/lookup stage is individually try/caught; failures degrade to fewer names.
- **No DNS when rDNS is disabled:** the reverse-DNS stage only runs via `resolveHostnames`, which returns an empty map when `rdnsEnabled` is false. Inventory SQL reads are local and always on. No new system settings; no OpenAPI surface changes (no routes added).
- **Dedupe keys must not change** (`flow-security:${kind}:...`, `flow-security:ioc-hit:...`, `flow-security:dns-ioc-hit:...`, `log-rule:...`).
- **Fallback rule:** wherever no name resolves, output the bare IP — never the strings `undefined`/`null` in any title/message/detail.
- **Tests:** api package uses jest (NEVER vitest): `cd api && npx jest <path>` focused; full sweeps `npx jest --maxWorkers=2` (8 GiB cgroup — never default worker count). Typecheck: `cd api && npx tsc --noEmit`. Baseline recorded in `~/profiles/unm-dev/cache/scratch/secnotif-baseline.log` — compare suite/test counts after changes; only NEW failures are ours to fix.
- **Exact message formats** are pinned in the spec ("Message formats (pinned)") — do not paraphrase them.
- Prefer existing house patterns: `answerPool`/`SQL.*` matchers in flowSecurity.test.ts; `jest.mock('uuid', …)` where a suite imports a worker; partial `jest.mock` with `jest.requireActual` when a module's pure exports must stay real.

## Review focus (failure modes most likely to bite)

1. **rDNS disabled ⇒ zero DNS traffic.** With `rdnsEnabled=false`, enrichment must do inventory SQL only and return inventory names (or none). — Task 1 (unit test), Task 2 (beat test with settings mock lacking `rdnsEnabled`).
2. **Core-DB failure during enrichment must not break notifications.** A thrown stage error is caught; the notification still emits with seeded/bare labels; the beat continues. — Task 1 (stage-isolation tests), Task 2 (existing beat tests keep passing once enrichment matchers are added).
3. **Unresolvable IPs render as bare IPs.** No `undefined`/`null`/empty-paren text in any label position. — Task 1 (formatter tests), Task 2 (detector fallback test).
4. **Ongoing findings keep their semantics.** Re-enrichment on conflict-updates must not alter `dedupeKey`, occurrence bumping, or `firstSeenAt`. — Task 2 (assert dedupeKey + occurrence behavior in beat tests).
5. **Log-rule events without INET src/dst** (the common syslog case) skip enrichment entirely — no queries, no detail suffixes, no crash. — Task 4 (test).
6. **CIDR IOC values are not literals.** `matchIoc` can return a CIDR as `m.ip`; passing it through resolution must be a silent no-op and the listed label must stay the bare CIDR. — Task 1 (invalid-literal skip test), Task 3 (`iocHitLabel` test).

---

### Task 1: `notificationHostnames` util (TDD)

**Files:**
- Create: `api/src/utils/notificationHostnames.ts`
- Create: `api/src/utils/notificationHostnames.test.ts`

**Interfaces:**
- Produces (consumed by Tasks 2–4):
  ```ts
  export type NotificationHostnameSource = 'documented-host' | 'hosts' | 'reverse-dns';
  export interface NotificationHostname { hostname: string; source: NotificationHostnameSource; }
  export async function resolveNotificationHostnames(ips: string[], opts?: { budget?: number }): Promise<Map<string, NotificationHostname>>;
  export function applyHostnamesToContext(context: Record<string, unknown>, resolved: Map<string, NotificationHostname>, sides: { srcIp?: string | null; dstIp?: string | null }): void;
  export async function enrichNotificationNames(context: Record<string, unknown>, srcIp: string | null, dstIp: string | null, extraIps?: string[]): Promise<{ srcLabel: string; dstLabel: string; resolved: Map<string, NotificationHostname> }>;
  export function formatIpLabel(ip: string, hostname: string | null | undefined): string;    // 'ip (hostname)' | 'ip'
  export function formatSubjectLabel(ip: string, hostname: string | null | undefined): string; // 'hostname' | 'ip'
  export function formatClientLabel(client: string, hostname: string | null | undefined): string; // hostnames pass through; IPs → formatIpLabel
  ```

- [x] **Step 1: Write the failing tests** — `api/src/utils/notificationHostnames.test.ts`, mocking `../db` (pool) and `./reverseDns` (`resolveHostnames`), house uuid mock not needed here. Cases (each a focused `it`):
  1. documented host wins over hosts + rDNS: pool returns a `documented_host_ips` JOIN row (`dnsNames: '["finance-pc1.lab"]'`) and a hosts row for the same IP; `resolveHostnames` mock returns a PTR for it → result `{hostname: 'finance-pc1.lab', source: 'documented-host'}`.
  2. `dnsNames` empty array → falls back to `friendlyName`; malformed JSON in `dnsNames` → `friendlyName`.
  3. no documented row → hosts value, `source: 'hosts'`; two hosts rows for one IP → newest first wins (mock returns rows in `lastSeenAt DESC` order; implementation takes the first unseen).
  4. IPs unresolved by inventory are passed to `resolveHostnames` with `budget = min(unique.length, 8)`; its results are tagged `'reverse-dns'`; null values are skipped.
  5. `resolveHostnames` returning an empty map (rDNS disabled) → no `'reverse-dns'` entries; inventory results survive.
  6. invalid/empty literals (`''`, `'not-an-ip'`, a CIDR `'10.0.0.0/24'`) are never passed to `resolveHostnames` and never match SQL; duplicates collapse; >8 unique IPs are sliced after dedupe (src/dst-first ordering is the caller's contract — util just slices in given order).
  7. stage isolation: documented query throws → hosts + rDNS still resolved; hosts query throws → rDNS still resolved; `resolveHostnames` throws → inventory results survive; the function never rejects.
  8. `formatIpLabel('1.2.3.4','cdn.example')` → `'1.2.3.4 (cdn.example)'`; `formatIpLabel('1.2.3.4', null)` → `'1.2.3.4'`; `formatSubjectLabel('1.2.3.4','host')` → `'host'`, `formatSubjectLabel('1.2.3.4', null)` → `'1.2.3.4'`; `formatClientLabel('laptop.lab','x')` → `'laptop.lab'` (hostname passes through even with a hostname arg), `formatClientLabel('10.0.0.5','h')` → `'10.0.0.5 (h)'`.
  9. `applyHostnamesToContext` writes `srcHostname`/`srcHostnameSource`/`dstHostname`/`dstHostnameSource` only for sides present in the map; leaves other keys untouched.
  10. `enrichNotificationNames` overwrites a seeded `context.srcHostname` only when the helper resolved that side; returns `srcLabel` (subject-style) and `dstLabel` (ip-style); `extraIps` names are in `resolved` but NOT written to context.

- [x] **Step 2: Run tests to verify they fail** — `cd api && npx jest src/utils/notificationHostnames.test.ts` → compile error (module does not exist). Expected: FAIL.

- [x] **Step 3: Implement the util** — per the spec. Key implementation points:
  - `resolveNotificationHostnames`: dedupe/trim/filter empty → `slice(0, 8)`; stage 1 SQL: `SELECT hip.address, dh."dnsNames", dh."friendlyName" FROM documented_host_ips hip JOIN documented_hosts dh ON dh.id = hip."hostId" WHERE hip.address = ANY($1::text[])`; stage 2 SQL: `SELECT ip, hostname FROM hosts WHERE ip = ANY($1::text[]) AND hostname IS NOT NULL AND hostname <> '' ORDER BY "lastSeenAt" DESC`; stage 3: `resolveHostnames([...unresolved], opts?.budget ?? Math.min(unresolved.size, 8))`. Each stage in its own try/catch with `console.warn` (house style: `// eslint-disable-next-line no-console` where the file has that lint). `documentedName()` helper: `JSON.parse(dnsNames)` → first non-empty string entry, else trimmed `friendlyName`, else null.
  - `formatClientLabel`: `net.isIP(client) === 0 ? client : formatIpLabel(client, hostname)` (import `net` from `'node:net'`, dnsSecurity precedent).
  - `enrichNotificationNames`: `resolved = await resolveNotificationHostnames([srcIp, dstIp, ...(extraIps ?? [])].filter(Boolean))` → `applyHostnamesToContext(context, resolved, { srcIp, dstIp })` → labels read back from `context` (so seeded values survive when unresolved): `srcLabel = srcIp ? formatSubjectLabel(srcIp, context.srcHostname) : ''`, `dstLabel = dstIp ? formatIpLabel(dstIp, context.dstHostname) : ''`.
  - JSDoc on each export; note the best-effort contract and the `rdnsEnabled` gate.

- [x] **Step 4: Run tests to verify they pass** — `cd api && npx jest src/utils/notificationHostnames.test.ts` → all green (20/20).

- [ ] **Step 5: Commit checkpoint (user-gated)** — stage `api/src/utils/notificationHostnames.ts api/src/utils/notificationHostnames.test.ts docs/superpowers/specs/2026-12-28-security-notification-hostnames-design.md docs/superpowers/plans/2026-12-28-security-notification-hostnames.md`; message `feat(security): shared hostname enrichment util for security notifications`. **Ask the user first.**

---

### Task 2: flowSecurity wiring (4 detectors + `notifyFinding`)

**Files:**
- Modify: `api/src/workers/flowSecurity.ts` (imports; `detectNewDestinations` :593, `detectPortScans` :651, `detectEgressBaseline` :700, `detectBeacons` :784; `notifyFinding` :552)
- Modify: `api/src/workers/flowSecurity.test.ts` (SQL matchers; enrichment matchers; new label tests)

**Interfaces:**
- Consumes from Task 1: `enrichNotificationNames`, `formatIpLabel`, `formatSubjectLabel` (imported from `'../utils/notificationHostnames'`).
- Detector context contract: `context.srcHostname`/`dstHostname` may be pre-seeded from the agg query (`MAX("srcHostname")`, new `MAX("dstHostname") AS dst_hostname`); enrichment overwrites only on resolution.

- [x] **Step 1: Update existing test matchers (RED prep)** — in `flowSecurity.test.ts`:
  - The detector SQL gains `, MAX("dstHostname") AS dst_hostname` (new-destination, egress, beacon queries) — adjust the `SQL.newDstDetector`/`SQL.egressBaseline`/`SQL.beaconDetector` matcher constants only if they anchor on text the edit changes (check each; substring matchers that still match need no change).
  - Add two matcher constants + rows: `notifDocumentedHosts: /documented_host_ips/` → `rows: []`, `notifHosts: /FROM hosts/` → `rows: []`; add both to the `answerPool([...])` list of the "proceeds to detection once the backfill completed" beat test (:638) and any other beat test whose detectors produce findings — otherwise `answerPool` throws `unexpected pool.query`.
  - [x] Run `cd api && npx jest src/workers/flowSecurity.test.ts` → existing tests still pass (enrichment resolves nothing; labels fall back to seeded/bare).

- [x] **Step 2: Write failing tests for label enrichment** — new `it` blocks in the beat describe (or a new `describe('hostname enrichment')`):
  1. **documented dst name in message:** `notifDocumentedHosts` returns `[{ address: '9.9.9.9', dnsNames: '["printer-01.lab"]', friendlyName: null }]`; new-dst detector row `{ srcIp: '10.0.0.5', dstIp: '9.9.9.9', est_bytes: '5000', country: 'US', hostname: 'laptop', dst_hostname: null, device_id: null }` → `mockEmitNotification` called with detail containing `to internet destination 9.9.9.9 (printer-01.lab)`; the finding insert's `context.dstHostname === 'printer-01.lab'` and `context.dstHostnameSource === 'documented-host'` (assert via `mockPool.query` insert-call inspection, house style).
  2. **hosts src overwrite:** `notifHosts` returns `[{ ip: '10.0.0.5', hostname: 'finance-pc1' }]`, flow seed `hostname: 'laptop'` → title uses `finance-pc1` (helper result beats the seed; settings mock lacks `rdnsEnabled` ⇒ no DNS stage).
  3. **bare-IP fallback:** both enrichment matchers return `[]` → detail contains `9.9.9.9` and NOT `(undefined)`/`(null)`/`()`; title unchanged (`New internet destination from laptop` when seed exists).
  4. **dedupe/occurrence unchanged:** the existing upsert test (:552) keeps passing verbatim — `dedupeKey` argument and `occurrences = occurrences + 1` untouched (no new assertions needed; a regression here fails the suite).

- [x] **Step 3: Run tests to verify they fail** — `cd api && npx jest src/workers/flowSecurity.test.ts` → 2 new tests FAIL (the bare-IP-fallback guard already passed by design); 34 passed.

- [x] **Step 4: Wire the detectors + `notifyFinding`:**
  - Import `{ enrichNotificationNames, formatIpLabel }` from `'../utils/notificationHostnames'`.
  - Per detector (new-destination, egress, beacon): add `MAX("dstHostname") AS dst_hostname` to the agg SELECT; parse `flowDstHostname`; build `const context: Record<string, unknown> = { …existing…, srcHostname: hostname, dstHostname: flowDstHostname }` ONCE; `const { srcLabel, dstLabel } = await enrichNotificationNames(context, srcIp, dstIp);` BEFORE `upsertFinding`; build `detail` with `srcLabel`/`dstLabel` per the pinned formats; pass the same `context` object to `upsertFinding` and `notifyFinding` (replace the two inline `context:` literals).
  - `detectPortScans`: no dst — `const { srcLabel } = await enrichNotificationNames(context, srcIp, null);` detail becomes `${srcLabel} contacted ${dsts} distinct destinations …`.
  - `notifyFinding`: `const dstLabel = f.dstIp ? formatIpLabel(f.dstIp, f.context.dstHostname as string | undefined) : '';` — `egress-baseline` title → `Unusual egress volume from ${srcLabel} to ${dstLabel}`; `beacon` title → `Possible beaconing from ${srcLabel} to ${dstLabel}`. (Other titles unchanged.)
  - Enrichment runs before EVERY upsert (new and ongoing) — keeps conflict-refreshed rows name-current; cost is 1–2 indexed SELECTs + cache-first rDNS per finding.

- [x] **Step 5: Run tests to verify they pass** — `cd api && npx jest src/workers/flowSecurity.test.ts` → all green (36/36).

- [ ] **Step 6: Commit checkpoint (user-gated)** — `feat(security): embed resolved hostnames in flow-security notifications`. **Ask first.**

---

### Task 3: threatIntel wiring (ioc-hit flow + firewall + dns-ioc)

**Files:**
- Modify: `api/src/workers/threatIntel.ts` (`matchFlows` :705, `matchFirewallEvents` :756, `matchDnsQueries` ~:882, `notifyIocHit` :681; new exported pure `iocHitLabel`)
- Modify: `api/src/workers/threatIntel.test.ts` (pure test for `iocHitLabel`)

**Interfaces:**
- Consumes from Task 1: `resolveNotificationHostnames`, `applyHostnamesToContext`, `formatIpLabel`, `formatClientLabel`, `enrichNotificationNames`.
- Produces: `export function iocHitLabel(h: { ip: string; hostname?: string | null }): string` — `hostname ? \`${ip} (${hostname})\` : ip`.

- [x] **Step 1: Write the failing test** — `threatIntel.test.ts`: `iocHitLabel({ ip: '1.2.3.4', hostname: 'c2.example' })` → `'1.2.3.4 (c2.example)'`; `iocHitLabel({ ip: '2001:db8::1' })` → `'2001:db8::1'`; `iocHitLabel({ ip: '10.0.0.0/24', hostname: null })` → `'10.0.0.0/24'` (CIDR passthrough). Run → FAIL (not exported).

- [x] **Step 2: Implement `iocHitLabel`** (one-liner + JSDoc) → test passes.

- [x] **Step 3: Wire the three paths:**
  - `matchFlows`: pairRes SQL adds `MAX("dstHostname") AS dst_hostname`; per tuple: `const names = await resolveNotificationHostnames([srcIp, dstIp, m.ip]);` → `applyHostnamesToContext(context, names, { srcIp, dstIp });` → iocHits entry gains `hostname` when `names.get(m.ip)` hit: `context.iocHits = [{ ip: m.ip, sources: m.sources, ...(hit ? { hostname: hit.hostname } : {}) }]`; context seeded `srcHostname: hostname, dstHostname: flowDstHostname`; detail: `Traffic from ${formatSubjectLabel(srcIp, context.srcHostname)} to threat-intel listed destination ${formatIpLabel(dstIp, context.dstHostname)} — …`.
  - `matchFirewallEvents`: per tuple `const names = await resolveNotificationHostnames([t.src, t.dst, ...t.hits.map(h => h.ip)]);` → apply sides; iocHits entries gain `hostname`; detail: `Firewall event (${action}) involving threat-intel listed IP${t.hits.length > 1 ? 's' : ''} ${t.hits.map(iocHitLabel).join(', ')} — ${formatIpLabel(t.src, names.get(t.src)?.hostname ?? null)} → ${formatIpLabel(t.dst, names.get(t.dst)?.hostname ?? null)}.`
  - `matchDnsQueries`: after `clientIp` resolution: `const names = await resolveNotificationHostnames([clientIp]);` → `context.srcHostname = names.get(clientIp)?.hostname ?? undefined;` (only when hit); detail client part uses `formatClientLabel(t.client, context.srcHostname)` (hostname clients pass through unchanged).
  - `notifyIocHit`: `listed = f.context.iocHits.map((h) => iocHitLabel(h as { ip: string; hostname?: string | null })).join(', ')` — title becomes `Threat-intel hit: ${listed}` with names when present.
  - `resolveClientHostnames` stays as-is (hostname→IP direction).

- [x] **Step 4: Run tests** — `cd api && npx jest src/workers/threatIntel.test.ts` → green.

- [ ] **Step 5: Commit checkpoint (user-gated)** — `feat(security): embed resolved hostnames in threat-intel notifications`. **Ask first.**

---

### Task 4: dnsSecurity + logRules wiring

**Files:**
- Modify: `api/src/workers/dnsSecurity.ts` (DGA loop :368, tunnel loop :399, `notifyDnsSecurityFinding` :233)
- Modify: `api/src/workers/logRules.ts` (`handleHit` :149; new exported pure `buildLogRuleDetail`)
- Create: `api/src/workers/logRules.test.ts`

**Interfaces:**
- Consumes from Task 1: `enrichNotificationNames`, `formatIpLabel`, `formatSubjectLabel`, `formatClientLabel`.
- Produces: `export function buildLogRuleDetail(ruleName: string, message: string, extras: { srcIp?: string | null; dstIp?: string | null; srcHostname?: string | null; dstHostname?: string | null }): string` — base `${ruleName}: ${message.slice(0, 240)}` + ` — from ${formatIpLabel(srcIp, srcHostname)}` when `srcIp && srcHostname` + ` — to ${formatIpLabel(dstIp, dstHostname)}` when `dstIp && dstHostname`.

- [x] **Step 1: Write failing tests** — `logRules.test.ts` (uuid mock; import `buildLogRuleDetail` — pure, no DB):
  1. no hostnames → `'SSH brute: msg'` (base unchanged, 240-slice preserved).
  2. `{ srcIp: '10.0.0.5', srcHostname: 'finance-pc1' }` → `'SSH brute: msg — from 10.0.0.5 (finance-pc1)'`.
  3. both sides resolved → `… — from 10.0.0.5 (finance-pc1) — to 1.2.3.4 (cdn.example)`.
  4. IP present but NO hostname → base only (no empty parens, no `undefined`).
  Run → FAIL (not exported).

- [x] **Step 2: Implement `buildLogRuleDetail`** in logRules.ts → test passes.

- [x] **Step 3: Wire logRules `handleHit`:** reorder to: build `context` (existing keys) → `if (row.srcIp || row.dstIp) { await enrichNotificationNames(context, row.srcIp ?? null, row.dstIp ?? null); }` → `const detail = buildLogRuleDetail(cr.rule.name, row.message, { srcIp: row.srcIp, dstIp: row.dstIp, srcHostname: (context.srcHostname as string | null) ?? null, dstHostname: (context.dstHostname as string | null) ?? null });` → `upsertFinding` → `emitNotification` (title unchanged: `Log rule hit: ${cr.rule.name}`). Threshold logic untouched.

- [x] **Step 4: Wire dnsSecurity:** in both detector loops, after `clientIp` is known and `context` built: `const { srcLabel } = await enrichNotificationNames(context, clientIp, null);` — detail client part: `formatClientLabel(row.client, (context.srcHostname as string | undefined) ?? null)` (replaces bare `${row.client}` / `${client}`); `notifyDnsSecurityFinding` titles: `dga` → `DGA-like domain queried by ${formatSubjectLabel(f.srcIp, f.context.srcHostname as string | undefined)}`, `dns-tunnel` → `Possible DNS tunneling from ${formatSubjectLabel(f.srcIp, f.context.srcHostname as string | undefined)}` (import `formatSubjectLabel`).
  No new unit tests: dnsSecurity.test.ts covers pure heuristics only (house pattern); the wiring is thin and verified by tsc + the shared util's unit tests + the e2e gate.

- [x] **Step 5: Run tests** — `cd api && npx jest src/workers/logRules.test.ts src/workers/dnsSecurity.test.ts` → green.

- [ ] **Step 6: Commit checkpoint (user-gated)** — `feat(security): embed resolved hostnames in dns-security and log-rule notifications`. **Ask first.**

---

### Task 5: Docs, e2e gate, full verification

**Files:**
- Modify: `docs/FLOWS.md`, `docs/SECURITY.md` (one paragraph each: notifications/findings embed resolved hostnames — documented → inventory → rDNS, rDNS gated by `rdnsEnabled`; `context.srcHostname`/`dstHostname` available to automation templates)
- Modify: `scripts/e2e-threat-intel.ts` (documented-host assertion)

- [x] **Step 1: Docs** — add the paragraph to both files near their findings/notification sections (FLOWS.md §"All findings share flow_security_findings…"; SECURITY.md §"Routing security alerts"). Keep it to 3–4 lines; link the spec.

- [x] **Step 2: e2e extension** — in `scripts/e2e-threat-intel.ts`, BEFORE crafting firewall events: register `FEED_IOC_HOST` as a documented host via the documented-hosts REST API (or direct SQL insert matching the script's existing seeding style — check how it seeds sources) with `dnsNames: ['e2e-listed-host.test']`; after the beat raises findings, add a `check()`: the ioc-hit finding's `context.iocHits[0].hostname === 'e2e-listed-host.test'` (and/or detail contains `e2e-listed-host.test`). **Stack-dependent:** if no UNM stack is reachable, record SKIP + the exact re-run command in the task report (unm-local-dev skip-with-ledger rule) — do NOT block.

- [x] **Step 3: Full verification** —
  1. `cd api && npx jest --maxWorkers=2 > ~/profiles/unm-dev/cache/scratch/secnotif-after.log 2>&1; echo RC=$?` — compare suite/test counts against baseline (`secnotif-baseline.log`): delta must equal exactly the added tests (notificationHostnames ~10, flowSecurity +3, threatIntel +1, logRules +4); adjudicate any SIGKILL/rotating failures per unm-local-dev (isolated re-run decides).
  2. `cd api && npx tsc --noEmit` → clean.
  3. `git status` → only intended files; no lockfile churn.

- [ ] **Step 4: Commit checkpoint (user-gated)** — `docs+e2e for security notification hostnames` + any pending task commits. **Ask first.**

---

## Out of scope

- Webapp rendering of `context` (Security page already shows `detail`; Notifications UI change is a separate ask).
- New settings/toggles (inventory reads always on; rDNS gated by existing `rdnsEnabled`).
- OpenAPI changes (no routes added).
- Backfill/rollup changes (flows.ts untouched — enrichment is emit-time only).

## Implementation notes (deviations from plan text)

1. **logRules detail suffix inlined** instead of a separate exported `buildLogRuleDetail`
   helper: `logRules.test.ts` is a structural source-contract suite (the beat cannot run
   in unit tests — worker-harness rule 13), so the enrichment contract is pinned there
   (enrich-before-upsert ordering; names appended only when a side resolves; null sides
   skipped) rather than via a pure-function test.
2. **dnsSecurity title** uses `(f.context.srcHostname as string | undefined) ?? f.srcIp`
   (equivalent to `formatSubjectLabel`); no new beat scaffolding was added — the suite is
   pure-function only and the label helpers are unit-covered by `notificationHostnames.test.ts`.
3. **flowSecurity detector SQL**: the worktree's queries use the real columns
   (`dstCountryCode`, `srcDeviceId`, `SUM(...)::bigint`) — the plan's illustrative SQL used
   slightly different aliases; the wiring is unchanged in substance (add `dst_hostname`,
   enrich before `upsertFinding`, labels in detail/title).
4. **threatIntel flow path**: `dst_hostname` added to the pairRes query; the listed
   indicator itself is enriched via `extraIps` so `iocHits[].hostname` (and the notification
   title `Threat-intel hit: ip (name)`) carries the name even when it differs from dst.

### e2e SKIP ledger (Task 5 Step 2)

The e2e extension is implemented (`seedDocumentedHost` + `ev1 listed IP enriched with
documented hostname` check + purge cleanup; script parse/load verified via tsx). The RUN
is **SKIP**: no UNM stack reachable from the dev container (127.0.0.1:8080 and :5432
refused; no `.env` token target). Re-run on any host with stack access:

```
cd <repo> && API_URL=http://<unm-host>:8080/v1 DATABASE_URL=postgresql://unm:***@<unm-host>:5432/unm UNM_API_TOKEN=*** tsx scripts/e2e-threat-intel.ts
```

Expected new line: `ok  ev1 listed IP enriched with documented hostname — …`.

### Final verification results (Task 5 Step 3)

- Full suite: **175 suites / 2049 tests, all passing** (baseline 174/2021; delta +1 suite
  = notificationHostnames.test.ts, +28 tests = 20 util + 3 flowSecurity + 3 threatIntel +
  2 logRules — exact match).
- `tsc --noEmit`: clean.
- `git status`: only intended files (10 modified + 4 new); no lockfile churn; main
  checkout untouched.
- e2e: SKIP (stack unreachable — see ledger above).
