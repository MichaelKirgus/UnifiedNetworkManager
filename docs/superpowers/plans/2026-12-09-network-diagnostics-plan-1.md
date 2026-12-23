# Network Diagnostics — Plan 1: SDK Contracts + generic-ssh Reference Implementation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a `diagnostics` capability to the UNM plugin SDK (typed request/result contracts + shared validator) and implement all six diagnostic tests (ping, port-check, traceroute, dns-check, route-lookup, capture) in the generic-ssh plugin as the reference implementation.

**Architecture:** Vendor command knowledge stays inside the plugin. The SDK owns the typed contract (request/response interfaces, a pure param validator, shared output parsers, default limits); plugins advertise supported types + limits in their `/discover` identity descriptor. generic-ssh executes tests over its existing pooled SSH connection and returns structured results. The API layer (routes, persistence, permissions) is Plan 2 — out of scope here.

**Tech Stack:** TypeScript (Node >= 24 toolchain), jest (unit), @unm/plugin-test-kit (contract suite, plain Node).

**Spec:** `docs/superpowers/specs/2026-12-09-network-diagnostics-design.md` (approved 2026-12-09)

## Global Constraints

- **Commits require explicit user authorization** (user rule — every commit step below says so). When authorized: stage explicit paths only (never `git add -A`), conventional-commit style with component scope (`feat(sdk): …`, `feat(generic-ssh): …`), identity is already configured repo-locally.
- After ANY SDK change: `cd packages/plugin-sdk && npm run build`, then refresh the copied `file:` dep in consumers before their contract tests (`make build` does both). Stale SDK copies cause bogus TS2307.
- Run jest/tsc from the **package directory** only (`cd plugins/generic-ssh && npx jest …`) — the repo root has no jest config.
- On devvm prepend `export PATH=$HOME/.local/node24/bin:$PATH` before npm/npx/tsc/jest. Unit tests also run on the hermes01 checkout (`/opt/data/UnifiedNetworkManager`) without the VM.
- Contract suite tests **built** output: `make build` (or per-plugin build) before `node packages/plugin-test-kit/bin/run.mjs generic-ssh`.
- Never leave artifacts on vantage devices: every capture temp file is removed on ALL exit paths (success, error, timeout).
- Capture pcap never leaves the plugin as anything but the internal `pcapBase64` field (capped); MCP/webapp concerns are Plan 2.
- All limits enforced by the validator are pure defaults the API may override per-request via the `limits` argument (Plan 2 wires settings into it).

## File Structure

| File | Responsibility |
|---|---|
| Create `packages/plugin-sdk/src/diagnostics.ts` | The contract: test-type union, request/result interfaces, `DEFAULT_DIAGNOSTIC_LIMITS`, `validateDiagnosticsRequest()`, shared `parsePingOutput()` |
| Create `packages/plugin-sdk/src/diagnostics.test.ts` | jest tests for validator + ping parser |
| Modify `packages/plugin-sdk/src/types.ts` | Add `'diagnostics'` to `CAPABILITIES` (with explanatory comment, matching house style) |
| Modify `packages/plugin-sdk/src/identity.ts` | Optional `diagnostics?: PluginDiagnosticsDescriptor` on `PluginIdentity` + `PluginIdentityInput`; descriptor type lives in `diagnostics.ts` |
| Modify `packages/plugin-sdk/src/index.ts` | Export everything from `./diagnostics` |
| Create `plugins/generic-ssh/src/diagnostics/commands.ts` | Pure `build*Command()` functions — one per test type — returning `{ cmd, timeoutMs }` |
| Create `plugins/generic-ssh/src/diagnostics/parsers.ts` | Pure `parse*()` functions for traceroute / dig / ip-route / tcpdump-text output |
| Create `plugins/generic-ssh/src/diagnostics/runners.ts` | One runner per test type: exec via SSH pool → parse → typed result |
| Create `plugins/generic-ssh/src/diagnostics/capture.ts` | Capture runner: tcpdump → size check → summary pass → SFTP fetch → temp cleanup in `finally` |
| Create `plugins/generic-ssh/src/diagnostics/routes.ts` | `registerDiagnosticsRoutes(app, deps)` — the six `POST /diagnostics/*` endpoints |
| Modify `plugins/generic-ssh/src/index.ts` | Mount routes; add `'diagnostics'` to capabilities; add the `diagnostics` descriptor block; version bump `0.5.3` → `0.6.0` |
| Modify `plugins/generic-ssh/src/deviceSupport.ts` + `plugins/generic-ssh/docs/README.md` | Capabilities-table row for diagnostics (repo convention) |
| Create `plugins/generic-ssh/src/diagnostics/*.test.ts` | jest fixture tests for commands + parsers |
| Modify `packages/plugin-test-kit/src/suite.js` + SSH mock (`packages/plugin-test-kit/src/mocks/`) | New contract test T9, gated on the `diagnostics` capability |

## Review Focus

The spec implies these failure modes no happy-path test exercises — each is pinned by a named test in the owning task:

1. **Malformed params** (missing host, port 0 or 70000, empty/whitespace capture filter, count 0 or > cap) → clean 4xx with a descriptive message, never a 500 and never an SSH exec. → Task 1 validator tests + Task 2 route tests.
2. **Tool missing on the device** (`traceroute`/`dig`/`tcpdump` not installed) → structured error result (`error` field set, `status` still a clean 200/4xx contract), not a crash or hang. → Task 2 parser/runner tests, Task 3 capture test.
3. **Wedged command** (ping into a black hole, tcpdump that never exits) → the exec timeout budget bounds the call; result carries a timeout error; the SSH pool is not leaked. → Task 2 runner tests (timeout budget assertion), Task 3 (capture `timeout` wrapper).
4. **Missing credentials** on the request → clean 4xx BEFORE any SSH connection attempt. → Task 2 route tests.
5. **Capture temp file left behind** after SFTP-fetch failure or timeout → `rm` of the temp path runs on every exit path. → Task 3 cleanup test (asserts the cleanup exec appears in the mock's recorded command sequence even when fetch fails).

---

### Task 1: SDK diagnostics contract

**Files:**
- Create: `packages/plugin-sdk/src/diagnostics.ts`
- Create: `packages/plugin-sdk/src/diagnostics.test.ts`
- Modify: `packages/plugin-sdk/src/types.ts` (CAPABILITIES array)
- Modify: `packages/plugin-sdk/src/identity.ts` (PluginIdentity/PluginIdentityInput)
- Modify: `packages/plugin-sdk/src/index.ts` (exports)

**Interfaces:**
- Consumes: nothing (foundation task).
- Produces (all exported from `@unm/plugin-sdk`):

```ts
export type DiagnosticsTestType = 'ping' | 'port-check' | 'traceroute' | 'dns-check' | 'route-lookup' | 'capture';

// --- requests (params only; the plugin envelope adds credentials/limits around them) ---
export interface DiagnosticsPingParams      { host: string; count?: number; timeoutMs?: number }
export interface DiagnosticsPortCheckParams { host: string; port: number; protocol?: 'tcp' | 'udp'; timeoutMs?: number }
export interface DiagnosticsTracerouteParams{ target: string; maxHops?: number; timeoutMs?: number }
export interface DiagnosticsDnsCheckParams  { name: string; server?: string; timeoutMs?: number }
export interface DiagnosticsRouteLookupParams { target: string; arp?: boolean }
export interface DiagnosticsCaptureParams   { filter: string; interface?: string; durationMs?: number; maxPackets?: number; maxBytes?: number }

// --- results (persisted verbatim by the API in Plan 2 — keep JSON-serializable & stable) ---
export interface DiagnosticsPingResult { reachable: boolean; avgMs: number | null; jitterMs: number | null; lossPercent: number; sent: number; received: number; error?: string }
export interface DiagnosticsPortCheckResult { host: string; port: number; protocol: 'tcp' | 'udp'; open: boolean; latencyMs: number | null; error?: string }
export interface DiagnosticsTracerouteResult { target: string; completed: boolean; hops: DiagnosticsTracerouteHop[]; error?: string }
export interface DiagnosticsTracerouteHop { hop: number; ip: string | null; rttMs: [number, number, number] | null } // null = timed out (*)
export interface DiagnosticsDnsCheckResult { name: string; addresses: string[]; serversUsed: string[]; latencyMs: number | null; error?: string }
export interface DiagnosticsRouteLookupResult { target: string; route: { interface?: string; gateway?: string; source?: string } | null; arp: { ip: string; mac: string | null; interface?: string }[]; error?: string }
export interface DiagnosticsCaptureSummary { packetCount: number; byteCount: number; durationMs: number; filter: string; truncated: boolean; topTalkers: { ip: string; count: number }[]; protocols: { proto: string; count: number }[] }
export interface DiagnosticsCaptureResult { summary: DiagnosticsCaptureSummary; pcapBase64: string }

// --- descriptor advertised in /discover ---
export interface PluginDiagnosticsDescriptor {
  types: DiagnosticsTestType[];
  limits?: Partial<Record<DiagnosticsTestType, Partial<typeof DEFAULT_DIAGNOSTIC_LIMITS[DiagnosticsTestType]>>>;
}

// --- shared pure helpers ---
export const DEFAULT_DIAGNOSTIC_LIMITS: Record<DiagnosticsTestType, { maxCount?: number; maxHops?: number; maxPort?: number; maxDurationMs?: number; maxPackets?: number; maxBytes?: number; defaultTimeoutMs: number }>
export function validateDiagnosticsRequest(type: DiagnosticsTestType, params: unknown, limits?: Record<string, number>): { ok: true; params: any } | { ok: false; error: string }
export function parsePingOutput(stdout: string, count: number): DiagnosticsPingResult
```

Validation rules (pinned by the spec): required fields present and correctly typed; `host`/`target`/`name` non-empty and not containing shell metacharacters that would allow command injection into the built commands (reject anything outside `[A-Za-z0-9._:@\-\[\]]` — hostnames, IPs v4/v6, and `host:port` shapes); `port` integer 1–65535; `count` integer 1..maxCount (default 4); `maxHops` 1..maxHops (default 30); capture `filter` non-empty after trim; numeric params out of range (e.g. `count` above the cap, `port` above 65535) are REJECTED with a descriptive error — no silent clamping (the only exception: capture `maxBytes` oversize keeps the captured file and marks `truncated: true`, per Task 3). `DEFAULT_DIAGNOSTIC_LIMITS` values: ping `{ maxCount: 20, defaultTimeoutMs: 30000 }`, port-check `{ maxPort: 65535, defaultTimeoutMs: 10000 }`, traceroute `{ maxHops: 30, defaultTimeoutMs: 60000 }`, dns-check `{ defaultTimeoutMs: 15000 }`, route-lookup `{ defaultTimeoutMs: 10000 }`, capture `{ maxDurationMs: 60000, maxPackets: 20000, maxBytes: 10485760, defaultTimeoutMs: 60000 }`.

`parsePingOutput`: port the parsing logic of `plugins/icmp/src/ping.ts` (summary-line regex, per-reply `time=` RTT samples, avg/jitter/loss math, exit-code-1-with-partial-output still a valid measurement) into the SDK as a pure function over stdout text — no exec, no child_process. (The icmp plugin keeps its own copy for now; unifying it is a later cleanup, NOT this plan.)

- [ ] **Step 1: Write the failing tests** — `packages/plugin-sdk/src/diagnostics.test.ts`:

```ts
// validator — happy paths
expect(validateDiagnosticsRequest('ping', { host: '10.0.0.1' }).ok).toBe(true);
expect(validateDiagnosticsRequest('port-check', { host: 'example.com', port: 443 }).ok).toBe(true);
expect(validateDiagnosticsRequest('capture', { filter: 'host 10.0.0.1 and port 80' }).ok).toBe(true);
// validator — rejects (each returns { ok: false, error: <non-empty string> })
['ping', 'port-check', 'traceroute', 'dns-check', 'route-lookup', 'capture'].forEach(t =>
  expect(validateDiagnosticsRequest(t as DiagnosticsTestType, {}).ok).toBe(false));
expect(validateDiagnosticsRequest('port-check', { host: 'h', port: 0 }).ok).toBe(false);
expect(validateDiagnosticsRequest('port-check', { host: 'h', port: 70000 }).ok).toBe(false);
expect(validateDiagnosticsRequest('ping', { host: 'h; rm -rf /' }).ok).toBe(false);
expect(validateDiagnosticsRequest('ping', { host: 'h', count: 999 }).ok).toBe(false);   // > maxCount 20
expect(validateDiagnosticsRequest('capture', { filter: '   ' }).ok).toBe(false);
// defaults applied on happy path
const r = validateDiagnosticsRequest('ping', { host: '10.0.0.1' });
expect((r as any).params.count).toBe(4);
expect((r as any).params.timeoutMs).toBe(30000);
// limits override
expect(validateDiagnosticsRequest('ping', { host: 'h', count: 30 }, { maxCount: 50 }).ok).toBe(true);
// parsePingOutput — fixture from real iputils output
const res = parsePingOutput(PING_FIXTURE_4OF4, 4);
expect(res).toMatchObject({ reachable: true, sent: 4, received: 4, lossPercent: 0 });
expect(res.avgMs).toBeCloseTo(/* mean of fixture times */, 1);
// parsePingOutput — 50% loss fixture
expect(parsePingOutput(PING_FIXTURE_2OF4, 4)).toMatchObject({ reachable: true, sent: 4, received: 2, lossPercent: 50 });
// parsePingOutput — total loss fixture (exit-1 case: summary still parsed)
expect(parsePingOutput(PING_FIXTURE_0OF4, 4)).toMatchObject({ reachable: false, lossPercent: 100, received: 0 });
```

Fixtures: copy the three real-output shapes from `plugins/icmp/src/ping.ts` comments/tests if present, else craft iputils-standard output (summary line `4 packets transmitted, 2 received, 50% packet loss` + per-reply `64 bytes from …: icmp_seq=1 ttl=64 time=12.3 ms`).

- [ ] **Step 2: Run to verify failure** — Run: `cd packages/plugin-sdk && npx jest src/diagnostics.test.ts` Expected: FAIL — cannot resolve `./diagnostics`.
- [ ] **Step 3: Implement** `diagnostics.ts` per the Interfaces block (types, `DEFAULT_DIAGNOSTIC_LIMITS`, `validateDiagnosticsRequest`, `parsePingOutput`). Add `'diagnostics'` to `CAPABILITIES` in `types.ts` with a house-style comment (serves `POST /diagnostics/*`; descriptor block in `/discover` carries supported types + limits; credentials ride the assignment's existing slots). Add optional `diagnostics?: PluginDiagnosticsDescriptor` to `PluginIdentity` and `PluginIdentityInput` in `identity.ts` (pass-through in `resolvePluginIdentity`). Export from `index.ts`.
- [ ] **Step 4: Run to verify pass** — Run: `cd packages/plugin-sdk && npx jest src/diagnostics.test.ts && npx tsc --noEmit` Expected: PASS, no TS errors.
- [ ] **Step 5: Refresh SDK build + consumer copies** — Run: `cd packages/plugin-sdk && npm run build && cd ../.. && make build` (or at minimum refresh `@unm/plugin-sdk` copies in `plugins/generic-ssh/node_modules`). Verify: `cd plugins/generic-ssh && npx tsc --noEmit` passes.
- [ ] **Step 6: Commit** *(only with explicit user authorization)* — `git add packages/plugin-sdk/src/diagnostics.ts packages/plugin-sdk/src/diagnostics.test.ts packages/plugin-sdk/src/types.ts packages/plugin-sdk/src/identity.ts packages/plugin-sdk/src/index.ts` → `git commit -m "feat(sdk): diagnostics capability contract (types, validator, ping parser)"`

---

### Task 2: generic-ssh diagnostics — ping, port-check, traceroute, dns-check, route-lookup

**Files:**
- Create: `plugins/generic-ssh/src/diagnostics/commands.ts`, `parsers.ts`, `runners.ts`, `routes.ts`
- Create: `plugins/generic-ssh/src/diagnostics/commands.test.ts`, `parsers.test.ts`, `routes.test.ts`
- Modify: `plugins/generic-ssh/src/index.ts`
- Modify: `plugins/generic-ssh/src/deviceSupport.ts`, `plugins/generic-ssh/docs/README.md`

**Interfaces:**
- Consumes: Task 1 exports — `DiagnosticsTestType`, all `*Params`/`*Result` interfaces, `validateDiagnosticsRequest`, `parsePingOutput`, `DEFAULT_DIAGNOSTIC_LIMITS`; the plugin's existing SSH pool + `resolveSshCredentials(body.credentials)` pattern (see `plugins/generic-ssh/src/client/sshClient.ts` and how `POST /probe` uses it in `src/index.ts`).
- Produces: six plugin routes `POST /diagnostics/ping|port-check|traceroute|dns-check|route-lookup` (capture comes in Task 3), each accepting `{ credentials, …params, limits? }` and answering the typed `*Result` JSON; the `diagnostics` identity descriptor block; `registerDiagnosticsRoutes(app, deps)` signature for Task 3's capture route to join.

Command construction (pure, in `commands.ts` — every dynamic value goes through the SDK's `shQuote`; hosts are already injection-validated by Task 1):

- ping: `ping -c <count> -W <ceil(timeoutMs/1000)> <host>` — same shape as `plugins/icmp/src/ping.ts`; parse with SDK `parsePingOutput`. Exit code 1 with stdout = partial measurement (icmp semantics).
- port-check TCP: `timeout <sec> bash -c 'exec 3<>/dev/tcp/<host>/<port>'` — exit 0 = open. Measure wall time for `latencyMs`.
- port-check UDP: if `command -v nc` succeeds → `timeout <sec> nc -z -u -w <sec> <host> <port>`; if nc is absent → result `{ open: false, error: 'udp-check unsupported: nc not installed' }` (documented best-effort caveat, spec §7).
- traceroute: `traceroute -n -q 1 -w <perHopSec> -m <maxHops> <target>` — per-hop timeout = `ceil(timeoutMs / maxHops / 1000)` clamped ≥ 1; whole-command `timeout <ceil(timeoutMs/1000)>` wrapper. If the binary is missing (`traceroute: not found` / exit 127) → `{ completed: false, hops: [], error: 'traceroute not installed' }`.
- dns-check: `dig <name> +noall +answer +stats` when `command -v dig` succeeds, else fallback `getent ahostsv4 <name>` (fallback yields addresses only; `serversUsed: []`).
- route-lookup: `ip route get <target>` plus `ip neigh show <target>` when `arp` is true (default false).

Parsers (pure, in `parsers.ts`, each with fixture tests):

- `parseTracerouteOutput(stdout)` → `DiagnosticsTracerouteResult['hops']` + `completed` — lines like ` 1   192.168.1.1   0.512 ms  0.480 ms  0.455 ms` (min/avg/max = the rtt tuple) and `*` hops → `ip: null, rttMs: null`; `completed` = last line reached maxHops or a final-reply marker.
- `parseDigOutput(stdout)` → `{ addresses, serversUsed }` — ANSWER-section A/AAAA lines + `SERVER:` line from `+stats`.
- `parseIpRouteGetOutput(stdout)` → `{ interface, gateway, source }` — `dev <if> via <gw> … src <src>`.
- `parseIpNeighOutput(stdout)` → `{ ip, mac, interface }[]` — `10.0.0.5 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE`.

Routes (`routes.ts`): each endpoint = validate via `validateDiagnosticsRequest(type, body, body.limits)` → 400 `{ error }` on failure → resolve credentials (`resolveSshCredentials`) → 400 `{ error: 'credentials required' }` when the assignment carries none (BEFORE any SSH call) → run runner → 200 typed result. Runner errors from the device (non-zero exit, missing tool, timeout) become result objects with `error` set and HTTP 200 — a diagnostic that ran and failed is a successful diagnostic call (matches the ICMP plugin's contract); transport-level failures (SSH connect refused) are 502 with `{ error }`.

`index.ts` changes: `capabilities` gains `'diagnostics'`; identity gains

```ts
diagnostics: { types: ['ping', 'port-check', 'traceroute', 'dns-check', 'route-lookup'] },  // + 'capture' in Task 3
```

version `0.5.3` → `0.6.0` with a version-history comment entry in the house style (the file documents every version bump). `deviceSupport.ts` + `docs/README.md`: capabilities-table row "Diagnostics — run ping / port-check / traceroute / DNS check / route lookup from the host (v0.6.0)".

- [ ] **Step 1: Write failing parser tests** — `parsers.test.ts` with real-world fixtures: standard traceroute (3 hops, one `*` hop), traceroute output when binary missing, dig output (2 A records + SERVER line), getent fallback output, `ip route get` (with and without `via`), `ip neigh` (REACHABLE + FAILED entries). Assertions pin the exact result shapes above.
- [ ] **Step 2: Run to verify failure** — `cd plugins/generic-ssh && npx jest src/diagnostics/parsers.test.ts` Expected: FAIL — module not found.
- [ ] **Step 3: Implement `parsers.ts`** (+ `commands.ts` builders — commands get a small test too: quoting of hosts, `timeout` wrapper presence, `-m`/`-w` values from params+limits).
- [ ] **Step 4: Run to verify pass** — `cd plugins/generic-ssh && npx jest src/diagnostics/ && npx tsc --noEmit` Expected: PASS.
- [ ] **Step 5: Write failing route tests** — `routes.test.ts` (jest, mock the SSH pool the way `src/probe`-adjacent code is mocked in existing plugin tests — fake `exec` returning canned stdout): 200 + parsed result for ping/traceroute happy paths; 400 for `{}` params, injection host, port 70000; 400-before-SSH for missing credentials (assert the mock's exec was NEVER called); 200-with-error-field for exit-127 missing traceroute; 502 for SSH connect failure.
- [ ] **Step 6: Implement `runners.ts` + `routes.ts`, mount in `index.ts`** (five routes; capture placeholder NOT added yet), version bump + descriptor + docs rows.
- [ ] **Step 7: Run to verify pass** — `cd plugins/generic-ssh && npx jest src/diagnostics/ && npx tsc --noEmit` Expected: PASS.
- [ ] **Step 8: Full plugin gate** — `cd plugins/generic-ssh && npx jest && npx tsc --noEmit`; then rebuild + contract suite unchanged-green: `make build && node packages/plugin-test-kit/bin/run.mjs generic-ssh` (T9 arrives in Task 4 — existing T1–T8 must still pass).
- [ ] **Step 9: Commit** *(only with explicit user authorization)* — explicit paths: `plugins/generic-ssh/src/diagnostics/ plugins/generic-ssh/src/index.ts plugins/generic-ssh/src/deviceSupport.ts plugins/generic-ssh/docs/README.md` → `git commit -m "feat(generic-ssh): diagnostics tests ping/port-check/traceroute/dns-check/route-lookup"`

---

### Task 3: generic-ssh capture (tcpdump)

**Files:**
- Create: `plugins/generic-ssh/src/diagnostics/capture.ts`, `plugins/generic-ssh/src/diagnostics/capture.test.ts`
- Modify: `plugins/generic-ssh/src/diagnostics/routes.ts`, `commands.ts`, `parsers.ts`, `plugins/generic-ssh/src/index.ts` (descriptor types += `'capture'`)
- Modify: `plugins/generic-ssh/src/deviceSupport.ts`, `plugins/generic-ssh/docs/README.md`

**Interfaces:**
- Consumes: Task 1 `DiagnosticsCaptureParams`/`DiagnosticsCaptureResult`/`DiagnosticsCaptureSummary` + validator; Task 2 `registerDiagnosticsRoutes` + runners pattern; the plugin's existing SFTP pool (`createSftpPool`/`SftpSession` from the SDK — the same path `POST /filesystem` uses).
- Produces: `POST /diagnostics/capture` → `DiagnosticsCaptureResult`; `'capture'` added to the advertised `types[]`.

Flow (pinned by spec §4):
1. Validate (validator enforces non-empty filter + caps).
2. Temp path `/tmp/unm-capture-<uuid>.pcap` (uuid from the existing `uuid` dep — remember the repo's jest `jest.mock('uuid', …)` pattern if the import graph reaches it).
3. Exec: `timeout <ceil(durationMs/1000)> tcpdump -s 0 -c <maxPackets> -i <interface ?? 'any'> -w <tmp> <filter>` — filter goes through `shQuote`. tcpdump exiting 124 (timeout wrapper) with a partial file = SUCCESS with `truncated: true`; exit ≠ 0/124 → error result (and still run cleanup).
4. Size check: `stat -c %s <tmp>` → if > `maxBytes`, keep the file but mark `truncated: true` and note it in the summary (do NOT re-capture).
5. Summary pass: `tcpdump -nn -r <tmp> 2>/dev/null | head -c <cap>` → `parseTcpdumpTextOutput()` in `parsers.ts` → packet count, top talkers (top 5 src IPs by count), protocol mix (top 5). Byte count from step 4. durationMs from wall time.
6. SFTP-fetch the file bytes → `pcapBase64`.
7. `finally`: `rm -f <tmp>` — ALWAYS, on every exit path including fetch failure. (The test asserts this even when the fetch mock throws.)
8. tcpdump missing (exit 127 / `not found`) → `{ …, error: 'tcpdump not installed' }` style result, no file created.

- [ ] **Step 1: Write failing tests** — `capture.test.ts` (mock SSH exec + mock SFTP): happy path (file exists, summary parsed from tcpdump-text fixture, base64 present, cleanup exec recorded); timeout-truncated path (exit 124, partial file kept, `truncated: true`); oversize path (`stat` > maxBytes → truncated); fetch-failure path (cleanup exec STILL recorded); tcpdump-missing path; filterless/whitespace filter rejected by validator before any exec.
- [ ] **Step 2: Run to verify failure** — `cd plugins/generic-ssh && npx jest src/diagnostics/capture.test.ts` Expected: FAIL.
- [ ] **Step 3: Implement `capture.ts`** + `parseTcpdumpTextOutput` in `parsers.ts` (fixture: standard `-nn -r` output lines with IPs/ports/protocols) + register the route + descriptor `types += ['capture']` + docs rows.
- [ ] **Step 4: Run to verify pass** — `cd plugins/generic-ssh && npx jest src/diagnostics/ && npx tsc --noEmit` Expected: PASS.
- [ ] **Step 5: Full gate** — `cd plugins/generic-ssh && npx jest && npx tsc --noEmit` → `make build && node packages/plugin-test-kit/bin/run.mjs generic-ssh` green.
- [ ] **Step 6: Commit** *(only with explicit user authorization)* — explicit paths (capture.ts, capture.test.ts, parsers.ts, routes.ts, index.ts, deviceSupport.ts, docs/README.md) → `git commit -m "feat(generic-ssh): tcpdump capture with mandatory filter, hard caps and temp cleanup"`

---

### Task 4: Contract test T9 — diagnostics capability

**Files:**
- Modify: `packages/plugin-test-kit/src/suite.js`, the SSH mock under `packages/plugin-test-kit/src/mocks/` (the `startSshMock` appliance — add canned exec answers for diagnostic commands)
- Modify: `plugins/generic-ssh/test/config.mjs` (only if T9 needs plugin-specific settings/credentials wiring)

**Interfaces:**
- Consumes: Task 2/3 routes on the built generic-ssh plugin; the kit's existing harness patterns (T4 monitoring happy-path, T8 probe envelope — `rec.check` assertions, capability gating).
- Produces: T9 in the kit suite, gated on the `diagnostics` capability — every future diagnostics plugin gets it for free.

T9 checks (against the SSH mock, whose canned answers now include a ping summary line for `ping -c …` and traceroute-style output for `traceroute …`):
- **T9a** `POST /diagnostics/ping { host, credentials }` → 200 JSON with `reachable`, `lossPercent` numeric, `sent`/`received` present (shape contract, mock values pinned in the kit).
- **T9b** `POST /diagnostics/ping {}` → 4xx with a JSON `error` string, and the mock recorded NO exec for it.
- **T9c** `POST /diagnostics/traceroute { target }` without credentials → 4xx `credentials`-mentioning error, no exec recorded.
- **T9d** `POST /diagnostics/bogus` (unknown sub-path) → 4xx, no crash.

- [ ] **Step 1: Extend the SSH mock** with canned diagnostic-command answers (match on command prefix `ping -c` / `traceroute `; keep existing monitoring answers untouched — the mock's marker-batched metrics script must still work; re-run T4 after the change).
- [ ] **Step 2: Add T9** to `suite.js` following the T8 pattern (capability-gated, never hangs, bounded assertions).
- [ ] **Step 3: Verify** — `make build && node packages/plugin-test-kit/bin/run.mjs generic-ssh` → T1–T9 all pass; then `node packages/plugin-test-kit/bin/run-all.mjs --only generic-ssh,icmp,mikrotik-routeros` to prove the mock change didn't regress neighbors (icmp + mikrotik both use SSH-ish paths; at minimum run the two plugins whose mocks you touched).
- [ ] **Step 4: Commit** *(only with explicit user authorization)* — explicit paths (kit files + any config.mjs change) → `git commit -m "test(test-kit): T9 diagnostics contract gated on the diagnostics capability"`

---

## Out of scope (later plans — do not build here)

- API routes `/v1/devices/{id}/diagnostics/*`, `diagnostic_runs` table, permissions, settings, retention, file-repo artifact storage (Plan 2).
- mikrotik-routeros, opnsense, openwrt, ix-truenas, lancom-lcos/lx implementations (Plan 3).
- Webapp Diagnostics page (Plan 4).
- Unifying the icmp plugin's internal ping parser onto the SDK one (cleanup, later).