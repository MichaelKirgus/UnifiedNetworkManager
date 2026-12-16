# OPNsense Plugin Diagnostics — Implementation Plan

**Goal:** Serve the `diagnostics` capability from the opnsense plugin so UNM runs all six
device-originated network tests (ping, port-check, traceroute, dns-check, route-lookup,
capture) on an OPNsense appliance over its REST API — no SSH slot, no core/API/webapp/SDK
changes.

**Spec:** `docs/superpowers/specs/2026-12-12-opnsense-diagnostics-design.md` (approved in
chat 2026-12-12). Where this plan and the spec disagree, the spec wins.

**Base:** `c2e6c50` (origin/main, post PR #230). Branch `feat/opnsense-diagnostics`.
Plugin manifest version 0.11.0 → 0.12.0 (Task 5).

**Architecture:** New `plugins/opnsense/src/diagnostics/` module. All device interaction
through the plugin's existing OPNsense HTTP client (`src/client/http.ts`: basic auth,
HTTPS-preferred, 10 s default timeout) and the same client-creation path + certificate
pinning guard `/monitoring` uses. Job-based tests (ping, capture) follow
set→start→poll→stop→remove with cleanup in `finally`. Synchronous tests (port-check,
traceroute, dns-check) are single `set` calls. route-lookup reuses the existing ARP/NDP
client functions (`src/client/diagnostics.ts`). HTTP semantics mirror
`plugins/generic-ssh/src/diagnostics/routes.ts`: 400 `{error}` before any device call;
ran-and-failed → 200 with `error` in the typed result; transport/auth/pinning failure →
502 `{error}`.

**Tech stack:** TypeScript (strict), jest + ts-jest, co-located `*.test.ts` with fake
axios clients (`src/frrRest.test.ts` pattern), node:zlib for zip inflate. **No new npm
dependencies.**

## Global Constraints (binding on every task)

1. **Plugin-only.** No changes to `api/`, `webapp/`, `packages/plugin-sdk/`, or
   `packages/plugin-test-kit/`. Reuse SDK `validateDiagnosticsRequest` + SDK types as-is.
2. **Firmware floor ~23.x** (user-confirmed). Endpoints missing on older firmware
   (404/unknown) surface as typed errors per the error mapping — never crash the plugin
   process, never retry forever.
3. **Cert pinning:** credentials are never sent without the pinning guard (`assertPinned`)
   passing — reuse the exact client-creation path `/monitoring` uses.
4. **Job hygiene:** every created job (ping, capture) is stopped and removed on every
   exit path, including failures (`finally`). A leaked job = persistent ping load / pcap
   writer on the appliance.
5. **TCP-only honesty:** port-check `protocol: 'udp'` → 400 `{error}` before any device
   call (OPNsense portprobe is `nc -z`, TCP only).
6. **No new npm dependencies.** Zip parsing via node:zlib + manual central-directory
   parse.
7. **Build/test recipe:** SDK first: `cd packages/plugin-sdk && npm install
   --legacy-peer-deps --no-audit --no-fund && npm run build`; then `cd plugins/opnsense &&
   npm install --legacy-peer-deps --no-audit --no-fund`. Tests run from the plugin
   directory only: `npx jest <path>`. Type check: `npm run build` (tsc).
8. **Commits:** conventional commits; stage explicit paths only (never `git add -A`).
9. **Out of scope:** WireGuard diagnostics (future work — see spec), UI changes, API
   changes, permission changes.
10. **Firmware source references** (controllers, models, scripts — verified 2026-12-12)
    live in the SDD workspace `references/` directory (git-ignored). Cite them as
    `references/<file>` below; read them before mapping any response shape.

## Firmware contract reference (verified against opnsense/core master + 26.7.7)

| Type | Call | Success shape | Quirks |
|---|---|---|---|
| ping | POST `/api/diagnostics/ping/set/` → `start/<uuid>` → GET `search_jobs/` → `stop/<uuid>` → `remove/<uuid>` | set → `{result:'ok', uuid}` (verify vs `references/PingController.php` + live); job rows carry merged stats | Model: `hostname` (required), `fam` (ip/ip6), `interval` (1–120 s), `packetsize`, `source_address`, `description`. **No count** — continuous; plugin stops after received ≥ count. Stats keys (`references/scripts_interfaces_ping.py`): `loss` (string, e.g. `"0.00%"`), `send`/`received` (int), `min`/`avg`/`max`/`std-dev` (float) |
| port-check | POST `/api/diagnostics/portprobe/set/` | `{message?, payload?}` (stderr/stdout of `nc -4\|-6 -v -w 10 [-z] host port`) | **TCP only.** Model: `hostname`, `port`, `ipproto` (inet/inet6), `source_address`, `source_port`, `showtext`. **No timeout field** — device nc fixed 10 s |
| traceroute | POST `/api/diagnostics/traceroute/set/` | `{rows: [{ttl, AS, host, address, probes}], error?, notice?}` | tracepath-style, fixed ~20 s, **no maxHops/timeout fields**. Model: `hostname`, `ipproto`, `protocol` (udp/icmp, default udp), `source_address` |
| dns-check | POST `/api/diagnostics/dns_diagnostics/set/` | `{<TYPE>: {answers: string[], query_time: string, server: string}, …, error_message?}` | body node is `dns` (model name) — `{dns: {settings: {server?, hostname}}}`. Script `references/query_dns.py`: drill A/AAAA/MX/TXT for hostnames; `host -v` PTR for IP literals |
| route-lookup | existing `getArpTable`/`getNdpTable` (POST `/api/diagnostics/interface/search_arp/`, `search_ndp/`) | ARP/NDP rows | No kernel-route API → `route: null` (`client/routes.ts` is staged-config CRUD, not a lookup) |
| capture | POST `/api/diagnostics/packet_capture/set/` → `start/<uuid>` → `search_jobs/` → `stop/<uuid>` → GET `download/<uuid>/` → `remove/<uuid>` | download = **zip** (Python `zipfile`, default stored) containing `<job>.json` + `<job>_<intf>.pcap`; streamed as octet-stream | Model: `interface` (multi-select), `fam` (any/ip/ip6/arp), `protocol`(+`_not`), `host`, `port`(+`_not`), `snaplen` (1–262144), `count` (default 100; 0 = unlimited). Filter is **structured fields**, not a tcpdump string (`references/scripts_interfaces_capture.py` builds tcpdump args). `remove/<uuid>` POST → `{status: ok/failed}` |

Body encoding for `set` calls: `{<modelNode>: {settings: {...}}}` (OPNsense
ApiMutableModelControllerBase convention — verify per controller in `references/`).

## File structure

```
plugins/opnsense/src/diagnostics/
  filter.ts        # tcpdump subset → OPNsense capture fields (pure)
  zip.ts           # minimal zip reader: stored + deflate (pure)
  pcapSummary.ts   # minimal pcap parser → top-talkers/protocols (pure)
  jobs.ts          # job lifecycle: create/start/stop/remove/search + deadline polling
  probes.ts        # runPing, runPortCheck, runTraceroute, runDnsCheck, runRouteLookup
  capture.ts       # runCapture (job + filter + download + summary + cleanup-always)
  routes.ts        # handleDiagnosticsRequest unit + registerOpnsenseDiagnosticsRoutes
  *.test.ts        # co-located, fake axios clients (frrRest.test.ts pattern)
plugins/opnsense/src/index.ts        # manifest capability + descriptor + wiring + version
plugins/opnsense/src/deviceSupport.ts # user-facing label line
```

Task order (dependency): T1 (pure) → T2 (jobs+ping) → T3 (sync runners) → T4 (capture)
→ T5 (routes+wiring) → T6 (gates+live+docs).

---

## Task 1 — Capture pure logic: filter, zip, pcapSummary

**Files:** `src/diagnostics/filter.ts`, `src/diagnostics/zip.ts`, `src/diagnostics/pcapSummary.ts` + co-located tests. No device calls in this task.

**Interfaces (exact):**

```ts
// filter.ts
export interface OpnsenseCaptureFields {
  fam?: 'any' | 'ip' | 'ip6' | 'arp'
  protocol?: string
  protocol_not?: string
  host?: string
  port?: number
  port_not?: number
}
export function translateCaptureFilter(filter: string):
  | { ok: true; fields: OpnsenseCaptureFields }
  | { ok: false; error: string }

// zip.ts
export class ZipError extends Error {}
export function readZipEntries(bytes: Buffer): { name: string; data: Buffer }[]

// pcapSummary.ts
export interface PcapSummary {
  packetCount: number
  byteCount: number
  topTalkers: { ip: string; count: number }[]
  protocols: { proto: string; count: number }[]
}
export function summarizePcap(bytes: Buffer): PcapSummary
```

**filter.ts grammar** (case-insensitive keywords; tcpdump subset):

- Separators: `and`, `&&`. A token on both sides is required.
- Supported tokens: `host <addr>`, `port <n>` (1–65535), bare protocols
  `tcp|udp|icmp|icmp6`, bare families `ip|ip6|arp`, `not <token>`.
- Mapping: `host`→host (IPv4/IPv6/CIDR/MAC passed through verbatim — the firmware
  `capture.py` maps CIDR→`net`, MAC→`ether host` itself; verify against
  `references/scripts_interfaces_capture.py` and mirror in tests); `port`→port;
  `not port N`→port_not; `not <proto>`→protocol_not; `ip`→fam `ip`; `ip6`→fam `ip6`;
  `arp`→fam `arp`; first bare protocol wins → protocol.
- Rejections (`{ok:false, error}` listing the supported grammar in the message): `or`,
  parentheses, any other token, leading `-`, control characters, more than one protocol,
  more than one family, `not host`, `not <family>`, empty/whitespace-only filter, port
  out of range or non-integer.
- `interface` is NOT part of the filter (route-level concern, Task 4/5).

**zip.ts:** parse End Of Central Directory + central directory entries; support
compression method 0 (stored) and 8 (deflate via `zlib.inflateRawSync`); throw `ZipError`
with a clear message for other methods, malformed structures, truncated buffers.

**pcapSummary.ts:**

- Global header: magic `0xa1b2c3d4`/`0xd4c3b2a1` (LE/BE; accept nanosecond variants
  `0xa1b23c4d`/`0x4d3cb2a1` — timestamps ignored). Version 2.x; other versions → throw
  (capture.ts catches → typed error).
- Records: 16-byte header + `caplen` bytes; `byteCount` = Σ caplen; `packetCount` =
  record count; stop at the first malformed/truncated record (return what was parsed —
  no throw mid-stream).
- Linktypes parsed: 0 (NULL/loopback: 4-byte AF header then IP), 1 (Ethernet incl.
  802.1Q `0x8100`/`0x88a8` VLAN), 12 (RAW IP), 113 (Linux SLL, 16-byte header). Other
  linktypes: count packets/bytes, leave topTalkers/protocols empty (honest degradation).
- IP: IPv4 proto numbers 6→tcp, 17→udp, 1→icmp; IPv6 (ethertype `0x86dd`) next headers
  6→tcp, 17→udp, 58→icmp6. src/dst IPs counted for topTalkers.
- `topTalkers`: top 5 IPs by packet count (an IP counts once per packet whether src or
  dst) — **read `plugins/generic-ssh/src/diagnostics/parsers.ts` and mirror its exact
  topTalkers semantics**; if generic-ssh differs from this description, match
  generic-ssh and note the deviation in the report.
- `protocols`: `{proto, count}[]` sorted desc (tcp/udp/icmp/icmp6).

**Test fixtures (hand-built buffers in the tests):** 3 IPv4 packets over Ethernet (tcp,
udp, icmp); both endiannesses; one VLAN-tagged frame; one RAW-IP frame; truncated record
(parse stops cleanly); zip round-trips stored + deflate; ZipError cases; filter grammar
table (~25 cases: every supported form + every rejection form).

**Commit:** `feat(opnsense): capture filter translator, zip reader, pcap summarizer`

---

## Task 2 — Job lifecycle + ping runner

**Files:** `src/diagnostics/jobs.ts`, `src/diagnostics/probes.ts` (new — runPing only) + tests.

**Interfaces (exact):**

```ts
// jobs.ts
export class JobError extends Error {} // device API failure (messages joined)
export interface JobOps {
  create(controller: string, node: string, settings: Record<string, unknown>): Promise<string> // → uuid
  start(controller: string, uuid: string): Promise<void>
  stop(controller: string, uuid: string): Promise<void>
  remove(controller: string, uuid: string): Promise<void>
  search(controller: string): Promise<Record<string, unknown>[]> // job rows
}
export function createJobOps(client: AxiosInstance, opts?: { timeoutMs?: number }): JobOps
export async function pollUntil<T>(
  read: () => Promise<T[]>,
  predicate: (rows: T[]) => T | undefined,
  opts: { deadlineMs: number; intervalMs?: number }, // interval default 2000
): Promise<T | undefined> // undefined = deadline reached
```

- `create`: POST `/api/diagnostics/<controller>/set/` body `{[node]: {settings}}` via the
  existing `post()` helper (`src/client/http.ts`). Success = `{result: 'ok', uuid}` —
  **verify the exact envelope against `references/PingController.php` + Task 6 live
  capture**; failure (`{status:'failure', messages:[…]}` or equivalent) → throw `JobError`
  with joined messages.
- `search`: GET `/api/diagnostics/<controller>/search_jobs/` → rows (ping rows carry
  merged stats — verify keys against `references/scripts_interfaces_ping.py`; the exact
  row/wrapper shape is confirmed live in Task 6 — fixtures script-derived until then).

```ts
// probes.ts (Task 2 portion)
export async function runPing(
  client: AxiosInstance,
  params: { host: string; count?: number; timeoutMs?: number },
): Promise<DiagnosticsPingResult>
```

- Validate host non-empty (defence in depth; route validates first).
- Default `count`: **mirror generic-ssh's default** (read
  `plugins/generic-ssh/src/diagnostics/routes.ts`; use the same number; note it in the
  report).
- `fam`: auto — IPv6 literal → `ip6`, else `ip`. `interval`: 1 (second).
- Flow: create ping job `{hostname, fam, interval: 1}` → `start` → `pollUntil` on
  `search_jobs` rows for this uuid, predicate: stats `received` ≥ count → `stop` →
  **`remove` in `finally` (always, including failures)** → map stats.
- Stats mapping (keys from `references/scripts_interfaces_ping.py`):
  `reachable = received > 0`; `avgMs = avg`; `jitterMs = std-dev`; `lossPercent` = parse
  from `loss` string (`"0.00%"` → 0.0; verify exact format live in Task 6), fallback
  `(send − received) / send × 100` when unparsable; `sent`/`received` verbatim.
- Deadline = `timeoutMs ?? 30_000`; poll interval 2000 ms. On deadline: stop the job;
  result = partial stats if the row carries any, else `error: 'ping deadline exceeded'`.
- `JobError` rethrown as-is (routes map it); transport errors propagate (axios).

**Tests:** happy-path call sequence set→start→search×N→stop→remove asserted exactly;
`remove` called on every failure path (create fails / start fails / search throws /
deadline); stats mapping cases (loss-string parse, fallback computation, jitter from
std-dev); fam auto-detection (v4/v6); deadline partial-stats case.

**Commit:** `feat(opnsense): diagnostics job lifecycle + ping runner`

---

## Task 3 — Synchronous runners: port-check, traceroute, dns-check, route-lookup

**Files:** extend `src/diagnostics/probes.ts` + tests. No new jobs (all synchronous).

```ts
export async function runPortCheck(
  client: AxiosInstance,
  params: { host: string; port: number; timeoutMs?: number },
): Promise<DiagnosticsPortCheckResult>
```

- TCP only — the route 400s `udp` before calling (defence in depth here too).
- POST `/api/diagnostics/portprobe/set/` `{portprobe: {settings: {hostname, port,
  ipproto: auto (v6 literal → `inet6`), showtext: 1}}}`; **this call's timeout 15_000**
  (device `nc -w 10` fixed + margin; model has no timeout field).
- Response `{message?, payload?}`: `open` = `/succeeded/i.test(message)` — **verify the
  exact `nc -z -v` success string against `references/scripts_portprobe.py` + live**;
  refused → `open: false`, no error (a successful check); timeout (message matches
  timed-out/timeout) → `open: false` + `error` set. Convention reference:
  `plugins/generic-ssh/src/diagnostics/runners.ts` — mirror its timeout/error-field
  convention, but the explicit rules in this paragraph win if generic-ssh differs; note
  any deviation in the report. `latencyMs`: always `null` (nc reports no timing —
  documented limitation).

```ts
export async function runTraceroute(
  client: AxiosInstance,
  params: { target: string; maxHops?: number; timeoutMs?: number },
): Promise<DiagnosticsTracerouteResult>
```

- `maxHops`/`timeoutMs` accepted, ignored (no model fields — fixed script ~20 s); note
  in the report.
- POST `/api/diagnostics/traceroute/set/` `{traceroute: {settings: {hostname, ipproto:
  auto, protocol: 'udp'}}}`; **call timeout 30_000** (script 20 s + margin).
- Response `{rows: [{ttl, AS, host, address, probes}], error?, notice?}` → `hops`:
  `{hop: +ttl, ip: address || host || null, rttMs: parseProbes(probes)}`. `probes` =
  tracepath-style space-separated `"<n> ms"` tokens with `*` timeouts — **verify format
  against `references/scripts_traceroute.py`**. `rttMs` triple + `*`/null semantics:
  **mirror `plugins/generic-ssh/src/diagnostics/parsers.ts` exactly** (read it; note the
  mapping in the report). `completed` = `!error && hops.length > 0` (mirror generic-ssh
  if it differs — note). `error`/`notice` → `result.error`.

```ts
export async function runDnsCheck(
  client: AxiosInstance,
  params: { name: string; server?: string; timeoutMs?: number },
): Promise<DiagnosticsDnsCheckResult>
```

- POST `/api/diagnostics/dns_diagnostics/set/` `{dns: {settings: {hostname: name,
  server: server ?? ''}}}` (empty server = system resolver); **call timeout 10_000**.
- Response: per-type objects `{<TYPE>: {answers, query_time, server}}` + `error_message?`
  (verify against `references/DnsDiagnosticsController.php` + `references/query_dns.py` +
  live). `addresses`: A + AAAA answers — parse answer lines (e.g.
  `"example.com. 3600 IN A 93.184.216.34"` → trailing token; verify exact line format
  against the script). `serversUsed`: deduped `server` values. `latencyMs`: parse
  `query_time` (`/(\d+(?:\.\d+)?)\s*MSEC/i` → rounded ms; absent → null). `error_message`
  → `error`. No A/AAAA answers + no error → `addresses: []`.

```ts
export async function runRouteLookup(
  client: AxiosInstance,
  params: { target: string; arp?: boolean },
): Promise<DiagnosticsRouteLookupResult>
```

- `route: null` always (no kernel-route API — documented limitation).
- Reuse existing `getArpTable`/`getNdpTable` from `src/client/diagnostics.ts`
  (POST `search_arp`/`search_ndp`). v4 target → ARP table; v6 target → NDP table;
  `arp === false` → skip lookups, empty `arp` array. Entries: `{ip, mac, interface}`
  (verify row keys against the existing client + live). Device failure → `error` field;
  transport → throw.

**Tests:** canned responses per runner (fixtures from `references/` scripts +
controllers): portprobe open/refused/timeout + call-timeout assertion (15 s); traceroute
rows → hops mapping incl. `*` probes + rttMs triple matching generic-ssh semantics +
call-timeout assertion (30 s); dns answers/latency/server parsing + error_message;
route-lookup v4/v6 table selection + `arp:false` + row-key mapping.

**Commit:** `feat(opnsense): diagnostics sync runners (port-check, traceroute, dns-check, route-lookup)`

---

## Task 4 — Capture runner

**Files:** `src/diagnostics/capture.ts` + tests. Consumes Task 1 (filter/zip/pcapSummary)
+ Task 2 (jobs).

```ts
export class CaptureValidationError extends Error {} // route → 400 before device call
export async function runCapture(
  client: AxiosInstance,
  params: DiagnosticsCaptureParams, // SDK type
): Promise<DiagnosticsCaptureResult>
```

Flow:

1. **Interface required:** `params.interface` missing/empty → `CaptureValidationError('OPNsense
   packet capture requires an interface — specify one')` (400 before device).
2. `translateCaptureFilter(params.filter)` → `!ok` → `CaptureValidationError(fields.error)`
   (400 before device).
3. Create job: POST `/api/diagnostics/packet_capture/set/` `{packetcapture: {settings:
   {interface: [params.interface], fam: fields.fam ?? 'any', protocol: fields.protocol,
   protocol_not: fields.protocol_not, host: fields.host, port: fields.port,
   port_not: fields.port_not, count: params.maxPackets ?? 20000}}}` — `snaplen` omitted
   (device default; verify the model default in `references/PacketCapture.xml` — if the
   model requires it, use the model default). Job calls: 10 s timeout each.
4. `start` → `pollUntil` on `search_jobs` until the job reports completion (count
   reached — status/rows shape per `references/scripts_interfaces_capture.py` + live) →
   `stop` if still running. **Window: `params.durationMs ?? 30_000`** — half the broker's
   60 s capture default, leaving room for stop+download inside the broker transport
   timeout (document this rationale in the code comment). Poll 2000 ms.
5. Download: GET `/api/diagnostics/packet_capture/download/<uuid>/` as arraybuffer
   (axios `responseType: 'arraybuffer'`, `timeoutMs: 30_000`, explicit `maxContentLength`
   ≥ `(params.maxBytes ?? 10_485_760) + 1_048_576` — verify axios default behaviour; be
   explicit regardless) → `readZipEntries` → pick entries whose name ends `.pcap` (the
   zip also contains `<job>.json` — skip it); none → `CaptureValidationError('capture
   archive contains no pcap')`; multiple → first by name sort (single-interface flow
   guarantees one; note in report).
6. `truncated = pcap.length > (params.maxBytes ?? 10_485_760)` — oversize is NOT a
   failure: still return it (mirror generic-ssh's oversize semantics — read
   `plugins/generic-ssh/src/diagnostics/capture.ts`).
7. `summary = summarizePcap(pcap)`: packetCount/topTalkers/protocols from the parser;
   `byteCount` = `pcap.length` (file bytes — **mirror generic-ssh's byteCount source**;
   if it uses captured-byte sums, match it + note); `durationMs` = measured wall time
   start→stop (ms); `filter` = `params.filter` echoed. `summarizePcap` may throw (bad
   pcap magic/version) → catch → ran-and-failed-class result: zeroed summary
   (packetCount 0, empty topTalkers/protocols; byteCount = `pcap.length` still known) +
   `error: 'pcap parse failed: <msg>'` + `pcapBase64` still returned; the job is still
   removed via `finally`.
8. `pcapBase64 = pcap.toString('base64')`.
9. **`finally`: remove the job — always, including download/zip/summary failures.**
10. `JobError`/API failures rethrown (routes map); transport errors propagate.

**Tests:** happy path (build a real zip in-test: stored + deflate entries, `<job>.json` +
one pcap with 3 IPv4 packets); oversize → `truncated: true` + still returned; filter
error → `CaptureValidationError` before ANY client call (assert zero calls); missing
interface → same; job removed on every exit path (create fails / start fails / deadline →
stop called / download fails / corrupt zip); deadline → stop called; multiple `.pcap`
entries → first chosen; `count` = maxPackets mapping; fam default `'any'`; byteCount/
durationMs sources asserted.

**Commit:** `feat(opnsense): diagnostics packet capture runner`

---

## Task 5 — Routes, manifest wiring, deviceSupport, version bump

**Files:** `src/diagnostics/routes.ts` + tests; edits: `src/index.ts`,
`src/deviceSupport.ts`.

- **routes.ts** — mirror `plugins/generic-ssh/src/diagnostics/routes.ts` structure:
  - `handleDiagnosticsRequest(deps, body)` — the unit the express routes call (testable
    without express, exactly like generic-ssh's). Envelope `{managementAddress,
    credentials, ...params}` — **mirror the `/monitoring` handler's envelope parsing in
    `src/index.ts`** (same credentials slot `{apiKey, apiSecret}` + same transport/ports
    options handling). Missing managementAddress/credentials → 400 `{error}`.
  - Validation order (all BEFORE any device call): SDK `validateDiagnosticsRequest(type,
    params, limits)` → 400 `{error}`; port-check `protocol: 'udp'` → 400 `{error:
    'OPNsense portprobe is TCP-only'}`; capture → `translateCaptureFilter` pre-check →
    400; capture interface presence → 400.
  - Runner dispatch; error mapping — **mirror generic-ssh's exact status mapping
    structure** (read it; adapt to OPNsense error types): `CaptureValidationError` +
    validation → 400 `{error}`; `JobError`/device API failure → 200 with `error` set in
    the typed result; transport/axios/pinning errors → 502 `{error}`.
  - `registerOpnsenseDiagnosticsRoutes(app, deps)` — six POST routes
    `/diagnostics/ping|port-check|traceroute|dns-check|route-lookup|capture`, thin
    wrappers around `handleDiagnosticsRequest`; `deps = {clientFor(managementAddress,
    credentials, options) → AxiosInstance}` reusing the **exact client-creation path
    `/monitoring` uses, including `assertPinned`** (if inline in the `/monitoring`
    handler, extract a minimal local factory both call — zero behaviour change to
    `/monitoring`).
- **index.ts:** `capabilities` += `'diagnostics'`; `diagnostics: {types: ['ping',
  'port-check', 'traceroute', 'dns-check', 'route-lookup', 'capture']}` (NO limits block
  — pure defaults, mirroring generic-ssh `src/index.ts:156`); version `'0.11.0'` →
  `'0.12.0'`; register the routes with the factory. Check the repo convention for the
  npm package version (compare `plugins/generic-ssh/package.json` against its manifest
  version): sync `package.json` only if the convention does.
- **deviceSupport.ts:** add the label line mirroring the generic-ssh pattern
  (`plugins/generic-ssh/src/deviceSupport.ts:27`), e.g. `"Diagnostics — run ping /
  port-check / traceroute / DNS check / route lookup / packet capture on the appliance
  (OPNsense API, no SSH)"`.
- **Route tests** (fake axios client; `handleDiagnosticsRequest` unit — no express
  needed): six happy paths; 400 cases (missing creds, SDK-validator failures, udp
  port-check, bad filter, missing capture interface); 200+error cases (device API
  failure); 502 cases (transport failure); capture remove-always on failure asserted.

**Commit:** `feat(opnsense): diagnostics routes, manifest capability, device support label`

---

## Task 6 — Gates, live verification, docs

- **Gates (all from the plugin directory):** `npm run build` (tsc clean) + `npx jest`
  (full plugin suite green) + the plugin contract/discover validation the CI `plugin-tests`
  job runs for this plugin (find the exact command in `.github/workflows/`; the discover
  validator must accept the new capability + descriptor — `diagnostics` is already in
  plugin-test-kit `CAPABILITIES`).
- `git diff --stat origin/main` must show only `plugins/opnsense/**` + the spec/plan docs.
- **Live verification** (user's appliance — host + credentials provided at execution
  time; if unreachable, document the skip and rely on script-derived fixtures): run all
  six types through the plugin routes against the appliance; compare real response shapes
  to fixtures; adjust mappings where they differ (search_jobs row keys, nc success
  string, query_time format, zip compression method, portprobe failure strings). Record
  findings in the report.
- **Docs:** add a diagnostics paragraph to the opnsense plugin section of
  `docs/README.md` (check the existing section pattern) listing the documented
  limitations: TCP-only port-check, `latencyMs` null, traceroute maxHops/timeout ignored,
  capture requires interface + filter subset, route-lookup ARP/NDP only (`route: null`).

**Commit (only if docs change):** `docs(opnsense): diagnostics limitations + notes`

---

## Review Focus (failure modes for reviewers)

1. **Job leaks:** every ping/capture failure path removes the job (test-asserted).
2. **UDP port-check** 400s before any device call — never a fake success.
3. **Filter translation** rejects everything outside the supported grammar with a clear
   message — no silent drops, no partial passes.
4. **Pinning:** credentials never sent without `assertPinned` (reuses the `/monitoring`
   path — no new bypass).
5. **Old firmware** (endpoint 404) → typed error, no crash, no infinite retry.
6. **Oversize capture** → `truncated: true`, still returned (mirror generic-ssh) — never
   re-captured, never dropped.
7. **rttMs triple + `*` semantics** match generic-ssh exactly (the UI renders both
   plugins identically).
8. **No new npm dependencies**; no core/SDK/webapp files touched.
9. **Capture zip:** `<job>.json` skipped; missing `.pcap` → typed error; corrupt zip →
   typed error (no crash).
10. **Ping stats:** loss-string parse + fallback computation; `jitterMs` = std-dev (real
    value, not null).

## Plan self-review notes

- All six SDK types covered; contracts verified against firmware sources (references in
  the SDD workspace); live-appliance confirmation deferred to Task 6 (fixtures
  script-derived until then).
- Unknowns live capture may settle: search_jobs row keys (ping + capture), nc success
  string, `query_time` format, zip compression method (Python default = stored — support
  both anyway), portprobe failure strings.
- WireGuard diagnostics: explicitly out of scope (spec "Future work").