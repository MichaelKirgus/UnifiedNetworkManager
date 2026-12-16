# Network Diagnostics — Design (v1)

Date: 2026-12-09 · Status: draft for approval · Author: Hermes Agent (with Michael)

## Intent & why

UNM manages a mixed-vendor estate (prod today: 58 devices — LANCOM, OPNsense,
Mikrotik, OpenWrt, Linux/TrueNAS, AVM, Shelly, WLED, …) and already has rich
topology data (networks, hosts, routes tables). But it cannot answer the most
basic troubleshooting question: **"run a ping / port check / traceroute FROM
device X and tell me what happened."** Today the ICMP plugin only pings from
UNM's own container (UNM's vantage), and there is no traceroute, port-check,
or capture code anywhere in the repo.

The end-goal: a human — or an AI agent driving UNM over MCP — can troubleshoot
complex network problems in complex topologies by running tests **on the
managed devices themselves** (real device-originated vantage points), which is
what isolates "is it the link, the device, or the routing".

Because MCP tools auto-generate from the OpenAPI spec, every new diagnostic
endpoint is immediately AI-callable — no separate integration work.

## Scope (confirmed with the user)

### Test types in v1

| Test | Purpose | Notes |
|---|---|---|
| `ping` | reachability + RTT/loss/jitter | reuse `PingResult` shape from `plugins/icmp/src/ping.ts` |
| `port-check` | TCP/UDP connectivity to host:port | `protocol: tcp\|udp` parameter; TCP = connect, UDP = send + wait (best-effort, documented as such) |
| `traceroute` | path + per-hop latency | hard time cap; partial hop list on timeout |
| `dns-check` | resolve a name from the device | reports answer(s), servers used, latency; one of the most common real failure modes |
| `route-lookup` | which interface/gateway the device would use toward a target; ARP/MAC for local targets | cheap, very diagnostic |
| `capture` | tcpdump / RouterOS sniffer session | **mandatory filter**, hard caps, pcap artifact + summary (see below) |

### Vantage points (devices that can run tests)

- **generic-ssh** — Linux servers (native `ping`/`traceroute`/`tcpdump`/`dig`/`ip route`)
- **ix-truenas** — the dedicated TrueNAS plugin (prod TrueNAS boxes run this, not generic-ssh; it already has `ssh` capability)
- **mikrotik-routeros** — `/tool ping`, `/tool traceroute`, `/tool sniffer` (sniffer output exported as pcap)
- **opnsense** — native CLI via its SSH/console path
- **openwrt** — native CLI
- **lancom-lcos / lancom-lx** — vendor CLI equivalents (both have verified shell/PTY paths); **no capture** in v1 (no tcpdump; vendor equivalent may come later)

**Explicitly out as vantage points** (no command-execution channel; building
one would contradict the "rides existing credentials" constraint):

- **lancom-sx** (SNMP-only; prod: Switch01/02) — target only.
- **mikrotik-swos** (web/limited switch OS; prod: 3 switches) — target only.
- Shelly, WLED, netcup, zabbix, … — target only.
- **AVM Fritz!Box** (no usable shell) — target only.

### Non-goals (v1)

- **MTR-style combined traceroute+ping** — repeated ping + traceroute covers
  most of it; the schema is extensible so MTR can be added later as another
  test type without redesign.
- **Orchestration / guided diagnosis** ("A can't reach B, walk the path").
  v1 ships primitives; the AI (or a later layer) drives the sequence using the
  topology tables. The primitives' result shapes are designed so an
  orchestrator can consume them.
- **Async job/polling machinery** — everything is synchronous with hard caps.
  The 120 s reference is the **MCP client's** timeout (the Hermes agent's
  `mcp_servers.unm.timeout: 120` in config.yaml — a client-side setting, not a
  UNM constant; the MCP server itself sets no fetch timeout). Caps are
  settings with defaults sized for ~120 s clients; clients with shorter
  timeouts simply fail long tests and the cap settings can be lowered per
  deployment.
- **Tests from UNM's own vantage** — the ICMP plugin's existing monitoring
  covers that; not part of this feature.
- **New credential system** — diagnostics ride the credentials already bound
  to each device's plugin assignment.

### Anti-goals

- Unbounded or filterless packet capture.
- **pcap blobs through MCP** — v1 enforcement is *descriptive*: the artifact
  endpoint auto-generates as an MCP tool like every other octet-stream
  endpoint already does in this repo (precedent: `/backups/{id}/download`,
  `/files`), and its tool description steers agents to the summary + webapp
  download instead. A mechanical exclusion flag in the MCP server is a
  possible follow-up, not v1 scope.
- Exposing the webapp or any diagnostic endpoint to the public internet
  (standing UNM rule).

## Approach

Three approaches were considered (conversation 2026-12-09):

- **A. `diagnostics` capability in the plugin SDK, per-plugin implementations** — CHOSEN.
  Vendor syntax stays inside vendor plugins; credentials/connection logic is
  already solved per plugin assignment; the contract-test kit gives every
  plugin the same test suite; `deviceSupport` docs get a capabilities row like
  everything else. Trade-off: five plugins to touch + SDK change means
  rebuilding/refreshing the copied `file:` deps across the monorepo (routine).
- **B. One central "diagnostics" plugin talking to everything itself** —
  rejected: Mikrotik speaks REST, OPNsense has its own CLI, Linux speaks SSH;
  a single plugin would re-implement all connection/credential logic the
  existing plugins already have, doubling the security surface and violating
  the plugin model.
- **C. Command-template system (configurable per-device-type templates)** —
  rejected as the foundation: output parsing across firmware versions is
  fragile, no typed contract to test, and Mikrotik sniffer capture is
  multi-step (start → filter → export) which a template can't express. May
  exist later as an escape hatch for uncovered device models.

## Design

### 1. Plugin SDK: `diagnostics` capability + contract

- Add `'diagnostics'` to `CAPABILITIES` in `packages/plugin-sdk/src/types.ts`
  (with the usual explanatory comment).
- New typed request/response contracts in the SDK for each test type
  (`DiagnosticsPingRequest`, `DiagnosticsCaptureRequest`, `DiagnosticsResult`
  discriminated union on test type, …). Result shapes must be stable and
  JSON-serializable — they are persisted verbatim and returned to MCP.
- Standard plugin routes (each plugin serving `diagnostics`):
  - `POST /diagnostics/ping` · `/port-check` · `/traceroute` · `/dns-check`
    · `/route-lookup` · `/capture`
  - `GET /diagnostics/capabilities` is NOT needed — the plugin's `/discover`
    descriptor already carries the capability list; extend the descriptor with
    `diagnostics: { types: string[], limits: { <type>: {...} } }` advertising
    **which test types this plugin supports and its hard limits** (max ping
    count, max traceroute TTL/hops, max capture duration/packets/bytes). The
    API validates request params against these advertised limits.
- Plugins that don't support a type simply omit it from `types[]`; the API
  answers `409`/`422` with a clear message (same spirit as the webapp
  capability gates).

### 2. API: unified routes + persistence

New route file `api/src/routes/diagnostics.ts`, mounted under `/v1`:

- `POST /devices/{id}/diagnostics/{type}` — resolve the device's plugin
  assignment that advertises `diagnostics` (query param `pluginId` to pick a
  specific assignment, default = primary-with-capability), **pre-check that
  the assignment holds the credential slot the test type needs** (the API
  knows the binding — a missing binding answers a clean `409` naming the
  required credential slot, never an opaque plugin error), validate params
  against advertised limits, enforce permission + in-flight guard, forward to
  the plugin, persist a `diagnostic_runs` row, return the structured result.
  Actual auth failures still surface from the plugin. Capture also stores the
  artifact (see §4) and returns `{ summary, artifactId }`.
- `GET /diagnostics/runs` — history (filters: deviceId, testType, status,
  from/to), joined with device names like other inventory views; device-level
  access control applies (scoped callers see only in-scope rows).
- `GET /diagnostics/runs/{id}` — one run with full result.
- `GET /diagnostics/runs/{id}/artifact` — download the pcap (capture runs only).

**Schema** (`api/src/db/schema.ts`, drizzle index() decls per repo convention):

```
diagnostic_runs
  id uuid PK
  device_id uuid FK (indexed)
  plugin_id uuid
  test_type text
  params jsonb
  status text            -- 'ok' | 'error' | 'timeout' | 'rejected'
  result jsonb           -- structured result, nullable on error (error text kept)
  error text
  artifact_file_id uuid null   -- file-repo file id for captures
  executed_by text        -- username or token label (audit)
  started_at timestamptz
  finished_at timestamptz
  duration_ms int
```

Indexes: `(device_id, started_at desc)`, `(test_type, started_at desc)`.
(Column types above are logical notation — follow repo convention: `text` PKs
everywhere, no `uuid(` columns.)

**Retention:** new system setting `diagnosticRetentionDays` (default 14) via
the settings-framework pattern; the existing retention-sweep machinery gets a
diagnostics branch (or a small sibling sweeper — builder's call, follow the
`logRetention.ts` pattern incl. the in-flight guard + row budget rules).

**Settings (all with defaults equal to hardcoded old behavior, per the
standing requirement):**

- `diagnosticTimeoutMs` — per-test hard cap (default: ping 30 s, port-check
  10 s, traceroute 60 s, dns 15 s, route 10 s, capture 60 s)
- `diagnosticMaxConcurrentPerDevice` — default 2; capture is **exclusive** per
  device (only one capture at a time; a second concurrent capture request is
  rejected 409, never queued)
- `diagnosticRetentionDays` — default 14

No new leader worker, no beat machinery — everything is on-demand. The
in-flight guard is a simple per-device counter (in-memory is fine for v1:
single api instance in both dev and prod stacks).

### 3. Permissions & audit

Two new permissions in `docs/PERMISSIONS.md` (~58 → ~60):

- `diagnostics:execute` — run ping / port-check / traceroute / dns-check /
  route-lookup. Not 2FA-gated (read-only probes), but every run is persisted
  with `executed_by`.
- `diagnostics:capture` — run capture sessions. Separate permission because a
  capture can contain plaintext credentials crossing the wire. Capture runs
  are always audited: who, which device, the exact filter used, caps, and the
  artifact id. Additionally emit a `securityEvents` row (existing pattern) so
  captures show up in the Security page audit trail.

### 4. Capture design (tcpdump / RouterOS sniffer)

- **Mandatory filter** — request must carry a filter (host / network / port /
  protocol); the API rejects filterless requests.
- **Hard caps** (advertising per-plugin, enforced by API): duration ≤ 60 s
  default, max packet count, max byte size. On cap hit: stop, keep what was
  captured, mark `status: 'ok'` with `truncated: true` in the summary.
- **Implementation per vendor:**
  - Linux/TrueNAS (generic-ssh), OPNsense, OpenWrt: `tcpdump -c … -W … -w`
    to a temp file → fetch → delete temp.
  - Mikrotik: `/tool sniffer` start with filter + file-name, wait, stop, fetch
    the pcap via the plugin's existing file path (SFTP/API), delete on device.
  - LANCOM: not supported in v1 (omitted from `types[]`).
- **Artifact storage:** upload the pcap to the central file repository (the
  existing file-repo plugin/backends), reference via `artifact_file_id`; apply
  or attach a retention policy so captures don't accumulate forever. pcap is
  never returned inline through MCP.
- **Summary returned inline** (small, MCP-safe): packet count, byte count,
  duration, truncated flag, top talkers (src/dst IP + count), protocol mix.
  Summary computation is done where the capture runs (plugin side) from the
  pcap it just made, so the API never needs to parse pcap.

### 5. OpenAPI & MCP

- **Spec first** (repo rule): all new paths added to
  `openapi/unified-network-manager.openapi.yaml` before any code, validated
  with `node validate-openapi.cjs` after every edit. Every operation carries
  its backticked permission (`diagnostics:execute` / `diagnostics:capture`)
  in the description so MCP tool descriptions surface it.
- MCP tools auto-derive: `post_devices_id_diagnostics_ping`,
  `post_devices_id_diagnostics_capture`, `get_diagnostics_runs`, etc.
- Tool input schemas must stay Zod-friendly (avoid free-form-object arg
  shapes where possible — the object-stripping fix `14c2303` is not yet on
  prod).

### 6. Webapp (v1) — dual-surface (decision C, user 2026-12-09)

Two surfaces sharing one renderer set: runs happen where the problem is,
audit lives top-level.

- **Device-embedded "Diagnostics" section on `DeviceDetail`** — the primary
  run entry:
  - Capability-gated: shown only when an assigned plugin advertises
    `diagnostics` (same pattern as the `sshConsole` / `filesystem` sections
    in `DeviceDetail.tsx`).
  - Test-type picker restricted to the types the device's plugin advertises
    (from the `/discover` descriptor); per-type forms default params from the
    advertised limits.
  - Live result panel renders per type, readable — ping: summary + loss +
    RTT min/avg/max; port-check: open/closed + latency; traceroute: hop
    table; dns-check: answer table + latency; route-lookup: route/ARP
    tables; capture: summary + packet/byte counts + pcap download button
    (`GET /diagnostics/runs/{id}/artifact`). Errors show the error text;
    never raw JSON.
  - In-flight runs show the form busy (the API per-device in-flight guard
    rejects concurrent runs — surface that message cleanly).
  - "Recent runs" link opens the history page pre-filtered to this device.
- **Top-level "Diagnostics" history page** — cross-device audit/comparison:
  - `DataTable` over `GET /diagnostics/runs` with filters: device, test
    type, status, time range; columns: device, type, status, duration,
    started, executed-by; row click → run detail (full result, same
    readable renderer) + artifact download for captures.
  - Single table page — no `PageTabs` (the original Run tab moved to
    DeviceDetail; history is the page's only concern).
- Shared result-renderer components under `webapp/src/components/` used by
  both surfaces; webapp type mirrors in `webapp/src/api/client.ts` updated
  in the same change (repo rule); gate with `tsc --noEmit` in both api/ and
  webapp/.
- Permissions: run affordances gated on `diagnostics:execute`, capture on
  `diagnostics:capture` — UI hides/disables; the server stays the authority.

**Approaches:** A. Top-level page only (original minimal v1) — one
destination, but every run starts with hunting the device picker; rejected
as sole surface. B. Device-embedded only — meets you where the problem is
but orphans history/audit. C. Both — device section as primary entry
reusing the existing capability-gated `DeviceDetail` pattern, top-level
history for cross-device audit. **User picked C (2026-12-09).**

### 7. Docs & contract tests

- Per-plugin `deviceSupport.ts`: capabilities row + `docs/README.md`
  capabilities-table row (repo convention — no central per-page doc).
- Contract tests via `plugin-test-kit` for every plugin implementing
  `diagnostics` (each test type: happy path + unsupported-type + timeout/cap
  behavior where feasible).
- API unit tests: param validation vs advertised limits, permission gates
  (`diagnostics:execute` vs `diagnostics:capture`), in-flight guard, capture
  exclusivity, retention sweep SQL contract (structural test pattern if no
  mock chain is practical).

### 8. Rollout order

1. SDK capability + contracts; rebuild sdk + refresh copied `file:` deps.
2. generic-ssh — the reference implementation (most tool-rich target).
3. API routes + schema + permissions + settings + retention.
4. mikrotik-routeros → opnsense → openwrt → ix-truenas → lancom-lcos /
   lancom-lx (tests only; no capture).
5. Webapp: device-embedded diagnostics section (DeviceDetail) + top-level
   history page (decision C, §6).
6. Docs (PERMISSIONS.md, plugin READMEs, MCP.md if tool guidance is needed).

Each step independently testable; commits atomic per repo convention
(explicit-path staging, conventional-commit messages).

## What's left to the builder

- Exact RouterOS sniffer invocation + pcap fetch mechanics (plugin internals).
- Whether retention lives in the existing sweep worker or a sibling — follow
  the `logRetention.ts` pattern either way.
- UDP port-check semantics on devices where UDP "connect" is ambiguous
  (e.g. send + ICMP-unreachable detection) — implement best-effort and
  document the caveat in each plugin's README.
- Temp-file hygiene on vantage devices (cleanup on all exit paths) — capture
  must never leave files on production appliances.
- Exact summary-stat computation per vendor (plugin-side, from the pcap or
  sniffer output).

## Constraints summary

- OpenAPI spec is the single source of truth; validator after every edit.
- All timeouts/limits/guards configurable via system settings with defaults.
- Never leave artifacts on vantage devices; never return pcap via MCP.
- No SSH/direct-host access to prod by the agent (standing rule) — prod
  verification happens through MCP tools once deployed.
- Commits only on explicit user authorization; never `git add -A`.