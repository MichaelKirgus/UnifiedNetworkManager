# WireGuard tunnel diagnostics (OPNsense plugin) — design

Date: 2026-12-13
Status: approved for implementation (user directive: "PLease plan and implement 2-4.", item 2 = "WireGuard diagnostics in this plugin")
Branch: `feat/wireguard-diagnostics` (off main @ `03cb35d`)

## Purpose

Give operators an on-demand **interpretation** of WireGuard tunnel health on managed
OPNsense appliances: join configured state (servers/peers) with live runtime state
(`wg show`), and answer per peer — is it up, did it handshake recently, is traffic
flowing, and why not.

Complements, does not replace:

- `wireguard.tunnel.verify` (#235) — returns the **raw** `service/show` rows.
- The six device-originated diagnostics types (#233) — ping/port-check/traceroute/
  dns-check/route-lookup/capture verify the **network path**; this verifies the
  **tunnel state itself** (handshake freshness, transfers, config↔runtime drift).

## Surface decision: catalog action, not a diagnostics test type

Rejected: a new `DiagnosticsTestType` (e.g. `'wireguard'`). Reasons:

1. The SDK type union is fixed and cross-cutting (SDK + OpenAPI + broker + webapp +
   plugin) — a change of the size of PRs #227/#230 for what is a state readout.
2. Semantically, tunnel state is **state**, not a **test**: there is no request/
   response contract to validate, no limits block, no timeout budget.
3. The action surface is generic end-to-end (`/discover` advertises the catalog,
   "the API never interprets payloads, it validates `actionId` and propagates" —
   actions/types.ts): a read-only action is **plugin-only**, zero core changes, and
   sits next to the existing `wireguard.*` actions (#231/#235/#236).

Deliverable: `wireguard.tunnel.diagnose` — `riskLevel: 'read'`, `deviceCount: 1`,
no inputs (diagnose all peers; a future `peer` filter input can be added without a
contract break).

## Firmware contract (sources)

All shapes below were read from OPNsense core **26.7** source + the plugin client
(#231/#236, live-tested against the appliance during the peer.set work):

### `GET /api/wireguard/service/status`

`ApiMutableServiceControllerBase::statusAction` (Base/ApiMutableServiceControllerBase.php:234-254):
runs `wireguard status` via configd and returns

```
{ "status": "running" | "stopped" | "disabled" | "unknown", ... }
```

(`stopped` = configd says "not running" while the service is enabled; `disabled` =
serviceEnabled() false; `unknown` = neither pattern matched.)

### `GET /api/wireguard/service/show`

`OPNsense\Wireguard\Api\ServiceController::showAction` (26.7, fetched copy in
`/opt/data/cache/scratch/wg-recon/ServiceController.php`):

- Base data: `configdRun('wireguard show')` → `{records: [...]}` — one record per wg
  interface (`type: "interface"`) and per connected peer (`type: "peer"`), with the
  standard `wg show all dump` fields (`public-key`, `endpoint`, `allowed-ips`,
  `latest-handshake`, `persistent-keepalive`, `transfer-rx`, `transfer-tx`, …).
- Enrichment per record (firmware-computed):
  - `name` — server/peer name resolved from `if + '-' + public-key` (empty string
    when unresolvable);
  - `ifname` — the server/interface name (`ifnames[$record['if']]`);
  - `latest-handshake-age` — `time() - latest-handshake` in **seconds**, or `null`
    when the peer never handshook;
  - `latest-handshake-epoch` — **a formatted datetime string** `Y-m-d H:i:s` in the
    appliance's local time (NOT an epoch integer, despite the name);
  - `peer-status` — `online` when `latest-handshake-age <= 300`, `stale` when
    `> 300`, else `offline`. Firmware comment: "Peer is considered online if
    handshake was within 300s, wg handshakes approx every 120s."
- Response envelope: `searchRecordsetBase($records, …)` — the standard OPNsense
  search object: `{ rows: [...], total, … }`. Optional `type` GET filter exists
  (we call without it and filter client-side).

### Configured state

- `GET /api/wireguard/client/listServers` → `{rows: [{uuid, name, …}]}` (server
  uuid→name map; note the route lives on the CLIENT controller — #236).
- `GET /api/wireguard/client/get` → all peers, entries keyed by uuid. Client.xml
  fields (as written by `wireguard.peer.add`, #235): `enabled` ('1'/'0' strings),
  `name`, `pubkey`, `tunneladdress` (AllowedIPs list), `serveraddress` (endpoint
  host), `server` (parent server uuid; comma-separated for multi-server
  assignment — volatile ModelRelationField), optional `serverport`, `psk`,
  `keepalive`.

### Join key

Configured `pubkey` ↔ runtime `public-key` (WireGuard public keys are base64
strings written verbatim by peer.add). A peer assigned to N running servers yields
N runtime rows — join is one-to-many.

## Mapping design (pure function)

`buildWgDiagnostics(inputs)` in a new module `src/actions/wireguardDiagnostics.ts`
(pure — no HTTP; the action handler feeds it four already-fetched payloads):

```
inputs = {
  serviceStatus: {status} | null,        // null = read failed (degraded)
  runtimeRows:   Row[] | null,           // null = extraction failed (fatal — see below)
  configuredPeers: Record<uuid, peer> | null,  // null = read failed (degraded)
  serverNames:   Record<uuid, name> | null,    // null = read failed (degraded)
  failures:      string[],               // human-readable notes for each failed read
}
```

Per-configured-peer verdict (best runtime row wins for multi-server peers):

| verdict | condition |
|---|---|
| `healthy` | best row `peer-status === 'online'` (handshake ≤ 300 s) |
| `stale` | best row age > 300 s (firmware's own threshold — mirrored, documented) |
| `no-handshake` | runtime row exists but `latest-handshake-age` null (never handshook) |
| `not-running` | configured+enabled peer with **no** runtime row |
| `disabled` | configured peer with `enabled !== '1'` — listed, excluded from health counts |

Drift detection: runtime peer rows whose `public-key` matches **no** configured
peer → `unconfigured` entries (typically: staged changes never applied via
`service/reconfigure`, or a peer deleted in config while the interface still runs).

Findings (human-readable `string[]`): service-level lines (not running / disabled /
status read failed), one line per non-healthy peer with the concrete reason
(e.g. `peer 'site-a' (wg1): stale handshake — last seen 412 s ago (> 300 s)`),
drift lines, and degraded-read lines.

Tolerant key extraction (firmware-version drift guard): hyphen-first with
underscore fallback (`transfer-rx` | `transfer_rx`), numeric coercion via
`Number()` with `null` on NaN, missing expected keys → `null` + note when a
verdict depends on them. Unknown record `type` values are passed through with a
note, never dropped silently (house principle: unrecognisable shapes fail loudly
or are reported — they are never faked as healthy).

## Result shape (`details`)

```ts
{
  service: { status: string | null; message: string | null },
  findings: string[],
  peers: Array<{
    name: string | null;            // configured name, else runtime name, else null
    pubkey: string | null;
    verdict: 'healthy' | 'stale' | 'no-handshake' | 'not-running' | 'disabled' | 'unconfigured';
    enabled: boolean | null;        // configured; null for unconfigured runtime rows
    servers?: string[];             // configured server uuids (resolved to names when available)
    allowedIps?: string[];          // configured tunneladdress
    endpoint?: string | null;       // configured serveraddress, else first runtime row endpoint
    runtime: Array<{
      if: string | null; ifname: string | null;
      endpoint: string | null;
      latestHandshakeAge: number | null;      // seconds
      latestHandshakeEpoch: string | null;    // firmware 'Y-m-d H:i:s' string
      transferRx: number | null; transferTx: number | null;  // cumulative bytes
      peerStatus: string | null;
    }>;
    notes: string[];                // e.g. 'no traffic since service start' (rx+tx = 0)
  }>,
  interfaces: Array<{ if: string | null; ifname: string | null; listenPort: number | null; publicKey: string | null }>,
  summary: {
    configuredPeers: number; enabledPeers: number;
    healthy: number; stale: number; noHandshake: number;
    notRunning: number; disabled: number; unconfiguredRuntime: number;
  },
}
```

## Action handler + error handling

New descriptor appended to `wireguardActions` (actions/wireguard.ts), id
`wireguard.tunnel.diagnose`, label `Diagnose WireGuard tunnels`, module
`WireGuard`, `riskLevel: 'read'`, `deviceCount: 1`, `inputSchema: {}`.

Execute: four parallel reads (`service/status`, `service/show`, `client/get`,
`client/listServers`) via the existing client functions
(`wg.getServiceStatus`, `wg.getServiceShow`, `wg.getPeers`, `wg.listServers`),
each wrapped so transport-level rejections degrade like HTTP failures — axios
rejects on timeout/ECONNREFUSED even though non-2xx never rejects
(`validateStatus: () => true`), and without the wrapper a single slow read
would sink the whole action through `Promise.all`.

- `service/show` failure (HTTP or transport) → `{success: false, error}` with
  the `responseExcerpt` truncated-body diagnostic (it is the core data source;
  without it there is nothing to interpret). Non-object rows inside an
  otherwise valid envelope are skipped, with a finding carrying the count.
- The other three failures → **degrade with findings**: status null + finding;
  peers null → runtime-only mode (verdicts computed from runtime rows; peers
  without configured entries surface as `unconfigured`-style entries with an
  explicit "configured list unavailable" finding); serverNames null → uuid-only
  notes. Degradation never fabricates healthy values.
- Transport-level: the plugin HTTP client already pins certs and maps errors;
  action-level errors follow the existing WG actions' `{success, error}` shape.

## Non-goals

- No writes (tunnel creation/remediation stays in the write actions + plan intents).
- No WireGuard key material anywhere in this path (read-only status; keys remain
  in the secrets provider per #231's design).
- No new diagnostics test type, no SDK/OpenAPI/broker/webapp changes.
- No threshold configuration input in the MVP (300 s mirrors firmware; a
  `staleAfterMs` input can be added later without a contract break).

## Testing

- Unit tests for the pure mapper with fixtures transcribed from the firmware
  source shapes above (row envelopes: online/stale/no-handshake peers, interface
  rows, drift rows, multi-server peers, empty rows, missing keys, string-vs-
  number transfers, degraded reads).
- Action-level tests with a stubbed client: happy path, service/show failure
  (fatal), peers failure (degraded runtime-only), status failure (degraded).
- Gates: plugin `npm run build` (tsc 7), plugin jest suite, contract suite
  (`run-all.mjs --only opnsense` — must stay 23✓/0✗/3skip; the new action must
  not disturb the kit mock flows).

## Live-verification checklist (appliance pass — follow-up, needs credentials)

1. `service/status` envelope on the user's firmware (field names + status values).
2. `service/show` row keys as produced by the appliance's configd `wireguard show`
   script (hyphen vs underscore variants; presence of `allowed-ips`, `listen-port`
   on interface rows).
3. `searchRecordsetBase` envelope (`rows` key) on the user's firmware version.
4. pubkey string equality between configured peers and runtime rows (base64
   formatting — trailing `=` padding, whitespace).
5. `latest-handshake-epoch` timezone semantics (appliance-local string).
6. Multi-server peer producing multiple runtime rows.
7. Drift case: stage a peer change without `service/reconfigure` → `unconfigured`
   /stale runtime rows.
8. Stopped-service case: `service/status` = stopped + empty runtime rows.