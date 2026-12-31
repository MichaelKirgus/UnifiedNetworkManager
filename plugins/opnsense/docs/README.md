# OPNsense Plugin — Documentation

Plugin for the Unified Network Manager (UNM). Manages [OPNsense](https://www.opnsense.org/)
firewall appliances over its REST API, with an optional SSH slot that unlocks ZFS
storage inventory and security checks.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Monitoring | — | System status, CPU/memory/disk gauges, per-interface traffic table (30 s cadence). |
| Live session replication | — | The state table is replicated into UNM for the Firewall page's **Sessions** tab: a full-table snapshot on every host-state walk (default 15 min, up to 1M states), pushed as bounded 25k-row chunks so no single request spikes the API or the appliance. On-demand reads via the `firewall.sessions.read` action. |
| Inventory | — | Hostname/version, ARP + NDP tables, configured networks (IP/CIDR/VLAN), DHCP leases, PPPoE tunnels, routes, firewall rules, services, gateways. 15-min window. |
| Static DNS entries | — | The dnsmasq/unbound host-record table (`dnsEntries` metric) for the DNS page; backend auto-detected per appliance. |
| Configuration actions | — | Single-device actions from the action catalog (reboot, service restarts, …). |
| Planning / rollouts | — | Multi-device intents: `network.create`, `network.delete`, `dns.set`, `dns.delete`, `dns.rename` (see write paths below). |
| Firmware + package updates | — | Live status from the appliance's own update engine; minor point releases and major upgrades applied through OPNsense's update jobs. |
| ZFS storage inventory | **SSH slot bound** AND appliance runs ZFS | Pools, datasets, zvols, scrub state, snapshots, per-disk health. The OPNsense API exposes no ZFS listing — only the mounted-root overview (`system_disk`). Without this slot you still get the mounted-filesystem rows. |
| Security checks | **SSH slot bound** | File-integrity baselines, failed-login scans, rate-limit/account checks over SSH at inventory cadence. Read-only commands. |
| Network diagnostics | — | Device-originated network tests — `ping`, `port-check`, `traceroute`, `dns-check`, `route-lookup`, packet **capture** — via `POST /diagnostics/<type>`; the appliance is the vantage point and every run is a typed result the API persists. All OPNsense REST — no SSH slot required. See *Network diagnostics* below. |

## Permission declarations (fine-grained RBAC)

Every action and multi-device intent declares its required permission **in the catalog**, in
the `opnsense:` namespace (`createRegistry(..., { permissionPrefix: 'opnsense' })` — the SDK
validator enforces the shape at module import, fail-fast). Declarations are derived by
`declareOpnsensePermission()` in `src/actions/registry.ts` (documented helper applied to the
aggregated action array before `createRegistry`, and to the intents inside `listCatalog()`);
`src/permissions.test.ts` pins the final registry values as shape tests, so derivation and
contract cannot drift. The hand-rolled `/discover` catalog (`listCatalog()` in `src/plan.ts`)
is kept — it serves the `beOnly` field and merges the multi-device intents, neither of which
the SDK factory models — with `requiredPermission` passthrough on both paths.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `opnsense:<actionId>` (exactly, unique) | 7 |
| Destructive-id writes (`delete`… pattern) | `opnsense:<actionId>` | 24 |
| Audit-promoted writes (D1) | `opnsense:<actionId>` | 20 |
| Every other write | `opnsense:write` | 45 |
| Reads | — (none) | 37 |
| Multi-device intents | `opnsense:write` | 5 |

**Per-action ids (51).** Dangerous (7): `config.restore`, `sync.section.apply`,
`system.reboot`, `system.halt`, `snapshot.restore`, `firmware.update`, `firmware.upgrade`.
Destructive-id (24): every `*.delete` — `firewall.rule.delete`, `firewall.alias.delete`,
`firewall.dNat.delete`, `firewall.sourceNat.delete`, `firewall.oneToOne.delete`,
`firewall.npt.delete`, `dhcp.staticMapping.delete`, `dhcp.network.delete`, `dns.host.delete`,
`vlan.delete`, `lagg.delete`, `ipsec.connection.delete`, `openvpn.instance.delete`,
`gateway.delete`, `route.delete`, `syslog.destination.delete`, `monit.service.delete`,
`trafficshaper.pipe.delete`, `trafficshaper.rule.delete`, `system.user.delete`,
`wireguard.server.delete`, `wireguard.peer.delete` — plus the SDK-intent actions `dns.delete`
and `network.delete`.

**Audit-promoted writes (20)** — promoted from `opnsense:write` per the D1 rule of thumb
(irreversible data loss / irrecoverable replacement / forced workload termination /
security-boundary change ⇒ per-action; reversible, additive, availability-only ⇒ `:write`),
one-line rationale each. The whole firewall module is promoted: on a firewall appliance its
rule writes *are* the security boundary (box 4).

- `firewall.rule.add` / `firewall.rule.update` / `firewall.rule.toggle` — filter-rule changes (box 4: firewall rules).
- `firewall.apply` — activates staged firewall changes into the running policy (box 4).
- `firewall.alias.add` / `firewall.alias.update` / `firewall.alias.reconfigure` — aliases define the match scope of every rule that references them; an edit silently rewrites effective policy (box 4).
- `firewall.dNat.add` / `firewall.dNat.update` / `firewall.dNat.toggle` — dNat port-forwards expose internal services to the WAN (box 4).
- `firewall.sourceNat.*` / `firewall.oneToOne.*` / `firewall.npt.*` (add/update/toggle) — NAT rule sets are firewall rules (box 4).
- `system.user.add` — creates/updates a local user and sets/resets the password: auth policy (box 4).

**Borderline keeps** (audited, deliberately NOT promoted; each stays at `opnsense:write`):

- `security.rebaseline` — resets the file-integrity baseline / clears open findings; it changes monitoring state, not auth policy, firewall rules, the update channel or credential scope (no D1 box strictly hits); findings regenerate on the next drift check and the action is already gated behind a bound SSH slot.
- `services.stop` / `services.start` / `services.restart` / `system.service.restart` — availability-only control of the appliance's own daemons; graceful and recoverable (docker keeps `containers.start/stop/restart` at `docker:write`); host-level termination (`system.reboot`, `system.halt`) is `dangerous` → per-action anyway.
- `system.clock.sync` — self-healing NTP sync; reversible (ix-truenas keeps the analogous action).
- `snapshot.create` — protective and additive; creates a restore point, replaces nothing (ix-truenas keeps `storage.snapshot`).
- The `*.reconfigure` family (dhcp/dns/interfaces/vlans/laggs/gateways/routes/ntpd/syslog/monit/trafficshaper/wireguard/ipsec/openvpn) — idempotent apply of staged non-boundary config; only `firewall.apply` is promoted (box 4's firewall-rule clause).
- `interface.settings.set` — reversible interface configuration; not auth policy, firewall rules, update channel or credentials.
- Additive creates (`vlan.add`, `lagg.add`, `dns.host.add`, `gateway.add`, `route.add`, `dhcp.network.create`, `dhcp.staticMapping.add/set`, `ipsec.connection.add`, `openvpn.instance.set`, `wireguard.server.set/update/toggle`, `wireguard.peer.add/set/toggle`, `syslog.destination.add`, `monit.service.add`, `trafficshaper.pipe.add`, `trafficshaper.rule.add`, `ntpd.settings.set`) — additive/reversible configuration writes; matches docker's `images.pull` / `containers.run-image` and ix-truenas's additive-create keeps.
- The 5 multi-device intents (`tunnel.create`, `wireguard.tunnel.create`, `ipsec.tunnel.create`, `openvpn.sitesite.create`, `routes.backRoute.create`) — additive/reversible tunnel + route provisioning that fans out to individually declared steps; key material comes from the secrets provider as new references (not a scope change to existing credentials). Declared at `opnsense:write` so the plans gate (which resolves by `intentActionId`) enforces a real permission instead of passing on the baseline alone.

## Credential slots

1. **Primary — API key** (`apiKey` secret type). The OPNsense REST API credential pair
   (System → Access → API Keys). Required for everything above.
2. **Optional — `ssh` slot.** Accepts a username/password login OR an ed25519 key pair.
   Unbound = API-only mode: monitoring, inventory, configuration and updates all work;
   ZFS pool/dataset detail and security checks are skipped silently.

### Network-intent write paths (firmware split)

The canonical `network.create` / `network.delete` intents write interface assignments
through two different paths depending on the appliance's firmware line:

- **OPNsense 26.7+** — REST API (`setAssignmentItem` + reconfigure). No extra credentials needed.
- **OPNsense ≤ 26.4** — SSH config upsert (the REST assignment endpoints are not
  available on these releases). A bound `ssh` slot is required; without it the intents
  are reported as *not effective* for that device in UNM's support matrix.

## Network diagnostics

`POST /diagnostics/<type>` serves six device-originated tests — `ping`,
`port-check`, `traceroute`, `dns-check`, `route-lookup` and packet `capture` —
with the appliance as the vantage point. Every run is a typed SDK result the
API's diagnostics broker persists; a diagnostic that ran but failed on the
device answers 200 with `error` set, validation/credential problems answer 400
before any device call, and transport failures answer 502. Ping and capture
ride the firmware's job lifecycle (the job is always stopped and removed on
every exit path); the sync probes ride the portprobe / traceroute /
dns_diagnostics controllers. Everything is OPNsense REST — no SSH slot
required.

Documented limitations (firmware-bound, by design):

- **Port-check is TCP-only.** The firmware portprobe runs `nc` without UDP; a
  `udp` request is rejected with 400 before any device call — never probed as
  TCP and reported as a UDP result. `latencyMs` is always `null`: `nc` reports
  no timing.
- **Traceroute `maxHops` / `timeoutMs` are accepted but not device-controllable.**
  The firmware script fixes its own probe budget (it kills the trace at 20 s);
  the parameters pass validation and are ignored.
- **Capture requires an explicit interface** (the firmware model has no
  default — a filterless wildcard capture is never allowed) **and a filter from
  a supported tcpdump subset**: `host <addr>`, `port <n>` (1–65535), bare
  `tcp|udp|icmp|icmp6` or `ip|ip6|arp`, `not <port|protocol>`, joined with
  `and` / `&&`. Anything outside the grammar is a 400 carrying the supported
  grammar — no silent drops. **Truncation semantics (R-T4b,**
  `docs/superpowers/specs/2026-12-12-opnsense-diagnostics-design.md`, § *capture
  truncated semantics* **):** `summary.truncated: true` only when the duration
  budget stops the job before natural completion, or the byte cap bites (pcap
  larger than `maxBytes` — the full capture is still returned, flagged). A
  capture that ran to its configured packet count (`tcpdump -c` exit) is
  complete as configured and is **not** flagged truncated.
- **Route-lookup answers with the appliance's ARP/NDP neighbor tables only** —
  OPNsense exposes no kernel-route REST API, so the result's `route` is always
  `null`.
- **DNS check is a forward lookup** (A/AAAA/MX/TXT via `drill`); an IP-literal
  input returns PTR-style answers that contribute no addresses.

## WireGuard tunnel diagnostics

The `wireguard.tunnel.diagnose` action (read-only, no inputs) joins the
configured WireGuard state (servers + peers) with the appliance's live runtime
state (`service/show` — the data behind OPNsense's own WireGuard status page)
and answers per peer with a verdict:

| Verdict | Meaning |
| --- | --- |
| `healthy` | Handshake within the firmware's 300 s window (wg rekeys ≈ every 120 s). |
| `stale` | Runtime state exists, but the last handshake is older than 300 s. |
| `no-handshake` | The peer runs but never completed a handshake — check endpoint, PSK and AllowedIPs on both sides. |
| `not-running` | Configured and enabled, but no runtime state (service stopped, or configuration not applied). |
| `disabled` | Disabled in configuration — listed for completeness, excluded from health counts. |
| `unconfigured` | Runtime state with no matching configured peer — config/runtime drift (staged changes never applied via `service/reconfigure`, or a peer deleted from the configuration). |

The result carries per-peer runtime rows (endpoint, handshake age plus the
firmware's `Y-m-d H:i:s` datetime string, cumulative rx/tx bytes, peer status),
the interface list, a `findings` array of human-readable lines, and a `summary`
count block. It complements `wireguard.tunnel.verify`, which returns the raw
`service/show` rows without interpretation. Multi-server peers (assigned to
more than one tunnel) list every runtime row; the most recent handshake drives
the verdict.

Degradation is explicit, never silent: `service/show` is the core data source —
its failure (or an unrecognisable envelope) fails the action with the HTTP body
diagnostic, and a peer-list failure degrades the verdicts to runtime-only with
a finding each; the same holds for the service-status and server-list reads.
Unknown row shapes are reported in findings — they are never dropped and never
faked as healthy.

## Supported firmware lines

Release lines published on the official package mirror (`https://pkg.opnsense.org/releases/`):

22.1 · 22.7 · 23.1 · 23.7 · 24.1 · 24.7 · 25.1 · 25.7 · 26.1 · **26.7** (current)

Point releases (`pN`) are handled by the Updates page; major upgrades boot a new
environment and require a reboot.

## Supported hardware

Any x86_64 or ARM appliance running OPNsense, including:

- Deciso rack appliances — DEC3920, DEC3940, DEC3960, DEC4280, DEC4240, DEC2770,
  DEC2752, DEC3862, DEC3852, DEC2687
- Deciso desktop appliances — DEC850, DEC750, DEC740, DEC697, DEC677
- Custom / DIY builds

The model selection in the UNM device form is informational (icon + firmware catalog);
the plugin works identically on all of them.

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
