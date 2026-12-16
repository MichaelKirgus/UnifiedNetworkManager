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
