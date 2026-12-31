# MikroTik RouterOS Plugin — Documentation

Plugin for the Unified Network Manager (UNM). Manages [RouterOS](https://mikrotik.com/)
routers over its REST API (`/rest`, available since 7.1), with an interactive SSH
console on top.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Monitoring | — | CPU/memory/disk gauges, uptime, per-interface throughput rates (30 s cadence). |
| Live session replication | — | The connection table (`/ip/firewall/connection`) is replicated into UNM for the Firewall page's **Sessions** tab on every host-state walk; pushed as bounded 25k-row chunks so no single request spikes the API. On-demand reads via the `firewall.sessions.read` action. |
| Inventory | — | Interfaces + addresses, ARP table, DHCP leases, routes (incl. `/ip/dns/static` as `dnsEntries` for the DNS page), firewall rules (filter + NAT), wireless clients. TTL-cached snapshot (default 60 s). |
| Configuration actions | — | Single-device actions from the action catalog over REST. |
| Planning / rollouts | — | Multi-device intents: `network.create`, `network.delete`, `dns.set`, `dns.delete`, `dns.rename` with a `/preflight` resolver for per-device attach-point suggestions. Pure REST writes — no extra credentials needed. |
| Firmware status | — | Live RouterOS version vs the known release catalog (available-without-apply — RouterOS OS updates go through the web UI / package server; there is no safe programmatic update API). |
| SSH console | — | Interactive CLI shell over SSH (port 22). Always effective: when no dedicated `ssh` slot is bound, the primary username/password login is reused (RouterOS shares one account across REST + SSH). Bind a separate user or an ed25519/rsa key via the optional slot. |
| Security checks | — | Service-exposure scan (telnet/ftp/www) + failed-login analysis from `/log/print`, over the REST API at ~15-min cadence. No extra slots. |
| WiFi | **Box has wireless radios** | Detected per device: an interface of type `wfi`/`wireless`, or associated clients in the ROS 7 registration table. Wired-only hardware (most CCRs, CHR) shows this capability as not effective — there is nothing to configure. |

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the `routeros:`
namespace (`createRegistry(..., { permissionPrefix: 'routeros' })` — the SDK validator
enforces the shape at module import, fail-fast). Declarations are derived by
`declareRouterosPermissions()` in `src/actions/registry.ts` (documented helper applied to
the aggregated action arrays before `createRegistry`); `src/permissions.test.ts` pins the
final registry values as shape tests, so derivation and contract cannot drift. The
hand-rolled `/discover` catalog mapper is kept (it reports `deviceCount: 'N'` for every
entry on purpose — `buildPlan()` fans out each action to one step per device) and now
passes `requiredPermission` through from the declared descriptor.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `routeros:<actionId>` (exactly, unique) | 4 |
| Destructive-id writes | `routeros:<actionId>` | 14 |
| Audit-promoted writes (D1) | `routeros:<actionId>` | 5 |
| Every other write | `routeros:write` | 21 |
| Reads | — (none) | 22 |

**Per-action ids (23).** Dangerous (4): `config.restore`, `firmware.update`,
`system.reboot`, `system.halt`. Destructive-id writes (14, `isDestructiveActionId`):
`dns.delete`, `network.delete`, `system.user.delete`, `system.script.delete`,
`system.scheduler.delete`, `vlan.delete`, `route.delete`, `gateway.delete`,
`dhcp.staticMapping.delete`, `dns.host.delete`, `firewall.rule.delete`,
`firewall.alias.delete`, `wireguard.server.delete`, `wireguard.peer.delete`.

**Audit-promoted writes (5)** — promoted from `routeros:write` per the D1 rule of
thumb (irreversible data loss / irrecoverable replacement / forced workload
termination / security-boundary change ⇒ per-action; reversible, additive,
availability-only ⇒ `:write`), one-line rationale each:

- `firewall.rule.add` — installs a new filter/NAT rule: changes the router's packet-filtering security boundary (D1 box 4).
- `firewall.rule.update` — rewrites an existing rule's chain/action/src-dst in place: silent security-boundary change (box 4).
- `firewall.rule.toggle` — enables/disables a rule: flips enforcement on/off with no diff review (box 4).
- `firewall.alias.add` — address-list membership feeds firewall rule matching; adding an address silently changes what existing rules block/allow (box 4).
- `system.user.add` — creates OR UPDATES a local user in place (password, group up to `full`): auth-policy / credential-scope change (box 4).

**Borderline keeps at `routeros:write`** (audited, deliberately NOT promoted):
`services.start` / `services.stop` / `services.restart` / `system.service.restart`
(availability-only management-service toggles, recoverable via the matching start —
not workload termination; same class as ix-truenas's `containers.stop` keeps);
`system.clock.sync` (self-healing NTP sync — ix-truenas keeps the same action);
`dhcp.reconfigure` (idempotent in-place DHCP pool/server updates — reversible via
the same action, replaces no software); `interface.settings.set` (reversible
MTU/comment/disabled config — availability-only); `system.script.add` /
`system.scheduler.add` (additive entries referencing existing scripts — nothing
executes at declaration time; removal is destructive-gated);
`wireguard.peer.add` (additive peer enrollment — revocation is gated by
`wireguard.peer.delete`); `wireguard.server.set` (reversible VPN interface
config — creation/update of a WG server, no running workload is replaced);
`network.create` / `dns.set` / `dns.rename` (reversible, name-addressed config
intents — ix-truenas keeps `network.create`); `vlan.add` / `route.add` /
`gateway.add` / `dhcp.staticMapping.add` / `dns.host.add` / `dns.servers.set`
(additive single-object config writes — removal is destructive-gated);
`system.identity.set` (cosmetic device naming, reversible).

## Credential slots

1. **Primary — username/password** (`usernamePassword` secret type). The RouterOS
   console login used for REST Basic auth. Required for everything above. An empty
   password is legitimate (the default `admin` account has none).
2. **Optional — `ssh` slot.** Accepts a username/password login OR an ssh key pair.
   Unbound = the primary login is reused for the interactive shell. Bind here to use
   a separate user or key.

## Supported firmware lines

REST API available since 7.1beta4; supported release lines:

**7.8 · 7.9 · 7.10 · 7.11 · 7.12 · 7.13 · 7.14** (current)

Point releases are handled by the Updates page comparison; OS upgrades themselves
are performed in RouterOS's web UI or via a package server (no programmatic API).

## Supported hardware

Any device running RouterOS, including:

- CCR rackmounts — CCR1009-7G-1C-2X+D, CCR1016-12S-1G+EMS, CCR2004-1G-12S+2XS+
- hEX / RB desktop units — hEX S (RB750Gr3), hEX (RB750Gr2), RB4011iGS+, RB5009
- CHR virtual routers
- Custom / any other RouterOS device

The model selection in the UNM device form is informational (icon + firmware catalog);
the plugin works identically on all of them. WiFi capability depends on whether the
specific box has radios, not on the model entry.

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
