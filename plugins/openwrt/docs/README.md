# OpenWrt Plugin — Documentation

Plugin for the Unified Network Manager (UNM). Manages [OpenWrt](https://openwrt.org/docs/guide-user)
routers with a dual transport: **LuCI ubus-over-HTTP** as primary, plus an optional SSH slot
that unlocks `uci`-based configuration actions and security checks.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Monitoring | — | System state + per-interface throughput (ubus). |
| Inventory | — | Interfaces, wireless, tunnels, services for the Networks/Hosts pages. |
| Static DNS entries | **SSH slot bound** | The `uci show dhcp` @host/@map sections (`dnsEntries` metric) for the DNS page; omitted in LuCI-only mode (previous rows kept). |
| Configuration actions | — | Catalog actions: firewall zones/rules, DNS hosts + reconfigure (incl. the `dns.set` / `dns.delete` / `dns.rename` fleet intents), DHCP static mappings, WireGuard tunnel create, OpenVPN site-to-site create, back-route creation and more. |
| Planning / rollouts | — | Multi-device intents for fleet configuration (firewall, DNS, DHCP, VPN). |
| Updates | — | Firmware + package update status/apply through opkg. |
| Security checks | **SSH slot bound** | Read-only SSH checks at inventory cadence. |

## Permission declarations (fine-grained RBAC)

Every catalog entry declares its required permission **in the catalog**, in the
`openwrt:` namespace (`createRegistry(..., { permissionPrefix: 'openwrt' })` in
`src/actions/registry.ts` — the SDK validator enforces the shape at module
import, fail-fast). Declarations are derived by `declareOpenwrtPermissions()` /
`openwrtPermission()` in `src/actions/registry.ts` (documented derivation
helpers); the multi-device intents served from `src/plan.ts`
(`wireguard.tunnel.create`, `openvpn.sitesite.create`, `routes.backRoute.create`)
are declared through the same shared helper. `src/permissions.test.ts` pins the
final values as shape tests, so derivation and contract cannot drift.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `openwrt:<actionId>` (exactly, unique) | 3 |
| Destructive-id writes | `openwrt:<actionId>` | 7 |
| Audit-promoted writes (D1) | `openwrt:<actionId>` | 4 |
| Every other write | `openwrt:write` | 32 |
| Reads | — (none) | 15 |

**Per-action ids (14).** Dangerous (3): `snapshot.restore`, `system.reboot`,
`system.halt`. Destructive-id writes (7): `dns.delete`, `dns.host.delete`,
`dhcp.staticMapping.delete`, `firewall.rule.delete`, `network.delete`,
`openvpn.instance.delete`, `wireless.ssid.delete`.

**Audit-promoted writes (4)** — promoted from `openwrt:write` per the D1 rule of
thumb (irreversible data loss / irrecoverable replacement / forced workload
termination / security-boundary change ⇒ per-action; reversible, additive,
availability-only ⇒ `:write`), one-line rationale each:

- `firewall.rule.add` — adds an fw4 rule to the live firewall: security-boundary change.
- `firewall.rule.update` — rewrites an existing rule's match/action in place: security-boundary change.
- `firewall.rule.toggle` — flips a rule's enabled state, silently opening or closing a path: security-boundary change.
- `firewall.reload` — restarts fw4, applying staged rule/zone/alias changes to the running boundary (firewall apply/flush): security-boundary change.

**Borderline keeps at `openwrt:write`** (audited, deliberately NOT promoted):
`firewall.alias.add` (inert name→IP/host set definitions; the boundary only
changes when a separately promoted rule references them);
`interface.settings.set` (reversible addressing/DNS replacement — management
lockout risk is operational, mitigated by the plan's automatic snapshot
rollback); `openvpn.instance.set`, `wireguard.server.set`, `wireless.ssid.set`
(provision operator-supplied certificates/keys from UNM's secrets store via
`credentialRef`; additive or recoverable re-set — the delete paths
`openvpn.instance.delete` / `wireless.ssid.delete` are per-action gated);
`wireguard.peer.add` (additive access grant); `services.start` / `services.stop`
/ `services.restart` / `system.service.restart` (availability-only, recoverable
via start — same class as docker's `containers.stop`/`containers.restart`
keeps); `security.rebaseline` (rewrites UNM-side integrity-monitoring
baselines, not device security policy); `snapshot.create` (additive backup; the
>10 retention prune deletes only UNM's own rotated snapshots); `dns.set` /
`dns.rename` (reversible record management; `dns.delete` is per-action gated);
and the three multi-device intents `wireguard.tunnel.create` /
`openvpn.sitesite.create` / `routes.backRoute.create` (additive fleet
provisioning → shared `openwrt:write`).

## Credential slots

1. **Primary** — `usernamePassword` secret for the LuCI ubus endpoint (HTTPS).
2. **Optional — `ssh` slot.** Username/password or key pair; required for uci-based write actions and security checks.

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
