# Generic SSH Plugin — Documentation

Plugin for the Unified Network Manager (UNM). A generic **Linux monitoring & management**
plugin that works over plain SSH on any POSIX box — from busybox routers to full servers.
Data sources are plain reads of `/proc`, `/sys` and standard tools (`iproute2`, `df`,
`lsblk`), so every section degrades gracefully when a tool is missing.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Monitoring | — | CPU/memory/load/disk gauges, per-interface throughput from `/proc/net/dev`, 30 s cadence. |
| Inventory | — | Interfaces, ARP/NDP tables, routes, filesystems, disks (lsblk), services. |
| Configuration actions | — | Routes, services, packages, timezone/clock and more from the action catalog. |
| Planning / rollouts | — | Multi-device intents for fleet configuration. |
| Updates | — | Package update status + apply via apt/dnf/pacman (detected per device). |
| Security checks | — | Read-only SSH checks: failed logins, file-integrity baselines, account/rate-limit findings. |
| Interactive SSH console | — | Shell button on the device page (PTY over the same credential). |
| SFTP file manager | — | Files tab: browse/upload/download/delete on the remote filesystem. |
| Diagnostics | — | Run ping / port-check / traceroute / DNS check / route lookup / packet capture (tcpdump — mandatory BPF filter, hard caps, device temp file cleaned up on every exit path) from the host (v0.6.0). The device is the vantage point; results are typed and degrade gracefully when a tool is missing. |

## Permission declarations (fine-grained RBAC)

Every action declares the permission it requires in its `/discover` catalog entry
(`requiredPermission`, namespace `ssh:`). Declarations are derived by
`declareSshPermissions()` in `src/actions/registry.ts`, applied to the actions array
before `createRegistry(..., { permissionPrefix: 'ssh' })`, so the SDK validator
(`validatePermissionDeclarations`) runs at module import and fails plugin startup on any
violation. `src/permissions.test.ts` pins the final registry values (shape tests), so the
derivation and the contract cannot drift.

Rules (docs/PLUGIN-DEVELOPMENT.md § Permission declarations):

- `riskLevel: 'read'` → no `requiredPermission`.
- Non-destructive write → shared `ssh:write`.
- `riskLevel: 'dangerous'` OR a destructive id (`delete|destroy|kill|wipe|purge|remove|reset|unmount|unassign|decommission|terminate|detach`) → exactly `ssh:<actionId>`.
- D1 audit: writes that irrecoverably replace running software/config or change a security boundary are promoted from `ssh:write` to `ssh:<actionId>`.

| Class | Permission | Count |
| --- | --- | --- |
| Dangerous | `ssh:<actionId>` | 6 |
| Destructive-id (non-dangerous) | `ssh:<actionId>` | 3 |
| Audit-promoted writes | `ssh:<actionId>` | 8 |
| Other writes | `ssh:write` | 18 |
| Reads | — (none) | 10 |

Per-action ids: `ssh:snapshot.restore`, `ssh:packages.update`, `ssh:packages.dist-upgrade`,
`ssh:containers.delete`, `ssh:images.delete`, `ssh:images.prune` (dangerous);
`ssh:route.delete`, `ssh:firewall.rule.delete`, `ssh:network.delete` (destructive-id);
`ssh:firewall.rule.add`, `ssh:firewall.rule.update`, `ssh:security.rebaseline`,
`ssh:wireguard.server.set`, `ssh:wireguard.peer.add`, `ssh:containers.deploy-compose`,
`ssh:containers.update`, `ssh:images.update` (audit-promoted).

**Audit promotions** — one-line rationale each:

- `firewall.rule.add` / `firewall.rule.update` — change kernel firewall filtering decisions (D1 box 4: firewall rules).
- `security.rebaseline` — rewrites file-integrity baselines and clears open findings; a tampered file could be re-baselined to erase the evidence (box 4: audit-suppression / security-boundary change).
- `wireguard.server.set` — rewrites the WireGuard server identity (`[Interface]`) and materializes the private-key file on the host (box 4: credential scope).
- `wireguard.peer.add` — grants a new AllowedIPs-scoped access principal into the tunneled network (box 4: auth policy).
- `containers.deploy-compose` — `up -d` over an existing project recreates running containers with new config/images; the exists-guard is best-effort (box 2: irrecoverable replacement). Mirrors the docker plugin's promotion of the same id.
- `containers.update` — overwrites a saved compose project's YAML and re-applies it (box 2: irrecoverable replacement of running config). Mirrors ix-truenas.
- `images.update` — re-pulls image refs and restarts every running container using them (box 2: irrecoverable software replacement). Mirrors docker + ix-truenas.

**Borderline keeps** — stay at `ssh:write`, rationale recorded:

- `firewall.log.enable` / `firewall.log.disable` — behavior-preserving nft log twins on existing DROP/REJECT rules; traffic handling never changes (observability only, not a filtering decision).
- `services.start` / `services.stop` / `services.restart` / `system.service.restart` — single named-unit lifecycle; the sshd blocklist prevents killing the management session; availability-only and recoverable (ix-truenas keeps `services.stop`).
- `wireguard.service.reconfigure` — restarts the WireGuard unit; availability-only; the security-relevant identity/peer changes are promoted above.
- `system.clock.sync` / `system.timezone.set` — self-healing NTP / reversible config; ix-truenas explicitly keeps both.
- `route.add` — additive `ip route replace`; reversible via `route.delete`; never flushes existing routes; default route requires an explicit gateway.
- `containers.start` / `containers.stop` / `containers.restart` — container lifecycle, availability-only and recoverable; the docker plugin keeps the same ids at `docker:write`.
- `images.pull` — additive download; no running software replaced (the docker plugin keeps `images.pull`).
- `network.create` — additive, idempotent VLAN + L3 provisioning; ix-truenas keeps `network.create`.
- `snapshot.create` — protective backup (tars `/etc`); additive, destroys nothing.
- `packages.hold` / `packages.unhold` — reversible package pinning; software replacement is `packages.update` (already dangerous).

Splitting an action out of `ssh:write` is **fail-closed**: existing holders of `ssh:write`
lose the promoted capability until an operator re-grants the new per-action permission (it
appears in the role picker as soon as the plugin re-registers).

## Credential slots

1. **Primary** — `usernamePassword` or `sshKeyPair` secret (ed25519/rsa key pair supported), plus port override.

## Firewall events

The plugin can tail the kernel's netfilter log lines from journald and forward them to UNM's
Firewall Events page (`firewallEventsEnabled`, default on). To make drops appear, enable
kernel drop logging with the `firewall.log.enable` action (nftables) — a **write-risk**
action that only runs through the plan workflow (2FA + audit trail); `firewall.log.disable`
reverts it. Monitoring itself is strictly read-only and never injects rules.

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
