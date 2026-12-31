# LANCOM LCOS Plugin — Documentation

Plugin for the Unified Network Manager (UNM). Manages [LANCOM](https://www.lancom-systems.com/en/)
**LCOS routers** via SNMP as the primary transport, with an optional SSH slot that unlocks
configuration actions and security checks.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Monitoring | — | System state, LAN/WAN throughput, VPN tunnels, firewall counters, temperature sensors. |
| Inventory | — | Networks (LAN/VLAN), tunnels, routes for the Networks/Hosts pages; static DNS entries (`dnsEntries`) from `Setup/DNS/DNS-List` via SNMP walk (`.1.3.6.1.4.1.2356.11.2.17.5`, column-first length-prefixed index — Host-name / IP-Address / IPV6-Address / Rtg-tag). |
| Configuration actions | — | 26 catalog actions: system name/timezone/clock sync + LAN interface state, config backup/restore, WLAN radio channel/power sets, NTP/DNS server sets (incl. DNS entry set/delete/rename), network create/delete + VLAN/IPv6/L2-topology reads, firewall / static-routing / DHCP reads. |
| Planning / rollouts | — | Multi-device intents for fleet configuration (`network.create`, `network.delete`, `dns.set`, `dns.delete`, `dns.rename`). DNS writes go through the CLI over SSH (v4: `add "NAME" 0 <ip>`; v6: `add "NAME" 0 0.0.0.0 <ipv6>`; dual A+AAAA in ONE row: `add "NAME" 0 <ip> <ipv6>` — a second `add` for an existing name REPLACES the whole row, so the intents are merge-aware and always write both families in one command; delete/rename: `del Setup/DNS/DNS-List/<name>` + re-add); reads stay on SNMP. |
| Updates | — | Firmware status + update through the LCOS update mechanism. |
| Security checks | **SSH slot bound** | Read-only SSH checks at inventory cadence. |

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the
`lancom-lcos:` namespace (`createRegistry(..., { permissionPrefix: 'lancom-lcos' })` —
the SDK validator enforces the shape at module import, fail-fast). Declarations are
derived by `declareLancomLcosPermissions()` in `src/actions/registry.ts` (documented
helper applied to the actions array before `createRegistry`); `src/permissions.test.ts`
pins the final registry values as shape tests, so derivation and contract cannot drift.

| Class | Permission | Count |
| --- | --- | --- |
| Dangerous actions | `lancom-lcos:<actionId>` (exactly, unique) | 2 |
| Destructive-id writes | `lancom-lcos:<actionId>` | 2 |
| Audit-promoted writes (D1) | `lancom-lcos:<actionId>` | 0 |
| Every other write | `lancom-lcos:write` | 13 |
| Reads | — (none) | 12 |

**Per-action ids (4).** Dangerous (2): `config.restore` (replaces the entire running
LCF config), `network.delete`. Destructive-id (2): `dns.delete`,
`dhcp.staticMapping.delete`.

**Audit-promoted writes (0)** — the D1 rule of thumb (irreversible data loss /
irrecoverable replacement / forced workload termination / security-boundary change ⇒
per-action; reversible, additive, availability-only ⇒ `:write`) found no additional
promotion: every genuinely destructive operation already carries `riskLevel: 'dangerous'`
or a destructive id, and this plugin exposes no firmware/OS update, reboot/shutdown or
firewall-rule WRITE action (`firewall.rules.read` is read-only, so the
security-boundary box has nothing to promote here).

**Borderline keeps at `lancom-lcos:write`** (audited, deliberately NOT promoted), one
rationale each:

- `dns.rename` — renames a DNS row via del + re-add, but carries the whole row (both
  address families) over and verifies by CLI re-read; the normal path is fully
  reversible (rename back), and the del→add failure window is recoverable because the
  caller holds the addresses — not intended destruction, and the id sits below the
  destructive floor.
- `dns.servers.set` — swaps the router's primary/backup resolver; reversible config
  (set back to the previous value), outside the enumerated security-boundary scope
  (auth policy / firewall rules / update channel / cert-credential scope).
- `ntp.servers.set` — additive upsert only (the MIB table has no RowStatus column, so
  this action cannot remove rows); same "self-healing NTP" keep class as ix-truenas's
  `system.clock.sync`.
- `lan.ifc.state.set` — single-port enable/disable is availability-only and reversible
  by re-enabling; same class as docker's `containers.stop`/`restart` keeps, and not a
  device reboot/shutdown.
- `dns.set` — additive/upsert intent for static DNS entries; an accidental same-name
  overwrite is reversible by re-adding the old value (matches ix-truenas's
  update-class keeps).
- `system.clock.sync` — re-triggers native NTP and/or sets the timezone only (the MIB
  exposes no wall-clock write); ix-truenas keeps the identically-named action as
  "self-healing NTP".

## Credential slots

1. **Primary** — `snmp` secret (community or v3 user) for monitoring/inventory.
2. **Optional — `ssh` slot.** Username/password or key pair; required for configuration actions and security checks.

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
