# MikroTik SwOS Plugin — Documentation

Plugin for the Unified Network Manager (UNM). Manages [MikroTik](https://help.mikrotik.com/)
**SwOS / SwOS Lite switches** (CRS, CSS) via their `.b-file` HTTP API: system and port
monitoring plus configuration actions for ports, PoE, LAGs and VLANs.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Monitoring | — | System state + per-port link/throughput via the `.b-file` API. |
| Inventory | — | Ports and VLANs for the Networks/Hosts pages. |
| Configuration actions | — | 16 catalog actions: system info/identity/management/reboot, port config, PoE config, LAG config, VLAN port membership + table sets, SNMP config, firmware update, backup download / config restore, network create/delete + L2-topology read intents. |
| Planning / rollouts | — | Multi-device intents for fleet switch configuration. |
| Updates | — | Firmware status + update through the `.b-file` API. |

## Credential slots

1. **Primary** — `usernamePassword` secret: a SwOS user (IP → Users) with at least read permission; write actions need the matching privilege level.

(Note: this describes the *vendor-side* SwOS user privilege level on the switch, not UNM RBAC — see below.)

## Permission declarations (fine-grained RBAC)

Every action declares its required permission via `declareSwosPermissions()` in
`src/actions/registry.ts` (applied to the actions array before `createRegistry`,
which enforces the namespace contract at module import — fail-fast). The
declaration shape follows the SDK's `ActionDescriptor.requiredPermission`
contract (`docs/PLUGIN-DEVELOPMENT.md`):

| Class | Permission | Count |
| --- | --- | --- |
| Dangerous actions | `swos:<actionId>` (exactly, unique) | 5 |
| Destructive-id actions (`network.delete`) | `swos:<actionId>` | 1 |
| Audit-promoted writes (D1) | `swos:<actionId>` | 1 |
| Every other write | `swos:write` | 6 |
| Reads | — (none) | 3 |

Shape is pinned by `src/permissions.test.ts`.

**Audit-promoted writes (D1)** — promoted from `swos:write` because at least one
audit box hits (irreversible data loss / irrecoverable replacement / forced
workload termination / security-boundary change):

- `snmp.config.set` — sets the SNMP community string, the device's SNMP auth
  credential, plus the SNMP enable flag: a security-boundary / credential-scope
  change (D1 box 4).

**Borderline keeps at `swos:write`** (audited, deliberately NOT promoted):

- `poe.config.set` — PoE `off` cuts power to a connected device (availability
  impact) but is fully reversible (`on`/`auto` restores power); no data loss, no
  security-boundary change.
- `vlan.port.set` — per-port VLAN mode/filter/default-VLAN can isolate a port
  (availability) but is reversible and does not replace the VLAN table; the
  destructive whole-table path is already `vlans.table.set` (dangerous).
- `port.config.set` — disabling a port cuts its link (availability-only),
  reversible by re-enabling; rename/autonegotiation are cosmetic/link-level.
- `lag.config.set` — LAG mode/group changes can disturb aggregation
  (availability) but are reversible; no data or credential impact.
- `system.identity.set` — cosmetic device rename; fully reversible.
- `network.create` — additive, idempotent VLAN-row upsert; removable via
  `network.delete`, which carries its own per-action permission.

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
