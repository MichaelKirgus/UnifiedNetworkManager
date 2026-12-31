# LANCOM SX Plugin — Documentation

Plugin for the Unified Network Manager (UNM). Manages [LANCOM](https://www.lancom-systems.com/en/)
**SX-Series switches** via SNMP: system/PSU/fan/temperature health, per-port state and
throughput, PoE consumption, plus port/VLAN/LACP/PoE configuration actions.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Monitoring | — | System health (PSUs, fans, temperature), per-port link/throughput, PoE power draw. |
| Inventory | — | Ports and routes for the Networks/Hosts pages. |
| Configuration actions | — | 8 catalog actions: port speed/duplex mode, PoE mode/priority, LACP membership, VLAN PVID/mode sets and system timezone (plus a ports-state read). |
| Planning / rollouts | — | Multi-device intents for fleet switch configuration. |

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the `lancom-sx:`
namespace (`createRegistry(..., { permissionPrefix: 'lancom-sx' })` — the SDK validator
enforces the shape at module import, fail-fast). Declarations are derived by
`declareLancomSxPermissions()` in `src/actions/registry.ts` (documented helper applied to
the actions array before `createRegistry`); `src/permissions.test.ts` pins the final registry
values as shape tests, so derivation and contract cannot drift.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `lancom-sx:<actionId>` (exactly, unique) | 4 |
| Destructive-id writes (`isDestructiveActionId`) | `lancom-sx:<actionId>` | 0 |
| Audit-promoted writes (D1) | `lancom-sx:<actionId>` | 0 |
| Every other write | `lancom-sx:write` | 3 |
| Reads | — (none) | 1 |

**Per-action ids (4).** Dangerous (4): `lacp.port.set`, `port.speedMode.set`,
`vlan.mode.set`, `vlan.pvid.set`. No action id matches `DESTRUCTIVE_ID_PATTERN`
(all ids are `*.set` / `*.read`), so the per-action tier is carried entirely by
the dangerous riskLevel.

**Audit-promoted writes (0)** — the D1 audit promoted nothing: every write in this
catalog is a reversible, read-verified SNMP-SET config change (each action re-reads
the OID after the SET and reports `applied`/`verified`; none destroys data, replaces
firmware/software, reboots the device, or touches auth/firewall/cert scope).

**Borderline keeps at `lancom-sx:write`** (audited, deliberately NOT promoted):
- `poe.mode.set` — mode 0 disables PoE on one port: availability-only and fully
  recoverable (re-set the mode); same class as docker's `containers.stop` keep.
  Note: `port.speedMode.set` (which can shut a port down) already carries
  `riskLevel: 'dangerous'` — the PoE-write/dangerous asymmetry is the source
  riskLevel's call, recorded here, not changed by the migration.
- `poe.priority.set` — reversible power-budget priority tuning.
- `system.timezone.set` — reversible config; matches ix-truenas's
  `system.timezone.set` keep ("reversible config").

## Credential slots

1. **Primary** — `snmp` secret (community or v3 user). Write actions use SNMP SET where the MIB supports it; otherwise they are reported as not effective for that device.

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
