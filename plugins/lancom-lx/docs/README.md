# LANCOM LX Plugin — Documentation

Plugin for the Unified Network Manager (UNM). Manages [LANCOM](https://www.lancom-systems.com/en/)
**LX-Series access points** via the LCOS-LX-MIB over SNMP: radios, SSIDs, associated stations
and RF environment monitoring, plus a wide action catalog for radio/VLAN/LACP/PoE tuning.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Monitoring | — | Radio state, per-SSID client counts, channel/utilization, RF environment (interference, noise floor). |
| Inventory | — | Interfaces, ports, WLC assignment for the Networks/Hosts pages. |
| Configuration actions | — | 38 catalog actions: radio channel/power sets, SSID VLAN mapping + WLAN network add, IP interface addressing/gateway/DNS/802.1X, VLAN/LACP/PoE config, WLC address, NTP/SNMP/STP settings, system name/comment/clock sync, config persist/backup/restore. |
| Planning / rollouts | — | Multi-device intents for fleet-wide AP configuration. |
| Updates | — | Firmware status + update through the LCOS-LX update mechanism. |

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the `lancom-lx:`
namespace (`createRegistry(..., { permissionPrefix: 'lancom-lx' })` — the SDK validator
enforces the shape at module import, fail-fast). Declarations are derived by
`declareLancomLxPermissions()` in `src/actions.ts` (documented helper applied to the
actions array before `createRegistry`); `src/permissions.test.ts` pins the final registry
values as shape tests, so derivation and contract cannot drift.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `lancom-lx:<actionId>` (exactly, unique) | 5 |
| Destructive-id writes (`isDestructiveActionId`) | `lancom-lx:<actionId>` | 1 |
| Audit-promoted writes (D1) | `lancom-lx:<actionId>` | 1 |
| Every other write | `lancom-lx:write` | 20 |
| Reads | — (none) | 12 |

**Per-action ids (7).** Dangerous (5): `ip.interface.set`, `ip.parameters.set`,
`ip.supplicant.set`, `config.restore`, `firmware.update`. Destructive-id write (1):
`ntp.server.remove`.

**Audit-promoted writes (1)** — promoted from `lancom-lx:write` per the D1 rule of
thumb (irreversible data loss / irrecoverable replacement / forced workload
termination / security-boundary change ⇒ per-action; reversible, additive,
availability-only ⇒ `:write`), one-line rationale each:

- `snmp.community.add` — adds an SNMPv1/v2c community row (table 13.2.9.27): mints a new
  management-plane **credential**; the action surface has no community-remove counterpart,
  so the grant is effectively one-way (security-boundary change).

**Borderline keeps at `lancom-lx:write`** (audited, deliberately NOT promoted):
`config.persist` (flushes the *current* running config to flash — it persists changes the
operator already made under `:write`, replaces no software, and the protective
`config.backup.download` rollback point is a read); `snmp.settings.set` (reversible scalar
toggles — operating state, trap sending, port, admitted-protocol bitmask; no credential is
created or destroyed, unlike `snmp.community.add`); `wlc.address.set` (reversible config —
repoints the CAPWAP controller address; the AP can be pointed back or set standalone via
the same action); `radio.channel.set` / `radio.power.set` / `ssid.vlan.set` /
`wlan.network.add` (reversible or additive RF/WLAN config); `system.clock.sync`
(self-healing NTP — same class as ix-truenas's keep); `stp.*` / `lacp.*` /
`vlan.untagged.set` / `l2m.port.set` / `poe.passthrough.set` / `system.name.set` /
`system.comment.set` / `ntp.server.add` / `ntp.server.set-active` / `ntp.operating.set`
(reversible single-scalar/single-row config, each verified by re-read).

## Credential slots

1. **Primary** — `snmp` secret (community or v3 user). Write actions use SNMP SET where the MIB supports it; otherwise they are reported as not effective for that device.

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
