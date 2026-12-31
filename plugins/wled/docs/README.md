# WLED Plugin — Documentation

Plugin for the Unified Network Manager (UNM). Monitors **WLED** light controllers
(ESP8266/ESP32) over their plain-HTTP JSON API and — the headline feature —
performs **firmware updates through UNM**, mirroring exactly what WLED's own web
UI does.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Monitoring | — | Free heap, LED fps/count/power, uptime, WiFi RSSI/channel, version per poll. |
| Updates | web-fetch plugin online | GitHub release feed of the device's own `info.repo` (default `wled/WLED`) → Updates page row with one-click apply. |
| Configuration | — | Plan actions: firmware update/revert, rename, on/brightness state. |
| Quick actions | — | One-click open of the WLED web UI from the Devices page. |

## Credentials

Monitoring is **credential-free**. When a controller has a settings PIN
(WLED UI → Settings → Security), bind an `apiKey` secret to the optional **pin**
slot — its key field carries the PIN. It is used for rename and for firmware
uploads on PIN-protected controllers; monitoring works without it.

## Firmware update flow

1. The Updates page row is built from GitHub's `releases/latest` of the device's
   own repository (6 h cache per repo) — downloaded through UNM's **web-fetch
   broker**, never by this plugin or the API directly.
2. Applying runs `wled.firmware.update`: the .bin is fetched via the same broker,
   uploaded to the device's `/update` endpoint as a multipart form (field
   `update`, optional PIN), and the action polls `/json/info` after the reboot
   until the device reports the target version.

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the `wled:`
namespace (`createRegistry(..., { permissionPrefix: 'wled' })` — the SDK validator
enforces the shape at module import, fail-fast). Declarations are derived by
`declareWledPermissions()` in `src/actions.ts` (documented helper applied to the
actions array before `createRegistry`); `src/permissions.test.ts` pins the final
registry values as shape tests, so derivation and contract cannot drift.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `wled:<actionId>` (exactly, unique) | 1 |
| Audit-promoted writes (D1) | `wled:<actionId>` | 1 |
| Every other write | `wled:write` | 2 |
| Reads | — (none) | 1 |

**Per-action ids (2).** Dangerous (1): `wled.firmware.update` — flashes new
firmware and reboots the device (SDK invariant: dangerous ⇒ own permission).

**Audit-promoted writes (1)** — promoted from `wled:write` per the D1 rule of
thumb (irreversible data loss / irrecoverable replacement / forced workload
termination / security-boundary change ⇒ per-action; reversible, additive,
availability-only ⇒ `:write`), one-line rationale each:

- `wled.firmware.revert` — restores the previous firmware (ESP32 rollback) and reboots the device: irrecoverable software replacement + forced termination, same class as `wled.firmware.update`.

**Borderline keeps at `wled:write`** (audited, deliberately NOT promoted):
`wled.rename` (name/hostname change — reversible, replaces no running software,
no reboot); `wled.state.set` (light on/off + brightness — reversible,
availability-only lighting state, exactly the reversible-write class the D1
rule keeps at `:write`).

No WLED action id matches `DESTRUCTIVE_ID_PATTERN` (no delete/reset/... verbs);
the destructive-id floor of the D1 invariant holds vacuously and is pinned by
`src/permissions.test.ts`.

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
