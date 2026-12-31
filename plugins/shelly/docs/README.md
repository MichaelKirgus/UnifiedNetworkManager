# Shelly Plugin (UNM)

UnifiedNetworkManager plugin for [Shelly](https://www.shelly.com/) smart devices — plugs, relays, switches and sensors across **all generations**:

- **Gen1** (ESP8266, fw 3.x–4.x): legacy REST API (`/shelly`, `/status`, `/settings/sta`, `/ota`, `POST /reboot`).
- **Gen2+** (Plus / Pro / Wave / Gen3 / Gen4, fw 1.x and 2.x+): JSON-RPC 2.0 over `POST /rpc` with batched requests — one round-trip per poll. Both namespace families are supported: classic (`Shelly.*`, `WiFi.*`, `Firmware.*`) on fw 1.x and modern (`Sys.*`, `Wifi.*`) on fw 2.x+.

The generation and namespace family are **detected at runtime per device** (auth-free probe first, then JSON-RPC namespace probing) and cached — no per-device configuration is needed.

## Capabilities

| Capability | Details |
|---|---|
| Monitoring | One batched request per device per poll: firmware version, uptime, RAM/flash, relays, power meters, WLAN (RSSI / SSID / channel / BSSID / station IP) |
| Updates | Firmware update rows on the Updates page; `shelly.firmware.update` action with `stable`/`beta` stage (Gen2+) — Gen1 has a single stable channel |
| Actions | `shelly.firmware.update`, `shelly.reboot`, `shelly.setRelay`, `shelly.config.backup`, `shelly.config.restore` |
| Config backup / restore | `shelly.config.backup` (read-level): full device config (Gen1 `GET /settings`; Gen2+ `Shelly.GetConfig`) stored in the central file repository as `<device>__config-backup-<UTC-ts>.json`, category `config-backup`. `shelly.config.restore` (dangerous): restores a stored backup — Gen1 `POST /settings`; Gen2+ per-component `<Component>.SetConfig` (classic `WiFi.SetConfig`, modern `Wifi.SetConfig`) with read-only keys (`cfg_rev`) stripped; per-component failures reported, never silently swallowed. The `daily-config-backup` automation template (03:00) covers whole-fleet nightly backups. |
| Plans | Fan-out plans for firmware updates prepend a `shelly.config.backup` rollback step, then a 120 s settle wait + inventory refresh (the device reboots mid-update and is unreachable for ~1–2 min) |

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the `shelly:`
namespace (`createRegistry(..., { permissionPrefix: 'shelly' })` — the SDK validator
enforces the shape at module import, fail-fast). Declarations are derived by
`declareShellyPermissions()` in `src/actions.ts` (documented helper applied to the
actions array before `createRegistry`); `src/permissions.test.ts` pins the final registry
values as shape tests, so derivation and contract cannot drift.

**Id-shape note.** The Shelly action ids already carry the `shelly.` prefix, so a
per-action permission takes the double-prefix shape `shelly:shelly.<id>` (namespace
`shelly:` + action id `shelly.<id>`). The ids are deliberately **not** renamed —
persisted plans and grants reference them (same shape as nginxproxymanager's
`npm:npm.proxyhost.delete`).

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `shelly:<actionId>` (exactly, unique) | 2 |
| Audit-promoted writes (D1) | `shelly:<actionId>` | 1 |
| Every other write | `shelly:write` | 1 |
| Reads | — (none) | 1 |

**Per-action ids (3).** Dangerous (2): `shelly.firmware.update`, `shelly.config.restore`.
Destructive-id writes (`isDestructiveActionId`): **0** — no Shelly action id contains
delete/destroy/kill/wipe/purge/remove/reset/unmount/unassign/decommission/terminate/detach;
`src/permissions.test.ts` pins that zero count so a future destructive-id action cannot
slip in behind the shared domain id.

**Audit-promoted writes (1)** — promoted from `shelly:write` per the D1 rule of
thumb (irreversible data loss / irrecoverable replacement / forced workload
termination / security-boundary change ⇒ per-action; reversible, additive,
availability-only ⇒ `:write`), one-line rationale each:

- `shelly.reboot` — forces a full device restart: the Shelly is unreachable for ~30–60 s and every relay/automation drops mid-flight (forced workload termination; same class as ix-truenas's `system.reboot`).

**Borderline keeps at `shelly:write`** (audited, deliberately NOT promoted):
`shelly.setRelay` — an idempotent, reversible relay set with verification read-back;
availability-only, no data or config is touched and the device keeps running (matches
docker's `containers.start`/`containers.stop`/`containers.restart` keeps).

**Reads (1):** `shelly.config.backup` declares nothing — it is read-level on the device
(`GET /settings` / `Shelly.GetConfig`) and only stores the result in UNM's file repo.
Note the asymmetry this creates with `shelly.config.restore`, which is dangerous and
per-action: taking a backup is free, applying one is not.

## Options

| Key | Default | Description |
|---|---|---|
| `transport` | `http` | Endpoint scheme: `http`, `https`, or `auto` (HTTPS preferred). Shelly devices serve plain HTTP by default. |
| `httpPort` / `httpsPort` | `80` / `443` | Management ports when the address carries no explicit port. |
| `timeoutMs` | `5000` (max 9000) | Per-request timeout; capped below the poll budget. |

## Credentials (optional)

Many Shelly devices ship with local login disabled — monitoring works without credentials. When your device has a local login enabled, bind a **username/password** secret to the `login` credential slot on the assignment: Gen1 sends HTTP Basic auth, Gen2+ performs the `shellyun-auth` cookie handshake and reuses the session per device.

## Metrics

| Metric | Kind | Notes |
|---|---|---|
| `system.swVersion` | text | Running firmware version — emitted every poll (canonical) |
| `hostname` | text | Device name |
| `shelly.model` / `shelly.mac` | text | e.g. `SHPLG-1`, `SWN-1PM` |
| `shelly.uptimeSeconds` | gauge | |
| `shelly.ramFreeBytes` / `shelly.ramTotalBytes` | gauge | Gen1 always; Gen2+ when reported |
| `shelly.fsFreeBytes` | gauge | Warning at ≥90 % flash used (Gen1) |
| `shelly.wifiRssiDbm` | gauge | Warning at ≤ −85 dBm |
| `shelly.wifiSsid` / `shelly.wifiChannel` / `shelly.wifiBssid` / `shelly.wifiStaIp` | text | First-class WLAN metrics (Gen2+ channel/BSSID when reported) |
| `shelly.relay{i}On` | gauge | 1/0 per relay component |
| `shelly.powerW` / `shelly.energyWh` | gauge | First power meter, when present |
| `shelly.fwUpdateAvailable` | gauge | 1 when a firmware update is pending |

Health: `ok` normally; `warning` on weak WLAN RSSI, low RAM (Gen1 device threshold), ≥90 % flash used or overtemperature; `critical` when the device is unreachable or rejects authentication.

## Development

```sh
npm install && npm run build   # tsc
npm test                       # jest (detect / monitoring gen1+gen2 / updates / actions / plan / configBackup)
npm run smoke-test             # boots the plugin + mock Shelly (Gen1 & Gen2+) and exercises the routes
```

## API notes

- **Gen detection**: `GET /shelly` (auth-free) ⇒ Gen1; otherwise `Shelly.GetDeviceInfo` ⇒ Gen2 classic; otherwise `Sys.GetDeviceInfo` ⇒ Gen2 modern. Remembered per device in a TTL cache.
- **Config backup/restore**: Gen1 `GET /settings` → upload to the file repo (category `config-backup`); restore is `POST /settings` with the whole document — never base64-encode it into the step result. Gen2+ `Shelly.GetConfig` (one batched call) → per-component `<Component>.SetConfig` on restore, with namespace-aware casing (`WiFi` vs `Wifi`) and `cfg_rev` stripped recursively. Transport-level failures for Gen1 are reported as unverified writes, not success.
- **Gen2+ polling** is a single JSON-RPC batch: `[GetDeviceInfo, GetStatus, WiFi/Wifi.GetStatus, Firmware.GetStatus]` in one `POST /rpc`.
- **Updates emission contract**: a present-but-empty `updates: []` is authoritative (device checked, nothing pending); on transport failure the key is omitted so previously stored rows survive an outage.
- Exact response shapes follow the official Shelly API documentation examples; confirm on real hardware per generation before relying on them in production.
