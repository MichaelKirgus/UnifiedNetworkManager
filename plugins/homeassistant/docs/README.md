# Home Assistant Plugin — Documentation

UNM plugin for [Home Assistant](https://www.home-assistant.io/): monitors HA
entities, surfaces available HA updates in UNM's Updates page, and offers quick
actions (open web UI, turn on/off/toggle) for bound entities.

The plugin talks to Home Assistant over its **REST API** (no WebSocket), polling
on UNM's monitoring cadence. HA entities are user-created — there is no hardware
model list; you bind the entities you care about to a UNM device.

## Requirements

- A Home Assistant instance reachable from the UNM API/plugin (REST API enabled —
  it is by default).
- A **long-lived access token** from an HA user with **admin** rights (HA's
  update/install services are admin-only — see Credentials below).

## Credentials — the HA long-lived access token

1. In Home Assistant, click your **user profile** (bottom-left) → **Security**
   tab.
2. Scroll to **Long-lived access tokens** → **Create token**, give it a name
   (e.g. `unm`), and copy the token (shown only once).
3. The token's user must be an **admin**: `ha.update.install` calls HA's
   `update.install` service, which HA restricts to admins.
4. In UNM, bind the token to the device as the `apiKey` secret
   (`requiredSecretType: apiKeyNoSecret`). The API decrypts it and injects it as
   a Bearer token into every HA call the plugin makes.

> The token is stored encrypted at rest and is only sent as the `Authorization`
> header to your own HA instance.

## Configuration options

| Option | Default | Description |
| --- | --- | --- |
| `haUrl` | `''` | Full HA base URL. Empty → derived from the device's management address. |
| `transport` | `http` | Scheme used when deriving (`http` or `https`). |
| `webUiPort` | `8123` | Port used when deriving. |
| `basePath` | `''` | Reverse-proxy subpath, e.g. `/homeassistant`. |
| `snapshotTtlMs` | `10000` | State-snapshot cache TTL, clamped 1000–60000 ms. |

With `haUrl` empty, a device whose management address is `http://ha.local:8123`
resolves to `http://ha.local:8123` — point `managementAddress` at your HA host and
leave the rest at defaults.

## Device onboarding

1. **Create the UNM device** with `managementAddress` = your HA host
   (e.g. `http://ha.local:8123`).
2. **Bind the token** (Credentials above) so the plugin can authenticate.
3. **Discover entities** — run the `ha.entity.list` action (read-only). It returns
   the HA entities visible to the token with their `entity_id`, state, and whether
   each is an `update.*` entity.
4. **Bind an entity** — run `ha.entity.bind` with the `entity_id` and a role:
   - **control** — a switchable entity (light, switch) used by the on/off/toggle
     quick actions and the `ha.entity.*` actions.
   - **update** — an `update.*` entity; its pending update is surfaced on UNM's
     Updates page (see Updates below).

A device carries one control entity and one update entity; binding one preserves
the other slot.

## Capabilities

| Capability | What it gives you |
| --- | --- |
| `monitoring` | Entity states + firmware versions on the device's monitoring table. |
| `updates` | HA `update.*` entities appear as UNM update rows (Updates page). |
| `configuration` | The action catalog below (bind/list, on/off/toggle, service, update install/skip). |
| `planning` | Rollout/plan execution — batch update installs with a settle-wait + inventory refresh. |
| `quickActions` | One-click actions on the device page (open HA web UI, on/off/toggle). |

## Actions & risk levels

The catalog is dispatched via `POST /config`. Risk levels follow UNM's convention:
**read** = no state change; **write** = changes entity state or plugin bookkeeping
(reversible / low blast radius); **dangerous** = can flash or reboot hardware
(gated behind 2FA and the plan settle-wait).

| Action | Risk | Description |
| --- | --- | --- |
| `ha.entity.list` | read | List HA entities visible to the token. |
| `ha.entity.bind` | write | Bind an entity to the device (control or update role). |
| `ha.entity.turnOn` | write | Turn on the bound control entity. |
| `ha.entity.turnOff` | write | Turn off the bound control entity. |
| `ha.entity.toggle` | write | Toggle the bound control entity. |
| `ha.entity.service` | write | Call an arbitrary HA service on the bound entity. |
| `ha.update.install` | **dangerous** | Install a pending HA update (flashes firmware; may reboot). |
| `ha.update.skip` | write | Skip a pending update (hide it from the Updates page). |
| `ha.update.clearSkipped` | write | Clear skipped updates (un-hide them). |

**Why `ha.update.install` is `dangerous`:** it invokes HA's `update.install`
service, which writes new firmware to the target hardware and typically reboots
it. A failed flash can brick a device, so it is the only `dangerous` action and is
meant to run through the plan workflow (2FA + settle-wait), not ad-hoc.

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the
`homeassistant:` namespace (`createRegistry(..., { permissionPrefix: 'homeassistant' })`
— the SDK validator enforces the shape at module import, fail-fast).
Declarations are derived by `declareHomeassistantPermissions()` in `src/actions.ts`
(documented helper applied to the actions array before `createRegistry`);
`src/permissions.test.ts` pins the final registry values as shape tests, so
derivation and contract cannot drift.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `homeassistant:<actionId>` (exactly, unique) | 1 |
| Destructive-id writes (`isDestructiveActionId`) | — (none: no catalog id matches the pattern) | 0 |
| Audit-promoted writes (D1) | `homeassistant:<actionId>` | 1 |
| Every other write | `homeassistant:write` | 6 |
| Reads | — (none) | 1 |

**Per-action ids (2).** Dangerous (1): `ha.update.install` — writes new
firmware to the target hardware and typically reboots it; a failed flash can
brick the device (irrecoverable replacement + forced reboot).

**Audit-promoted writes (1)** — promoted from `homeassistant:write` per the D1
rule of thumb (irreversible data loss / irrecoverable replacement / forced
workload termination / security-boundary change ⇒ per-action; reversible,
additive, availability-only ⇒ `:write`), one-line rationale each:

- `ha.entity.service` — unrestricted service escape hatch: the `<domain>.<service>`
  input accepts ANY HA service (e.g. `update.install`, `homeassistant.restart`,
  `shell_command.*`), so it can flash firmware or restart the HA host and must not
  hide behind the shared `:write` id — granting `:write` would silently grant the
  dangerous operation too.

**Borderline keeps at `homeassistant:write`** (audited, deliberately NOT promoted):
`ha.entity.turnOn` / `ha.entity.turnOff` / `ha.entity.toggle` (availability-only
service calls on the bound control entity, restricted to the light/switch/fan/
input_boolean/script/scene domains — recoverable by the inverse call; same class
as docker's `containers.start`/`stop` keeps); `ha.entity.bind` (plugin
bookkeeping in the UNM state store, reversible — rebinds preserve the other
slot); `ha.update.skip` / `ha.update.clearSkipped` (reversible per-entity
update suppression metadata — `clearSkipped` un-hides; the dangerous half of
the update lifecycle is the separately-permissioned `ha.update.install`).

## Updates

When a bound `update.*` entity has a pending update, the plugin emits it in
`metrics['updates']` as a UNM `UpdateRow`:

- **name / kind** — the entity's friendly name; `kind: 'firmware'`.
- **currentVersion / latestVersion** — from the entity's `installed_version` /
  `latest_version` attributes.
- **applyActionId** — `ha.update.install`, so the Updates page's install button
  drives the right action.
- **releaseNotesUrl / rebootRequired** — surfaced when HA provides them.

Installing runs through the plan workflow: `ha.update.install` → a **settle-wait**
(`unm.wait`, best-effort, ~120 s) so a rebooting/updating device can settle →
`unm.inventory.refresh` (depends on the install step) to re-read state. After a
successful install the entity's version advances and the row disappears (an
authoritative empty `updates` list).

## Quick actions

- **Open HA web UI** (`ha-webui`) — resolves the HA base URL from the device's
  management address (honoring `haUrl`/`transport`/`webUiPort`/`basePath`).
- **On / Off / Toggle** — operate the bound control entity.

## Health & metrics

`POST /monitoring` **always answers HTTP 200** — the verdict is carried in the
health field, never a 5xx:

- `ok` — HA reachable, token valid.
- `unknown` — no entity bound yet (bind one first).
- `critical` — HA unreachable or the token was rejected (401/403).

Key metrics: `ha.state` (the control entity's state) and `system.swVersion` (the
bound update entity's installed version, once bound).

## Notes — WebSocket API v2

This plugin integrates over HA's **REST API** and polls on UNM's cadence. HA's
**WebSocket API v2** is an alternative offering real-time push and better
scale for very large fleets, but it is out of scope here: UNM's monitoring/updates
model is poll-based, and REST keeps the plugin dependency-free and simple to run
behind a reverse proxy. Revisit WS v2 only if you need sub-second state push or
monitor a very large number of entities.

## Troubleshooting

- **health `critical` + 401/403** — the token is missing, expired, or belongs to a
  non-admin user. Recreate it (Security → Long-lived access tokens) and rebind.
- **health `unknown`** — no entity is bound; run `ha.entity.list`, then
  `ha.entity.bind`.
- **Wrong HA URL** — set `haUrl` (or fix `managementAddress` / `basePath`) so the
  derived URL matches how HA is exposed.

## Development

See [docs/PLUGIN-DEVELOPMENT.md](../../../docs/PLUGIN-DEVELOPMENT.md) for the SDK
surface, discovery contract and local dev loop.
