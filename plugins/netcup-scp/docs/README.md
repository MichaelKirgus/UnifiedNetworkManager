# netcup SCP Plugin for UnifiedNetworkManager

Manages **netcup Server Control Panel (SCP)** accounts from UNM — VM fleet
monitoring plus plan-gated VM and firewall management over the official SCP REST API.

- **API base:** `https://servercontrolpanel.de/scp-core` (verified live; spec version 2026.1020.x)
- **Auth:** OAuth2 Bearer tokens from netcup's Keycloak realm `scp` — see [Getting a token](#getting-an-api-token) below
- **Secret types:** *OAuth2 Refresh Token* (preferred, auto-refreshing) or *API Key (without secret)* (static access token)

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the `netcup-scp:`
namespace (`createRegistry(..., { permissionPrefix: 'netcup-scp' })` — the SDK validator
enforces the shape at module import, fail-fast). Declarations are derived by
`declareNetcupScpPermissions()` in `src/actions.ts` (documented helper applied to the
actions array before `createRegistry`); `src/permissions.test.ts` pins the final registry
values as shape tests, so derivation and contract cannot drift.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `netcup-scp:<actionId>` (exactly, unique) | 11 |
| Destructive-id writes | `netcup-scp:<actionId>` | 2 |
| Audit-promoted writes (D1) | `netcup-scp:<actionId>` | 6 |
| Every other write | `netcup-scp:write` | 12 |
| Reads | — (none) | 2 |

**Per-action ids (19).** Dangerous (11): `server.stop`, `server.reboot`,
`snapshot.delete`, `snapshot.revert`, `image.setup`, `firewall.policy.delete`,
`firewall.interface.apply`, `task.cancel`, `vms.stop`, `vms.kill`,
`firewall.rule.delete`. Destructive-id writes (2): `rdns.delete`, `iso.detach`
(ids match the SDK's `DESTRUCTIVE_ID_PATTERN`, so they are per-action by the
mechanical floor regardless of riskLevel).

**Audit-promoted writes (6)** — promoted from `netcup-scp:write` per the D1 rule of
thumb (irreversible data loss / irrecoverable replacement / forced workload
termination / security-boundary change ⇒ per-action; reversible, additive,
availability-only ⇒ `:write`), one-line rationale each:

- `firewall.rule.add` — creates a policy AND attaches it to the interface (default `enabled: true`): changes the rule set a live interface enforces — security-boundary (firewall-rule) change.
- `firewall.rule.update` — rewrites a policy's first rule; an attached policy enforces the new rules immediately — security-boundary (firewall-rule) change.
- `firewall.rule.toggle` — attaches/detaches a policy on an interface, flipping what that interface enforces — security-boundary (firewall-rule) change.
- `firewall.policy.update` — full PUT replacement of a policy's rule list; every interface referencing the policy enforces the new set — security-boundary (firewall-rule) change.
- `vms.restart` — ON+RESET (POWERCYCLE fallback) over running guests: forced workload termination (reboot class — same semantics as the `dangerous`-rated `server.reboot`).
- `rescue.activate` — boots the VM into the netcup rescue system: replaces the running boot environment and reboots the guest (running-environment replacement + forced termination).

**Borderline keeps at `netcup-scp:write`** (audited, deliberately NOT promoted):
`server.start` / `vms.start` / `vms.resume` (power-on/resume — availability-only,
terminate nothing, recoverable); `vms.suspend` (freezes RAM and resumes exactly where
it left off — state-preserving, not a termination); `server.hostname.set` /
`server.nickname.set` (reversible metadata merge-patches); `snapshot.create`
(additive, protective); `rescue.deactivate` (restorative — returns the VM to its own
disk); `iso.attach` (additive boot media; only affects the next boot);
`firewall.policy.create` (creates an UNATTACHED policy — no interface's enforcement
changes until `firewall.interface.apply` (dangerous) or `firewall.rule.toggle`
(promoted) attaches it); `rdns.set` (reversible PTR record; not an auth/firewall/
credential boundary); `vms.vm-update` (reversible settings merge-patch — the UEFI
warning is a boot-compatibility caveat, not a replacement of running software).

Migration is fail-closed: roles holding only `netcup-scp:write` lose the six promoted
capabilities until the per-action permissions are re-granted.

## Getting a token

The SCP API has no non-interactive login: tokens are issued through the
**Keycloak Device Authorization Grant**. The easiest way is the community CLI
[`netcup-scp-cli`](https://github.com/pavelpikta/netcup-scp-cli) (`pipx install netcup-scp-cli`),
which performs exactly this flow and stores only a refresh token:

1. `netcup auth login` — opens the browser for device-code approval.
2. **Preferred:** copy the refresh token from `~/.config/netcup-scp-cli/credentials`
   (`{"refresh_token": "…"}`) into an UNM secret of type **OAuth2 Refresh Token**
   and bind it to your SCP device. The plugin exchanges it for fresh access tokens
   on demand (cached in-process); the refresh token stays valid as long as it is
   used at least once every ~30 days — so a bound UNM device keeps itself alive.
3. **Alternative:** paste a static access token into an UNM secret of type
   *API Key (without secret)* instead. It works until it lapses (~30 days), then
   you must re-create and update the secret.

## Device setup

| Field | Value |
| --- | --- |
| Plugin | netcup SCP Plugin |
| Management address | `www.servercontrolpanel.de` — a bare host. UNM device addresses must not carry a scheme or path; the plugin adds `https://` and the `/scp-core` API prefix automatically. **It must match the host you logged in with:** netcup's Keycloak realm is per-host, so a refresh token minted via `www.` (e.g. by the netcup CLI) only works against `www.` — mixing hosts fails with "Invalid token issuer". |
| Secret | *OAuth2 Refresh Token* (preferred) **or** *API Key (without secret)* containing a static access token |

One UNM device = one netcup account. All VMs in that account appear as rows of
the **Servers** metric table; every interface IP alias feeds UNM's Networks page,
and every firewall rule feeds the unified Firewall page (toggle via the
*Collect firewall rules into UNM* option).

In refresh-token mode the plugin proactively exchanges the bound refresh token
for a fresh access token shortly before expiry — how early is set by the
*Refresh window (s)* option (default 60, range 0–3600; `0` = exchange only when
the cached token has actually expired). The exchanged access token is kept in an
in-process cache and reused until it nears expiry.

## Capabilities

### Monitoring (read)

- `netcup.servers` — one row per VM: name, nickname, state (`RUNNING`, `SHUTOFF`, …), vCPU, RAM, IPs
- `vms[]` / `vmHosts[]` — the same servers mapped to UNM's generic **VMs page** (state, vCPUs, RAM, NIC child rows) and **Hosts page** (one row per NIC MAC of a running VM with its live IP). SCP states are normalized (`SHUTOFF`/`SHUTDOWN` → `STOPPED`, `PMSUSPENDED` → `SUSPENDED`, `CRASHED` → `ERROR`).
- `netcup.tasks` — the 10 most recent SCP tasks with their state
- Inventory propagation into UNM: `networks[]` (v4/v6 aliases per interface) and
  unified `firewallRules[]` (policy rules expanded per interface; a failed read
  never wipes previously ingested rows)

### Probe (live CPU for the VMs page)

The plugin advertises the `probe` capability, so UNM's **VMs page** polls it every
3 s and fills the live **CPU % column**:

- `vmStats` — per-VM utilization from SCP's `GET /servers/{id}/metrics/cpu?hours=1`.
  Each vCPU series value is a rate in *ns of CPU time consumed per wall-clock second*
  (cgroup-style accounting; `1e9` = that core at 100%), so `cpuPct` = mean over the VM's
  vCPUs of latest point ÷ 1e9, clamped to 0–100 — i.e. percent of **allocated** cores
  (2 cores at 50 % each read as 50 %, not 100 %). `vcpus` = number of series entries.
- Snapshots are cached in-process for 15 s per device, so netcup is hit at most once
  per TTL; a failed refresh keeps serving the last good snapshot until it goes stale.
- `vmStates` — served as an **empty map** (SCP has no cheap per-poll state endpoint).
  It must be present in the response: UNM's VMs page drops the whole probe entry when
  `vmStates` is absent, which would hide `vmStats`. With `{}`, states fall back to the
  ~30 s inventory poll while the CPU column stays live.

### VM management (VMs page)

The plugin implements UNM's **generic hypervisor contract**, so netcup VMs get the
same Management Actions buttons and Edit-VM dialog as TrueNAS/Proxmox-style plugins:

| Action | SCP call | Notes |
| --- | --- | --- |
| `vms.start` | `PATCH state=ON` | idempotent — already-running VMs are skipped, not errored |
| `vms.stop` | `PATCH state=OFF` (ACPI) | dangerous; on timeout the error suggests Kill |
| `vms.kill` | `PATCH state=OFF&stateOption=POWEROFF` | hard power-off, no guest cooperation |
| `vms.restart` | stopped → `ON`; running → `ON&stateOption=RESET` | matches netcup's own UI semantics (powercycle/reset) |
| `vms.suspend` | `PATCH state=SUSPENDED` | only from RUNNING |
| `vms.resume` | `PATCH state=ON` | only from SUSPENDED/PAUSED |

All lifecycle actions take `{ names: string[] }` (guest names, as shown on the VMs
page), resolve them against the account's server list, and **verify by re-reading
the live state** until it reaches the target (`verified: true`). There is no
`vms.delete`: the SCP API has no server-delete endpoint, so UNM simply doesn't offer
a Delete button for netcup devices.

The Edit-VM dialog is driven by three read/write actions: `vms.vm-edit-schema`
(field catalog), `vms.vm-get {name}` (current values prefill) and
`vms.vm-update {name, fields}` — which sends **one merge-patch per changed field**
(SCP accepts exactly one attribute per PATCH) and verifies all of them by re-reading.
Editable fields: hostname, nickname (clearable), autostart, UEFI boot, OS
optimization (LINUX/WINDOWS/BSD/LINUX_LEGACY), keyboard layout — none require a
stopped VM, mirroring netcup's own settings UI.

### Configuration (plan-gated writes)

| Module | Actions | Risk |
| --- | --- | --- |
| Servers | `server.start`, `server.stop`, `server.reboot` (POWERCYCLE/RESET), `server.hostname.set`, `server.nickname.set` | write / dangerous |
| Snapshots | `snapshot.create` (online or per-disk), `snapshot.delete`, `snapshot.revert` | write / dangerous |
| Rescue | `rescue.activate`, `rescue.deactivate` | write |
| ISO | `iso.attach` (catalog image or user ISO, optional CD-ROM boot switch), `iso.detach` | write |
| Image | `image.setup` — full OS re-install with provisioning (hostname, locale, timezone, additional user, SSH keys, custom script) | **dangerous — wipes the disk** |
| Firewall | `firewall.policy.create/update/delete`, `firewall.interface.apply` (replaces the policy set on one interface MAC) | write / dangerous |
| rDNS | `rdns.set`, `rdns.delete` (v4 + v6, auto-detected) | write |
| VMs | `vms.start/stop/kill/restart/suspend/resume` (name-based, idempotent), `vms.vm-update` (Edit-VM dialog) — see [VM management](#vm-management-vms-page) | write / dangerous |
| Tasks | `task.cancel` | dangerous |

All writes **verify by re-reading state** afterwards (`verified: true` only when
the target state was actually observed); async 202+TaskInfo endpoints are verified
via task polling. Power/stop/reboot, image setup and firewall apply set
`retryOnDispatchFailure: false` (flapping guard).

### Rollback snapshots

When a plan step targets a concrete server (`serverId` in the input), UNM's plan
finalizer prepends a **best-effort `snapshot.create`** for that device — an online
rollback snapshot named `unm-rollback-*`. Account-scoped actions (firewall policy
CRUD) have nothing to snapshot and get no rollback step.

## API quirks this plugin works around

- `PATCH /api/v1/servers/{id}` requires `Content-Type: application/merge-patch+json`
  **and accepts only ONE attribute per request**; `stateOption` is a query param.
- There is no `/users/me` — the user id for policy endpoints is resolved from
  `executingUser.id` on recent tasks (the community-proven approach). If your
  account has never run a task, firewall-policy actions fail with an explicit hint.
- Mutating endpoints answer **202 + TaskInfo** (async) — the plugin polls the task
  to terminal state before reporting success.

## Development

```bash
cd plugins/netcup-scp && npm install --legacy-peer-deps
npx tsc --noEmit          # typecheck
docker compose -f docker-compose.dev.yml up -d --build netcup-scp-plugin   # from repo root (no sudo)
```

Debug port mapping: host `4023` → container `4080`.
