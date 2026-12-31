# Generic Windows Plugin

Agent-less management of Windows machines over **WinRM** (NTLM, local admin) —
no third-party software on the target, only built-in Windows features
(WinRM service, WMI/CIM, Windows Update Agent, `shutdown.exe`).

## Capabilities (phase 1 + 2a)

| Area | What it does |
|---|---|
| Monitoring | CPU %, memory, swap/page file, uptime, per-adapter traffic + aggregate bandwidth — one batched PowerShell collector per poll (locale-safe: WMI/CIM classes only, never localized `Get-Counter` paths) |
| Inventory | Interfaces + addresses, ARP/NDP neighbors, routes, services, volumes, physical disks — 15-minute slow tier |
| Software BOM (phase 2a) | Installed applications (registry `Uninstall` keys — HKLM 64/32-bit + HKCU; Windows Update entries filtered; **never** `Win32_Product`) + OS identity → `installedPackages` metric → API `device_packages` fleet BOM, the input for CVE tracking. Own slow window (default 24 h) |
| Pending reboot | Three independent signals: CBS `RebootPending`, WUA `RebootRequired`, `PendingFileRenameOperations` → `system.rebootPending` gauge |
| Windows Update | Background WUA COM search (~80 s, never on the poll path) → `os-package` update rows; install action with re-search verification |
| Reboot | `shutdown /r /t <delay> /f` — cancellable via `system.reboot.cancel` (`shutdown /a`) |

## Requirements on the Windows target

- WinRM listening (HTTP :5985 or HTTPS :5986) — `winrm quickconfig`
- A **local administrator** account (NTLM auth; domain/Kerberos is a non-goal for phase 1)
- Windows Vista+ (any supported Windows 10/11/Server build)

## Setup

1. Add the device in UNM with its management address (`10.36.3.2` or `https://host:5986`).
2. Assign a `usernamePassword` secret with the local admin credentials.
3. Plugin options (per-device or global):
   - `winrmPort` — 5985 (HTTP/NTLM, default) or 5986 (HTTPS listener; configure on the target first)
   - `updateSearchIntervalHours` — background WUA search cadence (default 6 h)
   - `collectUpdates` / `collectInventory` — toggles
   - `collectSoftware` / `softwareIntervalHours` — software BOM toggle + refresh cadence (default 24 h)

## Actions

| Action | Risk | Notes |
|---|---|---|
| `windows.update.search` | read | On-demand WUA search |
| `windows.update.install` | dangerous | Install by update Identity; long-running; plan gets settle+refresh |
| `system.reboot` | dangerous | Scheduled reboot; cancellable; plan settle 120 s |
| `system.reboot.cancel` | write | `shutdown /a` (idempotent) |
| `system.info.read` | read | Identity/OS/uptime echo |

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the `windows:`
namespace (`createRegistry(..., { permissionPrefix: 'windows' })` — the SDK validator
enforces the shape at module import, fail-fast). Declarations are derived by
`declareWindowsPermissions()` in `src/actions/index.ts` (documented helper applied to the
actions array before `createRegistry`); `src/permissions.test.ts` pins the final registry
values as shape tests, so derivation and contract cannot drift.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `windows:<actionId>` (exactly, unique) | 2 |
| Audit-promoted writes (D1) | `windows:<actionId>` | 0 (mechanism kept, list empty) |
| Every other write | `windows:write` | 1 |
| Reads | — (none) | 2 |

**Per-action ids (2).** Dangerous (2): `windows.update.install`, `system.reboot`.
No phase-1 action id matches `DESTRUCTIVE_ID_PATTERN` (verified against the SDK's
pattern) — phase-2 `firewall.rule.*` actions will.

**Audit-promoted writes (0).** The D1 audit of every write's `execute()` semantics:

- `windows.update.install` — WUA download+install replaces running OS software with
  no rollback path: hits box 2 (irrecoverable replacement), but it is already
  `riskLevel: 'dangerous'`, which mechanically forces the per-action id — nothing to
  promote.
- `system.reboot` — `shutdown /r /t <delay> /f` force-terminates every running
  workload: hits box 3 (forced workload termination), already `dangerous` →
  per-action automatically.
- `WINDOWS_AUDIT_PROMOTED_WRITES` is therefore EMPTY for phase 1; the mechanism is
  kept (mirroring plugins/docker) so phase-2 writes (e.g. firewall-rule actions —
  security-boundary changes, box 4) have an obvious home.

**Borderline keeps at `windows:write`** (audited, deliberately NOT promoted):
`system.reboot.cancel` — `shutdown /a` aborts a *pending* scheduled shutdown;
availability-only and fully recoverable (the reboot can simply be rescheduled, and
canceling protects workloads rather than terminating them). No data loss, no
replacement, no forced termination, no security-boundary change → stays at the
shared domain write id.

## Security notes

- NTLM over HTTP (5985) sends sealed+signed messages (MS-WSMV encryption) but
  the transport is cleartext — prefer the HTTPS listener (5986) outside trusted LANs.
- All write actions go through the UNM plan workflow (2FA + audit trail).
- The WinRM client ships in `@unm/plugin-sdk/winrm` (zero new npm dependencies:
  MD4/RC4 pure JS, HMAC-MD5 via Node crypto).

## Design

See `docs/superpowers/specs/2026-12-18-generic-windows-plugin-design.md` in the
repo root for the full design: transport choice rationale, phase-0 spike
results (T1–T5), the two-tier collection cadence, and the phasing plan.