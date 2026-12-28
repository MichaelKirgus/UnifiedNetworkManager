# TrueNAS Plugin — Documentation

Plugin for the Unified Network Manager (UNM). Manages [TrueNAS SCALE](https://www.truenas.com/)
appliances over their JSON-RPC API: system health, ZFS pools and datasets, interfaces,
VMs, containers/apps, shares, firmware updates and full configuration backup/restore.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Monitoring | — | System status, pool/dataset gauges, service health; alert mirroring into UNM notifications (`notifyAlerts`). |
| Inventory | — | Pools, datasets, zvols, snapshots, interfaces, VMs (when `collectVms`), apps/catalog (when `collectApps`). |
| Configuration actions | — | 94 catalog actions across system, pools, interfaces, config backup/restore, firmware, bootenv, alerts, containers (incl. change image `containers.image.set`), VMs, storage, shares, images and catalog. |
| Planning / rollouts | — | Multi-device intents for fleet operations. |
| Updates | — | Firmware status + apply through the appliance's own update pipeline. |
| Device state (Config page) | — | Live `GET /state` document with context-aware actions. |
| Per-container detail + filesystem browser + web console | **SSH slot bound** | Real MACs/live IPs via docker inspect, dataset browsing over SFTP, full shell on the host or inside a container.

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the `truenas:`
namespace (`createRegistry(..., { permissionPrefix: 'truenas' })` — the SDK validator
enforces the shape at module import, fail-fast). Declarations are derived by
`declareTruenasPermissions()` in `src/actions.ts` (documented helper applied to the
actions array before `createRegistry`); `src/actions.test.ts` pins the final registry
values as shape tests, so derivation and contract cannot drift.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `truenas:<actionId>` (exactly, unique) | 19 |
| Destructive-id writes (`isDestructiveActionId`) | `truenas:<actionId>` | 5 |
| Audit-promoted writes (D1) | `truenas:<actionId>` | 5 |
| Every other write | `truenas:write` | 42 |
| Reads | — (none) | 23 |

**Per-action ids (29).** Dangerous (19): `bootenv.activate`, `bootenv.destroy`,
`config.reset`, `config.restore`, `containers.delete`, `images.delete`,
`images.prune`, `shares.iscsi.delete`, `shares.nfs.delete`, `shares.nvmeof.delete`,
`shares.smb.delete`, `storage.delete`, `storage.disk-offline`, `storage.disk-replace`,
`system.firmware.update`, `system.firmware.update-file`, `system.reboot`,
`system.shutdown`, `vms.delete`. Destructive-id writes (5): `network.delete`,
`storage.unmount`, `vms.device-detach`, `vms.kill`, `vms.nic-detach`.

**Audit-promoted writes (5)** — promoted from `truenas:write` per the D1 rule of
thumb (irreversible data loss / unrecoverable replacement / forced workload
termination / security-boundary change ⇒ per-action; reversible, additive,
availability-only ⇒ `:write`), one-line rationale each:

- `containers.upgrade` — upgrades apps to their latest version: irrecoverable software replacement.
- `containers.update` — applies an edited Docker Compose config and redeploys the app: irrecoverable replacement of running config.
- `images.update` — re-pulls image refs and by default redeploys every running app (`app.redeploy` = stop + pull + start): irrecoverable software replacement.
- `update.profile.set` — changes the appliance update profile/branch: system-wide security/update-channel change that pulls major versions.
- `containers.image.set` — points containers at a different image and redeploys via `app.update`: same irrecoverable-replacement class as `images.update` (audit addition beyond the original promotion list).

**Borderline keeps at `truenas:write`** (audited, deliberately NOT promoted):
`vms.stop` / `containers.stop` / `containers.restart` / `vms.restart` / `services.stop`
(graceful, availability-only, recoverable via start); `storage.mount` (additive);
`storage.snapshot` (creates a restore point — protective); `storage.scrub` /
`storage.boot-scrub` (I/O load only); `storage.quota-set` (reversible);
`storage.disk-online` (reverses `storage.disk-offline`); `system.clock.sync`
(self-healing NTP); `system.timezone.set` (reversible config); `bootenv.keep`
(protective — pins the current boot environment); `alerts.dismiss` /
`alerts.undismiss` (benign); `vms.disk-attach` / `vms.iso-upload` /
`vms.cdrom-attach` / `vms.nic-attach` / `vms.display-attach` / `images.pull` /
`containers.install` / `containers.start` / `vms.start` / `vms.resume` /
`vms.suspend` / `network.create` / `shares.*.create` / `shares.*.update` /
`vms.create` / `vms.device-update` / `vms.vm-update` / `enclosure.identify`
(additive or reversible config); **`vms.pci-attach` / `vms.usb-attach`** — kept at
`truenas:write`: attaching a device is additive and reversible, and removal goes
through the destructive-id-gated `vms.device-detach` (`truenas:vms.device-detach`),
so the dangerous half of the operation already has its own permission.

## Credential slots

1. **Primary** — `usernamePassword`: a TrueNAS login (user + password). Transport is HTTPS by default with port overrides available.
2. **Optional — `apiKey` slot.** A TrueNAS API key (System → Advanced → API Keys), used *instead of* username/password when bound (recommended); on TrueNAS 26+ also set the "API key owner username" option.
3. **Optional — `ssh` slot.** Username/password or key pair; unlocks per-container detail, the filesystem browser and the interactive web console.

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
