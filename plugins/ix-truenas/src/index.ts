import path from 'path';
import { Request, Response } from 'express';
import {
  Health,
  type HealthCheckDescriptor,
  type HealthCheckResult,
  type HealthReason,
  MetricDescriptor,
  PluginOptionDescriptor,
  INVENTORY_INTERVAL_MS,
  clampInt,
  createNotifier,
  createPluginLogger,
  createPluginServer,
  gaugeMetric,
  pickNumber,
  pickString,
  readSettings,
  resolvePluginIdentity,
  createPluginStateStore,
  collectAndPushFileTailLines,
  stateHandler,
  probeHandler,
  filesystemHandler,
  quickActionHandler,
  buildWebUiUrl,
  type FilesystemRequestBody,
  type FilesystemResponseBody,
  textMetric,
  validateInput,
  PortRow,
  PlanRequest,
  StateRequestBody,
  ProbeRequestBody,
  resolveSshCredentials,
  createPinningGuard,
  dynamicSshHostVerifier,
  resolveHttpsPort,
  resolveHttpPort,
  resolveSshPort,
  TtlCache,
  collectDeviceCertificates,
  parseProbeTarget,
  CertificateRow,
  buildDeviceTimeInfo,
  collectGpuRows,
  capOutput,
  parseDockerInspect,
  isUpdateAvailable,
  type GpuRow,
  type SshCredentials,
  type UpdateRow,
  type QuickAction,
  type AutomationTemplate,
  SshError,
} from '@unm/plugin-sdk';
import {
  createSftpPool,
  makeConsoleUpgrade,
  createTerminalPool,
  type SshTerminalSession,
} from '@unm/plugin-sdk/ssh';
import { IX_TRUENAS_DEVICE_SUPPORT } from './deviceSupport';
import { TruenasClient, TruenasCredentials, TruenasRpcError, TruenasTransport } from './client/truenasClient';
import {
  collectProbeStartedAt,
  collectProbeStates,
  collectProbeStats,
  collectProbeVmStates,
  collectProbeVmStats,
  collectVmUptimeViaSsh,
  ensureEnrichment,
  ensureVmEnrichment,
  extractRunningVmPids,
  getEnrichment,
  getVmEnrichment,
  monitoringInFlight,
  normalizeVmDevice,
  serviceNetDetails,
  sshHostOf,
  type ContainerStat,
  type ContainerVolume,
  type DockerContainerInfo,
  type ProbeContainerState,
  type ProbeContainerStat,
  type ProbeVmState,
  type ProbeVmStat,
  type ServiceNetDetail,
  unionExposedPorts,
  buildVirshPreamble,
} from './enrichment';
import { ensureBom, getBomRows } from './bom';
import { hostSshPort, setHostSshPort, sshPool } from './ssh';
import { alertDedupeKey, bootPoolName, PREFLIGHT_RESOLVERS, queryBootEnvs, registry as actionRegistry, type BootEnvRow, TruenasActionContext } from './actions';
import { collectServices } from './services';
import { buildTruenasState } from './state';
import { buildPlan, PlanningError } from './plan';
import { collectShares, collectShareSessions, isMethodMissing, withSessionCounts } from './shares';
import { buildDatasetQueryParams, collectDatasetInventory } from './datasetQuery';

export const PLUGIN_UUID = '00000000-0000-4000-8000-000000000009';
export const PLUGIN_NAME = 'TrueNAS Plugin';

/**
 * Multi-instance support: set `PLUGIN_INSTANCE_ID` (e.g. "site-a") to run several
 * instances of the same plugin type — each advertises a distinct identity
 * (`<uuid>:instanceId`) so the API registers them as separate plugins.
 * `PLUGIN_DISPLAY_NAME` optionally overrides the advertised name; without it,
 * the instance id is appended: "TrueNAS Plugin (site-a)". Unset = single-instance behavior.
 */
const identity = resolvePluginIdentity({
  uuid: PLUGIN_UUID,
  name: PLUGIN_NAME,
  description:
    'TrueNAS SCALE management — apps/containers, VMs, ZFS pools, storage and firmware updates over the TrueNAS API + SSH.',
  // 0.5.0 — live PROBE endpoint (POST /probe, capability 'probe'): short-cycle
  // per-container CPU/RAM/I-O for the Containers page's on-demand polling
  // (1–5 s), served from ONE `docker stats --no-stream` over the shared SSH
  // pool. On top of 0.4.0 VM collection + the 0.3.0 SSH data path.
  // 0.6.0 — app-store actions: catalog.templates.list + template.details.read
  // (read-only, drive the Containers page's Create-app dialog) and
  // containers.install (app.create job — catalog template or custom compose).
  // 0.6.1 — template.details.read also returns a `groups` section layout
  // (TrueNAS question groups + dict sub-forms as their own sections) so the
  // dialog can render long config forms as collapsible sections.
  // 0.6.2 — compose.config.read now answers for CATALOG apps too: instead of an
  // error it returns catalog_app/train/values (the saved template config), which
  // drives the Create-app dialog's duplicate/clone flow.
  // 0.6.3 — containers.logs.read: per-container log output via `docker logs` over
  // the shared SSH pool (TrueNAS 26 has NO app/container-log RPC — verified
  // against the full core.get_methods catalog). Requires a bound ssh slot.
  // 0.6.4 — probe key `containerStates` now reports REAL per-container docker
  // states (`docker ps -a`) instead of just the running set, and honors an
  // optional `names` selection so a page can watch specific containers at a
  // tighter cadence (e.g. right after start/stop).
  // 0.7.0 — VM lifecycle + NIC actions for the VMs page: vms.start / stop /
  // kill / restart / suspend / resume / delete (vm.* RPC, names resolved via
  // vm.query, idempotent per-name outcomes) plus vms.nic-choices (read-only
  // bridge/MACVLAN list), vms.nic-attach and vms.nic-detach. GENERIC contract:
  // any future hypervisor plugin implementing the same action ids gets the
  // webapp's VM row/bulk actions for free.
  // 0.8.0 — Storage lifecycle actions for the Storage page: storage.scrub
  // (pool.scrub), storage.snapshot (pool.snapshot.create + optional retention
  // cleanup of prior `unm-*` snapshots), storage.quota-set (pool.dataset.update
  // quota), storage.mount / storage.unmount (pool.dataset.mount/unmount) and
  // storage.delete (pool.dataset.delete, destructive). GENERIC contract: any
  // future storage plugin implementing these ids gets the webapp's row + bulk
  // actions for free.
  // 0.8.1 — pool.dataset.query (Storage-page dataset inventory) now runs with a
  // dedicated 20 s per-call timeout: on slow/degraded appliances it can exceed
  // the default 5 s and previously timed out, silently dropping ALL datasets of
  // that device from the Storage page (pools showed no children).
  // 0.9.0 — filesystem browser (POST /filesystem, capability 'filesystem'): a
  // generic, root-scoped SFTP file manager for the webapp's Storage page (browse
  // dataset contents) and Containers page (browse container volume mounts). Ops:
  // list/read/stat/write/mkdir/rmdir/unlink/rename. Paths are confined to the
  // scoped root (a dataset mountpoint or a volume's host source) — requires a
  // bound ssh slot. GENERIC contract: any future plugin serving /filesystem gets
  // the webapp's file browser for free.
  // 0.10.0 — interactive SSH console (/console WebSocket, capability 'sshConsole'):
  // a full xterm.js terminal in the web UI that talks to the appliance like PuTTY
  // would (TrueNAS' own web console does exactly this). Two attach modes via the
  // plugin-owned `context`: { kind: 'host' } = login shell on the host, and
  // { kind: 'container', name?, service? } = `docker exec -it` into a container
  // (the docker name is resolved live from `docker ps`). Requires a bound ssh slot.
  // GENERIC contract: any future plugin serving /console with the SDK's
  // makeConsoleUpgrade gets the webapp's Shell button + container consoles for free.
  // 0.11.0 — file-share support for the Shares page: /monitoring now emits
  // `shares[]` (SMB/CIFS, NFS, iSCSI and NVMe-oF exports via smb.share.query /
  // nfs.shares.query / iscsi.target.query / nvmet.subsystem.query) + live
  // `shareSessions[]` (CIFS/SMB + NFS client connections). New CRUD actions:
  // shares.smb.{create,update,delete}, shares.nfs.{create,update,delete},
  // shares.iscsi.{create,delete} and shares.nvmeof.{create,delete}. GENERIC
  // contract: any future storage plugin implementing the same ids gets the
  // webapp's Shares page row + bulk actions.
  // 0.12.0 — live share sessions now come from the TrueNAS JSON-RPC API (the
  // SAME methods that back the appliance's own Web UI session pages: smb.status
  // for CIFS/SMB, nfs.get_nfs3_clients + nfs.get_nfs4_clients for NFS) instead of
  // SSH scraping. No ssh slot is required — every device we can authenticate to
  // exposes these, so even API-key-only devices get session data. SMB/NFS share
  // rows now carry a live `sessionCount` too.
  // 0.13.0 — Updates page support (capability 'updates'): /monitoring emits an
  // `updates[]` metric during inventory polls — one firmware row from the
  // appliance's OWN update feed (`update.available_versions`, best-effort) plus
  // one row per app with upgrade_available and per image with update_available.
  // New actions: system.firmware.update (dangerous, `update.run` job) and
  // images.update (write, `app.image.pull` job).
  // 0.14.0 — Configuration backup/restore (the Web UI's "Manage Configuration"
  // feature as plan actions): config.backup.download (read — `config.save` job +
  // single-use token + HTTP /_download fetch, returns the file base64 in details),
  // config.restore (dangerous — multipart POST /_upload running `config.upload`,
  // then system.reboot so the restored config takes effect) and config.reset
  // (dangerous — factory reset via `config.reset` job). The client gained a plain-HTTP
  // file transport (downloadJobFile/uploadFile) alongside the JSON-RPC socket.
  // Every plan with a mutating step now gets a best-effort config.backup.download
  // rollback step prepended per device (finalizePlan rollbackStep).
  // 0.16.0 — Services page support: /monitoring emits a `services[]` metric
  // during inventory polls — one row per service on the appliance (SCALE:
  // systemd units via `systemctl list-units` over SSH; CORE: /etc/rc.d scripts).
  // Requires a bound ssh slot; without one the key is simply absent (no wipe).
  // 0.15.0 — Update-branch + manual firmware update (the Web UI's System →
  // Update page as plan actions): update.profile.read (read `update.config` +
  // the license-gated choice list from `update.profile_choices`) and
  // update.profile.set (write, `update.update {profile}` — DEVELOPER /
  // EARLY_ADOPTER / GENERAL / MISSION_CRITICAL), plus system.firmware.update-file
  // (dangerous — manual update from a file: `path` on the box via `update.manual`
  // or base64 content uploaded via /_upload running `update.file`, with automatic
  // one-shot [EAGAIN] resume like the Web UI's confirm dialog). The firmware row
  // of the Updates page now carries the configured profile as its `branch` (new
  // Branch column), and the Config-page System item shows it + the branch actions.
  // 0.15.1 — Three inventory fixes for large fleets (250+ containers):
  // (a) dockerHosts rows now carry the compose `hostname` (the container's L3
  // name on its network) instead of only the app / docker name, so the Hosts
  // page shows what ARP/NDP/DNS actually resolve to;
  // (b) TruenasClient no longer crashes the whole plugin process when a WebSocket
  // connect times out — detachSocket() re-registers the permanent no-op error
  // guard after removeAllListeners(), absorbing the late async 'error' event that
  // terminate() emits. The crash loop wiped the in-memory enrichment cache on
  // every restart, so large fleets never finished their SSH docker-inspect cycle;
  // (c) the SSH exec budget now scales with fleet size (~0.5 s per container,
  // capped at 3 min) instead of using the SDK's flat 10 s default — on a 258-app
  // box the combined `docker inspect` + `docker stats` command always exceeded
  // 10 s, so dockerInfo stayed empty forever and NO dockerHosts rows were ever
  // emitted (the Containers page live-stats probe had the same problem).
  // 0.16.1 — VMs page CPU columns: /monitoring's vms[] rows now carry `cores` +
  // `threads` in extra (vm.query reports both per VM) and an EFFECTIVE
  // vcpus = cores × threads when the appliance's legacy `vcpus` field is
  // missing or implausible (verified live: always 1 on TrueNAS 26 even for
  // 8-vCPU guests). New probe key 'vmStats' — per-VM LIVE CPU utilization via
  // ONE `virsh domstats` over the shared SSH pool: libvirt exposes no ready-made
  // percent, only cumulative cpu.time (ns) + vcpu.current, so the plugin derives
  // Δcpu.time / (Δwall × vcpus) between polls (same math as libvirt's own
  // tooling; guest agents are not running in these guests). First poll after a
  // restart has no baseline → cpuPct absent for that cycle only.
  // 0.17.0 — VM device ATTACH (the webapp's generic "Add device" dialog): the
  // plugin now advertises every attachable device type via vms.device-types
  // (read-only descriptor: dtype, form fields as inputSchema, requiresStopped,
  // choicesActionId) so the webapp renders the whole flow generically — a future
  // Proxmox plugin with other types/fields gets the same dialog for free. New
  // read actions vms.pci-choices (vm.device.passthrough_device_choices + iommu)
  // and vms.usb-choices (vm.device.usb_passthrough_choices, normalized to
  // {id, description, vendorId, productId, available}); new write actions
  // vms.disk-attach (existing /dev/zvol/… path — stopped VM only — or a fresh
  // ZVOL that hot-plugs), vms.display-attach (VNC/SPICE, appliance auto-assigns
  // free ports; one display per VM), vms.pci-attach (pptdev passthrough — IOMMU
  // + stopped VM) and vms.usb-attach (vendor/product-keyed passthrough,
  // hot-pluggable). All verified by re-reading the VM's devices.
  // 0.18.0 — Transport-drop tolerance generalized to EVERY write action: all
  // writes now go through dispatchWrite() — on a lost response it either
  // idempotently re-dispatches (setters), verifies the effect via a state
  // re-read and reports applied / not-applied / unconfirmed, or retries once
  // after proving the write did NOT land. Unconfirmed destructive ops fail the
  // step instead of double-firing. vms.device-types gains two more attachable
  // types — NIC (bridge/MACVLAN picker via vms.nic-choices) and CDROM (ISO from
  // repo / dataset / manual path, in-place swap) — so the webapp's single
  // "Add device" dialog now covers every attach flow.
  // 0.19.0 — Generic VM device EDIT (the webapp's pencil button on any attached
  // device): vms.device-types descriptors gain an optional editInputSchema — the
  // SUBSET of fields changeable in place (absent = not editable, e.g. PCI). New
  // read action vms.device-get returns the current values for that subset (form
  // prefill); new write action vms.device-update sends ONLY the changed fields —
  // TrueNAS's vm.device.update is a partial attribute merge (verified in the
  // middleware source), so untouched attributes are preserved. Editable: NIC
  // (bridge/MAC + MAC), DISK (VIRTIO/AHCI type), DISPLAY (resolution/port/
  // password/web — protocol fixed), USB (controller type), CDROM (ISO source).
  // 0.20.0 — Generic VM-level EDIT (the webapp's pencil button on the VM row
  // itself): vms.vm-edit-schema advertises every editable VM setting with its
  // form property + requiresStopped flag; vms.vm-get returns the current values
  // (form prefill); vms.vm-update sends ONLY the changed fields as a partial-
  // merge vm.update, verified by re-read. Editable: name (STOPPED only —
  // appliance rule), description, autostart, boot method (UEFI/UEFI_CSM),
  // system clock (UTC/LOCAL), NUMA nodeset + CPU cpuset pinning, cores ×
  // threads topology and memory. TrueNAS's vm.update is a partial merge
  // (`new = old.copy(); new.update(data)` — verified in the middleware source on
  // 26.0 BETA); only the name change requires an inactive VM, everything else
  // takes effect at the guest's next boot.
  // 0.21.0 — The VM edit catalog now covers EVERY field of the TrueNAS GUI's
  // VM settings form (the goal: a generic "edit VM" abstraction). Added to
  // vms.vm-edit-schema / vm-get / vm-update: minimum memory (ballooning,
  // clearable), strict vCPU pinning toggle (pin_vcpus — cross-validated with
  // the cpuset), shutdown timeout, suspend-on-snapshot, hide-from-MSR, ensure-
  // display-device, TPM, Hyper-V enlightenments, CPU mode (HOST-PASSTHROUGH/
  // CUSTOM) + CPU model (only valid in CUSTOM — auto-cleared otherwise), and
  // raw QEMU command-line args. All ride the same partial-merge vm.update with
  // re-read verification; early cross-field checks mirror the appliance's own
  // validation (min_memory ≤ memory, pin_vcpus ⇒ cpuset, cpu_mode/CUSTOM ⇒
  // cpu_model) so failures carry a clear message instead of an appliance error.
  // 0.22.0 — VM serial console over the GENERIC console chain: new read action
  // vms.serial-consoles lists every VM (name + state) so the webapp can gate its
  // per-row "Serial console" quick action on catalog availability like everything
  // else; a NEW plugin-owned console context kind {kind:'vm-serial', name} rides
  // the existing ticket → WS proxy → /console path and attaches to the guest's
  // PTY-backed serial0 via `virsh console <uuid>` (TrueNAS SCALE names libvirt
  // domains by UUID — resolved from vm.query; the shared socket-detection
  // preamble handles TrueNAS's non-standard libvirt socket). No webapp/API
  // changes needed for the transport: a future hypervisor plugin maps the same
  // context kind to its own mechanism.
  // 0.23.0 — docker image management aligned with the GENERIC contract the
  // Containers page image panel is built on (same ids + input shapes as the
  // generic-ssh and Docker plugins): NEW images.pull {refs[]} via app.image.pull
  // jobs (now also pulls refs NOT in the local store); images.update now takes
  // {refs[], restart?} — after re-pulling it REDEPLOYS every RUNNING app that
  // has a container using one of the refs (app.redeploy = stop+pull+start;
  // stopped apps are skipped, not started as a side effect); NEW images.prune
  // {all?} removes dangling images (or all unused ones — in-use set derived from
  // app.query's container_details) via app.image.delete force=false, so docker's
  // own in-use protection still applies on the appliance. The Updates page's
  // docker-image rows now apply through refs[] too.
  // 0.24.0 — Enclosure / drive-bay management on the Config page: /state gains a
  // 'Drive Bays' section (kind:'enclosure') built from enclosure2.query — one LED
  // bay per slot, grouped into bands per physical enclosure (controller first),
  // with pool membership resolved from pool.query topology. NEW actions:
  // enclosure.identify {enclosureId, slot, status} lights/clears the bay LED via
  // enclosure2.set_slot_status; storage.disk-replace {pool, label, newDisk, force?}
  // swaps a vdev's backing disk (pool.replace job — waits for it to settle);
  // storage.disk-offline / storage.disk-online take one vdev offline and back
  // (pool.offline / pool.online) with topology re-read verification. All writes
  // are transport-tolerant.
  // 0.25.0 — Virtual drive-bay fallback for hosts WITHOUT native enclosure
  // management: when enclosure2.query returns [] the 'Drive Bays' section is now
  // built from disk.query instead of being omitted — one bay per physical disk
  // (external JBODs included), grouped into bands by pool, LED from the live
  // vdev status, replace/offline/online actions for pooled disks. Native
  // enclosure data always takes priority when present.
  // 0.26.0 — /monitoring now reports `healthReasons` (SDK contract) for every
  // non-ok health: worst active alerts, OFFLINE/DEGRADED pools, partial core-
  // call failures. The UNM webapp shows them in the device status badge tooltip.
  // 0.27.0 — GPU inventory + live metrics: emits the generic `gpus[]` metric at
  // the inventory cadence from the appliance's own PCI-based `device.get_gpus`
  // (NVIDIA/AMD/Intel, incl. enabled iGPUs), enriched with live counters via
  // nvidia-smi / rocm-smi over the bound SSH slot when present. Gated by the new
  // `collectGpus` option so GPU-less appliances skip both the RPC and the probe.
  // 0.28.0 — Live container start times on the Containers page: probe requests
  // that carry a `names` selection (the webapp's fast transition probe) now also
  // return each selected container's REAL docker StartedAt via ONE batched
  // `docker inspect --format '{{.Name}}|{{.State.StartedAt}}' name…` — so the
  // Uptime column flips within seconds of a start/stop/restart instead of
  // waiting for the next inventory poll + SSH enrichment cycle (up to ~40 min).
  // The default page-wide probe stays a single `docker ps -a` with zero
  // per-container work. Container lifecycle intents (containers.restart / .start
  // / .stop) now also get the settle+inventory-refresh plan tail, so the DB
  // catches up right after the action settles.
  // 0.29.0 — canonical intent containers.image.set: change a container's image
  // tag or switch it to another image entirely. Custom apps are reconfigured via
  // app.update (the matched `image:` fields of their structured config are
  // rewritten and the app redeployed); catalog apps have no editable compose
  // config and are skipped with a note — version bumps stay on containers.upgrade.
  // 0.31.0 — Container software inventory (BOM): each running container's
  // installed packages are probed via `docker exec` over the bound SSH slot
  // (per-container, TTL-cached, background — /monitoring never blocks) and
  // reported as `installedPackages` rows with component=container for the CVE
  // tracker. Gated by the new `collectContainerPackages` option (default ON);
  // OFF = no SSH probe traffic + previously collected container package rows
  // are cleared.
  // 0.32.0 — workload access (app observability, capability 'workloadAccess'):
  // POST /workload/resolve (`docker inspect <locator>` over the bound SSH slot
  // → the shared SDK parseDockerInspect mapper) and POST /workload/exec
  // (READ-ONLY `docker exec <locator> <argv…>`, shell-quoted, non-TTY,
  // per-stream tail-cap 64 KB, caller timeoutMs default 10 s).
  // 0.33.0 — Plan 3 (app log tier-2): POST /workload/logs (`docker logs --tail
  // N [--since ts]`, merged streams, 256 KB tail-cap) and POST /workload/files
  // (rotation-aware stat+read inside the container namespace via docker exec
  // `sh -c`; inode reported for cursor bookkeeping). No app image is modified:
  // SSH/volume-side observation only.
  // 0.34.0 — Dataset-inventory robustness (TrueNAS 26.2+/27.x): pool.dataset.query
  // now requests an explicit property subset (query-options.extra.properties) and
  // opts out of user properties, so the middleware fetches exactly what the
  // Storage page consumes instead of the ~25-property default set (which on 27.x
  // also drags in the per-row ZFS-tiering hook). A failed dataset query no longer
  // wipes stored rows: the plugin reports metrics['storage.datasetInventoryError']
  // + a healthReason, and the API keeps dataset/zvol rows (pools stay
  // authoritative) until a poll succeeds. Timeouts surface without an in-poll
  // retry (30 s ceiling); fast failures retry once with a 10 s budget. Logic +
  // unit tests live in src/datasetQuery.ts.
  // 0.34.1 — VM uptime fast path: probe key `vmStates` entries now carry
  // `uptimeSeconds` — the REAL per-VM uptime from ONE batched `ps -o pid=,etimes=`
  // over the RUNNING QEMU pids of the same vm.query (the TrueNAS API exposes no
  // VM uptime; the process start time IS the boot time — same trick as
  // containerStates' startedAt). The VMs page derives the boot instant from it,
  // so a restart flips the Uptime column in ~3 s instead of waiting for the
  // 15-minute enrichment wave. Absent without an ssh slot / when nothing runs.
  version: '0.34.1',
  vendors: ['truenas'],
  capabilities: ['monitoring', 'configuration', 'planning', 'deviceState', 'ssh', 'probe', 'filesystem', 'sshConsole', 'updates', 'quickActions', 'workloadAccess'],
  // Workload-access descriptor: resolve + exec + logs + files served over the
  // appliance's bound SSH slot (read paths — no plan/2FA; exec is READ-ONLY by
  // contract, gated by the API's appExecHealthEnabled setting; files reads are
  // confined to the container's own mount namespace by docker exec).
  workloadAccess: { resolve: true, logs: true, files: true, exec: true },
});

// Instance-scoped state store (SDK, DB-backed) — file-tail cursors + throttle
// stamps live here so a container rebuild never re-baselines watched files.
const pluginStateStore = createPluginStateStore(identity);

/**
 * The options this plugin exposes for configuration. Declared in /discover so
 * the API can persist + validate user-set values and the webapp can render a
 * generic form — this plugin never stores settings itself; it receives them on
 * every call via the `x-unm-settings` header (see readSettings()).
 */
const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'transport',
    label: 'Transport',
    type: 'string' as const,
    default: 'auto',
    enumOptions: ['auto', 'http', 'https'],
    description:
      'How to reach the appliance. auto = HTTPS with self-signed certificates accepted (default — TrueNAS ships a self-signed cert out of the box). https = force TLS. http = plaintext HTTP.',
  },
  {
    key: 'httpsPort',
    label: 'HTTPS port',
    type: 'integer' as const,
    default: 443,
    min: 1,
    max: 65535,
    description:
      "TCP port of the appliance's HTTPS management UI / WebSocket API. Used when the management address carries no explicit port (an explicit https://host:<port> always wins). Also the port certificate pinning verifies against.",
  },
  {
    key: 'httpPort',
    label: 'HTTP port',
    type: 'integer' as const,
    default: 80,
    min: 1,
    max: 65535,
    description: "TCP port of the appliance's plain-HTTP management UI (used when transport is http or auto falls back to it).",
  },
  {
    key: 'sshPort',
    label: 'SSH port',
    type: 'integer' as const,
    default: 22,
    min: 1,
    max: 65535,
    description:
      "TCP port of the appliance's SSH daemon. Used for container/VM enrichment, live probes, the filesystem browser and the interactive console when the management address carries no explicit port.",
  },
  {
    key: 'timeoutMs',
    label: 'Request timeout (ms)',
    type: 'integer' as const,
    default: 5000,
    min: 500,
    max: 60000,
    description: 'Per-request timeout for TrueNAS API calls. The whole poll must fit the API\'s ~30 s monitoring budget (slow inventory RPCs like pool.dataset.query get a dedicated 20 s per-call timeout).',
  },
  {
    key: 'apiKeyUsername',
    label: 'API key owner username',
    type: 'string' as const,
    default: 'root',
    description:
      "Username that owns the bound API key. TrueNAS 26+ requires it for API-key login (auth.login_ex API_KEY_PLAIN). Only used when an API key slot is bound.",
  },
  {
    key: 'logToApi',
    label: 'Send logs to UNM',
    type: 'boolean' as const,
    default: true,
    description:
      'Ship structured log entries (poll failures, auth errors) to the UNM API for the device Logs view. Disable to keep logging container-local only.',
  },
  {
    key: 'notifyAlerts',
    label: 'Mirror alerts to notification center',
    type: 'boolean' as const,
    default: true,
    description:
      'Push active TrueNAS alerts (alert.list) into the UNM notification center. Alerts that disappear are auto-resolved.',
  },
  {
    key: 'collectApps',
    label: 'Enable App/Container collection',
    type: 'boolean' as const,
    default: true,
    description:
      'Collect installed Apps (app.query) and their containers for the Containers page — including background enrichment (per-app static IPs via app.config, real MACs/IPs/start times via docker inspect over SSH). Disable on hosts whose containers are monitored by another plugin (e.g. the generic Docker plugin): no container RPC traffic is sent to the appliance and previously collected rows are cleared.',
  },
  {
    key: 'collectVms',
    label: 'Enable VM collection',
    type: 'boolean' as const,
    default: true,
    description:
      'Collect virtual machines (vm.query) for the VMs page — including their NIC MAC addresses (inserted into the Hosts page with source "VM") and live guest IPs via `virsh domifaddr` over SSH when an ssh slot is bound. Disable on hosts whose VMs are monitored by another plugin: no vm.query RPC traffic is sent to the appliance and previously collected rows are cleared.',
  },
  {
    key: 'collectGpus',
    label: 'Collect GPU data',
    type: 'boolean' as const,
    default: true,
    description:
      "Enumerate GPUs (NVIDIA / AMD / Intel, incl. enabled iGPUs) via the appliance's own PCI inventory and read live counters over SSH when a slot is bound. Disable on GPU-less appliances to skip the probe entirely.",
  },
  {
    key: 'collectContainerPackages',
    label: 'Collect container software inventory (BOM)',
    type: 'boolean' as const,
    default: true,
    description:
      "Probe each RUNNING container's installed packages via `docker exec` over the bound SSH slot and report them to the CVE tracker with component=container. Background + TTL-cached per container (6 h) so steady-state polls cost nothing; requires a bound SSH secret — without one this is a no-op. Disable to stop the probe traffic entirely: previously collected container package rows are cleared.",
  },
  {
    key: 'uploadViaSftp',
    label: 'Upload files via SFTP',
    type: 'boolean' as const,
    default: true,
    description:
      'Stream file-repo uploads (e.g. ISOs for VM CD-ROM attach) over the bound SSH slot instead of the appliance\'s /_upload HTTP endpoint — bypassing middlewared/nginx entirely, which stalls on some appliances (uploads killed after ~60 s, 0-byte files). Requires a bound "SSH" secret; without one the HTTP path is used. Disable to force the classic /_upload path.',
  },
  {
    key: 'logSources',
    label: 'Log file sources (one per line)',
    type: 'string' as const,
    multiline: true,
    default: '',
    description:
      'Plain log files on the appliance to tail rotation-aware and push into UNM\'s security-events pipeline — for logs that never reach stdout or the journal. One source per line: <absolute-path-or-glob> [label] [level]. Globs (* and recursive **) are expanded over SSH, so subdirs scale: /var/log/apps/**/*.log app-logs, /var/log/middlewared.log middleware error. Compressed archives (.gz/.xz/…) and binary files are skipped automatically — broad patterns like /var/log/*.log are safe; large files only ever contribute their newest lines or capped byte ranges per read. Empty = disabled.',
  },
  {
    key: 'logTailIntervalMs',
    label: 'Log tail read interval (ms)',
    type: 'integer' as const,
    default: 300_000,
    min: 10_000,
    max: 86_400_000,
    description:
      'Minimum time between log-file reads per appliance. New lines are delayed by up to one interval on quiet hosts; in return busy appliances stay free of stat/tail churn between reads.',
  },
  {
    key: 'logTailBaselineLines',
    label: 'Log tail baseline lines',
    type: 'integer' as const,
    default: 200,
    min: 1,
    max: 5_000,
    description:
      'When a file is first seen (or rotated), only its newest N lines are ingested — older content is skipped and the cursor starts at EOF.',
  },
];

// ---------------------------------------------------------------------------
// Metric descriptors — static part advertised in /discover. The webapp renders
// from these; dynamic ones (pools table rows, error text) are echoed per poll.
// ---------------------------------------------------------------------------

const POOL_TABLE_COLUMNS = ['name', 'status', 'size', 'used', 'free', 'scrub'];

function buildMetricDescriptors(): MetricDescriptor[] {
  return [
    gaugeMetric('system.cpuLoad', 'CPU Load (1-min avg)', { unit: '%', min: 0, max: 100, group: 'System', summary: true }),
    { key: 'system.memoryTotal', label: 'Memory Total', type: 'number', visualization: 'text', unit: 'bytes', format: 'bytes', group: 'System' },
    gaugeMetric('storage.poolUsedPct', 'Pool Usage (all pools)', { unit: '%', min: 0, max: 100, group: 'Storage', summary: true }),
    // Canonical contract (docs/PLUGIN-DEVELOPMENT.md §5): running software version
    // under system.swVersion on every poll — the Devices page column reads this.
    textMetric('system.swVersion', 'Software version', { group: 'System' }),
    textMetric('system.hostname', 'Hostname', { group: 'System', intervalMs: INVENTORY_INTERVAL_MS }),
    textMetric('system.model', 'Model', { group: 'System', intervalMs: INVENTORY_INTERVAL_MS }),
    textMetric('system.serialNumber', 'Serial Number', { group: 'System', intervalMs: INVENTORY_INTERVAL_MS }),
    { key: 'system.uptime', label: 'Uptime', type: 'number', visualization: 'text', unit: 's', format: 'duration', group: 'System', intervalMs: INVENTORY_INTERVAL_MS },
  ];
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Human-readable byte size ("8.0 TB") for pre-formatted table cells. */
function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let v = bytes;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

/** Seconds → "15d 4h" / "3h 12m" / "45s" (duration format the webapp understands). */
function formatUptime(totalSeconds: number): string {
  if (!Number.isFinite(totalSeconds) || totalSeconds < 0) return '—';
  const d = Math.floor(totalSeconds / 86400);
  const h = Math.floor((totalSeconds % 86400) / 3600);
  const m = Math.floor((totalSeconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m`;
  return `${Math.floor(totalSeconds)}s`;
}

/** Extracts the effective transport option from injected settings. */
function transportOf(settings: Record<string, unknown>): TruenasTransport {
  const t = settings.transport;
  return typeof t === 'string' && ['auto', 'http', 'https'].includes(t) ? (t as TruenasTransport) : 'auto';
}

/** Extracts the configured endpoint ports from injected settings (defaults 443/80). */
function portsOf(settings: Record<string, unknown>): { httpsPort?: number; httpPort?: number } {
  const hp = resolveHttpsPort(settings.httpsPort);
  const tp = resolveHttpPort(settings.httpPort);
  return { httpsPort: hp !== 443 ? hp : undefined, httpPort: tp !== 80 ? tp : undefined };
}

/** Extracts the configured SSH port from injected settings (default 22). */
function sshPortOf(settings: Record<string, unknown>): number {
  return resolveSshPort(settings.sshPort);
}

/**
 * Per-host client cache — the WebSocket transport keeps ONE authenticated
 * socket per appliance, so we must NOT create a fresh client (and thus a new
 * handshake + login exchange) on every 30 s poll. Keyed by host+transport+port.
 */
const clientCache = new Map<string, TruenasClient>();

// --- Certificates (capability: cross-device Certificates page) -----------------
// Certificate rows are probed on a slower cadence than the inventory RPCs — they
// change rarely and each probe opens fresh TLS/SSH connections to the appliance.
const CERT_TTL_MS = 10 * 60_000;
const certCache = new TtlCache<CertificateRow[]>({ isFresh: (v) => Array.isArray(v) });

// Certificate pinning — one process-wide guard for every credential-bearing
// entry point. Strict mode + a known fingerprint MISMATCH throws before any
// credentials are transmitted; unknown endpoints are TOFU-accepted and land in
// UNM's inventory via the `certificates` metric.
const assertPinned = createPinningGuard();

/** TEMP DEBUG (log-once): hosts+methods whose storage-extra outcome was already logged. */
const storageDebugLogged = new Set<string>();
// Last-seen dataset-inventory error per host — drives TRANSITION-only logging
// to the API log store (see the collectInventory block): a persistently
// failing pool.dataset.query logs once per distinct error, not once per poll.
const datasetErrState = new Map<string, string>();

function getClient(
  host: string,
  transport: TruenasTransport,
  timeoutMs: number,
  ports?: { httpsPort?: number; httpPort?: number }
): TruenasClient {
  const key = `${host}|${transport}|${ports?.httpsPort ?? ''}|${ports?.httpPort ?? ''}`;
  let c = clientCache.get(key);
  if (!c) {
    c = new TruenasClient(host, transport, timeoutMs, ports);
    clientCache.set(key, c);
  }
  return c;
}

/** Human-readable message from an unknown rejection reason. */
function errMsg(e: unknown): string {
  if (e instanceof Error) return e.message;
  return String(e);
}

/**
 * One JSON-RPC call with a single retry on TRANSIENT transport failures — the
 * per-call timeout AND "session unresponsive" (the appliance's shared WebSocket
 * drops under load, e.g. right after bulk app actions or while a pool is
 * degraded). Bulk reads (app.query / app.image.query) exceed the default 5 s
 * budget on busy boxes with hundreds of apps/images; without this retry one
 * slow cycle silently omits containers[]/images[] — and by contract the whole
 * updates[] key too. The retry gets a dedicated 15 s round-trip budget (same as
 * callWithRetry in actions.ts); non-transient errors (auth, method errors) are
 * surfaced immediately. Worst case adds ~20 s to one batch member — inside the
 * API's 30 s /monitoring budget since the rest of the batch runs in parallel.
 */
async function inventoryCall<T>(client: TruenasClient, creds: TruenasCredentials, method: string, params: unknown[]): Promise<T> {
  try {
    return await client.call<T>(method, params, creds);
  } catch (e) {
    if (!(e instanceof TruenasRpcError) || !/timed out|unresponsive/i.test(e.message)) throw e;
    return await client.call<T>(method, params, creds, 15_000);
  }
}

/**
 * Resolves the credentials for one poll. The assignment's primary secret is a
 * `usernamePassword` type (fields at top level of `credentials`); an optional
 * bound credential slot named `apiKey` (secret type `apiKey`) takes precedence
 * when set — TrueNAS API keys are the vendor-recommended integration credential
 * and avoid storing appliance passwords. TrueNAS 26+ requires the key's owner
 * username for API-key login; it comes from the `apiKeyUsername` option.
 */
function resolveCredentials(
  creds: Record<string, unknown> | undefined,
  apiKeyUsername: string
): { creds?: TruenasCredentials; error?: string } {
  const c = creds && typeof creds === 'object' ? creds : {};
  // Optional API-key slot (decrypted fields arrive under credentials.slots.apiKey).
  const slots = c['slots'] as Record<string, Record<string, string>> | undefined;
  const keySlot = slots?.['apiKey'];
  if (keySlot && typeof keySlot === 'object') {
    const apiKey = pickString(keySlot, ['apiKey']);
    if (apiKey) return { creds: { kind: 'apiKey', username: apiKeyUsername || undefined, apiKey } };
  }
  // Primary username/password secret.
  const username = pickString(c, ['username']);
  const password = pickString(c, ['password']);
  if (username && password) return { creds: { kind: 'password', username, password } };
  return { error: 'No credentials — assign a Username/Password secret (or an API key slot) to this device' };
}

// ---------------------------------------------------------------------------
// Structured logs shipped to the API (see docs/PLUGIN-DEVELOPMENT.md, Logging).
// Emission is gated per call by the `logToApi` option via setEnabled().
// ---------------------------------------------------------------------------
const logger = createPluginLogger(identity);

// Notification-center pushes for appliance-level events (alert.list diffing).
// Gated per call by the `notifyAlerts` option, same pattern as logging.
const notifier = createNotifier(identity);

/**
 * Per-host snapshot of the last-seen ACTIVE alerts — used to diff alert.list
 * across polls so each alert notifies ONCE (dedupeKey upsert keeps it live)
 * and is resolved when it disappears. Keyed by host; values are dedupe keys.
 */
const knownAlertsByHost = new Map<string, Set<string>>();

// ---------------------------------------------------------------------------
// Interactive SSH console (/console WebSocket, capability 'sshConsole').
// The webapp's DeviceDetail "Shell" button, the Containers page per-container
// consoles and the VMs page per-VM serial consoles drive this: a full xterm.js
// terminal that talks to the appliance like PuTTY would. Three attach modes via
// the plugin-owned `context`:
//   { kind: 'host' }                        → login shell on the host (openShell)
//   { kind: 'container', name?, service? }  → docker exec -it into a container;
//                                             the docker NAME is resolved live from
//                                             `docker ps` against candidate names
//                                             (the webapp knows compose service
//                                             names, not necessarily docker names).
//   { kind: 'vm-serial', name }             → virsh console <uuid> — the guest's
//                                             PTY-backed serial0. The VM NAME is
//                                             resolved to its libvirt domain UUID
//                                             via vm.query (SCALE names domains by
//                                             uuid, not by name); the shared
//                                             socket-detection preamble finds
//                                             TrueNAS's non-standard libvirt sock.
// Requires a bound ssh slot (vm-serial additionally needs the primary credential
// for the one-shot vm.query). The SDK's makeConsoleUpgrade handles the WS protocol
// (binary = raw I/O, text = control JSON); this plugin only maps context → session.
// ---------------------------------------------------------------------------

/** Process-wide terminal connection pool — one authenticated SSH conn per host+user,
 *  shared by ALL concurrent consoles to that appliance (each console opens its own channel). */
const termPool = createTerminalPool();
process.on('SIGTERM', () => termPool.closeAll());
process.on('SIGINT', () => termPool.closeAll());

/** Opens an interactive session for one console hello frame. */
async function openConsoleSession(
  host: string,
  sshCreds: SshCredentials,
  context: Record<string, unknown> | undefined,
  sshPort = 22,
  settings?: Record<string, unknown>,
  mgmtAddress?: string,
  rawCredentials?: Record<string, unknown>
): Promise<SshTerminalSession> {
  // UNM certificate pinning — resolves the freshest trusted fingerprint at
  // handshake time (pooled sessions outlive single requests). A mismatch
  // rejects the handshake BEFORE any auth message is sent.
  const conn = await termPool.get(host, sshPort, sshCreds, { hostKeyVerifier: dynamicSshHostVerifier(host, sshPort) });
  const ctx: Record<string, unknown> = context ?? {};
  const kind = typeof ctx['kind'] === 'string' ? (ctx['kind'] as string) : '';

  if (kind === 'container') {
    // Candidate docker names: explicit `name` first, then the compose service name
    // and the `<app>-<service>` convention TrueNAS uses for multi-container apps.
    const candidates = [pickString(ctx, ['name']), pickString(ctx, ['service'])].filter((c): c is string => !!c);
    const svc = pickString(ctx, ['service']);
    if (svc) {
      // The webapp sends the app name too when it differs — try `<app>-<svc>` as well.
      const app = pickString(ctx, ['app']);
      if (app && app !== svc) candidates.push(`${app}-${svc}`);
    }

    // Resolve the real docker name with ONE `docker ps -a` over the plugin's shared
    // (non-PTY) exec pool — clean output, no terminal artifacts. The dynamic host-key
    // verifier pins the SSH handshake against UNM's inventory before auth.
    const probeClient = await sshPool.get(host, sshPort, sshCreds, { hostKeyVerifier: dynamicSshHostVerifier(host, sshPort) });
    const listingRes = await probeClient.exec(`docker ps -a --format '{{.Names}}' 2>/dev/null`, sshCreds);
    const names = new Set(listingRes.stdout.split('\n').map((l) => l.trim()).filter(Boolean));
    const dockerName = candidates.find((c) => names.has(c)) ?? null;
    if (!dockerName) {
      throw new Error(`Container not found on the appliance (tried: ${candidates.join(', ') || 'no name given'})`);
    }

    // `docker exec -it <name> /bin/sh` — the outer SSH PTY is what makes docker's
    // `-t` work; resize propagates through both layers. /bin/sh exists in (nearly)
    // every image that ships a shell at all; images without one surface docker's
    // own error on the terminal, which is the honest answer.
    return conn.openExec(`docker exec -it ${dockerName} /bin/sh`, sshCreds);
  }

  if (kind === 'vm-serial') {
    // Guest serial console — attach to the libvirt domain's PTY-backed serial0
    // (every TrueNAS VM gets `-chardev pty,id=charserial0` on its QEMU cmdline,
    // verified live). TrueNAS SCALE names its domains by UUID, NOT by VM name
    // (verified: `virsh list` shows uuids; the middleware's vm.get_console return
    // value is a QEMU device id, not a domain), so resolve name → uuid over the
    // appliance RPC first — same primary-credential path as /probe's uuid map.
    const name = pickString(ctx, ['name']);
    if (!name) throw new Error('vm-serial context requires a "name"');

    let domainUuid: string | null = null;
    try {
      const apiKeyUsername = typeof settings?.['apiKeyUsername'] === 'string' ? (settings['apiKeyUsername'] as string).trim() : '';
      const credRes = resolveCredentials(rawCredentials, apiKeyUsername);
      if (!credRes.creds) throw new Error(credRes.error ?? 'Missing appliance credentials — cannot resolve the VM');
      // Full host:port for the RPC socket (sshHostOf strips it — wrong here).
      const rpcHost = mgmtAddress ? applianceHost(mgmtAddress) : '';
      if (!rpcHost) throw new Error('Missing management address');
      const client = getClient(rpcHost, transportOf(settings ?? {}), 10_000, portsOf(settings ?? {}));
      await client.login(credRes.creds);
      const rawVms = await client.call<Record<string, unknown>[]>('vm.query', [], credRes.creds, 8_000);
      const vm = (rawVms ?? []).find((v) => pickString(v, ['name']) === name);
      if (!vm) throw new Error(`VM "${name}" not found on this appliance`);
      domainUuid = pickString(vm, ['uuid']) ?? null;
    } catch (e) {
      // Wrap so the terminal shows ONE clear line instead of a raw RPC/transport error.
      throw new Error(e instanceof Error ? `Serial console unavailable: ${e.message}` : String(e));
    }
    if (!domainUuid || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(domainUuid)) {
      throw new Error(`VM "${name}" has no libvirt uuid — cannot attach a serial console`);
    }

    // The shared socket-detection preamble finds TrueNAS's non-standard libvirt
    // socket (stock virsh hardcodes /var/run/libvirt, which doesn't exist on
    // SCALE). A stopped guest has no live PTY — virsh fails fast and the error
    // surfaces on the terminal; the webapp disables the button for STOPPED rows.
    const cmd = [buildVirshPreamble(), `run_virsh console ${domainUuid}`].join('\n');
    return conn.openExec(cmd, sshCreds);
  }

  // Default (and kind: 'host') — a plain login shell on the appliance.
  return conn.openShell(sshCreds);
}

/** The WebSocket upgrade handler createPluginServer attaches to its HTTP server. */
const consoleUpgrade = makeConsoleUpgrade({
  expectedApiKey: () => process.env.PLUGIN_API_KEY ?? null,
  path: '/console',
  onOpen: async (hello) => {
    const host = sshHostOf(hello.managementAddress);
    if (!host) throw new Error('Missing management address');
    // Only the bound ssh slot counts — the primary username/password must NOT be reused.
    const sshCreds = resolveSshCredentials(hello.credentials as Record<string, unknown> | undefined, { slotOnly: true });
    if (!sshCreds) throw new Error('No SSH credential bound — console unavailable');
    // Configured SSH port (plugin option `sshPort`, default 22) — delivered by
    // the API in the console hello frame so a per-device override is honored.
    const sshPort = resolveSshPort(hello.settings?.['sshPort']);
    setHostSshPort(host, sshPort);
    return openConsoleSession(
      host,
      sshCreds,
      hello.context,
      sshPort,
      hello.settings,
      // The vm-serial kind resolves name → libvirt uuid over the appliance RPC —
      // that needs the PRIMARY credential (username/password or API key), which
      // rides the hello frame's credentials body exactly like /monitoring.
      hello.managementAddress,
      hello.credentials as Record<string, unknown> | undefined,
    );
  },
});

/** Quick actions propagated to the Devices page "Device Actions" column. */
const QUICK_ACTIONS: QuickAction[] = [
  {
    id: 'webui',
    label: 'Web UI',
    description: "Open the appliance's management web interface in a new tab",
    iconPath: '/icons/truenas.svg',
    kind: 'url',
    url: {},
  },
  {
    id: 'shell',
    label: 'Shell',
    description: 'Interactive SSH shell on the host (requires a bound SSH credential)',
    iconPath: '/icons/truenas.svg',
    kind: 'shell',
  },
  {
    id: 'files',
    label: 'Files',
    description: "Browse the appliance's filesystem over SFTP (requires a bound SSH credential)",
    iconPath: '/icons/truenas.svg',
    kind: 'files',
  },
];

/** Ready-made automation rule drafts — served by GET /automations/templates. */
const AUTOMATION_TEMPLATES: AutomationTemplate[] = [
  {
    id: 'daily-config-backup',
    name: 'Daily config backup (03:00)',
    description:
      "Every day at 03:00, download the appliance's full configuration database (config.save) of every TrueNAS SCALE system managed by this plugin into UNM's central file repository — read-only on the appliance. Adjust the time or scope before saving.",
    draft: {
      name: 'Daily config backup — TrueNAS SCALE',
      description: 'Fleet-wide scheduled config backup (read-only) via config.backup.download.',
      enabled: true,
      cooldownSec: 3600,
      triggers: [{ id: 't-sched', type: 'schedule', schedule: { kind: 'dailyAt', time: '03:00' } }],
      actions: [
        // Empty scope = every device; the engine narrows it to devices this plugin is assigned to.
        { id: 'a-backup', type: 'intent', pluginId: PLUGIN_UUID, actionId: 'config.backup.download', devices: {} },
      ],
    },
  },
];

/**
 * Health-check catalog (device-health-catalog §7) — declared in /discover and
 * persisted by the API on the plugin row; override rules bind to these ids.
 * The ids are a contract: never rename without a migration note.
 *
 * `appliance-alerts` is deliberately ONE check for the whole alert loop: the
 * alert `klass` is appliance-supplied (no stable literal to bind per-alert
 * checks to), so the loop itself is the stable unit and the check reports the
 * worst active alert. Replication-specific muting, if ever needed, goes
 * through the pattern dimension, not a catalog id.
 */
const HEALTH_CHECK_CATALOG: HealthCheckDescriptor[] = [
  {
    id: 'api-reachability',
    label: 'TrueNAS API reachability',
    description:
      'All three core API calls (system.info, pool.query, alert.list) failed — the appliance is unreachable or rejecting credentials.',
    defaultSeverity: 'critical',
  },
  {
    id: 'pool-offline',
    label: 'Pool offline',
    description: 'A storage pool reports OFFLINE — its data is inaccessible.',
    defaultSeverity: 'critical',
  },
  {
    id: 'pool-state',
    label: 'Pool state',
    description:
      'A storage pool is DEGRADED or FAULTED (kept separate from pool-offline so muting degradation can never hide an offline pool).',
    defaultSeverity: 'warning',
  },
  {
    id: 'appliance-alerts',
    label: 'Appliance alerts',
    description: 'Active TrueNAS alerts (SMART, replication, …), reported worst-of over the alert loop.',
    defaultSeverity: 'critical',
  },
  {
    id: 'monitoring-partial',
    label: 'Monitoring partial',
    description: 'At least one core API call failed while others succeeded — metrics may be incomplete.',
    defaultSeverity: 'warning',
  },
  {
    id: 'dataset-inventory',
    label: 'Dataset inventory',
    description: 'pool.dataset.query failed — dataset rows may be stale until a later poll succeeds.',
    defaultSeverity: 'warning',
  },
];

// Pre-wired app: cors + json + /healthz + /discover (+ static icons, mDNS on
// listen) come from @unm/plugin-sdk — this file only registers its own routes.
const server = createPluginServer({
  identity,
  logTag: 'ix-truenas-plugin',
  // Interactive SSH console (capability 'sshConsole') — WS upgrades for /console.
  wsUpgrade: consoleUpgrade,
  // Filesystem writes (POST /filesystem op=write) carry base64 file contents —
  // allow up to ~10 MiB of inbound JSON so a user can upload files that size.
  jsonLimit: '12mb',
  // Static icon assets, advertised in /discover and fetched by the API's icon proxy.
  iconsDir: path.join(__dirname, '../../icons'),
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset) — referenced from discovery.deviceSupport.
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    // Primary secret type for device credentials (username/password login).
    requiredSecretType: 'usernamePassword',
    // Optional second credential: a TrueNAS API key used INSTEAD of the
    // username/password when bound to this slot. The webapp renders slot
    // selectors automatically from this descriptor.
    credentialSlots: [
      {
        name: 'apiKey',
        secretType: 'apiKey',
        required: false,
        description:
          'Optional TrueNAS API key — used instead of username/password when set (recommended). TrueNAS 26+ also needs the owner username from the "API key owner username" option.',
      },
      {
        name: 'ssh',
        secretTypes: ['usernamePassword', 'sshKeyPair'],
        required: false,
        description:
          'Optional SSH access for per-container details (real MAC addresses, live IPs and start times via docker inspect), the filesystem browser (browse/edit dataset contents + container volume mounts over SFTP) AND the interactive web console (a full shell on the host or inside a container — like TrueNAS\' own web terminal). Unbound = containers keep showing compose-config data only and the Browse/Shell buttons stay hidden.',
      },
    ],
    metrics: buildMetricDescriptors(),
    options: PLUGIN_OPTIONS,
    // The full action catalog (single-device actions) — persisted by the API
    // and validated against /config dispatches + state action refs.
    actions: actionRegistry.listCatalog(),
    modules: actionRegistry.listModules(),
    // Quick actions for the Devices page "Device Actions" column. The web-UI URL
    // is resolved by THIS plugin (scheme follows transport, port = httpsPort);
    // shell/files reuse the existing console + filesystem dialogs.
    quickActions: QUICK_ACTIONS,
    iconUrl: '/icons/truenas.svg',
    // License/help/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: IX_TRUENAS_DEVICE_SUPPORT,
    automationTemplates: AUTOMATION_TEMPLATES,
    healthChecks: HEALTH_CHECK_CATALOG,
  },
});
const app = server.app;

// POST /quick-action — resolve a kind:'url' quick action into the management web-UI
// URL. The plugin owns all URL knowledge; no credentials are transmitted.
app.post('/quick-action', quickActionHandler(async (body, req) => {
  const settings = readSettings(req, PLUGIN_OPTIONS);
  const qa = QUICK_ACTIONS.find((q) => q.id === body.actionId && q.kind === 'url');
  if (!qa) throw new Error(`Unknown url quick action: ${body.actionId}`);
  return {
    url: buildWebUiUrl(body.managementAddress, {
      webUiPort: resolveHttpsPort(settings.httpsPort),
      scheme: typeof settings.transport === 'string' && settings.transport === 'http' ? 'http' : 'https',
    }, qa.url?.path),
  };
}, 'truenas-plugin'));

// ---------------------------------------------------------------------------
// POST /monitoring — the telemetry worker polls every ~30 s (10 s budget).
// Three CORE documented calls in parallel: system.info (CPU load, memory total,
// inventory text) + pool.query (pools table + aggregate usage)
// + alert.list (active alerts drive health). Plus best-effort extras that never
// affect health: interface.query (networks inventory), staticroute.query
// (routes inventory; per-interface `static_routes` fallback on older releases)
// and system.dmidecode_info (board serial/model). All fields are taken from the
// appliance's own API docs — no undocumented surfaces.
// ---------------------------------------------------------------------------

interface PoolRow {
  name: string;
  status: string;
  sizeBytes?: number;
  usedBytes?: number;
  freeBytes?: number;
  scrubState?: string;
}

/** Maps one raw pool.query entry to a normalized row (defensive field reads). */
function parsePool(p: Record<string, unknown>): PoolRow {
  const name = pickString(p, ['name']) ?? 'unknown';
  const statusRaw = pickString(p, ['status', 'state']);
  const sizeBytes = pickNumber(p, ['size', 'size_bytes']);
  const allocBytes = pickNumber(p, ['allocated', 'alloc', 'used', 'used_bytes']);
  const freeBytes = pickNumber(p, ['free', 'available', 'free_bytes']);
  // Scrub/scan state: v26 pool.query returns a `scan` object ({function, state,
  // percentage, ...}); older releases used a string `scrub_state`. Handle both.
  let scrubState: string | undefined;
  const scan = p['scan'];
  if (scan && typeof scan === 'object') {
    const s = pickString(scan as Record<string, unknown>, ['state']);
    const fn = pickString(scan as Record<string, unknown>, ['function']);
    scrubState = s ? `${fn ?? ''} ${s}`.trim() : undefined;
  } else if (typeof p['scrub_state'] === 'string') {
    scrubState = p['scrub_state'];
  }

  return {
    name,
    status: statusRaw ? statusRaw.toUpperCase() : 'UNKNOWN',
    sizeBytes,
    usedBytes: allocBytes ?? (sizeBytes !== undefined && freeBytes !== undefined ? sizeBytes - freeBytes : undefined),
    freeBytes,
    scrubState,
  };
}

/** Maps one raw alert.list entry to its severity (INFO/WARNING/CRITICAL). */
function parseAlertSeverity(a: Record<string, unknown>): string {
  const sev = pickString(a, ['severity', 'level']);
  return sev ? sev.toUpperCase() : 'INFO';
}

/**
 * Formats an alert's text with its args. TrueNAS ≥ 25 ships `text` as a Python
 * template ("Replication "%(name)s" failed: %(message)s.") — the appliance web
 * UI substitutes `args` client-side; we do the same so UNM surfaces (status
 * tooltip, notification center) never show raw placeholders.
 */
function formatAlertText(a: Record<string, unknown>): string {
  const text = pickString(a, ['text']) ?? '';
  if (!text.includes('%(')) return text;
  const args = a['args'];
  if (!args || typeof args !== 'object') return text;
  try {
    // Unknown keys keep their original placeholder — never fabricate values.
    return text.replace(/%\((\w+)\)s/g, (m, key: string) => {
      const v = (args as Record<string, unknown>)[key];
      return v === undefined ? m : String(v);
    });
  } catch {
    return text;
  }
}

// ---------------------------------------------------------------------------
// Storage inventory (cross-device Storage page): `filesystems[]` + `disks[]`
// metrics. Pools come from pool.query (already polled); datasets + zvols from
// pool.dataset.query; physical disks from disk.query (+ boot-pool members via
// boot.get_disks, legacy system.datastore fallback). All three extras are
// best-effort — their failure does NOT count toward health.
// ---------------------------------------------------------------------------

/** One row of the filesystems inventory (shape consumed by the API's ingestInventory). */
interface FsRow {
  name: string;
  type: 'zfs-pool' | 'zfs-dataset' | 'zfs-zvol' | 'usb' | 'other';
  mountpoint?: string | null;
  sizeBytes?: number | null;
  usedBytes?: number | null;
  freeBytes?: number | null;
  status?: string;
  parent?: string | null;
  /** Plugin-specific details (ZFS dataset props, ...) — stored in the API's
   * `extra` JSON column for expandable rows + future config/state endpoints. */
  extra?: Record<string, unknown>;
}

/** One row of the disks inventory (shape consumed by the API's ingestInventory). */
interface DiskRow {
  name: string;
  model?: string | null;
  serial?: string | null;
  capacityBytes?: number | null;
  rotationRate: 'hdd' | 'ssd' | 'flash' | 'unknown';
  health?: string;
  poolName?: string | null;
  /** Plugin-specific details (temperature, power state) — stored in the API's
   * `extra` JSON column for later config/state use. */
  extra?: Record<string, unknown>;
}

/** ZFS dataset properties worth propagating for the Storage page's expandable
 * rows and later config/state endpoints (quota management, mount control, ...). */
const DATASET_EXTRA_PROPS = [
  'used', 'referenced', 'usedbydataset', 'usedbychildren', 'usedbysnapshots',
  'quota', 'reservation', 'volsize',
  'compression', 'compressratio',
  'mounted', 'readonly', 'atime', 'sync', 'xattr',
  'creation', 'origin',
] as const;

/** True for system-managed datasets the UI hides from users (boot pool,
 * sysdataset, apps/container internals) — mirrors middleware's INTERNAL_DATASETS. */
function isInternalDataset(name: string): boolean {
  if (name === '.system' || name.startsWith('.system/')) return true;
  for (const p of ['ix-applications', 'ix-apps']) {
    if (name === p || name.startsWith(`${p}/`) || name.includes(`/${p}`)) return true;
  }
  // Boot pool: `boot-pool` on modern releases, `freenas-boot` on legacy ones.
  for (const bp of ['boot-pool', 'freenas-boot']) {
    if (name === bp || name.startsWith(`${bp}/`)) return true;
  }
  return false;
}

/** Reads one ZFS property from a pool.dataset.query entry. Modern TrueNAS
 * (25.10+/26) FLATTENS properties to top-level keys; older releases nest them
 * under `properties`. Both shapes are handled: {value, parsed?, rawvalue?}
 * objects and plain scalars. Returns the canonical value (`value`) plus a
 * distinct human-readable variant (`parsed`) when one exists — for size props
 * that is bytes + "5 GB", which downstream stores as extra[key] / extra[key+'Parsed']. */
function propOf(d: Record<string, unknown>, key: string): { value?: unknown; parsed?: unknown } | undefined {
  const nested = (d['properties'] as Record<string, unknown> | undefined)?.[key];
  if (nested !== undefined) {
    // Legacy shape — property lives under `properties`. Either an object
    // ({value, parsed?}) or a plain scalar (e.g. mountpoint string).
    if (typeof nested === 'object' && nested !== null) {
      const n = nested as Record<string, unknown>;
      return { value: n['value'], parsed: n['parsed'] };
    }
    return { value: nested };
  }
  const flat = d[key];
  if (flat !== undefined) {
    // Flattened shape — size props carry bytes in `parsed`, human text as the field.
    if (typeof flat === 'object' && flat !== null) {
      const f = flat as Record<string, unknown>;
      const v = f['value'];
      const p = f['parsed'];
      // Canonical value: prefer an explicit numeric `value`, else bytes in `parsed`.
      if (typeof v === 'number') return { value: v, parsed: typeof p === 'string' ? p : undefined };
      if (typeof p === 'number') return { value: p, parsed: typeof v === 'string' ? v : undefined };
      return { value: v ?? p, parsed: typeof p === 'string' && p !== v ? p : undefined };
    }
    // Plain scalar (e.g. mountpoint string, compression "lz4", readonly bool).
    return { value: flat };
  }
  return undefined;
}

/** Numeric bytes from a property (prefers `parsed` — the real number). */
function propBytes(d: Record<string, unknown>, key: string): number | null {
  const p = propOf(d, key);
  if (!p) return null;
  for (const v of [p.parsed, p.value]) {
    if (typeof v === 'number' && Number.isFinite(v)) return v;
  }
  return null;
}

/** Maps one raw pool.dataset.query entry to a filesystem row. Pools themselves,
 * snapshots and system-managed datasets are excluded — pools already have their
 * own rows from pool.query (same natural key → an upsert would clobber the type).
 * Both FILESYSTEMS and VOLUMES (zvols) are kept: zvols are block devices that
 * hold data (VM disks, iSCSI LUNs) and belong on the Storage page. */
function parseDataset(d: Record<string, unknown>): FsRow | null {
  const name = pickString(d, ['name']);
  if (!name) return null;
  // Top-level entries ARE the pools — already represented by pool.query rows.
  if (!name.includes('/')) return null;
  if (isInternalDataset(name)) return null;
  // Snapshots are per-dataset point-in-time copies — not mountable storage.
  const dsType = typeof d['type'] === 'string' ? (d['type'] as string).toLowerCase() : '';
  if (dsType !== 'filesystem' && dsType !== 'volume') return null;

  // Mountpoint: modern shape is a plain top-level STRING; legacy nests it.
  const mp = propOf(d, 'mountpoint');
  let mountpoint: string | null = null;
  const mpVal = mp?.value ?? (typeof d['mountpoint'] === 'string' ? d['mountpoint'] : undefined);
  if (typeof mpVal === 'string' && mpVal !== 'legacy' && mpVal !== 'unmounted') mountpoint = mpVal;

  // ZFS space accounting — differs by type:
  //   FILESYSTEM: `referenced` = space this dataset itself consumes (the "used"
  //     the UI shows); `used` also includes children. Capacity = quota if set,
  //     else reservation, else null (unlimited → no bar). free = cap - used.
  //   VOLUME:     `volsize` = provisioned size; `used` = space actually written.
  const isVol = dsType === 'volume';
  const referenced = propBytes(d, 'referenced');
  const usedTotal = propBytes(d, 'used');
  const volsize = propBytes(d, 'volsize');
  const quota = propBytes(d, 'quota');
  const reservation = propBytes(d, 'reservation');

  let sizeBytes: number | null;
  let usedBytes: number | null;
  if (isVol) {
    sizeBytes = volsize;
    usedBytes = usedTotal ?? referenced;
  } else {
    sizeBytes = quota ?? reservation; // capacity ceiling (null = unlimited)
    usedBytes = referenced ?? usedTotal;
  }
  const freeBytes =
    sizeBytes !== null && usedBytes !== null ? Math.max(0, sizeBytes - usedBytes) : null;

  // Detailed props for the expandable row + future config/state endpoints.
  // `parsed` variants are included when present (e.g. quota "10 GB" → value is
  // bytes, parsed is the human string) — both are useful downstream.
  const extra: Record<string, unknown> = {};
  for (const key of DATASET_EXTRA_PROPS) {
    const p = propOf(d, key);
    if (!p) continue;
    const v = p.value ?? p.parsed;
    if (v === undefined || v === null) continue;
    extra[key] = v;
    if (typeof p.parsed === 'string' && p.parsed !== '') extra[`${key}Parsed`] = p.parsed;
  }

  return {
    name,
    type: isVol ? 'zfs-zvol' : 'zfs-dataset',
    mountpoint,
    sizeBytes,
    usedBytes,
    freeBytes,
    status: typeof d['state'] === 'string' ? (d['state'] as string).toUpperCase() : undefined,
    // IMMEDIATE parent — the Storage page nests hierarchically (datasets under
    // datasets, zvols under their dataset), not flat-under-pool.
    parent: name.slice(0, name.lastIndexOf('/')) || null,
    extra: Object.keys(extra).length > 0 ? extra : undefined,
  };
}

// ---------------------------------------------------------------------------
// Boot pool + boot environments (Storage page) — the OS pool is invisible to
// pool.query / pool.dataset.query by design (see the batch comment above), so
// its rows are built from boot.get_state + boot.environment.query instead. The
// webapp badges BE rows via extra.bootEnvironment and offers storage.boot-scrub
// on the pool row; destructive dataset ops on these names are refused in actions.ts.
// ---------------------------------------------------------------------------

/** Maps one raw boot.get_state entry to a zfs-pool filesystem row (same shape as
 * parsePool — size/allocated/free/status + scan state). */
function parseBootPoolState(st: Record<string, unknown>): FsRow | null {
  const name = pickString(st, ['name']);
  if (!name) return null; // no boot pool reported — nothing to emit
  const statusRaw = pickString(st, ['status', 'state']);
  const sizeBytes = pickNumber(st, ['size', 'size_bytes']);
  const allocBytes = pickNumber(st, ['allocated', 'alloc', 'used', 'used_bytes']);
  const freeBytes = pickNumber(st, ['free', 'available', 'free_bytes']);
  // Scan state: same `scan` object shape as pool.query ({state, function}).
  let scrubState: string | undefined;
  const scan = st['scan'];
  if (scan && typeof scan === 'object') {
    const s = pickString(scan as Record<string, unknown>, ['state']);
    const fn = pickString(scan as Record<string, unknown>, ['function']);
    scrubState = s ? `${fn ?? ''} ${s}`.trim() : undefined;
  } else if (typeof st['scrub_state'] === 'string') {
    scrubState = st['scrub_state'];
  }

  return {
    name,
    type: 'zfs-pool',
    mountpoint: null,
    sizeBytes: sizeBytes ?? null,
    usedBytes: allocBytes ?? (sizeBytes !== undefined && freeBytes !== undefined ? sizeBytes - freeBytes : null),
    freeBytes: freeBytes ?? null,
    status: statusRaw ? statusRaw.toLowerCase() : 'unknown',
    extra: { bootPool: true, ...(scrubState ? { scrub: scrubState } : {}) },
  };
}

/** Maps one normalized boot-environment entry to a dataset-like row nested under
 * the boot pool. `name` is the BE's ZFS dataset (e.g. `boot-pool/ROOT/25.10.7`) —
 * falling back to the bare id when the appliance doesn't report it; `parent` is
 * the boot pool name so the Storage page nests it under the pool row. */
function parseBootEnv(be: BootEnvRow, poolName: string): FsRow | null {
  const dataset = be.dataset && be.dataset.includes('/') ? be.dataset : undefined;
  const name = dataset ?? (be.id ? `${poolName}/${be.id}` : undefined);
  if (!name) return null;
  return {
    name,
    type: 'zfs-dataset',
    mountpoint: null, // the OS owns these mounts — never show a user-facing path
    sizeBytes: null, // no quota/reservation on BE datasets — unlimited within the pool
    usedBytes: be.usedBytes ?? null,
    freeBytes: null,
    status: 'online',
    parent: poolName,
    extra: {
      bootEnvironment: true,
      id: be.id || undefined,
      active: be.active === true, // running right now
      activated: be.activated === true, // booted at next reboot (rollback target)
      keep: typeof be.keep === 'boolean' ? be.keep : undefined,
      canActivate: typeof be.canActivate === 'boolean' ? be.canActivate : undefined,
    },
  };
}

/** Maps one raw hardware.disk.query entry to a disk row. */
function parseDisk(d: Record<string, unknown>): DiskRow | null {
  const name = pickString(d, ['name', 'identifier']);
  if (!name) return null;
  const modelRaw = pickString(d, ['model', 'description']);
  const serial = pickString(d, ['serial', 'serial_number']);
  const capacityBytes = pickNumber(d, ['size', 'capacity_bytes']);
  // Media type: modern TrueNAS (24.10+) disk.query returns `type` ('HDD'|'SSD')
  // and an integer `rotationrate` (RPM; null for SSDs). Older releases used a
  // boolean `rotation_rate` (true = spinning media) — keep both shapes working.
  let rotationRate: DiskRow['rotationRate'] = 'unknown';
  const typeRaw = pickString(d, ['type']);
  if (typeRaw === 'SSD') rotationRate = 'ssd';
  else if (typeRaw === 'HDD') rotationRate = 'hdd';
  else {
    const rr = d['rotationrate'];
    if (typeof rr === 'number' && rr > 0) rotationRate = 'hdd';
    else if (rr === null) rotationRate = 'ssd';
    else if (d['rotation_rate'] === true) rotationRate = 'hdd';
    else if (d['rotation_rate'] === false) rotationRate = 'ssd';
  }
  const healthRaw = pickString(d, ['health', 'state']);
  return {
    name,
    model: isPlaceholder(modelRaw ?? '') ? null : modelRaw,
    serial: isPlaceholder(serial ?? '') ? null : serial,
    capacityBytes,
    rotationRate,
    health: healthRaw ? healthRaw.toLowerCase() : undefined,
  };
}

/**
 * Maps active SMART alerts to the disks they describe. TrueNAS 25.10+ REMOVED
 * the public SMART API (disk.smart_test is private/cron-only) — but the built-in
 * SMART checker runs every 90 min and surfaces problems as alert.list entries,
 * each carrying the bare disk name in args: WARNING = uncorrected errors /
 * failed selftest, CRITICAL = low spare-block reserve / high erase count.
 * No active alert for a disk ⇒ its last check found nothing ⇒ healthy.
 */
const SMART_ALERT_CLASSES = new Set([
  'SMARTUncorrectedErrorsAlert',
  'SMARTFailedSelfTestAlert',
  'SMARTSpareBlockCountAlert',
  'SMARTEraseCycleCountAlert',
]);

function smartAlertsOf(rawAlerts: Record<string, unknown>[]): Map<string, { level: string; text: string }> {
  const map = new Map<string, { level: string; text: string }>();
  for (const a of rawAlerts) {
    if (a['dismissed'] === true) continue; // operator-acknowledged — not an active problem
    const klass = pickString(a, ['klass']);
    if (!klass || !SMART_ALERT_CLASSES.has(klass)) continue;
    const args = (a['args'] ?? {}) as Record<string, unknown>;
    const name = bareDiskName(pickString(args, ['name']) ?? '');
    if (!name) continue;
    // formatAlertText substitutes the %(key)s template args (TrueNAS ≥ 25).
    map.set(name, { level: parseAlertSeverity(a), text: formatAlertText(a) });
  }
  return map;
}

/** Disk details worth keeping for later config/state use (temperature, power). */
function diskExtra(d: Record<string, unknown>): Record<string, unknown> | undefined {
  const extra: Record<string, unknown> = {};
  const temp = pickNumber(d, ['temperature', 'temp_celsius']);
  if (typeof temp === 'number') extra.temperatureC = temp;
  const powerState = pickString(d, ['power_state', 'standby']);
  if (powerState) extra.powerState = powerState.toLowerCase();
  return Object.keys(extra).length > 0 ? extra : undefined;
}

/** Strips a device prefix so `/dev/sda` and `sda` both match disk.query names. */
function bareDiskName(raw: string): string {
  const m = raw.match(/\/dev\/([A-Za-z0-9]+)$/);
  return m ? m[1] : raw;
}

/**
 * Walks a pool's vdev tree and returns the disk names it contains. TrueNAS
 * `pool.query` returns topology as a DICT of vdev categories ({data, log,
 * cache, spares, special, dedup}) — older releases used a plain array under
 * `vdevs`. Each vdev is {type, path?, disk?, children[]}; leaf disks carry the
 * name in `disk` (bare) or `path` (`/dev/sda`). Both shapes are handled.
 */
function collectPoolDisks(topology: unknown): Set<string> {
  const found = new Set<string>();
  const walk = (node: unknown): void => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const v of node) walk(v);
      return;
    }
    const n = node as Record<string, unknown>;
    // Category dict ({data:[...], log:[...]}) — descend into the lists.
    if (!n['type'] && !n['path']) {
      for (const key of ['data', 'log', 'cache', 'spares', 'special', 'dedup']) {
        const v = n[key];
        if (Array.isArray(v)) walk(v);
      }
      return;
    }
    // Vdev node — leaf disks carry `disk` (bare name) or `path` (/dev/...).
    for (const key of ['disk', 'path']) {
      const v = pickString(n, [key]);
      if (v) found.add(bareDiskName(v));
    }
    const children = n['children'];
    if (Array.isArray(children)) for (const c of children) walk(c);
  };
  walk(topology);
  return found;
}

/** Boot media from system.datastore — the disk TrueNAS itself runs on. */
function parseBootDisk(datastore: Record<string, unknown>): DiskRow | null {
  const name = pickString(datastore, ['disk', 'boot_disk']);
  if (!name) return null;
  return { name, rotationRate: 'unknown', health: undefined };
}

/** One row of the networks inventory (shape consumed by the API's ingestInventory). */
interface NetworkRow {
  name: string;
  ip: string;
  prefix: number | null;
  version: '4' | '6';
  vlanId: number | null;
  mac: string | null;
  status: string | null;
}

/**
 * Maps interface.query rows to networks-inventory rows — one row per IP alias.
 * v26 encodes each alias as a JSON STRING inside the `aliases` array
 * ({"type":"INET","address":"203.0.113.10","netmask":16}); older releases used
 * plain objects — both are handled. Interfaces without IPs contribute nothing
 * (the inventory is about addressable networks, not raw NICs).
 */
function parseNetworks(ifaces: Record<string, unknown>[]): NetworkRow[] {
  const rows: NetworkRow[] = [];
  for (const i of ifaces) {
    const state = (i['state'] ?? {}) as Record<string, unknown>;
    // Prefer the human description ("NET_MANAGEMENT") over the kernel name.
    const name = pickString(i, ['description']) || pickString(i, ['name']) || '';
    if (!name) continue;
    const aliasesRaw = i['aliases'];
    if (!Array.isArray(aliasesRaw)) continue;
    const mac = typeof state['link_address'] === 'string' ? (state['link_address'] as string).toLowerCase() : null;
    const status = state['link_state'] === 'LINK_STATE_UP' ? 'up' : 'down';
    const vlanId = pickNumber(i, ['vlan_tag']);
    for (const a of aliasesRaw) {
      let alias: Record<string, unknown> | undefined;
      if (typeof a === 'string') {
        try { alias = JSON.parse(a) as Record<string, unknown>; } catch { continue; }
      } else if (a && typeof a === 'object') {
        alias = a as Record<string, unknown>;
      }
      if (!alias) continue;
      const ip = pickString(alias, ['address']);
      if (!ip) continue;
      rows.push({
        name,
        ip,
        prefix: pickNumber(alias, ['netmask', 'prefixlen']) ?? null,
        version: pickString(alias, ['type']) === 'INET6' ? '6' : '4',
        vlanId: vlanId ?? null,
        mac,
        status,
      });
    }
  }
  return rows;
}

/** One row of the hosts inventory for THIS appliance's own interfaces. */
interface OwnHostRow {
  mac: string;
  ip: string;
  hostname: string;
  intf?: string;
}

/**
 * Maps interface.query rows to host-inventory rows for the appliance's OWN
 * interfaces — one row per (MAC, IP alias), carrying the system hostname.
 * The API merges host rows by MAC across devices, so these 'self' rows merge
 * with ARP/NDP entries other appliances see for this box and supply the name
 * that neighbor tables never carry. Interfaces without IPs contribute nothing.
 */
function parseOwnHosts(ifaces: Record<string, unknown>[], hostname: string): OwnHostRow[] {
  const rows: OwnHostRow[] = [];
  if (!hostname) return rows;
  for (const i of ifaces) {
    const state = (i['state'] ?? {}) as Record<string, unknown>;
    const macRaw = typeof state['link_address'] === 'string' ? (state['link_address'] as string).toLowerCase() : '';
    if (!macRaw || !/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(macRaw)) continue; // no real MAC → nothing to merge on
    const aliasesRaw = i['aliases'];
    if (!Array.isArray(aliasesRaw) || aliasesRaw.length === 0) continue;
    const intf = pickString(i, ['description']) || pickString(i, ['name']) || '';
    for (const a of aliasesRaw) {
      let alias: Record<string, unknown> | undefined;
      if (typeof a === 'string') {
        try { alias = JSON.parse(a) as Record<string, unknown>; } catch { continue; }
      } else if (a && typeof a === 'object') {
        alias = a as Record<string, unknown>;
      }
      if (!alias) continue;
      const ip = pickString(alias, ['address']);
      if (!ip) continue;
      rows.push({ mac: macRaw, ip, hostname, intf: intf || undefined });
    }
  }
  return rows;
}

/** One row of the routes inventory (shape consumed by the API's ingestInventory). */
interface RouteRow {
  destination: string;
  gateway: string;
  protocol: 'static';
  status: string;
  extra?: Record<string, unknown>;
}

/**
 * Maps `staticroute.query` entries (TrueNAS v26+ documented CRUD namespace) to
 * route-inventory rows. Each entry is {id, destination: "CIDR", gateway: "IP",
 * description}; `extra.peer` carries the human label so the Routes page can show it.
 */
function parseStaticRoutes(entries: Record<string, unknown>[]): RouteRow[] {
  const rows: RouteRow[] = [];
  for (const e of entries) {
    const destination = pickString(e, ['destination']);
    if (!destination) continue;
    const description = pickString(e, ['description']) ?? '';
    rows.push({
      destination,
      gateway: pickString(e, ['gateway']) ?? '',
      protocol: 'static',
      status: 'active', // configured static routes are applied by TrueNAS with the interface config
      extra: description ? { peer: description } : undefined,
    });
  }
  return rows;
}

/**
 * Fallback for older releases WITHOUT the `staticroute.*` namespace: each
 * interface's documented `static_routes` array of {destination, gateway} entries.
 */
function parseRoutes(ifaces: Record<string, unknown>[]): RouteRow[] {
  const rows: RouteRow[] = [];
  for (const i of ifaces) {
    const sr = i['static_routes'];
    if (!Array.isArray(sr)) continue;
    // Prefer the human description ("NET_MONITORING") over the kernel name.
    const label = pickString(i, ['description']) || pickString(i, ['name']) || '';
    for (const r of sr) {
      let entry: Record<string, unknown> | undefined;
      if (typeof r === 'string') {
        try { entry = JSON.parse(r) as Record<string, unknown>; } catch { continue; }
      } else if (r && typeof r === 'object') {
        entry = r as Record<string, unknown>;
      }
      if (!entry) continue;
      const destination = pickString(entry, ['destination']);
      if (!destination) continue;
      rows.push({
        destination,
        gateway: pickString(entry, ['gateway']) ?? '',
        protocol: 'static',
        status: 'active', // configured static routes are applied by TrueNAS with the interface config
        extra: label ? { peer: label } : undefined,
      });
    }
  }
  return rows;
}

// ---------------------------------------------------------------------------
// Containers inventory (cross-device Containers page): `containers[]` metric.
// Apps on TrueNAS SCALE are docker/k8s workloads exposed via app.query; their
// network placement + static IPs come from the per-app compose config
// (app.config) and the docker networks (docker.network.query). The public API
// exposes NO per-container CPU/mem/IO stats or start times — this inventory is
// about identity, state and network footprint only.
// ---------------------------------------------------------------------------

/** One row of the containers inventory (shape consumed by the API's ingestInventory). */
interface ContainerRow {
  name: string;
  // RUNNING | STOPPED | ... (app-level state, uppercased at emit).
  state: string;
  image?: string | null;
  version?: string | null;
  upgradeAvailable?: boolean;
  /** Real container start time (ISO) from `docker inspect` over SSH — only for
   *  single-container apps whose container is running. The API prefers this
   *  over its own transition tracking when present. */
  startedAt?: string | null;
  /** Structured details — stored in the API's `extra` JSON column:
   *  networks[] {name, driver?, subnets?}, ips[], ports[] (published),
   *  exposedPorts[] (container-side image EXPOSE; health `{port}` fallback),
   *  containerCount, containers[] (per-service detail incl. mac/ip/startedAt
   *  when SSH-bound, volumes[] from compose config, exposedPorts[] when
   *  known), app-level volumeMounts[], customApp?. */
  extra?: Record<string, unknown>;
}

// ServiceNetDetail + serviceNetDetails now live in ./enrich (shared with the
// background app.config wave) — imported at the top of this file.

/** Maps raw docker.network.query entries to name → {driver, subnets[]} for tooltips. */
function parseDockerNetworks(nets: Record<string, unknown>[]): Map<string, { driver: string; subnets: string[] }> {
  const map = new Map<string, { driver: string; subnets: string[] }>();
  for (const n of nets) {
    const name = pickString(n, ['name']);
    if (!name) continue;
    const ipam = (n['ipam'] ?? {}) as Record<string, unknown>;
    const config = Array.isArray(ipam['config']) ? (ipam['config'] as Record<string, unknown>[]) : [];
    const subnets: string[] = [];
    for (const c of config) {
      const s = pickString(c, ['subnet']);
      if (s) subnets.push(s);
    }
    map.set(name, { driver: pickString(n, ['driver']) ?? 'unknown', subnets });
  }
  return map;
}

/**
 * Maps app.query rows (+ cached enrichment) to container inventory rows — one
 * row PER APP (the page's granularity). Multi-container apps carry their
 * per-service detail in extra.containers. Enrichment sources, in priority order:
 *   1. docker inspect over SSH (when an ssh slot is bound): REAL MACs + live IPs
 *      + start times — the public API exposes none of these.
 *   2. app.config compose wave (background cache): static IPs + hostnames for
 *      containers without a usable SSH observation.
 */
function buildContainerRows(
  apps: Record<string, unknown>[],
  serviceDetailsByApp: Map<string, ServiceNetDetail[]>,
  dockerNets: Map<string, { driver: string; subnets: string[] }>,
  dockerInfo?: DockerContainerInfo[] | null,
  dockerStats?: Map<string, ContainerStat>
): ContainerRow[] {
  // Index the SSH observations by container id (and by name as a fallback).
  const infoById = new Map<string, DockerContainerInfo>();
  const infoByName = new Map<string, DockerContainerInfo>();
  for (const d of dockerInfo ?? []) {
    if (!infoById.has(d.id)) infoById.set(d.id, d);
    if (d.name && !infoByName.has(d.name)) infoByName.set(d.name, d);
  }

  const rows: ContainerRow[] = [];
  for (const a of apps) {
    const name = pickString(a, ['name', 'id']);
    if (!name) continue;
    const aw = (a['active_workloads'] ?? {}) as Record<string, unknown>;
    const details = Array.isArray(aw['container_details']) ? (aw['container_details'] as Record<string, unknown>[]) : [];

    // Networks: app-level `networks` array first, then the compose config's per-service networks.
    const networkNames = new Set<string>();
    if (Array.isArray(aw['networks'])) {
      for (const n of aw['networks']) {
        const s = typeof n === 'string' ? n : pickString((n ?? {}) as Record<string, unknown>, ['name']);
        if (s) networkNames.add(s);
      }
    }

    // Static IPs + per-service networks from the compose config (cached wave).
    const svcDetails = serviceDetailsByApp.get(name) ?? [];
    const ips = new Set<string>();
    for (const d of svcDetails) {
      for (const ip of d.ips) ips.add(ip);
      for (const net of d.networks) networkNames.add(net);
    }

    // Per-service detail for the expandable row — enriched with SSH facts when
    // available (real MAC + live IP beat the compose static config).
    const containers: {
      service?: string; image?: string | null; state?: string; mac?: string; ip?: string;
      startedAt?: string; volumes?: ContainerVolume[]; exposedPorts?: number[];
      cpuPct?: number; memUsedBytes?: number; memLimitBytes?: number;
      netRxRate?: number; netTxRate?: number; blkReadRate?: number; blkWriteRate?: number;
    }[] = [];
    /** Per-source EXPOSE lists (SSH inspect, compose declaration) — fed to the
     *  app-level union below together with the used_ports container sides. */
    const exposedSources: (number[] | undefined)[] = [];
    for (const d of details) {
      const cid = pickString(d, ['id']);
      const svcName = pickString(d, ['service_name']) ?? '';
      const info = (cid ? infoById.get(cid) : undefined) ?? (svcName ? infoByName.get(svcName) : undefined);
      // Live stats (SSH docker stats) are keyed by container NAME — the service
      // name first, then the observed docker name as fallback.
      let stat: ContainerStat | undefined;
      if (dockerStats && (svcName || info?.name)) {
        stat = svcName ? dockerStats.get(svcName) : undefined;
        if (!stat && info?.name) stat = dockerStats.get(info.name);
      }
      // Compose detail for this service (hostname + static IPs + declared volumes).
      const svc = svcDetails.find((s) => s.hostname === svcName || s.hostname === name);
      // Container-side EXPOSE ports: SSH inspect observation ∪ compose
      // declaration (both describe the image's listen ports). Feeds the
      // per-service entry AND the app-level union below.
      const entryExposed = unionExposedPorts([info?.exposedPorts, svc?.exposedPorts]);
      exposedSources.push(info?.exposedPorts, svc?.exposedPorts);
      let mac: string | undefined;
      let ip: string | undefined;
      if (info && info.nets.length > 0) {
        // Prefer the first network with a real IP, else the first entry.
        const primary = info.nets.find((n) => n.ip) ?? info.nets[0];
        mac = primary.mac;
        ip = primary.ip || undefined;
      } else if (svc && svc.ips.length > 0) {
        ip = svc.ips[0]; // static compose IP — no MAC available without SSH
      }
      containers.push({
        service: svcName || undefined,
        image: pickString(d, ['image']),
        state: pickString(d, ['state']) ?? undefined,
        ...(mac ? { mac } : {}),
        ...(ip ? { ip } : {}),
        ...(info?.startedAt && info.state === 'running' ? { startedAt: info.startedAt } : {}),
        ...(svc && svc.volumes.length > 0 ? { volumes: svc.volumes } : {}),
        ...(entryExposed.length > 0 ? { exposedPorts: entryExposed } : {}),
        // Live CPU/RAM + average I/O rates (absent until the first SSH cycle).
        ...(stat?.cpuPct !== undefined ? { cpuPct: stat.cpuPct } : {}),
        ...(stat?.memUsedBytes !== undefined ? { memUsedBytes: stat.memUsedBytes } : {}),
        ...(stat?.memLimitBytes !== undefined ? { memLimitBytes: stat.memLimitBytes } : {}),
        ...(stat?.netRxRate !== undefined ? { netRxRate: stat.netRxRate } : {}),
        ...(stat?.netTxRate !== undefined ? { netTxRate: stat.netTxRate } : {}),
        ...(stat?.blkReadRate !== undefined ? { blkReadRate: stat.blkReadRate } : {}),
        ...(stat?.blkWriteRate !== undefined ? { blkWriteRate: stat.blkWriteRate } : {}),
      });
    }

    // App-level live stats — aggregate across this app's containers: RAM and
    // I/O rates summed, CPU = the busiest container (multi-core sums would be
    // misleading). Absent until the first successful SSH enrichment cycle.
    let appStats: Record<string, number> | null = null;
    const statRows = containers.filter((c) => c.cpuPct !== undefined || c.memUsedBytes !== undefined);
    if (statRows.length > 0) {
      const s: Record<string, number> = {};
      for (const c of statRows) {
        if (c.cpuPct !== undefined) s['cpuMax'] = Math.max(s['cpuMax'] ?? 0, c.cpuPct);
        if (c.memUsedBytes !== undefined) s['memUsedBytes'] = (s['memUsedBytes'] ?? 0) + c.memUsedBytes;
        for (const k of ['netRxRate', 'netTxRate', 'blkReadRate', 'blkWriteRate'] as const) {
          if (c[k] !== undefined) s[k] = (s[k] ?? 0) + (c[k] as number);
        }
      }
      appStats = s;
    }

    // SSH live IPs join the app-level IP set (real addresses beat compose-only).
    for (const d of dockerInfo ?? []) {
      const cid = details.find((x) => pickString(x, ['id']) === d.id);
      if (!cid) continue; // not a container of THIS app
      for (const n of d.nets) if (n.ip) ips.add(n.ip);
    }

    // Enrich each network name with its driver + subnets from docker.network.query.
    const networks: { name: string; driver?: string; subnets?: string[] }[] = Array.from(networkNames).sort().map((n) => {
      const meta = dockerNets.get(n);
      return meta ? { name: n, driver: meta.driver, subnets: meta.subnets.length > 0 ? meta.subnets : undefined } : { name: n };
    });

    // Published host ports (app-level used_ports; entries are numbers or
    // "host:container" strings — the container side feeds the EXPOSE union).
    const ports: number[] = [];
    const usedPortsExposed: number[] = [];
    if (Array.isArray(aw['used_ports'])) {
      for (const p of aw['used_ports']) {
        if (typeof p === 'number') ports.push(p);
        else if (typeof p === 'string') {
          const m = p.match(/^(\d+):(\d+)/);
          if (m) {
            ports.push(Number(m[1]));
            usedPortsExposed.push(Number(m[2]));
          }
        }
      }
    }

    // Volume mounts (deduped by source path).
    const volumes = Array.isArray(aw['volumes']) ? (aw['volumes'] as Record<string, unknown>[]) : [];
    const volumeMounts = Array.from(new Set(volumes.map((v) => pickString(v, ['source']) ?? '').filter(Boolean))).sort();

    // Real start time for single-container apps (SSH only — the API has none).
    let startedAt: string | null | undefined;
    if (details.length === 1) {
      const cid = pickString(details[0], ['id']);
      const info = (cid ? infoById.get(cid) : undefined);
      if (info?.startedAt && info.state === 'running') startedAt = info.startedAt;
    }

    rows.push({
      name,
      state: (pickString(a, ['state']) ?? 'UNKNOWN').toUpperCase(),
      image: details.length === 1 ? pickString(details[0], ['image']) : null,
      version: pickString(a, ['human_version', 'version']),
      upgradeAvailable: a['upgrade_available'] === true || a['image_updates_available'] === true ? true : undefined,
      ...(startedAt !== undefined ? { startedAt } : {}),
      extra: {
        networks,
        ips: Array.from(ips).sort(),
        ports: ports.sort((x, y) => x - y),
        // Container-side image-EXPOSE ports — the health/metrics `{port}`
        // fallback when `ports` (published) is empty. Union of SSH inspect
        // observations, compose declarations, and used_ports container sides.
        exposedPorts: unionExposedPorts([...exposedSources, usedPortsExposed]),
        containerCount: details.length,
        ...(containers.length > 0 ? { containers } : {}),
        ...(appStats ? { stats: appStats } : {}),
        ...(volumeMounts.length > 0 ? { volumeMounts } : {}),
        customApp: a['custom_app'] === true ? true : undefined,
      },
    });
  }
  return rows;
}

// ---------------------------------------------------------------------------
// Docker image inventory (Containers page → collapsible images panel): the
// generic `images[]` metric. Source is app.image.query — TrueNAS SCALE's view
// of the local docker image store (one entry per image, with all its tags).
// Same upsert + delete-on-absent lifecycle as containers at ingest.
// ---------------------------------------------------------------------------

/** One row of the images inventory (shape consumed by the API's ingestInventory). */
interface ImageRow {
  name: string;
  sizeBytes?: number | null;
  createdAt?: string | null;
  updateAvailable?: boolean | null;
  dangling?: boolean;
  extra?: Record<string, unknown>;
}

const NONE_TAG = '<none>:<none>';

/** Maps raw app.image.query entries to UNM image rows: one row per IMAGE (not
 * per tag) — the first real tag is the name, all tags/digests ride in `extra`.
 * An image whose only tag is <none>:<none> is dangling and named by its short id. */
function buildImageRows(appImages: Record<string, unknown>[]): ImageRow[] {
  const rows: ImageRow[] = [];
  for (const img of appImages) {
    if (!img || typeof img !== 'object') continue;
    const tagsRaw = Array.isArray(img['repo_tags']) ? (img['repo_tags'] as unknown[]) : [];
    const tags = tagsRaw.filter((t): t is string => typeof t === 'string' && t.length > 0);
    const realTags = tags.filter((t) => t !== NONE_TAG);
    const dangling = img['dangling'] === true || realTags.length === 0;

    const id = pickString(img, ['id']) ?? '';

    let name: string;
    if (!dangling) {
      name = realTags[0];
    } else {
      // Untagged image — identify by short id so the row is stable + readable.
      name = id ? `sha256:${id.slice(0, 12)}` : 'unknown';
    }

    rows.push({
      name,
      sizeBytes: pickNumber(img, ['size']),
      createdAt: pickString(img, ['created']),
      updateAvailable: typeof img['update_available'] === 'boolean' ? (img['update_available'] as boolean) : null,
      dangling,
      extra: {
        // The appliance image id — the `images.delete` action matches on this.
        ...(id ? { id } : {}),
        ...(realTags.length > 1 ? { tags: realTags } : {}),
        ...(Array.isArray(img['repo_digests']) && (img['repo_digests'] as unknown[]).length > 0 ? { digests: img['repo_digests'] } : {}),
      },
    });
  }
  return rows.sort((a, b) => a.name.localeCompare(b.name));
}

// ---------------------------------------------------------------------------
// Updates-page rows: the generic `updates[]` metric (capability 'updates').
// Three sources, all appliance-side (no external feeds needed):
//   1. firmware — the appliance's OWN update feed (`update.available_versions`,
//      already fetched in the inventory batch). The box knows its configured
//      train/profile and reports the newest matching release with manifest +
//      release notes; we compare it against system.info's version.
//   2. apps     — app.query rows with upgrade_available (or image_updates_
//      available) = true → one row per app, applied via `containers.upgrade`.
//   3. images   — app.image.query entries with update_available = true → one
//      row per image ref, re-pulled via the new `images.update` action.
// Only AVAILABLE rows are emitted (the API drops available=false anyway); an
// empty array is a valid "checked, nothing new" answer and wipes stale rows.
// ---------------------------------------------------------------------------

/** One firmware candidate as reported by `update.available_versions`. */
interface TruenasUpdateCandidate {
  version: string;
  train?: string | null;
  profile?: string | null;
  filesizeBytes?: number | null;
  releaseNotesUrl?: string | null;
  /** Release-notes TEXT from the appliance's own feed (its web UI shows this
   * too) — propagated to the Updates page when present. */
  releaseNotes?: string | null;
}

/** Parses the raw `update.available_versions` result into candidates. The live
 * shape (verified on TrueNAS 26 BETA) is an array of {train, version:{version,
 * manifest{...}, release_notes_url}} — but older releases may answer a single
 * object or a differently-shaped list; anything unparseable yields []. */
function parseUpdateCandidates(raw: unknown): TruenasUpdateCandidate[] {
  const entries = Array.isArray(raw) ? raw : raw && typeof raw === 'object' ? [raw] : [];
  const out: TruenasUpdateCandidate[] = [];
  for (const e of entries as Record<string, unknown>[]) {
    if (!e || typeof e !== 'object') continue;
    // Modern shape nests under `version`; tolerate a flat shape too.
    const v = (e['version'] && typeof e['version'] === 'object' ? e['version'] : e) as Record<string, unknown>;
    const version = pickString(v, ['version']);
    if (!version) continue;
    const manifest = (v['manifest'] ?? {}) as Record<string, unknown>;
    out.push({
      version,
      train: pickString(e, ['train']) ?? pickString(manifest, ['train']),
      profile: pickString(manifest, ['profile']),
      filesizeBytes: pickNumber(manifest, ['filesize']),
      releaseNotesUrl: pickString(v, ['release_notes_url']),
      // Notes text rides in the manifest on some releases; tolerate both flat
      // and nested placement. Absent → null (the URL still shows).
      releaseNotes: pickString(v, ['release_notes']) ?? pickString(manifest, ['release_notes']),
    });
  }
  return out;
}

/** Builds the `updates[]` metric rows for one poll. */
function buildUpdateRows(input: {
  version?: string | null;
  updateAvail: unknown;
  /** The appliance's configured update profile (update.config) — the firmware
   * row's `branch` for the Updates page Branch column. */
  branch?: string | null;
  apps: Record<string, unknown>[];
  appImages: Record<string, unknown>[];
}): UpdateRow[] {
  const rows: UpdateRow[] = [];

  // --- firmware -------------------------------------------------------------
  // Older releases prefix the version with "SCALE "/"CORE " — strip it so the
  // comparison (and the displayed row) is against bare release numbers.
  const currentVersion = input.version ? input.version.replace(/^(scale|core)\s+/i, '').trim() : null;
  if (currentVersion) {
    for (const cand of parseUpdateCandidates(input.updateAvail)) {
      if (!isUpdateAvailable(currentVersion, cand.version)) continue;
      rows.push({
        name: 'os',
        kind: 'firmware',
        currentVersion,
        latestVersion: cand.version,
        available: true,
        rebootRequired: true, // update.run installs a new boot environment + reboots
        sizeBytes: cand.filesizeBytes ?? null,
        releaseNotesUrl: cand.releaseNotesUrl ?? null,
        releaseNotes: cand.releaseNotes ? cand.releaseNotes.slice(0, 16_384) : null,
        branch: input.branch ?? null,
        applyActionId: 'system.firmware.update',
        applyInput: { version: cand.version },
        extra: {
          ...(cand.train ? { train: cand.train } : {}),
          ...(cand.profile ? { profile: cand.profile } : {}),
        },
      });
    }
  }

  // --- apps (k8s workloads) ---------------------------------------------------
  for (const a of input.apps) {
    if (!a || typeof a !== 'object') continue;
    const upgradable = a['upgrade_available'] === true || a['image_updates_available'] === true;
    if (!upgradable) continue;
    const name = pickString(a, ['name', 'id']);
    if (!name) continue;
    rows.push({
      name,
      kind: 'app',
      currentVersion: pickString(a, ['human_version', 'version']),
      latestVersion: null, // the appliance reports availability, not a target version
      available: true,
      rebootRequired: false,
      applyActionId: 'containers.upgrade',
      applyInput: { names: [name] },
    });
  }

  // --- docker images ----------------------------------------------------------
  for (const img of input.appImages) {
    if (!img || typeof img !== 'object') continue;
    if (img['update_available'] !== true) continue;
    const tagsRaw = Array.isArray(img['repo_tags']) ? (img['repo_tags'] as unknown[]) : [];
    const realTags = tagsRaw.filter((t): t is string => typeof t === 'string' && t.length > 0 && t !== NONE_TAG);
    if (realTags.length === 0) continue; // dangling images have no pullable ref
    rows.push({
      name: realTags[0],
      kind: 'docker-image',
      currentVersion: null,
      latestVersion: null,
      available: true,
      rebootRequired: false,
      applyActionId: 'images.update',
      // Generic image contract — restart:false keeps the Updates page's semantics
      // (refresh the local store only; apps pick up the new version via their own
      // upgrade row / containers.upgrade, which redeploys them).
      applyInput: { refs: [realTags[0]], restart: false },
    });
  }

  return rows;
}

// ---------------------------------------------------------------------------
// VM inventory (VMs page): the generic `vms[]` metric. Source is vm.query —
// TrueNAS SCALE's view of its libvirt guests (one entry per VM with devices[],
// status.state, vcpus, memory in MiB). Same upsert + delete-on-absent
// lifecycle as containers at ingest. The NIC MACs are what feed the Hosts page
// (source 'vm', via the vmHosts key) — TrueNAS assigns every VM NIC a real
// 00:a0:98:* MAC, so guests merge by MAC with ARP/NDP entries other devices
// report for them. Live guest IPs are NOT in the public API; when an ssh slot
// is bound they come from `virsh domifaddr` over SSH (background enrichment).
// ---------------------------------------------------------------------------

/** One row of the VMs inventory (shape consumed by the API's ingestInventory). */
interface VmRow {
  name: string;
  state?: string;
  vcpus?: number | null;
  memoryMiB?: number | null;
  archType?: string | null;
  /** Live uptime in seconds from ONE batched `ps etimes` over the QEMU pids
   * (SSH enrichment wave; null without an SSH slot or for non-RUNNING VMs).
   * The telemetry worker derives the VMs-page startedAt boot instant from it —
   * the TrueNAS public API exposes no VM uptime of its own. */
  uptimeSeconds?: number | null;
  extra?: Record<string, unknown>;
}

/** One attached device of a VM — NIC, disk, display, CD-ROM, PCIe passthrough,
 * or any other dtype the appliance reports. GENERIC shape so ANY hypervisor
 * plugin (TrueNAS today, Proxmox later) can emit the same list: `dtype` is the
 * appliance's native type string; `label`/`detail` are pre-formatted for display
 * so the webapp never has to know a specific appliance's attribute schema. */
interface VmDevice {
  dtype: string;
  /** The appliance's integer device id (vm.device.delete target) when known. */
  id?: number;
  label?: string;
  detail?: string;
}

/** Formats ONE normalized VM device into a generic display entry. Known TrueNAS
 * dtypes get tailored labels (MAC, disk path, display resolution…); unknown ones
 * fall back to `dtype` + a compact dump of their scalar attributes so no data is
 * ever silently dropped when a new dtype appears on a future release. */
/** Extracts the integer device id from a raw vm.query devices[] entry — TrueNAS
 * 26+ nests it at the entry top level; legacy shapes carry it inside attributes. */
function pickVmDeviceId(raw: Record<string, unknown>, attrs: Record<string, unknown>): number | undefined {
  if (typeof raw['id'] === 'number') return raw['id'];
  if (typeof attrs['id'] === 'number') return attrs['id'];
  return undefined;
}

function formatVmDevice(dev: { dtype: string; attrs: Record<string, unknown> }, id?: number): VmDevice {
  const a = dev.attrs;
  const s = (k: string): string | undefined => {
    const v = a[k];
    if (typeof v === 'string' && v !== '') return v;
    if (typeof v === 'number') return String(v);
    return undefined;
  };
  switch (dev.dtype) {
    case 'NIC': {
      const mac = s('mac');
      const parts: string[] = [];
      if (s('type')) parts.push(s('type') as string);
      if (s('nic_attach')) parts.push(`→ ${s('nic_attach')}`);
      return { dtype: 'NIC', id, label: mac ?? 'no MAC assigned', detail: parts.join(' ') || undefined };
    }
    case 'DISK':
    case 'RAW': {
      const path = s('path');
      return { dtype: dev.dtype, id, label: path ?? 'disk', detail: s('type') };
    }
    case 'CDROM': {
      const path = s('path');
      return { dtype: 'CDROM', id, label: path && path !== '' ? path : 'CD-ROM drive', detail: s('type') };
    }
    case 'DISPLAY': {
      const type = s('type');
      const parts: string[] = [];
      if (s('resolution')) parts.push(s('resolution') as string);
      if (s('port')) parts.push(`:${s('port')}`);
      return { dtype: 'DISPLAY', id, label: `Display${type ? ` (${type})` : ''}`, detail: parts.join(' ') || undefined };
    }
    case 'PCI': {
      // TrueNAS 26 keys the device by pptdev ('pci_<dom>_<bus>_<slot>_<func>');
      // older releases used hostdev. Show whichever is present.
      const dev = s('pptdev') ?? s('hostdev');
      return { dtype: 'PCI', id, label: dev ? `PCI ${dev}` : 'PCI passthrough', detail: s('rombar') ? `rombar=${a['rombar']}` : undefined };
    }
    case 'USB': {
      // TrueNAS keys USB passthrough by vendor/product ids (survives reboots) —
      // surface them so the row is identifiable without a second RPC.
      const usb = (a['usb'] ?? {}) as Record<string, unknown>;
      const vid = typeof usb['vendor_id'] === 'string' ? (usb['vendor_id'] as string) : undefined;
      const pid = typeof usb['product_id'] === 'string' ? (usb['product_id'] as string) : undefined;
      return { dtype: 'USB', id, label: vid && pid ? `USB ${vid}:${pid}` : 'USB passthrough', detail: s('controller_type') };
    }
    default: {
      // Unknown / future dtype — surface it generically so nothing is lost.
      const interesting = Object.entries(a)
        .filter(([k, v]) => k !== 'dtype' && (typeof v === 'string' || typeof v === 'number') && v !== '' && v !== null)
        .slice(0, 4);
      return { dtype: dev.dtype, id, label: dev.dtype.toLowerCase(), detail: interesting.map(([k, v]) => `${k}=${v}`).join(' ') || undefined };
    }
  }
}

/** Maps raw vm.query entries to UNM VM rows. EVERY attached device (NICs with
 * their MACs, disks, displays, CD-ROMs, PCIe passthrough…) rides in `extra.devices`
 * — the webapp renders each as a child row under the collapsed parent. */
function buildVmRows(vms: Record<string, unknown>[], uptimeByVmName?: Map<string, number>): VmRow[] {
  const rows: VmRow[] = [];
  for (const v of vms) {
    if (!v || typeof v !== 'object') continue;
    const name = pickString(v, ['name']);
    if (!name) continue;

    // status.state — RUNNING | STOPPED | SUSPENDED | PAUSED | ... (libvirt).
    const status = (v['status'] ?? {}) as Record<string, unknown>;
    const state = typeof status['state'] === 'string' && (status['state'] as string) !== '' ? (status['state'] as string).toUpperCase() : 'UNKNOWN';

    // Every attached device → one generic display entry (any dtype is kept).
    const devices: VmDevice[] = [];
    const devicesRaw = Array.isArray(v['devices']) ? (v['devices'] as Record<string, unknown>[]) : [];
    for (const d of devicesRaw) {
      const dev = normalizeVmDevice(d);
      if (!dev) continue;
      devices.push(formatVmDevice(dev, pickVmDeviceId(d, dev.attrs)));
    }

    // CPU topology — vm.query reports cores + threads per VM. The legacy
    // `vcpus` field is UNRELIABLE on TrueNAS 26 (verified live: always 1 even
    // for 8-vCPU guests), so the EFFECTIVE allocation is cores × threads when
    // both are known — libvirt's own vcpu.current confirms it matches; fall
    // back to what the appliance said only when topology is absent.
    const cores = pickNumber(v, ['cores']);
    const threads = pickNumber(v, ['threads']);
    const legacyVcpus = pickNumber(v, ['vcpus']);
    const derived = cores && threads ? cores * threads : null;
    const vcpus = derived ?? legacyVcpus;

    rows.push({
      name,
      state,
      vcpus: vcpus ?? null,
      memoryMiB: pickNumber(v, ['memory']), // TrueNAS reports MiB
      archType: pickString(v, ['arch_type']) ?? pickString(v, ['machine_type']) ?? null,
      // Real VM uptime from the SSH enrichment wave (`ps etimes` over the QEMU
      // pid — the TrueNAS API has no VM uptime field). null without a slot or
      // when the wave has no data for this VM yet.
      uptimeSeconds: state === 'RUNNING' ? uptimeByVmName?.get(name) ?? null : null,
      extra: {
        devices,
        ...(cores !== undefined ? { cores } : {}),
        ...(threads !== undefined ? { threads } : {}),
        ...(pickString(v, ['description']) && (v['description'] as string) !== '' ? { description: v['description'] } : {}),
        ...(pickString(v, ['uuid']) ? { uuid: v['uuid'] } : {}),
        autostart: typeof v['autostart'] === 'boolean' ? (v['autostart'] as boolean) : undefined,
      },
    });
  }
  return rows.sort((a, b) => a.name.localeCompare(b.name));
}

/** True for DMI placeholder values ("To Be Filled By O.E.M.") — not real data. */
function isPlaceholder(s: string | undefined): boolean {
  return !s || /to be filled/i.test(s);
}

app.post('/monitoring', async (req, res) => {
  // Track in-flight polls per host — the background app.config wave must not
  // overlap a live poll on the shared WebSocket (the appliance's socket closes
  // under overlapping bursts; measured ~4 calls/s ceiling).
  const body = req.body ?? {};
  const hostForGuard = applianceHost(body.managementAddress);
  if (hostForGuard) monitoringInFlight.add(hostForGuard);
  try {
    await handleMonitoring(req, res);
  } catch (err) {
    // Safety net: Express 4 does NOT catch rejections from async handlers —
    // an unhandled one would crash the plugin process. Always answer 200 with
    // health=critical so the API records a failed poll instead of losing us.
    logger.error(`Monitoring poll crashed: ${errMsg(err)}`, {
      deviceId: typeof body.deviceId === 'string' ? body.deviceId : undefined,
      context: { host: typeof body.managementAddress === 'string' ? body.managementAddress : '' },
    });
    res.status(200).json({
      deviceId: typeof body.deviceId === 'string' ? body.deviceId : null,
      collectedAt: new Date().toISOString(),
      health: 'critical',
      metrics: { 'system.error': errMsg(err) },
      metricDescriptors: [textMetric('system.error', 'Error', { group: 'System' })],
    });
  } finally {
    if (hostForGuard) monitoringInFlight.delete(hostForGuard);
  }
});

async function handleMonitoring(req: Request, res: Response): Promise<void> {
  const body = req.body ?? {};
  const deviceId: string | undefined = typeof body.deviceId === 'string' ? body.deviceId : undefined;
  // Full address (host[:port]) — the WebSocket URL resolver needs the port.
  const host = applianceHost(body.managementAddress);

  // Effective settings injected by the API (defaults ⊕ user overrides).
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  notifier.setEnabled(settings.notifyAlerts === true);
  const transport = transportOf(settings);
  const ports = portsOf(settings);
  // Register the configured SSH port for this host — every internal sshPool.get()
  // (enrichment, probes) reads it via hostSshPort() without a threaded parameter.
  setHostSshPort(host, sshPortOf(settings));

  // Certificate pinning — verify the appliance's TLS cert against UNM's
  // inventory BEFORE any credentials are transmitted (throws on mismatch;
  // the /monitoring wrapper turns it into a health=critical poll result).
  await assertPinned(req, body.managementAddress, transport, ports);

  const timeoutMs = clampInt(settings.timeoutMs, 500, 60000, 5000);
  // App/Container collection toggle — off = skip app.query/docker.network + all
  // enrichment and emit empty containers[]/dockerHosts[] to clear stale rows.
  const collectApps = settings.collectApps !== false;
  // Container BOM (installed packages) toggle — off = no SSH probe traffic and
  // an authoritative wipe of previously collected container package rows.
  const collectBom = settings.collectContainerPackages !== false;
  // VM collection toggle — off = skip vm.query + the SSH virsh enrichment and
  // emit empty vms[]/vmHosts[] to clear stale rows (same contract as apps).
  const collectVms = settings.collectVms !== false;
  // GPU collection toggle — off = no device.get_gpus RPC, no SSH vendor-tool
  // probe, key omitted entirely (no wipe) so GPU-less stacks stay clean.
  const collectGpus = settings.collectGpus !== false;
  // Window-based scheduling: the API sends collectInventory=false on metrics-only
  // polls. The health trio (system.info / pool.query / alert.list) ALWAYS runs so
  // device status stays live; the slow inventory RPCs + their metric keys are
  // skipped until the next inventory-due poll. Absent = full collection.
  const collectInventory = body.collectInventory !== false;

  // Credentials: API-key slot (if bound) takes precedence over username/password.
  const apiKeyUsername = typeof settings.apiKeyUsername === 'string' ? settings.apiKeyUsername.trim() : '';
  const { creds, error: credError } = resolveCredentials(body.credentials as Record<string, unknown> | undefined, apiKeyUsername);
  if (!creds || !host) {
    res.status(200).json({
      deviceId: deviceId ?? null,
      collectedAt: new Date().toISOString(),
      health: 'critical',
      metrics: { 'system.error': credError ?? 'Missing managementAddress' },
      metricDescriptors: [textMetric('system.error', 'Error', { group: 'System' })],
    });
    return;
  }

  // Rotation-aware plain log tailing (SDK fileTail core) — fire-and-forget over
  // the shared SSH pool, same contract as generic-ssh: one bounded read per
  // interval, cursors in the instance-scoped state store, rows pushed to
  // /plugin/security-events with this device's scope. No-op when `logSources`
  // is empty or no SSH credential is bound; never affects poll health.
  const logTailCreds = resolveSshCredentials(body.credentials as Record<string, unknown> | undefined, { slotOnly: true });
  if (String(settings.logSources ?? '').trim() !== '' && logTailCreds) {
    void collectAndPushFileTailLines(host, deviceId ?? null, async (cmd, t) => {
      try {
        const c = await sshPool.get(host, hostSshPort(host), logTailCreds, { hostKeyVerifier: dynamicSshHostVerifier(host, hostSshPort(host)) });
        return await c.exec(cmd, logTailCreds, t);
      } catch {
        return null; // appliance unreachable / SSH refused — SDK throttles + retries next interval
      }
    }, pluginStateStore, {
      pluginId: identity.effectiveUuid,
      sourcesText: String(settings.logSources),
      intervalMs: Number(settings.logTailIntervalMs),
      baselineLines: Number(settings.logTailBaselineLines),
    }).catch(() => { /* best-effort — never break the poll */ });
  }

  const client = getClient(host, transport, timeoutMs, ports);
  const metrics: Record<string, unknown> = {};
  let failures = 0;
  let firstError = '';
  // Human-readable reasons for a non-ok health — sent as `healthReasons` so the
  // UNM webapp can show them in the device status badge tooltip. One line per
  // finding, worst first (the API re-sorts by severity anyway).
  const healthReasons: HealthReason[] = [];
  // Per-check results for the HEALTH_CHECK_CATALOG ids — ADDITIVE to the
  // aggregate above (an old API ignores `checks` entirely). One entry per
  // fired check; the alert loop aggregates to a single worst-of entry.
  const checks: HealthCheckResult[] = [];

  // Core calls in parallel (the API's monitoring budget is ~30 s; the slowest
  // call dominates). allSettled (NOT all): a failed login (unreachable host /
  // bad credentials) must be handled per section, not reject the whole poll
  // before error handling. The last three are best-effort extras (networks
  // inventory + static routes + board serial/model) — their failure does NOT
  // count toward health.
  const [sysInfoRes, poolsRes, alertsRes, ifacesRes, dmiRes, staticRoutesRes, datasetsRes, disksRes, datastoreRes, bootDisksRes, appsRes, dockerNetsRes, appImagesRes, vmsRes, updateAvailRes, updateConfigRes, bootStateRes, bootEnvsRes, gpusRes] = await Promise.allSettled([
    client.call<Record<string, unknown>>('system.info', [], creds),
    client.call<Record<string, unknown>[]>('pool.query', [], creds),
    client.call<Record<string, unknown>[]>('alert.list', [], creds),
    // Inventory RPCs — skipped on metrics-only polls (collectInventory=false).
    collectInventory ? client.call<Record<string, unknown>[]>('interface.query', [], creds) : Promise.resolve(undefined),
    collectInventory ? client.call<Record<string, unknown>>('system.dmidecode_info', [], creds) : Promise.resolve(undefined),
    collectInventory ? client.call<Record<string, unknown>[]>('staticroute.query', [], creds) : Promise.resolve(undefined),
    // Storage-page extras (best-effort — never count toward health). Method
    // names verified against truenas/middleware: pool.dataset.query (datasets,
    // all releases), disk.query (physical disks incl. USB/NVMe), boot.get_disks
    // (boot-pool members; 25.10+/26) with system.datastore as the legacy
    // fallback for older releases.
    // pool.dataset.query goes through collectDatasetInventory (src/datasetQuery.ts):
    // an explicit property subset + user-props opt-out keeps the per-dataset fetch
    // cheap on 26.2+/27.x (where the ~25-property default fetch also drags in the
    // per-row ZFS-tiering hook), and failures come back as { rows: [], error }
    // instead of a rejected slot. The error is surfaced as
    // metrics['storage.datasetInventoryError'] in the collectInventory block
    // below; the API keeps stored dataset rows alive while it is set (the
    // delete-on-absent guard in workers/telemetry.ts). A timeout is NOT retried
    // inside the poll (30 s ceiling); fast failures get one 10 s retry.
    collectInventory ? collectDatasetInventory(client, creds) : Promise.resolve(undefined),
    collectInventory ? client.call<Record<string, unknown>[]>('disk.query', [], creds) : Promise.resolve(undefined),
    collectInventory ? client.call<Record<string, unknown>>('system.datastore', [], creds) : Promise.resolve(undefined),
    collectInventory ? client.call<string[]>('boot.get_disks', [], creds) : Promise.resolve(undefined),
    // Containers-page extras (best-effort — never count toward health).
    // app.query = one row per installed App (k8s workload); docker.network.query
    // = the docker networks (macvlan/bridge) with their subnets; app.image.query
    // = the local docker image inventory (tags, sizes, dangling flag) for the
    // Containers page's images panel. Per-app static IPs come from app.config(name)
    // below (sequential, after this batch).
    // Skipped entirely when the `collectApps` option is off — no container RPC
    // traffic to the appliance at all.
    // app.query + app.image.query are the BULK reads (hundreds of apps/images
    // on big boxes) — they get a transient-failure retry with a 15 s budget so
    // one slow cycle doesn't drop containers[]/images[] (and updates[]) again.
    collectApps ? inventoryCall<Record<string, unknown>[]>(client, creds, 'app.query', []) : Promise.resolve(undefined),
    collectApps ? client.call<Record<string, unknown>[]>('docker.network.query', [], creds) : Promise.resolve(undefined),
    collectApps ? inventoryCall<Record<string, unknown>[]>(client, creds, 'app.image.query', []) : Promise.resolve(undefined),
    // VMs-page extra (best-effort — never count toward health). vm.query = one
    // row per libvirt guest with devices[] (NIC MACs!) + status.state. Skipped
    // entirely when the `collectVms` option is off — no VM RPC traffic at all.
    collectVms ? client.call<Record<string, unknown>[]>('vm.query', [], creds) : Promise.resolve(undefined),
    // Updates-page extra (best-effort — never count toward health). The
    // appliance's OWN update feed: the newest release matching its configured
    // update profile (train/profile from `update.config`), with manifest +
    // release notes. ~2 s on a live box; skipped on metrics-only polls like
    // every other inventory RPC. Missing method (older releases) or failure →
    // no firmware row for this poll, nothing else affected.
    collectInventory ? client.call<unknown>('update.available_versions', [], creds) : Promise.resolve(undefined),
    // The configured update profile/branch — stamped onto the firmware row's
    // `branch` (Updates page Branch column). Same best-effort contract.
    collectInventory ? client.call<Record<string, unknown>>('update.config', [], creds) : Promise.resolve(undefined),
    // Storage-page boot-pool extras (best-effort — never count toward health).
    // The OS boot pool is INVISIBLE to the generic storage RPCs by design:
    //   - pool.query excludes it from discovery ("boot pool is never in the
    //     database" — middleware skips BOOT_POOL_NAME_VALID), and
    //   - pool.dataset.query filters internal datasets server-side (the
    //     boot-pool name + its ROOT/<version> children are INTERNAL_DATASETS).
    // So the Storage page's boot-pool row + one row per boot environment come
    // from these two dedicated RPCs instead:
    //   - boot.get_state  → full pool state (size/allocated/free/status/scan),
    //     same shape as a pool.query entry;
    //   - boot.environment.query → the BE list ({id, dataset, active, activated,
    //     used_bytes, keep, can_activate}); pre-25.04 appliances expose the
    //     legacy `bootenv.*` namespace — queryBootEnvs falls back automatically.
    collectInventory ? client.call<Record<string, unknown>>('boot.get_state', [], creds) : Promise.resolve(undefined),
    collectInventory ? (async () => { const ctx: TruenasActionContext = { client, creds }; return queryBootEnvs(ctx); })() : Promise.resolve(undefined),
    // GPU inventory (best-effort — never count toward health). The appliance's
    // OWN PCI-based enumeration: one row per display controller with vendor +
    // slot + host-availability flags. Skipped entirely when the `collectGpus`
    // option is off — no RPC traffic at all. Missing method on older releases →
    // key omitted (no wipe).
    collectInventory && collectGpus ? client.call<Record<string, unknown>[]>('device.get_gpus', [], creds) : Promise.resolve(undefined),
  ]);

  // Shares-page live sessions (best-effort — never count toward health). The
  // SAME three RPCs that back the appliance's own Web UI session pages:
  // smb.status (NO info-level filter — ['SESSIONS'] omits the per-share
  // share_connections we need), nfs.get_nfs3_clients, nfs.get_nfs4_clients.
  // LIVE state → run on EVERY poll (not gated on collectInventory); a missing
  // method on an older release or a transient failure yields no rows for that
  // protocol only. No SSH required — works on API-key-only devices too.
  // Deliberately NOT in the big parallel batch above: TrueNAS caps JSON-RPC at
  // ~20 concurrent calls per session, and the inventory batch already fills it —
  // when two polls overlapped (force-refresh + scheduled) these trailing calls
  // failed with "Maximum number of concurrent calls". Running them in their own
  // small batch AFTER the main one settles keeps every poll under the cap.
  const [smbStatusRes, nfs3ClientsRes, nfs4ClientsRes] = await Promise.allSettled([
    client.call<unknown>('smb.status', [], creds),
    client.call<unknown>('nfs.get_nfs3_clients', [], creds),
    client.call<unknown>('nfs.get_nfs4_clients', [], creds),
  ]);

  // --- Device clock (Time page) --------------------------------------------
  // The appliance's CURRENT local wall time + IANA timezone. TrueNAS has no RPC
  // that returns the live datetime, so we read it over SSH (`date -Iseconds` —
  // ISO-8601 WITH a UTC offset, which pins an absolute instant without needing
  // the zone) and take the zone from system.general.config for display. Runs in
  // its OWN small batch AFTER the main inventory batch settles (same reason as
  // the shares-session calls above: TrueNAS caps JSON-RPC at ~20 concurrent
  // calls, so trailing work must not share that batch). Best-effort — a device
  // without an SSH slot bound simply omits system.deviceTime.
  const sshCredsForTime = resolveSshCredentials(body.credentials as Record<string, unknown> | undefined, { slotOnly: true });
  if (sshCredsForTime) {
    const [dateRes, tzRes] = await Promise.allSettled([
      (async () => {
        const c = await sshPool.get(host, hostSshPort(host), sshCredsForTime, { hostKeyVerifier: dynamicSshHostVerifier(host, hostSshPort(host)) });
        return c.exec('date -Iseconds 2>/dev/null || date +%Y-%m-%dT%H:%M:%S%z', sshCredsForTime);
      })(),
      client.call<Record<string, unknown>>('system.general.config', [], creds),
    ]);
    if (dateRes.status === 'fulfilled' && typeof dateRes.value.stdout === 'string') {
      const localIso = dateRes.value.stdout.trim().replace(/\s+$/, '');
      let tz: string | null = null;
      if (tzRes.status === 'fulfilled' && tzRes.value && typeof tzRes.value === 'object') {
        const z = pickString(tzRes.value as Record<string, unknown>, ['timezone']);
        if (z) tz = z;
      }
      // `date -Iseconds` already carries an offset → buildDeviceTimeInfo resolves
      // epochMs. If resolution somehow fails we still emit the local wall clock so
      // the Time page can display it (drift "not computable").
      if (localIso) metrics['system.deviceTime'] = buildDeviceTimeInfo(localIso, tz) ?? { localIso };
    }
  }

  // TEMP DEBUG (log-once per host): the storage extras are best-effort — their
  // failures never count toward health. Log each method's outcome ONCE so a
  // wrong/renamed RPC surfaces in container logs without spamming every poll.
  for (const [label, r] of [
    // pool.dataset.query is NOT in this loop — collectDatasetInventory never
    // rejects; its failure channel is logged/surfaced in the collectInventory
    // block (metrics signal + healthReason + transition logging).
    ['disk.query', disksRes],
    ['system.datastore', datastoreRes],
    ['boot.get_disks', bootDisksRes],
    ['app.query', appsRes],
    ['docker.network.query', dockerNetsRes],
    ['app.image.query', appImagesRes],
    ['vm.query', vmsRes],
    ['device.get_gpus', gpusRes],
  ] as const) {
    // Not called when collection is disabled — don't log their "outcome".
    if (!collectApps && (label === 'app.query' || label === 'docker.network.query' || label === 'app.image.query')) continue;
    if (!collectVms && label === 'vm.query') continue;
    if (!collectGpus && label === 'device.get_gpus') continue;
    // device.get_gpus is gated on collectInventory too (AND collectGpus) — skip it
    // here for the same reason as the other inventory RPCs.
    if (!collectInventory && ['interface.query', 'system.dmidecode_info', 'staticroute.query', 'disk.query', 'system.datastore', 'boot.get_disks', 'device.get_gpus'].includes(label)) continue;
    if (storageDebugLogged.has(`${host}|${label}`)) continue;
    storageDebugLogged.add(`${host}|${label}`);
    if (r.status === 'rejected') {
      console.warn(`[storage-debug] ${label} failed: ${errMsg(r.reason)}`);
    } else if (!Array.isArray(r.value) && label !== 'system.datastore') {
      // r.value is undefined when the call was skipped (option off / metrics-only
      // poll) — JSON.stringify(undefined) is `undefined`, and .slice on it throws.
      console.warn(`[storage-debug] ${label} returned non-array: ${(JSON.stringify(r.value) ?? 'undefined').slice(0, 200)}`);
    } else {
      const n = Array.isArray(r.value) ? r.value.length : Object.keys((r.value ?? {}) as object).length;
      console.log(`[storage-debug] ${label} ok (${n} entries)`);
    }
  }

  // --- system.info: CPU load (loadavg/cores) + memory total + inventory text ---
  let sysInfoOk = false;
  if (sysInfoRes.status === 'rejected') {
    failures++;
    firstError ||= `system.info: ${errMsg(sysInfoRes.reason)}`;
  } else {
    const si = sysInfoRes.value as Record<string, unknown>;
    if (si && typeof si === 'object') {
      // CPU load % from the documented 1-minute load average vs core count.
      const cores = pickNumber(si, ['cores', 'core_count']);
      const loadavg = Array.isArray(si['loadavg']) ? (si['loadavg'] as unknown[])[0] : undefined;
      if (typeof loadavg === 'number' && typeof cores === 'number' && cores > 0) {
        metrics['system.cpuLoad'] = Math.max(0, Math.min(100, Math.round((loadavg / cores) * 1000) / 10));
      }
      const memTotal = pickNumber(si, ['physmem', 'mem_total']);
      if (typeof memTotal === 'number' && memTotal > 0) metrics['system.memoryTotal'] = memTotal;
      // Inventory text (changes rarely — cheap to re-read every poll).
      const version = pickString(si, ['version']);
      // Canonical contract: system.swVersion on every poll (Devices page column).
      if (version) metrics['system.swVersion'] = version;
      const hostname = pickString(si, ['hostname']);
      if (hostname) metrics['system.hostname'] = hostname;
      const model = pickString(si, ['model', 'cpu_model']);
      if (model) metrics['system.model'] = model;
      const serial = pickString(si, ['system_serial', 'serial', 'serial_number']);
      if (!isPlaceholder(serial)) metrics['system.serialNumber'] = serial;
      const up = pickNumber(si, ['uptime_seconds', 'uptime']);
      if (typeof up === 'number') metrics['system.uptime'] = formatUptime(up);
      sysInfoOk = true;
    } else {
      failures++;
      firstError ||= 'system.info returned no data';
    }
  }

  // --- pool.query: per-pool table + aggregate usage gauge ------------------
  let poolsOk = false;
  const rawPools: Record<string, unknown>[] =
    poolsRes.status === 'fulfilled' && Array.isArray(poolsRes.value) ? (poolsRes.value as Record<string, unknown>[]) : [];
  const poolRows: PoolRow[] = rawPools.map(parsePool); // [] when the call failed
  if (poolsRes.status === 'rejected') {
    failures++;
    firstError ||= `pool.query: ${errMsg(poolsRes.reason)}`;
  } else {
    if (Array.isArray(poolsRes.value)) {
      const rows = poolRows;
      let totalSize = 0;
      let totalUsed = 0;
      let haveSizes = false;
      for (const r of rows) {
        if (typeof r.sizeBytes === 'number' && r.sizeBytes > 0) {
          totalSize += r.sizeBytes;
          if (typeof r.usedBytes === 'number') totalUsed += r.usedBytes;
          haveSizes = true;
        }
      }
      metrics['pools'] = rows.map((r) => ({
        name: r.name,
        status: r.status,
        size: formatBytes(r.sizeBytes ?? 0),
        used: formatBytes(r.usedBytes ?? 0),
        free: formatBytes(r.freeBytes ?? 0),
        scrub: r.scrubState ? r.scrubState.toLowerCase() : '—',
      }));
      if (haveSizes && totalSize > 0) {
        metrics['storage.poolUsedPct'] = Math.max(0, Math.min(100, Math.round((totalUsed / totalSize) * 1000) / 10));
      }
      poolsOk = true;
    } else {
      failures++;
      firstError ||= 'pool.query returned no data';
    }

    if (collectInventory) {
    // --- Storage inventory: filesystems[] (pools + datasets) + disks[] ------
    // Emitted even when EMPTY so removed datasets/disks vanish from the page
    // on the next poll (present-but-empty = authoritative; absent = no wipe).
    const fsRows: FsRow[] = poolRows.map((r) => ({
      name: r.name,
      type: 'zfs-pool' as const,
      mountpoint: null,
      sizeBytes: r.sizeBytes ?? null,
      usedBytes: r.usedBytes ?? null,
      freeBytes: r.freeBytes ?? null,
      status: r.status.toLowerCase(),
    }));
    const dsResult = datasetsRes.status === 'fulfilled' ? datasetsRes.value : undefined;
    if (dsResult && Array.isArray(dsResult.rows)) {
      for (const d of dsResult.rows) {
        const row = parseDataset(d);
        if (row) fsRows.push(row);
      }
    }
    // Dataset-inventory failure channel (0.34.0): when pool.dataset.query
    // failed, this payload carries pools + boot rows but NO dataset rows.
    // Without a signal the API's delete-on-absent would read that absence as
    // "datasets were removed" and wipe the whole tree (observed on TrueNAS
    // 27.0.1: DATA01/* vanished while pools and boot environments survived).
    // The signal is persisted in the snapshot metrics, logged on state
    // transitions, and added to healthReasons — stored rows stay untouched
    // until a poll succeeds (they still age out via the 24 h stale sweep if
    // collection never recovers).
    if (dsResult?.error) {
      const dsErr = dsResult.error;
      metrics['storage.datasetInventoryError'] = `pool.dataset.query failed — ${dsErr}`.slice(0, 300);
      const dsMsg = `Dataset inventory incomplete — ${dsErr}`.slice(0, 160);
      healthReasons.push({ severity: 'warning', message: dsMsg, checkId: 'dataset-inventory' });
      checks.push({ id: 'dataset-inventory', status: 'warning', message: dsMsg });
      if (!storageDebugLogged.has(`${host}|pool.dataset.query`)) {
        storageDebugLogged.add(`${host}|pool.dataset.query`);
        console.warn(`[storage-debug] pool.dataset.query failed: ${dsErr}`);
      }
      if (datasetErrState.get(host) !== dsErr) {
        datasetErrState.set(host, dsErr);
        logger.warn(`Dataset inventory incomplete — pool.dataset.query failed: ${dsErr}`, { deviceId, context: { host } });
      }
    } else {
      datasetErrState.delete(host);
    }
    // Boot pool + boot environments — the OS pool is invisible to the generic
    // storage RPCs by design (pool.query excludes it; pool.dataset.query filters
    // its datasets server-side), so these rows come from the dedicated RPCs.
    // Best-effort: a failed call simply omits the rows for this poll (same
    // contract as the dataset rows above — they reappear on the next one).
    let bootPoolRow: FsRow | null = null;
    if (bootStateRes.status === 'fulfilled' && bootStateRes.value && typeof bootStateRes.value === 'object') {
      bootPoolRow = parseBootPoolState(bootStateRes.value as Record<string, unknown>);
      if (bootPoolRow) fsRows.push(bootPoolRow);
    } else if (bootStateRes.status === 'rejected' && !isMethodMissing(bootStateRes.reason)) {
      console.warn(`[storage] boot.get_state failed: ${errMsg(bootStateRes.reason)}`);
    }
    if (bootEnvsRes.status === 'fulfilled' && bootEnvsRes.value !== undefined) {
      const poolName = bootPoolRow?.name ?? bootPoolName(); // fallback keeps BE rows nested under the canonical name
      for (const be of bootEnvsRes.value.rows) {
        const row = parseBootEnv(be, poolName);
        if (row && !fsRows.some((r) => r.name === row.name)) fsRows.push(row);
      }
    } else if (bootEnvsRes.status === 'rejected') {
      console.warn(`[storage] boot environment query failed: ${errMsg(bootEnvsRes.reason)}`);
    }
    metrics['filesystems'] = fsRows;

    const diskRows: DiskRow[] = [];
    // Pool membership: walk each pool's vdev tree and tag its disks.
    const disksByPool = new Map<string, Set<string>>();
    for (const p of rawPools) {
      const poolName = pickString(p, ['name']);
      if (!poolName) continue;
      disksByPool.set(poolName, collectPoolDisks(p['topology'] ?? p['vdevs']));
    }
    // SMART health: active SMART alerts (alert.list is already polled above).
    const smartAlerts = alertsRes.status === 'fulfilled' && Array.isArray(alertsRes.value)
      ? smartAlertsOf(alertsRes.value as Record<string, unknown>[])
      : new Map<string, { level: string; text: string }>();
    if (disksRes.status === 'fulfilled' && Array.isArray(disksRes.value)) {
      for (const d of disksRes.value as Record<string, unknown>[]) {
        const row = parseDisk(d);
        if (!row) continue;
        for (const [poolName, names] of disksByPool) {
          if (names.has(row.name)) { row.poolName = poolName; break; }
        }
        // SMART state from active alerts: CRITICAL → failed, WARNING → degraded.
        // No alert ⇒ the 90-min SMART check found nothing ⇒ healthy.
        const smart = smartAlerts.get(row.name);
        if (smart) {
          row.health = smart.level === 'CRITICAL' ? 'failed' : 'degraded';
          row.extra ??= {};
          row.extra['smart'] = smart.text;
        } else {
          row.health = 'healthy';
        }
        // Detailed props (temperature, power state) for later config/state use.
        const extra = diskExtra(d);
        if (extra) Object.assign(row.extra ??= {}, extra);
        diskRows.push(row);
      }
    }
    // Boot media — the disks TrueNAS itself runs on (often a USB stick/SSD).
    // 25.10+/26: boot.get_disks returns the boot pool's member names directly.
    if (bootDisksRes.status === 'fulfilled' && Array.isArray(bootDisksRes.value)) {
      for (const name of bootDisksRes.value as string[]) {
        const existing = diskRows.find((r) => r.name === name);
        if (existing) { existing.poolName ??= 'boot-pool'; continue; }
        diskRows.push({ name, rotationRate: 'unknown', poolName: 'boot-pool' });
      }
    } else if (datastoreRes.status === 'fulfilled' && datastoreRes.value && typeof datastoreRes.value === 'object') {
      // Legacy fallback for older releases without boot.get_disks.
      const boot = parseBootDisk(datastoreRes.value as Record<string, unknown>);
      if (boot && !diskRows.some((r) => r.name === boot.name)) diskRows.push(boot);
    }
    metrics['disks'] = diskRows;
    }
  }

  // --- Shares (SMB/CIFS, NFS, iSCSI, NVMe-oF exports) -----------------------
  // CONFIG objects → gated on collectInventory like filesystems/disks. Emitted
  // even when EMPTY so a share removed on the appliance vanishes from the Shares
  // page on the next inventory poll (present-but-empty = authoritative; an absent
  // key would not wipe). Best-effort — a protocol RPC failure drops only that
  // protocol's rows, never device health. SMB backing paths reuse the pool.dataset
  // .query result already fetched above for the Storage page (no extra RPC).
  // --- Share sessions (live CIFS/SMB + NFS client connections) --------------
  // LIVE state from the TrueNAS API — the same three RPCs that back the
  // appliance's own Web UI session pages, fetched in the parallel batch above on
  // EVERY poll. Best-effort: a missing method (older release) or transient failure
  // yields no rows for that protocol only; they never count toward device health.
  // No SSH required — works on API-key-only devices too. An array (even empty)
  // is authoritative → the API replaces the table wholesale per poll.
  const shareSessionRows = collectShareSessions(
    smbStatusRes.status === 'fulfilled' ? smbStatusRes.value : null,
    nfs3ClientsRes.status === 'fulfilled' ? nfs3ClientsRes.value : null,
    nfs4ClientsRes.status === 'fulfilled' ? nfs4ClientsRes.value : null,
  );
  for (const [label, r] of [
    ['smb.status', smbStatusRes],
    ['nfs.get_nfs3_clients', nfs3ClientsRes],
    ['nfs.get_nfs4_clients', nfs4ClientsRes],
  ] as const) {
    // A missing method (older release) is expected — only log real failures.
    if (r.status === 'rejected' && !isMethodMissing(r.reason)) console.warn(`[shares] ${label} failed: ${errMsg(r.reason)}`);
  }
  metrics['shareSessions'] = shareSessionRows;

  if (collectInventory) {
    try {
      const dsValue = datasetsRes.status === 'fulfilled' ? datasetsRes.value : undefined;
      const datasetRows = dsValue && Array.isArray(dsValue.rows) ? dsValue.rows : [];
      // Stamp each SMB/NFS share with its live session count from the snapshot
      // above (SMB by share name, NFS by exported path) — best-effort enrichment.
      metrics['shares'] = withSessionCounts(await collectShares(client, creds, datasetRows), shareSessionRows);
    } catch (e) {
      // Best-effort — a share-collection failure must not sink the poll.
      console.warn(`[shares] collection failed for ${host}: ${errMsg(e)}`);
    }
  }

  // --- alert.list: active alerts drive health (CRITICAL/WARNING levels) ---
  let alertsOk = false;
  if (alertsRes.status === 'rejected') {
    failures++;
    firstError ||= `alert.list: ${errMsg(alertsRes.reason)}`;
  } else {
    const rawAlerts = Array.isArray(alertsRes.value) ? (alertsRes.value as Record<string, unknown>[]) : [];
    // Dismissed alerts are acknowledged by the operator — they must not drive health.
    const active = rawAlerts.filter((a) => a['dismissed'] !== true);
    if (active.length > 0) {
      metrics['alerts.active'] = active.length;
      for (const a of active) {
        const sev = parseAlertSeverity(a);
        if (sev === 'CRITICAL') metrics['health.alertCritical'] = true;
        else if (sev === 'WARNING' && !metrics['health.alertWarning']) metrics['health.alertWarning'] = true;
      }
      // Worst active alerts become status-reason lines (tooltip budget: 3).
      const sevRank = (s: string) => (s === 'CRITICAL' ? 0 : s === 'WARNING' ? 1 : 2);
      // The loop aggregates to ONE `appliance-alerts` check (worst-of): the
      // klass is appliance-supplied, so per-klass check ids would be
      // unstable — see HEALTH_CHECK_CATALOG. The sort is worst-first, so the
      // first C/W alert encountered IS the worst one.
      let worstAlert: { severity: 'critical' | 'warning'; message: string } | null = null;
      for (const a of [...active].sort((x, y) => sevRank(parseAlertSeverity(x)) - sevRank(parseAlertSeverity(y))).slice(0, 3)) {
        const sev = parseAlertSeverity(a);
        if (sev !== 'CRITICAL' && sev !== 'WARNING') continue;
        const klass = pickString(a, ['klass']) ?? 'Unknown';
        const alertMsg = `${klass}: ${formatAlertText(a)}`.slice(0, 160);
        const alertSev: 'critical' | 'warning' = sev === 'CRITICAL' ? 'critical' : 'warning';
        healthReasons.push({ severity: alertSev, message: alertMsg, checkId: 'appliance-alerts' });
        if (!worstAlert) worstAlert = { severity: alertSev, message: alertMsg };
      }
      if (worstAlert) checks.push({ id: 'appliance-alerts', status: worstAlert.severity, message: worstAlert.message });
    }
    alertsOk = true;

    // Mirror active alerts into the UNM notification center. Each alert gets a
    // stable dedupe key (class + args) so re-polls upsert instead of flooding,
    // and keys that vanished from this snapshot are resolved below.
    if (settings.notifyAlerts !== false) {
      const seen = new Set<string>();
      for (const a of active) {
        const klass = pickString(a, ['klass']) ?? 'Unknown';
        // Shared with the alerts.dismiss action — keeps UNM rows and appliance
        // alerts matched by the same stable key across polls.
        const key = alertDedupeKey(klass, a['args']);
        seen.add(key);
        // The subject is the tail of the shared key (alert:<klass>:<subject>).
        const subject = key.slice(`alert:${klass}:`.length);

        const sev = parseAlertSeverity(a);
        // formatAlertText substitutes the %(key)s template args (TrueNAS ≥ 25) —
        // raw placeholders must never reach the notification center.
        const text = formatAlertText(a) || klass;
        const hostname = pickString(metrics, ['system.hostname']) ?? host;
        notifier.notify({
          severity: sev === 'CRITICAL' ? 'critical' : sev === 'WARNING' ? 'warning' : 'info',
          title: `${hostname}: ${klass.replace(/Alert$/, '')}${subject ? ` (${subject})` : ''}`,
          message: text.slice(0, 500),
          dedupeKey: key,
          deviceId,
          context: { klass, subject: subject || null, severity: sev },
        });
      }

      // Alerts that disappeared since the last poll → resolve their rows.
      const prev = knownAlertsByHost.get(host) ?? new Set<string>();
      const gone = Array.from(prev).filter((k) => !seen.has(k));
      if (gone.length > 0) notifier.resolve(gone);
      knownAlertsByHost.set(host, seen);
    }
  }

  // --- interface.query: networks inventory + own-interface host rows -------
  // Networks: one row per IP alias. Hosts: the appliance's OWN interfaces as
  // 'self' rows carrying system.hostname — merged by MAC with ARP/NDP entries
  // other devices report for this box (neighbor tables never carry names).
  if (collectInventory && ifacesRes.status === 'fulfilled' && Array.isArray(ifacesRes.value)) {
    const ifaces = ifacesRes.value as Record<string, unknown>[];
    const rows = parseNetworks(ifaces);
    if (rows.length > 0) metrics['networks'] = rows;
    // system.hostname was parsed from system.info in the section above.
    const hostname = pickString(metrics, ['system.hostname']) ?? '';
    const ownHosts = parseOwnHosts(ifaces, hostname);
    if (ownHosts.length > 0) metrics['hosts'] = ownHosts;

    // ports[] → device_ports table (per-device Config page + cross-device views).
    // One row per interface with its live link state; MAC + first IP alias ride
    // in extra so the API can answer "which devices are on this port".
    const portRows: PortRow[] = [];
    for (const i of ifaces) {
      const name = pickString(i, ['description']) || pickString(i, ['name']);
      if (!name) continue;
      const state = (i['state'] ?? {}) as Record<string, unknown>;
      const linkUp = state['link_state'] === 'LINK_STATE_UP';
      const macRaw = typeof state['link_address'] === 'string' ? (state['link_address'] as string).toLowerCase() : null;
      const vlanId = pickNumber(i, ['vlan_tag']);
      let firstIp: string | undefined;
      const aliasesRaw = i['aliases'];
      if (Array.isArray(aliasesRaw)) {
        for (const a of aliasesRaw) {
          let alias: Record<string, unknown> | undefined;
          if (typeof a === 'string') { try { alias = JSON.parse(a) as Record<string, unknown>; } catch { continue; } }
          else if (a && typeof a === 'object') alias = a as Record<string, unknown>;
          const ip = pickString(alias ?? {}, ['address']);
          if (ip) { firstIp = ip; break; }
        }
      }
      portRows.push({
        name,
        status: linkUp ? 'up' : 'down',
        vlanId: vlanId && vlanId > 0 ? vlanId : null,
        extra: {
          ...(macRaw ? { mac: macRaw } : {}),
          ...(firstIp ? { ip: firstIp } : {}),
        },
      });
    }
    if (portRows.length > 0) metrics['ports'] = portRows;
  }

  // --- staticroute.query: routes inventory ---------------------------------
  // v26+ has a dedicated documented CRUD namespace (`staticroute.*`); older
  // releases carry per-interface `static_routes` in interface.query — fall
  // back to that when the method doesn't exist (-32601). Emitted even when
  // EMPTY so a route removed on the appliance vanishes from the Routes page
  // on the next poll (the API treats a present-but-empty array as
  // authoritative; an absent key would not wipe).
  let routes: RouteRow[] | undefined;
  if (staticRoutesRes.status === 'fulfilled' && Array.isArray(staticRoutesRes.value)) {
    routes = parseStaticRoutes(staticRoutesRes.value as Record<string, unknown>[]);
  } else if (
    staticRoutesRes.status === 'rejected' &&
    staticRoutesRes.reason instanceof TruenasRpcError &&
    staticRoutesRes.reason.code === -32601 &&
    ifacesRes.status === 'fulfilled' && Array.isArray(ifacesRes.value)
  ) {
    routes = parseRoutes(ifacesRes.value as Record<string, unknown>[]);
  }
  if (collectInventory && routes !== undefined) metrics['routes'] = routes;

  // --- Services (Services page) ---------------------------------------------
  // One row per service on the appliance, read from the middleware JSON-RPC API
  // (`service.query` — every service the appliance's own UI lists, including
  // the special services the middleware manages outside the init system). Older
  // releases without that method fall back to SSH (systemd / rc scripts).
  // Best-effort — a failed collection yields NO rows and the key is omitted
  // entirely (absent = no wipe of stored rows; we only emit it when collection
  // actually succeeded with at least one row).
  if (collectInventory) {
    try {
      const serviceRows = await collectServices(host, client, creds, body.credentials as Record<string, unknown> | undefined);
      if (serviceRows.length > 0) metrics['services'] = serviceRows;
    } catch (e) {
      // Best-effort — a service-collection failure must not sink the poll.
      console.warn(`[services] collection failed for ${host}: ${errMsg(e)}`);
    }
  }

  // --- Certificates (normalized for the cross-device Certificates page) ----
  // Management HTTPS cert + SSH host key on port 22. Both probes are
  // credential-free and best-effort; a failure simply contributes no row.
  if (collectInventory) {
    const cachedCerts = certCache.get(host, CERT_TTL_MS) ?? null;
    let certRows: CertificateRow[] | null = cachedCerts;
    if (!certRows) {
      // TrueNAS defaults to an HTTPS management UI — probe TLS on the address's
      // port (configured httpsPort, default 443; no row for plain-http).
      const target = parseProbeTarget(host, ports.httpsPort ?? 443);
      certRows =
        target && transport !== 'http'
          ? await collectDeviceCertificates({
              host: target.host,
              httpsPort: target.port,
              servername: target.host,
              sshEnabled: true,
              sshPort: sshPortOf(settings),
              timeoutMs: 5_000,
            })
          : [];
      certCache.set(host, certRows);
    }
    if (certRows.length > 0) metrics['certificates'] = certRows;
  }

  // --- app.query (+ docker.network.query): containers inventory --------------
  // Best-effort extra — never counts toward health. Emitted even when EMPTY so
  // an uninstalled app vanishes from the Containers page on the next poll
  // (present-but-empty is authoritative; absent key would not wipe).
  //
  // Enrichment (static IPs via app.config, real MACs/IPs/start times via SSH)
  // runs in the BACKGROUND with a 15-min cache — this handler only SCHEDULES
  // stale parts and reads whatever cached state exists right now. The poll
  // itself stays within its budget no matter how many apps are installed.
  if (!collectApps) {
    // Collection disabled by option — emit EMPTY arrays so previously collected
    // apps/containers (and their docker host rows) are wiped on this poll: an
    // ABSENT key would never clear stale rows, present-but-empty is the
    // authoritative wipe. No app.query/docker.network RPCs were sent and no
    // enrichment (app.config wave / SSH inspect) is scheduled while disabled.
    metrics['containers'] = [];
    metrics['dockerHosts'] = [];
    metrics['installedPackages'] = [];
  } else if (collectInventory && appsRes.status === 'fulfilled' && Array.isArray(appsRes.value)) {
    const apps = appsRes.value as Record<string, unknown>[];

    // Optional SSH slot — the plugin's PRIMARY is a username/password that must
    // NOT be reused for SSH, so only an explicitly bound ssh slot counts.
    const sshCreds = resolveSshCredentials(body.credentials as Record<string, unknown> | undefined, { slotOnly: true });

    ensureEnrichment({
      host,
      client,
      creds,
      sshCreds,
      apps,
      log: (level, message) => (level === 'warn' ? logger.warn(message, { deviceId }) : logger.info(message, { deviceId })),
    });

    // Container BOM — background `docker exec` probe over the SAME ssh slot as
    // the enrichment above (6 h TTL cache, 15-min retry while uncovered).
    // Schedules only; /monitoring reads whatever cached rows exist right now.
    // Skipped entirely when the option is off (no SSH traffic at all).
    if (collectBom) {
      ensureBom(
        host,
        sshCreds,
        (level, message) => (level === 'warn' ? logger.warn(message, { deviceId }) : logger.info(message, { deviceId }))
      );
    }

    const enrichment = getEnrichment(host);
    const serviceDetailsByApp = enrichment?.serviceDetails ?? new Map<string, ServiceNetDetail[]>();
    const dockerInfo = enrichment?.dockerInfo; // undefined until the first SSH cycle completes

    const dockerNets =
      dockerNetsRes.status === 'fulfilled' && Array.isArray(dockerNetsRes.value)
        ? parseDockerNetworks(dockerNetsRes.value as Record<string, unknown>[])
        : new Map<string, { driver: string; subnets: string[] }>();
    metrics['containers'] = buildContainerRows(apps, serviceDetailsByApp, dockerNets, dockerInfo, enrichment?.dockerStats);

    // Container BOM rows (`component: 'container'`) for the CVE/vulnerability
    // feature. Option OFF → authoritative wipe ([]). ON → emit whatever the
    // cache holds for running containers (partial coverage is fine — ingestion
    // never wipes a container missing from this batch); null omits the key so
    // the API keeps its previous rows.
    if (!collectBom) {
      metrics['installedPackages'] = [];
    } else {
      const bomRows = getBomRows(host);
      if (bomRows !== null) metrics['installedPackages'] = bomRows;
    }

    // Host inventory (source 'docker'): one row per container with a REAL MAC —
    // only possible via `docker inspect` over SSH (the public API exposes no
    // per-container MAC anywhere). Rows carry mac + ip + hostname so the API's
    // merge-by-MAC joins them with ARP/NDP entries other devices report. When
    // no ssh slot is bound (or before the first successful cycle) this stays
    // empty — containers without a known MAC are NOT stored as host rows.
    const dockerHosts: { mac: string; ip: string; hostname?: string }[] = [];
    if (dockerInfo && Array.isArray(dockerInfo)) {
      // Map container id → app name for the hostname label.
      const appNameById = new Map<string, string>();
      for (const a of apps) {
        const aw = (a['active_workloads'] ?? {}) as Record<string, unknown>;
        const details = Array.isArray(aw['container_details']) ? (aw['container_details'] as Record<string, unknown>[]) : [];
        for (const d of details) {
          const id = pickString(d, ['id']);
          if (id && !appNameById.has(id)) appNameById.set(id, pickString(a, ['name', 'id']) ?? '');
        }
      }
      // Map container id → compose `hostname` (the L3 name the container is
      // actually reachable by on its network — what ARP/NDP tables and DNS
      // resolve to). Prefer an explicit service match; for single-service apps
      // (the common case) the one service's hostname IS the container's.
      const composeHostnameById = new Map<string, string>();
      for (const a of apps) {
        const appName = pickString(a, ['name', 'id']);
        if (!appName) continue;
        const svcDetails = serviceDetailsByApp.get(appName);
        if (!svcDetails || svcDetails.length === 0) continue;
        const aw = (a['active_workloads'] ?? {}) as Record<string, unknown>;
        const details = Array.isArray(aw['container_details']) ? (aw['container_details'] as Record<string, unknown>[]) : [];
        for (const d of details) {
          const id = pickString(d, ['id']);
          if (!id || composeHostnameById.has(id)) continue;
          const svcName = pickString(d, ['service_name']) ?? '';
          const svc = svcDetails.find((s) => s.hostname === svcName) ?? (svcDetails.length === 1 ? svcDetails[0] : undefined);
          if (svc?.hostname) composeHostnameById.set(id, svc.hostname);
        }
      }
      const seenMacIps = new Set<string>();
      for (const d of dockerInfo) {
        if (d.state !== 'running') continue; // stopped containers have no live address
        for (const n of d.nets) {
          if (!n.ip || n.ip === '0.0.0.0' || n.ip === '::') continue;
          const key = `${n.mac}|${n.ip}`;
          if (seenMacIps.has(key)) continue;
          seenMacIps.add(key);
          // Compose L3 hostname first — it is the name other devices see on the
          // wire. Fall back to the app name, then the docker container name.
          const hostname = composeHostnameById.get(d.id) || appNameById.get(d.id) || d.name;
          if (hostname) dockerHosts.push({ mac: n.mac, ip: n.ip, hostname });
        }
      }
    }
    metrics['dockerHosts'] = dockerHosts;
  }

  // --- app.image.query: image inventory (Containers page → images panel) -----
  // Best-effort extra — never counts toward health. Independent of the app.query
  // outcome above (the two RPCs are separate). Emitted even when EMPTY so a
  // removed image vanishes from the page on the next poll (present-but-empty is
  // authoritative; an absent key would not wipe). Skipped while collectApps is
  // off — no image RPC traffic to the appliance at all.
  if (!collectApps) {
    metrics['images'] = [];
  } else if (collectInventory && appImagesRes.status === 'fulfilled' && Array.isArray(appImagesRes.value)) {
    metrics['images'] = buildImageRows(appImagesRes.value as Record<string, unknown>[]);
  }

  // --- Updates page: `updates[]` metric --------------------------------------
  // One row per genuinely-available update (firmware / app / image). Emitted
  // ONLY on inventory-due polls AND only when every enabled source succeeded
  // this poll — a transient RPC failure omits the key entirely so stale rows
  // are never wiped by a bad cycle (same contract as containers/images above).
  // Present-but-empty is authoritative: an applied update vanishes next poll.
  const updatesReady = collectInventory &&
    (collectApps ? appsRes.status === 'fulfilled' && appImagesRes.status === 'fulfilled' : true);
  if (updatesReady) {
    metrics['updates'] = buildUpdateRows({
      version: pickString(metrics, ['system.swVersion']),
      updateAvail: updateAvailRes.status === 'fulfilled' ? updateAvailRes.value : null,
      branch: updateConfigRes.status === 'fulfilled' && updateConfigRes.value ? (pickString(updateConfigRes.value, ['profile']) ?? null) : null,
      apps: collectApps && appsRes.status === 'fulfilled' && Array.isArray(appsRes.value) ? (appsRes.value as Record<string, unknown>[]) : [],
      appImages: collectApps && appImagesRes.status === 'fulfilled' && Array.isArray(appImagesRes.value) ? (appImagesRes.value as Record<string, unknown>[]) : [],
    });
  }

  // --- vm.query: VMs inventory ---------------------------------------------
  // Best-effort extra — never counts toward health. Emitted even when EMPTY so
  // a deleted VM vanishes from the VMs page on the next poll (present-but-
  // empty is authoritative; an absent key would not wipe). Skipped while
  // collectVms is off — no vm.query RPC traffic to the appliance at all.
  if (!collectVms) {
    metrics['vms'] = [];
    metrics['vmHosts'] = [];
  } else if (collectInventory && vmsRes.status === 'fulfilled' && Array.isArray(vmsRes.value)) {
    const rawVms = vmsRes.value as Record<string, unknown>[];

    // Schedule the background SSH enrichment for live guest IPs and uptimes —
    // /monitoring never blocks on it; reads whatever cached state exists now.
    ensureVmEnrichment({
      host,
      sshCreds: resolveSshCredentials(body.credentials as Record<string, unknown> | undefined, { slotOnly: true }),
      vms: rawVms,
      log: (level, message) => (level === 'warn' ? logger.warn(message, { deviceId }) : logger.info(message, { deviceId })),
    });

    const vmEnrich = getVmEnrichment(host);
    const vmIps = vmEnrich?.ipsByMac ?? new Map<string, string>();
    metrics['vms'] = buildVmRows(rawVms, vmEnrich?.uptimeByVmName);

    // Host inventory (source 'vm'): one row per VM NIC with a REAL MAC. TrueNAS
    // assigns every VM NIC a real 00:a0:98:* MAC at creation time — no SSH
    // needed for the MAC itself. The live IP comes from `virsh domifaddr` over
    // SSH (cached); without it the row is emitted with an empty IP and the API
    // merges it by MAC once any device's ARP/NDP table reports the address.
    const vmHosts: { mac: string; ip?: string; hostname?: string }[] = [];
    for (const v of rawVms) {
      if (!v || typeof v !== 'object') continue;
      const name = pickString(v, ['name']);
      if (!name) continue;
      const status = (v['status'] ?? {}) as Record<string, unknown>;
      // Stopped VMs have no live address — their NIC MACs are still valid host
      // rows (the guest exists on the network fabric), but only RUNNING guests
      // get an IP attached.
      const running = status['state'] === 'RUNNING';
      const devicesRaw = Array.isArray(v['devices']) ? (v['devices'] as Record<string, unknown>[]) : [];
      for (const d of devicesRaw) {
        const dev = normalizeVmDevice(d);
        if (!dev || dev.dtype !== 'NIC') continue;
        const mac = pickString(dev.attrs, ['mac']);
        if (!mac) continue; // no MAC assigned yet — nothing to insert into hosts
        vmHosts.push({
          mac: mac.toLowerCase(),
          ...(running && vmIps.get(mac.toLowerCase()) ? { ip: vmIps.get(mac.toLowerCase()) as string } : {}),
          hostname: name,
        });
      }
    }
    metrics['vmHosts'] = vmHosts;
  }

  // --- device.get_gpus: GPU inventory (+ live counters over SSH) -------------
  // Best-effort extra — never counts toward health. The appliance's own PCI
  // enumeration is the authoritative INVENTORY (works without any vendor tool);
  // when an ssh slot is bound we additionally run the shared SDK probe script
  // (nvidia-smi / rocm-smi + sysfs) and merge its live counters onto the same
  // rows by normalized PCI slot. Emitted even when EMPTY so a removed GPU
  // vanishes on the next poll (present-but-empty is authoritative; an absent
  // key would not wipe). Skipped entirely while collectGpus is off — no RPC or
  // SSH traffic at all.
  if (!collectGpus) {
    /* option off — omit the key entirely (no wipe, zero GPU traffic) */
  } else if (collectInventory && gpusRes.status === 'fulfilled' && Array.isArray(gpusRes.value)) {
    const rawGpus = gpusRes.value as Record<string, unknown>[];
    // TrueNAS reports addr.pci_slot as "domain:bus:device" (function omitted,
    // e.g. "0000:00:02"); the SDK probe uses sysfs slots ("0000:41:00.0").
    // Normalize to the full sysfs form for the PK + merge key while keeping
    // the appliance's own value in extra.pci_slot_raw. Idempotent on input
    // that is already normalized (the SSH-merge lookup re-normalizes rows).
    const normSlot = (s?: string | null): string => {
      if (!s) return '';
      const t = s.trim().toLowerCase();
      // Sysfs form is "domain:bus:device.fn" (TWO colons, one dot — see the
      // SDK's parsePciGpuSection slot regex). TrueNAS omits the function.
      let m = t.match(/^([0-9a-f]{4}):([0-9a-f]{2}):([0-9a-f]{2})(?:\.([0-7]))?$/); // domain:bus:device[.fn]
      if (m) return `${m[1]}:${m[2]}:${m[3]}${m[4] ? `.${m[4]}` : '.0'}`;
      m = t.match(/^([0-9a-f]{2}):([0-9a-f]{2})(?:\.([0-7]))?$/); // bus:device[.fn] (no domain)
      if (m) return `0000:${m[1]}:${m[2]}${m[3] ? `.${m[3]}` : '.0'}`;
      return t;
    };
    const rows: GpuRow[] = rawGpus.map((g) => {
      const addr = (g['addr'] ?? {}) as Record<string, unknown>;
      const rawSlot = pickString(addr, ['pci_slot']) ?? '';
      // Store the normalized sysfs form — stable PK at ingest + merge key for
      // the SSH live counters; keep the appliance's own value in extra.
      const slot = normSlot(rawSlot) || rawSlot;
      return {
        name: pickString(g, ['description']) || `GPU ${slot}`,
        vendor: pickString(g, ['vendor']) ?? undefined,
        slot,
        extra: {
          pci_slot_raw: rawSlot || null,
          available_to_host: g['available_to_host'] === true,
          uses_system_critical_devices: g['uses_system_critical_devices'] === true,
          ...(typeof g['critical_reason'] === 'string' ? { critical_reason: g['critical_reason'] } : {}),
        },
      };
    });
    // Live counters over the bound SSH slot (best-effort — a missing slot or a
    // failed exec simply leaves the sysfs/RPC fields as-is). One combined
    // round-trip via the shared SDK probe script.
    const gpuSshCreds = resolveSshCredentials(body.credentials as Record<string, unknown> | undefined, { slotOnly: true });
    if (gpuSshCreds) {
      try {
        const c = await sshPool.get(host, hostSshPort(host), gpuSshCreds, { hostKeyVerifier: dynamicSshHostVerifier(host, hostSshPort(host)) });
        const liveRows = await collectGpuRows({ exec: (cmd, t) => c.exec(cmd, gpuSshCreds, t) });
        if (liveRows !== null) {
          for (const lr of liveRows) {
            const target = rows.find((r) => normSlot(r.slot) === lr.slot);
            if (!target) continue; // RPC row is authoritative for identity
            // The appliance's description beats the SDK's "VENDOR GPU (slot)"
            // FALLBACK name — only a real marketing name (nvidia-smi / rocm-smi
            // / curated PCI table) may replace it. Vendor/driver fill in when
            // the RPC row lacks them (TrueNAS reports neither for some cards).
            if (!target.vendor && lr.vendor && lr.vendor !== 'UNKNOWN') target.vendor = lr.vendor;
            if (!target.driver && lr.driver) target.driver = lr.driver;
            if (lr.driverVersion) target.driverVersion = lr.driverVersion;
            if (typeof lr.vramBytes === 'number') target.vramBytes = lr.vramBytes;
            if (typeof lr.utilPercent === 'number') target.utilPercent = lr.utilPercent;
            if (typeof lr.memUtilPercent === 'number') target.memUtilPercent = lr.memUtilPercent;
            if (typeof lr.tempCelsius === 'number') target.tempCelsius = lr.tempCelsius;
            if (typeof lr.powerWatts === 'number') target.powerWatts = lr.powerWatts;
            if (typeof lr.coreClockMhz === 'number') target.coreClockMhz = lr.coreClockMhz;
            if (typeof lr.maxCoreClockMhz === 'number') target.maxCoreClockMhz = lr.maxCoreClockMhz;
            // A REAL marketing name from nvidia-smi / rocm-smi beats the PCI
            // description — but never the SDK's "VENDOR GPU (slot)" fallback,
            // which is strictly less informative than the appliance's own text.
            if (lr.name && !/^[A-Z]+ GPU \(/.test(lr.name)) target.name = lr.name;
          }
        }
      } catch {
        /* best-effort — a failed GPU probe must never sink the poll */
      }
    }
    metrics['gpus'] = rows;
  }

  // --- system.dmidecode_info: board serial + real hardware model fallback ---
  // system.info's `model` is the CPU; the baseboard product name is the actual
  // appliance model. Serial: DMI values are often placeholders — skip those.
  if (dmiRes.status === 'fulfilled' && dmiRes.value && typeof dmiRes.value === 'object') {
    const dmi = dmiRes.value as Record<string, unknown>;
    const boardModel = pickString(dmi, ['baseboard-product-name', 'system-product-name']);
    if (!isPlaceholder(boardModel)) metrics['system.model'] = boardModel;
    const boardSerial = pickString(dmi, ['system-serial-number', 'baseboard-serial-number']);
    if (!isPlaceholder(boardSerial) && !metrics['system.serialNumber']) {
      metrics['system.serialNumber'] = boardSerial;
    }
  }

  // --- Health mapping (only the three CORE calls count — networks/dmidecode
  // are best-effort extras and never affect health) ---
  let health: Health;
  if (failures === 3) {
    health = 'critical';
    metrics['system.error'] = firstError || 'All TrueNAS API calls failed';
    const reachMsg = `All TrueNAS API calls failed${firstError ? ` — ${firstError}` : ''}`.slice(0, 160);
    healthReasons.push({ severity: 'critical', message: reachMsg, checkId: 'api-reachability' });
    checks.push({ id: 'api-reachability', status: 'critical', message: reachMsg });
  } else {
    const poolRows = metrics['pools'] as { name?: string; status?: string }[] | undefined;
    const offlinePools = (poolRows ?? []).filter((r) => r.status === 'OFFLINE');
    const degradedPools = (poolRows ?? []).filter((r) => r.status === 'DEGRADED' || r.status === 'FAULTED');
    for (const p of offlinePools.slice(0, 2)) {
      const poolMsg = `Pool ${p.name} is OFFLINE`;
      healthReasons.push({ severity: 'critical', message: poolMsg, checkId: 'pool-offline' });
      checks.push({ id: 'pool-offline', status: 'critical', message: poolMsg });
    }
    for (const p of degradedPools.slice(0, 2)) {
      const poolMsg = `Pool ${p.name} is ${p.status}`;
      healthReasons.push({ severity: 'warning', message: poolMsg, checkId: 'pool-state' });
      checks.push({ id: 'pool-state', status: 'warning', message: poolMsg });
    }
    if (offlinePools.length > 0 || metrics['health.alertCritical']) health = 'critical';
    else if (degradedPools.length > 0 || metrics['health.alertWarning'] || failures > 0) {
      health = 'warning';
      // Partial core-call failure — say which call, not just "degraded".
      if (failures > 0 && firstError) {
        const partialMsg = `Monitoring partial — ${firstError}`.slice(0, 160);
        healthReasons.push({ severity: 'warning', message: partialMsg, checkId: 'monitoring-partial' });
        checks.push({ id: 'monitoring-partial', status: 'warning', message: partialMsg });
      }
    } else {
      health = sysInfoOk && poolsOk ? 'ok' : 'warning';
      // Uncategorized fallback — no catalog id binds to it, so it stays a
      // reason-only line (no checkId, no checks[] entry).
      if (health === 'warning') healthReasons.push({ severity: 'warning', message: 'Core monitoring calls did not all succeed' });
    }
  }

  // Internal flags are not user-facing metrics.
  delete metrics['health.alertCritical'];
  delete metrics['health.alertWarning'];

  if (health !== 'ok') {
    logger.warn(`Monitoring poll for ${host} returned health=${health}${firstError ? ` (${firstError})` : ''}`, { deviceId, context: { host } });
  }

  res.status(200).json({
    deviceId: deviceId ?? null,
    collectedAt: new Date().toISOString(),
    health,
    // Human-readable reasons for a non-ok health (status-badge tooltip in the
    // webapp) — omitted when healthy so old APIs see an unchanged response.
    ...(health !== 'ok' && healthReasons.length > 0 ? { healthReasons: healthReasons.slice(0, 8) } : {}),
    // Per-check results (device-health-catalog): present whenever any check
    // fired OR the aggregate is non-ok, so the API can reconcile per-check
    // state (upsert the fired ids, delete the rest) from this one payload.
    // Additive — an old API ignores the key entirely.
    ...(checks.length > 0 || health !== 'ok' ? { checks } : {}),
    metrics,
    metricDescriptors: descriptorsFromMetrics(metrics),
    // Echo of the effective settings — proof the API→plugin injection loop works.
    activeSettings: { transport, timeoutMs, logToApi: settings.logToApi === true, notifyAlerts: settings.notifyAlerts === true },
  });
}

/**
 * Descriptors generated DYNAMICALLY from the metrics actually collected, so the
 * UI always matches the data (works across TrueNAS versions). Mirrors the
 * OPNsense plugin's approach; static /discover descriptors cover the rest.
 */
function descriptorsFromMetrics(metrics: Record<string, unknown>): MetricDescriptor[] {
  const out: MetricDescriptor[] = [];
  if ('system.cpuLoad' in metrics) out.push(gaugeMetric('system.cpuLoad', 'CPU Load (1-min avg)', { unit: '%', min: 0, max: 100, group: 'System', summary: true }));
  if ('system.memoryTotal' in metrics)
    out.push({ key: 'system.memoryTotal', label: 'Memory Total', type: 'number', visualization: 'text', unit: 'bytes', format: 'bytes', group: 'System' });
  if ('storage.poolUsedPct' in metrics) out.push(gaugeMetric('storage.poolUsedPct', 'Pool Usage (all pools)', { unit: '%', min: 0, max: 100, group: 'Storage', summary: true }));
  for (const key of ['system.swVersion', 'system.hostname', 'system.model', 'system.serialNumber'] as const) {
    if (key in metrics) out.push(textMetric(key, key.split('.')[1] ?? key, { group: 'System' }));
  }
  if ('system.uptime' in metrics)
    out.push({ key: 'system.uptime', label: 'Uptime', type: 'number', visualization: 'text', unit: 's', format: 'duration', group: 'System' });
  if ('alerts.active' in metrics) out.push(gaugeMetric('alerts.active', 'Active Alerts', { min: 0, group: 'Storage' }));
  if (Array.isArray(metrics['networks'])) {
    const rows = metrics['networks'] as Record<string, unknown>[];
    out.push({
      key: 'networks',
      label: 'Network Configuration',
      type: 'string',
      visualization: 'table',
      columns: ['name', 'ip', 'prefix', 'version', 'vlanId', 'mac', 'status'],
      group: 'Storage',
    });
  }
  if (Array.isArray(metrics['pools'])) {
    const rows = metrics['pools'] as Record<string, unknown>[];
    out.push({
      key: 'pools',
      label: 'Pools',
      type: 'string',
      visualization: 'table',
      columns: POOL_TABLE_COLUMNS,
      rows: rows.map((r) => String(r['name'] ?? '')),
      group: 'Storage',
    });
  }
  if (Array.isArray(metrics['routes']) && (metrics['routes'] as unknown[]).length > 0) {
    out.push({
      key: 'routes',
      label: 'Static Routes',
      type: 'string',
      visualization: 'table',
      columns: ['destination', 'gateway', 'protocol', 'status'],
      group: 'Storage',
    });
  }
  if (Array.isArray(metrics['services']) && (metrics['services'] as unknown[]).length > 0) {
    out.push({
      key: 'services',
      label: 'Services',
      type: 'string',
      visualization: 'table',
      columns: ['name', 'type', 'status', 'description'],
      group: 'System',
    });
  }
  if (Array.isArray(metrics['filesystems']) && (metrics['filesystems'] as unknown[]).length > 0) {
    out.push({
      key: 'filesystems',
      label: 'Filesystems',
      type: 'string',
      visualization: 'table',
      columns: ['name', 'type', 'mountpoint', 'sizeBytes', 'usedBytes', 'freeBytes', 'status'],
      group: 'Storage',
    });
  }
  if (Array.isArray(metrics['disks']) && (metrics['disks'] as unknown[]).length > 0) {
    out.push({
      key: 'disks',
      label: 'Physical Disks',
      type: 'string',
      visualization: 'table',
      columns: ['name', 'model', 'serial', 'capacityBytes', 'rotationRate', 'health', 'poolName'],
      group: 'Storage',
    });
  }
  if (Array.isArray(metrics['shares']) && (metrics['shares'] as unknown[]).length > 0) {
    out.push({
      key: 'shares',
      label: 'Shares',
      type: 'string',
      visualization: 'table',
      columns: ['name', 'type', 'path', 'status', 'sessionCount'],
      group: 'Storage',
    });
  }
  if (Array.isArray(metrics['shareSessions']) && (metrics['shareSessions'] as unknown[]).length > 0) {
    out.push({
      key: 'shareSessions',
      label: 'Active Share Sessions',
      type: 'string',
      visualization: 'table',
      columns: ['type', 'shareName', 'clientAddress', 'user'],
      group: 'Storage',
    });
  }
  if (Array.isArray(metrics['containers']) && (metrics['containers'] as unknown[]).length > 0) {
    out.push({
      key: 'containers',
      label: 'Containers (Apps)',
      type: 'string',
      visualization: 'table',
      columns: ['name', 'state', 'image', 'version'],
      group: 'Storage',
    });
  }
  if (Array.isArray(metrics['images']) && (metrics['images'] as unknown[]).length > 0) {
    out.push({
      key: 'images',
      label: 'Docker Images',
      type: 'string',
      visualization: 'table',
      columns: ['name', 'sizeBytes', 'createdAt', 'updateAvailable'],
      group: 'Storage',
    });
  }
  if (Array.isArray(metrics['gpus']) && (metrics['gpus'] as unknown[]).length > 0) {
    out.push({
      key: 'gpus',
      label: 'GPUs',
      type: 'string',
      visualization: 'table',
      columns: ['name', 'vendor', 'slot', 'driver', 'driverVersion', 'vramBytes', 'utilPercent', 'tempCelsius'],
      group: 'GPU',
    });
  }
  if ('system.error' in metrics) out.push(textMetric('system.error', 'Error', { group: 'System' }));
  return out;
}

// ---------------------------------------------------------------------------
// POST /config — executes ONE action step against one appliance. The API's
// config-job worker dispatches here with {actionId, input, credentials}; the
// plugin owns ALL logic (schema validation + JSON-RPC call). Same contract as
// the other plugins: 200 + { success, result } on every path.
// ---------------------------------------------------------------------------
/**
 * Resolves the appliance address for a client. Unlike hostFromAddress (which
 * strips ports — fine for the conventional 443/80 case), the WebSocket URL
 * resolver needs the FULL host:port, so we pass the trimmed management address
 * through as-is (an explicit http(s) scheme is converted to ws(s) by the client).
 */
function applianceHost(managementAddress: unknown): string {
  return typeof managementAddress === 'string' ? managementAddress.trim() : '';
}

/**
 * Classifies a thrown config-action error for the UNM plan executor's retry
 * logic (ActionResult.retryable). TRANSIENT = the appliance/channel was not
 * reachable or ready at that moment — a re-dispatch can succeed:
 *   - TruenasRpcError WITHOUT an RPC code: transport failure (timeout,
 *     "WebSocket session unresponsive", socket drop) — e.g. the box is busy
 *     with an update, rebooting, or its middlewared is overloaded;
 *   - SshError: SSH channel down / appliance unreachable over that path.
 * A TruenasRpcError WITH a code is a JSON-RPC METHOD rejection (validation,
 * "app not found", …) — deterministic, so it stays a HARD failure. Auth errors
 * are hard too (retries cannot fix bad credentials).
 */
function isTransientConfigError(e: unknown): boolean {
  if (e instanceof SshError) return true;
  if (e instanceof TruenasRpcError && e.code === undefined) return true; // transport-level only
  return false;
}

app.post('/config', async (req, res) => {
  const body = req.body ?? {};
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId : null;
  // The UNM display name — labels artifacts the action creates (e.g. config backups in the file repo).
  const deviceName = typeof body.deviceName === 'string' && body.deviceName !== '' ? body.deviceName : null;
  const host = applianceHost(body.managementAddress);

  // Registry shape preferred; legacy `{action, payload}` maps onto it.
  const actionId: string | undefined = typeof body.actionId === 'string' ? body.actionId : (typeof body.action === 'string' ? body.action : undefined);
  const input: Record<string, unknown> =
    body.input && typeof body.input === 'object'
      ? (body.input as Record<string, unknown>)
      : body.payload && typeof body.payload === 'object'
        ? (body.payload as Record<string, unknown>)
        : {};

  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  const transport = transportOf(settings);
  const ports = portsOf(settings);
  setHostSshPort(host, sshPortOf(settings));
  const timeoutMs = clampInt(settings.timeoutMs, 500, 60000, 5000);

  if (!actionId) {
    res.status(400).json({ success: false, result: { error: 'Missing actionId (or legacy "action")' } });
    return;
  }
  if (!host) {
    res.status(400).json({ success: false, result: { error: 'Missing managementAddress' } });
    return;
  }

  const action = actionRegistry.getAction(actionId);
  if (!action) {
    res.status(400).json({ success: false, result: { error: `Unknown action "${actionId}"` } });
    return;
  }

  // Credentials: API-key slot (if bound) takes precedence over username/password.
  const apiKeyUsername = typeof settings.apiKeyUsername === 'string' ? settings.apiKeyUsername.trim() : '';
  const { creds, error: credError } = resolveCredentials(body.credentials as Record<string, unknown> | undefined, apiKeyUsername);
  if (!creds) {
    res.status(200).json({ success: false, result: { error: credError ?? 'Missing credentials' } });
    return;
  }

  // Validate input against the action's declared schema — the plugin is the
  // authority on what it accepts; the API only checks that the id exists.
  const issues = validateInput(action.inputSchema, input);
  if (issues.length > 0) {
    res.status(200).json({ success: false, result: { error: `Invalid input for ${actionId}: ${issues.map((i) => `${i.path}: ${i.message}`).join('; ')}` } });
    return;
  }

  try {
    // Certificate pinning — a config action transmits real credentials; refuse
    // the connection when the appliance's key differs from UNM's inventory.
    await assertPinned(req, host, transport, ports);

    // host + rawCredentials let slot-based actions (e.g. containers.logs.read over SSH)
    // reach the appliance on a different channel than the RPC socket; deviceId feeds
    // audit trails (file-repo usage rows); deviceName labels created artifacts;
    // uploadViaSftp gates the SFTP upload fallback.
    const ctx: TruenasActionContext = { client: getClient(host, transport, timeoutMs, ports), creds, host, deviceId, deviceName, rawCredentials: body.credentials as Record<string, unknown> | null, uploadViaSftp: settings.uploadViaSftp !== false };
    const result = await action.execute(ctx, input);
    // This plugin reports failures as { success:false, details:{ error } } — the SDK's
    // ActionResult contract puts `error`/`retryable`/`waitMs` at the TOP level of the
    // result (the plan executor reads them there; without this normalization every
    // action failure surfaces in plans as "unknown error"). Promote on the wire.
    if (result.success === false && typeof result.error !== 'string') {
      const d = (result.details ?? {}) as Record<string, unknown>;
      if (typeof d['error'] === 'string') result.error = d['error'];
      if (typeof result.retryable !== 'boolean' && typeof d['retryable'] === 'boolean') result.retryable = d['retryable'];
      if (result.waitMs === undefined && typeof d['waitMs'] === 'number') result.waitMs = d['waitMs'];
    }
    res.status(200).json({ success: result.success, result });
  } catch (err) {
    logger.error(`Config action ${actionId} failed for ${host}: ${errMsg(err)}`, { deviceId, context: { host, actionId } });
    // Transport-level failures are transient — the plan executor re-dispatches
    // them per the plan's retry policy. Method rejections stay hard failures.
    const retryable = isTransientConfigError(err);
    res.status(200).json({ success: false, result: { error: errMsg(err), ...(retryable ? { retryable: true } : {}) } });
  }
});

// ---------------------------------------------------------------------------
// POST /preflight — READ-ONLY best-guess resolution for a fleet intent (the
// rollout wizard's step 2). Advisory by contract: any probe failure degrades to
// `degraded:true` and NEVER blocks planning. Resolvers live in actions.ts.
// ---------------------------------------------------------------------------
app.post('/preflight', async (req, res) => {
  const body = req.body ?? {};
  const intentActionId = typeof body.intentActionId === 'string' ? body.intentActionId : undefined;
  const inputs: Record<string, unknown> = body.inputs && typeof body.inputs === 'object' ? (body.inputs as Record<string, unknown>) : {};
  const dev = (body.device ?? {}) as Record<string, unknown>;
  const managementAddress = typeof dev.managementAddress === 'string' ? dev.managementAddress : undefined;

  if (!intentActionId || !managementAddress) {
    res.status(400).json({ error: 'intentActionId and device.managementAddress are required' });
    return;
  }
  const resolver = PREFLIGHT_RESOLVERS[intentActionId];
  if (!resolver) {
    res.status(400).json({ error: `No preflight resolver for intent "${intentActionId}"` });
    return;
  }

  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  const host = applianceHost(managementAddress);
  setHostSshPort(host, sshPortOf(settings));
  const timeoutMs = clampInt(settings.timeoutMs, 500, 60000, 5000);

  try {
    // Same credential assembly as /config — primary secret + bound slots.
    const apiKeyUsername = typeof settings.apiKeyUsername === 'string' ? settings.apiKeyUsername.trim() : '';
    const { creds } = resolveCredentials((dev.credentials ?? {}) as Record<string, unknown>, apiKeyUsername);
    if (!creds) {
      res.status(200).json({ result: { deviceId: String(dev.deviceId ?? ''), values: [], degraded: true, error: 'Missing credentials' } });
      return;
    }
    const ctx: TruenasActionContext = { client: getClient(host, transportOf(settings), timeoutMs, portsOf(settings)), creds, host, deviceId: typeof dev.deviceId === 'string' ? dev.deviceId : undefined };
    const result = await resolver(ctx, inputs);
    res.status(200).json({ result });
  } catch (err) {
    // Preflight is advisory — a probe failure degrades the suggestion.
    res.status(200).json({ result: { deviceId: String(dev.deviceId ?? ''), values: [], degraded: true, error: errMsg(err) } });
  }
});

// ---------------------------------------------------------------------------
// POST /state — dynamic device-state document for the UNM Config page. The API
// broker (api/src/deviceState.ts) calls this with fresh credentials + injected
// settings and returns the response verbatim to the webapp. All three reads are
// best-effort: a failing endpoint yields an empty section, not an error.
// ---------------------------------------------------------------------------
app.post('/state', stateHandler(async (body: StateRequestBody, req) => {
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  const transport = transportOf(settings);
  const ports = portsOf(settings);
  const timeoutMs = clampInt(settings.timeoutMs, 500, 60000, 5000);

  const host = applianceHost(body.managementAddress);
  if (!host) throw new Error('Missing managementAddress');

  const apiKeyUsername = typeof settings.apiKeyUsername === 'string' ? settings.apiKeyUsername.trim() : '';
  const { creds, error: credError } = resolveCredentials(body.credentials as Record<string, unknown> | undefined, apiKeyUsername);
  if (!creds) throw new Error(credError ?? 'Missing credentials');

  // Certificate pinning — /state reads live data with credentials; verify first.
  await assertPinned(req, host, transport, ports);

  const client = getClient(host, transport, timeoutMs, ports);
  const [sysInfoRes, poolsRes, ifacesRes, updateConfigRes, enclosuresRes, disksRes] = await Promise.allSettled([
    client.call<Record<string, unknown>>('system.info', [], creds),
    client.call<Record<string, unknown>[]>('pool.query', [], creds),
    client.call<Record<string, unknown>[]>('interface.query', [], creds),
    // The configured update branch/profile — shown on the System item and
    // switchable via the update.profile.set action (best-effort like the rest).
    client.call<Record<string, unknown>>('update.config', [], creds),
    // Drive bays for the enclosure tray — [] on non-iX hardware (the virtual
    // disk.query fallback then takes over); filterable_api_method takes [filters, options].
    client.call<Record<string, unknown>[]>('enclosure2.query', [[], {}], creds),
    // Every physical disk (incl. external JBODs) — the virtual drive-bay view
    // when no native enclosure management exists.
    client.call<Record<string, unknown>[]>('disk.query', [], creds),
  ]);

  return buildTruenasState({
    sysInfo: sysInfoRes.status === 'fulfilled' ? sysInfoRes.value : undefined,
    pools: poolsRes.status === 'fulfilled' && Array.isArray(poolsRes.value) ? poolsRes.value : [],
    ifaces: ifacesRes.status === 'fulfilled' && Array.isArray(ifacesRes.value) ? ifacesRes.value : [],
    updateConfig: updateConfigRes.status === 'fulfilled' ? updateConfigRes.value : undefined,
    enclosures: enclosuresRes.status === 'fulfilled' && Array.isArray(enclosuresRes.value) ? enclosuresRes.value : [],
    disks: disksRes.status === 'fulfilled' && Array.isArray(disksRes.value) ? disksRes.value : [],
  });
}, 'ix-truenas-plugin'));

// ---------------------------------------------------------------------------
// POST /probe — SHORT-CYCLE live telemetry (capability 'probe'). The webapp's
// Containers page polls this every few seconds through the API broker.
// Requires a bound ssh slot — without one this throws and the webapp falls back
// to the slower enrichment data in the inventory rows.
// Probe keys:
//   - 'containerStats' (default): per-container CPU/RAM/I-O from ONE
//     `docker stats --no-stream` over the shared SSH pool (connection reused);
//     rates come from dedicated probe trackers so fast cycles don't disturb the
//     15-min enrichment baselines.
//   - 'containerStates': the live state of ALL containers from one cheap
//     `docker ps -a` (sub-second, zero TrueNAS API load) — real docker states
//     ('running', 'exited', …), so a caller can watch specific containers
//     through a start/stop transition. The optional `names` request field
//     restricts the result to a subset of container names. An EMPTY map is
//     valid (no containers at all) and distinct from failure (null → 502).
//   - 'vmStates': the live state of ALL VM guests from one cheap `virsh list`
//     over SSH — real libvirt states ('running', 'shut off', …), so the VMs
//     page can watch specific guests through a start/stop transition. Same
//     `names` selection + empty-map semantics as containerStates. Object
//     entries also carry `uptimeSeconds` — the REAL VM uptime from one batched
//     `ps -o pid=,etimes=` over the RUNNING QEMU pids of the same vm.query
//     (the API exposes no VM uptime; same trick as containerStates' startedAt)
//     — so a restart flips the Uptime column in ~3 s instead of waiting for
//     the 15-minute enrichment wave. Absent when SSH/ps has no data.
//   - 'vmStats': per-VM LIVE CPU utilization from ONE `virsh domstats` over SSH
//     — libvirt exposes no ready-made percent, only cumulative cpu.time (ns)
//     plus vcpu.current, so the plugin derives Δcpu.time / (Δwall × vcpus)
//     between polls. First poll after a restart has no baseline → cpuPct is
//     absent for that cycle; the webapp shows "—" until then.
// Unknown keys are ignored; an empty/absent list means "the default set".
// ---------------------------------------------------------------------------
const PROBE_KEYS = new Set(['containerStats', 'containerStates', 'vmStates', 'vmStats', 'deviceTime']);

app.post('/probe', probeHandler(async (body: ProbeRequestBody, req) => {
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);

  const host = applianceHost(body.managementAddress);
  if (!host) throw new Error('Missing managementAddress');

  // Only the ssh slot counts — the primary username/password must NOT be reused.
  const sshCreds = resolveSshCredentials(body.credentials as Record<string, unknown> | undefined, { slotOnly: true });
  if (!sshCreds) throw new Error('No SSH credential bound — live probe data unavailable');

  // Register the configured SSH port for this host — the probe collectors read it.
  setHostSshPort(host, sshPortOf(settings));

  // Certificate pinning — the probe transmits SSH credentials; verify first.
  await assertPinned(req, host, transportOf(settings), portsOf(settings));

  // Which keys did the caller ask for? Absent/empty = default set. Unknown keys ignored.
  const requested = Array.isArray(body.keys) && body.keys.length > 0 ? body.keys : ['containerStats'];
  const wanted = new Set(requested.filter((k) => PROBE_KEYS.has(k)));
  if (wanted.size === 0) throw new Error(`No supported probe keys in [${requested.join(', ')}]`);

  // Both collectors share the pooled SSH session; run them in parallel when both
  // are requested (two exec channels on one connection).
  const logFn = (level: 'info' | 'warn', message: string) =>
    level === 'warn' ? logger.warn(message, { deviceId: body.deviceId }) : logger.info(message, { deviceId: body.deviceId });
  // Optional container-name selection (state-style keys only — stats always
  // cover everything running). Absent/empty = full collection.
  const nameSel = Array.isArray(body.names) && body.names.length > 0 ? body.names : undefined;

  // TrueNAS SCALE names its libvirt domains by UUID, not by VM name (verified
  // live: `virsh list` shows uuids), so BOTH vm probe keys need a uuid→name map
  // to make the webapp's per-VM lookups match. One cheap vm.query when either
  // key is wanted; on failure the collectors fall back to raw domain names.
  // The SAME call's RUNNING status.pids feed the live-uptime fast path (one
  // batched `ps etimes` — no extra API call).
  let uuidToName: Map<string, string> | undefined;
  let pidToName: Map<number, string> | undefined;
  if (wanted.has('vmStates') || wanted.has('vmStats')) {
    try {
      const apiKeyUsername = typeof settings.apiKeyUsername === 'string' ? (settings.apiKeyUsername as string).trim() : '';
      const credRes = resolveCredentials(body.credentials as Record<string, unknown> | undefined, apiKeyUsername);
      if (credRes.creds) {
        const client = getClient(host, transportOf(settings), 10_000, portsOf(settings));
        await client.login(credRes.creds);
        const rawVms = await client.call<Record<string, unknown>[]>('vm.query', [], credRes.creds, 8_000);
        uuidToName = new Map();
        for (const v of rawVms ?? []) {
          const u = pickString(v, ['uuid']);
          const n = pickString(v, ['name']);
          if (u && n) uuidToName.set(u.toLowerCase(), n);
        }
        pidToName = extractRunningVmPids(rawVms ?? []);
      }
    } catch (e) {
      logFn('warn', `vm.query for probe name mapping failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  const [stats, states, startedAt, vmStates, vmStats, vmUptime, deviceTime] = await Promise.all([
    wanted.has('containerStats') ? collectProbeStats(host, sshCreds, logFn) : Promise.resolve(null),
    wanted.has('containerStates') ? collectProbeStates(host, sshCreds, logFn, nameSel) : Promise.resolve(null),
    // Real start times — ONLY for the selected names (the webapp's fast
    // transition probe). One batched `docker inspect` over a handful of
    // containers is cheap; doing it for every container on each page-wide poll
    // would not be. Best-effort: null just means no startedAt in the response.
    wanted.has('containerStates') && nameSel ? collectProbeStartedAt(host, sshCreds, nameSel, logFn) : Promise.resolve(null),
    wanted.has('vmStates') ? collectProbeVmStates(host, sshCreds, logFn, nameSel, uuidToName) : Promise.resolve(null),
    // vmStats needs NO names selection — the CPU percent is only meaningful
    // for everything at once (one domstats pass covers all domains anyway).
    wanted.has('vmStats') ? collectProbeVmStats(host, sshCreds, logFn, uuidToName) : Promise.resolve(null),
    // Live VM uptime fast path — ONE batched `ps etimes` over the RUNNING pids
    // from the SAME vm.query above (no extra API call). Rides on 'vmStates';
    // null simply means the entries carry no uptimeSeconds (webapp falls back
    // to the inventory stamp).
    wanted.has('vmStates') && pidToName && pidToName.size > 0
      ? collectVmUptimeViaSsh(host, sshCreds, pidToName, logFn)
      : Promise.resolve(null),
    // 'deviceTime' — the appliance's CURRENT local wall clock via one cheap SSH
    // `date -Iseconds` (ISO-8601 WITH a UTC offset → an absolute instant without
    // needing the IANA zone). Powers live drift analysis on the Time page.
    wanted.has('deviceTime') ? (async () => {
      const c = await sshPool.get(host, hostSshPort(host), sshCreds, { hostKeyVerifier: dynamicSshHostVerifier(host, hostSshPort(host)) });
      return c.exec('date -Iseconds 2>/dev/null || date +%Y-%m-%dT%H:%M:%S%z', sshCreds);
    })() : Promise.resolve(null),
  ]);

  const metrics: Record<string, unknown> = {};
  if (wanted.has('containerStats')) {
    if (!stats || stats.size === 0) throw new Error('SSH docker stats probe returned no data');
    // Flat map keyed by container NAME — the webapp joins it onto its rows.
    const flat: Record<string, ProbeContainerStat> = {};
    for (const [name, s] of stats) flat[name] = s;
    metrics['containerStats'] = flat;
  }
  if (wanted.has('containerStates')) {
    // null = SSH failure → 502 (webapp keeps last good data); an EMPTY map is a
    // valid answer (all containers stopped) and must reach the caller.
    if (!states) throw new Error('SSH docker ps probe returned no data');
    const flat: Record<string, ProbeContainerState> = {};
    for (const [name, s] of states) {
      const st: ProbeContainerState = { ...s };
      // Live start time from the batched inspect (selected probes only).
      const sa = startedAt?.get(name);
      if (sa) st.startedAt = sa;
      flat[name] = st;
    }
    metrics['containerStates'] = flat;
  }
  if (wanted.has('vmStates')) {
    // Same semantics as containerStates — null → 502, empty map is valid.
    if (!vmStates) throw new Error('SSH virsh list probe returned no data');
    const flat: Record<string, ProbeVmState> = {};
    for (const [name, s] of vmStates) {
      const st: ProbeVmState = { ...s };
      // Live uptime from the batched ps pass (real QEMU process etimes) —
      // absent when the ps pass failed or nothing is running.
      const u = vmUptime?.get(name);
      if (u !== undefined) st.uptimeSeconds = u;
      flat[name] = st;
    }
    metrics['vmStates'] = flat;
  }
  if (wanted.has('vmStats')) {
    // null → 502 (webapp keeps last good data); an EMPTY map is a valid answer
    // (no domains at all). cpuPct may be absent on the first poll after a
    // restart — no baseline yet for the counter delta.
    if (!vmStats) throw new Error('SSH virsh domstats probe returned no data');
    const flat: Record<string, ProbeVmStat> = {};
    for (const [name, s] of vmStats) flat[name] = s;
    metrics['vmStats'] = flat;
  }
  if (wanted.has('deviceTime')) {
    // null = SSH failure → 502. `date -Iseconds` carries a UTC offset so the SDK
    // resolves an absolute instant even without the IANA zone name.
    const localIso = deviceTime && typeof deviceTime.stdout === 'string' ? deviceTime.stdout.trim().replace(/\s+$/, '') : '';
    if (!localIso) throw new Error('SSH date probe returned no data');
    metrics['system.deviceTime'] = buildDeviceTimeInfo(localIso, null) ?? { localIso };
  }

  return { collectedAt: new Date().toISOString(), metrics };
}, 'ix-truenas-plugin'));

// ---------------------------------------------------------------------------
// POST /filesystem — generic, root-scoped SFTP file manager (capability
// 'filesystem'). The webapp's Storage page browses a dataset's contents and the
// Containers page browses a container volume mount; both drive this ONE endpoint
// through the API broker. The caller passes `context` describing WHAT to browse:
//   { kind: 'dataset', name }            → root = that dataset's live mountpoint
//                                         (resolved via pool.dataset.query)
//   { kind: 'container-volume', source, target? }
//                                        → root = the volume's HOST path (a bind
//                                          mount's source, or a named docker
//                                          volume under /var/lib/docker/volumes)
// Every subsequent `path` is resolved RELATIVE to that root and confined to it —
// a webapp-supplied relative path can never walk out of the scoped tree (the SDK
// rejects `..` traversal + root escape). Requires a bound ssh slot.
// Ops: list | read | stat | write | mkdir | rmdir | unlink | rename.
// ---------------------------------------------------------------------------

/** Process-wide SFTP session pool — one connection per host+root, reused across
 *  requests (filesystem browser + file-repo upload fallback share rootless sessions). */
export const fsSftpPool = createSftpPool();
process.on('SIGTERM', () => fsSftpPool.closeAll());
process.on('SIGINT', () => fsSftpPool.closeAll());

/** Resolves a dataset's live mountpoint via pool.dataset.query (handles both the
 * flattened and legacy property shapes). Returns null when the dataset is not found. */
async function resolveDatasetMountpoint(
  client: TruenasClient,
  creds: TruenasCredentials,
  name: string
): Promise<string | null> {
  // Same restricted-property call shape as the monitoring poll (datasetQuery.ts)
  // — no server-side filter (filter formats are version-sensitive), match by
  // name. This resolver only reads mountpoint (+ identity name/type); the
  // shared subset includes all three.
  const rows = await client.call<Record<string, unknown>[]>('pool.dataset.query', buildDatasetQueryParams(), creds, 20_000);
  if (!Array.isArray(rows) || rows.length === 0) return null;
  const d = rows.find((r) => pickString(r, ['name']) === name) ?? null;
  if (!d) return null;
  // A zvol is a block device — not browsable as a directory tree.
  const dsType = typeof d['type'] === 'string' ? (d['type'] as string).toLowerCase() : '';
  if (dsType === 'volume') return null;
  const mp = propOf(d, 'mountpoint');
  const mpVal = mp?.value ?? (typeof d['mountpoint'] === 'string' ? d['mountpoint'] : undefined);
  if (typeof mpVal === 'string' && mpVal !== 'legacy' && mpVal !== 'unmounted') return mpVal;
  return null; // unmounted / no mountpoint — nothing to browse
}

/** Maps a container-volume context onto the HOST path that holds its data. */
function volumeHostPath(source: string): string {
  if (!source) throw new Error('container-volume context requires a non-empty source');
  // Named docker volumes live under /var/lib/docker/volumes/<name>/_data; bind
  // mounts are already absolute host paths (or relative to the compose dir — we
  // only accept absolute sources, which is what `docker inspect` reports).
  if (source.startsWith('/')) return source;
  return `/var/lib/docker/volumes/${source}/_data`;
}

app.post(
  '/filesystem',
  filesystemHandler(async (body: FilesystemRequestBody, req): Promise<FilesystemResponseBody> => {
    const settings = readSettings(req, PLUGIN_OPTIONS);
    logger.setEnabled(settings.logToApi === true);

    const host = sshHostOf(body.managementAddress);
    if (!host) throw new Error('Missing managementAddress');

    // Only the bound ssh slot counts — the primary username/password must NOT be reused.
    const sshCreds = resolveSshCredentials(body.credentials as Record<string, unknown> | undefined, { slotOnly: true });
    if (!sshCreds) throw new Error('No SSH credential bound — filesystem browsing unavailable');

    // Register the configured SSH port for this host (the SFTP session below uses it).
    setHostSshPort(host, sshPortOf(settings));

    // Certificate pinning — SFTP transmits credentials; verify first.
    await assertPinned(req, body.managementAddress, transportOf(settings), portsOf(settings));

    // Resolve the SFTP root from the caller's context (what to browse).
    const ctx = body.context ?? {};
    let root: string;
    const kind = typeof ctx['kind'] === 'string' ? (ctx['kind'] as string) : '';
    if (kind === 'dataset') {
      const name = pickString(ctx, ['name']);
      if (!name) throw new Error('dataset context requires a "name"');
      // The mountpoint is resolved over the appliance's RPC socket — that uses the
      // PRIMARY credential (username/password or API key), NOT the ssh slot.
      const apiKeyUsername = typeof settings.apiKeyUsername === 'string' ? settings.apiKeyUsername.trim() : '';
      const { creds, error: credError } = resolveCredentials(body.credentials as Record<string, unknown> | undefined, apiKeyUsername);
      if (!creds) throw new Error(credError ?? 'Missing appliance credentials');
      const client = getClient(host, transportOf(settings), 5000, portsOf(settings));
      const mp = await resolveDatasetMountpoint(client, creds, name);
      if (!mp) throw new Error(`Dataset "${name}" is not mounted (or is a zvol) — nothing to browse`);
      root = mp;
    } else if (kind === 'container-volume') {
      const source = pickString(ctx, ['source']);
      root = volumeHostPath(source ?? '');
    } else {
      throw new Error(`Unsupported filesystem context kind "${kind || '(none)'}" — expected "dataset" or "container-volume"`);
    }

    // One pooled SFTP session per host+root; every path is confined to `root`.
    // The dynamic host-key verifier pins the SSH handshake against UNM's inventory.
    const fsPort = resolveSshPort(settings.sshPort);
    const session = await fsSftpPool.get(host, fsPort, sshCreds, { root, timeoutMs: 30_000, hostKeyVerifier: dynamicSshHostVerifier(host, fsPort) });
    const op = body.op;
    const relPath = typeof body.path === 'string' ? body.path : '';

    switch (op) {
      case 'list': {
        const abs = session.resolve(relPath);
        const r = await session.list(abs, sshCreds);
        return { collectedAt: new Date().toISOString(), path: r.path, entries: r.entries.map((e) => ({ name: e.name, isDirectory: e.isDirectory, sizeBytes: e.sizeBytes, mtimeMs: e.mtimeMs })) };
      }
      case 'stat': {
        const abs = session.resolve(relPath);
        const s = await session.stat(abs, sshCreds);
        return { collectedAt: new Date().toISOString(), path: abs, isDirectory: s.isDirectory, sizeBytes: s.sizeBytes, mtimeMs: s.mtimeMs };
      }
      case 'read': {
        const abs = session.resolve(relPath);
        const buf = await session.readFile(abs, sshCreds);
        return { collectedAt: new Date().toISOString(), path: abs, contentBase64: buf.toString('base64'), sizeBytes: buf.length };
      }
      case 'write': {
        if (typeof body.contentBase64 !== 'string') throw new Error('write requires contentBase64');
        const abs = session.resolve(relPath);
        await session.writeFile(abs, Buffer.from(body.contentBase64, 'base64'), sshCreds);
        return { collectedAt: new Date().toISOString(), path: abs };
      }
      case 'mkdir': {
        if (!relPath) throw new Error('mkdir requires a path');
        const abs = session.resolve(relPath);
        await session.mkdir(abs, sshCreds, body.parents === true);
        return { collectedAt: new Date().toISOString(), path: abs };
      }
      case 'rmdir': {
        if (!relPath) throw new Error('rmdir requires a path');
        const abs = session.resolve(relPath);
        await session.rmdir(abs, sshCreds);
        return { collectedAt: new Date().toISOString(), path: abs };
      }
      case 'unlink': {
        if (!relPath) throw new Error('unlink requires a path');
        const abs = session.resolve(relPath);
        await session.unlink(abs, sshCreds);
        return { collectedAt: new Date().toISOString(), path: abs };
      }
      case 'rename': {
        if (!relPath || typeof body.targetPath !== 'string' || !body.targetPath) throw new Error('rename requires path + targetPath');
        const from = session.resolve(relPath);
        const to = session.resolve(body.targetPath);
        await session.rename(from, to, sshCreds);
        return { collectedAt: new Date().toISOString(), path: to };
      }
      default:
        throw new Error(`Unsupported filesystem op "${op}"`);
    }
  }, 'ix-truenas-plugin')
);

// ---------------------------------------------------------------------------
// POST /plan — builds an execution plan for an intent across a device batch.
// v1 has no multi-device intents: single-device actions fan out to one step
// per device. The API persists the returned steps + provisionRequests and the
// plan executor dispatches each step to /config.
// ---------------------------------------------------------------------------
app.post('/plan', async (req, res) => {
  const body = req.body ?? {};
  logger.setEnabled(readSettings(req, PLUGIN_OPTIONS).logToApi === true);

  const planReq: PlanRequest = {
    intent: {
      actionId: typeof body.intent?.actionId === 'string' ? body.intent.actionId : '',
      inputs: (body.intent?.inputs && typeof body.intent.inputs === 'object' ? body.intent.inputs : {}) as Record<string, unknown>,
    },
    devices: Array.isArray(body.devices)
      ? (body.devices as PlanRequest['devices']).map((d) => ({
          deviceId: String(d.deviceId),
          managementAddress: String(d.managementAddress ?? ''),
          credentials: d.credentials,
        }))
      : [],
  };
  // Per-device input overrides from the rollout wizard (e.g. an explicit null to
  // clear the shared CIDR for an L2-only appliance) — merged per step in buildPlan.
  if (body.deviceInputs && typeof body.deviceInputs === 'object') {
    planReq.deviceInputs = body.deviceInputs as PlanRequest['deviceInputs'];
  }

  try {
    const plan = await buildPlan(planReq);
    res.status(200).json({ plan });
  } catch (err) {
    if (err instanceof PlanningError) {
      logger.error(`Planning ${planReq.intent.actionId} failed: ${err.message}`, { context: { actionId: planReq.intent.actionId, deviceCount: planReq.devices.length } });
      res.status(400).json({ error: err.message });
      return;
    }
    const message = errMsg(err);
    logger.error(`Planning ${planReq.intent.actionId} failed unexpectedly: ${message}`, { context: { actionId: planReq.intent.actionId, deviceCount: planReq.devices.length } });
    res.status(500).json({ error: message });
  }
});

// ---------------------------------------------------------------------------
// POST /workload/resolve + POST /workload/exec — workload access (capability
// 'workloadAccess', app observability). Served over the appliance's bound SSH
// slot (the same pooled session enrichment/BOM use — sequential execs, no
// PTY): resolve = `docker inspect <locator>` → the shared SDK parseDockerInspect
// mapper; exec = READ-ONLY `docker exec <locator> <argv…>` (shell-quoted args,
// non-TTY), each stream tail-capped. The API's deviceWorkload broker forwards
// here with fresh credentials; these are READ paths (no plan/2FA). Unknown
// container → 404; bad body/locator → 400; SSH/pin/daemon failure → 502.
// ---------------------------------------------------------------------------

/** Budget for `docker inspect` (one JSON document — fast even on a loaded box). */
const WORKLOAD_RESOLVE_TIMEOUT_MS = 10_000;
/** Output ceiling per exec stream — tail-preserving via the SDK capOutput. */
const WORKLOAD_EXEC_CAP_BYTES = 64 * 1024;
/** Default + ceiling for the caller's timeoutMs (the broker's budget is 15 s). */
const WORKLOAD_EXEC_DEFAULT_TIMEOUT_MS = 10_000;
const WORKLOAD_EXEC_MAX_TIMEOUT_MS = 30_000;
/** Total command-length ceiling (defense in depth — the broker caps too). */
const WORKLOAD_EXEC_MAX_COMMAND_CHARS = 4096;
/** Docker container-name charset ([a-zA-Z0-9][a-zA-Z0-9_.-]*) — anything else
 *  is refused before it ever reaches a shell (injection-safe by construction). */
const CONTAINER_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/;

/** Single-quote an argv element for the appliance shell (POSIX-safe: embedded
 *  quotes close, escape, reopen). */
function shQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

/** A `docker inspect`/`exec` failure is a 404 only when the daemon says the
 *  object/container doesn't exist — anything else is a real failure (502). */
function workloadNotFound(errText: string): boolean {
  return /no such (object|container)/i.test(errText);
}

app.post('/workload/resolve', async (req, res) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const locator = typeof body.locator === 'string' ? body.locator.trim() : '';
  if (!locator || !CONTAINER_NAME_RE.test(locator)) {
    res.status(400).json({ error: 'locator must be a valid container name ([a-zA-Z0-9][a-zA-Z0-9_.-]*)' });
    return;
  }
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);

  const host = applianceHost(body.managementAddress);
  if (!host) { res.status(400).json({ error: 'Missing managementAddress' }); return; }
  // Only the bound ssh slot counts — the primary username/password must NOT be reused.
  const sshCreds = resolveSshCredentials(body.credentials as Record<string, unknown> | undefined, { slotOnly: true });
  if (!sshCreds) { res.status(400).json({ error: 'No SSH credential bound — workload access unavailable' }); return; }
  // Register the configured SSH port for this host (plugin option, default 22).
  setHostSshPort(host, sshPortOf(settings));

  try {
    // Certificate pinning — the request transmits SSH credentials; verify first.
    await assertPinned(req, host, transportOf(settings), portsOf(settings));
    const client = await sshPool.get(host, hostSshPort(host), sshCreds, { hostKeyVerifier: dynamicSshHostVerifier(host, hostSshPort(host)) });
    const r = await client.exec(`docker inspect ${locator}`, sshCreds, WORKLOAD_RESOLVE_TIMEOUT_MS);
    if (r.code !== 0) {
      const errText = `${r.stderr ?? ''}\n${r.stdout ?? ''}`;
      res.status(workloadNotFound(errText) ? 404 : 502).json({
        error: (r.stderr ?? '').trim() || (r.stdout ?? '').trim() || `docker inspect exited ${r.code}`,
      });
      return;
    }
    // `docker inspect` prints a JSON ARRAY (even for one container); the Engine
    // API's /containers/{name}/json returns the single object — unwrap here so
    // the shared SDK mapper sees the same document shape from both paths.
    let doc: unknown;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      res.status(502).json({ error: 'Malformed docker inspect output (not JSON)' });
      return;
    }
    res.json(parseDockerInspect(Array.isArray(doc) ? doc[0] : doc));
  } catch (e) {
    res.status(502).json({ error: e instanceof Error ? e.message : String(e) });
  }
});

app.post('/workload/exec', async (req, res) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const locator = typeof body.locator === 'string' ? body.locator.trim() : '';
  const command = Array.isArray(body.command)
    ? body.command.filter((c): c is string => typeof c === 'string' && c.length > 0)
    : [];
  if (!locator || !CONTAINER_NAME_RE.test(locator)) {
    res.status(400).json({ error: 'locator must be a valid container name ([a-zA-Z0-9][a-zA-Z0-9_.-]*)' });
    return;
  }
  if (command.length === 0) {
    res.status(400).json({ error: 'command (non-empty argv) is required' });
    return;
  }
  if (command.join(' ').length > WORKLOAD_EXEC_MAX_COMMAND_CHARS) {
    res.status(400).json({ error: `command exceeds the ${WORKLOAD_EXEC_MAX_COMMAND_CHARS}-char ceiling` });
    return;
  }
  const timeoutRaw = typeof body.timeoutMs === 'number' && Number.isFinite(body.timeoutMs)
    ? Math.floor(body.timeoutMs)
    : WORKLOAD_EXEC_DEFAULT_TIMEOUT_MS;
  const timeoutMs = Math.min(WORKLOAD_EXEC_MAX_TIMEOUT_MS, Math.max(1_000, timeoutRaw));

  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  const host = applianceHost(body.managementAddress);
  if (!host) { res.status(400).json({ error: 'Missing managementAddress' }); return; }
  const sshCreds = resolveSshCredentials(body.credentials as Record<string, unknown> | undefined, { slotOnly: true });
  if (!sshCreds) { res.status(400).json({ error: 'No SSH credential bound — workload access unavailable' }); return; }
  setHostSshPort(host, sshPortOf(settings));

  try {
    await assertPinned(req, host, transportOf(settings), portsOf(settings));
    const client = await sshPool.get(host, hostSshPort(host), sshCreds, { hostKeyVerifier: dynamicSshHostVerifier(host, hostSshPort(host)) });
    // READ-ONLY probe: argv (each element shell-quoted), non-TTY — no PTY
    // artifacts, clean exit code + both streams.
    const cmd = `docker exec ${locator} ${command.map(shQuote).join(' ')}`;
    const r = await client.exec(cmd, sshCreds, timeoutMs);
    const errText = `${r.stderr ?? ''}\n${r.stdout ?? ''}`;
    if (workloadNotFound(errText)) {
      res.status(404).json({ error: (r.stderr ?? '').trim() || `No such container: ${locator}` });
      return;
    }
    // A non-zero exit that is NOT "no such container" is a valid probe result
    // (the health engine judges by exit code + output — e.g. a stopped
    // container's "is not running" or a failing `nginx -t`).
    const outCap = capOutput(r.stdout ?? '', WORKLOAD_EXEC_CAP_BYTES);
    const errCap = capOutput(r.stderr ?? '', WORKLOAD_EXEC_CAP_BYTES);
    res.json({ exitCode: r.code, stdout: outCap.text, stderr: errCap.text, truncated: outCap.truncated || errCap.truncated });
  } catch (e) {
    // SSH/transport/pin failures (including exec timeouts — the SDK retries a
    // timed-out exec once, then throws) are upstream failures → 502.
    res.status(502).json({ error: e instanceof Error ? e.message : String(e) });
  }
});

// ---------------------------------------------------------------------------
// POST /workload/logs + POST /workload/files — Plan 3 (app log tier-2). Same
// contract as generic-ssh's workload routes (the SSH twin): logs = bounded
// `docker logs --tail N [--since ts]` over the bound SSH slot (merged streams,
// 256 KB tail-cap); files = rotation-aware stat+read INSIDE the container's
// mount namespace via `docker exec <locator> sh -c '…'` (busybox-safe ls/wc/
// tail/head; inode reported for the collector's cursor bookkeeping; an inode
// mismatch restarts from byte 0). Unknown container/file → 404; bad
// body/locator/path → 400; SSH/pin/daemon failure → 502. READ paths — no
// plan/2FA; no app image modified.
// ---------------------------------------------------------------------------

/** Logs tail defaults/ceiling (lines) + merged-payload byte ceiling + budget
 *  (kept under the broker's 15 s transport timeout). */
const WORKLOAD_LOGS_DEFAULT_TAIL = 200;
const WORKLOAD_LOGS_MAX_TAIL = 1000;
const WORKLOAD_LOGS_CAP_BYTES = 256 * 1024;
const WORKLOAD_LOGS_TIMEOUT_MS = 10_000;
/** File-read defaults: window size (default/ceiling) + per-command budget. */
const WORKLOAD_FILES_DEFAULT_MAX_BYTES = 256 * 1024;
const WORKLOAD_FILES_MAX_BYTES = 1024 * 1024;
const WORKLOAD_FILES_TIMEOUT_MS = 10_000;
/** Absolute, control-char-free file path inside the container's mount
 *  namespace (the SSH slot's allowlist — spec §8 "container-namespace paths").
 *  docker exec confines the read to the container's own filesystem, so an
 *  absolute path here can never escape to the host. */
const FILE_PATH_RE = /^\/[^\x00-\x1f]*$/;

app.post('/workload/logs', async (req, res) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const locator = typeof body.locator === 'string' ? body.locator.trim() : '';
  if (!locator || !CONTAINER_NAME_RE.test(locator)) {
    res.status(400).json({ error: 'locator must be a valid container name ([a-zA-Z0-9][a-zA-Z0-9_.-]*)' });
    return;
  }
  const tailRaw = typeof body.tail === 'number' && Number.isFinite(body.tail)
    ? Math.floor(body.tail)
    : WORKLOAD_LOGS_DEFAULT_TAIL;
  const tail = Math.min(WORKLOAD_LOGS_MAX_TAIL, Math.max(1, tailRaw));
  // The broker's sinceMs is an epoch-ms cursor from app_log_cursors; docker
  // logs --since takes an absolute unix-seconds timestamp.
  const sinceSeconds = typeof body.sinceMs === 'number' && Number.isFinite(body.sinceMs)
    ? Math.max(0, Math.floor(body.sinceMs / 1000))
    : undefined;

  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  const host = applianceHost(body.managementAddress);
  if (!host) { res.status(400).json({ error: 'Missing managementAddress' }); return; }
  const sshCreds = resolveSshCredentials(body.credentials as Record<string, unknown> | undefined, { slotOnly: true });
  if (!sshCreds) { res.status(400).json({ error: 'No SSH credential bound — workload access unavailable' }); return; }
  setHostSshPort(host, sshPortOf(settings));

  try {
    await assertPinned(req, host, transportOf(settings), portsOf(settings));
    const client = await sshPool.get(host, hostSshPort(host), sshCreds, { hostKeyVerifier: dynamicSshHostVerifier(host, hostSshPort(host)) });
    const cmd = `docker logs --tail ${tail}${sinceSeconds !== undefined ? ` --since ${sinceSeconds}` : ''} ${locator}`;
    const r = await client.exec(cmd, sshCreds, WORKLOAD_LOGS_TIMEOUT_MS);
    const errText = `${r.stderr ?? ''}\n${r.stdout ?? ''}`;
    if (workloadNotFound(errText)) {
      res.status(404).json({ error: (r.stderr ?? '').trim() || `No such container: ${locator}` });
      return;
    }
    if (r.code !== 0) {
      res.status(502).json({ error: (r.stderr ?? '').trim() || `docker logs exited ${r.code}` });
      return;
    }
    // Merge both streams (the SDK contract is a single lines[] array), then
    // tail-cap the merged payload.
    const stdout = r.stdout ?? '';
    const stderr = r.stderr ?? '';
    const needsSeparator = stdout.length > 0 && !stdout.endsWith('\n');
    const combined = stderr ? stdout + (needsSeparator ? '\n' : '') + stderr : stdout;
    const capped = capOutput(combined, WORKLOAD_LOGS_CAP_BYTES);
    const lines = capped.text.split('\n').filter((line) => line.length > 0);
    res.json({ lines, truncated: capped.truncated });
  } catch (e) {
    res.status(502).json({ error: e instanceof Error ? e.message : String(e) });
  }
});

app.post('/workload/files', async (req, res) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const locator = typeof body.locator === 'string' ? body.locator.trim() : '';
  const path = typeof body.path === 'string' ? body.path.trim() : '';
  if (!locator || !CONTAINER_NAME_RE.test(locator)) {
    res.status(400).json({ error: 'locator must be a valid container name ([a-zA-Z0-9][a-zA-Z0-9_.-]*)' });
    return;
  }
  if (!path || !FILE_PATH_RE.test(path)) {
    res.status(400).json({ error: 'path must be an absolute path inside the container namespace' });
    return;
  }
  const maxBytesRaw = typeof body.maxBytes === 'number' && Number.isFinite(body.maxBytes)
    ? Math.floor(body.maxBytes)
    : WORKLOAD_FILES_DEFAULT_MAX_BYTES;
  const maxBytes = Math.min(WORKLOAD_FILES_MAX_BYTES, Math.max(1, maxBytesRaw));
  const offset = typeof body.offset === 'number' && Number.isFinite(body.offset)
    ? Math.max(0, Math.floor(body.offset))
    : 0;
  const callerInode = typeof body.inode === 'number' && Number.isFinite(body.inode)
    ? Math.floor(body.inode)
    : undefined;

  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  const host = applianceHost(body.managementAddress);
  if (!host) { res.status(400).json({ error: 'Missing managementAddress' }); return; }
  const sshCreds = resolveSshCredentials(body.credentials as Record<string, unknown> | undefined, { slotOnly: true });
  if (!sshCreds) { res.status(400).json({ error: 'No SSH credential bound — workload access unavailable' }); return; }
  setHostSshPort(host, sshPortOf(settings));

  try {
    await assertPinned(req, host, transportOf(settings), portsOf(settings));
    const client = await sshPool.get(host, hostSshPort(host), sshCreds, { hostKeyVerifier: dynamicSshHostVerifier(host, hostSshPort(host)) });

    // 1. Stat: inode + size in one exec (ls -di + wc -c — both busybox-safe).
    //    Inside `sh -c` the path is single-quoted by shQuote; the outer script
    //    is quoted as one docker-exec argv element.
    const statScript = `ls -di ${shQuote(path)} | cut -d" " -f1; wc -c < ${shQuote(path)}`;
    const stat = await client.exec(
      `docker exec ${locator} sh -c ${shQuote(statScript)}`,
      sshCreds,
      WORKLOAD_FILES_TIMEOUT_MS,
    );
    const statErr = `${stat.stderr ?? ''}\n${stat.stdout ?? ''}`;
    if (workloadNotFound(statErr) || /no such file/i.test(stat.stderr ?? '')) {
      res.status(404).json({ error: (stat.stderr ?? '').trim() || `No such file: ${path}` });
      return;
    }
    if (stat.code !== 0) {
      res.status(502).json({ error: (stat.stderr ?? '').trim() || `stat exited ${stat.code}` });
      return;
    }
    const statLines = (stat.stdout ?? '').split('\n').map((l) => l.trim()).filter((l) => l.length > 0);
    const inode = Number.parseInt(statLines[0] ?? '', 10);
    const size = Number.parseInt(statLines[1] ?? '', 10);
    if (!Number.isFinite(inode) || !Number.isFinite(size)) {
      res.status(502).json({ error: 'Malformed stat output (expected inode and size lines)' });
      return;
    }

    // 2. Rotation: the caller's inode no longer matches → the file was
    //    rotated/replaced; restart from byte 0 and report the new inode so the
    //    collector resets its cursor.
    const effectiveOffset = callerInode !== undefined && callerInode !== inode ? 0 : offset;

    // 3. Read the window: tail -c is 1-based; head -c bounds the payload.
    const readScript = `tail -c +${effectiveOffset + 1} ${shQuote(path)} | head -c ${maxBytes}`;
    const read = await client.exec(
      `docker exec ${locator} sh -c ${shQuote(readScript)}`,
      sshCreds,
      WORKLOAD_FILES_TIMEOUT_MS,
    );
    const readErr = `${read.stderr ?? ''}\n${read.stdout ?? ''}`;
    if (workloadNotFound(readErr) || /no such file/i.test(read.stderr ?? '')) {
      res.status(404).json({ error: (read.stderr ?? '').trim() || `No such file: ${path}` });
      return;
    }
    if (read.code !== 0) {
      res.status(502).json({ error: (read.stderr ?? '').trim() || `read exited ${read.code}` });
      return;
    }
    const content = read.stdout ?? '';
    // truncated when the file has more bytes beyond the read window (size is
    // the stat-time size; growth between stat and read only makes this
    // conservative). nextOffset is content-based — no gaps, no duplicates.
    const truncated = size > effectiveOffset + content.length;
    res.json({ content, truncated, inode, size, nextOffset: effectiveOffset + content.length });
  } catch (e) {
    res.status(502).json({ error: e instanceof Error ? e.message : String(e) });
  }
});

// ---------------------------------------------------------------------------
// Startup — bind the port + start mDNS advertising (SDK handles both).
// ---------------------------------------------------------------------------
server.listen();
