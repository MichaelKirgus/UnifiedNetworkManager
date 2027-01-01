/**
 * Generic SSH Plugin (Linux) — main entry point.
 *
 * A vendor-agnostic management plugin for ANY device that allows access over
 * SSH. Everything rides one transport — a pooled ssh2 session per host (SDK):
 *
 *   POST /monitoring  two-tier cadence collection: live CPU/memory/swap/bandwidth
 *                     every poll, inventory (interfaces+MACs, ARP/NDP, routes,
 *                     filesystems, disks) at the SDK's 15-min interval. ALWAYS 200.
 *   POST /probe       short-cycle live telemetry for on-demand webapp polling.
 *   WS   /console     interactive SSH shell (capability 'sshConsole') — the
 *                     DeviceDetail "Shell" button opens a full xterm.js PTY.
 *   POST /filesystem  generic, root-scoped SFTP file manager (capability
 *                     'filesystem') — Storage page browses mounted filesystems,
 *                     DeviceDetail offers a "Files" button for the whole tree.
 *
 * Data sources are plain POSIX reads (/proc, /sys, iproute2, df, lsblk) so it
 * works on any Linux box from busybox routers to full servers; every source is
 * best-effort — a missing tool degrades that section only.
 */

import path from 'path';
import {
  PluginOptionDescriptor,
  isTransientTransportError,
  createPluginLogger,
  createPluginServer,
  readSettings,
  resolvePluginIdentity,
  probeHandler,
  filesystemHandler,
  stateHandler,
  validateInput,
  hostFromAddress,
  resolveSshPort,
  dynamicSshHostVerifier,
  resolveSshCredentials,
  securityChecksWiring,
  buildDeviceTimeInfo,
  ianaZoneToOffsetMinutes,
  collectAndPushFileTailLines,
  warnOnce,
  type QuickAction,
} from '@unm/plugin-sdk';
import {
  createTerminalPool,
  makeConsoleUpgrade,
  createSftpPool,
} from '@unm/plugin-sdk/ssh';
import { GENERIC_SSH_DEVICE_SUPPORT } from './deviceSupport';
import type { ProbeRequestBody, StateRequestBody } from '@unm/plugin-sdk';
import {
  GENERIC_SSH_COLLECTION,
  GENERIC_SSH_CREDENTIALS,
  GENERIC_SSH_HEALTH_CHECK_CATALOG,
} from './healthChecks';

import { SshBackend, applySshIdleTimeout, closeSshPools, resolveGenericSshCredentials } from './client/sshClient';
import { createElevatedBackend } from './client/privilege';
import { collectLive, collectMonitoring, getInventory, resolveZone } from './monitoring';
import { collectProbeStates, collectProbeStats, type ProbeContainerStat, type ProbeContainerState } from './containers';
import { stateStore } from './stateStore';
import { collectSecurityChecks, DEFAULT_WATCHED_FILES } from './security';
import { collectAndPushFirewallEvents } from './firewallEvents';
import { buildPlan, listCatalogWithIntents, PlanningError } from './plan';
import type { PlanRequest } from './plan';
import { getAction } from './actions/registry';
import { PREFLIGHT_RESOLVERS } from './actions/networkIntents';
import type { ActionContext } from './actions/types';
import { buildGenericSshState } from './state';
import { registerDiagnosticsRoutes } from './diagnostics/routes';
import { registerWorkloadRoutes } from './workload/routes';

// Base UUID + shared state store live in ./stateStore so the monitoring path and
// the security actions both bind to the SAME instance-scoped effective uuid.
import { PLUGIN_UUID, EFFECTIVE_UUID } from './stateStore';
export { PLUGIN_UUID };
export const PLUGIN_NAME = 'Generic SSH Plugin (Linux)';

/**
 * Multi-instance support: set `PLUGIN_INSTANCE_ID` (e.g. "site-a") to run several
 * instances of the same plugin type — each advertises a distinct identity
 * (`<uuid>:<instanceId>`) so the API registers them as separate plugins.
 */
const identity = resolvePluginIdentity({
  uuid: PLUGIN_UUID,
  name: PLUGIN_NAME,
  description:
    'Full SSH access to any Linux host — monitoring, inventory, filesystem browsing, interactive console and config actions.',
  // 0.2.0 — Docker / Docker Compose support (Containers page): emits the generic
  // containers[] + images[] metrics at the inventory cadence (one row per "App"
  // = compose project, same grouping as the Docker plugin), serves probe keys
  // containerStates/containerStats over SSH, and adds the action catalog:
  // containers.start/stop/restart/delete, containers.deploy-compose (with a
  // USER-CHOSEN working dir for the saved docker-compose.yml — default
  // /opt/compose/<name>), containers.update + compose.config.read (edit YAML),
  // containers.logs.read and images.delete. All over the host's `docker` CLI;
  // hosts without docker simply yield no container data (keys omitted).
  // 0.3.0 — Image management for the Containers page image panel: images.pull
  // {refs[]} (refresh/download tags), images.update {refs[], restart?} (re-pull +
  // optionally restart every running container that uses one of those refs) and
  // images.prune {all?} (remove unused images — dangling by default, ALL unused
  // with all=true). Generic contract: any plugin advertising these ids gets the
  // same UI buttons.
  // 0.4.0 — GPU inventory + live metrics: emits the generic `gpus[]` metric at
  // the inventory cadence (PCI enumeration over sysfs catches NVIDIA/AMD/Intel
  // incl. enabled iGPUs; nvidia-smi / rocm-smi add util, VRAM, temp, power and
  // core clocks when present). Gated by the new `collectGpus` option so stacks
  // of GPU-less servers/VMs skip the probe entirely.
  // 0.5.0 — Per-host load tuning: eight new options to right-size what each
  // poll does on a given box (observed regression: journalctl re-scans at the
  // 30 s metrics cadence pinned a mini-PC at 100 % CPU). `firewallEventsIntervalMs`
  // throttles the journal read per host (default 5 min, was every poll),
  // `firewallEventsScanLimit` caps entries scanned per beat; `collectServices`,
  // `collectContainers`, `collectUpdates`, `collectPackages` gate the heavy
  // inventory sections individually (off = key omitted, no wipe);
  // `sshIdleTimeoutMs` tunes how long idle pooled SSH sessions stay open; and
  // `lightweightMode` is a one-click master switch that disables all of them at
  // once for weak mini-PCs. Individual options win over lightweightMode.
  // 0.5.1 — firewall-events read hardened: native SYSLOG_IDENTIFIER=kernel
  // filter (no more full-journal JSON dumps), host-side `timeout` bound, and the
  // throttle window is stamped even when a read fails (a slow journal can no
  // longer defeat the interval or orphan re-scanning journalctl processes).
  // 0.5.2 — SDK fix: package-manager update checks now run with LC_ALL=C; apt
  // localizes its output with the host locale, so a de_DE box printed
  // "[aktualisierbar von: …]" and the parser silently returned zero updates.
  // 0.6.0 — Device-originated network diagnostics (capability 'diagnostics'):
  // six new POST routes — /diagnostics/ping, /diagnostics/port-check,
  // /diagnostics/traceroute, /diagnostics/dns-check, /diagnostics/route-lookup
  // and /diagnostics/capture — run the tests FROM the managed host (the device
  // is the vantage point) over the same pooled SSH session. Command values ride
  // the SDK request validator's injection allowlist PLUS shQuote at build time;
  // device-side failures (missing tool, timeout, non-zero exit) answer 200 with
  // an `error` field in the typed result, transport failures (SSH connect
  // refused) 502, validation/credential problems 400 before any SSH call.
  // Capture writes a device temp pcap, fetches it over SFTP, and always deletes
  // it — the pcap only leaves as the internal, capped `pcapBase64` field.
  // 0.7.0 — workload access (app observability, capability 'workloadAccess'):
  // POST /workload/resolve (`docker inspect <locator>` over the pooled SSH
  // session → the shared SDK parseDockerInspect mapper) and POST
  // /workload/exec (READ-ONLY `docker exec <locator> <argv…>`, shell-quoted,
  // non-TTY, per-stream tail-cap 64 KB, caller timeoutMs default 10 s).
  // 0.8.0 — Plan 3 (app log tier-2): POST /workload/logs (`docker logs --tail
  // N [--since ts]`, merged streams, 256 KB tail-cap) and POST /workload/files
  // (rotation-aware stat+read inside the container namespace via docker exec
  // `sh -c`; inode reported for cursor bookkeeping). No app image modified.
  version: '0.8.0',
  vendors: ['linux'],
  // monitoring + inventory: two-tier cadence collection over SSH (live metrics
  // every poll; interfaces/ARP/routes/filesystems/disks at the 15-min interval).
  // ssh: SSH is THE data path — exec for metrics/inventory + all config actions.
  // filesystem: POST /filesystem — SFTP file manager (Storage page + DeviceDetail).
  // probe: short-cycle live telemetry for on-demand webapp polling.
  // sshConsole: interactive shell over WebSocket (/console) — the "Shell" button.
  // configuration: POST /config — one action step (registry dispatch); Config page
  //                actions + config jobs. planning: POST /plan — multi-device intents
  //                (WireGuard tunnel) fanned into ordered steps with auto-snapshots.
  // updates: emits metrics['updates'] (upgradable OS packages via the host's
  //          package manager) for the cross-device Updates page; applying is a plan.
  // securityChecks: per-appliance security checks (file integrity, failed logins,
  //                 active rate limiting, account hygiene) → Security page.
  // diagnostics: POST /diagnostics/<type> — device-originated network tests
  //              (ping / port-check / traceroute / DNS check / route lookup /
  //              packet capture); the device is the vantage point, results are
  //              typed SDK shapes.
  capabilities: ['monitoring', 'inventory', 'ssh', 'filesystem', 'probe', 'sshConsole', 'configuration', 'planning', 'updates', 'securityChecks', 'diagnostics', 'workloadAccess'],
  // Diagnostics descriptor (capability 'diagnostics'): which test types this
  // plugin serves + the limits the API validates against. Limits are pure
  // defaults — the API may override them per its own config; the plugin's
  // runtime re-enforces the capture caps regardless (Task 3).
  diagnostics: { types: ['ping', 'port-check', 'traceroute', 'dns-check', 'route-lookup', 'capture'] },
  // Workload-access descriptor: resolve + exec + logs + files served over the
  // pooled SSH session (read paths — no plan/2FA; exec is READ-ONLY by
  // contract, gated by the API's appExecHealthEnabled setting; files reads are
  // confined to the container's own mount namespace by docker exec).
  workloadAccess: { resolve: true, logs: true, files: true, exec: true },
});

// Persistent file-integrity baselines live in UNM's database (plugin state store),
// NOT on local disk — a container rebuild must not re-baseline every watched host.
// The shared, instance-scoped store is imported from ./stateStore above so the
// security actions bind to the exact same effective uuid as this monitoring path.

/**
 * The options this plugin exposes for configuration. Declared in /discover so
 * the API can persist + validate user-set values and the webapp can render a
 * generic form — this plugin never stores settings itself; it receives them on
 * every call via the `x-unm-settings` header (see readSettings()).
 */
const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'sshPort',
    label: 'SSH port',
    type: 'integer' as const,
    default: 22,
    min: 1,
    max: 65535,
    description:
      "TCP port of the device's SSH daemon. Used for metrics collection, filesystem browsing and the interactive web console when the management address carries no explicit port.",
  },
  {
    key: 'logToApi',
    label: 'Send logs to UNM',
    type: 'boolean' as const,
    default: true,
    description:
      'Ship structured log entries (poll failures) to the UNM API for the device Logs view. Disable to keep logging container-local only.',
  },
  {
    key: 'sudoUser',
    label: 'Sudo target user',
    type: 'string' as const,
    default: '',
    maxLength: 64,
    description:
      "Optional username to elevate to via sudo (empty = the default, usually root). Only used when the logged-in user is not already root and has passwordless sudo — or when a dedicated root credential slot is bound.",
  },
  {
    key: 'securityChecksEnabled',
    label: 'Enable security checks',
    type: 'boolean' as const,
    default: true,
    description:
      'Run per-appliance security checks during inventory polls (file integrity of important config files, unsuccessful logins, active rate limiting / brute-force protection, account hygiene). Findings appear on the cross-device Security page.',
  },
  {
    key: 'collectGpus',
    label: 'Collect GPU data',
    type: 'boolean' as const,
    default: true,
    description:
      "Enumerate GPUs (NVIDIA / AMD / Intel, incl. enabled iGPUs) and read live counters via nvidia-smi / rocm-smi during inventory polls. Disable on stacks of GPU-less servers or VMs to skip the probe entirely.",
  },
  {
    key: 'securityWatchedFiles',
    label: 'Security — watched files',
    type: 'string' as const,
    default: DEFAULT_WATCHED_FILES.join(', '),
    maxLength: 1024,
    description:
      'Comma-separated absolute paths whose sha256 is baselined (first sight) and checked for changes on every inventory poll. A changed file raises a critical finding; re-baseline it via the security.rebaseline action once verified.',
  },
  {
    key: 'securityAuthFailureWindowHours',
    label: 'Security — failed-login window (hours)',
    type: 'integer' as const,
    default: 24,
    min: 1,
    max: 720,
    description: 'Look-back window for counting unsuccessful login attempts.',
  },
  {
    key: 'securityAuthFailureWarnThreshold',
    label: 'Security — failed-login warning threshold',
    type: 'integer' as const,
    default: 10,
    min: 1,
    max: 1_000_000,
    description: 'Unsuccessful logins in the window at or above this count raise a WARNING finding (below it is INFO — normal scanner noise).',
  },
  {
    key: 'securityAuthFailureCriticalThreshold',
    label: 'Security — failed-login critical threshold',
    type: 'integer' as const,
    default: 50,
    min: 1,
    max: 1_000_000,
    description: 'Unsuccessful logins in the window at or above this count raise a CRITICAL finding (likely an active brute-force attempt).',
  },
  {
    key: 'firewallEventsEnabled',
    label: 'Collect firewall events',
    type: 'boolean' as const,
    default: true,
    description:
      'Read kernel firewall log lines (netfilter DROP/REJECT logging) from the host journal and push them to UNM\'s cross-device Firewall Events page. Reads are throttled per host by "Firewall events read interval". The host must actually LOG drops — install the behavior-preserving nftables log rules via the firewall.log.enable action first; without those, no events exist to collect.',
  },
  {
    key: 'firewallEventsIntervalMs',
    label: 'Firewall events read interval (ms)',
    type: 'integer' as const,
    default: 300_000,
    min: 10_000,
    max: 86_400_000,
    description:
      'Minimum time between journal reads per host. Each read re-scans the journal from the stored cursor (journalctl), which is real CPU work on busy boxes — at the default 30 s metrics cadence it can pin a weak mini-PC at 100 % CPU. Raise to 5–15 min for quiet hosts; new events are then delayed by up to one interval. 10 s = near-real-time (legacy "every poll" behavior).',
  },
  {
    key: 'firewallEventsScanLimit',
    label: 'Firewall events scan limit',
    type: 'integer' as const,
    default: 5_000,
    min: 100,
    max: 100_000,
    description:
      'Maximum journal entries scanned per read (backlog protection on busy boxes). When the cap is hit the read resumes from the last pushed event on the next beat — nothing is skipped, only spread over more beats.',
  },
  {
    key: 'firewallRulesEnabled',
    label: 'Collect firewall rules',
    type: 'boolean' as const,
    default: false,
    description:
      'Read the host\'s firewall rules (nftables and/or iptables) into UNM\'s cross-device Firewall page, where they can be managed through the plan workflow (2FA + audit trail) like on dedicated firewall plugins. OFF by default — most appliances have a safer dedicated plugin; enable only on generic Linux boxes without one. Reads are behavior-preserving (never inject or modify rules); the firewall.log.enable/disable actions remain separate.',
  },
  {
    key: 'firewallRulesBackend',
    label: 'Firewall rules backend',
    type: 'string' as const,
    default: 'auto',
    enumOptions: ['auto', 'nftables', 'iptables'],
    description:
      'Which backend to read firewall rules from. auto (default) prefers the backend that actually has rules: iptables-save content when it lists rules (consistent read+write source on iptables-nft shim hosts), otherwise nftables. Pin explicitly when a host runs both and you only want one of them managed.',
  },
  {
    key: 'firewallRulesMaxRows',
    label: 'Firewall rules row cap',
    type: 'integer' as const,
    default: 500,
    min: 1,
    max: 5_000,
    description:
      'Hard cap on firewall-rule rows ingested per device. Rulesets larger than the cap are truncated (the plugin reports this); rulesets whose raw dump exceeds 2 MB are skipped entirely for safety.',
  },
  {
    key: 'logSources',
    label: 'Log file sources (one per line)',
    type: 'string' as const,
    multiline: true,
    default: '',
    description:
      'Plain log files to tail rotation-aware and push into UNM\'s security-events pipeline — for app logs that never reach stdout or the journal. One source per line: <absolute-path-or-glob> [label] [level]. Globs (* and recursive **) are expanded on the host, so subdirs scale: /var/log/nginx/*.log, /opt/app/logs/**/*.out app-x, /var/log/auth.log auth error. Compressed archives (.gz/.xz/…) and binary files (wtmp & co.) are skipped automatically — broad patterns like /var/log/*.log are safe; large files only ever contribute their newest lines or capped byte ranges per read. Empty = disabled.',
  },
  {
    key: 'logTailIntervalMs',
    label: 'Log tail read interval (ms)',
    type: 'integer' as const,
    default: 300_000,
    min: 10_000,
    max: 86_400_000,
    description:
      'Minimum time between log-file reads per host. New lines are delayed by up to one interval on quiet hosts; in return busy hosts stay free of stat/tail churn between reads.',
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
  {
    key: 'collectServices',
    label: 'Collect services inventory',
    type: 'boolean' as const,
    default: true,
    description:
      'List init-system services (systemctl list-units + a per-running-unit MainPID lookup) during inventory polls. Heaviest inventory section on hosts with many units — disable on weak boxes; the Services page then keeps its last data (key omitted = no wipe).',
  },
  {
    key: 'collectContainers',
    label: 'Collect container inventory',
    type: 'boolean' as const,
    default: true,
    description:
      'Run the docker CLI passes (ps + batched inspect of containers and images) during inventory polls. Disable on hosts without containers or weak boxes; stored Containers page rows are kept (key omitted = no wipe).',
  },
  {
    key: 'collectUpdates',
    label: 'Check for package updates',
    type: 'boolean' as const,
    default: true,
    description:
      'Query the host\'s package manager for upgradable OS packages (apt/dnf/pacman/apk) during inventory polls. Slow and network-bound on some distros — disable to skip; stored Updates rows are kept (key omitted = no wipe).',
  },
  {
    key: 'collectPackages',
    label: 'Collect installed packages (CVE tracking)',
    type: 'boolean' as const,
    default: true,
    description:
      'List every installed OS package with its exact version during inventory polls — the input to UNM\'s CVE tracking. One large round-trip per window; disable on weak boxes or hosts you don\'t want CVE-scanned (key omitted = no wipe).',
  },
  {
    key: 'sshIdleTimeoutMs',
    label: 'SSH idle session timeout (ms)',
    type: 'integer' as const,
    default: 300_000,
    min: 30_000,
    max: 86_400_000,
    description:
      'How long an idle pooled SSH session to a host stays open before the plugin closes it (the next poll reconnects). Lower = fewer lingering sessions on quiet hosts; higher = faster re-polls after gaps. Values below 30 s are clamped.',
  },
  {
    key: 'lightweightMode',
    label: 'Lightweight mode (low-impact polling)',
    type: 'boolean' as const,
    default: false,
    description:
      'One-click low-impact profile for weak mini-PCs / NAS boxes: disables services inventory, container inventory, package update checks, installed-package listing AND the security checks (whose failed-login scan re-reads the journal) in one go. Individual options above still win when explicitly set — use them to re-enable a single section.',
  },
];

// Structured logs shipped to the API — emission is gated per call by the
// `logToApi` option via setEnabled().
const logger = createPluginLogger(identity);

/**
 * Resolves the per-request context shared by every HTTP handler: reads the
 * effective settings the API injects for THIS plugin's options (defaults ⊕
 * user overrides), then gates structured API logging on the `logToApi`
 * option. Returns the merged settings for the caller to derive host/port/
 * credentials/backend from.
 *
 * Host/port/credential/backend resolution is intentionally NOT folded in: it
 * diverges per endpoint (`targetOf` vs `hostFromAddress`+`sshPortOf`;
 * `backendFor` vs `resolveSshCredentials`+`fsSftpPool`; distinct
 * no-credential responses), so collapsing it would alter fallback order and
 * error strings. Only the byte-identical readSettings+logger.setEnabled pair
 * is shared across the six handlers.
 */
function resolveRequestContext(req: { headers?: Record<string, unknown> }): Record<string, unknown> {
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  return settings;
}

/** Reads the configured SSH port from effective settings (default 22). */
function sshPortOf(settings: Record<string, unknown>): number {
  return resolveSshPort(settings.sshPort);
}

// --- Interactive SSH console (capability 'sshConsole') -------------------------
// The webapp's DeviceDetail page renders a generic "Shell" button for any plugin
// advertising 'sshConsole'; the API proxies the browser's xterm.js to our
// /console WebSocket, which opens a PTY on the bound `ssh` slot (falling back
// to the primary username/password — one login feeds everything here).
const termPool = createTerminalPool();

const consoleUpgrade = makeConsoleUpgrade({
  expectedApiKey: () => process.env.PLUGIN_API_KEY ?? null,
  path: '/console',
  onOpen: async (hello) => {
    const host = hostFromAddress(hello.managementAddress);
    if (!host) throw new Error('Missing management address');
    // The primary credential IS an SSH login by definition of this plugin
    // (username/password or key pair) — one login feeds everything here.
    const creds = resolveSshCredentials(hello.credentials as Record<string, unknown> | undefined);
    if (!creds) {
      throw new Error('No SSH credential available — bind a usernamePassword or sshKeyPair secret to the assignment.');
    }
    // Configured SSH port (plugin option `sshPort`, default 22) — delivered by
    // the API in the console hello frame so a per-device override is honored.
    const sshPort = resolveSshPort(hello.settings?.['sshPort']);
    const conn = await termPool.get(host, sshPort, creds, {
      // UNM certificate pinning — resolves the freshest trusted fingerprint at
      // handshake time (pooled sessions outlive single requests). A mismatch
      // rejects the handshake BEFORE any auth message is sent.
      hostKeyVerifier: dynamicSshHostVerifier(host, sshPort),
      onHostKey: (fp) => console.warn(`[generic-ssh-plugin] observed host key for ${host}:${sshPort} → ${fp} (pin it in the device's SSH settings to enforce strict verification)`),
    });
    return conn.openShell(creds); // a plain login shell, like PuTTY
  },
});

/** Quick actions propagated to the Devices page "Device Actions" column. This
 * plugin is SSH-only (no web UI), so it offers shell + files shortcuts that reuse
 * the existing console + filesystem dialogs — no /quick-action route needed.
 */
const QUICK_ACTIONS: QuickAction[] = [
  {
    id: 'shell',
    label: 'Shell',
    description: 'Interactive SSH shell on the host (uses the bound or primary credential)',
    iconPath: '/icons/generic-ssh.svg',
    kind: 'shell',
  },
  {
    id: 'files',
    label: 'Files',
    description: "Browse the device's filesystem over SFTP (uses the bound or primary credential)",
    iconPath: '/icons/generic-ssh.svg',
    kind: 'files',
  },
];

// Pre-wired app: cors + json + /healthz + /discover (+ static icons, mDNS on
// listen) come from @unm/plugin-sdk — this file only registers its own routes.
const server = createPluginServer({
  identity,
  logTag: 'generic-ssh-plugin',
  // Interactive SSH console (capability 'sshConsole') — WS upgrades for /console.
  wsUpgrade: consoleUpgrade,
  // Static icon assets, advertised in /discover and fetched by the API's icon proxy.
  iconsDir: path.join(__dirname, '../../icons'),
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset) — referenced from discovery.deviceSupport.
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    // Primary credential = a username/password login OR an SSH key pair — this
    // plugin has no other transport at all. `requiredSecretTypes` drives the
    // webapp's multi-type picker; `requiredSecretType` stays for older consumers.
    requiredSecretType: 'usernamePassword',
    requiredSecretTypes: ['usernamePassword', 'sshKeyPair'],
    // Optional dedicated ROOT slot — a second SSH login that has root access on
    // the host. Used ONLY when the primary user cannot elevate via passwordless
    // sudo (or is not root itself): privileged commands then run on a direct
    // session as this user, no sudo involved.
    credentialSlots: [
      {
        name: 'root',
        secretTypes: ['usernamePassword', 'sshKeyPair'],
        required: false,
        description:
          "Optional second SSH login with ROOT access on the host. Used only when the primary user is not root and has no passwordless sudo — privileged commands (package updates, routes, snapshots) then run directly as this user.",
      },
    ],
    // Metric descriptors are generated DYNAMICALLY from each /monitoring poll —
    // the UI always matches the data this specific box returned (a busybox router
    // has no lsblk; a full server does).
    metrics: [],
    // Action catalog: single-device actions + multi-device intents. The API
    // persists it and validates plan steps against it.
    actions: listCatalogWithIntents(),
    options: PLUGIN_OPTIONS,
    // Quick actions for the Devices page "Device Actions" column — shell/files
    // reuse the existing console + filesystem dialogs (capability-gated).
    quickActions: QUICK_ACTIONS,
    iconUrl: '/icons/generic-ssh.svg',
    // License/help/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: GENERIC_SSH_DEVICE_SUPPORT,
    // Per-device health-check catalog (device-health-catalog §1): the API
    // persists this on the plugin row; per-check results ride /monitoring
    // `checks` (only fired, non-ok checks — clean polls omit the array).
    healthChecks: GENERIC_SSH_HEALTH_CHECK_CATALOG,
  },
});
const app = server.app;

// --- Shared request plumbing ----------------------------------------------------

/** Extracts the management host + SSH port from one request body. */
function targetOf(managementAddress: string, settings: Record<string, unknown>): { host: string | null; port: number } {
  return { host: hostFromAddress(managementAddress), port: sshPortOf(settings) };
}

/** Reads the optional sudo target user from effective settings ('' = default). */
function sudoUserOf(settings?: Record<string, unknown>): string | undefined {
  const v = typeof settings?.sudoUser === 'string' ? (settings.sudoUser as string).trim() : '';
  return v !== '' ? v : undefined;
}

/** Resolves the SSH backend for one request (undefined = no usable credential).
 *  Privilege-aware: a bound `root` slot, an already-root login or passwordless
 *  sudo is detected once per host and cached — see client/privilege.ts. */
async function backendFor(host: string, port: number, credentials: Record<string, unknown>, settings?: Record<string, unknown>) {
  const creds = resolveGenericSshCredentials(credentials);
  if (!creds) return undefined;
  try {
    return await createElevatedBackend(host, port, credentials, sudoUserOf(settings));
  } catch (err) {
    // No usable credential shape — degrade to the plain user-level backend so
    // at least the reads that work without root keep working.
    warnOnce('generic-ssh', `privilege:${host}`, `Privilege probe failed for ${host}: ${(err as Error).message} — falling back to user-level exec`);
    return new SshBackend(host, port, creds);
  }
}

// ---------------------------------------------------------------------------
// POST /monitoring — two-tier cadence collection. ALWAYS responds 200 (the API's
// telemetry worker treats non-200 as transport failure); health carries the verdict.
// ---------------------------------------------------------------------------
app.post('/monitoring', async (req, res) => {
  const body = req.body ?? {};
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId : null;
  const managementAddress = typeof body.managementAddress === 'string' ? body.managementAddress : '';

  // Model/firmware selected in the webapp device form — echoed back as system.*
  // metrics (informational).
  const selectedModel = typeof body.model === 'string' && body.model ? body.model : null;
  const selectedFirmware = typeof body.firmwareVersion === 'string' && body.firmwareVersion ? body.firmwareVersion : null;

  // Effective settings injected by the API (defaults ⊕ user overrides).
  const settings = resolveRequestContext(req);

  // Decrypted assignment fields: primary at top level + bound slots under
  // `slots` (the optional `root` slot when the user bound a second login).
  const credentials = (body.credentials && typeof body.credentials === 'object' ? body.credentials : {}) as Record<string, unknown>;

  // Window-based scheduling: the API sends collectInventory=false on metrics-only
  // polls (absent = full collection, old-API compatible).
  const collectInventoryFlag = body.collectInventory !== false;

  try {
    if (!managementAddress) throw new Error('Missing managementAddress');
    const { host, port } = targetOf(managementAddress, settings);
    if (!host) throw new Error(`Unparseable management address "${managementAddress}"`);

    const backend = await backendFor(host, port, credentials, settings);
    if (!backend) {
      // No SSH credential bound — nothing to collect. The device stays visible
      // with a critical health so the user notices the missing assignment.
      // Additive checks[] (device-health-catalog): the credentials condition
      // fired — advisory only, the critical verdict is unchanged.
      const error = 'No SSH credential bound — assign a usernamePassword or sshKeyPair secret to this device.';
      res.status(200).json({
        deviceId,
        collectedAt: new Date().toISOString(),
        health: 'critical',
        metrics: {},
        error,
        checks: [{ id: GENERIC_SSH_CREDENTIALS.id, status: 'critical', message: error.trim().slice(0, 300) }],
      });
      return;
    }

    // Per-host load tuning — `lightweightMode` is a master switch that disables
    // every heavy collector at once; an explicitly-set individual option always
    // wins over the mode (so one section can be re-enabled on a lightweight host).
    const lw = settings.lightweightMode === true;

    // SSH pool idle TTL from the `sshIdleTimeoutMs` option — applies to ALL
    // hosts this plugin instance serves (one process-wide pool); cheap no-op
    // when unchanged.
    applySshIdleTimeout(settings.sshIdleTimeoutMs);

    const result = await collectMonitoring(host, backend, {
      collectInventory: collectInventoryFlag,
      // GPU probe rides the inventory window (one combined SSH round-trip).
      collectGpus: settings.collectGpus !== false,
      collectServices: lw ? settings.collectServices === true : settings.collectServices !== false,
      collectContainers: lw ? settings.collectContainers === true : settings.collectContainers !== false,
      collectUpdates: lw ? settings.collectUpdates === true : settings.collectUpdates !== false,
      collectPackages: lw ? settings.collectPackages === true : settings.collectPackages !== false,
      // Firewall rules: OFF by default; when the block is present the key is
      // always emitted (disabled/no backend → [] = authoritative empty). One
      // cheap exec per poll — it rides EVERY poll (not just the inventory
      // window) so freshly created/removed rules show up without waiting 15 min.
      firewallRules: {
        enabled: settings.firewallRulesEnabled === true,
        backendOverride: String(settings.firewallRulesBackend ?? 'auto'),
        maxRows: Number(settings.firewallRulesMaxRows ?? 500),
      },
    });

    // Security checks ride the INVENTORY window (like updates): file-integrity
    // baselines + failed-login/rate-limit/account scans are comparatively heavy,
    // so they run at most once per inventory cycle. Failure → omit the key
    // entirely (absent = no wipe, per the ingestion contract). Lightweight mode
    // disables them too (the auth-failures check re-reads the journal).
    await securityChecksWiring({
      collectInventory: collectInventoryFlag,
      enabled: lw ? settings.securityChecksEnabled === true : settings.securityChecksEnabled !== false,
      settings,
      defaultWatchedFiles: DEFAULT_WATCHED_FILES,
      collect: (secSettings) => collectSecurityChecks(host, deviceId, backend, stateStore, secSettings),
      metrics: result.metrics,
    });

    // Firewall events: read new kernel netfilter log lines since the last
    // cursor and push them to the API's internal endpoint. Fire-and-forget —
    // NOT awaited, so it runs in parallel with the response below and can
    // never block or fail this poll; all failures are contained inside
    // collectAndPushFirewallEvents (which also no-ops without a deviceId).
    // The journal read itself is throttled per host by `firewallEventsIntervalMs`
    // — that throttle is what keeps quiet hosts from spawning journalctl on
    // every 30 s metrics poll.
    if (settings.firewallEventsEnabled !== false) {
      void collectAndPushFirewallEvents(host, deviceId, backend, {
        intervalMs: Number(settings.firewallEventsIntervalMs),
        scanLimit: Number(settings.firewallEventsScanLimit),
      }).catch(() => { /* best-effort */ });
    }

    // Log-file tailing: rotation-aware incremental reads of the configured plain
    // log files (per-app logs that never reach stdout/journal), pushed into the
    // security-events pipeline. Fire-and-forget like firewall events; no-ops when
    // `logSources` is empty, and the host read itself is throttled per host by
    // `logTailIntervalMs`. The core lives in @unm/plugin-sdk (fileTail) so other
    // plugins with a shell-exec primitive can reuse it.
    if (String(settings.logSources ?? '').trim() !== '') {
      void collectAndPushFileTailLines(host, deviceId, (cmd, t) => backend.exec(cmd, t), stateStore, {
        pluginId: EFFECTIVE_UUID,
        sourcesText: String(settings.logSources),
        intervalMs: Number(settings.logTailIntervalMs),
        baselineLines: Number(settings.logTailBaselineLines),
      }).catch(() => { /* best-effort */ });
    }

    if (selectedModel) result.metrics['system.model'] = selectedModel;
    if (selectedFirmware) result.metrics['system.firmwareVersion'] = selectedFirmware;

    res.status(200).json({
      deviceId,
      collectedAt: new Date().toISOString(),
      health: result.health,
      metrics: result.metrics,
      metricDescriptors: result.metricDescriptors,
      // Additive checks[] (device-health-catalog): collectMonitoring attaches
      // the fired checks on its non-ok verdict branches; a clean ok poll
      // carries none and the key is omitted entirely (fired-only contract).
      ...(result.checks && result.checks.length > 0 ? { checks: result.checks } : {}),
      // Echo back the effective settings we received — proof that the
      // API→plugin settings injection loop works end to end.
      activeSettings: {
        sshPort: port,
        logToApi: settings.logToApi === true,
        model: selectedModel,
        firmwareVersion: selectedFirmware,
      },
    });
  } catch (err) {
    logger.error(`Monitoring poll failed for ${managementAddress}: ${(err as Error).message}`, { deviceId, context: { host: managementAddress } });
    // Additive checks[] (device-health-catalog): the poll threw — the
    // collection condition fired; the critical verdict is unchanged.
    const errorMessage = (err as Error).message;
    res.status(200).json({
      deviceId,
      collectedAt: new Date().toISOString(),
      health: 'critical',
      metrics: {},
      error: errorMessage,
      checks: [{ id: GENERIC_SSH_COLLECTION.id, status: 'critical', message: errorMessage.trim().slice(0, 300) }],
    });
  }
});

// ---------------------------------------------------------------------------
// POST /probe — SHORT-CYCLE live telemetry (capability 'probe'). The webapp polls
// this every few seconds through the API broker. Keep it CHEAP: one pooled SSH
// exec batch over the shared pool (connection reused).
// Probe keys:
//   - 'systemStats' (default): CPU %, load averages, memory + swap — /proc reads.
//   - 'traffic': per-interface byte counters (/sys/class/net statistics).
//   - 'deviceTime': device clock for the Time page's on-demand refresh.
//   - 'containerStates': live docker state of every container (one cheap
//     `docker ps -a` pass with stable template accessors) — feeds the
//     Containers page's State badges + settle watch; honors an optional
//     `names` selection.
//   - 'containerStats': per-container CPU/RAM/I-O from ONE bounded
//     `docker stats --no-stream` pass (the same source the TrueNAS plugin uses).
// Unknown keys are ignored; an empty/absent list means "the default set".
// ---------------------------------------------------------------------------
const PROBE_KEYS = new Set(['systemStats', 'traffic', 'deviceTime', 'containerStates', 'containerStats']);

app.post('/probe', probeHandler(async (body: ProbeRequestBody, req) => {
  const settings = resolveRequestContext(req);

  if (!body.managementAddress) throw new Error('Missing managementAddress');
  const { host, port } = targetOf(body.managementAddress, settings);
  if (!host) throw new Error(`Unparseable management address "${body.managementAddress}"`);

  const backend = await backendFor(host, port, body.credentials as Record<string, unknown>, settings);
  if (!backend) throw new Error('No SSH credential bound — probe unavailable');

  const keys = Array.isArray(body.keys) && body.keys.length > 0 ? body.keys : ['systemStats'];
  const want = (k: string): boolean => keys.includes(k);

  const metrics: Record<string, unknown> = {};
  if (want('containerStates') || want('containerStats')) {
    // Container live data — one cheap `docker ps -a` (+ one bounded docker stats
    // pass). null = transport failure → throw (webapp keeps last good data); an
    // EMPTY map is a valid answer (no containers at all) and must reach the caller.
    const nameSel = Array.isArray(body.names) && body.names.length > 0 ? body.names : undefined;
    const [states, stats] = await Promise.all([
      want('containerStates') ? collectProbeStates(backend, nameSel) : Promise.resolve(null),
      want('containerStats') ? collectProbeStats(backend) : Promise.resolve(null),
    ]);
    if (want('containerStates')) {
      if (!states) throw new Error('Docker states probe returned no data');
      const flat: Record<string, ProbeContainerState> = {};
      for (const [name, s] of states) flat[name] = s;
      metrics['containerStates'] = flat;
    }
    if (want('containerStats')) {
      if (!stats) throw new Error('Docker stats probe returned no data');
      const flat: Record<string, ProbeContainerStat> = {};
      for (const [name, s] of stats) flat[name] = s;
      metrics['containerStats'] = flat;
    }
  } else if (want('deviceTime')) {
    // Cheap single read — the clock is the only thing a Time-page refresh needs.
    const sections = await backend.runSections([
      { name: 'date', cmd: "date -Iseconds 2>/dev/null || date +%Y-%m-%dT%H:%M:%S%z" },
      { name: 'tz', cmd: "echo \"TZFILE=$(cat /etc/timezone 2>/dev/null)\"; echo \"SYMLINK=$(readlink -f /etc/localtime 2>/dev/null | sed 's#.*/zoneinfo/##')\"" },
    ]).catch(() => new Map<string, string>());
    const localIso = (sections.get('date') ?? '').trim().split('\n')[0]?.trim() ?? '';
    if (!localIso) throw new Error('SSH date probe returned no data');
    // Resolve the zone + offset so device_times.utcOffsetMinutes is populated —
    // firewall-events ingest needs it to place rows in the right hour window.
    const zone = resolveZone(sections.get('tz') ?? '');
    metrics['system.deviceTime'] =
      buildDeviceTimeInfo(localIso, zone, ianaZoneToOffsetMinutes(zone ?? '', Date.now())) ?? { localIso };
  } else {
    // systemStats + traffic in ONE combined round-trip.
    const live = await collectLive(backend);
    Object.assign(metrics, live.metrics);
  }

  return { collectedAt: new Date().toISOString(), metrics };
}, 'generic-ssh-plugin'));

// ---------------------------------------------------------------------------
// POST /filesystem — generic, root-scoped SFTP file manager (capability
// 'filesystem'). The webapp's Storage page browses a mounted filesystem and the
// DeviceDetail page offers a "Files" button for the whole tree; both drive this
// ONE endpoint through the API broker. The caller passes `context` describing
// WHAT to browse:
//   { kind: 'root' }                    → root = '/' (the full device tree)
//   { kind: 'mount', mountpoint }       → root = that df-reported mountpoint
// Every subsequent `path` is resolved RELATIVE to that root and confined to it —
// a webapp-supplied relative path can never walk out of the scoped tree (the SDK
// rejects `..` traversal + root escape). Requires an SSH credential.
// Ops: list | read | stat | write | mkdir | rmdir | unlink | rename.
// ---------------------------------------------------------------------------

/** Process-wide SFTP session pool — one connection per host+root, reused across requests. */
const fsSftpPool = createSftpPool();
process.on('SIGTERM', () => {
  fsSftpPool.closeAll();
  closeSshPools();
  termPool.closeAll();
});
process.on('SIGINT', () => {
  fsSftpPool.closeAll();
  closeSshPools();
  termPool.closeAll();
});

app.post(
  '/filesystem',
  filesystemHandler(async (body, req) => {
    const settings = resolveRequestContext(req);

    const host = hostFromAddress(body.managementAddress);
    if (!host) throw new Error('Missing managementAddress');

    // The primary credential IS an SSH login by definition of this plugin —
    // SFTP browses the tree as that user (no elevation: file access stays
    // scoped to what the login user can see).
    const sshCreds = resolveSshCredentials(body.credentials as Record<string, unknown> | undefined);
    if (!sshCreds) throw new Error('No SSH credential bound — filesystem browsing unavailable');

    // Resolve the SFTP root from the caller's context (what to browse).
    const ctx = body.context ?? {};
    let root: string;
    const kind = typeof ctx['kind'] === 'string' ? (ctx['kind'] as string) : '';
    if (kind === 'root') {
      root = '/';
    } else if (kind === 'mount') {
      const mp = typeof ctx['mountpoint'] === 'string' ? (ctx['mountpoint'] as string).trim() : '';
      if (!mp || !mp.startsWith('/')) throw new Error('mount context requires an absolute "mountpoint"');
      root = mp;
    } else {
      throw new Error(`Unsupported filesystem context kind "${kind || '(none)'}" — expected "root" or "mount"`);
    }

    // One pooled SFTP session per host+root; every path is confined to `root`.
    const fsPort = sshPortOf(settings);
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
  }, 'generic-ssh-plugin')
);

// ---------------------------------------------------------------------------
// POST /config — executes ONE action step against one device. This is the unit
// of work the API's config-job worker + plan executor dispatch (registry shape:
// {actionId, input, credentials}). The plugin owns ALL logic: it validates the
// input against the action's schema and runs the executor; the API only propagates.
// ---------------------------------------------------------------------------
app.post('/config', async (req, res) => {
  const body = req.body ?? {};
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId : null;
  const managementAddress = typeof body.managementAddress === 'string' ? body.managementAddress : '';

  // Registry shape preferred; legacy `{action, payload}` maps onto it.
  const actionId: string | undefined = typeof body.actionId === 'string' ? body.actionId : (typeof body.action === 'string' ? body.action : undefined);
  const input: Record<string, unknown> =
    body.input && typeof body.input === 'object'
      ? (body.input as Record<string, unknown>)
      : body.payload && typeof body.payload === 'object'
        ? (body.payload as Record<string, unknown>)
        : {};

  const settings = resolveRequestContext(req);

  if (!actionId) {
    res.status(400).json({ success: false, result: { error: 'Missing actionId (or legacy "action")' } });
    return;
  }
  if (!managementAddress) {
    res.status(400).json({ success: false, result: { error: 'Missing managementAddress' } });
    return;
  }

  const action = getAction(actionId);
  if (!action) {
    res.status(400).json({ success: false, result: { error: `Unknown action "${actionId}"` } });
    return;
  }

  // Credentials: the assignment's decrypted fields are the base (the primary
  // username/password); bound slots arrive under credentials.slots.<name>;
  // provisioned plan material arrives namespaced by secretRef and is merged as-is.
  const creds = (body.credentials && typeof body.credentials === 'object' ? body.credentials : {}) as Record<string, unknown>;

  try {
    const host = hostFromAddress(managementAddress);
    if (!host) throw new Error(`Unparseable management address "${managementAddress}"`);
    const backend = await backendFor(host, sshPortOf(settings), creds, settings);
    if (!backend) {
      res.status(200).json({ success: false, result: { error: 'No SSH credential bound — configuration actions unavailable.' } });
      return;
    }

    // Validate input against the action's declared schema — the plugin is the
    // authority on what it accepts.
    const issues = validateInput(action.inputSchema, input);
    if (issues.length > 0) {
      res.status(200).json({ success: false, result: { error: `Invalid input for ${actionId}: ${issues.map((i) => `${i.path}: ${i.message}`).join('; ')}` } });
      return;
    }

    const ctx: ActionContext = { backend, host, deviceId, credentials: creds, settings };
    const result = await action.execute(ctx, input);
    if (!result.success) {
      logger.warn(`Config action ${actionId} reported failure for ${managementAddress}: ${typeof result.error === 'string' ? result.error : JSON.stringify(result.details ?? {})}`, { deviceId, context: { host: managementAddress, actionId } });
    }
    res.status(200).json({ success: result.success, result: { ...result } });
  } catch (err) {
    logger.error(`Config action ${actionId} failed for ${managementAddress}: ${(err as Error).message}`, { deviceId, context: { host: managementAddress, actionId } });
    // Transport-level failures (SSH channel down / device not ready yet) are
    // transient — the plan executor re-dispatches them per the plan's retry
    // policy. Command-level failures already come back as ok:false results.
    const retryable = isTransientTransportError(err);
    res.status(200).json({ success: false, result: { error: (err as Error).message, ...(retryable ? { retryable: true } : {}) } });
  }
});

// ---------------------------------------------------------------------------
// POST /preflight — per-device best-guess resolution for a canonical fleet
// intent (read-only). The rollout wizard calls this BEFORE planning so the user
// sees concrete per-device values (VLAN parent, reuse hints) with confidence +
// notes. Same body shape as a single-device step dispatch; resolvers NEVER write.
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

  const settings = resolveRequestContext(req);

  try {
    // Same credential assembly as /config — primary secret + bound slots.
    const creds = (dev.credentials && typeof dev.credentials === 'object' ? dev.credentials : {}) as Record<string, unknown>;
    const host = hostFromAddress(managementAddress);
    if (!host) throw new Error(`Unparseable management address "${managementAddress}"`);
    const backend = await backendFor(host, sshPortOf(settings), creds, settings);
    if (!backend) {
      res.status(200).json({ result: { deviceId: String(dev.deviceId ?? ''), values: [], degraded: true, error: 'No SSH credential bound' } });
      return;
    }
    const ctx: ActionContext = { backend, host, deviceId: typeof dev.deviceId === 'string' ? dev.deviceId : undefined, credentials: creds, settings };
    const result = await resolver(ctx, inputs);
    res.status(200).json({ result });
  } catch (err) {
    // Preflight is advisory — a probe failure degrades the suggestion.
    res.status(200).json({ result: { deviceId: String(dev.deviceId ?? ''), values: [], degraded: true, error: (err as Error).message } });
  }
});

// ---------------------------------------------------------------------------
// POST /plan — plans a multi-device intent (or fans out a single action across a
// batch). The plugin does ALL the planning — cross-device references, dependency
// ordering, credential provisioning requests. It never generates key material:
// provisionRequests are non-secret descriptors the API persists with the plan;
// the secrets provider owns crypto.
// ---------------------------------------------------------------------------
app.post('/plan', async (req, res) => {
  const body = req.body ?? {};

  const planReq: PlanRequest = {
    intent: {
      actionId: typeof body.intent?.actionId === 'string' ? body.intent.actionId : '',
      inputs: (body.intent?.inputs && typeof body.intent.inputs === 'object' ? body.intent.inputs : {}) as Record<string, unknown>,
    },
    devices: Array.isArray(body.devices)
      ? (body.devices as PlanRequest['devices']).map((d) => ({
          deviceId: String(d.deviceId),
          managementAddress: String(d.managementAddress ?? ''),
          credentials: (d.credentials && typeof d.credentials === 'object' ? d.credentials : {}) as Record<string, unknown>,
        }))
      : [],
  };
  // Per-device overrides from the rollout wizard (confirmed preflight values).
  if (body.deviceInputs && typeof body.deviceInputs === 'object') {
    planReq.deviceInputs = body.deviceInputs as PlanRequest['deviceInputs'];
  }

  try {
    const plan = buildPlan(planReq);
    res.status(200).json({ plan });
  } catch (err) {
    if (err instanceof PlanningError) {
      logger.error(`Planning ${planReq.intent.actionId} failed: ${err.message}`, { context: { actionId: planReq.intent.actionId, deviceCount: planReq.devices.length } });
      res.status(400).json({ error: err.message });
      return;
    }
    logger.error(`Planning ${planReq.intent.actionId} failed unexpectedly: ${(err as Error).message}`, { context: { actionId: planReq.intent.actionId, deviceCount: planReq.devices.length } });
    res.status(500).json({ error: (err as Error).message });
  }
});

// ---------------------------------------------------------------------------
// POST /state — dynamic device-state document for the UNM Config page. The API
// broker calls this with fresh credentials + injected settings and returns the
// response verbatim to the webapp. Built from FRESH reads so it always reflects
// current configuration; read-only (writes flow through actions).
// ---------------------------------------------------------------------------
app.post('/state', stateHandler(async (body: StateRequestBody, req) => {
  const settings = resolveRequestContext(req);

  if (!body.managementAddress) throw new Error('Missing managementAddress');

  // Credentials: the assignment's decrypted fields are at top level of
  // `credentials` (primary username/password) — same model as /config.
  const creds = (body.credentials && typeof body.credentials === 'object' ? body.credentials : {}) as Record<string, unknown>;

  const host = hostFromAddress(body.managementAddress);
  if (!host) throw new Error(`Unparseable management address "${body.managementAddress}"`);
  const backend = await backendFor(host, sshPortOf(settings), creds, settings);
  if (!backend) throw new Error('No SSH credential bound — device state unavailable.');

  return buildGenericSshState(backend);
}, 'generic-ssh-plugin'));

// ---------------------------------------------------------------------------
// POST /diagnostics/<type> — device-originated network diagnostics (capability
// 'diagnostics'). The device is the vantage point: ping / port-check /
// traceroute / dns-check / route-lookup / capture run over the pooled SSH
// session and answer the SDK's typed result shapes. Device-side failures
// (missing tool, timeout, non-zero exit) are 200 with `error` in the result;
// transport failures are 502; validation/credential problems are 400 before
// any SSH call. Capture additionally fetches the captured pcap over SFTP (the
// same pool POST /filesystem uses) and deletes the device temp file on every
// exit path — the pcap only ever leaves as the internal `pcapBase64` field.
// ---------------------------------------------------------------------------
registerDiagnosticsRoutes(app, {
  backendFor: (host, port, credentials, settings) => backendFor(host, port, credentials, settings),
  settingsFor: (req) => readSettings(req, PLUGIN_OPTIONS),
  // Capture's pcap fetch: same SDK SFTP pool POST /filesystem uses (the pool
  // keys host|port|root, so a root-'/' session is shared with Storage-page
  // sessions browsing the full tree; closeAll is already covered by the
  // SIGTERM/SIGINT handlers registered with the pool above).
  sftpFor: async (host, port, credentials) => {
    const sshCreds = resolveSshCredentials(credentials);
    if (!sshCreds) return undefined;
    return fsSftpPool.get(host, port, sshCreds, {
      root: '/',
      timeoutMs: 60_000,
      hostKeyVerifier: dynamicSshHostVerifier(host, port),
    });
  },
});

// ---------------------------------------------------------------------------
// POST /workload/resolve + POST /workload/exec — workload access (capability
// 'workloadAccess'). The API's deviceWorkload broker forwards here with fresh
// credentials; resolve/exec run over the pooled SSH session (READ paths — no
// plan/2FA; exec is READ-ONLY by contract, gated by appExecHealthEnabled).
// ---------------------------------------------------------------------------
registerWorkloadRoutes(app, {
  backendFor: (host, port, credentials, settings) => backendFor(host, port, credentials, settings),
  settingsFor: (req) => readSettings(req, PLUGIN_OPTIONS),
});

// --- Startup --------------------------------------------------------------------

server.listen();
