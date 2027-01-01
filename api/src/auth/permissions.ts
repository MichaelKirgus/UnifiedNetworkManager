/**
 * Canonical permission catalog for UnifiedNetworkManager.
 *
 * RBAC is flat at enforcement time: users carry a `permissions` string array
 * in their JWT claims and only that claim is checked by middleware. Roles are
 * DB-backed bundles of permissions (see the `roles` table) whose permissions
 * are unioned into the user's explicit permissions when the JWT is minted —
 * so role changes take effect on the next login, same as explicit grants.
 * This module is the single source of truth for which permissions exist —
 * used by the admin seed, the one-time admin backfills, and the
 * `GET /v1/permissions` catalog endpoint that drives the Users/Roles UIs.
 */

/** Permission id → human-readable description (shown in the Users page). */
export const PERMISSION_DESCRIPTIONS: Record<string, string> = {
  // --- Page-scoped read/write pairs -----------------------------------------
  // Every webapp page has a dedicated read permission gating its data routes;
  // write permissions gate the mutating routes of that area. The sidebar hides
  // menu entries whose read permission is missing (see Sidebar.tsx).
  'devices:read': 'View devices, their plugins and telemetry',
  'devices:write': 'Create, update and delete devices and plugin assignments',
  // Device-level access control. ADDITIVE: every existing user/role keeps
  // full device visibility by default (no scope rules = unrestricted), so the
  // permission is granted to everyone at backfill time — removing it from a
  // role/user is what activates their deviceScope restrictions. Carriers of
  // this permission bypass all device-scope checks entirely.
  'devices:all': 'Access every device regardless of device-scope rules',
  'networks:read': 'View the Networks inventory page (logical networks across devices)',
  'hosts:read': 'View the Hosts inventory page (ARP/NDP/DHCP/WLAN clients)',
  // User-maintained host documentation (DNS names, IPs, expected MACs) — a
  // permanent inventory distinct from the live ARP/NDP observations above.
  'documented-hosts:read': 'View documented hosts (the user-maintained host inventory)',
  'documented-hosts:write': 'Create, update and delete documented hosts (incl. CSV import)',
  // User-maintained network documentation (subnets, VLANs, gateways, DNS) — a
  // permanent inventory distinct from the live interface observations above.
  'documented-networks:read': 'View documented networks (the user-maintained network inventory)',
  'documented-networks:write': 'Create, update and delete documented networks (incl. CSV import)',
  'tunnels:read': 'View the Tunnels page (configured + live tunnel state)',
  // Cross-device service inventory — OPNsense rc services, TrueNAS middleware
  // services and generic Linux systemd/OpenRC/runit/SysVinit units. Managed via
  // the plan/config workflow; this read permission only gates viewing the page.
  'services:read': 'View the Services page (systemd/rc/middleware services across devices)',
  // Cross-device mail inventory — domains, mailboxes and aliases reported by
  // mail-capable plugins (mailcow). Managed via the plan/config workflow; this
  // read permission only gates viewing the Mail page.
  'mail:read': 'View the Mail page (domains, mailboxes and aliases across devices)',
  'routes:read': 'View the Routes page (static and dynamic routes across devices)',
  // Cross-device static DNS entry inventory — host records reported by dns-capable
  // plugins (OPNsense, OpenWrt, RouterOS, LCOS). Managed via the plan/config
  // workflow; this read permission only gates viewing the page.
  'dns:read': 'View the DNS page (static DNS entries across devices)',
  // Cross-device DHCP inventory — configured server networks/pools and static
  // reservations reported by dhcp-capable plugins (RouterOS, OPNsense, OpenWrt).
  // Managed via the plan/config workflow; this read permission only gates viewing.
  'dhcp:read': 'View the DHCP page (server networks + static reservations across devices)',
  // Cross-device reverse-proxy host inventory — normalized host entries
  // reported by reverse-proxy-capable plugins (nginx ProxyManager is the
  // first producer); this read permission only gates viewing the page.
  'reverseproxy:read': 'View the Reverse Proxy page (reverse-proxy host entries across devices)',
  'firewall:read': 'View the Firewall page (filter + NAT rules across devices)',
  // Editing/enabling/disabling/deleting firewall rules (and the apply step that
  // commits staged changes) is a plan-workflow write — gated separately from reading.
  'firewall:write': 'Edit, enable/disable and delete firewall rules (plan-workflow write)',
  // LLM inference gateways (LiteLLM plugin) — deployment block/unblock and
  // connection tests are plan-workflow writes, gated separately from reading.
  'llm:write': 'Manage LLM gateway deployments, fallbacks and keys (plan-workflow write)',
  'certificates:read': 'View the Certificates page (TLS certs + SSH host keys across devices)',
  // Accepting a CHANGED certificate/host key re-pins it for strict pinning — a
  // security-relevant action, so it is gated separately from reading.
  'certificates:write': 'Accept changed certificates / SSH host keys (re-pin endpoints)',
  'wifi:read': 'View the WiFi page (SSIDs, spectrum and neighbors)',
  'wifi:write': 'Import WLAN configuration from controllers into the UNM registry (phase 0: import + drift; device-side changes go through the plan/config workflow)',
  'storage:read': 'View the Storage page (filesystems, pools/datasets and physical disks across devices)',
  // File-share exports (SMB/CIFS, NFS, iSCSI, NVMe-oF) + live client sessions.
  // Shares are managed through the plan/config workflow (configs:apply), so this
  // read permission only gates viewing the cross-device Shares page.
  'shares:read': 'View the Shares page (SMB/NFS/iSCSI/NVMe-oF shares and active client sessions across devices)',
  // Cross-device clock overview — each device's current time/timezone + drift vs UNM.
  // Time is managed through the plan/config workflow (configs:apply), so this read
  // permission only gates viewing the cross-device Time page.
  'time:read': 'View the Time page (device clocks, timezones and clock drift across devices)',
  'containers:read': 'View the Containers page (Apps/container workloads across devices)',
  'vms:read': 'View the VMs page (virtual machines and their NICs across devices)',
  // Applications — the durable app/workload identity layer (container/VM apps
  // auto-seeded from the image catalog). apps:read gates the Applications page +
  // read API; apps:write gates future per-app/profile mutations (plan workflow);
  // applogs:read gates the collected app-log viewer (added with the log tier).
  'apps:read': 'View the Applications page (app workloads with health, profiles and logs)',
  'apps:write': 'Create, edit and remove app profiles and per-app settings (plan-workflow write)',
  'applogs:read': 'View collected application logs (per-app access/error logs)',
  // appmetrics:read gates the per-app metric sample viewer (added with the
  // metric tier — Plan 3b), mirroring applogs:read.
  'appmetrics:read': 'View collected application metrics (per-app metric samples)',
  // Central file repository — device-independent store of ISOs, firmware images,
  // config backups and scripts. Files live on a volume only the API mounts;
  // metadata + usage audit trail in Postgres. Plugins access it through the
  // internal /plugin/files/* routes (x-plugin-api-key), never the volume itself.
  'files:read': 'View the Files page (the central file repository)',
  'files:write': 'Upload, download and delete files in the central file repository',
  // Cross-device update center — firmware, OS packages (package manager over SSH)
  // and Docker images/apps available for update. Applying an update is a plan
  // (configs:apply + 2FA); this read permission only gates viewing the page.
  'updates:read': 'View the Updates page (available firmware/package/image updates across devices)',
  // Cross-device security findings — unsuccessful logins, changed important
  // files, active rate limiting / brute-force protection. Findings can carry
  // sensitive detail (source IPs of failed logins), so they get their own
  // permission instead of riding on devices:read.
  'security:read': 'View the Security page (unsuccessful logins, file-integrity and rate-limit findings across devices)',
  'topology:read': 'View the Topology page (physical + logical network graph)',
  // Cross-device traffic visibility — sFlow/NetFlow flow data collected by the
  // flow-collector plugin: top talkers, device→internet egress and internal
  // device-to-device pairs. Read-only; collector configuration is global
  // (env-driven) in v1.
  'flows:read': 'View the Flows page (traffic flows between devices and to the internet)',
  // Security-finding suppressions (Flows → Security): rules that declare
  // known-good devices (Tor relays, snowflake proxies, monitoring agents)
  // fine so their findings stop alerting. Deliberately separate from
  // system:write — suppression is security policy, grantable without
  // global-settings write (design 2026-12-28 §3). Admin role picks it up
  // automatically (ADMIN_PERMISSIONS = all catalog entries).
  'flows:write': 'Create, edit and delete security-finding suppression rules (Flows → Security)',
  // Actions & Schedules — ITTT-style automation rules (triggers + actions).
  // Read gates viewing rules/runs; write gates creating/editing/deleting them
  // and test-running. Firing itself is worker-driven (no per-firing gate);
  // intent actions create plans, which the plan engine handles as usual.
  'automations:read': 'View automation rules (Actions & Schedules) and their run history',
  'automations:write': 'Create, edit, delete and test-run automation rules',
  'groups:read': 'View device groups (membership + HA source anchor)',
  'groups:write': 'Create, update and delete device groups; set the elected HA source member',
  'sites:read': 'View sites',
  'plans:read': 'View execution plans and their steps',
  'plugins:read': 'View plugins, their options and self-metrics',
  // Logs can carry critical details (endpoints, error payloads), so they get
  // their own permission instead of riding on devices:read. Gates both the
  // global /logs page and the per-device Logs section in DeviceDetail.
  'logs:read': 'View plugin log entries (device and global)',
  // Device-originated network diagnostics (Plan 2) — tests executed BY the
  // managed device toward its own network. Split in two: `diagnostics:execute`
  // is the everyday operational grant; `diagnostics:capture` is separate
  // because a packet capture can contain plaintext credentials. Neither is
  // 2FA-gated (neither changes device config) and both stay AI-callable via
  // MCP by design — capture sensitivity is handled by the separate grant +
  // the securityEvents audit row (Plan 2 Task 4).
  'diagnostics:execute': 'Run device-originated diagnostics (ping, port-check, traceroute, DNS check, route/ARP lookup) and view diagnostic history',
  'diagnostics:capture': 'Run packet captures on managed devices and download capture artifacts',
  // Notification center — bell badge, dropdown panel and the full Notifications
  // page with filters. Acknowledging/closing is a read-level action (it only
  // affects the user's own view state); changing per-user visibility settings
  // additionally requires notifications:write.
  'notifications:read': 'View the notification center (bell, panel and Notifications page)',
  'notifications:write': 'Change personal notification visibility settings',
  'configs:apply': 'Submit configuration jobs to devices (requires 2FA)',
  'plugins:manage': 'Change global plugin settings',
  'plugins:delete': 'Remove a plugin from the registry (purges the permission grants it sourced exclusively)',
  'secrets:read': 'View secrets (metadata only — values stay encrypted)',
  'secrets:write': 'Create and update secrets',
  'secrets:delete': 'Delete secrets',
  // Personal secret area: create your OWN secrets (and edit/delete them). Distinct
  // from the global `secrets:write` which manages ALL secrets. A user with only this
  // permission can build their own SSH/SFTP credentials for interactive sessions but
  // cannot touch other users' or shared secrets.
  'secrets:self-write': "Create and manage your own personal secrets (for interactive SSH / file access)",
  'sites:write': 'Create, update and delete sites',
  // Topology layer registry (band names/colors/order) — read is open to any
  // authenticated user (the topology page needs it), write is gated.
  'layers:write': 'Add, edit or remove network layers used by the topology view',
  'tokens:manage': "Create, view and revoke your own API tokens",
  'users:read': 'View users and their roles/permissions',
  'users:write': 'Edit user roles/permissions, manage roles, and delete users',
  'users:create': 'Create new users with an initial password and TOTP enrollment',
  'users:manage-credentials': "Reset passwords and manage 2FA of other users",
  'users:self-credentials': 'Change own password and manage own 2FA',
  // Credential policies (required 2nd factor at login + which AMRs satisfy the
  // privileged-action gate) — global default and per-user overrides.
  'auth:policies:write': 'Edit credential policies (2FA requirements and 2FA-gate satisfaction)',
  // Interactive web-UI sign-in. ADDITIVE: every existing user keeps it by
  // default, so removing it is an explicit lockdown for service-only accounts
  // that are only used to mint API tokens / call the API directly. Checked at
  // login (POST /auth/login) — long-lived API tokens are never affected.
  'auth:interactive-login': 'Sign in interactively to the web UI',
  // System/HA observability + runtime tuning (Workers page): worker leadership,
  // poll-cycle stats, Postgres health, and the admin-tunable HA settings.
  'system:read': 'View system status — workers, leader election, database health',
  'system:write': 'Change runtime worker/HA settings (poll cadence, concurrency)',
  // Certificate Authority management (the unm-ca service): view CA status and
  // issued certs, revoke leaves. Distinct from the device-facing `certificates:*`
  // permissions — this is UNM's OWN PKI, not appliance cert inventory.
  'ca:read': 'View the certificate authority status and issued certificates',
  'ca:manage': 'Manage the certificate authority (revoke certificates)',
  'ca:passwords:read': 'Reveal the stored PKCS#12 import passwords of issued EAP-TLS certificates (fresh 2FA required, every reveal audited)',
  'ca:certs:delete': 'Delete revoked EAP-TLS client certificates and their stored private keys (irreversible; the serial stays revoked for RADIUS authentication)',
  // RADIUS server (unm-radius sidecar — FreeRADIUS EAP-TLS): the dedicated
  // /radius page — self-monitoring probe + auth-fail audit trail, the NAS client
  // allowlist (IP + shared-secret reference) and per-user reply profiles.
  // Distinct from ca:* — this is RADIUS access control, not UNM's PKI.
  'radius:read': 'View the RADIUS page (server status, auth log, NAS clients, user profiles)',
  'radius:write': 'Add, edit or remove RADIUS NAS clients and user profiles',
  // Backup / restore / replication of UNM's OWN database (Backups page): create
  // section-based backups, download/restore them, and manage replication targets
  // between instances. Carriers may also act as a replication PEER — inbound
  // sync pushes from another instance are accepted when the presented token
  // carries this permission.
  'instance:backup': "Back up, restore and replicate UNM's own configuration",
};

/** All known permission ids (stable order — object key insertion order). */
export const ALL_PERMISSIONS: string[] = Object.keys(PERMISSION_DESCRIPTIONS);

/** The admin role is granted every permission. */
export const ADMIN_PERMISSIONS: string[] = [...ALL_PERMISSIONS];

/**
 * Roles the platform knows about at bootstrap time (admin = full access by
 * convention). Additional roles are created via `POST /v1/roles` and live in
 * the `roles` table; this list only seeds/falls back for the built-in admin.
 */
export const KNOWN_ROLES: string[] = ['admin'];

/** Username of the initial seeded admin — protected from deletion/demotion. */
export const INITIAL_ADMIN_USERNAME = 'admin';

// --- Plugin-declared permissions (ruling C8, 2026-12-22) -----------------------
// Vendor plugins declare the permissions their mutating actions require in their
// /discover catalog (`ActionDescriptor.requiredPermission`); the API enforces
// them generically from the persisted `plugins.actionDescriptors` column (see
// db.ts: getEffectivePermissions / resolveActionRequiredPermission). The core
// catalog above therefore NEVER hardcodes vendor permission ids — these pure
// parsers are the only bridge, kept DB-free so they stay trivially testable.

/** Parse a persisted actionDescriptors JSON blob; tolerate garbage (returns []). */
function parseDescriptors(json: string): Array<Record<string, unknown>> {
  try {
    const parsed = JSON.parse(json);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((e): e is Record<string, unknown> => !!e && typeof e === 'object' && !Array.isArray(e));
  } catch {
    return [];
  }
}

/** The permission an action declares in the catalog (null when absent/unknown/malformed). */
export function extractRequiredPermission(actionDescriptorsJson: string, actionId: string): string | null {
  const entry = parseDescriptors(actionDescriptorsJson).find((e) => e.id === actionId);
  const rp = entry?.requiredPermission;
  return typeof rp === 'string' && rp.length > 0 ? rp : null;
}

/** Distinct permission ids declared across one plugin's catalog (deduped, stable order). */
export function collectDeclaredPermissions(actionDescriptorsJson: string): string[] {
  const out: string[] = [];
  for (const entry of parseDescriptors(actionDescriptorsJson)) {
    const rp = entry.requiredPermission;
    if (typeof rp === 'string' && rp.length > 0 && !out.includes(rp)) out.push(rp);
  }
  return out;
}

/**
 * Permission ids a plugin's catalog NEWLY declares after a /discover upsert
 * (present in the new catalog, absent from the previously stored one). Drives
 * the discovery-time admin resync (ruling C8 addendum, 2026-12-22): new
 * declarations flow into the built-in admin role/user immediately instead of
 * waiting for an API restart. Routine polls with unchanged catalogs diff to
 * empty, so the hot path never touches the roles/users tables.
 */
export function diffDeclaredPermissions(
  oldDescriptorsJson: string | null,
  newDescriptorsJson: string | null,
): string[] {
  const before = new Set(collectDeclaredPermissions(oldDescriptorsJson ?? ''));
  return collectDeclaredPermissions(newDescriptorsJson ?? '').filter((p) => !before.has(p));
}

/**
 * Partition `submitted` ids into known vs unknown: the ids that appear in
 * NEITHER the effective catalog NOR the row's already-stored permissions.
 * Tolerant validation (fine-grained RBAC): an id the row already carries stays
 * acceptable even when it vanished from the catalog — e.g. the plugin that
 * declared it was uninstalled — so the role/user remains editable instead of
 * being locked out by an orphan grant. Only genuinely NEW unknown ids are
 * rejected. Pure: callers feed it the effective catalog + stored ids.
 */
export function splitKnownFromUnknown(
  submitted: string[],
  effective: string[],
  alreadyStored: string[],
): string[] {
  const known = new Set([...effective, ...alreadyStored]);
  return submitted.filter((id) => !known.has(id));
}

/**
 * Permission ids whose provenance rows are ALL for `pluginId` — i.e. no other
 * plugin declares them. Removing `pluginId` must purge exactly these grants;
 * an id also sourced by another plugin survives (the grant still resolves).
 * Pure: the DB wrapper feeds it the permission_sources rows.
 */
export function exclusiveSourceIds(
  rows: Array<{ permissionId: string; sourcePluginId: string }>,
  pluginId: string,
): string[] {
  const sources = new Map<string, Set<string>>();
  for (const row of rows) {
    let set = sources.get(row.permissionId);
    if (!set) {
      set = new Set();
      sources.set(row.permissionId, set);
    }
    set.add(row.sourcePluginId);
  }
  const out: string[] = [];
  for (const [permissionId, set] of sources) {
    if (set.size === 1 && set.has(pluginId)) out.push(permissionId);
  }
  return out;
}

/**
 * Re-serialize a JSON grant array (users.permissions / roles.permissions)
 * without `ids`. Returns `null` when nothing would change — or the stored
 * value is not a JSON array — so the caller skips the UPDATE entirely.
 */
export function filterOutPermissions(jsonText: string, ids: Set<string>): string | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    return null;
  }
  if (!Array.isArray(parsed)) return null;
  const kept = parsed.filter((p) => !(typeof p === 'string' && ids.has(p)));
  if (kept.length === parsed.length) return null;
  return JSON.stringify(kept);
}
