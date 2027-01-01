import { pgTable, text, boolean, integer, bigint, doublePrecision, jsonb, timestamp, inet, index, uniqueIndex, primaryKey } from 'drizzle-orm/pg-core';
import { sql } from 'drizzle-orm';
import type { WlanDriftDiff } from '../wlan/types';

export const users = pgTable('users', {
  id: text('id').primaryKey(),
  username: text('username').notNull().unique(),
  passwordHash: text('passwordHash').notNull(),
  totpSecret: text('totpSecret'),
  roles: text('roles').notNull().default('[]'),
  permissions: text('permissions').notNull().default('[]'),
  createdAt: text('createdAt').notNull(),
  // Credential-policy state (see credentialPolicies below):
  //   disabled — set by the inactivity sweep when a user has not logged on for
  //     `inactiveDisableAfterDays`; also settable manually. Disabled users are
  //     rejected at login AND their live sessions are terminated (401).
  //   lastLoginAt — ISO timestamp of the most recent successful authentication
  //     (login or in-session revalidation); drives the inactivity sweep.
  //   passwordChangedAt — ISO timestamp of the most recent password set/reset;
  //     drives forced rotation when `passwordMaxAgeDays` is enabled. NULL =
  //     unknown age (treated as "just changed" so existing accounts are not
  //     locked out on first deploy).
  disabled: boolean('disabled').notNull().default(false),
  lastLoginAt: text('lastLoginAt'),
  passwordChangedAt: text('passwordChangedAt'),
  // Device-level access control (see deviceAccess.ts). JSON object
  // {siteIds?: string[], tags?: string[], deviceIds?: string[]} — a user may
  // see any device matching ANY of the listed rules. '{}' = unrestricted.
  // Only enforced when the user's effective permissions lack 'devices:all'.
  deviceScope: text('deviceScope').notNull().default('{}'),
  // First-run onboarding (see routes/auth.ts POST /auth/onboarding/complete).
  // NULL until the initial admin has finished or skipped the setup wizard —
  // the webapp redirects them there on their very first login.
  onboardedAt: text('onboardedAt'),
});

// Long-lived bearer tokens for agents/scripts (e.g. the MCP server). The raw
// token value is shown exactly once at creation; only its SHA-256 hash is
// stored. `permissions` holds the granted set (a subset of the creator's
// effective permissions at creation time); an empty list means "inherit the
// creator's full current effective set". Enforcement intersects with the
// user's CURRENT effective permissions on every request, so demotions apply
// immediately without revoking tokens.
export const apiTokens = pgTable('api_tokens', {
  id: text('id').primaryKey(),
  userId: text('userId').notNull(),
  label: text('label'),
  // SHA-256 hex of the raw token value (the only stored form).
  tokenHash: text('tokenHash').notNull().unique(),
  // First characters of the raw value, for display in lists ("unm_abc1…").
  tokenPrefix: text('tokenPrefix'),
  // JSON string array of granted permission ids ([] = inherit all effective).
  permissions: text('permissions').notNull().default('[]'),
  expiresAt: text('expiresAt'),
  lastUsedAt: text('lastUsedAt'),
  createdAt: text('createdAt').notNull(),
});

// Named bundles of permissions. Roles are NOT evaluated at enforcement time —
// a user's effective permission set is the union of their explicit `users.permissions`
// and the permissions of every role they carry, computed when the JWT is minted
// (see expandRolePermissions() in routes/roles.ts). The built-in `admin` role
// carries all catalog permissions and cannot be deleted.
export const roles = pgTable('roles', {
  name: text('name').primaryKey(),
  description: text('description'),
  // JSON string array of permission ids (validated against the catalog).
  permissions: text('permissions').notNull().default('[]'),
  createdAt: text('createdAt').notNull(),
  // Device-level access control — group-level default scope for every member
  // carrying this role. Same shape as users.deviceScope; a user's own rules
  // are UNIONED on top of their roles' rules (union model, see deviceAccess.ts).
  deviceScope: text('deviceScope').notNull().default('{}'),
});

// Sites are first-class objects (name + description + address/country/timezone)
// that devices reference via `devices.siteId`. Replaces the old free-text
// `site` column — see backfillDeviceSites() in db.ts for the one-time migration.
export const deviceGroups = pgTable('device_groups', {
  id: text('id').primaryKey(),
  // Unique per instance (case-insensitive enforcement lives in the API layer).
  name: text('name').notNull(),
  description: text('description'),
  // Optional site anchor for the group (NULL = no site).
  siteId: text('siteId'),
  // Elected source member of the group — the HA sync anchor. Phase 3 stores it;
  // Phase 4 validates member drift against this member. NULL = not elected yet.
  sourceDeviceId: text('sourceDeviceId'),
  createdAt: text('createdAt').notNull(),
  updatedAt: text('updatedAt').notNull(),
}, (table) => ({
  uqDeviceGroupsName: uniqueIndex('uq_device_groups_name').on(table.name),
}));

export const sites = pgTable('sites', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  description: text('description'),
  address: text('address'),
  // ISO-3166-1 alpha-2 country code (e.g. "DE"), validated server-side.
  country: text('country'),
  // IANA timezone identifier (e.g. "Europe/Berlin"), validated server-side.
  timezone: text('timezone'),
  // GPS location of the site (WGS84 decimal degrees) — stored for a future
  // map view; both must be set together or both stay null.
  latitude: doublePrecision('latitude'),
  longitude: doublePrecision('longitude'),
  createdAt: text('createdAt').notNull(),
});

export const devices = pgTable('devices', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  vendor: text('vendor').notNull(),
  // Legacy single type string — kept for backward compatibility with older
  // clients; new code uses `deviceTypes` (array). Migrated from here on boot.
  deviceType: text('deviceType'),
  // Multiple roles a device fulfills, e.g. ["router", "firewall"] for an
  // OPNsense box or ["switch", "router"] for a routed switch. Free-form,
  // lowercase-normalized; the webapp offers common suggestions.
  deviceTypes: text('deviceTypes').notNull().default('[]'),
  // User-assigned free-form tags (e.g. "dmz", "lab") — future filter/plan targeting.
  tags: text('tags').notNull().default('[]'),
  managementAddress: text('managementAddress').notNull(),
  // Reference to the site this device lives at (NULL = unassigned).
  siteId: text('siteId'),
  // Reference to the device group this device belongs to (NULL = unassigned).
  // One group max per device; groups are independent of sites.
  groupId: text('groupId'),
  status: text('status').notNull().default('unknown'),
  // Human-readable reasons for a non-ok status (JSON array of
  // {pluginId, pluginName, severity, message}), derived worst-wins from the
  // last poll outcomes — persisted so the webapp can show them in a badge
  // tooltip without re-deriving. NULL when online/unknown or no reasons yet.
  healthReasons: text('healthReasons'),
  // User-selected hardware model, chosen from a plugin's advertised catalog
  // (/discover `deviceModels`). NULL when no catalog applies or the user skipped it.
  // Forwarded to every /monitoring call so vendor plugins can adapt their data gathering.
  model: text('model'),
  // Firmware version for this device (from the selected model's firmwareVersions list).
  firmwareVersion: text('firmwareVersion'),
  // Manual topology-layer override (network_layers.id). NULL = auto-classify
  // (plugin-suggested default → type/vendor/port heuristic → 'access').
  layerOverride: text('layerOverride'),
  // Per-device metrics poll window in ms (window-based telemetry scheduling).
  // NULL = inherit the plugin's global option / system setting. Overrides the
  // METRICS window only; the inventory window is clamped to at least this value.
  pollIntervalMs: integer('pollIntervalMs'),
  // Disabled devices are NOT polled by the telemetry worker; their historical
  // data and last metrics stay preserved. Default enabled.
  enabled: boolean('enabled').notNull().default(true),
  createdAt: text('createdAt').notNull(),
});

// Device ↔ plugin assignments (many-to-many). Each row binds one plugin to a
// device with its own credential source (`secretId`), so a single device can
// be served by several plugins at once (e.g. OPNsense API + SNMP + SSH), each
// providing different data and using different secrets. Exactly one assignment
// per device is marked primary — the default target for config jobs.
export const devicePlugins = pgTable(
  'device_plugins',
  {
    id: text('id').primaryKey(),
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Credential source for THIS assignment (each plugin may use a different
    // secret). NULL = the plugin is called without credentials.
    secretId: text('secretId'),
    // Additional named credential slots declared by the plugin in /discover
    // (`credentialSlots`), e.g. { "web": "<secretId>" }. JSON object mapping
    // slot name → secrets.id; NULL/{} = no extra slots bound. Lets one device
    // assignment carry several distinct credentials (e.g. SNMP + web UI).
    extraCredentials: text('extraCredentials'),
    isPrimary: boolean('isPrimary').notNull().default(false),
    // Position of this plugin within its device's ordered list (0-based, dense).
    // The FIRST row is the primary plugin — drag & drop in the webapp rewrites
    // these values. Also defines the fallback order for future failover logic.
    order: integer('order').notNull().default(0),
    createdAt: text('createdAt').notNull(),
  },
  (table) => {
    return {
      uqDevicePlugins: uniqueIndex('uq_device_plugins').on(table.deviceId, table.pluginId),
    };
  }
);

// Network layers for the topology view's horizontal bands (core / distribution /
// access / endpoint by default). Layers are DATA, not constants: users can add
// custom ones (name + color + order) and re-color/reorder built-ins. Built-in ids
// are stable strings referenced by the classification heuristic in utils/topology.ts;
// custom layers are reachable via a device's manual override or a plugin-suggested
// default only.
export const networkLayers = pgTable('network_layers', {
  id: text('id').primaryKey(),
  name: text('name').notNull().unique(),
  // Display order of the bands (1 = topmost). New custom layers append after all.
  sort: integer('sort').notNull().default(0),
  // Band accent color (hex, e.g. "#e11d48") — used for band headers + device chips.
  color: text('color').notNull(),
  isBuiltin: boolean('is_builtin').notNull().default(false),
});

// Secondary IP addresses for a device. The PRIMARY address is the device's
// `managementAddress` column (validated to IPv4/IPv6/DNS name); these rows are
// additional targets plugins may reach (e.g. a public interface, a second
// management VLAN). Exactly one "primary" per device — always the
// managementAddress itself, so no isPrimary flag is needed here.
export const deviceIps = pgTable(
  'device_ips',
  {
    id: text('id').primaryKey(),
    deviceId: text('deviceId').notNull(),
    // Bare address literal or DNS name (validated in api/src/utils/address.ts).
    address: text('address').notNull(),
    createdAt: text('createdAt').notNull(),
  },
  (table) => {
    return {
      uqDeviceIps: uniqueIndex('uq_device_ips').on(table.deviceId, table.address),
      idxDeviceIpsDevice: index('idx_device_ips_device').on(table.deviceId),
    };
  }
);

export const secrets = pgTable('secrets', {
  id: text('id').primaryKey(),
  label: text('label'),
  // The secret type (e.g. 'apiKey', 'usernamePassword', 'snmp'). Declared by
  // the secrets provider that serves it; drives the field schema + UX.
  type: text('type').notNull().default('apiKey'),
  // The secrets provider plugin that serves (encrypts/decrypts) this secret.
  // Per-secret binding so different providers (with different keys) can coexist.
  providerId: text('providerId'),
  encryptedValue: text('encryptedValue').notNull(),
  userId: text('userId').notNull(),
  expiresAt: text('expiresAt'),
  // Interactive-session usage flags. A secret is only OFFERED as a credential for
  // an interactive SSH console / SFTP file session when the matching flag is set
  // (see sessionCredentials.ts). Both default FALSE — opt-in per secret, so no
  // existing secret suddenly becomes usable for live logins/file access.
  interactiveLoginAllowed: boolean('interactiveLoginAllowed').notNull().default(false),
  fileAccessAllowed: boolean('fileAccessAllowed').notNull().default(false),
  createdAt: text('createdAt').notNull(),
});

// RADIUS NAS clients (unm-radius sidecar — FreeRADIUS). Each row is one NAS
// device (access point / gateway) allowed to send RADIUS requests, with its
// shared secret stored as a reference to the secrets table (same pattern as
// device_plugins.secretId — no plaintext in this table; the renderer resolves
// + decrypts via the owning provider at render time). See api/src/radius/.
// Per-user RADIUS reply profiles for WiFi EAP-TLS clients (unm-radius sidecar).
// Keyed by client cert SERIAL (lowercase hex, no 0x prefix) — the same key
// radius-user-profile.sh uses and what FreeRADIUS puts in TLS-Client-Cert-Serial.
// The exec script prints the set fields as RADIUS reply attributes on stdout;
// rlm_exec adds them to the Access-Accept (output_pairs = request-pair). All
// columns nullable — an empty profile means plain access, exactly like no row.
export const radiusUserProfiles = pgTable('radius_user_profiles', {
  id: text('id').primaryKey(),
  // Client cert serial (lowercase hex) — unique; matches wifi_client_certs.serial.
  serial: text('serial').notNull().unique(),
  // Display label (usually the cert's name); informational only.
  name: text('name'),
  // VLAN assignment: Tunnel-Type=IEEE-802 + Tunnel-Medium-Type=IEEE-802 are
  // always sent together with this when it is set.
  vlanId: integer('vlanId'),
  // Static addressing for the session (Framed-IP-Address / Framed-IPv6-Address).
  framedIp: text('framedIp'),
  framedIpv6: text('framedIpv6'),
  // Session limits in seconds (Session-Timeout + Termination-Action=RESTART,
  // Idle-Timeout). NULL = NAS default.
  sessionTimeoutSec: integer('sessionTimeoutSec'),
  idleTimeoutSec: integer('idleTimeoutSec'),
  // Optional human note on the accept/reject (Reply-Message) — cheap debugging.
  replyMessage: text('replyMessage'),
  createdAt: text('createdAt').notNull(),
});

// Least-privilege Postgres role credentials for the unm-radius sidecar (see
// initDb in db.ts — the role is created + granted there). The renderer reads
// this row to embed the DB password into sql-unm.conf / radius-user-profile.sh.
export const radiusDbCredentials = pgTable('radius_db_credentials', {
  id: text('id').primaryKey(),
  username: text('username').notNull(),
  password: text('password').notNull(),
  createdAt: text('createdAt').notNull()
});

export const radiusNasClients = pgTable(
  'radius_nas_clients',
  {
    id: text('id').primaryKey(),
    // Display name (e.g. "office-ap-01") — optional, for the webapp table.
    name: text('name'),
    // A NAS has one address — unique inline constraint (matches the raw DDL's
    // `ip TEXT NOT NULL UNIQUE`, so drizzle-kit push never sees a drift).
    ip: text('ip').notNull().unique(),
    // Optional radio BSSIDs — one per radio band (a tri-band AP reports a
    // different BSSID per band for the same SSID). JSON string array, e.g.
    // '["02-12-34-56-78-9A","02-12-34-56-78-9B"]'. APs that report
    // Called-Station-Id as BSSID:SSID instead of their address can't be
    // matched by ip/name — the auth-log/notification enrichment resolves the
    // NAS name through this field (normalizeClientMac on both sides, every
    // entry). Never feeds clients.conf (the allowlist stays IP-keyed).
    bssids: text('bssids'),
    // Reference to secrets.id holding the shared secret. NULL = not configured
    // yet (the renderer skips such rows). Validated at write time (404 if the
    // referenced secret does not exist), like device_plugins.secretId.
    secretId: text('secretId'),
    createdAt: text('createdAt').notNull(),
  }
);

// UNM's internal RADIUS probe client (self-monitoring). One row, bootstrapped
// by initDb with a machine-generated secret; the renderer re-detects the API
// container IP on every render and updates `ip` so the rendered clients.conf
// entry always matches the probe's actual source address. See radius_probe_client
// DDL in db.ts and api/src/radius/probe.ts for how it is used.
export const radiusProbeClient = pgTable('radius_probe_client', {
  id: text('id').primaryKey(),
  ip: text('ip').notNull(),
  secret: text('secret').notNull(),
  createdAt: text('createdAt').notNull(),
});

// Revoked WiFi client cert serials — the per-auth revocation list FreeRADIUS
// checks via radius-user-profile.sh (step-ca has no CRL endpoint). Dual-defined
// with the raw DDL in db.ts initDb (schema-bootstrap pattern): existing DBs get
// it from initDb before drizzle-kit push runs, so push never sees a "created"
// diff. Replicated to RADIUS failover slaves via the portable `radius` section.
export const revokedSerials = pgTable('revoked_serials', {
  serial: text('serial').primaryKey(),
  subject: text('subject').notNull().default(''),
  revokedAt: text('revokedAt').notNull(),
});

// RADIUS authentication log — one row per completed auth attempt (ACCEPT and
// REJECT), written by rlm_sql's postauth_query from the EAP-TLS site. This is
// the unsuccessful-login audit trail; the radiusMonitor worker turns fresh
// rejects into notifications and prunes rows past the retention window.
// `id` is a bigserial owned by FreeRADIUS (the API never inserts here).
// The drizzle-push path creates the table WITHOUT that default (healed in the
// db.ts bootstrap), so the declaration carries the identity explicitly: fresh
// installs get radpostauth_id_seq from the start and rlm_sql's id-omitting
// INSERTs work everywhere. BY DEFAULT (not ALWAYS): restores and replication
// re-insert rows with explicit ids.
export const radpostauth = pgTable(
  'radpostauth',
  {
    id: bigint('id', { mode: 'number' }).primaryKey().generatedByDefaultAsIdentity(),
    username: text('username').notNull(),
    pass: text('pass'),
    // "Access-Accept" or "Access-Reject" (%{reply:Packet-Type}).
    reply: text('reply'),
    // NOTE: the raw DDL (and rlm_sql's INSERT) use UNQUOTED identifiers, so
    // Postgres folded them to lowercase — drizzle must reference the folded
    // names or every query fails with "column does not exist".
    calledStationId: text('calledstationid'),
    callingStationId: text('callingstationid'),
    authdate: timestamp('authdate', { withTimezone: true }).notNull().defaultNow(),
    // Stock FreeRADIUS schema column (mods-config/sql/main/postgresql/
    // schema.sql) and present in the raw DDL; UNM's own writer (the
    // unmauthlog exec script) never touches it, but the declaration must
    // match so fresh installs and old installs converge on one shape.
    class: text('class'),
  },
  (t) => [
    index('radpostauth_username_idx').on(t.username),
    // Honest name for the (id, authdate) pair the bootstrap historically
    // mislabeled radpostauth_authdate_idx.
    index('radpostauth_id_authdate_idx').on(t.id, t.authdate),
    // authdate-LEADING: the 24h accept/reject counters (routes/backups.ts)
    // and the retention DELETE (workers/radiusMonitor.ts) range-scan authdate.
    index('radpostauth_authdate_idx').on(t.authdate),
  ]
);

// RADIUS failover — per-SLAVE monitoring snapshot. ONE row per replication
// target that carries the `radius` section (id = the target's id). Owned by the
// radiusMonitor worker's slave-poll job: it fetches GET /replication/slave-status
// from each peer and stores the latest probe outcome + 24h counters here, so
// the primary's webapp shows every failover slave's health without the user
// having to log into the slave. `eventsCursor` is the authdate of the newest
// radpostauth row already ingested into radius_slave_auth_events (strict >).
export const radiusSlaveMonitor = pgTable('radius_slave_monitor', {
  id: text('id').primaryKey(), // replication_targets.id
  lastCheckAt: text('lastCheckAt'),
  reachable: boolean('reachable'),
  /** Whether RADIUS is enabled ON THE SLAVE (false → probe/counters are null, not a fault). */
  radiusEnabled: boolean('radiusEnabled'),
  probeOutcome: text('probeOutcome'), // ok | bad-auth | timeout (null when the peer has no data yet)
  packetType: text('packetType'),
  latencyMs: integer('latencyMs'),
  detail: text('detail'),
  accepts24h: integer('accepts24h'),
  rejects24h: integer('rejects24h'),
  lastAttemptAt: text('lastAttemptAt'),
  eventsCursor: text('eventsCursor'), // ISO authdate of the newest ingested event (strict >)
  error: text('error'), // set when the peer was unreachable / answered an error
});

// RADIUS failover — mirrored auth attempts from SLAVES. The primary's
// radiusMonitor worker polls each slave's radpostauth (via
// GET /replication/slave-status?since=…) and mirrors NEW rows here, so failed
// logins on a failover slave are visible + alertable on the PRIMARY without any
// shared storage. Best-effort mirror: the slave's own radpostauth stays the
// system of record; this table feeds the webapp panel + notifications.
export const radiusSlaveAuthEvents = pgTable(
  'radius_slave_auth_events',
  {
    // BIGSERIAL — assigned by Postgres on INSERT (the worker inserts via raw SQL).
    id: bigint('id', { mode: 'number' }).primaryKey(),
    targetId: text('targetId').notNull(), // replication_targets.id the row came from
    username: text('username').notNull(),
    result: text('result'), // accept | reject (derived from the peer's `reply`)
    calledStationId: text('calledStationId'),
    callingStationId: text('callingStationId'),
    authdate: timestamp('authdate', { withTimezone: true }).notNull(),
  },
  (t) => [index('radius_slave_auth_events_target_idx').on(t.targetId, t.id), index('radius_slave_auth_events_date_idx').on(t.authdate)]
);

// Per-user, per-device session-credential defaults (SSH console / SFTP). Lets a
// user rank WHICH of their eligible secrets is used when an interactive session
// opens on a device — without prompting. `secretIds` is an ORDERED list: the
// first entry is auto-used; the rest stay available for re-picking. Missing row
// = no stored preference (the session flow falls back to "single candidate" or
// prompts). One row per (user, device, purpose) — purpose ∈ 'console' | 'filesystem'.
export const deviceSessionCredentials = pgTable(
  'device_session_credentials',
  {
    id: text('id').primaryKey(),
    userId: text('userId').notNull(),
    deviceId: text('deviceId').notNull(),
    // Which interactive session kind this preference applies to.
    purpose: text('purpose').notNull(),
    // Ordered secret ids (JSON array) — first = default, rest = alternatives.
    secretIds: text('secretIds').notNull().default('[]'),
    updatedAt: text('updatedAt').notNull(),
  },
  (table) => {
    return {
      uqDeviceSessionCreds: uniqueIndex('uq_device_session_credentials').on(table.userId, table.deviceId, table.purpose),
      idxDeviceSessionCredsUser: index('idx_device_session_creds_user').on(table.userId),
    };
  }
);

export const plugins = pgTable('plugins', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  // Short human-readable description of what the plugin manages, advertised in
  // /discover. Drives the webapp's plugin catalog picker (card subtitle). NULL
  // = not declared — the card simply shows no description line.
  description: text('description'),
  version: text('version').notNull(),
  vendors: text('vendors').notNull().default('[]'),
  capabilities: text('capabilities').notNull().default('[]'),
  endpoint: text('endpoint').notNull(),
  authType: text('authType').notNull().default('none'),
  // Build tag baked into the plugin image at CI build time (branch name or
  // release tag; empty for local/dev builds). Surfaced via /discover → this
  // column → GET /plugins. NULL = not advertised (mDNS-only discovery, or an
  // image built without UNM_BUILD_TAG set).
  buildTag: text('buildTag'),
  // Metric descriptors declared by the plugin in /discover (JSON array).
  // Drives the webapp's visualization (gauge/plot/text/table) without any
  // webapp code changes per plugin.
  metricDescriptors: text('metricDescriptors'),
  // Diagnostics descriptor declared by a capability-'diagnostics' plugin in
  // /discover (JSON of PluginDiagnosticsDescriptor: { types: string[],
  // limits?: Record<type, Record<string, number>> } — see
  // packages/plugin-sdk/src/diagnostics.ts). Tells the API which
  // device-originated tests (ping, port-check, traceroute, dns-check,
  // route-lookup, capture) the plugin can run on its devices and with which
  // per-type limits. NULL = plugin advertises no diagnostics capability.
  diagnosticsDescriptor: text('diagnosticsDescriptor'),
  // Workload-access descriptor (capability 'workloadAccess') — which app-
  // observability primitives (resolve/logs/files/exec) the host plugin can
  // serve for containerized workloads on its devices. JSON of
  // WorkloadAccessDescriptor, cached verbatim from /discover. NULL = plugin
  // advertises no workloadAccess capability.
  workloadAccessDescriptor: text('workloadAccessDescriptor'),
  // Option descriptors declared by the plugin in /discover (JSON array of
  // PluginOptionDescriptor). The API persists user-set values for these in
  // `plugin_settings` and validates them; the webapp renders a generic form.
  optionDescriptors: text('optionDescriptors'),
  // Action catalog declared by the plugin in /discover (JSON array of
  // CatalogEntry: { id, label, description?, module, riskLevel,
  // deviceCount: number|'N', beOnly?, inputSchema }). Drives plan creation:
  // the webapp renders intent/step forms from it and the API validates
  // plan step inputs against it.
  actionDescriptors: text('actionDescriptors'),
  // Per-device health-check catalog declared by the plugin in /discover (JSON
  // array of HealthCheckDescriptor: { id, label, description?,
  // defaultSeverity: 'warning'|'critical', group? } — see
  // packages/plugin-sdk/src/types.ts). Overrides bind to the stable check id;
  // per-check results ride POST /monitoring `checks` (HealthCheckResult).
  // NULL = plugin advertises no health catalog (legacy aggregate path).
  healthChecks: text('healthChecks'),
  // Icon path relative to the plugin root (e.g. "/icons/lancom.svg"), declared
  // in /discover. Served to the webapp via GET /plugins/:pluginId/icon, which
  // proxies the bytes from the plugin — no icon data is stored here or in the DB.
  iconUrl: text('iconUrl'),
  // Supported device model catalog (JSON array of { vendor, model, iconPath?,
  // firmwareVersions? }), declared in /discover. Drives the Model/Firmware
  // dropdowns in the webapp's device create/edit form. NULL = no catalog
  // (e.g. generic plugins like ICMP where a model list makes no sense).
  deviceModels: text('deviceModels'),
  // Named credential slots declared by the plugin in /discover (JSON array of
  // { name, secretType, required?, description? }). Drives per-slot credential
  // pickers in the webapp's assignment builder; bound secrets live on
  // device_plugins.extraCredentials. NULL = no extra slots (primary secret only).
  credentialSlots: text('credentialSlots'),
  // Quick actions declared by the plugin in /discover (JSON array of
  // { id, label, description?, kind: 'url'|'shell'|'files'|'action', url?{
  // path?}, actionId?, prefill? }). Drives the Devices page "Device Actions"
  // column. NULL = no quick actions advertised.
  quickActions: text('quickActions'),
  // Device support metadata declared by the plugin in /discover (JSON object:
  // { license?: { name, url?, file? }, helpUrl?, docPath?, defaultCapabilities?,
  // profiles: [{ vendor?, model?, minFirmware?, maxFirmware?, capabilities[],
  // intents[] }] }). Drives the Plugins page metadata row and the per-device
  // effective-capability evaluation (see types/deviceSupport.ts). NULL = no
  // support matrix advertised.
  deviceSupport: text('deviceSupport'),
  // Ready-made automation rule drafts declared by the plugin in /discover (JSON
  // array of { id, name, description?, draft }). Served by GET /automations/
  // templates alongside the API's built-in templates; the webapp opens the rule
  // builder pre-filled from one. NULL = none advertised.
  automationTemplates: text('automationTemplates'),
  // Notification channel catalog declared by a notification-sender plugin in
  // /discover (JSON array of { type, label, description?, fields[], secretTypes?
  // }). Drives the webapp's channel-creation form (fields rendered dynamically)
  // and API-side config validation. NULL = not a sender / no catalog.
  notificationChannels: text('notificationChannels'),
  // mTLS state (Stage 1): true when discovery last confirmed this plugin is
  // serving TLS with a CA-signed leaf on its conventional port. The API's
  // pluginHttp factory uses https+client-cert for these, plain http otherwise.
  // NULL/absent = unknown → treated as plain http until proven otherwise.
  tlsLive: boolean('tlsLive'),
  createdAt: text('createdAt').notNull(),
  lastSeenAt: text('lastSeenAt'),
});

// Issued-leaf registry for UNM's OWN certificate authority (the unm-ca /
// step-ca service). step-ca keeps its authoritative issuance state in its own
// embedded DB; this table is UNM's operational mirror — written by the ACME
// enrollment flow (Stage 1) and updated on revocation (POST /ca/revoke) — so
// the webapp can show per-plugin cert status/expiry badges and the notification
// worker can raise expiry warnings without parsing step-ca internals.
export const caCertificates = pgTable(
  'ca_certificates',
  {
    id: text('id').primaryKey(),
    // Hex serial number (no 0x prefix) — unique per issued leaf; revocation is
    // addressed by this value.
    serial: text('serial').notNull().unique(),
    // Identity the leaf was issued for: the plugin instance / api / mcp.
    subject: text('subject').notNull(),
    // SANs on the leaf (JSON array of DNS names).
    dnsNames: text('dnsNames').notNull().default('[]'),
    // Which UNM service holds this leaf — 'api', 'mcp' or a plugin name.
    source: text('source').notNull().default('plugin'),
    // Issuer DN of the leaf (the CA that signed it) — display only.
    issuer: text('issuer').notNull().default(''),
    notBefore: text('notBefore').notNull(),
    notAfter: text('notAfter').notNull(),
    // issued | revoked. Revocation is PASSIVE in step-ca (no CRL/OCSP): the CA
    // refuses renewals for a revoked serial, and existing leaves die at expiry —
    // hence the short default leaf lifetime (caLeafDefaultDays).
    status: text('status').notNull().default('issued'),
    revokedAt: text('revokedAt'),
    createdAt: text('createdAt').notNull(),
    // Which class of leaf this is. 'mtls' = plugin/api/mcp service leaves (the
    // original ACME flow); 'wifi' = EAP-TLS client certs for WiFi enrollment
    // (POST /ca/enroll). The private key for a wifi leaf lives in the separate
    // wifi_client_certs table (encrypted), never here.
    kind: text('kind').notNull().default('mtls'),
  },
  (table) => ({
    idxCaCertificatesSubject: index('idx_ca_certificates_subject').on(table.subject),
  })
);

// WiFi (EAP-TLS) client certificates issued by UNM's own CA via POST /ca/enroll.
// These are LONG-LIVED user/client certs (default 3 years, up to the CA chain
// expiry) — distinct from the short-lived mTLS service leaves in ca_certificates.
// The private key is stored ENCRYPTED (AES-256-GCM via ca/keyVault.ts) so it can
// be re-downloaded for a supplicant at any time; only the cert bundle + metadata
// are ever exposed unencrypted. `serial` mirrors the leaf's serial and is also
// registered in ca_certificates (kind='wifi') so revocation/expiry tooling sees
// one unified registry.
export const wifiClientCerts = pgTable(
  'wifi_client_certs',
  {
    id: text('id').primaryKey(),
    // Human label chosen at enrollment (e.g. a device or person name). Unique —
    // re-enrolling the same name is a new cert, not an overwrite.
    name: text('name').notNull().unique(),
    // Certificate subject CN (the EAP-TLS identity / SAN[0]).
    cn: text('cn').notNull(),
    organization: text('organization').notNull().default(''),
    organizationalUnit: text('organizationalUnit').notNull().default(''),
    // Extra SAN DNS names beyond the CN (JSON array).
    sansJson: text('sansJson').notNull().default('[]'),
    // Key type used for this leaf: ec-p256 | ec-p384 | rsa-2048 | rsa-3072 | rsa-4096.
    keyType: text('keyType').notNull(),
    // Hex serial of the issued leaf (matches ca_certificates.serial).
    serial: text('serial').notNull().unique(),
    issuer: text('issuer').notNull().default(''),
    notBefore: text('notBefore').notNull(),
    notAfter: text('notAfter').notNull(),
    // issued | revoked. Mirrors ca_certificates.status for this leaf.
    status: text('status').notNull().default('issued'),
    revokedAt: text('revokedAt'),
    // AES-256-GCM encrypted PKCS#8 private key (base64 iv‖tag‖ct). Decrypted only
    // on download (GET /ca/wifi-certs/:serial/download) and never logged.
    keyEncrypted: text('keyEncrypted').notNull(),
    // AES-256-GCM encrypted PKCS#12 import password (base64 iv‖tag‖ct).
    // Generated at the FIRST .p12 download and reused by every later download
    // and the enrollment portal, so the password is recoverable (it used to be
    // shown once and lost). Revealed only via GET /ca/wifi-certs/:serial/password
    // (ca:passwords:read + fresh 2FA, audited). Never logged.
    p12PasswordEncrypted: text('p12PasswordEncrypted'),
    // Full PEM bundle: leaf + intermediate (+ root), ready to install on a supplicant.
    certPem: text('certPem').notNull(),
    createdAt: text('createdAt').notNull(),
  },
  (table) => ({
    idxWifiClientCertsName: index('idx_wifi_client_certs_name').on(table.name),
  })
);

// Security audit trail for sensitive CA operations: P12 password reveals,
// enrollment-invite lifecycle (create/resend/revoke/link-view), portal
// redemptions and OTP failures. Written best-effort by api/src/ca/audit.ts —
// a failing audit write never breaks the request. Read via GET /ca/audit
// (ca:read). This is NOT the syslog-derived security_events table.
export const caSecurityAudit = pgTable(
  'ca_security_audit',
  {
    id: text('id').primaryKey(),
    // Epoch ms of the event — the queryable axis (list is newest-first).
    tsMs: bigint('tsMs', { mode: 'number' }).notNull(),
    // Actor: user sub on the admin side; 'portal' for public-endpoint events.
    actor: text('actor').notNull(),
    // e.g. password-reveal | invite-created | invite-resent | invite-revoked |
    // invite-link-viewed | otp-sent | redeem-success | redeem-failed.
    action: text('action').notNull(),
    targetType: text('targetType').notNull(),
    targetId: text('targetId').notNull(),
    // Free-form JSON context (CN, failure reason, ...).
    detail: text('detail'),
    ip: text('ip'),
    userAgent: text('userAgent'),
  },
  (table) => ({
    idxCaSecurityAuditTs: index('idx_ca_security_audit_ts').on(table.tsMs),
    idxCaSecurityAuditTarget: index('idx_ca_security_audit_target').on(table.targetType, table.targetId),
  })
);

// Single-use enrollment links for EAP-TLS client certificates (F3): an admin
// pre-enrolls a cert (existing plan action), mints an invite here and mails
// the link; the end user opens the public portal page once and downloads the
// bundle. The token is stored TWICE on purpose: sha256 hash for the lookup
// index + keyVault-encrypted copy so admins can re-show/resend a pending link
// (hash-only would force revoke+reissue). Never log the plaintext token.
export const wifiCertInvites = pgTable(
  'wifi_cert_invites',
  {
    id: text('id').primaryKey(),
    // Human label for the admin list ("phone-alice", "laptop-bob").
    name: text('name').notNull(),
    // The pre-enrolled wifi_client_certs row this link delivers.
    serial: text('serial').notNull(),
    // sha256(token) hex — the unique lookup index for portal redemption.
    tokenHash: text('tokenHash').notNull(),
    // AES-256-GCM encrypted token copy (base64 iv‖tag‖ct) for re-show/resend.
    tokenEncrypted: text('tokenEncrypted').notNull(),
    // pending | redeemed | revoked — 'expired' is COMPUTED from expiresAt.
    status: text('status').notNull(),
    // ISO timestamps (text — same convention as the wifi_client_certs rows).
    createdAt: text('createdAt').notNull(),
    expiresAt: text('expiresAt').notNull(),
    redeemedAt: text('redeemedAt'),
    redeemedIp: text('redeemedIp'),
    redeemedUserAgent: text('redeemedUserAgent'),
    revokedAt: text('revokedAt'),
    revokedReason: text('revokedReason'),
    // Delivery contacts — email drives the invite/OTP mail; phone is
    // informational (no SMS sender plugin exists).
    contactEmail: text('contactEmail'),
    contactPhone: text('contactPhone'),
    // Optional OTP second factor: 6 digits, sha256 at rest, short TTL,
    // capped sends/attempts → invite revoked with reason 'otp-abuse'.
    otpEnabled: boolean('otpEnabled').notNull().default(false),
    otpTarget: text('otpTarget'),
    otpCodeHash: text('otpCodeHash'),
    otpExpiresAt: text('otpExpiresAt'),
    // Last send timestamp (ISO) — drives the 60s resend cooldown.
    otpLastSentAt: text('otpLastSentAt'),
    otpSends: integer('otpSends').notNull().default(0),
    otpAttempts: integer('otpAttempts').notNull().default(0),
    // Notification channel used for the invite email + OTP mail (null = link-only).
    channelId: text('channelId'),
    createdBy: text('createdBy').notNull(),
  },
  (table) => ({
    uniqWifiCertInvitesToken: uniqueIndex('uniq_wifi_cert_invites_token').on(table.tokenHash),
    idxWifiCertInvitesSerial: index('idx_wifi_cert_invites_serial').on(table.serial),
    idxWifiCertInvitesStatus: index('idx_wifi_cert_invites_status').on(table.status),
  })
);

// Reusable enrollment presets for EAP-TLS client certificates — the "cert
// templates" of the RADIUS page. A template stores EVERY field of an enroll
// request (same shape as the ca.client-cert.enroll plan input) so enrolling a
// new supplicant is one click: pick a template, optionally override the name /
// CN (which default to the target host's hostname), done. Templates are pure
// metadata — creating/deleting them never touches the CA and needs no 2FA;
// only USING one (enrollment) is plan-gated like every other cert mutation.
export const clientCertTemplates = pgTable(
  'client_cert_templates',
  {
    id: text('id').primaryKey(),
    // Display label (e.g. "Office APs", "Wired lab PCs"). Unique.
    name: text('name').notNull().unique(),
    // Subject CN override; empty = the enrollment name is used as CN.
    cn: text('cn').notNull().default(''),
    organization: text('organization').notNull().default(''),
    organizationalUnit: text('organizationalUnit').notNull().default(''),
    // Extra SAN DNS names beyond the CN (JSON array).
    sansJson: text('sansJson').notNull().default('[]'),
    // ec-p256 | ec-p384 | rsa-2048 | rsa-3072 | rsa-4096.
    keyType: text('keyType').notNull(),
    // Requested validity in days; null = the CA default (caWifiCertDefaultDays).
    days: integer('days'),
    createdAt: text('createdAt').notNull(),
    updatedAt: text('updatedAt').notNull(),
  },
  (table) => ({
    idxClientCertTemplatesName: index('idx_client_cert_templates_name').on(table.name),
  })
);

// User-set plugin option values, owned by the API (plugins never store their
// own settings). `value` is JSON-encoded so any future option type fits.
// Global rows have device_id = NULL; per-device override rows carry a
// device_id (reserved for later — indexes already support both shapes).
export const pluginSettings = pgTable(
  'plugin_settings',
  {
    id: text('id').primaryKey(),
    pluginId: text('pluginId').notNull(),
    // NULL = global setting; set = per-device override (reserved for later).
    deviceId: text('deviceId'),
    optionKey: text('optionKey').notNull(),
    value: text('value').notNull(),
    updatedAt: text('updatedAt').notNull(),
  },
  (table) => {
    return {
      uqPluginSettingsGlobal: uniqueIndex('uq_plugin_settings_global')
        .on(table.pluginId, table.optionKey)
        .where(sql`${table.deviceId} IS NULL`),
      uqPluginSettingsDevice: uniqueIndex('uq_plugin_settings_device')
        .on(table.pluginId, table.deviceId, table.optionKey)
        .where(sql`${table.deviceId} IS NOT NULL`),
    };
  }
);

// Permission provenance: which plugin DECLARED each plugin-scoped permission
// id (recorded on every /discover upsert that carries an action catalog).
// Grants reference permission ids; this table lets plugin removal purge
// exactly the grants whose ids that plugin alone sourced (shared ids survive)
// and makes reinstalls start fail-closed instead of inheriting stale grants.
export const permissionSources = pgTable(
  'permission_sources',
  {
    permissionId: text('permissionId').notNull(),
    sourcePluginId: text('sourcePluginId').notNull(),
    // Plugin display name at declaration time (kept fresh on re-declaration).
    pluginName: text('pluginName').notNull(),
    // ISO timestamp of the declaration that created this row (re-declaration
    // refreshes pluginName but leaves declaredAt at first declaration).
    declaredAt: text('declaredAt').notNull(),
  },
  (table) => {
    return {
      // Real composite PK — initDb() creates the table with this PRIMARY KEY,
      // so it MUST be declared here too or drizzle-kit push tries to delete it
      // and crashes on the diff. The name must match what Postgres
      // auto-generates (<table>_pkey) because drizzle-kit matches composite PKs
      // by constraint name (same rationale as networks_pkey above).
      pkPermissionSources: primaryKey({
        name: 'permission_sources_pkey',
        columns: [table.permissionId, table.sourcePluginId],
      }),
    };
  }
);

export const configJobs = pgTable('config_jobs', {
  id: text('id').primaryKey(),
  deviceId: text('deviceId').notNull(),
  // The specific plugin assignment that executes this job (a device can be
  // served by several plugins; the caller picks which one applies the change).
  pluginId: text('pluginId'),
  action: text('action').notNull(),
  status: text('status').notNull().default('queued'),
  payload: text('payload').notNull().default('{}'),
  result: text('result'),
  // Traceability: set when this job was dispatched as part of a plan step.
  planId: text('planId'),
  createdAt: text('createdAt').notNull(),
  finishedAt: text('finishedAt'),
}, (table) => {
  return {
    idxConfigJobsDevice: index('idx_config_jobs_device').on(table.deviceId, table.createdAt),
  };
});

export const telemetry = pgTable('telemetry', {
  id: text('id').primaryKey(),
  deviceId: text('deviceId').notNull(),
  // Which plugin produced this snapshot (a device can have several plugins
  // reporting independently; rows are attributed per assignment).
  pluginId: text('pluginId'),
  collectedAt: text('collectedAt').notNull(),
  health: text('health').notNull().default('unknown'),
  // Optional plugin-reported reasons for a non-ok health (JSON array of
  // {severity, message}) — surfaced in the webapp's status-badge tooltip.
  healthReasons: text('healthReasons'),
  metrics: text('metrics').notNull().default('{}'),
  metricDescriptors: text('metricDescriptors'),
}, (table) => {
  return {
    idxTelemetryDevicePluginCollected: index('idx_telemetry_device_plugin_collected')
      .on(table.deviceId, table.pluginId, table.collectedAt),    // Plain timestamp index for the retention sweep (DELETE WHERE collectedAt < cutoff).
    idxTelemetryCollectedAt: index('idx_telemetry_collected_at').on(table.collectedAt),  };
});

// Structured log entries emitted by plugins via POST /plugin/logs (see
// routes/internal.ts). Plugins batch their console-worthy events and push them
// to the API; a retention worker deletes rows older than LOG_RETENTION_DAYS.
// Powers the per-device Logs section in DeviceDetail and the global Logs page.
export const pluginLogs = pgTable(
  'plugin_logs',
  {
    id: text('id').primaryKey(),
    // Self-reported by the sender (its effectiveUuid); validated against the
    // plugins table at ingest — unknown ids are rejected with a 400.
    pluginId: text('pluginId').notNull(),
    // Device the entry relates to, when known (null for plugin-level events).
    deviceId: text('deviceId'),
    // debug | info | warn | error
    level: text('level').notNull().default('info'),
    message: text('message').notNull(),
    // JSON object with structured details ({endpoint, httpStatus, oid, ...}).
    context: text('context'),
    // ISO-8601 timestamp from the plugin's clock (stored as received).
    emittedAt: text('emittedAt').notNull(),
  },
  (table) => {
    return {
      idxPluginLogsDeviceEmittedAt: index('idx_plugin_logs_device_emitted_at')
        .on(table.deviceId, table.emittedAt),
      idxPluginLogsPluginEmittedAt: index('idx_plugin_logs_plugin_emitted_at')
        .on(table.pluginId, table.emittedAt),
      // Plain emittedAt index for the retention sweep (DELETE WHERE emittedAt < cutoff).
      idxPluginLogsEmittedAt: index('idx_plugin_logs_emitted_at').on(table.emittedAt),
    };
  }
);

// Firewall event-log rows pushed by plugins via POST /plugin/firewall-events
// (see routes/internal.ts) — append-only traffic events (blocked/allowed/NAT)
// from the appliance's firewall log. Powers the cross-device "Firewall Events"
// page. Unlike inventory tables this is a LOG: rows are never upserted or
// deleted-on-absent; growth is bounded by the retention worker after
// FIREWALL_EVENT_RETENTION_DAYS (see workers/firewallEventRetention.ts).
// `ts` is the appliance-local timestamp verbatim ("YYYY-MM-DDTHH:MM:SS", no TZ)
// — lexicographic ordering matches chronological order, so the cutoff DELETE
// works like telemetry's. Dedupe key = vendorEventId (the appliance's per-row
// __digest__), unique per device+plugin; ingest uses on-conflict-ignore.
export const firewallEvents = pgTable(
  'firewall_events',
  {
    id: text('id').primaryKey(),
    // Self-reported by the sender (its effectiveUuid); validated against the
    // plugins table at ingest — unknown ids are rejected with a 400.
    pluginId: text('pluginId').notNull(),
    deviceId: text('deviceId').notNull(),
    // Appliance-local event timestamp, verbatim from the appliance (no TZ).
    ts: text('ts').notNull(),
    // Epoch ms of `ts` parsed as UTC at ingest — the queryable time axis. The
    // raw string is appliance-LOCAL (no offset), so lexicographic comparison
    // against a UTC cutoff would skew by the device's offset; tsMs gives range
    // queries + retention one sane numeric column. NULL when unparseable.
    tsMs: bigint('tsMs', { mode: 'number' }),
    // pass | block | rdr | nat | binat (vendor-specific; 'unknown' fallback).
    action: text('action').notNull().default('unknown'),
    reason: text('reason'),
    interfaceName: text('interfaceName').notNull().default(''),
    srcIp: text('srcIp').notNull().default(''),
    dstIp: text('dstIp').notNull().default(''),
    proto: text('proto'),
    srcPort: integer('srcPort'),
    dstPort: integer('dstPort'),
    // Rule uuid on the appliance (null when the event matched no rule).
    ruleId: text('ruleId'),
    // The rule's description text as reported by the appliance.
    ruleName: text('ruleName'),
    // The appliance's per-row unique id (__digest__) — dedupe key at ingest.
    vendorEventId: text('vendorEventId').notNull(),
  },
  (table) => {
    return {
      uqFirewallEventsVendor: uniqueIndex('uq_firewall_events_vendor').on(
        table.deviceId,
        table.pluginId,
        table.vendorEventId,
      ),
      idxFirewallEventsDeviceTsMs: index('idx_firewall_events_device_ts_ms').on(table.deviceId, table.tsMs),
      // Epoch-ms index for the retention sweep (DELETE WHERE tsMs < cutoff).
      idxFirewallEventsTsMs: index('idx_firewall_events_ts_ms').on(table.tsMs),
    };
  }
);

// Syslog security events pushed by the syslog-collector plugin via POST
// /plugin/security-events (see routes/internal.ts) — append-only log of device
// log lines. `level` is the RFC5424 severity normalized to UNM levels so the
// automation log trigger's level filter works uniformly across all sources;
// `severity`/`facility` keep the raw names for display. deviceId comes from a
// per-row id, else the sender's top-level device scope (plugins that know
// their own device), else ingest-time hostname resolution (NULL when
// unresolvable). vendorEventId = plugin-computed stable hash of host+ts+message
// → idempotent re-pushes.
export const securityEvents = pgTable(
  'security_events',
  {
    id: text('id').primaryKey(),
    // Self-reported by the sender (its effectiveUuid); validated against the
    // plugins table at ingest — unknown ids are rejected with a 400.
    pluginId: text('pluginId').notNull(),
    // Resolved from the syslog hostname at ingest; NULL when unresolvable.
    deviceId: text('deviceId'),
    // Epoch ms of the syslog timestamp (RFC5424 or BSD) — the queryable axis.
    tsMs: bigint('tsMs', { mode: 'number' }).notNull(),
    // debug | info | warn | error — normalized from the syslog severity.
    level: text('level').notNull().default('info'),
    // Raw RFC5424 severity name (emergency..debug) for display; NULL on BSD.
    severity: text('severity'),
    facility: text('facility'),
    hostname: text('hostname'),
    appname: text('appname'),
    // Network-layer origin of the syslog packet (socket remote address, set by
    // the collector) — distinct from srcIp/dstIp, which are IPs PARSED FROM THE
    // MESSAGE CONTENT (e.g. a firewall log's own src/dst fields). NULL for
    // senders that don't report it (legacy plugins, file-tail sources).
    senderIp: text('senderIp'),
    srcIp: text('srcIp'),
    dstIp: text('dstIp'),
    // Full parsed message text — what the log trigger's regex matches.
    message: text('message').notNull(),
    vendorEventId: text('vendorEventId').notNull(),
  },
  (table) => {
    return {
      // Partitioned tables require the partition key in every unique index —
      // tsMs rides along; dedupe semantics are unchanged (vendorEventId is a
      // host+ts+message hash, so re-sent batches still collide).
      uqSecurityEventsVendor: uniqueIndex('uq_security_events_vendor').on(table.pluginId, table.vendorEventId, table.tsMs),
      idxSecurityEventsDeviceTsMs: index('idx_security_events_device_ts_ms').on(table.deviceId, table.tsMs),
      // Epoch-ms index for the retention sweep (DELETE WHERE tsMs < cutoff).
      idxSecurityEventsTsMs: index('idx_security_events_ts_ms').on(table.tsMs),
    };
  }
);

// One device-originated diagnostic run (ping / port-check / traceroute /
// dns-check / route-lookup / capture) — a test executed BY the managed device
// toward its own network, not a config push. Written by the diagnostics
// broker (Plan 2 Task 3): a row is inserted when a run is accepted, then
// updated with the device's result when it reports back. Retention is bounded
// by DIAGNOSTIC_RETENTION_DAYS. Plain indexed text columns, NO foreign keys
// (house style): device/plugin deletions must never cascade away the audit
// trail of a run that already happened.
export const diagnosticRuns = pgTable(
  'diagnostic_runs',
  {
    id: text('id').primaryKey(),
    // Device the test runs ON (the appliance executing it) — plain text, no FK.
    deviceId: text('deviceId').notNull(),
    // Plugin assignment that executes the test on the device — plain text, no FK.
    pluginId: text('pluginId').notNull(),
    // One of the PluginDiagnosticsDescriptor types: ping | port-check |
    // traceroute | dns-check | route-lookup | capture.
    testType: text('testType').notNull(),
    // The validated request params (shape per testType — see
    // packages/plugin-sdk/src/diagnostics.ts). Written once at accept time.
    params: jsonb('params').notNull(),
    // ok | error | timeout | rejected — 'rejected' = validation refused it
    // (bad target, over-limit params), so no device round-trip happened.
    status: text('status').notNull(),
    // Parsed result payload (shape per testType); NULL until the run finishes.
    result: jsonb('result'),
    // Error message for status 'error'/'timeout'; NULL otherwise.
    error: text('error'),
    // File-repository file id of the capture artifact (capture runs only);
    // NULL for every other test type.
    artifactFileId: text('artifactFileId'),
    // Who asked for the run (user id, or an automation/plan reference).
    executedBy: text('executedBy'),
    // ISO-8601 — when the run was accepted (row insert time).
    startedAt: text('startedAt').notNull(),
    // ISO-8601 — when the device's result arrived; NULL while running.
    finishedAt: text('finishedAt'),
    // finishedAt - startedAt in ms; NULL while running or when unknown.
    durationMs: integer('durationMs'),
  },
  (table) => {
    return {
      // Per-device timeline (DeviceDetail diagnostics history).
      idxDiagnosticRunsDeviceStarted: index('idx_diagnostic_runs_device_started')
        .on(table.deviceId, table.startedAt),
      // Per-type timeline (fleet-wide "how do tracers look" views + stats).
      idxDiagnosticRunsTypeStarted: index('idx_diagnostic_runs_type_started')
        .on(table.testType, table.startedAt),
    };
  }
);

// Threat-intel feed sources + fetched indicators (workers/threatIntel.ts).
// `ioc` is INET so one column holds both host addresses and CIDR networks;
// each fetch cycle is an authoritative snapshot per source (rows not
// re-upserted are pruned by lastSeenAt). Findings from matching land in
// flow_security_findings with kind 'ioc-hit'.
export const threatIntelSources = pgTable(
  'threat_intel_sources',
  {
    id: text('id').primaryKey(),
    name: text('name').notNull().unique(),
    url: text('url').notNull(),
    // 'ip-list' (one IP/CIDR per line) | 'stix' (STIX 2.x bundle) |
    // 'domain-list' (Pi-hole-style one-domain-per-line; indicators land in
    // threat_domain_iocs, not the INET-typed threat_iocs).
    format: text('format').notNull().default('ip-list'),
    enabled: boolean('enabled').notNull().default(true),
    /** Notification severity for findings raised by this feed (info/warning/critical). */
    severity: text('severity').notNull().default('warning'),
    iocCount: integer('iocCount').notNull().default(0),
    lastSuccessAt: text('lastSuccessAt'),
    lastError: text('lastError'),
    // Central file-repo row holding the RAW feed snapshot of the last successful
    // fetch (category 'threat-intel') — audit/download convenience; the parsed
    // indicator tables remain authoritative for matching. NULL until the first
    // successful fetch (or when no file-repo backend is available).
    repoFileId: text('repoFileId'),
    // Pasted list body for MANUAL sources (no URL): the pasted text IS the feed
    // and is re-parsed on every fetch beat — same snapshot semantics as a URL
    // download, no egress involved. NULL for URL feeds; url stores '' then.
    content: text('content'),
    // "Name: value" HTTP header sent with the feed download (e.g.
    // "Authorization: Bearer <token>" or "X-Api-Key: <key>"). NULL = none. Only used by
    // URL sources — passed through the web-fetch broker to the plugin's origin request.
    authHeader: text('authHeader'),
    // Consecutive fetch failures — reset to 0 on success, +1 per failure. Drives
    // the feed health pill and the auto-pause threshold (threatIntelAutoPauseAfterFailures).
    failCount: integer('failCount').notNull().default(0),
    createdAt: text('createdAt').notNull(),
  },
  (table) => {
    return { uqThreatIntelSourcesName: uniqueIndex('uq_threat_intel_sources_name').on(table.name) };
  }
);

export const threatIocs = pgTable(
  'threat_iocs',
  {
    id: text('id').primaryKey(),
    sourceId: text('sourceId')
      .notNull()
      .references(() => threatIntelSources.id, { onDelete: 'cascade' }),
    ioc: inet('ioc').notNull(),
    firstSeenAt: text('firstSeenAt').notNull(),
    lastSeenAt: text('lastSeenAt').notNull(),
  },
  (table) => {
    return {
      uqThreatIocsSourceIoc: uniqueIndex('uq_threat_iocs_source_ioc').on(table.sourceId, table.ioc),
      idxThreatIocsSource: index('idx_threat_iocs_source').on(table.sourceId),
    };
  }
);

// Domain indicators for 'domain-list' feed sources (Pi-hole-style blocklists).
// threat_iocs.ioc is INET and cannot hold names, so domains live here with the
// SAME snapshot semantics: each fetch upserts all parsed domains then prunes
// rows not re-upserted by lastSeenAt. `domain` is normalized at parse time —
// lowercase, trailing dot stripped, leading "*." wildcard removed (a listed
// domain matches itself AND every subdomain).
export const threatDomainIocs = pgTable(
  'threat_domain_iocs',
  {
    id: text('id').primaryKey(),
    sourceId: text('sourceId')
      .notNull()
      .references(() => threatIntelSources.id, { onDelete: 'cascade' }),
    domain: text('domain').notNull(),
    firstSeenAt: text('firstSeenAt').notNull(),
    lastSeenAt: text('lastSeenAt').notNull(),
  },
  (table) => {
    return {
      uqThreatDomainIocsSourceDomain: uniqueIndex('uq_threat_domain_iocs_source_domain').on(table.sourceId, table.domain),
      idxThreatDomainIocsSource: index('idx_threat_domain_iocs_source').on(table.sourceId),
    };
  }
);

// DNS query events pushed by plugins via POST /plugin/dns-queries (see
// routes/internal.ts) — append-only per-query log from the appliance's resolver
// (OPNsense unbound qstats: client, domain, action pass/block/drop, rcode, which
// blocklist matched). `client` is verbatim as reported — an IP, or a hostname
// when the appliance reverse-resolved it; consumers resolve hostnames against
// the hosts table. Dedupe key = vendorEventId (the appliance's per-query uuid),
// unique per device+plugin; growth bounded by the dnsQueryRetentionDays sweep
// (workers/dnsQueryRetention.ts).
export const dnsQueryEvents = pgTable(
  'dns_query_events',
  {
    id: text('id').primaryKey(),
    // Self-reported by the sender (its effectiveUuid); validated against the
    // plugins table at ingest — unknown ids are rejected with a 400.
    pluginId: text('pluginId').notNull(),
    deviceId: text('deviceId').notNull(),
    // Epoch ms of the appliance's per-query timestamp (unix seconds × 1000).
    tsMs: bigint('tsMs', { mode: 'number' }).notNull(),
    client: text('client').notNull(),
    // Lowercase, trailing dot stripped — the matchable form.
    domain: text('domain').notNull(),
    qtype: text('qtype'),
    // pass | block | drop (normalized from the appliance's Pass/Block/Drop).
    action: text('action').notNull().default('pass'),
    // recursion | local | local-data | cache — where the answer came from.
    source: text('source'),
    // NOERROR | NXDOMAIN | SERVFAIL | … (normalized names for display/filtering).
    rcode: text('rcode'),
    // The appliance's own DNSBL list that blocked this query (null when none).
    blocklist: text('blocklist'),
    // unchecked | bogus | indeterminate | insecure | secure.
    dnssecStatus: text('dnssecStatus'),
    resolveTimeMs: integer('resolveTimeMs'),
    ttl: integer('ttl'),
    // The appliance's per-query uuid — dedupe key at ingest.
    vendorEventId: text('vendorEventId').notNull(),
  },
  (table) => {
    return {
      uqDnsQueryEventsVendor: uniqueIndex('uq_dns_query_events_vendor').on(
        table.deviceId,
        table.pluginId,
        table.vendorEventId,
      ),
      idxDnsQueryEventsTsMs: index('idx_dns_query_events_ts_ms').on(table.tsMs),
      idxDnsQueryEventsDeviceTsMs: index('idx_dns_query_events_device_ts_ms').on(table.deviceId, table.tsMs),
    };
  }
);

// Per-host firewall state-table snapshots pushed by plugins via POST
// /plugin/host-states (see routes/internal.ts) — one row per (device, host IP)
// per state-table walk. Powers the "States" columns on the Hosts + Networks
// pages: open states now = latest snapshot; created/destroyed over a window =
// SUM of the per-walk deltas inside that window. Append-only like
// firewall_events — growth is bounded by the retention worker after
// hostStateRetentionDays (see workers/hostStateRetention.ts). The churn deltas
// are NULL on a device's FIRST walk (no previous snapshot to diff against) and
// after plugin restarts — consumers must skip nulls, never treat them as 0.
export const hostStates = pgTable(
  'host_states',
  {
    id: text('id').primaryKey(),
    // Self-reported by the sender (its effectiveUuid); validated against the
    // plugins table at ingest — unknown ids are rejected with a 400.
    pluginId: text('pluginId').notNull(),
    deviceId: text('deviceId').notNull(),
    // One endpoint address of the state (src_addr or dst_addr on OPNsense,
    // src-address/dst-address on RouterOS). A single state contributes to TWO
    // rows — one per endpoint — so "open states" is a per-endpoint view.
    hostIp: text('hostIp').notNull(),
    // Epoch ms of the walk, stamped by the API at ingest (the plugin clock is
    // not trusted). The queryable time axis for window sums + retention.
    walkedAtMs: bigint('walkedAtMs', { mode: 'number' }).notNull(),
    // Open states touching this endpoint in THIS snapshot.
    openStates: integer('openStates').notNull().default(0),
    // States created since the previous walk (NULL = no baseline).
    createdSinceLastWalk: integer('createdSinceLastWalk'),
    // States destroyed since the previous walk (NULL = no baseline).
    destroyedSinceLastWalk: integer('destroyedSinceLastWalk'),
  },
  (table) => {
    return {
      idxHostStatesDeviceIpWalkedAt: index('idx_host_states_device_ip_walked_at').on(
        table.deviceId,
        table.hostIp,
        table.walkedAtMs,
      ),
      // Epoch-ms index for the retention sweep (DELETE WHERE walkedAtMs < cutoff).
      idxHostStatesWalkedAt: index('idx_host_states_walked_at').on(table.walkedAtMs),
    };
  }
);

// Live firewall session rows replicated from every firewall-capable device
// (see POST /plugin/firewall-sessions in routes/internal.ts). Unlike
// host_states (append-only per-walk snapshots) this table holds each device's
// CURRENT state-table snapshot: the API replaces the device's whole row set on
// every push, so growth is bounded by sum(per-plugin replication caps) and no
// retention worker is needed. `collectedAtMs` is stamped by the API at ingest
// (the plugin clock is not trusted) — it tells the UI how fresh each row is.
// Row fields are the union of what OPNsense's query_states and RouterOS's
// /ip/firewall/connection expose; a field a platform doesn't report stays NULL
// (e.g. timeoutSec is OPNsense-only, queue is pf-only).
export const firewallSessions = pgTable(
  'firewall_sessions',
  {
    id: text('id').primaryKey(),
    // Self-reported by the sender (its effectiveUuid); validated against the
    // plugins table at ingest — unknown ids are rejected with a 400.
    pluginId: text('pluginId').notNull(),
    deviceId: text('deviceId').notNull(),
    // Epoch ms of the walk that produced this snapshot, stamped at ingest.
    collectedAtMs: bigint('collectedAtMs', { mode: 'number' }).notNull(),
    srcIp: text('srcIp').notNull().default(''),
    dstIp: text('dstIp').notNull().default(''),
    srcPort: integer('srcPort'),
    dstPort: integer('dstPort'),
    proto: text('proto'),
    // Connection state as reported by the platform ("ESTABLISHED", "established", …).
    state: text('state').notNull().default(''),
    // Remaining connection timeout in seconds (OPNsense pf; NULL elsewhere).
    timeoutSec: integer('timeoutSec'),
    iface: text('iface'),
    queue: text('queue'),
  },
  (table) => {
    return {
      idxFirewallSessionsDeviceCollectedAt: index('idx_firewall_sessions_device_collected_at').on(
        table.deviceId,
        table.collectedAtMs,
      ),
    };
  }
);

// Self-metrics samples of the plugin processes themselves (see workers/pluginMetrics.ts).
// The API polls each registered plugin's GET /metrics endpoint (auto-mounted by
// @unm/plugin-sdk) and stores one row per sample. Powers the per-plugin health
// view in the webapp (CPU/memory/event-loop lag/poll duration/error rate).
export const pluginMetrics = pgTable(
  'plugin_metrics',
  {
    id: text('id').primaryKey(),
    pluginId: text('pluginId').notNull(),
    // Seconds since the plugin process started.
    uptimeSeconds: integer('uptimeSeconds'),
    heapUsedBytes: bigint('heapUsedBytes', { mode: 'number' }),
    heapTotalBytes: bigint('heapTotalBytes', { mode: 'number' }),
    rssBytes: bigint('rssBytes', { mode: 'number' }),
    // % of one core over the plugin's own sample window (can exceed 100).
    cpuPercent: doublePrecision('cpuPercent'),
    // Moving-average event-loop lag in ms.
    eventLoopLagMs: doublePrecision('eventLoopLagMs'),
    // Work requests (/monitoring, /config, /plan) being handled at sample time.
    inFlight: integer('inFlight'),
    lastPollMs: doublePrecision('lastPollMs'),
    // Failure rate of the plugin's last N work requests (0-100).
    errorRatePercent: doublePrecision('errorRatePercent'),
    // Metric keys in the plugin's last /monitoring payload.
    emittedMetricsCount: integer('emittedMetricsCount'),
    // Pending entries in the plugin logger queue (null = no logger registered).
    logQueueDepth: integer('logQueueDepth'),
    // ISO-8601 sample time, stamped by the API at ingest (server clock).
    sampledAt: text('sampledAt').notNull(),
  },
  (table) => {
    return {
      idxPluginMetricsPluginSampledAt: index('idx_plugin_metrics_plugin_sampled_at')
        .on(table.pluginId, table.sampledAt),
      // Plain sampledAt index for the retention sweep.
      idxPluginMetricsSampledAt: index('idx_plugin_metrics_sampled_at').on(table.sampledAt),
    };
  }
);

// Normalized inventory tables — populated by the telemetry worker from the
// plugin's /monitoring metrics (see workers/telemetry.ts ingestInventory).
// They power the cross-device Networks and Hosts pages in the webapp. Rows are
// upserted per poll; a periodic sweep drops rows not refreshed within 24h so
// offline devices don't accumulate stale data.

// One row per configured network (interface IP address) as reported by a
// plugin's `networks` metric: { name, ip, prefix, version ('v4'|'v6'), vlanId?,
// mac?, status? }. Interfaces without an IP are stored with ip = '' so their
// MAC/name stay available for topology detection.
// One row per (device, plugin) that can read a wall clock — the Time page's
// fast path. Populated by the telemetry worker from each poll's `system.deviceTime`
// metric; ONLY clock-capable plugins ever write here, so "newest row per device"
// is always valid clock data and never masked by an ICMP/SNMP poll (those emit no
// such key). Drift is computed at read time against the reading's own timestamp.
export const deviceTimes = pgTable(
  'device_times',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Device's local wall clock as reported (ISO-8601, may carry an offset).
    localIso: text('localIso'),
    // IANA timezone identifier when known.
    timezone: text('timezone'),
    // Fixed UTC offset in minutes baked into the reading (when no IANA zone).
    utcOffsetMinutes: integer('utcOffsetMinutes'),
    // Absolute instant pre-computed by the plugin, epoch ms (null = derive at read).
    epochMs: bigint('epochMs', { mode: 'number' }),
    collectedAt: text('collectedAt').notNull(),
    // NTP-served time (generic-ntp plugin's `system.ntpServed` metric) — the
    // instant the device SERVES over its NTP service, distinct from its own
    // system clock. NULL for every non-NTP assignment.
    ntpTimeUtc: text('ntpTimeUtc'),
    ntpEpochMs: bigint('ntpEpochMs', { mode: 'number' }),
    ntpStratum: integer('ntpStratum'),
    ntpReferenceId: text('ntpReferenceId'),
  },
  (table) => {
    return {
      // Name matches Postgres' auto-generated <table>_pkey (see networks above).
      pkDeviceTimes: primaryKey({
        name: 'device_times_pkey',
        columns: [table.deviceId, table.pluginId],
      }),
      idxDeviceTimesDevice: index('idx_device_times_device').on(table.deviceId),
    };
  }
);

// One row per configured PUBLIC NTP reference (the fleet's time-base check —
// Time page "Time base" card). Populated by the ntpReferences worker, which
// polls each server in the `ntpReferenceServers` setting with the SDK's
// queryNtp() and upserts here. driftMs = served instant − UNM clock at read
// time (same semantics as generic-ntp's ntp.driftMs): a large |drift| means
// UNM's own clock — and therefore every device synced to it — is off relative
// to the international consensus. Consensus itself (median of healthy rows)
// is computed at read time, never stored.
export const ntpReferenceReadings = pgTable(
  'ntp_reference_readings',
  {
    // Hostname or IP literal of the reference (port kept separately so a
    // host:port change doesn't orphan the row).
    server: text('server').primaryKey(),
    port: integer('port'),
    // ok | unreachable (no reply / DNS failure) | unsynced (stratum 0/15 or leap alarm)
    status: text('status').notNull().default('ok'),
    error: text('error').notNull().default(''),
    rttMs: integer('rttMs'),
    // Served instant − Date.now() at read time, ms (negative = UNM clock ahead).
    driftMs: bigint('driftMs', { mode: 'number' }),
    stratum: integer('stratum'),
    precision: integer('precision'),
    rootDelaySeconds: doublePrecision('rootDelaySeconds'),
    rootDispersionSeconds: doublePrecision('rootDispersionSeconds'),
    referenceId: text('referenceId').notNull().default(''),
    timeUtc: text('timeUtc').notNull().default(''),
    collectedAt: text('collectedAt').notNull(),
  }
);

export const networks = pgTable(
  'networks',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Interface name on the device (e.g. "lan", "vlan100").
    name: text('name').notNull(),
    // IP address; '' = interface without an IP (kept for topology detection).
    ip: text('ip').notNull().default(''),
    prefix: integer('prefix'),
    version: text('version'),
    vlanId: integer('vlanId'),
    mac: text('mac'),
    status: text('status'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      // Real composite PK — initDb() creates the table with this PRIMARY KEY,
      // so it MUST be declared here too or drizzle-kit push tries to delete it
      // and crashes on the diff. The name must match what Postgres auto-generates
      // (<table>_pkey) because drizzle-kit matches composite PKs by constraint
      // name; any other name makes push plan a drop+recreate of every PK.
      pkNetworks: primaryKey({
        name: 'networks_pkey',
        columns: [table.deviceId, table.pluginId, table.name, table.ip],
      }),
      uqNetworks: uniqueIndex('uq_networks')
        .on(table.deviceId, table.pluginId, table.name, table.ip),
      idxNetworksDevice: index('idx_networks_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxNetworksCollectedAt: index('idx_networks_collected_at').on(table.collectedAt),
    };
  }
);

// One row per discovered host (neighbor/lease/client) as reported by a
// plugin's `arp` / `ndp` / `dhcpLeases` / `wlanClients` metrics. A host seen
// via several sources gets one row per source (the DHCP row carries
// hostname/expiry, ARP rows carry manufacturer). `lastSeenAt` drives the 24h
// stale sweep.
export const hosts = pgTable(
  'hosts',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    mac: text('mac').notNull(),
    ip: text('ip').notNull(),
    // arp | ndp | dhcp | wlan | mac — which table/lease source reported this
    // host ('mac' = switch MAC table, IP-less rows).
    source: text('source').notNull(),
    hostname: text('hostname'),
    manufacturer: text('manufacturer'),
    intf: text('intf'),
    expiry: text('expiry'),
    lastSeenAt: text('lastSeenAt').notNull(),
  },
  (table) => {
    return {
      // Name matches Postgres' auto-generated <table>_pkey (see networks above).
      pkHosts: primaryKey({
        name: 'hosts_pkey',
        columns: [table.deviceId, table.pluginId, table.mac, table.ip, table.source],
      }),
      uqHosts: uniqueIndex('uq_hosts')
        .on(table.deviceId, table.pluginId, table.mac, table.ip, table.source),
      idxHostsDevice: index('idx_hosts_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE lastSeenAt < cutoff).
      idxHostsLastSeenAt: index('idx_hosts_last_seen_at').on(table.lastSeenAt),
      // For the future topology view: "which devices see this MAC / IP".
      idxHostsMac: index('idx_hosts_mac').on(table.mac),
      idxHostsIp: index('idx_hosts_ip').on(table.ip),
    };
  }
);

// One row per configured tunnel (WireGuard/OpenVPN/IPsec/PPPoE/GRE) as reported
// by a plugin's `tunnels` metric. Powers the cross-device Tunnels page, same
// upsert-per-poll + 24h-sweep lifecycle as networks/hosts. A device without any
// tunnels simply contributes no rows (switches/APs never emit this key).
export const tunnels = pgTable(
  'tunnels',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Tunnel/interface name on the device (e.g. "wg0", "IPSEC-1", "gre1").
    name: text('name').notNull(),
    // wireguard | openvpn | ipsec | pppoe | gre — normalized to lowercase at ingest.
    type: text('type').notNull(),
    // Remote endpoint (peer IP/FQDN, remote gateway, GRE destination). '' = unknown.
    peerAddress: text('peerAddress').notNull().default(''),
    // Local side of the tunnel (WG server IP, local gateway, PPPoE WAN IP). '' = unknown.
    localAddress: text('localAddress').notNull().default(''),
    // Tunnel subnet / assigned network (e.g. "10.99.0.0/24"). null = n/a.
    subnet: text('subnet'),
    // up | down | enabled | disabled — plugins report what they can observe.
    status: text('status').notNull().default('unknown'),
    // Live session uptime in seconds (null when not a live-session metric).
    uptimeSeconds: doublePrecision('uptimeSeconds'),
    // Seconds since the last handshake (WireGuard peers; null = no live data).
    lastHandshakeSeconds: doublePrecision('lastHandshakeSeconds'),
    // Kernel interface carrying the tunnel traffic (display + rate context).
    interfaceName: text('interfaceName'),
    // Per-tunnel traffic rates (bytes/s), computed plugin-side as counter deltas.
    rxRate: doublePrecision('rxRate'),
    txRate: doublePrecision('txRate'),
    // Type-specific extras (JSON object): ikeType, cryptAlg, mode, allowedIPs, ...
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      // Name matches Postgres' auto-generated <table>_pkey (see networks above).
      pkTunnels: primaryKey({
        name: 'tunnels_pkey',
        columns: [table.deviceId, table.pluginId, table.name, table.type],
      }),
      idxTunnelsDevice: index('idx_tunnels_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxTunnelsCollectedAt: index('idx_tunnels_collected_at').on(table.collectedAt),
    };
  }
);

// One row per route entry on one device, as reported by a plugin's `routes`
// metric. Powers the cross-device Routes page, same upsert-per-poll + 24h-sweep
// lifecycle as networks/hosts/tunnels. A device without routing data (e.g. an AP)
// simply contributes no rows. `protocol` is part of the PK so static and
// dynamically-learned routes to the same destination coexist.
export const routes = pgTable(
  'routes',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Destination network as CIDR (e.g. "198.51.100.0/16", "default" → "0.0.0.0/0").
    destination: text('destination').notNull(),
    // Next-hop gateway address or name ('' = directly connected / unknown).
    gateway: text('gateway').notNull().default(''),
    // static | connected | ospf | bgp | rip | other — normalized at ingest.
    protocol: text('protocol').notNull().default('static'),
    // Administrative distance (null when the source doesn't expose it).
    distance: doublePrecision('distance'),
    // Route metric / cost (null when n/a).
    metric: doublePrecision('metric'),
    mtu: integer('mtu'),
    // active | inactive | unknown — plugins report what they can observe.
    status: text('status').notNull().default('unknown'),
    // Protocol-specific extras (JSON object): uuid, description,
    // gatewayStatus/gatewayLatencyMs (OPNsense), rtgTag/peer/rawType (LCOS) …
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      // Name matches Postgres' auto-generated <table>_pkey (see networks above).
      pkRoutes: primaryKey({
        name: 'routes_pkey',
        columns: [table.deviceId, table.pluginId, table.destination, table.protocol],
      }),
      idxRoutesDevice: index('idx_routes_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxRoutesCollectedAt: index('idx_routes_collected_at').on(table.collectedAt),
    };
  }
);

// One row per static DNS host entry (hostname → address) on one device, as
// reported by a plugin's `dnsEntries` metric. Powers the cross-device DNS page
// with the same upsert-per-poll + delete-on-absent + 24h-sweep lifecycle as
// tunnels/routes. Vendors normalize to {name, ip} at collection time (OPNsense
// dnsmasq/unbound host records; OpenWrt uci dhcp @host/@map; RouterOS
// /ip/dns/static; LCOS Setup/DNS/DNS-List). `name` is lowercased at ingest so
// the page groups case-insensitively; one row per (device, name, ip) — a name
// with several addresses yields multiple rows.
export const deviceDnsEntries = pgTable(
  'device_dns_entries',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Hostname as configured on the device, lowercased at ingest (grouping key).
    name: text('name').notNull(),
    // IPv4 or IPv6 address the hostname resolves to. Record type (A/AAAA) is
    // derived from the address shape — no separate column needed.
    ip: text('ip').notNull(),
    // Optional domain suffix as configured on the device. Only vendors that
    // split a record into bare-hostname + domain emit it (OPNsense unbound
    // host overrides); for them `name` is the bare hostname and the full name
    // is `name`.`domain`. NULL = vendor has no separate domain field (the name
    // already IS the full name — LCOS, RouterOS, OpenWrt).
    domain: text('domain'),
    // Optional free-text note as configured on the device (e.g. RouterOS
    // /ip/dns/static `comment`). NULL = vendor has no native field for it.
    description: text('description'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkDnsEntries: primaryKey({
        name: 'device_dns_entries_pkey',
        columns: [table.deviceId, table.pluginId, table.name, table.ip],
      }),
      idxDnsEntriesDevice: index('idx_device_dns_entries_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxDeviceDnsEntriesCollectedAt: index('idx_device_dns_entries_collected_at').on(table.collectedAt),
    };
  }
);

// One row per configured DHCP server network/pool on one device, as reported by a
// plugin's `dhcpNetworks` metric. Powers the cross-device DHCP page with the same
// upsert-per-poll + delete-on-absent + 24h-sweep lifecycle as tunnels/routes/dns.
// Vendors normalize to {name, rangeStart, rangeEnd, …} at collection time (RouterOS
// /ip/pool + /ip/dhcp-server/network; OPNsense Kea subnets or dnsmasq ranges; OpenWrt
// uci dhcp .option=range). One row per (device, plugin, name, rangeStart) — a named
// scope with several ranges yields multiple rows.
export const deviceDhcpNetworks = pgTable(
  'device_dhcp_networks',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Network/scope name as configured, or the serving interface when the vendor has no name.
    name: text('name').notNull(),
    // Serving interface (e.g. `bridge1`, `lan`). NULL = vendor doesn't expose it.
    iface: text('iface'),
    // First address of the lease range. Part of the PK — a scope with several ranges yields rows.
    rangeStart: text('rangeStart').notNull(),
    // Last address of the lease range.
    rangeEnd: text('rangeEnd').notNull(),
    // Subnet CIDR covering the range (derived by the plugin when known). NULL = unknown.
    cidr: text('cidr'),
    // Lease time in seconds as configured on the device. NULL = vendor default / not exposed.
    leaseTimeSeconds: integer('leaseTimeSeconds'),
    // Gateway address handed out to clients. NULL = not exposed.
    gateway: text('gateway'),
    // DNS servers handed out to clients (comma-joined). NULL = not exposed.
    dnsServers: text('dnsServers'),
    // Vendor-side row identity used for deletion (dnsmasq range uuid, Kea subnet id…). NULL = no stable handle.
    refId: text('refId'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkDhcpNetworks: primaryKey({
        name: 'device_dhcp_networks_pkey',
        columns: [table.deviceId, table.pluginId, table.name, table.rangeStart],
      }),
      idxDhcpNetworksDevice: index('idx_device_dhcp_networks_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxDeviceDhcpNetworksCollectedAt: index('idx_device_dhcp_networks_collected_at').on(table.collectedAt),
    };
  }
);

// One row per static DHCP reservation (MAC → fixed IP) on one device, as reported by a
// plugin's `dhcpReservations` metric. Same lifecycle as the other inventory tables.
// Vendors normalize to {mac, ip?, hostname?} at collection time (RouterOS
// /ip/dhcp-server/lease static; OPNsense Kea reservations or dnsmasq staticmaps; OpenWrt
// uci dhcp @host/@map). `refId` is the vendor-side row identity used for deletion
// (OPNsense uuid, …); NULL = delete by MAC. One row per (device, plugin, mac) — a MAC
// with several fixed IPs on one device collapses to the last-seen IP (rare; vendors
// key reservations by MAC).
export const deviceDhcpReservations = pgTable(
  'device_dhcp_reservations',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Client MAC address, lowercase colon form. Part of the PK.
    mac: text('mac').notNull(),
    // Fixed IP the client always receives. NULL = name-only mapping (no fixed IP).
    ip: text('ip'),
    // Hostname bound to the reservation (when the vendor has one).
    hostname: text('hostname'),
    // Serving interface the mapping is scoped to (OPNsense staticmaps are per-interface). NULL = not exposed.
    iface: text('iface'),
    // Vendor-specific row identifier used for deletion (OPNsense uuid, …). NULL = delete by MAC.
    refId: text('refId'),
    // Vendor lease status when exposed (e.g. RouterOS 'bound'/'free') — some vendors keep
    // static bindings and active dynamic leases in one table; the page badges live rows.
    status: text('status'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkDhcpReservations: primaryKey({
        name: 'device_dhcp_reservations_pkey',
        columns: [table.deviceId, table.pluginId, table.mac],
      }),
      idxDhcpReservationsDevice: index('idx_device_dhcp_reservations_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxDeviceDhcpReservationsCollectedAt: index('idx_device_dhcp_reservations_collected_at').on(table.collectedAt),
    };
  }
);

// One row per firewall rule (filter + NAT kinds) on one device, as reported by a
// plugin's `firewallRules` metric. Powers the cross-device Firewall page with the
// same upsert-per-poll + delete-on-absent + 24h-sweep lifecycle as tunnels/routes.
// Vendors normalize to this unified shape at collection time (OPNsense filter/
// dnat/snat/one-to-one/npt; RouterOS filter + nat chains). `vendorRuleId` is the
// stable identity (OPNsense uuid / RouterOS .id); `position` is display data only,
// so reordering rules on a device never churns rows.
export const firewallRules = pgTable(
  'firewall_rules',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // filter | dnat | snat | one-to-one | npt — normalized to lowercase at ingest.
    ruleType: text('ruleType').notNull(),
    // Stable vendor-side identity (OPNsense uuid, RouterOS .id). Part of the PK.
    vendorRuleId: text('vendorRuleId').notNull(),
    // Order within its rule set on the device (0-based array index at collection).
    position: integer('position').notNull().default(0),
    // IP family the rule applies to — v4 | v6 | both. OPNsense reports it directly
    // (family/ipprotocol); RouterOS derives it from the address text.
    ipVersion: text('ipVersion').notNull().default('v4'),
    // Normalized protocol name ('tcp', 'udp', 'icmp', …; '' = any/unknown).
    protocol: text('protocol').notNull().default(''),
    // Source network/CIDR or alias name as configured. '' = any.
    sourceIp: text('sourceIp').notNull().default(''),
    // Destination network/CIDR or alias name as configured. '' = any.
    destIp: text('destIp').notNull().default(''),
    // Source port(s) — single port or range string (null when n/a).
    sourcePort: text('sourcePort'),
    // Destination port(s) — single port or range string (null when n/a).
    destPort: text('destPort'),
    // allow | deny | other — normalized at ingest (NAT actions map to 'other').
    action: text('action').notNull().default('other'),
    enabled: boolean('enabled').notNull().default(true),
    // Rule description / comment ('' = none).
    description: text('description').notNull().default(''),
    // Where the rule applies (OPNsense interface, RouterOS chain + iface lists).
    scope: text('scope').notNull().default(''),
    // Per-rule policy routing (OPNsense filter rules): gateway or gateway
    // group this rule's traffic is routed through ('' = default/unset).
    gateway: text('gateway').notNull().default(''),
    // Reply-to gateway override ('' = unset); OPNsense filter rules only.
    replyTo: text('replyTo').notNull().default(''),
    // Live per-rule traffic counters (null when the vendor doesn't expose them):
    // packets/bytes matched by this rule since boot; states = active pf states
    // (OPNsense only — RouterOS/LCOS have no stateful counter).
    packets: doublePrecision('packets'),
    bytes: doublePrecision('bytes'),
    states: integer('states'),
    // Vendor-specific extras (JSON object): uuid, family, log, tag, quick, state,
    // resolvedSource/resolvedDest (alias expansion), connection-state, time,
    // address-list, to-addresses/to-ports …
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkFirewallRules: primaryKey({
        name: 'firewall_rules_pkey',
        columns: [table.deviceId, table.pluginId, table.ruleType, table.vendorRuleId],
      }),
      idxFirewallRulesDevice: index('idx_firewall_rules_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxFirewallRulesCollectedAt: index('idx_firewall_rules_collected_at').on(table.collectedAt),
    };
  }
);

// One row per reverse-proxy host on one device, as reported by a plugin's
// `reverseProxyHosts` metric. Powers the cross-device Reverse Proxy page with
// the same upsert-per-poll + delete-on-absent lifecycle as firewall_rules.
// Vendors normalize to this unified shape at collection time (nginx
// ProxyManager is the first producer). `vendorHostId` is the stable identity —
// TEXT end-to-end (the vendor's numeric host id stringified at collection;
// never coerced to a number, spec §1). `certificateName` '' is normal: certs
// are inventory-gated upstream, so a host whose certificate isn't in the
// device's inventory list simply reports ''.
export const reverseProxyHosts = pgTable(
  'reverse_proxy_hosts',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Stable vendor-side identity (String of the vendor's numeric host id).
    // Part of the PK — TEXT end-to-end, never coerced (Global Constraints).
    vendorHostId: text('vendorHostId').notNull(),
    // SNI/server names this host answers for (vendor-normalized string array).
    domains: jsonb('domains').notNull().$type<string[]>(),
    // Upstream scheme ('http' | 'https').
    forwardScheme: text('forwardScheme').notNull().default('http'),
    // Upstream address ('' = unset).
    forwardHost: text('forwardHost').notNull().default(''),
    // Upstream port (0 = unset).
    forwardPort: integer('forwardPort').notNull().default(0),
    enabled: boolean('enabled').notNull().default(true),
    // Resolved certificate name ('' = no certificate, or the certificate is
    // not in the device's inventory — certs are inventory-gated upstream, so
    // '' is normal, never a malformed-row signal).
    certificateName: text('certificateName').notNull().default(''),
    // Vendor-specific extras (JSON object, nullable): nginx_online, etc.
    meta: jsonb('meta'),
    // DB-side collection timestamp: DEFAULT now() on insert, refreshed to
    // now() on every conflict update — the worker clock never lands here.
    collectedAt: timestamp('collectedAt', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => {
    return {
      pkReverseProxyHosts: primaryKey({
        name: 'reverse_proxy_hosts_pkey',
        columns: [table.deviceId, table.pluginId, table.vendorHostId],
      }),
      idxReverseProxyHostsDevice: index('idx_reverse_proxy_hosts_device').on(table.deviceId),
    };
  }
);

// One row per gateway group on one device, as reported by a plugin's
// `gatewayGroups` metric. Same upsert-per-poll + delete-on-absent + 24h-sweep
// lifecycle as firewall_rules. OPNsense pre-joins per-member live health into
// the tier structure at collection time (GroupSettingsController::searchAction);
// `tiers` is the plugin-normalized JSON array-of-arrays (tiers[tierIdx] = member
// objects with {name, tier, status, loss, delay, statusTranslated, label}) —
// the API's read-time verdict join parses it.
export const gatewayGroups = pgTable(
  'gateway_groups',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Group name (OPNsense gateway_group name). Part of the PK.
    name: text('name').notNull(),
    // Failover trigger: down | downloss | downlatency | downlosslatency; '' = unknown (appliance did not report one).
    trigger: text('trigger').notNull().default('down'),
    // Pool mode: '' (default) | roundrobin | roundrobinsticky.
    poolopts: text('poolopts').notNull().default(''),
    // Group description ('' = none).
    descr: text('descr').notNull().default(''),
    // JSON: tiers[tierIdx][] = member objects with live health; '[]' = no members.
    tiers: text('tiers').notNull().default('[]'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkGatewayGroups: primaryKey({
        name: 'gateway_groups_pkey',
        columns: [table.deviceId, table.pluginId, table.name],
      }),
      idxGatewayGroupsDevice: index('idx_gateway_groups_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxGatewayGroupsCollectedAt: index('idx_gateway_groups_collected_at').on(table.collectedAt),
    };
  }
);

// One row per configured gateway on one device, as reported by a plugin's
// `gateways` metric. Same lifecycle as gateway_groups. `extra` is a JSON object
// with the live status joined in at collection time ({status, loss, delay,
// statusTranslated}; '' / null when the status endpoint failed or the gateway
// has no live state). Lets rule.gateway/replyTo references that name a plain
// gateway resolve (and dangling references be called out) at read time.
export const gateways = pgTable(
  'gateways',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Gateway name (OPNsense gateway_item name). Part of the PK.
    name: text('name').notNull(),
    // Interface the gateway is bound to ('' = unknown).
    iface: text('iface').notNull().default(''),
    // Next-hop gateway address.
    gateway: text('gateway').notNull().default(''),
    // v4 | v6 | '' (unknown).
    ipProtocol: text('ipProtocol').notNull().default(''),
    disabled: boolean('disabled').notNull().default(false),
    // JSON object: {status, loss, delay, statusTranslated} ('' / null = no live data).
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkGateways: primaryKey({
        name: 'gateways_pkey',
        columns: [table.deviceId, table.pluginId, table.name],
      }),
      idxGatewaysDevice: index('idx_gateways_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxGatewaysCollectedAt: index('idx_gateways_collected_at').on(table.collectedAt),
    };
  }
);

// One row per service on one device, as reported by a plugin's `services`
// metric. Powers the cross-device Services page with the same upsert-per-poll +
// delete-on-absent + 24h-sweep lifecycle as tunnels/routes. Vendors normalize to
// this unified shape at collection time (OPNsense rc services, TrueNAS middleware
// services, generic Linux systemd/OpenRC/runit/SysVinit). `type` is part of the
// PK so a service managed by two frameworks on one box coexists.
export const deviceServices = pgTable(
  'device_services',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Service name on the device ("sshd", "smb", "unbound", "nginx.service").
    name: text('name').notNull(),
    // systemd | openrc | runit | sysvinit | freebsd-rc | truenas — normalized
    // to lowercase at ingest; unknown labels are kept as-is (free-form).
    type: text('type').notNull().default('unknown'),
    // running | stopped | failed | unknown — plugins report what they can observe.
    status: text('status').notNull().default('unknown'),
    // True when the service is enabled to start on boot (null = not observable).
    enabled: boolean('enabled'),
    // Main process id (null when stopped or not a live-process metric).
    pid: integer('pid'),
    // Human description from the vendor ('' = none).
    description: text('description').notNull().default(''),
    // Vendor-specific extras (JSON object): systemd sub-state, TrueNAS matched
    // process command line, rcctl status detail …
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkDeviceServices: primaryKey({
        name: 'device_services_pkey',
        columns: [table.deviceId, table.pluginId, table.name, table.type],
      }),
      idxDeviceServicesDevice: index('idx_device_services_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxDeviceServicesCollectedAt: index('idx_device_services_collected_at').on(table.collectedAt),
    };
  }
);

// One row per mail domain on one device, as reported by a plugin's `mailDomains`
// metric (mailcow today). Powers the cross-device Mail page with the same
// upsert-per-poll + delete-on-absent + 24h-sweep lifecycle as services. Identity
// is the domain name; quota columns are bytes in double precision (they exceed
// int32 for anything beyond ~2 GB).
export const mailDomains = pgTable(
  'mail_domains',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // FQDN of the domain ("example.com"). Part of PK.
    domain: text('domain').notNull(),
    active: boolean('active').notNull().default(false),
    description: text('description').notNull().default(''),
    // Total quota for all mailboxes in this domain, bytes (null = unlimited/unknown).
    quotaBytes: doublePrecision('quotaBytes'),
    // Per-mailbox quota ceiling within the domain, bytes.
    maxQuotaPerMailboxBytes: doublePrecision('maxQuotaPerMailboxBytes'),
    // Default quota applied to new mailboxes in this domain, bytes.
    defaultQuotaBytes: doublePrecision('defaultQuotaBytes'),
    mailboxCount: integer('mailboxCount'),
    aliasCount: integer('aliasCount'),
    backupMx: boolean('backupMx').notNull().default(false),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkMailDomains: primaryKey({
        name: 'mail_domains_pkey',
        columns: [table.deviceId, table.pluginId, table.domain],
      }),
      idxMailDomainsDevice: index('idx_mail_domains_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxMailDomainsCollectedAt: index('idx_mail_domains_collected_at').on(table.collectedAt),
    };
  }
);

// One row per mailbox on one device, as reported by a plugin's `mailMailboxes`
// metric. Same lifecycle as mailDomains; identity is the full username (email).
export const mailMailboxes = pgTable(
  'mail_mailboxes',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Full address ("user@example.com"). Part of PK.
    username: text('username').notNull(),
    domain: text('domain').notNull().default(''),
    localPart: text('localPart').notNull().default(''),
    name: text('name').notNull().default(''),
    active: boolean('active').notNull().default(false),
    quotaBytes: doublePrecision('quotaBytes'),
    quotaUsedBytes: doublePrecision('quotaUsedBytes'),
    messageCount: integer('messageCount'),
    forcePwUpdate: boolean('forcePwUpdate').notNull().default(false),
    forceTfa: boolean('forceTfa').notNull().default(false),
    sogoAccess: boolean('sogoAccess').notNull().default(false),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkMailMailboxes: primaryKey({
        name: 'mail_mailboxes_pkey',
        columns: [table.deviceId, table.pluginId, table.username],
      }),
      idxMailMailboxesDevice: index('idx_mail_mailboxes_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxMailMailboxesCollectedAt: index('idx_mail_mailboxes_collected_at').on(table.collectedAt),
    };
  }
);

// One row per alias on one device, as reported by a plugin's `mailAliases`
// metric. Same lifecycle; identity is the address (catch-all = "@domain.tld").
// mailcowId is the numeric id mailcow's edit/delete API requires — without it
// the webapp must refuse to offer update/delete for that row.
export const mailAliases = pgTable(
  'mail_aliases',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Alias address ("alias@example.com", catch-all "@example.com"). Part of PK.
    address: text('address').notNull(),
    domain: text('domain').notNull().default(''),
    // Comma-separated list of forwarding targets.
    goto: text('goto').notNull().default(''),
    active: boolean('active').notNull().default(false),
    isCatchAll: boolean('isCatchAll').notNull().default(false),
    // Mailbox-bound ("internal") alias — the address is attached to a specific
    // mailbox (mailcow's per-mailbox "Aliases" tab) instead of pure forwarding.
    isMailboxBound: boolean('isMailboxBound').notNull().default(false),
    // Whether the bound mailbox may send as this alias (false = receive-only).
    senderAllowed: boolean('senderAllowed').notNull().default(true),
    mailcowId: integer('mailcowId'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkMailAliases: primaryKey({
        name: 'mail_aliases_pkey',
        columns: [table.deviceId, table.pluginId, table.address],
      }),
      idxMailAliasesDevice: index('idx_mail_aliases_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxMailAliasesCollectedAt: index('idx_mail_aliases_collected_at').on(table.collectedAt),
    };
  }
);

// One row per certificate endpoint on one device, as reported by a plugin's
// `certificates` metric. Powers the cross-device Certificates page with the same
// upsert-per-poll + delete-on-absent + 24h-sweep lifecycle as tunnels/routes.
// A device contributes an https row (the TLS cert served by its management
// endpoint) and/or an ssh row (the SSH host key on port 22). `name` is the stable
// identity ("https:443" / "ssh:22") so re-probes never churn rows. For ssh rows
// the X.509 fields are synthetic (no issuer/expiry) — only fingerprint + key
// algorithm/size are meaningful; `valid` reflects that a host key was read.
export const certificates = pgTable(
  'certificates',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Stable endpoint identity on the device, e.g. "https:443", "ssh:22". Part of PK.
    name: text('name').notNull(),
    // https | ssh — normalized to lowercase at ingest.
    type: text('type').notNull().default('https'),
    // Hostname/IP probed (the management address). '' = unknown.
    host: text('host').notNull().default(''),
    port: integer('port'),
    // SHA-256 fingerprint of the leaf cert / SSH host key ("SHA256:<base64>").
    fingerprint: text('fingerprint'),
    // The TRUSTED (pinned) fingerprint — what plugins verify against before
    // transmitting credentials. Seeded from `fingerprint` on first observation
    // (TOFU) and changed ONLY by explicit user acceptance (POST /certificates/accept).
    // A row where fingerprint !== trustedFingerprint is a live mismatch: strict
    // pinning refuses the connection until the new key is accepted or rolled back.
    trustedFingerprint: text('trustedFingerprint'),
    // Subject Common Name (ssh rows carry a synthetic label like "SSH Host Key").
    commonName: text('commonName').notNull().default(''),
    subject: text('subject').notNull().default(''),
    issuer: text('issuer').notNull().default(''),
    selfSigned: boolean('selfSigned').notNull().default(false),
    // Validity window (ISO). Empty for ssh host keys.
    notBefore: text('notBefore').notNull().default(''),
    notAfter: text('notAfter').notNull().default(''),
    keyAlgorithm: text('keyAlgorithm').notNull().default(''),
    keySizeBits: integer('keySizeBits'),
    curveName: text('curveName'),
    signatureAlgorithm: text('signatureAlgorithm').notNull().default(''),
    // SAN DNS names + IPs (JSON array). Empty for ssh rows.
    sanNames: text('sanNames').notNull().default('[]'),
    serialNumber: text('serialNumber').notNull().default(''),
    // Vendor-supplied metadata (JSON object; NULL when absent) — e.g. NPM
    // provider/nice_name. Written verbatim by ingest (object, ≤8 KiB); never key material.
    meta: text('meta'),
    // Chain-validation verdict (null = unknown / not a cert, e.g. some ssh rows).
    valid: boolean('valid'),
    invalidReason: text('invalidReason'),
    // Days until the LEAF expires (negative = expired); null when n/a.
    daysToExpiry: integer('daysToExpiry'),
    // Days until the EARLIEST chain element expires — an issuer expiring before
    // its leaf is a real break even though the leaf itself is still valid.
    chainDaysToExpiry: integer('chainDaysToExpiry'),
    // Full served chain (leaf first) as JSON array of CertificateInfo objects.
    chain: text('chain').notNull().default('[]'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkCertificates: primaryKey({
        name: 'certificates_pkey',
        columns: [table.deviceId, table.pluginId, table.name],
      }),
      idxCertificatesDevice: index('idx_certificates_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxCertificatesCollectedAt: index('idx_certificates_collected_at').on(table.collectedAt),
    };
  }
);

/**
 * Append-only history of certificate endpoints — one row per DISTINCT
 * fingerprint observed on an endpoint. The telemetry worker inserts a row when
 * an endpoint's fingerprint CHANGES (or first appears), so the Certificates page
 * can show "which key was used when" and users can audit re-keying events.
 * Identity is (deviceId, pluginId, name, fingerprint) — re-observing the same
 * key only refreshes `lastSeenAt`; a new key adds a row (the old one stays).
 */
export const certificateHistory = pgTable(
  'certificate_history',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Stable endpoint identity on the device, e.g. "https:443", "ssh:22". Part of PK.
    name: text('name').notNull(),
    // https | ssh — normalized to lowercase at ingest.
    type: text('type').notNull().default('https'),
    // SHA-256 fingerprint ("SHA256:<base64>"). Part of the PK — one row per key.
    fingerprint: text('fingerprint').notNull(),
    commonName: text('commonName').notNull().default(''),
    subject: text('subject').notNull().default(''),
    issuer: text('issuer').notNull().default(''),
    selfSigned: boolean('selfSigned').notNull().default(false),
    notBefore: text('notBefore').notNull().default(''),
    notAfter: text('notAfter').notNull().default(''),
    keyAlgorithm: text('keyAlgorithm').notNull().default(''),
    keySizeBits: integer('keySizeBits'),
    curveName: text('curveName'),
    signatureAlgorithm: text('signatureAlgorithm').notNull().default(''),
    // First time this fingerprint was observed on the endpoint.
    firstSeenAt: text('firstSeenAt').notNull(),
    // Last time it was still the current key (refreshed while unchanged).
    lastSeenAt: text('lastSeenAt').notNull(),
  },
  (table) => {
    return {
      pkCertificateHistory: primaryKey({
        name: 'certificate_history_pkey',
        columns: [table.deviceId, table.pluginId, table.name, table.fingerprint],
      }),
      idxCertHistoryDevice: index('idx_certificate_history_device').on(table.deviceId),
    };
  }
);

// One row per SSID×band as reported by a plugin's `wifiNetworks` metric.
// Powers the cross-device WiFi page (grouped by SSID name across devices).
export const wifiSsids = pgTable(
  'wifi_ssids',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // SSID / network name as broadcast.
    name: text('name').notNull(),
    // '2.4' | '5' | '6' — '' when the device cannot say which band (e.g. a
    // dual-band radio with one channel value). Rows with '' stay in the table
    // but are excluded from the spectrum view.
    band: text('band').notNull().default(''),
    // Channel number on this band (null when unknown).
    channel: integer('channel'),
    bssid: text('bssid'),
    // Security/encryption as reported ('WPA2-PSK' …); null = not exposed.
    encryption: text('encryption'),
    vlanId: integer('vlanId'),
    // Radio interface broadcasting this SSID (e.g. "WLAN-1") — shown on the
    // device chip in the webapp.
    ifc: text('ifc'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      // Name matches Postgres' auto-generated <table>_pkey (see networks above).
      pkWifiSsids: primaryKey({
        name: 'wifi_ssids_pkey',
        columns: [table.deviceId, table.pluginId, table.name, table.band],
      }),
      idxWifiSsidsDevice: index('idx_wifi_ssids_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxWifiSsidsCollectedAt: index('idx_wifi_ssids_collected_at').on(table.collectedAt),
    };
  }
);

// One row per channel with an airtime-utilization sample (`wifiAirtime`
// metric). LX APs report a true per-channel table; LCOS routers emit their
// radio's utilization at the radio's own channel.
export const wifiChannels = pgTable(
  'wifi_channels',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    channel: integer('channel').notNull(),
    // Airtime utilization in percent (0–100); null when the device reports no
    // value for this channel.
    utilizationPct: doublePrecision('utilizationPct'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      // Name matches Postgres' auto-generated <table>_pkey (see networks above).
      pkWifiChannels: primaryKey({
        name: 'wifi_channels_pkey',
        columns: [table.deviceId, table.pluginId, table.channel],
      }),
      idxWifiChannelsDevice: index('idx_wifi_channels_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxWifiChannelsCollectedAt: index('idx_wifi_channels_collected_at').on(table.collectedAt),
    };
  }
);

// One row per radio as reported by a plugin's `wifiRadios` metric — powers the
// spectrum view's noise-floor line and bandwidth context on the WiFi page.
export const wifiRadios = pgTable(
  'wifi_radios',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Radio interface (e.g. "WLAN-1"); '' when the device does not name it —
    // NOT NULL so the conflict key stays reliable (NULLs are distinct in PG).
    ifc: text('ifc').notNull().default(''),
    // '2.4' | '5' | '6' — '' when the device cannot say which band (dual-band).
    band: text('band').notNull().default(''),
    channel: integer('channel'),
    bandwidthMhz: integer('bandwidthMhz'), // 20/40/80; null when unknown
    noiseFloorDbm: doublePrecision('noiseFloorDbm'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      // Name matches Postgres' auto-generated <table>_pkey (see networks above).
      pkWifiRadios: primaryKey({
        name: 'wifi_radios_pkey',
        columns: [table.deviceId, table.pluginId, table.ifc],
      }),
      idxWifiRadiosDevice: index('idx_wifi_radios_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxWifiRadiosCollectedAt: index('idx_wifi_radios_collected_at').on(table.collectedAt),
    };
  }
);

// One row per neighbor network seen by a device's scan engine (`wifiNeighbors`
// metric) — powers the scanner-style network list on the WiFi page. Upserted
// by BSSID; rows for networks that disappeared are dropped each snapshot.
export const wifiNeighbors = pgTable(
  'wifi_neighbors',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    bssid: text('bssid').notNull(),
    ssid: text('ssid'), // '' when hidden/unknown
    band: text('band').notNull().default(''),
    channel: integer('channel'),
    signalDbm: doublePrecision('signalDbm'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      // Name matches Postgres' auto-generated <table>_pkey (see networks above).
      pkWifiNeighbors: primaryKey({
        name: 'wifi_neighbors_pkey',
        columns: [table.deviceId, table.pluginId, table.bssid],
      }),
      idxWifiNeighborsDevice: index('idx_wifi_neighbors_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxWifiNeighborsCollectedAt: index('idx_wifi_neighbors_collected_at').on(table.collectedAt),
    };
  }
);

// One row per associated WLAN client (`wlanClients` metric) — powers the
// per-SSID connected-client counts on the WiFi page. Upserted by MAC, so a
// roaming client keeps its latest SSID/radio.
export const wifiClients = pgTable(
  'wifi_clients',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    mac: text('mac').notNull(),
    ssid: text('ssid'),
    ip: text('ip'), // '' when the client has no address yet (counted, not joinable)
    hostname: text('hostname'),
    intf: text('intf'), // radio interface (e.g. "WLAN-1")
    signalDbm: doublePrecision('signalDbm'),
    txRateMbps: doublePrecision('txRateMbps'),
    rxRateMbps: doublePrecision('rxRateMbps'),
    vlanId: integer('vlanId'),
    lastSeenAt: text('lastSeenAt').notNull(),
  },
  (table) => {
    return {
      // Name matches Postgres' auto-generated <table>_pkey (see networks above).
      pkWifiClients: primaryKey({
        name: 'wifi_clients_pkey',
        columns: [table.deviceId, table.pluginId, table.mac],
      }),
      idxWifiClientsDevice: index('idx_wifi_clients_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE lastSeenAt < cutoff).
      idxWifiClientsLastSeenAt: index('idx_wifi_clients_last_seen_at').on(table.lastSeenAt),
    };
  }
);

// One row per network port/interface as reported by a plugin's `ports` metric.
// Powers the per-device Config page (and future cross-device port views). Same
// upsert-per-poll + delete-on-absent lifecycle as tunnels/routes: ports are
// config objects, so a removed interface must vanish from the table, not linger
// until the 24h sweep. `name` is part of the PK — one row per (device, plugin,
// port-name). A device without port data contributes no rows.
export const devicePorts = pgTable(
  'device_ports',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Port/interface label on the device (e.g. "P1", "opt0", "port 4").
    name: text('name').notNull(),
    // up | down | enabled | disabled | unknown — normalized to lowercase at ingest.
    status: text('status').notNull().default('unknown'),
    speed: text('speed'),
    duplex: text('duplex'),
    vlanId: integer('vlanId'),
    poe: text('poe'),
    // Port-specific extras (JSON object): allowedVlans, lacpKey, macs[], ...
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      // Name matches Postgres' auto-generated <table>_pkey (see networks above).
      pkDevicePorts: primaryKey({
        name: 'device_ports_pkey',
        columns: [table.deviceId, table.pluginId, table.name],
      }),
      idxDevicePortsDevice: index('idx_device_ports_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxDevicePortsCollectedAt: index('idx_device_ports_collected_at').on(table.collectedAt),
    };
  }
);

// User-assigned port roles (uplink / trunk) — persistent, per device+plugin+port.
// Complements the LIVE trunk detection from preflight: a marked-uplink port is
// always offered in the rollout dialog's "Uplinks" quick-select even when the
// live probe cannot see multi-VLAN tagging. One role per port (uplink implies
// trunk for selection purposes).
export const devicePortRoles = pgTable(
  'device_port_roles',
  {
    id: text('id').primaryKey(),
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Port/interface label on the device (matches preflight port names).
    portName: text('portName').notNull(),
    role: text('role').notNull(), // 'uplink' | 'trunk'
    note: text('note'),
    createdAt: text('createdAt').notNull(),
  },
  (table) => {
    return {
      uqDevicePortRoles: uniqueIndex('uq_device_port_roles').on(table.deviceId, table.pluginId, table.portName),
    };
  }
);

// One row per filesystem/pool/dataset as reported by a plugin's `filesystems`
// metric. Powers the top table of the cross-device Storage page. Same
// upsert-per-poll + delete-on-absent lifecycle as tunnels/routes: filesystems
// are config objects, so a removed dataset must vanish from the table, not
// linger until the 24h sweep. `name` is part of the PK — one row per
// (device, plugin, filesystem-name). A device without storage data contributes
// no rows.
export const storageFilesystems = pgTable(
  'storage_filesystems',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Filesystem/pool/dataset name as reported (e.g. "DATA01", "/mnt/tank/vm").
    name: text('name').notNull(),
    // zfs-pool | zfs-dataset | ext4 | squashfs | usb | other — normalized to
    // lowercase at ingest; 'other' when the plugin does not classify.
    type: text('type').notNull().default('other'),
    // Mountpoint (null for unmounted datasets / pools without a mount).
    mountpoint: text('mountpoint'),
    sizeBytes: doublePrecision('sizeBytes'),
    usedBytes: doublePrecision('usedBytes'),
    freeBytes: doublePrecision('freeBytes'),
    // ONLINE | DEGRADED | OFFLINE | ... (ZFS) or up/down/unknown — normalized
    // to lowercase at ingest.
    status: text('status').notNull().default('unknown'),
    // Parent pool name for datasets (null for top-level pools/filesystems).
    parent: text('parent'),
    // Plugin-specific details (JSON object): ZFS dataset props (quota, used-bytes,
    // compression, mount options), disk extras, ... — consumed by the webapp's
    // expandable rows and later config/state endpoints. Never validated beyond
    // being a JSON object; plugins evolve independently of the API.
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkStorageFilesystems: primaryKey({
        name: 'storage_filesystems_pkey',
        columns: [table.deviceId, table.pluginId, table.name],
      }),
      idxStorageFilesystemsDevice: index('idx_storage_filesystems_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxStorageFilesystemsCollectedAt: index('idx_storage_filesystems_collected_at').on(table.collectedAt),
    };
  }
);

// One row per physical disk/flash device as reported by a plugin's `disks`
// metric. Powers the bottom table of the cross-device Storage page (the media
// the filesystems above are stored on). Same lifecycle as storage_filesystems.
export const storageDisks = pgTable(
  'storage_disks',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Disk name/identifier (e.g. "da0", "sda", serial-based id).
    name: text('name').notNull(),
    model: text('model'),
    serial: text('serial'),
    capacityBytes: doublePrecision('capacityBytes'),
    // hdd | ssd | flash | unknown — rotation-rate class.
    rotationRate: text('rotationRate').notNull().default('unknown'),
    // healthy | degraded | failed | unknown (lowercase at ingest).
    health: text('health').notNull().default('unknown'),
    // Pool this disk belongs to (null for unassigned/boot disks).
    poolName: text('poolName'),
    // Plugin-specific details (JSON object): temperature, power state, ... —
    // same contract as storage_filesystems.extra.
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkStorageDisks: primaryKey({
        name: 'storage_disks_pkey',
        columns: [table.deviceId, table.pluginId, table.name],
      }),
      idxStorageDisksDevice: index('idx_storage_disks_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxStorageDisksCollectedAt: index('idx_storage_disks_collected_at').on(table.collectedAt),
    };
  }
);

// One row per file-share export on one device, as reported by a plugin's
// `shares` metric. Powers the cross-device Shares page (SMB/CIFS, NFS, iSCSI and
// NVMe-oF shares). Same upsert-per-poll + delete-on-absent lifecycle as
// storage_filesystems: a share removed on the device must vanish from the table,
// not linger until the 24h sweep. `type` is part of the PK so two protocols that
// happen to reuse a name (e.g. an SMB and an NFS export both called "tank") can
// coexist on one device. A device without share data contributes no rows.
export const shares = pgTable(
  'shares',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Share/export name as reported (e.g. "tank", "public", "iscsi0").
    name: text('name').notNull(),
    // smb | nfs | iscsi | nvmeof — normalized to lowercase at ingest.
    type: text('type').notNull().default('other'),
    // The dataset/path backing the share (e.g. "/mnt/tank", "tank/public").
    path: text('path'),
    // up | down | enabled | disabled | unknown — plugins report what they can observe.
    status: text('status').notNull().default('unknown'),
    // Number of active client sessions on this share (null when not observable).
    sessionCount: integer('sessionCount'),
    // Type-specific extras (JSON object): smb {comment, users[], acl}, nfs {hosts[],
    // read-only flag}, iscsi {target, luns[]}, nvmeof {subsystem, namespaces[]} — same
    // contract as storage_filesystems.extra.
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkShares: primaryKey({
        name: 'shares_pkey',
        columns: [table.deviceId, table.pluginId, table.name, table.type],
      }),
      idxSharesDevice: index('idx_shares_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxSharesCollectedAt: index('idx_shares_collected_at').on(table.collectedAt),
    };
  }
);

// One row per ACTIVE file-share client session on one device, as reported by a
// plugin's `shareSessions` metric. Powers the bottom panel of the Shares page —
// live CIFS/SMB and NFS connections (who is connected to which share right now).
// These are LIVE state, not config: they change every poll, so the table is
// REPLACED wholesale per device+plugin each cycle (delete-all-then-insert) rather
// than upserted — a session that closed simply does not reappear. A device whose
// plugin reports no sessions contributes an empty set (authoritative wipe).
export const shareSessions = pgTable(
  'share_sessions',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // smb | nfs — the protocol of this session.
    type: text('type').notNull().default('smb'),
    // Share/export name the client is connected to (e.g. "tank").
    shareName: text('shareName').notNull(),
    // Client host address (IP or hostname as reported). '' = unknown.
    clientAddress: text('clientAddress').notNull().default(''),
    // Client username (SMB); null for NFS (no per-user identity in the session table).
    user: text('user'),
    // Seconds this session has been open (null when not observable).
    uptimeSeconds: doublePrecision('uptimeSeconds'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      idxShareSessionsDevice: index('idx_share_sessions_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxShareSessionsCollectedAt: index('idx_share_sessions_collected_at').on(table.collectedAt),
    };
  }
);

// App-profile catalog: image matchers → declared capabilities (health checks,
// log sources, metrics, credential schema). DATA, not code — the observability
// engine (Plan 2) interprets these declarations. Seeded from BUILTIN_PROFILES
// idempotently (insert-if-absent, so user edits to existing rows are never
// clobbered) and user-editable. Capability columns are JSON arrays stored as
// text per the repo convention. See spec §6.1.
export const appProfiles = pgTable('app_profiles', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  // container | vm | service
  kind: text('kind').notNull().default('container'),
  // JSON array of regex source strings, matched against the normalized image
  // ref and its basename (see applications/catalog.ts matchProfile).
  imageMatchers: text('imageMatchers').notNull().default('[]'),
  healthChecks: text('healthChecks').notNull().default('[]'),
  logSources: text('logSources').notNull().default('[]'),
  metrics: text('metrics').notNull().default('[]'),
  credentialSchema: text('credentialSchema').notNull().default('[]'),
  // True for shipped builtin presets; false for user-created/edited profiles.
  builtin: boolean('builtin').notNull().default(false),
  extra: text('extra').notNull().default('{}'),
  createdAt: text('createdAt').notNull(),
  updatedAt: text('updatedAt').notNull(),
});

// A durable application identity seeded from a host's container/VM inventory
// (see applications/rows.ts). Keyed on the v1 locator (sourceDeviceId,
// sourcePluginId, sourceLocator): a rename/move creates a new row and the old
// one goes STALE — rows are NEVER delete-on-absent (unlike containers/vms), so
// per-app credentials and history survive restarts. profileId/sourceDeviceId are
// logical FKs (no Drizzle .references(), matching containers/devicePlugins — an
// enforced FK would fight the STALE-not-delete lifecycle when a device is removed).
export const applications = pgTable(
  'applications',
  {
    id: text('id').primaryKey(),
    name: text('name').notNull(),
    // Logical FK → app_profiles.id. NULL = no catalog match yet.
    profileId: text('profileId'),
    // container | vm | service
    sourceKind: text('sourceKind').notNull(),
    // Logical FK → devices.id. NULL = workload not tied to a managed device.
    sourceDeviceId: text('sourceDeviceId'),
    sourcePluginId: text('sourcePluginId').notNull(),
    // Workload identity on its host (container name, VM name, …).
    sourceLocator: text('sourceLocator').notNull(),
    image: text('image'),
    // UNKNOWN | HEALTHY | UNHEALTHY | STALE — health checks land in Plan 2.
    status: text('status').notNull().default('UNKNOWN'),
    // JSON array of human-readable health reasons.
    healthReasons: text('healthReasons').notNull().default('[]'),
    lastSeenAt: text('lastSeenAt'),
    // Set when the workload disappears (STALE); cleared when it reappears.
    staleSince: text('staleSince'),
    extra: text('extra').notNull().default('{}'),
    createdAt: text('createdAt').notNull(),
    updatedAt: text('updatedAt').notNull(),
  },
  (table) => {
    return {
      // v1 identity: one application per (device, plugin, locator).
      uqApplicationsSource: uniqueIndex('uq_applications_source').on(
        table.sourceDeviceId,
        table.sourcePluginId,
        table.sourceLocator,
      ),
      idxApplicationsDevice: index('idx_applications_device').on(table.sourceDeviceId),
      idxApplicationsProfile: index('idx_applications_profile').on(table.profileId),
      idxApplicationsStatus: index('idx_applications_status').on(table.status),
    };
  },
);

// Durable per-source collection watermark for the app-log tier-2 (Plan 3
// Task 8). One row per (application, declared log source); the appLogCollect
// worker advances `offset`/`inode` (file channel, rotation-aware) or
// `lastTsMs` (docker stdout channel) after each successful pull. Keyed on the
// STABLE application identity — never on an ephemeral inventory row — so
// watermarks survive container restarts and inventory churn. `id` is the
// deterministic `${applicationId}\u0000${sourceKey}` (upsert target).
// bigint(mode:'number') for inode/offset/lastTsMs: ms epochs and 64-bit
// filesystem inodes both exceed 2^31.
export const appLogCursors = pgTable(
  'app_log_cursors',
  {
    id: text('id').primaryKey(),
    applicationId: text('applicationId').notNull(),
    // Stable per-source key within the profile's logSources: 'docker' for the
    // stdout channel, `file:<path>` for file sources, 'push' for network push.
    sourceKey: text('sourceKey').notNull(),
    // File channel only: inode of the last-read file (rotation detector) and
    // the byte offset the next read continues from.
    inode: bigint('inode', { mode: 'number' }),
    offset: bigint('offset', { mode: 'number' }),
    // Highest log timestamp ingested for this source (docker channel cursor;
    // also kept for file sources so the read API can bound re-reads).
    lastTsMs: bigint('lastTsMs', { mode: 'number' }),
    updatedAt: text('updatedAt').notNull(),
  },
  (table) => {
    return {
      idxAppLogCursorsApplication: index('idx_app_log_cursors_application').on(table.applicationId),
    };
  },
);

// Per-application metric samples (Plan 3b / SD1). Low-volume core table —
// apps x collection-interval snapshots, NOT log-scale, so no tier-2
// partitioning (the migration path stays open if volume ever demands it).
// `metrics` is a JSON object of name -> number produced by the declared
// collector (app_profiles.metrics); malformed values are dropped upstream,
// so readers can JSON.parse defensively but never expect garbage.
export const appMetricSamples = pgTable(
  'app_metric_samples',
  {
    id: text('id').primaryKey(),
    applicationId: text('applicationId')
      .notNull()
      .references(() => applications.id, { onDelete: 'cascade' }),
    // ISO-8601 UTC collection timestamp (matches the telemetry table's
    // convention); text sorts correctly at this fixed width.
    collectedAt: text('collectedAt').notNull(),
    // JSON object: metric name -> numeric value.
    metrics: text('metrics').notNull().default('{}'),
  },
  (table) => {
    return {
      // Newest-first reads per application (read API + retention sweeps).
      idxAppMetricSamplesAppCollected: index('idx_app_metric_samples_app_collected').on(
        table.applicationId,
        table.collectedAt,
      ),
    };
  },
);

// Per-application plugin bindings + credentials (spec §6.1). Mirrors
// device_plugins but keyed to an application: which app-plugin (e.g.
// nginxproxymanager) attaches to which application and which secret supplies its
// credentials. Binding + read-dispatch flow shipped 2026-12 (per-app-plugin-bindings
// plan); plan/2FA write targeting and app-scoped /monitoring polling are follow-ups.
// applicationId cascades on delete (a binding cannot outlive its application).
export const applicationPlugins = pgTable(
  'application_plugins',
  {
    id: text('id').primaryKey(),
    applicationId: text('applicationId')
      .notNull()
      .references(() => applications.id, { onDelete: 'cascade' }),
    pluginId: text('pluginId').notNull(),
    // Credential source for THIS binding (NULL = called without credentials).
    secretId: text('secretId'),
    // Named credential slots (mirrors device_plugins.extraCredentials).
    extraCredentials: text('extraCredentials').notNull().default('{}'),
    isPrimary: boolean('isPrimary').notNull().default(false),
    order: integer('order').notNull().default(0),
    createdAt: text('createdAt').notNull(),
  },
  (table) => {
    return {
      uqApplicationPlugins: uniqueIndex('uq_application_plugins').on(
        table.applicationId,
        table.pluginId,
      ),
    };
  },
);

// One row per App/container workload as reported by a plugin's `containers`
// metric. Powers the cross-device Containers page (TrueNAS SCALE Apps today;
// any plugin may emit the generic key). Same upsert-per-poll + delete-on-absent
// lifecycle as storage_filesystems: an uninstalled app must vanish from the
// table, not linger until the 24h sweep. `name` is part of the PK — one row per
// (device, plugin, app-name). A device without container data contributes no rows.
export const containers = pgTable(
  'containers',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // App/container name as reported (e.g. "radius05", "zabbix05-proxy12").
    name: text('name').notNull(),
    // RUNNING | STOPPED | ... — normalized to uppercase at emit, kept verbatim.
    state: text('state').notNull().default('UNKNOWN'),
    // Container image (single-container apps; null for multi-service workloads).
    image: text('image'),
    // Human version string from the app catalog ("1.0.0_custom").
    version: text('version'),
    // True when an app or image update is available on the appliance.
    upgradeAvailable: boolean('upgradeAvailable'),
    // UNM-observed start of the current RUNNING period (ISO-8601). The TrueNAS
    // public API exposes NO container start-time, so this is tracked by the
    // telemetry worker from state transitions: stamped when a row first appears
    // RUNNING and cleared when it leaves RUNNING. NULL for non-RUNNING rows or
    // apps observed already-running (true uptime unknown — UI shows "≥ X").
    startedAt: text('startedAt'),
    // Plugin-specific details (JSON object): networks[] {name, driver?, subnets?},
    // ips[], ports[] (published host ports), exposedPorts[] (container-side
    // image-EXPOSE ports — health/metrics `{port}` fallback when ports[] is
    // empty), containerCount, containers[] per-service detail, volumeMounts[].
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkContainers: primaryKey({
        name: 'containers_pkey',
        columns: [table.deviceId, table.pluginId, table.name],
      }),
      idxContainersDevice: index('idx_containers_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxContainersCollectedAt: index('idx_containers_collected_at').on(table.collectedAt),
    };
  }
);

// One row per docker image as reported by a plugin's `images` metric. Powers
// the collapsible "Docker images" panel on the Containers page (same layout
// pattern as storage_disks under the Storage page). Same upsert-per-poll +
// delete-on-absent lifecycle as containers: an image removed from the host must
// vanish, not linger until the 24h sweep. `name` is part of the PK — one row
// per (device, plugin, image-name); a device without image data contributes no rows.
export const dockerImages = pgTable(
  'docker_images',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Full image reference (e.g. "nginx:1.27-alpine", "ghcr.io/x/y@sha256:...").
    name: text('name').notNull(),
    // Image size in bytes (compressed on the registry / unpacked on disk,
    // depending on source — plugins report what their API exposes).
    sizeBytes: doublePrecision('sizeBytes'),
    // ISO-8601 creation timestamp of the image.
    createdAt: text('createdAt'),
    // True when a newer version is available (TrueNAS app.image.update_available;
    // always null for plain Docker hosts — no registry check).
    updateAvailable: boolean('updateAvailable'),
    // True for dangling images (<none>:<none> / unreferenced layers).
    dangling: boolean('dangling').notNull().default(false),
    // Plugin-specific details (JSON object) stored verbatim.
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkDockerImages: primaryKey({
        name: 'docker_images_pkey',
        columns: [table.deviceId, table.pluginId, table.name],
      }),
      idxDockerImagesDevice: index('idx_docker_images_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxDockerImagesCollectedAt: index('idx_docker_images_collected_at').on(table.collectedAt),
    };
  }
);

// One row per GPU as reported by a plugin's `gpus` metric. Powers the
// per-device GPU cards on DeviceDetail (rendered via the generic table
// MetricView — no dedicated page yet). Same upsert-per-poll + delete-on-absent
// lifecycle as containers/vms: a removed card must vanish, not linger until the
// 24h sweep. `slot` is part of the PK — one row per (device, plugin, PCI slot);
// a device without GPU data contributes no rows.
export const gpus = pgTable(
  'gpus',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Human-readable card name (e.g. "NVIDIA GeForce RTX 3080", "AMD Radeon RX 6800",
    // "Intel UHD Graphics 770"). Falls back to the PCI slot when unknown.
    name: text('name').notNull(),
    // NVIDIA | AMD | INTEL | UNKNOWN — vendor family (case-insensitive at emit).
    vendor: text('vendor').notNull().default('UNKNOWN'),
    // PCI address, e.g. "0000:41:00.0" — the stable identity of a card.
    slot: text('slot').notNull(),
    // Kernel driver bound to the device (nvidia, amdgpu, i915, xe, ...).
    driver: text('driver'),
    // Driver version string when the vendor tool reports one (e.g. nvidia-smi's
    // "Driver Version: 550.90.07"); null for sysfs-only detection.
    driverVersion: text('driverVersion'),
    // Total VRAM in bytes (null = unknown / no dedicated memory).
    vramBytes: doublePrecision('vramBytes'),
    // Live utilization % (GPU core) — null when the vendor tool is unavailable
    // or the card has no such counter.
    utilPercent: integer('utilPercent'),
    // VRAM utilization % (NVIDIA only; AMD/Intel expose no equivalent).
    memUtilPercent: integer('memUtilPercent'),
    // Temperature in °C.
    tempCelsius: integer('tempCelsius'),
    // Power draw in watts.
    powerWatts: doublePrecision('powerWatts'),
    // Current core clock in MHz (null = not reported / iGPU).
    coreClockMhz: integer('coreClockMhz'),
    // Max supported core clock in MHz.
    maxCoreClockMhz: integer('maxCoreClockMhz'),
    // Plugin-specific details (JSON object) stored verbatim — e.g. TrueNAS's
    // available_to_host / uses_system_critical_devices, per-container device requests.
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkGpus: primaryKey({
        name: 'gpus_pkey',
        columns: [table.deviceId, table.pluginId, table.slot],
      }),
      idxGpusDevice: index('idx_gpus_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxGpusCollectedAt: index('idx_gpus_collected_at').on(table.collectedAt),
    };
  }
);

// One row per virtual machine as reported by a plugin's `vms` metric. Powers
// the cross-device VMs page (TrueNAS SCALE VMs today; any plugin may emit the
// generic key — e.g. a future Proxmox plugin). Same upsert-per-poll +
// delete-on-absent lifecycle as containers: a deleted VM must vanish from the
// table, not linger until the 24h sweep. `name` is part of the PK — one row
// per (device, plugin, vm-name). A device without VM data contributes no rows.
export const vms = pgTable(
  'vms',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // VM name as reported (e.g. "win11-01").
    name: text('name').notNull(),
    // RUNNING | STOPPED | SUSPENDED | ... — normalized to uppercase at emit, kept verbatim.
    state: text('state').notNull().default('UNKNOWN'),
    // Number of virtual CPUs allocated to the VM.
    vcpus: integer('vcpus'),
    // Memory allocated in MiB (TrueNAS reports MiB; plugins convert as needed).
    memoryMiB: doublePrecision('memoryMiB'),
    // Guest architecture / machine type when reported (e.g. "x86_64", "q35").
    archType: text('archType'),
    // Start of the current RUNNING period (ISO-8601): derived from the
    // vendor-reported `uptimeSeconds` when the plugin sends a plausible one
    // (e.g. netcup SCP — the VM's real boot instant), otherwise UNM-observed
    // via state transitions, same contract as containers.
    startedAt: text('startedAt'),
    // Plugin-specific details (JSON object): nics[] {mac, type?, nicAttach?},
    // disks[], description, uuid, autostart, ...
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkVms: primaryKey({
        name: 'vms_pkey',
        columns: [table.deviceId, table.pluginId, table.name],
      }),
      idxVmsDevice: index('idx_vms_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxVmsCollectedAt: index('idx_vms_collected_at').on(table.collectedAt),
    };
  }
);

// One row per available update as reported by a plugin's `updates` metric
// (capability 'updates'). Powers the cross-device Updates page. Same upsert +
// delete-on-absent lifecycle as containers: an update that is no longer
// reported (applied, or the package manager found nothing) must vanish on the
// next inventory poll, not linger until the 24h sweep. `name` is part of the PK
// — one row per (device, plugin, kind, name): "os" for firmware, a package
// name for os-package rows, an app/image name otherwise. Rows with available=
// false are dropped at ingest time; only genuinely available updates persist.
export const deviceUpdates = pgTable(
  'device_updates',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // firmware | os-package | docker-image | app (plugins may emit custom kinds).
    kind: text('kind').notNull().default('firmware'),
    // Stable identity within (device, plugin, kind): "os", package name, ...
    name: text('name').notNull(),
    currentVersion: text('currentVersion'),
    latestVersion: text('latestVersion'),
    rebootRequired: boolean('rebootRequired'),
    sizeBytes: doublePrecision('sizeBytes'),
    // Vendor release-notes URL for this update (changelog page, docs anchor).
    releaseNotesUrl: text('releaseNotesUrl'),
    // Release-notes TEXT propagated from the device's own update feed
    // (e.g. TrueNAS `update.available_versions`) — rendered inline in the UI.
    releaseNotes: text('releaseNotes'),
    // The device's current update branch/channel (TrueNAS profile, distro line,
    // vendor firmware track) — shown in the Updates page Branch column.
    branch: text('branch'),
    // Catalog action id (of THIS plugin) that applies this row — the webapp's
    // Update button fires it through the plan workflow. NULL = no apply path.
    applyActionId: text('applyActionId'),
    // Prefilled input for applyActionId (JSON object).
    applyInput: text('applyInput').notNull().default('{}'),
    // Plugin-specific details (JSON object) stored verbatim.
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkDeviceUpdates: primaryKey({
        name: 'device_updates_pkey',
        columns: [table.deviceId, table.pluginId, table.kind, table.name],
      }),
      idxDeviceUpdatesDevice: index('idx_device_updates_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxDeviceUpdatesCollectedAt: index('idx_device_updates_collected_at').on(table.collectedAt),
    };
  }
);

// One row per ACTIONABLE security finding as reported by a plugin's
// `securityChecks` metric (capability 'securityChecks'). Powers the cross-device
// Security page. Same upsert + delete-on-absent lifecycle as device_updates: a
// check that is no longer flagged (resolved, or renamed) must vanish on the next
// inventory poll. Rows with status='ok' are dropped at ingest time — only
// warning/critical findings persist, so a clean device has zero rows here.
export const deviceSecurityChecks = pgTable(
  'device_security_checks',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // auth-failures | file-integrity | rate-limiting | account | service-exposure | other.
    kind: text('kind').notNull().default('other'),
    // Stable identity within (device, plugin, kind): "auth-failures", "/etc/passwd", …
    name: text('name').notNull(),
    status: text('status').notNull().default('warning'),
    detail: text('detail'),
    count: integer('count'),
    // Plugin-specific details (JSON object) stored verbatim.
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkDeviceSecurityChecks: primaryKey({
        name: 'device_security_checks_pkey',
        columns: [table.deviceId, table.pluginId, table.kind, table.name],
      }),
      idxDeviceSecurityChecksDevice: index('idx_device_security_checks_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxDeviceSecurityChecksCollectedAt: index('idx_device_security_checks_collected_at').on(table.collectedAt),
    };
  }
);

// Generic per-plugin persistent state (see routes/internal.ts /plugin/state/*).
// Plugins that need to remember something ACROSS polls and container restarts —
// e.g. file-integrity baselines keyed by host+path, last-seen counters, TOFU
// fingerprints — store it here instead of owning a database connection or a local
// volume. The API owns the storage; plugins read/write through the internal
// `x-plugin-api-key` routes (SDK createPluginStateStore). The natural key is
// (pluginId, namespace, key): `namespace` groups a feature's state ("file-integrity"),
// and `key` is the plugin-chosen stable identity within it ("<host>|/etc/passwd").
// `value` is an opaque JSON blob owned entirely by the plugin — the API never
// interprets it. `deviceId` (optional) scopes rows to a device so DELETE /devices
// cascades them; state not tied to one device leaves it null.
export const pluginState = pgTable(
  'plugin_state',
  {
    pluginId: text('pluginId').notNull(),
    // Optional device scope — set when the state belongs to one device so a
    // device deletion cascades its rows; null for global/plugin-wide state.
    deviceId: text('deviceId'),
    namespace: text('namespace').notNull(),
    key: text('key').notNull(),
    value: text('value').notNull().default('{}'),
    updatedAt: text('updatedAt').notNull(),
  },
  (table) => {
    return {
      pkPluginState: primaryKey({
        name: 'plugin_state_pkey',
        columns: [table.pluginId, table.namespace, table.key],
      }),
      idxPluginStateDevice: index('idx_plugin_state_device').on(table.deviceId),
    };
  }
);

// Execution plans produced by a plugin's /plan endpoint (e.g. an OPNsense
// WireGuard tunnel spanning two firewalls). The API persists the plan and its
// steps, fulfils the plan's provisionRequests via the secrets provider at
// creation time, and executes the steps in dependency order through the
// plugin's /config endpoint (see workers/planExecutor.ts).
export const plans = pgTable(
  'plans',
  {
    id: text('id').primaryKey(),
    // The plugin whose action catalog produced this plan.
    pluginId: text('pluginId').notNull(),
    // Catalog entry the user started from (e.g. wireguard.tunnel.create).
    intentActionId: text('intentActionId').notNull(),
    // JSON object — the raw intent inputs as submitted by the creator. Kept on
    // the plan row so the payload of every execution is transparent, including
    // re-runs and retries (which duplicate the plan with the same inputs).
    intentInputs: text('intentInputs').notNull().default('{}'),
    // draft | ready | scheduled | executing | succeeded | failed | cancelled | skipped
    status: text('status').notNull().default('ready'),
    // JSON object mapping provisionRequest ref -> created secret id.
    provisionedSecrets: text('provisionedSecrets').notNull().default('{}'),
    error: text('error'),
    // JWT sub of the user who created the plan (also owns its secrets).
    createdBy: text('createdBy').notNull(),
    // JWT sub of the user who started the CURRENT execution (set on execute;
    // may differ from createdBy when someone else re-runs or retries it).
    executedBy: text('executedBy'),
    // Set when a cancel is requested; the executor checks it between steps.
    cancelledAt: text('cancelledAt'),
    createdAt: text('createdAt').notNull(),
    updatedAt: text('updatedAt').notNull(),
    // When the CURRENT execution actually started (set by the executor on its
    // first step; null until then). Distinct from finishedAt, which is cleared
    // when the plan is re-executed.
    startedAt: text('startedAt'),
    // Set on plans created via POST /plans/:id/retry — the id of the plan this
    // one duplicates (same payload + provisioned secrets). Null otherwise.
    retriedFrom: text('retriedFrom'),
    // Scheduling (see workers/planScheduler.ts): when set, the scheduler worker
    // flips this plan to 'executing' at or after this instant (ISO 8601 UTC).
    scheduledAt: text('scheduledAt'),
    // What to do when a due execution cannot reach its plugin (stack down /
    // plugin not responding): 'run-asap' keeps retrying with backoff until it
    // succeeds; 'skip' marks the plan skipped after one failed attempt.
    schedulePolicy: text('schedulePolicy'),
    // The status the plan had when it was scheduled — restored on unschedule,
    // so a succeeded plan can be re-scheduled and later returned to succeeded.
    preScheduleStatus: text('preScheduleStatus'),
    // How many times the scheduler has already attempted this schedule (drives
    // the run-asap backoff; reset on every fresh execution).
    scheduleAttempts: integer('scheduleAttempts').notNull().default(0),
    // JSON object — per-plan retry policy for FAILED steps, overriding the global
    // defaults (planStepRetryMaxAttempts / planStepRetryWaitMs):
    //   { maxAttempts?: number, waitMs?: number }  — partial override; missing keys inherit.
    //   null (column NULL) = use the global settings. A plugin may also set this on
    //   the plan it returns from /plan (e.g. to DISABLE retries for a critical intent).
    retryPolicy: text('retryPolicy'),
    finishedAt: text('finishedAt'),
    // Last time this plan reached a terminal status (succeeded/failed/cancelled).
    // Distinct from finishedAt, which is cleared when the plan is re-executed —
    // the top-bar plans icon uses it to show a brief "recently done" tick.
    recentlyFinishedAt: text('recentlyFinishedAt'),
  },
  (table) => {
    return {
      idxPlansPluginCreated: index('idx_plans_plugin_created').on(table.pluginId, table.createdAt),
      // The scheduler worker scans due plans on every tick.
      idxPlansScheduledAt: index('idx_plans_scheduled_at').on(table.scheduledAt),
    };
  }
);

// One executable step of a plan. `stepIndex` is the final ordering (the
// plugin's planner already accounts for auto-prepended snapshot steps) and
// doubles as the topological order; `dependsOn` holds stepIndex values that
// must succeed first, and `secretRefs` names provisioned secrets whose
// decrypted fields are merged into this step's credentials under the ref key.
export const planSteps = pgTable(
  'plan_steps',
  {
    id: text('id').primaryKey(),
    planId: text('planId').notNull(),
    stepIndex: integer('stepIndex').notNull(),
    deviceId: text('deviceId').notNull(),
    actionId: text('actionId').notNull(),
    // JSON object — the action's input (may contain ${steps[N].result...} tokens).
    input: text('input').notNull().default('{}'),
    // JSON array of stepIndex numbers.
    dependsOn: text('dependsOn').notNull().default('[]'),
    // JSON array of provisionRequest refs.
    secretRefs: text('secretRefs').notNull().default('[]'),
    bestEffort: boolean('bestEffort').notNull().default(false),
    // pending | running | succeeded | failed | skipped
    status: text('status').notNull().default('pending'),
    result: text('result'),
    startedAt: text('startedAt'),
    finishedAt: text('finishedAt'),
  },
  (table) => {
    return {
      idxPlanStepsPlanIndex: index('idx_plan_steps_plan_index').on(table.planId, table.stepIndex),
    };
  }
);

// Runtime-tunable system settings (Workers page → HA & workers panel).
// Key/value rows; a stored value overrides the env default for that knob
// (see src/systemSettings.ts). Survives restarts and is shared across replicas.
export const systemSettings = pgTable('system_settings', {
  key: text('key').primaryKey(),
  value: text('value').notNull(),
  updatedAt: text('updatedAt').notNull(),
});

// WebAuthn passkeys enrolled per user (multiple allowed — one row per device).
// `credentialId` is the base64url-encoded credential identifier from the
// authenticator; `publicKey` stores the COSE public key as a JSON string.
// Verification happens in the basic-auth plugin via @simplewebauthn/server,
// which fetches these rows through the internal /plugin/webauthn/* routes.
export const webauthnCredentials = pgTable(
  'webauthn_credentials',
  {
    id: text('id').primaryKey(),
    userId: text('userId').notNull(),
    credentialId: text('credentialId').notNull().unique(),
    // COSE public key, serialized as a JSON string.
    publicKey: text('publicKey').notNull(),
    // Signature counter (clamped to 64-bit by WebAuthn); replay protection.
    counter: bigint('counter', { mode: 'number' }).notNull().default(0),
    // User-assigned label, e.g. "Martin's MacBook" — display only.
    label: text('label'),
    // JSON string array of transports (e.g. ["platform","hybrid"]).
    transports: text('transports'),
    createdAt: text('createdAt').notNull(),
  },
  (table) => {
    return {
      idxWebauthnCredsUser: index('idx_webauthn_credentials_user').on(table.userId),
    };
  }
);

// Credential policies. One GLOBAL row (`userId IS NULL`) acts as the default
// for everyone; a per-user row (unique on userId) OVERRIDES individual fields —
// each field is resolved independently, so an override only needs to carry the
// fields it wants to change (the rest inherit from global).
//   requiredMethods: which enrolled 2nd factors satisfy login step 2,
//     JSON array of 'totp' | 'webauthn'. Empty = no 2FA required at all.
//     If none of the allowed methods is enrolled, login is blocked with a
//     distinct error so the UI can point to enrollment.
//   gateAmrs: which JWT `amr` values satisfy require2FA (privileged endpoints
//     like config-job submission). Evaluated LIVE per request against this
//     table — admin changes apply immediately to existing sessions.
//   minPasswordLength: minimum characters for any new/reset password.
//   passwordMaxAgeDays / inactiveDisableAfterDays: optional day-counts; NULL =
//     the rule is OFF (no forced rotation / no auto-disable).
//   sessionTimeoutSeconds: optional per-user cap on the global session timeout
//     — a user's sessions expire at min(global, this) so an admin can force a
//     shorter lifetime for one account. NULL = inherit the global setting.
//   allowSessionExtension: whether the user may extend their own session via a
//     2FA revalidation (the web UI "Extend" button). FALSE = hardening kill
//     switch — sessions can never be extended and end at their expiry.
export const credentialPolicies = pgTable('credential_policies', {
  id: text('id').primaryKey(),
  // NULL = the global default policy; otherwise the user id it applies to.
  userId: text('userId').unique(),
  requiredMethods: text('requiredMethods').notNull().default('["totp"]'),
  gateAmrs: text('gateAmrs').notNull().default('["totp"]'),
  minPasswordLength: integer('minPasswordLength'),
  passwordMaxAgeDays: integer('passwordMaxAgeDays'),
  inactiveDisableAfterDays: integer('inactiveDisableAfterDays'),
  sessionTimeoutSeconds: integer('sessionTimeoutSeconds'),
  allowSessionExtension: boolean('allowSessionExtension'),
  updatedAt: text('updatedAt').notNull(),
});

// Notification center (see workers/notifications.ts + routes/notifications.ts).
// One row per distinct event. `dedupeKey` is the stable identity of an ongoing
// condition (e.g. "device-status:<deviceId>:offline") — while the condition
// persists, re-emissions UPSERT the existing row (occurrences++, lastSeenAt)
// instead of creating new ones; when it clears, the worker auto-resolves the
// row. One-off events (plan failed, plugin push) use a unique key and stay
// until acknowledged/closed or swept by retention.
export const notifications = pgTable(
  'notifications',
  {
    id: text('id').primaryKey(),
    // Stable identity of the condition — see dedupeKey above. NULL for rows
    // that can never recur (one-shot events).
    dedupeKey: text('dedupeKey'),
    // info | warning | critical
    severity: text('severity').notNull().default('info'),
    // Source category: system (API itself) | device (mirrored from a device's
    // state/telemetry) | plugin (pushed by a plugin via POST /plugin/notifications).
    source: text('source').notNull().default('system'),
    // Alert family for security-alert routing (NOTIFICATION_KINDS in notifications.ts).
    // NULL for everything that is not a stamping security emitter.
    kind: text('kind'),
    // The plugin instance that produced the notification (null for system/device).
    pluginId: text('pluginId'),
    // Device the notification relates to, when known.
    deviceId: text('deviceId'),
    title: text('title').notNull(),
    message: text('message').notNull().default(''),
    // JSON object with structured details (e.g. {from:'online',to:'offline'}).
    context: text('context'),
    createdAt: text('createdAt').notNull(),
    lastSeenAt: text('lastSeenAt').notNull(),
    occurrences: integer('occurrences').notNull().default(1),
    // open | acknowledged | resolved | closed. Open = counts toward the badge;
    // acknowledged = user saw it (stays in the list, no badge); resolved = the
    // condition cleared on its own (worker) or was dismissed as fixed; closed =
    // manually removed from view.
    status: text('status').notNull().default('open'),
    acknowledgedBy: text('acknowledgedBy'),
    acknowledgedAt: text('acknowledgedAt'),
    resolvedAt: text('resolvedAt'),
  },
  (table) => {
    return {
      // One live row per dedupe key — the upsert target. UNIQUE + partial so
      // resolved/closed rows never block a new occurrence of the same condition,
      // and only unresolved rows participate in dedup (matches initDb DDL).
      idxNotificationsDedupeKey: uniqueIndex('idx_notifications_dedupe_key')
        .on(table.dedupeKey)
        .where(sql`"status" IN ('open', 'acknowledged') AND "dedupeKey" IS NOT NULL`),
      idxNotificationsStatusCreated: index('idx_notifications_status_created').on(
        table.status,
        table.createdAt
      ),
      idxNotificationsDeviceId: index('idx_notifications_device_id').on(table.deviceId),
    };
  }
);

// Per-user notification preferences (fine-grained filtering of what shows up
// in the bell + dropdown). One row per user; missing row = defaults.
export const notificationPrefs = pgTable(
  'notification_prefs',
  {
    userId: text('userId').primaryKey(),
    // JSON object mapping source category -> allowed severities, e.g.
    // {"system":["info","warning","critical"],"device":[...],"plugin":[...]}.
    // A severity absent from a source's list is hidden for that user.
    visibility: text('visibility').notNull().default('{}'),
    updatedAt: text('updatedAt').notNull(),
  }
);

// Notification SENDER channels — one row per configured delivery endpoint
// (an SMTP account, a webhook URL, a Telegram chat, …). The API owns ALL of
// this metadata; the actual transport is a notification-sender plugin
// (capability 'notificationSender') resolved via `pluginId`. `config` holds
// the NON-SECRET fields declared by the plugin's channel catalog (validated
// against it on write); credentials live in the pluggable secrets provider,
// referenced by `secretId` and decrypted on demand at dispatch time — never
// stored here. See notificationDispatch.ts for the delivery path.
export const notificationChannels = pgTable(
  'notification_channels',
  {
    id: text('id').primaryKey(),
    // User-facing name (e.g. "Ops team email") — shown in rule pickers + UI.
    name: text('name').notNull(),
    // The notification-sender plugin that delivers this channel type.
    pluginId: text('pluginId').notNull(),
    // Channel-type id from the plugin's catalog (e.g. 'smtp', 'webhook').
    channelType: text('channelType').notNull(),
    enabled: boolean('enabled').notNull().default(true),
    // JSON object of non-secret config fields (validated against the
    // plugin-declared field schema at write time).
    config: text('config').notNull().default('{}'),
    // Bound secret id (secrets table) carrying this channel's credentials,
    // or NULL when the channel type needs none.
    secretId: text('secretId'),
    // Personal-channel owner (users.id), or NULL for a SHARED channel visible
    // to everyone. Personal channels are only listed/managed by their owner and
    // are the fan-out targets of rule audiences (see notification_rules.audience).
    ownerId: text('ownerId'),
    createdAt: text('createdAt').notNull(),
    updatedAt: text('updatedAt').notNull(),
  },
  (table) => {
    return {
      idxNotificationChannelsPlugin: index('idx_notification_channels_plugin').on(table.pluginId),
      idxNotificationChannelsOwner: index('idx_notification_channels_owner').on(table.ownerId),
    };
  }
);

// Notification RULES — which notifications fire where. A rule is a filter over
// the notification center (severity, source, device tags/vendors/types,
// title/message regex) plus the target channels and the message templates.
// Evaluation happens in JS at dispatch time (notificationDispatch.ts), so the
// filter is stored as one JSON document — same shape convention as automations'
// trigger/action blocks. `channelIds` references notification_channels rows;
// a rule with no matching channel simply never delivers.
export const notificationRules = pgTable(
  'notification_rules',
  {
    id: text('id').primaryKey(),
    name: text('name').notNull(),
    enabled: boolean('enabled').notNull().default(true),
    // JSON filter document (see NotificationRuleFilter in notificationDispatch.ts):
    // { severities?, sources?, deviceTags?, vendors?, deviceTypes?, titleRegex?,
    // messageRegex? } — all optional; absent = no constraint on that dimension.
    filter: text('filter').notNull().default('{}'),
    // JSON string array of notification_channels ids this rule delivers to.
    channelIds: text('channelIds').notNull().default('[]'),
    // WHO the rule targets (see NotificationRuleAudience in
    // notificationDispatch.ts): { type: 'all' } (default — everyone, shared
    // channels only) | { type:'roles', roleNames:[…] } | { type:'users',
    // userIds:[…] }, plus optional fanOutTypes: channel types delivered to each
    // audience member's PERSONAL channels of those types. Absent/empty = no
    // per-user fan-out (shared channels fire for everyone, as before).
    audience: text('audience').notNull().default('{"type":"all"}'),
    // {{token}} templates rendered per firing (see renderNotificationTemplate).
    titleTemplate: text('titleTemplate').notNull(),
    bodyTemplate: text('bodyTemplate').notNull().default(''),
    // Minimum seconds between two deliveries of THIS rule (any severity) —
    // checked against notification_deliveries. 0 = no cooldown.
    cooldownSec: integer('cooldownSec').notNull().default(300),
    createdAt: text('createdAt').notNull(),
    updatedAt: text('updatedAt').notNull(),
  }
);

// Notification DELIVERY audit log — one row per (rule, channel) delivery
// attempt. Powers the UI's "last delivery" status, the rule cooldown check,
// and debugging of failed senders. Pruned by age like other logs.
export const notificationDeliveries = pgTable(
  'notification_deliveries',
  {
    id: text('id').primaryKey(),
    // NULL for manual "Send test" deliveries (no rule involved).
    ruleId: text('ruleId'),
    channelId: text('channelId').notNull(),
    // The notification row that triggered this delivery (null for test sends).
    notificationId: text('notificationId'),
    // sent | failed
    status: text('status').notNull(),
    // Human-readable failure reason (plugin error / transport error), null on success.
    error: text('error'),
    sentAt: text('sentAt').notNull(),
  },
  (table) => {
    return {
      idxNotificationDeliveriesRule: index('idx_notification_deliveries_rule').on(table.ruleId, table.sentAt),
      idxNotificationDeliveriesChannel: index('idx_notification_deliveries_channel').on(table.channelId, table.sentAt),
      // Delivery-log prune time axis (DELETE WHERE sentAt < cutoff); the composites can't serve it.
      idxNotificationDeliveriesSentAt: index('idx_notification_deliveries_sent_at').on(table.sentAt),
    };
  }
);

// Per-user UI preferences (navigation order + hidden pages). One row per user;
// missing row = defaults. Values are ADDITIVE over the webapp's NAV_ITEMS —
// only paths that exist in the client are honored, so adding/removing a page
// later needs no migration here.
export const userPreferences = pgTable(
  'user_preferences',
  {
    userId: text('userId').primaryKey(),
    // JSON array of nav path strings (e.g. ["/devices","/networks"]) in the
    // user's chosen order. Paths absent from NAV_ITEMS are ignored on merge.
    navOrder: text('navOrder').notNull().default('[]'),
    // JSON array of nav path strings the user has hidden from the sidebar.
    hiddenPages: text('hiddenPages').notNull().default('[]'),
    // Timezone for date/time display. 'browser' (or NULL) = use the browser's
    // local timezone; otherwise an IANA identifier like "Europe/Berlin" or "UTC".
    timezone: text('timezone'),
    // Date/time format preset: 'locale' (default, locale-aware), 'iso', 'us', 'eu'.
    dateFormat: text('dateFormat').notNull().default('locale'),
    // When true, append a short timezone label in parentheses after each
    // rendered timestamp, e.g. "19.09.2026 20:55 (CEST)".
    showTzSuffix: boolean('showTzSuffix').notNull().default(false),
    updatedAt: text('updatedAt').notNull(),
  }
);

// ---------------------------------------------------------------------------
// Documented hosts — a USER-MAINTAINED inventory (the "Hosts documentation"
// page). Unlike the normalized `hosts` table (live ARP/NDP/DHCP observations,
// swept after 24h), these rows are permanent records: one or more DNS names,
// an optional friendly name + description, an optional site/layer placement,
// and one or more IP addresses each with an optional MAC and network label.
// The API cross-references the live `hosts` table at read time to mark a
// documented host as "discovered" (a matching MAC or IP was observed recently)
// — later used for change detection such as MAC changes on known hosts.
export const documentedHosts = pgTable(
  'documented_hosts',
  {
    id: text('id').primaryKey(),
    // JSON string array of DNS names / FQDNs (validated RFC1123, lowercase).
    // The FIRST entry is the primary name — display label + import match key.
    dnsNames: text('dnsNames').notNull().default('[]'),
    friendlyName: text('friendlyName'),
    description: text('description'),
    // Optional placement (NULL = unassigned) — same registries as devices.
    siteId: text('siteId'),
    layerId: text('layerId'),
    // User-assigned free-form tags (same data basis as devices.tags, e.g. "vm",
    // "lab") — JSON string array; also auto-applied from a matching device on
    // inventory import when the host has none yet.
    tags: text('tags').notNull().default('[]'),
    // Additional known MAC addresses of this host (JSON string array, colon form)
    // — e.g. rotated container MACs or randomized client MACs synced from the live
    // inventory by the import wizard (macSyncPolicy='add'). The PRIMARY/expected
    // MAC per address lives in documented_host_ips.mac; these are extra identities
    // used for discovery + import matching so a re-keyed host stays one row.
    macs: text('macs').notNull().default('[]'),
    // User-maintained lifecycle flag: true = the host is in active use, false =
    // stale/retired (the row stays documented but is visually dimmed). Default
    // TRUE — every new or imported host starts active.
    isActive: boolean('isActive').notNull().default(true),
    createdAt: text('createdAt').notNull(),
    updatedAt: text('updatedAt').notNull(),
  },
  (table) => {
    return {
      idxDocumentedHostsSite: index('idx_documented_hosts_site').on(table.siteId),
      idxDocumentedHostsLayer: index('idx_documented_hosts_layer').on(table.layerId),
    };
  }
);

// One documented IP address of a documented host. `mac` is the DOCUMENTED (expected)
// MAC — auto-filled from live observations in the webapp but user-overridable; it
// is what future change-detection compares against. `networkLabel` references a
// known network by its canonical identity (subnet CIDR / "VLAN <id>" / interface
// name, see mergeNetworkRows) or holds a free-form label for networks not yet in
// the inventory — resolved to display data at read time.
export const documentedHostIps = pgTable(
  'documented_host_ips',
  {
    id: text('id').primaryKey(),
    hostId: text('hostId').notNull(),
    // Bare IPv4/IPv6 literal (validated; DNS names live on the parent row).
    address: text('address').notNull(),
    // Documented MAC ("aa:bb:cc:dd:ee:ff", lowercase); NULL = unknown.
    mac: text('mac'),
    networkLabel: text('networkLabel'),
    // VLAN id the address lives in (auto-filled from the inventory when known).
    vlanId: integer('vlanId'),
    createdAt: text('createdAt').notNull(),
  },
  (table) => {
    return {
      uqDocumentedHostIps: uniqueIndex('uq_documented_host_ips').on(table.hostId, table.address),
      idxDocumentedHostIpsMac: index('idx_documented_host_ips_mac').on(table.mac),
      idxDocumentedHostIpsAddress: index('idx_documented_host_ips_address').on(table.address),
    };
  }
);

// ---------------------------------------------------------------------------
// Documented networks — a USER-MAINTAINED network inventory (the "Networks
// documentation" page). The documented-network counterpart of documented_hosts:
// permanent records of what SHOULD exist on the network, cross-referenced at
// read time against the live `networks` table (merged logical networks) to
// mark a documented network as "discovered". Unlike hosts there is NO child
// table — subnets/gateways/DNS servers are JSON arrays because no per-subnet
// attributes exist (hosts need one row per address for its MAC + VLAN).
export const documentedNetworks = pgTable(
  'documented_networks',
  {
    id: text('id').primaryKey(),
    // Primary label / identity of the network ("VLAN 30", "198.51.100.0/16",
    // "Mgmt LAN"). UNIQUE (case-insensitive uniqueness enforced at the API
    // layer) — makes import matching deterministic and prevents duplicate rows
    // (the merge endpoint still handles subnet-overlap duplicates that carry
    // different names).
    name: text('name').notNull(),
    // JSON string array of validated CIDR blocks ("198.51.100.0/16", "fd00::/64").
    // May be empty — a name-only row (e.g. "VLAN 30" before the subnet is
    // known) mirrors the live inventory's VLAN-only/SSID groups.
    subnets: text('subnets').notNull().default('[]'),
    // VLAN id when the network lives in one (null = unknown / not VLAN-based).
    vlanId: integer('vlanId'),
    // JSON string arrays of bare IP literals — dual-stack networks carry both
    // families. Purely user-maintained (not observable from live inventory).
    gateways: text('gateways').notNull().default('[]'),
    dnsServers: text('dnsServers').notNull().default('[]'),
    ntpServers: text('ntpServers').notNull().default('[]'),
    friendlyName: text('friendlyName'),
    description: text('description'),
    // Optional placement (NULL = unassigned) — same registries as devices.
    siteId: text('siteId'),
    layerId: text('layerId'),
    // User-assigned free-form tags (same data basis as devices.tags).
    tags: text('tags').notNull().default('[]'),
    // Lifecycle flag: true = in active use, false = stale/retired (dimmed).
    isActive: boolean('isActive').notNull().default(true),
    createdAt: text('createdAt').notNull(),
    updatedAt: text('updatedAt').notNull(),
  },
  (table) => {
    return {
      // Name uniqueness — the identity key of a documented network. Case-
      // INSENSITIVE uniqueness is enforced at the API layer (the router compares
      // with toLowerCase() and returns 409); every write goes through that check.
      uqDocumentedNetworksName: uniqueIndex('uq_documented_networks_name').on(table.name),
      idxDocumentedNetworksSite: index('idx_documented_networks_site').on(table.siteId),
      idxDocumentedNetworksLayer: index('idx_documented_networks_layer').on(table.layerId),
    };
  }
);

// Central file repository (see src/fileRepo.ts + src/fileRepoBroker.ts). The API
// owns ALL metadata here; the BYTES live either on the api-local volume (legacy,
// `providerId` null) or in a file-repo plugin (capability `fileRepo`) named by
// `providerId`. Content identity is sha256 — it doubles as the content-addressed
// key inside a provider. `storagePath` is RELATIVE to the repo root and
// human-readable (`<category>/<YYYY-MM-DD>/<name>`) for local-volume rows; for
// provider-backed rows it records where the bytes would have lived (informational).
export const repoFiles = pgTable(
  'repo_files',
  {
    id: text('id').primaryKey(),
    // Original file name as uploaded (e.g. "debian-12.8.0-amd64-netinst.iso").
    name: text('name').notNull(),
    // Open category set, e.g. 'iso' | 'firmware' | 'config-backup' | 'script' | 'other'.
    category: text('category').notNull().default('other'),
    sizeBytes: bigint('sizeBytes', { mode: 'number' }).notNull().default(0),
    // SHA-256 hex of the stored content (integrity + dedupe; provider blob key).
    sha256: text('sha256').notNull(),
    // Relative path under the repo root (category/date/name) — human-readable.
    storagePath: text('storagePath').notNull(),
    // Username that uploaded it (null for plugin uploads without a user context).
    uploadedBy: text('uploadedBy'),
    createdAt: text('createdAt').notNull(),
    // The file-repo PLUGIN id that stores this file's bytes (capability `fileRepo`).
    // NULL = legacy row on the api-local volume (FILE_REPO_PATH) — read path falls
    // back to local storage. Set for every new upload when a provider is online.
    providerId: text('providerId'),
    // Retention policy governing this file's lifetime (repo_retention_policies.id).
    // NULL = NO policy → the file is kept FOREVER (the retention worker only ever
    // touches rows that carry a policy id — see workers/fileRepoRetention.ts).
    retentionPolicyId: text('retentionPolicyId'),
    // Flat feature tags (e.g. 'log-rules', 'threat-intel') — pure metadata for
    // grouping/filtering in the Files page and by plugins. NEVER part of
    // storagePath or blob keys, so it stays portable across filesystem/S3/cloud
    // file-repo backends (no folder structure).
    tags: text('tags').array().notNull().default([]),
  },
  (table) => {
    return {
      uqRepoFilesSha256: uniqueIndex('uq_repo_files_sha256').on(table.sha256),
      idxRepoFilesCategory: index('idx_repo_files_category').on(table.category),
      idxRepoFilesProvider: index('idx_repo_files_provider').on(table.providerId),
      idxRepoFilesRetentionPolicy: index('idx_repo_files_retention_policy').on(table.retentionPolicyId),
      idxRepoFilesTags: index('idx_repo_files_tags').using('gin', table.tags),
    };
  }
);

// Retention lifecycle templates for repo files (see src/fileRepoRetention.ts).
// A policy controls how long its ASSIGNED files are kept — two optional
// dimensions, both enforced by the hourly retention worker:
//   - maxAgeDays          → delete files older than this many days
//   - keepLatestPerDevice → per device key (name before "__", else name minus
//                           extension), keep only the newest N matching files
// A file with NO assigned policy is kept forever — policies never match
// implicitly, they are ASSIGNED (explicitly in the UI or automatically at
// plugin-upload time via the default-policy setting). `category`/`namePattern`
// describe WHICH files a policy is meant for: they gate the automatic default
// assignment and the bulk "apply to matching files" backfill — never the sweep.
export const repoRetentionPolicies = pgTable(
  'repo_retention_policies',
  {
    id: text('id').primaryKey(),
    name: text('name').notNull(),
    description: text('description'),
    // Exact category slug this policy applies to (null = any category).
    category: text('category'),
    // JS regex source matched against the file NAME (null = any name).
    namePattern: text('namePattern'),
    // Delete files older than this many days (null/0 = no age limit).
    maxAgeDays: integer('maxAgeDays'),
    // Per device key, keep only the newest N matching files (null/0 = no count limit).
    keepLatestPerDevice: integer('keepLatestPerDevice'),
    enabled: boolean('enabled').notNull().default(true),
    createdAt: text('createdAt').notNull(),
    updatedAt: text('updatedAt').notNull(),
  },
  (table) => {
    return {
      uqRepoRetentionPoliciesName: uniqueIndex('uq_repo_retention_policies_name').on(table.name),
    };
  }
);

// Audit trail for repo file usage — "which file was used, for what device, when".
// Written by plugins (via the internal /plugin/files/:id/use route) and by the
// API on download. Kept after a file is deleted (references it by id).
export const repoFileUses = pgTable(
  'repo_file_uses',
  {
    id: text('id').primaryKey(),
    fileId: text('fileId').notNull(),
    // The device the file was used on, when known (null for plain downloads).
    deviceId: text('deviceId'),
    // Free-form context (e.g. "installed as VM disk", "firmware update").
    note: text('note'),
    // Username or plugin id that triggered the use (null = unknown).
    usedBy: text('usedBy'),
    createdAt: text('createdAt').notNull(),
  },
  (table) => {
    return {
      idxRepoFileUsesFile: index('idx_repo_file_uses_file').on(table.fileId),
      idxRepoFileUsesDevice: index('idx_repo_file_uses_device').on(table.deviceId),
    };
  }
);

// Stored UNM backups (see src/backup.ts + routes/backups.ts). A backup is a
// section-based JSON archive (gzipped, `.unmbak.gz`) of this instance's own
// database — NOT device config files. The BYTES live either on the api-local
// volume (`source='local'`, `providerId` NULL → `${BACKUP_PATH}/<id>.unmbak.gz`)
// or in a file-repo plugin (`source='repo'`, content-addressed by sha256).
// Multi-instance note: several file-repo INSTANCES can be registered at once
// (plugin id `<base-uuid>:<instanceId>`); `providerId` binds the backup to
// EXACTLY ONE of them and is resolved strictly — never with fallback to a
// sibling instance.
export const backups = pgTable(
  'backups',
  {
    id: text('id').primaryKey(),
    // Human label (e.g. "prod before cutover"). Defaults to the scope + date.
    name: text('name').notNull(),
    // Preset that produced this backup ('config' | 'planned' | 'all') — display
    // only; `sections` is authoritative for what the archive actually holds.
    scope: text('scope').notNull().default('all'),
    // JSON string array of section keys present in the archive (see backup.ts
    // BACKUP_SECTIONS). Drives restore preview + per-section apply selection.
    sections: text('sections').notNull().default('[]'),
    sizeBytes: bigint('sizeBytes', { mode: 'number' }).notNull().default(0),
    // SHA-256 hex of the archive bytes — integrity check on download AND the
    // content-addressed blob key inside a file-repo provider.
    sha256: text('sha256').notNull(),
    // Where the bytes live: 'local' = api volume (BACKUP_PATH), 'repo' = plugin.
    source: text('source').notNull().default('local'),
    // File-repo PLUGIN id holding the bytes (capability `fileRepo`). NULL for
    // local-volume backups. Full instance id when multiple instances exist.
    providerId: text('providerId'),
    // Retention template applied to this backup (NULL = keep forever — same
    // contract as repo_files.retentionPolicyId).
    retentionPolicyId: text('retentionPolicyId'),
    // Automation that created this backup (producer key) — null = manual.
    automationId: text('automationId'),
    // Picker-created backups: secret holding the envelope passphrase.
    secretsPassphraseSecretId: text('secretsPassphraseSecretId'),
    createdAt: text('createdAt').notNull(),
  },
  (table) => {
    return {
      idxBackupsSource: index('idx_backups_source').on(table.source, table.providerId),
      idxBackupsRetentionPolicy: index('idx_backups_retention_policy').on(table.retentionPolicyId),
    };
  }
);

// Replication targets — one-way sync peers of this UNM instance (see
// routes/backups.ts /replication/* + workers/replication.ts). A target is
// another UNM API reachable over HTTP; the peer authenticates with a long-lived
// bearer token that carries `instance:backup`. Direction 'push' = THIS instance
// exports and sends to the peer's POST /replication/inbound; 'pull' = this
// instance fetches the peer's GET /replication/export and applies it locally.
export const replicationTargets = pgTable(
  'replication_targets',
  {
    id: text('id').primaryKey(),
    // Human label (e.g. "prod").
    name: text('name').notNull(),
    // Peer API base URL, e.g. https://unm.example.com/v1 — must already include
    // the /v1 prefix; the sync job appends /replication/inbound or
    // /replication/export to it.
    baseUrl: text('baseUrl').notNull(),
    // Bearer token presented to the peer (plaintext — DB access already implies
    // admin trust; revisit with envelope encryption later).
    token: text('token').notNull(),
    direction: text('direction').notNull().default('push'),
    enabled: boolean('enabled').notNull().default(true),
    // Scheduled sync cadence in minutes. NULL = manual-only (Sync now button).
    intervalMinutes: integer('intervalMinutes'),
    // JSON string array of system_settings keys to EXCLUDE from the settings
    // section during sync — stack-dependent values that must stay per-instance
    // (instanceName, updateFeedUrl, …). Defaults are applied at creation time.
    excludeKeys: text('excludeKeys').notNull().default('[]'),
    // JSON string array of backup sections to sync; NULL/empty = all portable
    // sections. Lets a target carry only what it needs — e.g. a RADIUS failover
    // slave uses ["radius"] (+ the secrets envelope when includeSecrets is on).
    sections: text('sections'),
    // Ship the passphrase-encrypted `secrets` section too (NAS shared secrets,
    // device credentials, …). Push direction only — wrapping needs a passphrase
    // that lives on THIS instance's target row. Requires secretsPassphrase.
    includeSecrets: boolean('includeSecrets').notNull().default(false),
    // Passphrase for the secrets envelope (plaintext in DB like `token` — peer
    // trust already implies admin; never returned by list responses). Used to
    // wrap on push and passed to the peer's /replication/inbound for unwrapping.
    secretsPassphrase: text('secretsPassphrase'),
    lastSyncAt: text('lastSyncAt'),
    // 'ok' | 'error' — plus the human-readable failure in `lastError`.
    lastSyncStatus: text('lastSyncStatus'),
    lastError: text('lastError'),
    // JSON report of the last sync (per-section created/updated counts, or the
    // peer's error envelope) — rendered on the Backups page.
    lastReport: text('lastReport').notNull().default('{}'),
    createdAt: text('createdAt').notNull(),
  },
  (table) => {
    return {
      idxReplicationTargetsEnabled: index('idx_replication_targets_enabled').on(table.enabled),
    };
  }
);

// Add index for config_jobs
// Note: Drizzle's index definition inside the table definition is 
// usually the best way to handle this. I'll add it to configJobs.

// ── CVE vulnerability tracking (Security page) ───────────────────────────────
// One row per installed package as reported by a plugin's `installedPackages`
// metric — the fleet-wide BOM (bill of materials) the CVE worker matches
// advisories against. Same upsert-per-poll + delete-on-absent lifecycle as
// containers: an uninstalled package must vanish on the next poll, not linger
// until the 24h sweep. PK is (device, plugin, component, componentName, name)
// so two plugins watching one device keep separate rows AND the same package
// can exist at different versions in the host and in each container; a device
// without package data contributes no rows. Swept like other inventory.
export const devicePackages = pgTable(
  'device_packages',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // BOM component type: 'host' (the OS the plugin monitors directly) or
    // 'container' (software inside a container, probed via exec). Part of the PK.
    component: text('component').notNull().default('host'),
    // Component identity for non-host rows (the container name); '' for host rows.
    componentName: text('componentName').notNull().default(''),
    // Package name as reported (e.g. "openssl", "nginx", "node").
    name: text('name').notNull(),
    // Installed version string, verbatim ("1.1.1n-0ubuntu3.9", "2.4.5-r0", …).
    // NULL = unversioned (e.g. a binary with no readable version) — the CVE
    // worker treats it as "any version" for matching purposes.
    version: text('version'),
    // Ecosystem tag used to pick the advisory source + version comparator:
    // 'debian' | 'alpine' | 'npm' | … (plugins emit what their OS/package
    // manager is; the worker maps it onto provider ecosystems).
    ecosystem: text('ecosystem').notNull().default('unknown'),
    // Plugin-specific details (JSON object) stored verbatim.
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkDevicePackages: primaryKey({
        name: 'device_packages_pkey',
        columns: [table.deviceId, table.pluginId, table.component, table.componentName, table.name],
      }),
      idxDevicePackagesDevice: index('idx_device_packages_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxDevicePackagesCollectedAt: index('idx_device_packages_collected_at').on(table.collectedAt),
    };
  }
);

// One row per known advisory for a (ecosystem, package) pair — the fleet-wide
// vulnerability knowledge base. Worker-managed ONLY (never written by plugins):
// fetched from an OSINT provider (OSV.dev today; commercial providers later via
// the CveProvider interface), upserted on every fetch cycle and pruned for
// packages no longer installed anywhere in the fleet. NOT swept — advisories
// are global knowledge, not per-device inventory. `affectedRanges` is a JSONB
// array of { type: 'lt'|'gt', version } bounds (OSV "events" normalized): a
// package version matches when it falls inside any [introduced, fixed) range.
export const cveAdvisories = pgTable(
  'cve_advisories',
  {
    // Provider ecosystem tag ('DEBIAN', 'ALPINE_LINUX', 'npm', …). Part of the
    // PK — the same package name can carry different advisories per ecosystem.
    ecosystem: text('ecosystem').notNull(),
    packageName: text('packageName').notNull(),
    // Advisory id (e.g. "CVE-2024-1234", "GHSA-xxxx"). One row per advisory —
    // a package with several CVEs gets one row each, all sharing the ranges.
    id: text('id').notNull(),
    // CVSS base score 0–10 (null = unscored / provider gave none).
    severityScore: doublePrecision('severityScore'),
    // Derived bucket for cheap filtering/sorting: 'critical' | 'high' |
    // 'medium' | 'low' | 'unknown' — computed from the score at ingest.
    severityRank: text('severityRank').notNull().default('unknown'),
    // Affected version ranges (JSONB): [{ type: 'lt'|'gt', version }] — OSV
    // "events" normalized to bounds. Matching is done in TS (cve/match.ts),
    // not SQL, so the shape stays provider-flexible.
    affectedRanges: jsonb('affectedRanges').notNull().default([] as unknown[]),
    // Human summary of the vulnerability (first paragraph / description).
    summary: text('summary'),
    // Canonical advisory URL (NVD/GHSA/OSV page) for the UI's "details" link.
    url: text('url'),
    publishedAt: text('publishedAt'),
    // Provider id that last wrote this row ('osv' today).
    provider: text('provider').notNull().default('osv'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkCveAdvisories: primaryKey({
        name: 'cve_advisories_pkey',
        columns: [table.ecosystem, table.packageName, table.id],
      }),
      idxCveAdvisoriesPkg: index('idx_cve_advisories_pkg').on(table.ecosystem, table.packageName),
    };
  }
);

// One row per (component × vulnerable package) match — the join of
// device_packages with cve_advisories computed by the CVE worker on every fetch
// cycle. This is what the Security page renders: which devices/containers are
// exposed to which CVEs, at what severity. Recomputed WHOLESALE each beat
// (delete-all + re-insert per device set) — the table is a pure derived view and
// must never drift from its inputs. Swept like other inventory so offline
// devices drop out of the views.
export const deviceCves = pgTable(
  'device_cves',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Denormalized from device_packages — which component carries the match
    // ('host' or a specific container), so the UI can say "nginx in mailcow".
    component: text('component').notNull().default('host'),
    componentName: text('componentName').notNull().default(''),
    ecosystem: text('ecosystem').notNull(),
    packageName: text('packageName').notNull(),
    cveId: text('cveId').notNull(),
    // The installed version that matched (denormalized for display).
    installedVersion: text('installedVersion'),
    severityScore: doublePrecision('severityScore'),
    severityRank: text('severityRank').notNull().default('unknown'),
    summary: text('summary'),
    url: text('url'),
    // Provider-specific details (JSON object) stored verbatim.
    extra: text('extra').notNull().default('{}'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkDeviceCves: primaryKey({
        name: 'device_cves_pkey',
        columns: [table.deviceId, table.pluginId, table.component, table.componentName, table.ecosystem, table.packageName, table.cveId],
      }),
      idxDeviceCvesDevice: index('idx_device_cves_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxDeviceCvesCollectedAt: index('idx_device_cves_collected_at').on(table.collectedAt),
    };
  }
);

// ── Actions & Schedules (automation engine) ──────────────────────────────────
// ITTT-style rules: "IF <trigger> THEN <action…>". A rule is a list of trigger
// blocks AND a list of action blocks; the leader-gated automation worker
// (workers/automations.ts) evaluates triggers on every tick and runs the
// actions sequentially when one fires. Trigger/action shapes are validated in
// automations/types.ts — the DB stores them as opaque JSON TEXT so new block
// types can be added without a migration. See routes/automations.ts for the API.

export const automations = pgTable(
  'automations',
  {
    id: text('id').primaryKey(),
    name: text('name').notNull(),
    description: text('description'),
    enabled: boolean('enabled').notNull().default(true),
    // JSON array of trigger blocks (≥1): schedule | metric | log | deviceStatus | flow | containerLog.
    triggers: text('triggers').notNull().default('[]'),
    // JSON array of action blocks (≥1): intent | webhook | notification | internal.
    actions: text('actions').notNull().default('[]'),
    // Minimum seconds between two firings of this rule (event-trigger throttle).
    cooldownSec: integer('cooldownSec').notNull().default(0),
    // ISO timestamp of the most recent firing (any trigger) — drives cooldown.
    lastFiredAt: text('lastFiredAt'),
    createdBy: text('createdBy'),
    createdAt: text('createdAt').notNull(),
    updatedAt: text('updatedAt').notNull(),
  },
  (table) => {
    return {
      idxAutomationsEnabled: index('idx_automations_enabled').on(table.enabled),
    };
  }
);

// One row per rule firing — the audit trail behind the "Runs" view. `status`
// is 'succeeded' when every action succeeded, 'failed' when none did and
// 'partial' for mixed outcomes; `planIds` links intent actions to their plans.
export const automationRuns = pgTable(
  'automation_runs',
  {
    id: text('id').primaryKey(),
    automationId: text('automationId').notNull(),
    // ISO timestamp of the firing instant (denormalized for cheap retention sweeps).
    firedAt: text('firedAt').notNull(),
    // Which trigger block fired (free TEXT — any TriggerBlock type).
    triggerType: text('triggerType').notNull(),
    // Trigger context at firing time (JSON): device/metric/log details for display.
    context: text('context').notNull().default('{}'),
    status: text('status').notNull().default('succeeded'),
    error: text('error'),
    // Non-fatal advisory from a firing (e.g. dangling retention policy) —
    // run still succeeded; shown alongside the result in the Runs view.
    warning: text('warning'),
    // JSON array of plan ids created by intent actions ([] when none).
    planIds: text('planIds').notNull().default('[]'),
  },
  (table) => {
    return {
      idxAutomationRunsAutomationId: index('idx_automation_runs_automation_id').on(table.automationId),
      idxAutomationRunsFiredAt: index('idx_automation_runs_fired_at').on(table.firedAt),
    };
  }
);

// Per-trigger evaluation state (JSON) — e.g. log-trigger watermarks and the
// sustained-condition window of metric triggers. Keyed by (rule, trigger block,
// state key) so each trigger keeps its own bookkeeping independently.
export const automationState = pgTable(
  'automation_state',
  {
    automationId: text('automationId').notNull(),
    triggerId: text('triggerId').notNull(),
    stateKey: text('stateKey').notNull(),
    value: text('value').notNull().default('{}'),
    updatedAt: text('updatedAt').notNull(),
  },
  (table) => {
    return {
      pkAutomationState: primaryKey({
        name: 'automation_state_pkey',
        columns: [table.automationId, table.triggerId, table.stateKey],
      }),
    };
  }
);

// ── WLAN SSID surface (phase 0) ───────────────────────────────────────────────
// Canonical WLAN configuration imported from LANCOM WLC controllers, shown
// read-only in the UI. wlan_imports keeps the full canonical snapshot of every
// import — that snapshot is the drift baseline; wlan_drift_events is the
// append-only per-field diff log. Plain text ids, no FKs (house style — see
// diagnosticRuns).

export const wlanSsids = pgTable(
  'wlan_ssids',
  {
    id: text('id').primaryKey(),
    // Device the WLAN config was imported from — plain text, no FK.
    deviceId: text('deviceId').notNull(),
    // Vendor-stable id: wlan:lancom-lcos:logical-network:<name>.
    vendorSsidId: text('vendorSsidId').notNull(),
    name: text('name').notNull(),
    enabled: boolean('enabled').notNull().default(true),
    hidden: text('hidden'),
    bands: jsonb('bands').$type<string[]>(),
    vlanMode: text('vlanMode'),
    vlanId: integer('vlanId'),
    tunnelMode: text('tunnelMode'),
    security: text('security'),
    wpaVersions: jsonb('wpaVersions').$type<string[]>(),
    // RADIUS profile name; NULL = none.
    radiusProfile: text('radiusProfile'),
    clientIsolation: boolean('clientIsolation'),
    maxClients: integer('maxClients'),
    // RSSI thresholds; NULL = not configured.
    minRssi: integer('minRssi'),
    disassocRssi: integer('disassocRssi'),
    timeframe: text('timeframe'),
    // Name as it appears in the vendor config (pre-normalization).
    rawName: text('rawName'),
    // Unmapped vendor columns; passphrase-like values are stripped before
    // storage and never land here.
    vendorExt: jsonb('vendorExt').$type<Record<string, string>>(),
    // Epoch ms — when an import last wrote this row.
    importedAt: bigint('importedAt', { mode: 'number' }).notNull(),
    // Epoch ms — last change to this row.
    updatedAt: bigint('updatedAt', { mode: 'number' }).notNull(),
  },
  (table) => {
    return {
      // Per-device WLAN views.
      idxWlanSsidsDevice: index('idx_wlan_ssids_device').on(table.deviceId),
      // One row per (device, vendor SSID).
      uqWlanSsidsDeviceVendorSsid: uniqueIndex('uq_wlan_ssids_device_vendor_ssid').on(
        table.deviceId,
        table.vendorSsidId,
      ),
    };
  }
);

// SSID→secret credential binding (plan 2026-12-18-wifi-mobileconfig, Task 4):
// which secrets-provider secret backs each SSID. The secret itself lives ONLY
// in the plugin secrets system (POST /secrets) — this table stores the binding
// and nothing decryptable. Mirrors radius_nas_clients.secretId: validated at
// write time (404 if the referenced secret does not exist), decrypted only at
// use time. ssidKey references wlanSsids.rawName (the broadcast SSID,
// case-sensitive). Plain text ids, no FKs (house style).
export const wlanSsidCredentials = pgTable(
  'wlan_ssid_credentials',
  {
    id: text('id').primaryKey(),
    // The SSID rawName this binding applies to (wlanSsids.rawName).
    ssidKey: text('ssidKey').notNull(),
    // Reference to secrets.id (validated at write time; decrypted only at use).
    secretId: text('secretId').notNull(),
    // 'psk' | 'peap' — resolved to a secret type at assembly time (Task 5).
    credentialType: text('credentialType').notNull(),
    createdAt: text('createdAt').notNull(),
    updatedAt: text('updatedAt').notNull(),
  },
  (table) => {
    return {
      // One binding per SSID — the PUT upsert's conflict target.
      uqWlanSsidCredentialsSsid: uniqueIndex('uq_wlan_ssid_credentials_ssid').on(table.ssidKey),
    };
  }
);

export const wlanRadioProfiles = pgTable(
  'wlan_radio_profiles',
  {
    id: text('id').primaryKey(),
    deviceId: text('deviceId').notNull(),
    name: text('name').notNull(),
    country: text('country'),
    channelProfile: text('channelProfile'),
    mgmtVlanId: integer('mgmtVlanId'),
    clientSteering: text('clientSteering'),
    txPower: text('txPower'),
    bandsEnabled: jsonb('bandsEnabled').$type<string[]>(),
    rawName: text('rawName'),
    vendorExt: jsonb('vendorExt').$type<Record<string, string>>(),
    importedAt: bigint('importedAt', { mode: 'number' }).notNull(),
  },
  (table) => {
    return {
      idxWlanRadioProfilesDevice: index('idx_wlan_radio_profiles_device').on(table.deviceId),
      // One row per (device, profile name).
      uqWlanRadioProfilesDeviceName: uniqueIndex('uq_wlan_radio_profiles_device_name').on(
        table.deviceId,
        table.name,
      ),
    };
  }
);

export const wlanAssignments = pgTable(
  'wlan_assignments',
  {
    id: text('id').primaryKey(),
    deviceId: text('deviceId').notNull(),
    // 'ap' | 'default'.
    targetType: text('targetType').notNull(),
    // AP MAC address, or 'default' when targetType is 'default'.
    targetRef: text('targetRef').notNull(),
    targetLabel: text('targetLabel'),
    profileName: text('profileName').notNull(),
    ssidRefs: jsonb('ssidRefs').$type<string[]>(),
    radioProfileName: text('radioProfileName'),
    apActive: boolean('apActive'),
    importedAt: bigint('importedAt', { mode: 'number' }).notNull(),
  },
  (table) => {
    return {
      idxWlanAssignmentsDevice: index('idx_wlan_assignments_device').on(table.deviceId),
      // One row per (device, target).
      uqWlanAssignmentsDeviceTargetTypeRef: uniqueIndex(
        'uq_wlan_assignments_device_target_type_ref',
      ).on(table.deviceId, table.targetType, table.targetRef),
    };
  }
);

// wlan_imports.drift stores the WlanDriftDiff shape (added[]/removed[]/
// changed[] object arrays + total) from ../wlan/types — the drift engine's
// output, stored as-is. (Task 5 brief ruling; the former count-shaped
// WlanDriftSummary alias was a mislabel — corrected in the final review.)

export const wlanImports = pgTable(
  'wlan_imports',
  {
    id: text('id').primaryKey(),
    deviceId: text('deviceId').notNull(),
    // Epoch ms — when the import ran.
    importedAt: bigint('importedAt', { mode: 'number' }).notNull(),
    // Who triggered the import.
    importedBy: text('importedBy'),
    // 'ok' | 'failed'.
    status: text('status').notNull(),
    counts: jsonb('counts').$type<Record<string, unknown>>(),
    // Full canonical payload of this import — the drift baseline that
    // consecutive snapshots are compared against.
    snapshot: jsonb('snapshot').$type<Record<string, unknown>>(),
    // Drift vs. the previous snapshot: WlanDriftDiff — added[]/removed[]
    // (object identities), changed[] (field-level), total. First import
    // (no baseline) lists everything under added.
    drift: jsonb('drift').$type<WlanDriftDiff>(),
    // Error message for status 'failed'; NULL otherwise.
    error: text('error'),
  },
  (table) => {
    return {
      // Per-device import history, newest first.
      idxWlanImportsDeviceImportedAt: index('idx_wlan_imports_device_imported_at').on(
        table.deviceId,
        table.importedAt.desc(),
      ),
    };
  }
);

// Append-only drift log — a row is written once per detected change (added or
// removed object, or changed field) and never updated.
export const wlanDriftEvents = pgTable(
  'wlan_drift_events',
  {
    id: text('id').primaryKey(),
    // Epoch ms — when the drift was detected.
    tsMs: bigint('tsMs', { mode: 'number' }).notNull(),
    deviceId: text('deviceId').notNull(),
    // wlan_imports row the drift was computed against — plain text, no FK.
    importId: text('importId').notNull(),
    // 'added' | 'removed' | 'changed'.
    kind: text('kind').notNull(),
    // 'ssid' | 'radioProfile' | 'assignment'.
    objectType: text('objectType').notNull(),
    objectName: text('objectName').notNull(),
    // For kind 'changed': the field that differs and its before/after values.
    field: text('field'),
    before: text('before'),
    after: text('after'),
  },
  (table) => {
    return {
      // Per-device drift timeline, newest first.
      idxWlanDriftEventsDeviceTsMs: index('idx_wlan_drift_events_device_ts_ms').on(
        table.deviceId,
        table.tsMs.desc(),
      ),
    };
  }
);

// --- Authoritative DNS zones (DNS page Zones tab) ----------------------------
// One row per zone a DNS-provider plugin reports, as emitted via the canonical
// `dnsZones` metric. Same upsert-per-poll + delete-on-absent + 24h-sweep
// lifecycle as device_dns_entries — but the rows come from the AUTHORITATIVE
// side (vendor zone APIs, e.g. netcup legacy CCP), not from device resolver
// tables. Vendor-agnostic: any plugin advertising DNS zones may emit the key.
export const deviceDnsZones = pgTable(
  'device_dns_zones',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Zone apex, lowercased + trailing dot stripped at ingest (grouping key).
    domain: text('domain').notNull(),
    // SOA serial as TEXT — some vendors use non-numeric serials; the value is
    // an opaque change token (ingest diffs it to emit zone-change events).
    serial: text('serial'),
    ttl: integer('ttl'),
    refresh: integer('refresh'),
    retry: integer('retry'),
    expire: integer('expire'),
    // DNSSEC status as reported by the vendor (e.g. netcup 'signed'/'unsigned').
    dnssec: text('dnssec'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkDnsZones: primaryKey({
        name: 'device_dns_zones_pkey',
        columns: [table.deviceId, table.pluginId, table.domain],
      }),
      idxDnsZonesDevice: index('idx_device_dns_zones_device').on(table.deviceId),
      // Stale-inventory sweep time axis (DELETE WHERE collectedAt < cutoff).
      idxDeviceDnsZonesCollectedAt: index('idx_device_dns_zones_collected_at').on(table.collectedAt),
    };
  }
);

// One record of an authoritative DNS zone, as emitted via the canonical
// `dnsRecords` metric. Identity is (domain, hostname, type, destination) —
// priority/ttl/state are refreshed on conflict (two records sharing the full
// identity key are a vendor duplicate; last-write-wins, same philosophy as
// device_updates kind|name).
export const deviceDnsRecords = pgTable(
  'device_dns_records',
  {
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    // Zone apex the record belongs to (lowercased, trailing dot stripped).
    domain: text('domain').notNull(),
    // Record hostname as configured at the vendor — '@' apex records keep '@'
    // (webapp renders it as the bare zone); lowercased at ingest.
    hostname: text('hostname').notNull(),
    // A, AAAA, CNAME, MX, TXT, SRV, CAA, … (vendor record type, uppercased).
    type: text('type').notNull(),
    // MX/SRV priority — NULL for types without one (A, AAAA, CNAME, TXT…).
    priority: integer('priority'),
    // Target value (address, canonical name, mail exchanger, TXT payload…).
    destination: text('destination').notNull(),
    // Per-record TTL override — NULL = inherit the zone TTL.
    ttl: integer('ttl'),
    // Vendor record state (e.g. netcup 'active'/'disabled'). NULL = no notion.
    state: text('state'),
    // Opaque vendor record id (netcup record `id`) — the precise identity for
    // dnszone.record.update/delete when the caller holds it. Attribute only:
    // NOT part of the dedupe conflict target.
    vendorRecordId: text('vendorRecordId'),
    collectedAt: text('collectedAt').notNull(),
  },
  (table) => {
    return {
      pkDnsRecords: primaryKey({
        name: 'device_dns_records_pkey',
        columns: [table.deviceId, table.pluginId, table.domain, table.hostname, table.type, table.destination],
      }),
      idxDnsRecordsDevice: index('idx_device_dns_records_device').on(table.deviceId),
      idxDeviceDnsRecordsCollectedAt: index('idx_device_dns_records_collected_at').on(table.collectedAt),
    };
  }
);

// Append-only DNS zone change history (Zones tab "recent changes" + retention
// sweep). Events are emitted by the telemetry worker when the dnsZones ingest
// diffs against the previous row set: a zone appearing, its serial moving, or
// it disappearing. Retention: dnsZoneHistoryRetentionDays (Settings, DNS),
// swept hourly by workers/dnsZoneRetention.ts.
export const deviceDnsZoneEvents = pgTable(
  'device_dns_zone_events',
  {
    // Surrogate id — batchedDelete (retention sweep) keys off `id`.
    id: bigint('id', { mode: 'number' }).primaryKey().generatedByDefaultAsIdentity(),
    deviceId: text('deviceId').notNull(),
    pluginId: text('pluginId').notNull(),
    domain: text('domain').notNull(),
    // ISO-8601 TEXT (house convention) — also the dedupe axis: one event per
    // domain per poll at most (unique index below; the telemetry worker emits
    // at most one event per domain per poll by construction).
    detectedAt: text('detectedAt').notNull(),
    // 'appeared' | 'serial-changed' | 'disappeared'.
    kind: text('kind').notNull(),
    // Serial after the change ('serial-changed'/'appeared'); NULL otherwise.
    serial: text('serial'),
    // Serial before the change ('serial-changed'); NULL for appeared/disappeared.
    previousSerial: text('previousSerial'),
  },
  (table) => {
    return {
      // Dedupe axis (was the PK before the surrogate id existed).
      uqDnsZoneEventsDedupe: uniqueIndex('uq_device_dns_zone_events_dedupe').on(
        table.deviceId,
        table.pluginId,
        table.domain,
        table.detectedAt,
      ),
      // Retention sweep time axis (DELETE WHERE detectedAt < cutoff).
      idxDeviceDnsZoneEventsDetectedAt: index('idx_device_dns_zone_events_detected_at').on(table.detectedAt),
    };
  }
);
