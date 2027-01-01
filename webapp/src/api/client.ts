import { emitPlanMutated } from '../planActivityBus';

// API base URL, baked in at build time (Vite inlines VITE_* at build).
// - Unset → "/v1" (relative): the browser calls the API on the SAME origin as
//   the webapp. This is the default for pre-built images and the recommended
//   reverse-proxy layout — one public URL serves UI + API, no CORS needed, and
//   rate limiting sees real client IPs via X-Forwarded-For (docs/REVERSE-PROXY.md).
// - Absolute URL (e.g. http://localhost:3000/v1): cross-origin access, used by
//   the dev setup where the vite server on :8080 talks to the host-run API on
//   :3000. Set via VITE_API_URL at build time.
const BASE = import.meta.env.VITE_API_URL || '/v1';

/** API error that may carry per-field validation messages (e.g. plugin settings). */
export class ApiError extends Error {
  status: number;
  /** Machine-readable error code when the API provides one (e.g. 'no_2fa_enrolled'). */
  code?: string;
  fieldErrors?: Record<string, string>;
  /** Human-readable validation detail lines — present on e.g. automation draft rejections. */
  details?: string[];
  /** Session-credential candidates — present on `credential_selection_required` errors. */
  candidates?: SessionCredentialCandidate[];
  /** Per-key failure list — present on settings import (400) rejections. */
  failures?: { key: string; reason: string }[];
  /** True when the API reports the request is STILL QUEUED despite the error
   *  (CA chain-import transient 502/504 — the import may still complete on the
   *  CA-side retry; treat as "not yet decided", never as a hard failure). */
  requestPending?: boolean;
  constructor(message: string, status: number, fieldErrors?: Record<string, string>, code?: string, candidates?: SessionCredentialCandidate[], details?: string[], failures?: { key: string; reason: string }[], requestPending?: boolean) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.fieldErrors = fieldErrors;
    this.code = code;
    if (candidates) this.candidates = candidates;
    if (details) this.details = details;
    if (failures) this.failures = failures;
    if (requestPending) this.requestPending = requestPending;
  }
}

/** True when `err` is an ApiError carrying HTTP 401 — an expired or missing
 *  two-factor session. Single source of truth for the reauth check: replaced
 *  the identical local copies in Radius.tsx, Plans.tsx (as `isTwoFactorError`)
 *  and CaInvitesPanel.tsx. Foundation for the useReauthAction hook (Task 16). */
export function isReauthError(err: unknown): boolean {
  return err instanceof ApiError && err.status === 401;
}

export interface Secret {
  id: string;
  label: string;
  type: string;
  providerId?: string | null;
  createdAt: string;
  expiresAt?: string;
  username: string;
  /** May this secret be used for an interactive SSH console session? */
  interactiveLoginAllowed?: boolean;
  /** May this secret be used for SFTP file-access sessions? */
  fileAccessAllowed?: boolean;
}

// --- Session credentials (interactive SSH console / SFTP) ---------------------
/** Which kind of interactive session a credential applies to. */
export type SessionPurpose = 'console' | 'filesystem';

/** One secret the caller may use for an interactive session on a device. */
export interface SessionCredentialCandidate {
  id: string;
  label: string | null;
  type: string;
  /** True when this is the caller's own secret (vs. from the shared pool). */
  own: boolean;
}

/** GET /devices/:id/session-credentials response — eligible credentials ordered by
 *  the stored preference; `defaultSecretId` = what would be auto-used (null = prompt). */
export interface SessionCredentialOptions {
  deviceId: string;
  purpose: SessionPurpose;
  candidates: SessionCredentialCandidate[];
  defaultSecretId: string | null;
}

export interface SecretField {
  name: string;
  label: string;
  /** textarea = multi-line (PEM keys, cert bundles). */
  input: 'text' | 'password' | 'select' | 'textarea';
  secret?: boolean;
  required?: boolean;
  options?: string[];
}

export interface SecretType {
  type: string;
  label: string;
  /** True when the provider can create/rotate this type's key material itself (POST /secrets/generate). */
  generatable?: boolean;
  fields: SecretField[];
}

export interface SecretProvider {
  id: string;
  name: string;
  version: string;
  endpoint: string;
  online: boolean;
  secretTypes: SecretType[];
}

export interface LoginResponse {
  challengeToken: string;
  twoFactorRequired: boolean;
  /** True when the user's password has exceeded its max age — force a change right after sign-in. */
  passwordExpired?: boolean;
}

export interface AuthFlow {
  flow: string;
  /** True when the active provider supports passkey (WebAuthn) step-2. */
  supportsPasskey?: boolean;
  /** True when the `passkeyLoginEnabled` setting makes passkey the PRIMARY
   *  sign-in method: usernameless assertion first, password form as fallback. */
  passkeyLogin?: boolean;
  /** Instance display name (global `instanceName` setting) for the window title. */
  instanceName?: string;
}

/** WebAuthn assertion options + nonce for a pending login challenge. */
export interface WebauthnAssertionOptions {
  /** PublicKeyCredentialRequestOptionsJSON — pass straight to navigator.credentials.get(). */
  options: Record<string, unknown>;
  /** Echo back with the assertion response (replay protection). */
  nonce: string;
}

/** WebAuthn registration options + nonce for enrolling a new passkey. */
export interface WebauthnRegistrationOptions {
  /** PublicKeyCredentialCreationOptionsJSON — pass to navigator.credentials.create(). */
  options: Record<string, unknown>;
  /** Echo back with the creation response (attestation is verified against it). */
  nonce: string;
}

/** An enrolled passkey (display metadata only — no key material). */
export interface PasskeyCredential {
  id: string;
  credentialId: string;
  label: string | null;
  transports: string[] | null;
  createdAt: string;
}

export interface AuthRedirect {
  redirectUrl: string;
}

export interface VerifyResponse {
  accessToken: string;
  expiresIn: number;
  username: string;
  roles: string[];
  /** Effective permission set (explicit grants + role-derived). */
  permissions: string[];
}

/** POST /auth/revalidate/challenge response — a pending in-session 2FA challenge. */
export interface RevalidateChallenge {
  challengeToken: string;
  twoFactorRequired: boolean;
  /** True when the caller has an enrolled passkey (the UI may offer it). */
  supportsPasskey?: boolean;
  /** The caller's user id — needed to fetch their own passkey assertion options. */
  userId: string;
}

/** GET /auth/session response — server-computed session expiry + warning lead time. */
export interface SessionInfo {
  /** Unix epoch MILLISECONDS at which the current session expires (server-side, per-user-capped). */
  expiresAt: number;
  /** Effective TTL applied to this session in seconds. */
  ttlSeconds: number;
  /** Warning lead time in seconds (0 = warning disabled). */
  warnSeconds: number;
  /** True when the caller may extend their session at all (policy allows it AND a second factor is enrolled). */
  extensionAllowed: boolean;
}

/** Stores a freshly minted access token (login or in-session revalidation). */
export function setAccessToken(token: string): void {
  localStorage.setItem('accessToken', token);
}

/** A long-lived API token for agents/scripts (MCP server, CI). */
export interface ApiToken {
  id: string;
  userId: string;
  username?: string | null;
  label: string | null;
  /** First characters of the raw value, for display. */
  tokenPrefix: string | null;
  permissions: string[];
  /** True when permissions is empty (inherit the owner's full effective set). */
  inheritsAllPermissions?: boolean;
  expiresAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
}

/** POST /tokens response — carries the raw value exactly once. */
export interface ApiTokenCreated extends ApiToken {
  rawToken: string;
}

/** One named credential slot a plugin declares in /discover (beyond its primary secret). */
export interface CredentialSlotDescriptor {
  name: string;
  /** Legacy single allowed type; `secretTypes` wins when present. */
  secretType?: string;
  /** All allowed secret types for this slot (one or many). */
  secretTypes?: string[];
  required?: boolean;
  description?: string;
}

/** Effective allowed types of a slot — `secretTypes` wins over legacy `secretType`. */
export function allowedSecretTypes(slot: Pick<CredentialSlotDescriptor, 'secretType' | 'secretTypes'>): string[] {
  if (slot.secretTypes && slot.secretTypes.length > 0) return slot.secretTypes;
  return slot.secretType ? [slot.secretType] : [];
}

/** A declared slot with the secret bound to it on an assignment (list views). */
export interface BoundCredentialSlot extends CredentialSlotDescriptor {
  secretId: string | null;
  secretLabel?: string | null;
}

/** One quick action a plugin propagates for its devices (Devices page "Device Actions" column). */
export interface QuickAction {
  /** Stable id within the plugin's quick-action list (e.g. 'webui', 'shell'). */
  id: string;
  label: string;
  description?: string;
  /** Optional icon path served from the plugin's /icons dir via the API icon proxy; generic per-kind glyph when absent. */
  iconPath?: string;
  kind: 'url' | 'shell' | 'files' | 'action';
  /** kind 'url': path the plugin appends to the resolved base URL. */
  url?: { path?: string };
  /** kind 'action': id of a single-device entry in this plugin's action catalog. */
  actionId?: string;
  /** Pre-filled input values merged under the action schema defaults (kind 'action'). */
  prefill?: Record<string, unknown>;
}

/** One row of the device ↔ plugin join table (a device can have several). */
export interface DevicePluginAssignment {
  id: string;
  deviceId: string;
  pluginId: string;
  /** Credential source for this assignment (null = no credentials). */
  secretId?: string | null;
  /** Bound extra credential slots: slot name → secrets.id. */
  extraCredentials?: Record<string, string>;
  isPrimary: boolean;
  /** Position within the device's ordered plugin list (0-based); row 0 = primary. */
  order?: number;
  createdAt: string;
  // Enriched fields returned by the list endpoints:
  pluginName?: string;
  pluginVersion?: string;
  pluginEndpoint?: string;
  /** The assigned plugin's advertised capabilities (e.g. 'deviceState'). */
  pluginCapabilities?: string[];
  /** The assigned plugin's quick actions for the Devices page "Device Actions" column. */
  pluginQuickActions?: QuickAction[];
  pluginOnline?: boolean;
  secretLabel?: string | null;
  /** The plugin's declared slots with their bound secrets resolved. */
  credentialSlots?: BoundCredentialSlot[];
  /** The plugin's device-support document (license/help/docs + support matrix). */
  deviceSupport?: DeviceSupport | null;
  /** Capabilities evaluated as effective for THIS device (feature/slot/firmware gating applied). */
  effectiveCapabilities?: CapabilityEvaluation[];
  /** Intents allowed on THIS device per the plugin's support matrix. */
  effectiveIntents?: CapabilityEvaluation[];
}

export interface DevicePluginAssignmentInput {
  pluginId: string;
  secretId?: string | null;
  isPrimary?: boolean;
  /** Extra credential slots to bind (slot name → secrets.id; null clears). */
  extraCredentials?: Record<string, string | null>;
}

/** A device address as presented by the API (primary flag included). */
export interface DeviceAddress {
  /** IPv4, IPv6 literal, or DNS name (no scheme). */
  address: string;
  /** True for the device's managementAddress. */
  isPrimary: boolean;
  /** Row id of a secondary IP; null/undefined for the primary. */
  id?: string | null;
}

/** One row of the device_ips table (a secondary IP). */
export interface DeviceIpRow {
  id: string;
  deviceId: string;
  address: string;
  createdAt?: string;
}

/** A managed site (name + description + address/country/timezone/GPS). */
export interface Site {
  id: string;
  name: string;
  description?: string | null;
  address?: string | null;
  /** ISO-3166-1 alpha-2 country code, e.g. "DE". */
  country?: string | null;
  /** IANA timezone identifier, e.g. "Europe/Berlin". */
  timezone?: string | null;
  /** GPS location (WGS84 decimal degrees) — set together or both absent. */
  latitude?: number | null;
  longitude?: number | null;
  createdAt?: string;
}

/** A named device group (membership + HA source anchor). */
export interface DeviceGroup {
  id: string;
  name: string;
  description?: string | null;
  siteId?: string | null;
  siteName?: string | null;
  sourceDeviceId?: string | null;
  sourceDeviceName?: string | null;
  memberCount: number;
  members?: DeviceGroupMember[];
  createdAt?: string;
  updatedAt?: string;
}

/** Member row as returned by the detail/update endpoints. */
export interface DeviceGroupMember {
  id: string;
  name: string;
  vendor?: string;
  status?: string;
  managementAddress?: string;
}

export interface DeviceGroupCreateRequest {
  name: string;
  description?: string;
  siteId?: string | null;
}

/** PATCH body for a group — null clears siteId/sourceDeviceId. */
export interface DeviceGroupUpdateRequest {
  name?: string;
  description?: string | null;
  siteId?: string | null;
  sourceDeviceId?: string | null;
}

export interface SiteCreateRequest {
  name: string;
  description?: string;
  address?: string;
  /** ISO-3166-1 alpha-2 country code, e.g. "DE". */
  country?: string;
  timezone?: string;
  /** GPS location — all-or-nothing (both set or both omitted/null). */
  latitude?: number | null;
  longitude?: number | null;
}

/** One configured network row from the cross-device inventory view.
 * Rows for the same interface on one device+plugin are merged into a single
 * row — a dual-stack interface appears once with both its IPv4 and IPv6 CIDRs. */
/** One device/interface that reports a logical network (a member of NetworkRow.devices). */
export interface NetworkDeviceMember {
  deviceId: string;
  pluginId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  /** Display name of the plugin instance that collected this row (e.g. "OPNsense Plugin (site-a)"). */
  pluginName?: string | null;
  /** Interface name(s) carrying this network on the device (e.g. ["lan"], ["WLAN-1","WLAN-2"]). */
  interfaces: string[];
  /** Addresses configured on those interfaces with their prefix when known, IPv4 first; empty for IP-less rows (SSIDs). */
  cidrs: string[];
  mac?: string | null;
  status?: string | null;
}

/** One LOGICAL network across devices. Several device interfaces that share a
 * subnet or VLAN are merged into one row — e.g. the same SSID/VLAN broadcast by
 * many APs appears once with all reporting devices listed. */
export interface NetworkRow {
  /** Canonical identity (subnet:<cidr>, vlan:<id> or name:<interface>). Stable for table keys. */
  key: string;
  /** Display label: subnet when known ("192.168.1.0/24"), else "VLAN <id>", else the interface name. */
  name: string;
  /** Subnet (network address + prefix) when any member carries an IP — null for pure SSID/VLAN rows. */
  subnet: string | null;
  /** ALL real subnets of this logical network, IPv4 first (dual-stack groups carry both). Empty for pure SSID/VLAN rows. */
  subnets?: string[];
  vlanId?: number | null;
  /** Address families present across all members (e.g. ["v4","v6"] for dual-stack). */
  versions: ('v4' | 'v6')[];
  devices: NetworkDeviceMember[];
  collectedAt: string;
}

/** One device+plugin instance that observed a host. */
export interface HostDeviceMember {
  deviceId: string;
  pluginId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  /** Display name of the plugin instance that observed this host. */
  pluginName?: string | null;
  /** Interface(s) on the observing device where the host was seen (e.g. ["lan"], ["wlan0"]). */
  interfaces: string[];
}

/** Discovery sources a plugin can emit for a host row (GET /hosts `source`).
 * 'self' = the appliance's own interfaces; 'mac' = switch MAC-table rows
 * (IP-less); 'vm' = TrueNAS VM NICs. */
export type HostSource = 'arp' | 'ndp' | 'dhcp' | 'wlan' | 'mac' | 'self' | 'vm';

/** One physical host from the cross-device inventory view.
 * Rows with the same MAC are merged into a single row ACROSS devices and
 * plugins — e.g. a WLAN client on an AP that also appears in the router's ARP
 * table shows once, with all observing devices listed and hostname/manufacturer
 * taken from whichever source reported them. */
export interface HostRow {
  mac: string;
  /** All known addresses of this host, IPv4 first. */
  ips: string[];
  /** Discovery sources that reported this MAC anywhere on the network (e.g. arp + wlan). */
  sources: HostSource[];
  hostname?: string | null;
  manufacturer?: string | null;
  /** Lease expiry (when a DHCP lease is known for this MAC). */
  expiry?: string | null;
  lastSeenAt: string;
  /** Every device+plugin instance that observed this host (one entry each). */
  devices: HostDeviceMember[];
}

/** Paged-mode envelope for GET /hosts — returned when page/pageSize/all are sent; legacy callers get a plain HostRow[]. */
export interface HostPagedResponse {
  rows: HostRow[];
  total: number;
  /** Current 1-based page (1 in all-mode). */
  page: number;
  /** Rows per page (equals total in all-mode). */
  pageSize: number;
}

/** One endpoint's firewall state snapshot from GET /host-states.
 * `openStates` is the LATEST walk for this device+IP ("open now"); the churn
 * fields are SUMs over the requested window and null when no walk in the
 * window had a baseline to diff against (first walk after plugin start). */
export interface HostStateRow {
  deviceId: string;
  /** The endpoint address (internal only — public internet destinations are not tracked). */
  hostIp: string;
  openStates: number;
  walkedAtMs: number;
  createdWindow: number | null;
  destroyedWindow: number | null;
}

/** Per-device metadata for the /host-states response (last walk time, display name). */
export interface HostStateDeviceView {
  name: string | null;
  managementAddress: string | null;
  lastWalkedAtMs: number | null;
}

// --- Documented hosts (user-maintained host documentation) -------------------

/** One documented IP address of a documented host, enriched with live discovery data. */
export interface DocumentedHostIp {
  id: string;
  /** Bare IPv4/IPv6 literal. */
  address: string;
  version: 'v4' | 'v6';
  /** The DOCUMENTED (expected) MAC in colon form; null = unknown. */
  mac: string | null;
  /** Known-network reference or free-form label for an unknown network. */
  networkLabel: string | null;
  /** VLAN id the address lives in; null = unknown. */
  vlanId: number | null;
  /** Resolved display name of the referenced network. */
  networkName: string | null;
  /** True when the label refers to a known logical network (vs free-form). */
  networkKnown: boolean;
  /** True when this address was observed in the live inventory recently. */
  discovered: boolean;
  /** MAC currently observed for this address; null = not observed. */
  observedMac: string | null;
  /** Documented MAC is set AND differs from what is currently observed here. */
  macMismatch: boolean;
}

/** One documented host (user-maintained inventory) with live discovery info. */
export interface DocumentedHost {
  id: string;
  /** DNS names / FQDNs (lowercase); the FIRST entry is the primary name. */
  dnsNames: string[];
  friendlyName: string | null;
  description: string | null;
  siteId: string | null;
  siteName: string | null;
  layerId: string | null;
  layerName: string | null;
  /** User-assigned free-form tags (same data basis as devices.tags). */
  tags: string[];
  /** Additional known MACs of this host (rotated/randomized client MACs synced from the inventory). */
  macs: string[];
  ips: DocumentedHostIp[];
  /** True when any documented MAC or IP was observed in the live inventory. */
  discovered: boolean;
  /** Most recent observation matching this host; null = never seen. */
  lastSeenAt: string | null;
  /** Hostname reported by the best-matching live row (DHCP preferred). */
  observedHostname: string | null;
  /** Any documented MAC differs from what is currently observed for its address. */
  macMismatch: boolean;
  /** User-maintained lifecycle flag — false = stale/retired (row stays, dimmed in the UI). Default true. */
  isActive: boolean;
  createdAt: string;
  updatedAt: string;
}

/** Paged-mode envelope for GET /documented-hosts — returned when page/pageSize/all are sent; legacy callers get a plain DocumentedHost[]. */
export interface DocumentedHostPagedResponse {
  rows: DocumentedHost[];
  total: number;
  /** Current 1-based page (1 in all-mode). */
  page: number;
  /** Rows per page (equals total in all-mode). */
  pageSize: number;
}

/** One IP entry of a documented-host create/update payload. */
export interface DocumentedHostIpRequest {
  address: string;
  /** Documented MAC (any common format); null/empty = unknown. */
  mac?: string | null;
  /** Known-network reference or free-form label for an unknown network. */
  networkLabel?: string | null;
  /** VLAN id the address lives in; null/omitted = unknown. */
  vlanId?: number | null;
}

/** Create/update payload for a documented host. */
export interface DocumentedHostRequest {
  dnsNames: string[];
  friendlyName?: string | null;
  description?: string | null;
  siteId?: string | null;
  layerId?: string | null;
  /** Free-form user tags (same data basis as devices.tags); omitted = none. */
  tags?: string[];
  /** Lifecycle flag — false marks the host stale/retired (new hosts default to active). */
  isActive?: boolean;
  ips: DocumentedHostIpRequest[];
}

/** Result of a batch lifecycle update on documented hosts. */
export interface DocumentedHostBulkResult {
  /** Hosts whose flag was changed. */
  updated: number;
  /** Submitted ids that do not exist. */
  missing: string[];
}

/** Result of a bulk documented-host import. */
export interface DocumentedHostImportResult {
  created: number;
  updated: number;
  /** Matched rows left untouched (updateExisting=false). */
  skipped: number;
  errors: { index: number; error: string }[];
}

/** Options for copying the live host inventory into the documented hosts. */
export interface DocumentedHostInventoryImportOptions {
  /** Skip live hosts without a usable hostname (default true). */
  skipWithoutHostname?: boolean;
  /** Skip live hosts whose addresses match no known logical network (default false). */
  skipUnknownNetworks?: boolean;
  /** How to treat public IPv4 addresses: keep | strip (drop only the public ones, still import the host) | skip-host. Default 'keep'. */
  publicIpv4Policy?: 'keep' | 'strip' | 'skip-host';
  /** How to treat public IPv6 addresses (GUA; ULA counts as internal): keep | strip | skip-host. Default 'keep'. */
  publicIpv6Policy?: 'keep' | 'strip' | 'skip-host';
  /** Range filter mode, applied before all other options: include-only = only hosts inside `ranges`; exclude = skip hosts inside `ranges`. Default 'keep-all'. */
  rangeMode?: 'keep-all' | 'include-only' | 'exclude';
  /** CIDR blocks (192.168.1.0/24) and/or inclusive IP ranges (192.168.1.10-192.168.1.50). Empty = no range filtering. */
  ranges?: string[];
  /** Skip live hosts whose addresses resolve to no known network with a discovered VLAN id (default false). */
  skipWithoutVlan?: boolean;
  /** Only import hosts observed within this many hours (0 = all, default 24). */
  maxAgeHours?: number;
  /** How to reconcile documented vs observed MACs: keep = never touch (default), replace = set the address's documented MAC to the observed one, add = keep it and remember the observed MAC as an additional identity of the host. */
  macSyncPolicy?: 'keep' | 'replace' | 'add';
  /** Preview only — compute the plan without writing anything (default true). */
  dryRun?: boolean;
}

/** One planned change for a single live host (or merged hostname group). */
export interface DocumentedHostInventoryPlanEntry {
  /** Representative MAC of this entry (first-seen; first NIC for merged groups). */
  mac: string;
  hostname: string | null;
  ips: number;
  action: 'create' | 'update' | 'skip';
  reason?: string;
  /** Public addresses removed by a strip policy (action=create/update only). */
  stripped?: number;
  /** Extra MACs folded into this entry by the smart hostname merge (multi-NIC host); empty/absent = single-MAC row. */
  mergedFrom?: string[];
  /** Documented-vs-observed MAC mismatches that would be REPLACED with the observed MAC (macSyncPolicy='replace'). */
  macReplaced?: number;
  /** Observed MACs that would be ADDED as additional identities of this host (macSyncPolicy='add'). */
  macAdded?: number;
}

/** Result of the inventory import (dry-run plan or applied summary). */
export interface DocumentedHostInventoryImportResult {
  dryRun: boolean;
  totalLiveHosts: number;
  planned: DocumentedHostInventoryPlanEntry[];
  created: number;
  updated: number;
  skipped: number;
  /** How many live MAC rows were folded into one entry by the hostname merge (dry-run only). */
  mergedGroups?: number;
  /** Total documented-vs-observed MAC mismatches replaced with the observed MAC. */
  macReplaced?: number;
  /** Total observed MACs added as additional identities of their host. */
  macAdded?: number;
}

/** Result of merging several documented host rows into one. */
export interface DocumentedHostMergeResult {
  /** The surviving (merged) host — oldest row's id + createdAt kept. */
  merged: DocumentedHost;
  /** Ids of the rows that were deleted. */
  removed: string[];
  /** Number of rows that were merged. */
  count: number;
}

/** Per-host outcome of a documented-host MAC sync. */
export interface DocumentedHostMacSyncDetail {
  id: string;
  /** Primary name for display (first DNS name, else first address). */
  name: string;
  /** Documented per-address MACs replaced with the currently observed ones. */
  macReplaced: number;
}

/** Result of replacing documented MACs with the currently observed ones. */
export interface DocumentedHostMacSyncResult {
  /** Hosts where at least one MAC (or a stale additional entry) changed. */
  updated: number;
  /** Hosts that were already in sync — nothing written. */
  unchanged: number;
  /** Submitted ids that do not exist. */
  missing: string[];
  details: DocumentedHostMacSyncDetail[];
}

// --- Documented networks (user-maintained network documentation) --------------

/** Per-subnet host-address stats — one entry per documented subnet, both families. */
export interface SubnetHostStats {
  cidr: string;
  family: 'v4' | 'v6';
  /** Total usable addresses in this subnet (string — a v6 /64's 2^64 overflows safe integers). */
  total: string;
  /** Distinct documented host IPs inside this subnet. */
  used: number;
  /** Free = total − used, clamped at 0 (string like `total`). */
  free: string;
  /** First usable address of the subnet (v6: the network address itself). */
  firstHost: string | null;
  lastHost: string | null;
  /** Broadcast address — v4 /30 and larger only; null for v6. */
  broadcastAddress: string | null;
}

/** One documented network (user-maintained inventory) with live discovery info. */
export interface DocumentedNetwork {
  id: string;
  /** Primary label / identity ("VLAN 30", "198.51.100.0/16", "Mgmt LAN"). Unique case-insensitively. */
  name: string;
  /** Canonicalized CIDR blocks, IPv4 first (may be empty for name-only rows). */
  subnets: string[];
  vlanId: number | null;
  gateways: string[];
  dnsServers: string[];
  ntpServers: string[];
  friendlyName: string | null;
  description: string | null;
  siteId: string | null;
  siteName: string | null;
  layerId: string | null;
  layerName: string | null;
  /** User-assigned free-form tags (same data basis as devices.tags). */
  tags: string[];
  /** True when a merged live logical network matches this documented one. */
  discovered: boolean;
  /** Most recent collection of any matching live group; null = never seen. */
  lastSeenAt: string | null;
  /** Subnets observed on the matching live groups (union, IPv4 first). */
  observedSubnets: string[];
  /** VLAN id observed on a matching live group (null when none known). */
  observedVlanId: number | null;
  /** Usable IPv4 host addresses over all v4 subnets; null for name-only / v6-only rows. */
  totalHosts: number | null;
  /** Usable hosts minus documented host IPs inside the network's v4 subnets (≥ 0). */
  freeHosts: number | null;
  /** First usable host of each v4 subnet, ", "-joined; null when no v4 subnet. */
  firstHost: string | null;
  lastHost: string | null;
  broadcastAddress: string | null;
  /** First address of each v6 subnet (the network address itself), ", "-joined; null when none. */
  firstHostV6: string | null;
  lastHostV6: string | null;
  /** Per-subnet used/free breakdown for every documented subnet (v4 + v6). */
  subnetStats: SubnetHostStats[];
  /** User-maintained lifecycle flag — false = stale/retired (row stays, dimmed in the UI). Default true. */
  isActive: boolean;
  createdAt: string;
  updatedAt: string;
}

/** Create/update payload for a documented network. */
export interface DocumentedNetworkRequest {
  name: string;
  /** CIDR blocks ("198.51.100.0/16", "fd00::/64"); may be empty (name-only row). */
  subnets?: string[];
  vlanId?: number | null;
  gateways?: string[];
  dnsServers?: string[];
  ntpServers?: string[];
  friendlyName?: string | null;
  description?: string | null;
  siteId?: string | null;
  layerId?: string | null;
  /** Free-form user tags (same data basis as devices.tags); omitted = none. */
  tags?: string[];
  /** Lifecycle flag — false marks the network stale/retired (new networks default to active). */
  isActive?: boolean;
}

/** Result of a batch lifecycle update on documented networks. */
export interface DocumentedNetworkBulkResult {
  updated: number;
  missing: string[];
}

/** Result of a bulk documented-network import. */
export interface DocumentedNetworkImportResult {
  created: number;
  updated: number;
  /** Matched rows left untouched (updateExisting=false). */
  skipped: number;
  errors: { index: number; error: string }[];
}

/** Options for copying the live network inventory into the documented networks. */
export interface DocumentedNetworkInventoryImportOptions {
  /** Skip live logical networks without any real subnet (pure SSID/VLAN groups). Default true. */
  skipWithoutSubnet?: boolean;
  /** Skip live logical networks with no discovered VLAN id. Default false. */
  skipWithoutVlan?: boolean;
  /** Only import networks carrying this address family ('all' = both). Default 'all'. */
  version?: 'all' | 'v4' | 'v6';
  /** Policy for publicly routable IPv4 subnets (RFC 1918 + loopback/link-local count as internal). Default 'keep'. */
  publicIpv4Policy?: 'keep' | 'strip' | 'skip-network';
  /** Policy for publicly routable IPv6 subnets (GUA 2000::/3; ULA fc00::/7 counts as internal). Default 'keep'. */
  publicIpv6Policy?: 'keep' | 'strip' | 'skip-network';
  /** Range filter mode: include-only / exclude applied to the network's subnets. Default 'keep-all'. */
  rangeMode?: 'keep-all' | 'include-only' | 'exclude';
  /** CIDR blocks and/or inclusive IP ranges (empty = no filtering). */
  ranges?: string[];
  /** Only import networks observed within this many hours (0 = all, default 24). */
  maxAgeHours?: number;
  /** Preview only — compute the plan without writing anything (default true). */
  dryRun?: boolean;
}

/** One planned change for a single live logical network. */
export interface DocumentedNetworkInventoryPlanEntry {
  name: string;
  subnets: string[];
  vlanId: number | null;
  action: 'create' | 'update' | 'skip';
  reason?: string;
  /** Public subnets removed by a 'strip' policy (action=create/update only). */
  stripped?: number;
}

/** Result of the inventory import (dry-run plan or applied summary). */
export interface DocumentedNetworkInventoryImportResult {
  dryRun: boolean;
  totalLiveNetworks: number;
  planned: DocumentedNetworkInventoryPlanEntry[];
  created: number;
  updated: number;
  skipped: number;
  /** Ids of the documented rows this run created or updated (empty on a pure dry-run). */
  affectedIds?: string[];
}

/** Result of merging several documented network rows into one. */
export interface DocumentedNetworkMergeResult {
  /** The surviving (merged) network — oldest row's id + createdAt kept. */
  merged: DocumentedNetwork;
  /** Ids of the rows that were deleted. */
  removed: string[];
  /** Number of rows that were merged. */
  count: number;
}

/** One configured tunnel from the cross-device inventory view. Unlike networks/hosts,
 * rows are NOT merged across devices — a tunnel row is one logical tunnel on one device. */
export interface TunnelRow {
  deviceId: string;
  pluginId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  /** Display name of the reporting plugin instance (e.g. "OPNsense Plugin"). */
  pluginName?: string | null;
  /** Tunnel/interface name on the device (e.g. "wg0", "IPSEC-1", "gre1"). */
  name: string;
  type: 'wireguard' | 'openvpn' | 'ipsec' | 'pppoe' | 'gre';
  /** Remote endpoint (peer IP/FQDN, remote gateway, GRE destination); '' = unknown. */
  peerAddress?: string;
  /** Local side of the tunnel (WG server IP, local gateway, PPPoE WAN IP); '' = unknown. */
  localAddress?: string;
  /** Tunnel subnet / assigned network (e.g. "10.99.0.0/24"). */
  subnet?: string | null;
  status: 'up' | 'down' | 'enabled' | 'disabled' | 'unknown';
  /** Live session uptime in seconds (null when not a live-session metric). */
  uptimeSeconds?: number | null;
  /** Seconds since the last handshake (WireGuard peers; null = no live data). */
  lastHandshakeSeconds?: number | null;
  /** Kernel interface carrying the tunnel traffic. */
  interfaceName?: string | null;
  /** Receive rate in bytes/s (plugin-computed counter delta; null when unavailable). */
  rxRate?: number | null;
  /** Transmit rate in bytes/s (plugin-computed counter delta; null when unavailable). */
  txRate?: number | null;
  /** Type-specific extras (ikeType, cryptAlg, mode, allowedIPs, ...). */
  extra?: Record<string, unknown>;
  collectedAt: string;
}

/** One service from the cross-device inventory view (Services page). Unlike
 * networks/hosts, rows are NOT merged across devices — a row is one logical
 * service on one device. `type` labels the init system / framework managing it. */
export interface ServiceRow {
  deviceId: string;
  pluginId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  /** Display name of the reporting plugin instance (e.g. "OPNsense Plugin"). */
  pluginName?: string | null;
  /** Service name on the device ("sshd", "smb", "unbound", "nginx.service"). */
  name: string;
  /** Init system / framework: systemd | openrc | runit | sysvinit | freebsd-rc | truenas. */
  type: 'systemd' | 'openrc' | 'runit' | 'sysvinit' | 'freebsd-rc' | 'truenas' | string;
  status: 'running' | 'stopped' | 'failed' | 'unknown';
  /** True when enabled to start on boot (null = not observable). */
  enabled?: boolean | null;
  /** Main process id (null when stopped or not a live-process metric). */
  pid?: number | null;
  /** Human description from the vendor; '' = none. */
  description?: string;
  /** Vendor-specific extras (systemd sub-state, TrueNAS matched process, …). */
  extra?: Record<string, unknown>;
  collectedAt: string;
}

/** One mail domain from the cross-device Mail page inventory view. Rows are NOT
 * merged across devices — a row is one logical domain on one device. Quota
 * columns are bytes (double precision in the DB). */
export interface MailDomainRow {
  deviceId: string;
  pluginId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  /** Display name of the reporting plugin instance (e.g. "Mailcow Plugin"). */
  pluginName?: string | null;
  /** FQDN of the mail domain ("example.com"). */
  domain: string;
  active: boolean;
  description?: string;
  /** Total quota for all mailboxes in this domain, bytes (null = unlimited/unknown). */
  quotaBytes?: number | null;
  /** Per-mailbox quota ceiling within the domain, bytes. */
  maxQuotaPerMailboxBytes?: number | null;
  /** Default quota applied to new mailboxes in this domain, bytes. */
  defaultQuotaBytes?: number | null;
  mailboxCount?: number | null;
  aliasCount?: number | null;
  backupMx: boolean;
  collectedAt: string;
}

/** One mailbox from the cross-device Mail page inventory view. Identity is the
 * full username (email address). Quota columns are bytes. */
export interface MailMailboxRow {
  deviceId: string;
  pluginId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  /** Display name of the reporting plugin instance (e.g. "Mailcow Plugin"). */
  pluginName?: string | null;
  /** Full address ("user@example.com"). */
  username: string;
  domain: string;
  localPart: string;
  /** Display name of the mailbox owner; '' = none. */
  name: string;
  active: boolean;
  quotaBytes?: number | null;
  quotaUsedBytes?: number | null;
  messageCount?: number | null;
  forcePwUpdate: boolean;
  forceTfa: boolean;
  sogoAccess: boolean;
  collectedAt: string;
}

/** One alias from the cross-device Mail page inventory view. Identity is the
 * address (catch-all = "@domain.tld"). `mailcowId` is the numeric id mailcow's
 * edit/delete API requires — null means the row cannot be updated/deleted via a plan. */
export interface MailAliasRow {
  deviceId: string;
  pluginId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  /** Display name of the reporting plugin instance (e.g. "Mailcow Plugin"). */
  pluginName?: string | null;
  /** Alias address ("alias@example.com", catch-all "@example.com"). */
  address: string;
  domain: string;
  /** Comma-separated list of forwarding targets; '' = none. For a mailbox-bound alias this is the mailbox address. */
  goto: string;
  active: boolean;
  isCatchAll: boolean;
  /** Mailbox-bound ("internal") alias — attached to a specific mailbox (mailcow's per-mailbox "Aliases" tab). */
  isMailboxBound: boolean;
  /** Whether the bound mailbox may send as this alias (false = receive-only). */
  senderAllowed: boolean;
  /** Numeric id required by mailcow's edit/delete API (null = not observable). */
  mailcowId?: number | null;
  collectedAt: string;
}

/** Which CVEs an update resolves — computed by the API from the fleet's advisory data. */
export interface FixesSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  /** Highest-severity CVE ids first (capped) — for tooltips/links. */
  topIds: string[];
}

/** One available update on one device, as reported by a plugin's `updates` metric. */
export interface UpdateRow {
  deviceId: string;
  pluginId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  /** Display name of the reporting plugin instance (e.g. "Generic SSH Plugin (Linux)"). */
  pluginName?: string | null;
  /** 'stack' = the synthetic "UNM itself" row appended by the API when a newer UNM release is available. */
  kind: 'firmware' | 'os-package' | 'docker-image' | 'app' | 'stack';
  /** Stable identity within (device, kind): "os" for firmware, a package name, an app/image name. */
  name: string;
  currentVersion?: string | null;
  latestVersion?: string | null;
  rebootRequired?: boolean | null;
  sizeBytes?: number | null;
  /** Vendor release-notes URL for this update (changelog page / docs anchor). */
  releaseNotesUrl?: string | null;
  /** Release-notes text propagated from the device's own update feed. */
  releaseNotes?: string | null;
  /** The device's current update branch/channel (TrueNAS profile, distro line, vendor track). */
  branch?: string | null;
  /** Catalog action id (of the reporting plugin) that applies this row; null = no apply path. */
  applyActionId?: string | null;
  /** Prefilled input for applyActionId. */
  applyInput?: Record<string, unknown>;
  extra?: Record<string, unknown>;
  /** CVEs this update resolves (os-package rows with a known current+latest version only). */
  fixesCves?: FixesSummary | null;
  collectedAt: string;
}

/** One installed package on one device that matches a known CVE advisory. */
export interface CveVulnerabilityRow {
  deviceId: string;
  pluginId: string;
  /** 'host' = the appliance/OS itself; 'container' = software inside a container (BOM). */
  component?: 'host' | 'container';
  /** Container name when component='container' (empty for host rows). */
  componentName?: string;
  ecosystem: string;
  packageName: string;
  cveId: string;
  /** Installed version of the affected package (null = unversioned, conservatively flagged). */
  installedVersion?: string | null;
  severityScore?: number | null;
  severityRank: 'critical' | 'high' | 'medium' | 'low' | 'unknown';
  summary?: string | null;
  url?: string | null;
  extra?: Record<string, unknown>;
  collectedAt: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
}

/** Shared filter/pagination params for the two CVE list endpoints. */
export interface CveListParams {
  deviceId?: string;
  siteId?: string;
  /** /cve/vulnerabilities: exact rank match. /cve/packages: group contains ≥ this rank. */
  severityRank?: 'critical' | 'high' | 'medium' | 'low' | 'unknown';
  ecosystem?: string;
  component?: 'host' | 'container';
  /** Case-insensitive substring on package name or CVE id. */
  q?: string;
  page?: number;
  pageSize?: number;
  /** Return ALL matching rows in one unpaginated response — wins over page/pageSize. */
  all?: boolean;
  /** Sort field — allowlisted per endpoint (packages: worstRank|cveCount|packageName|componentName|ecosystem; vulnerabilities: severityRank|packageName|cveId|ecosystem|componentName). */
  sort?: string;
  dir?: 'asc' | 'desc';
}

/** Server-side pagination envelope — total is the filtered count across ALL pages. */
export interface CvePagination {
  total: number;
  page: number;
  pageSize: number;
}

export interface CveVulnerabilitiesResponse extends CvePagination {
  rows: CveVulnerabilityRow[];
}

/** One vulnerable package INSTANCE — the grouped "smart default" row (device × component × package). */
export interface CvePackageRow {
  deviceId: string;
  pluginId: string;
  /** 'host' = the appliance/OS itself; 'container' = software inside a container (BOM). */
  component?: 'host' | 'container';
  /** Container name when component='container' (empty for host rows). */
  componentName?: string;
  ecosystem: string;
  packageName: string;
  installedVersion?: string | null;
  /** Number of CVE matches for this package instance. */
  cveCount: number;
  /** Most severe rank among the group's matches. */
  worstRank: 'critical' | 'high' | 'medium' | 'low' | 'unknown';
  worstScore?: number | null;
  /** Up to 5 most severe CVE ids, severity-first (quick links). */
  topCves: string[];
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
}

export interface CvePackagesResponse extends CvePagination {
  rows: CvePackageRow[];
}

/** Fleet-wide CVE tracking status + severity distribution. */
export interface CveSummaryResponse {
  bySeverity: { critical: number; high: number; medium: number; low: number; unknown: number };
  affectedDevices: number;
  /** Distinct containers (componentName) with at least one CVE match. */
  affectedContainers?: number;
  totalMatches: number;
  lastAttemptAt?: string | null;
  lastSuccessAt?: string | null;
  lastError?: string | null;
}

/** The "UNM itself" card on the Updates page (stack self-update info). */
export interface StackUpdateInfo {
  apiVersion: string;
  plugins: { name: string; version: string }[];
  feedConfigured: boolean;
  latestApiVersion?: string | null;
  available: boolean;
  notesUrl?: string | null;
  /** The release page itself (GitHub html_url) — where an admin actually updates. */
  releaseUrl?: string | null;
}

export interface UpdatesResponse {
  rows: UpdateRow[];
  stack: StackUpdateInfo;
}

/** One actionable security finding on one device, as reported by a plugin's `securityChecks` metric. */
export interface SecurityCheckRow {
  deviceId: string;
  pluginId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  /** Display name of the reporting plugin instance (e.g. "Generic SSH Plugin (Linux)"). */
  pluginName?: string | null;
  kind: 'auth-failures' | 'file-integrity' | 'rate-limiting' | 'account' | 'service-exposure' | 'other';
  /** Stable identity within (device, kind): "auth-failures", "/etc/passwd", … */
  name: string;
  status: 'info' | 'warning' | 'critical';
  detail?: string | null;
  count?: number | null;
  extra?: Record<string, unknown>;
  collectedAt: string;
}

export interface SecurityChecksResponse {
  rows: SecurityCheckRow[];
}

/** The X.509 leaf certificate of one endpoint (ssh rows carry synthetic fields). */
export interface CertificateInfo {
  commonName: string;
  subject: string;
  issuer: string;
  selfSigned: boolean;
  notBefore: string;
  notAfter: string;
  keyAlgorithm: string;
  keySizeBits?: number | null;
  curveName?: string | null;
  signatureAlgorithm: string;
  sanNames: string[];
  serialNumber: string;
}

/** One certificate endpoint on one device (management HTTPS cert or SSH host key). */
export interface CertificateRow {
  deviceId: string;
  pluginId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  /** Display name of the reporting plugin instance. */
  pluginName?: string | null;
  /** Stable endpoint identity, e.g. "https:443" / "ssh:22". */
  name: string;
  type: 'https' | 'ssh' | 'mtls';
  host?: string;
  port?: number | null;
  /** SHA-256 fingerprint of the key currently OBSERVED on the endpoint. */
  fingerprint?: string | null;
  /** The TRUSTED (pinned) fingerprint — what plugins verify before transmitting credentials. */
  trustedFingerprint?: string | null;
  /** True when observed !== trusted — strict pinning refuses connections until accepted. */
  fingerprintMismatch?: boolean;
  commonName?: string;
  subject?: string;
  issuer?: string;
  selfSigned?: boolean;
  notBefore?: string;
  notAfter?: string;
  keyAlgorithm?: string;
  keySizeBits?: number | null;
  curveName?: string | null;
  signatureAlgorithm?: string;
  sanNames?: string[];
  serialNumber?: string;
  /** Vendor metadata from the reporting plugin (e.g. NPM provider/nice_name); null when absent. */
  meta?: Record<string, unknown> | null;
  /** Chain-validation verdict (null = unknown / not a cert). */
  valid?: boolean | null;
  invalidReason?: string | null;
  /** Days until the leaf expires (negative = expired); null when n/a. */
  daysToExpiry?: number | null;
  /** Days until the earliest chain element expires (issuer expiry). */
  chainDaysToExpiry?: number | null;
  /** Full served chain, leaf first (parsed array). */
  chain?: CertificateInfo[];
  /** True when the CA registry has this leaf revoked (mtls rows only). */
  revoked?: boolean;
  collectedAt: string;
}

/** One distinct fingerprint ever observed on a certificate endpoint (history row). */
export interface CertificateHistoryRow {
  deviceId: string;
  pluginId: string;
  /** Stable endpoint identity, e.g. "https:443" / "ssh:22". */
  name: string;
  type: 'https' | 'ssh';
  fingerprint: string;
  commonName?: string;
  subject?: string;
  issuer?: string;
  selfSigned?: boolean;
  notBefore?: string;
  notAfter?: string;
  keyAlgorithm?: string;
  keySizeBits?: number | null;
  curveName?: string | null;
  signatureAlgorithm?: string;
  /** First time this fingerprint was observed on the endpoint. */
  firstSeenAt: string;
  /** Last time it was still the current key. */
  lastSeenAt: string;
}

/** One discovered host matched by a firewall rule address (merged across devices). */
export interface FirewallResolvedHost {
  mac: string;
  /** All known addresses of this host, IPv4 first. */
  ips: string[];
  hostname?: string | null;
  manufacturer?: string | null;
  /** Device names that observed this host (deduped). */
  devices: string[];
}

/** Cross-device resolution of a firewall rule address against the inventory. */
export interface FirewallAddressResolution {
  /** Known subnets the address covers ("192.168.1.0/24"), IPv4 first. */
  subnets: string[];
  /** Interfaces carrying those subnets, labeled "DeviceName: iface". */
  interfaces: string[];
  /** Number of discovered hosts inside the address (may exceed hosts.length). */
  hostCount: number;
  /** Matched hosts, capped at 50 for payload size. */
  hosts: FirewallResolvedHost[];
  /** Tokens that are neither IP literals nor CIDRs — alias names not expandable here. */
  unresolved: string[];
}

/** One member (gateway-group tier entry or plain gateway) in a health verdict. */
export interface GatewayVerdictMember {
  name: string;
  /** 0-based tier position (plain gateways are tier 0). */
  tier: number;
  /** Raw appliance status ('online'/'down'/'loss'/…; '' = unknown). */
  status: string;
  loss: number | null;
  delay: number | null;
  /** Appliance's human-readable verdict ('Online'/'Offline'/…). */
  statusTranslated: string;
  /** Appliance health label ('success'/'warning'/'danger'/'default'; '' = n/a). */
  label: string;
}

/**
 * Read-time health verdict for a rule's gateway/reply-to reference, computed
 * by the API from the device's stored gateway-group + gateway inventory.
 * null on the row = field unset OR device reports no gateway data at all.
 */
export interface GatewayVerdict {
  state: 'ok' | 'degraded' | 'unavailable' | 'empty' | 'unresolved';
  /** What the reference resolved to: a gateway group or a plain gateway. */
  kind: 'group' | 'gateway';
  /** Human-readable summary ('1/2 members online; GW_B: …'). */
  note: string;
  /** Member breakdown (capped by the API; overflow noted in `note`). */
  members: GatewayVerdictMember[];
}

/** One member (gateway) of a gateway-group tier, as stored by the plugin's collection. */
export interface GatewayGroupMember {
  name: string;
  /** 0-based tier index; tiers[0] is the highest-priority tier. */
  tier: number;
  /** Machine status code ('', 'online', … — varies by version). */
  status: string;
  loss: number | null;
  delay: number | null;
  /** Human-facing verdict ('Online', 'Offline', 'Disabled or inactive', …). */
  statusTranslated: string;
  /** The appliance's own rollup label ('success' | 'warning' | 'danger' | 'default'). */
  label: string;
}

/** One configured gateway group (routing/groupsettings) with per-member live health. */
export interface GatewayGroupRow {
  deviceId: string;
  pluginId: string;
  name: string;
  /** down | downloss | downlatency | downlosslatency ('' = unknown). */
  trigger: string;
  /** '' (default) | roundrobin | roundrobinsticky. */
  poolopts: string;
  descr: string;
  /** tiers[tierIdx] = members of that tier (empty array = tier without members). */
  tiers: GatewayGroupMember[][];
  collectedAt: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
}

/** One firewall rule (filter + NAT kinds) normalized across vendors by the plugins. */
export interface FirewallRuleRow {
  deviceId: string;
  pluginId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  /** Display name of the reporting plugin instance (e.g. "OPNsense Plugin"). */
  pluginName?: string | null;
  /** Normalized rule kind — filter rules vs. NAT kinds. */
  ruleType: 'filter' | 'dnat' | 'snat' | 'one-to-one' | 'npt';
  /** Stable vendor-side identity (OPNsense uuid / RouterOS .id). */
  vendorRuleId: string;
  /** Order within its rule set on the device (0-based; display data only). */
  position: number;
  /** Normalized protocol name ('tcp', 'udp', …); '' = any/unknown. */
  protocol?: string;
  /** Source network/CIDR or alias name as configured; '' = any. */
  sourceIp?: string;
  /** Destination network/CIDR or alias name as configured; '' = any. */
  destIp?: string;
  /** Source port(s) — single port or range string (null when n/a). */
  sourcePort?: string | null;
  /** Destination port(s) — single port or range string (null when n/a). */
  destPort?: string | null;
  /** Normalized verdict — allow/deny for filter rules; NAT actions map to 'other'. */
  action: 'allow' | 'deny' | 'other';
  enabled: boolean;
  /** Rule description / comment; '' = none. */
  description?: string;
  /** Where the rule applies (OPNsense interface, RouterOS chain + iface lists). */
  scope?: string;
  /** Per-rule policy routing gateway/gateway group name ('' or absent = unset); OPNsense filter rules. */
  gateway?: string;
  /** Reply-to gateway override ('' or absent = unset); OPNsense filter rules. */
  replyTo?: string;
  /** Health verdict for the gateway reference (null = unset or no gateway inventory). */
  gatewayVerdict?: GatewayVerdict | null;
  /** Health verdict for the reply-to override (same null semantics). */
  replyToVerdict?: GatewayVerdict | null;
  /** IP family the rule applies to — v4 / v6 / both. */
  ipVersion?: 'v4' | 'v6' | 'both';
  /** Live hit counter — packets matched (OPNsense + RouterOS; null when not reported). */
  packets?: number | null;
  /** Live hit counter — bytes matched (OPNsense + RouterOS; null when not reported). */
  bytes?: number | null;
  /** Current connection-state count (OPNsense pf states; null when not reported). */
  states?: number | null;
  /** Vendor-specific extras (uuid, family, log, tag, to-addresses, ...). */
  extra?: Record<string, unknown>;
  /** Cross-device resolution of the source address (null when nothing matched). */
  sourceResolved?: FirewallAddressResolution | null;
  /** Cross-device resolution of the destination address (null when nothing matched). */
  destResolved?: FirewallAddressResolution | null;
  collectedAt: string;
}

/** One firewall event-log row (blocked/allowed/NAT'd packet) from the `firewall_events` table. */
export interface FirewallEventRow {
  id: string;
  deviceId: string;
  deviceName?: string | null;
  siteName?: string | null;
  pluginId: string;
  /** Display name of the reporting plugin instance (e.g. "OPNsense Plugin"). */
  pluginName?: string | null;
  /** Appliance-local timestamp as logged (no timezone), e.g. 2026-10-06T19:20:22. */
  ts: string;
  /** Epoch ms resolved at ingest from `ts` minus the device's known UTC offset; null when unparseable. */
  tsMs?: number | null;
  action: 'pass' | 'block' | 'rdr' | 'nat' | 'binat' | 'unknown';
  reason?: string | null;
  interfaceName?: string;
  srcIp?: string;
  dstIp?: string;
  proto?: string | null;
  srcPort?: number | null;
  dstPort?: number | null;
  /** Appliance-side rule identity (uuid); null when the event matched no rule. */
  ruleId?: string | null;
  /** The matched rule's description text as reported by the appliance. */
  ruleName?: string | null;
}

/** Response of GET /firewall-events — windowed rows + per-action summary counts. */
export interface FirewallEventsResponse {
  fromMs: number;
  toMs: number;
  rows: FirewallEventRow[];
  summary: { blocked: number; passed: number; other: number };
  /** Paged mode only (page/pageSize/all sent): total matching rows over the window/filters. */
  total?: number;
  /** Paged mode only: current 1-based page (1 in all-mode). */
  page?: number;
  /** Paged mode only: rows per page (equals total in all-mode). */
  pageSize?: number;
}

/** Per-device live connection-state overview (Firewall page, Sessions section). */
export interface FirewallSessionRow {
  deviceId: string;
  deviceName?: string | null;
  siteName?: string | null;
  collectedAt: string;
  totalSessions: number;
  stateLimit?: number | null;
  oldestAgeSec?: number | null;
  /** Whether pf's adaptive timeouts are active (adaptive.start > 0); null when not reported. */
  adaptiveEnabled?: boolean | null;
  /** State count at which adaptive timeouts kick in; 0 = disabled. */
  adaptiveStartStates?: number | null;
  stateTableSearchesRate?: number | null;
  stateTableInsertsRate?: number | null;
  stateTableRemovalsRate?: number | null;
  synfloodsDetectedTotal?: number | null;
}

/**
 * One LIVE session row replicated from a firewall device (GET /firewall-sessions
 * paged mode). The API replaces each device's snapshot on every plugin push, so
 * the table always holds the most recent state-table sample per device —
 * collectedAtMs is the freshness signal ("collected 42s ago").
 */
export interface FirewallSessionLiveRow {
  id: string;
  pluginId: string;
  deviceId: string;
  /** Epoch ms stamped by the API at ingest (one value per whole push). */
  collectedAtMs: number;
  srcIp: string;
  dstIp: string;
  srcPort?: number | null;
  dstPort?: number | null;
  proto?: string | null;
  state: string;
  /** Remaining connection timeout in seconds (OPNsense pf only). */
  timeoutSec?: number | null;
  /** Interface name (OPNsense) or connection direction (RouterOS in/out). */
  iface?: string | null;
  queue?: string | null;
  deviceName: string | null;
  siteName: string | null;
  pluginName: string;
}

/** Response of GET /firewall-sessions in paged mode (page/pageSize/all sent). */
export interface FirewallSessionsPagedResponse {
  rows: FirewallSessionLiveRow[];
  total: number;
  page: number;
  pageSize: number;
}

// ---------------------------------------------------------------------------
// Reverse proxy host inventory (Nginx Proxy Manager) — the cross-device list
// view (GET /reverse-proxy-hosts): one row per proxied host, carrying the
// upstream resolution + DNS check the API mirrors onto each row.
// ---------------------------------------------------------------------------

/** Upstream a proxied host's forward target resolves to (mirrors the API's
 * reverseProxyEnrich.ts — field names/types/optionality are the contract). */
export interface ResolvedUpstream {
  kind: 'application' | 'device' | 'documented-host' | 'ambiguous' | 'unknown';
  applicationId?: string;
  appName?: string;
  appStatus?: string;
  deviceName?: string;
  candidates?: { deviceName: string; appName?: string }[];
  basis?: 'published-port' | 'container-ip' | 'device-ip' | 'documented-host';
}

/** Per-domain DNS verdict for a proxied host (mirrors the API's
 * reverseProxyEnrich.ts). `targetDeviceId`/`targetPluginId` name the
 * zone-SERVING DNS device — never the proxy device. */
export interface DnsCheckEntry {
  /** The domain exactly as proxied. */
  domain: string;
  status: 'ok' | 'no-record' | 'points-elsewhere' | 'not-in-zones' | 'wildcard';
  /** Record hostname relative to the zone apex ('@' for the apex itself). */
  hostname?: string;
  zoneDomain?: string;
  vendorRecordId?: string;
  destination?: string;
  suggestedType?: 'A' | 'AAAA';
  targetDeviceId?: string;
  targetPluginId?: string;
}

/** One reverse-proxy host (reverse_proxy_hosts + RowDecoration + enrichment).
 * `vendorHostId` is TEXT end-to-end — never coerce it to a number. */
export interface ReverseProxyHostRow {
  deviceId: string;
  pluginId: string;
  vendorHostId: string;
  domains: string[];
  forwardScheme: string;
  forwardHost: string;
  forwardPort: number;
  enabled: boolean;
  certificateName: string;
  collectedAt: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
  /** Upstream resolution — absent when the row carries no enrichment. */
  resolvedUpstream?: ResolvedUpstream;
  /** Per-domain DNS checks — absent/empty when no zone covers the domains. */
  dnsCheck?: DnsCheckEntry[];
}

/** A physical port as reported by a device's latest telemetry snapshot. */
export interface TopologyPort {
  name: string;
  linkUp?: 'up' | 'down';
  speed?: string | null;
  /** access | trunk | hybrid (switches that report it). */
  mode?: string | null;
  pvid?: number | null;
  /** VLANs traversing this port — drives the per-VLAN edge coloring. */
  vlans: number[];
  mac?: string | null;
}

/** One node of the topology graph (GET /topology). `kind` discriminates shape. */
export type TopologyNode =
  | {
      id: string;
      kind: 'device';
      name: string;
      status: string;
      siteId: string | null;
      managementAddress: string;
      /** Resolved network-layer id (manual override > plugin suggestion > heuristic). */
      layer: string;
      ports: TopologyPort[];
      /** VLAN ids this device participates in. */
      vlans: number[];
    }
  | { id: string; kind: 'segment'; label: string; vlanId: number | null; subnets: string[] }
  | { id: string; kind: 'host'; mac: string; hostname: string | null; ips: string[] }
  /** Tunnel peer that is not part of this inventory (e.g. public WireGuard endpoint). */
  | { id: string; kind: 'remote'; label: string };

/** One edge of the topology graph. `kind` discriminates shape. */
export type TopologyEdge =
  | {
      id: string;
      source: string;
      target: string;
      kind: 'cable';
      /** Evidence the link was inferred from. */
      via: 'mac-table' | 'lacp';
      portA?: string | null;
      portB?: string | null;
      /** VLANs traversing the observing port (trunk coloring); empty = unknown. */
      vlans: number[];
    }
  | { id: string; source: string; target: string; kind: 'tunnel'; type: string; status: string | null }
  | { id: string; source: string; target: string; kind: 'membership'; vlanId: number | null }
  /** WLAN client association — source is the AP that reported the host in its
   * station table, `via` names the radio interface (e.g. "WLAN-1"). */
  | { id: string; source: string; target: string; kind: 'wireless'; via: string };

/** Response of GET /topology — the physical + logical network graph. */
export interface TopologyResponse {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
}

// --- Flows (sFlow/NetFlow traffic visibility) ---------------------------------

/** One top source or destination IP by estimated bytes (GET /flows/top-talkers). */
export interface FlowTalker {
  ip: string;
  /** Estimated bytes = reported bytes × sample rate. */
  estBytes: number;
  /** Raw reported bytes from the collector samples. */
  reportedBytes: number;
  deviceId: string | null;
  deviceName: string | null;
  internal: boolean;
  /** Hostname — inventory name for known hosts (container/VM, DHCP lease) or
   *  best-effort reverse-DNS for external IPs (null when unknown). */
  hostname: string | null;
  /** Where the hostname came from ('inventory' = hosts table, 'reverse-dns'). */
  hostnameSource?: 'inventory' | 'reverse-dns' | null;
  /** Inventoried network this IP lives in (longest-prefix match), e.g. "LAN". */
  networkName: string | null;
  /** VLAN id of that network (null = untagged/unknown). */
  vlanId: number | null;
  /**
   * How many distinct exporters observed this IP's flows in the window. >1 =
   * several devices on the path exported the same traffic and it was
   * deduplicated to a single best observation (0 = pre-dedup data or one exporter).
   */
  observedBy: number;
  /** ISO-3166 alpha-2 country code from the active GeoIP database (null when no DB / no entry). */
  countryCode?: string | null;
  /** English country name from the active GeoIP database. */
  countryName?: string | null;
  /** Most-specific populated place (city, or subdivision fallback for MMDB sources). */
  city?: string | null;
}

export interface FlowTopTalkersResponse {
  fromMs: number;
  toMs: number;
  /** Which aggregate table served the window (flow_agg_5m or flow_agg_1h). */
  table: 'flow_agg_5m' | 'flow_agg_1h';
  sources: FlowTalker[];
  destinations: FlowTalker[];
}

/** One L4 port row by estimated bytes (GET /flows/ports). Port 0 = no transport header. */
export interface FlowPortRow {
  port: number;
  proto: number;
  estBytes: number;
  reportedBytes: number;
}

export interface FlowPortsResponse {
  fromMs: number;
  toMs: number;
  table: 'flow_agg_5m' | 'flow_agg_1h';
  /** Set when the drilldown was scoped to one host. */
  ip?: string;
  sourcePorts: FlowPortRow[];
  destinationPorts: FlowPortRow[];
}

/** One LOGICAL network by traffic (GET /flows/networks) — same grouping as the
 * Networks page (several interfaces on one subnet/VLAN collapse into one row). */
export interface FlowNetworkRow {
  /** Logical-network label — the group's named interface when one exists
   * (e.g. "NET_DMZ_WAN01"), else its canonical subnet; "(external)" for
   * internet-classified traffic, "(unknown)" for unmatched internal. */
  name: string;
  vlanId: number | null;
  /** All subnets of the group (v4 first) — empty for unknown/VLAN-only rows. */
  subnets?: string[];
  srcEstBytes: number;
  dstEstBytes: number;
  estBytes: number;
}

export interface FlowNetworksResponse {
  fromMs: number;
  toMs: number;
  table: 'flow_agg_5m' | 'flow_agg_1h';
  networks: FlowNetworkRow[];
}

/** One endpoint IP by traffic (GET /flows/inventory). */
export interface FlowInventoryIp {
  ip: string;
  /** Estimated bytes SENT from this IP over the window. */
  srcEstBytes: number;
  /** Estimated bytes RECEIVED by this IP over the window. */
  dstEstBytes: number;
}

/** One LOGICAL network by traffic (GET /flows/inventory) — `key` is exactly
 * the canonical identity GET /networks returns per row, so joining is direct. */
export interface FlowInventoryNetwork {
  key: string;
  srcEstBytes: number;
  dstEstBytes: number;
  estBytes: number;
}

/** Traffic statistics keyed for the Hosts/Networks pages (GET /flows/inventory). */
export interface FlowsInventoryResponse {
  fromMs: number;
  toMs: number;
  table: 'flow_agg_5m' | 'flow_agg_1h';
  perIp: FlowInventoryIp[];
  perNetwork: FlowInventoryNetwork[];
}

/** Per-device internet egress row (GET /flows/internet). */
export interface FlowInternetDevice {
  deviceId: string;
  deviceName: string | null;
  estBytes: number;
  distinctDestinations: number;
}

/** Per-country internet egress row (GET /flows/internet). `countryCode` is the
 * stored GeoIP ISO-3166 alpha-2 code — null for external destinations not yet
 * resolved by a database (no DB configured, or source without that IP). */
export interface FlowInternetCountry {
  countryCode: string | null;
  estBytes: number;
  distinctDestinations: number;
}

export interface FlowInternetResponse {
  fromMs: number;
  toMs: number;
  table: 'flow_agg_5m' | 'flow_agg_1h';
  total: { estBytes: number; distinctDestinations: number };
  perDevice: FlowInternetDevice[];
  /** Country aggregation over the stored GeoIP codes (empty when no DB). */
  perCountry?: FlowInternetCountry[];
}

/** One internal device-to-device pair by estimated bytes (GET /flows/pairs). */
export interface FlowPair {
  srcDeviceId: string;
  dstDeviceId: string;
  srcName: string | null;
  dstName: string | null;
  estBytes: number;
  distinctPairs: number;
  /** Busiest source IP of this pair (the actual host behind the device). */
  srcTopIp?: string | null;
  /** Hostname of that IP from the hosts inventory (container/VM name, DHCP lease). */
  srcTopHost?: string | null;
  /** Busiest destination IP of this pair. */
  dstTopIp?: string | null;
  /** Hostname of that IP from the hosts inventory. */
  dstTopHost?: string | null;
}

export interface FlowPairsResponse {
  fromMs: number;
  toMs: number;
  table: 'flow_agg_5m' | 'flow_agg_1h';
  pairs: FlowPair[];
}

/** One connection-history row for the queried IP (GET /flows/ip-history).
 *  Granularity: bucket × endpoint-pair × proto; direction is relative to the
 *  queried IP (computed database-side, correct for IPv6). */
export interface FlowIpHistoryRow {
  bucket: string;
  direction: 'in' | 'out';
  srcIp: string;
  dstIp: string;
  proto: number;
  bytes: number;
  estBytes: number;
  packets: number;
  srcPort: number;
  dstPort: number;
  srcHostname: string | null;
  dstHostname: string | null;
  srcCountryCode: string | null;
  dstCountryCode: string | null;
  srcDeviceId: string | null;
  dstDeviceId: string | null;
  srcDeviceName: string | null;
  dstDeviceName: string | null;
}

export interface FlowIpHistoryResponse {
  fromMs: number;
  toMs: number;
  table: 'flow_agg_5m' | 'flow_agg_1h';
  ip: string;
  rows: FlowIpHistoryRow[];
}

/** One international country→country traffic pair (GET /flows/map). Country
 * codes are ISO-3166 alpha-2; the site-side code is derived from the site's
 * coordinates against the stored basemap, the external side from GeoIP. */
export interface FlowMapInternationalPair {
  srcCountry: string;
  dstCountry: string;
  estBytes: number;
}

/** One national site→site traffic pair (GET /flows/map). */
export interface FlowMapNationalPair {
  srcSiteId: string;
  srcSiteName: string;
  srcLatitude: number | null;
  srcLongitude: number | null;
  dstSiteId: string;
  dstSiteName: string;
  dstLatitude: number | null;
  dstLongitude: number | null;
  estBytes: number;
  /** True when either site has no coordinates — the pair cannot be drawn. */
  unplaced: boolean;
}

/** A site with its WGS84 coordinates (map markers, GET /flows/map). */
export interface FlowMapSite {
  id: string;
  name: string;
  latitude: number | null;
  longitude: number | null;
}

export interface FlowMapResponse {
  fromMs: number;
  toMs: number;
  table: 'flow_agg_5m' | 'flow_agg_1h';
  international: FlowMapInternationalPair[];
  national: FlowMapNationalPair[];
  /** International bytes whose site endpoint has no resolvable country. */
  unplacedInternationalBytes: number;
  sites: FlowMapSite[];
}

/** Minimal GeoJSON shapes of the stored world map (GET /flows/map/basemap). */
export interface MapBasemapFeature {
  type: 'Feature';
  properties?: { iso?: string; name?: string };
  geometry?: { type: 'Polygon' | 'MultiPolygon'; coordinates: number[][][] | number[][][][] } | null;
}

/** Status of the map-basemap worker + the stored GeoJSON world map. */
export interface MapBasemapResponse {
  lastAttemptAt: string | null;
  lastSuccessAt: string | null;
  lastError: string;
  /** "183/249" while a build is in flight, empty when idle. */
  progress: string;
  /** ISO codes skipped for the current build (no matching OSM boundary). */
  skipped?: string[];
  fileId: string | null;
  source: 'osm' | 'custom';
  geojson?: { type: 'FeatureCollection'; features: MapBasemapFeature[] } | null;
}

/** One known internal device with its total estimated bytes over the window
 * (GET /flows/devices) — feeds node sizing on the topology page. */
export interface FlowDeviceRow {
  deviceId: string;
  deviceName: string | null;
  /** Traffic sourced from this device. */
  srcEstBytes: number;
  /** Traffic destined to this device. */
  dstEstBytes: number;
  estBytes: number;
}

export interface FlowDevicesResponse {
  fromMs: number;
  toMs: number;
  table: 'flow_agg_5m' | 'flow_agg_1h';
  devices: FlowDeviceRow[];
}

/** One gap-filled point of the flow timeseries (GET /flows/timeseries). */
export interface FlowTimeseriesPoint {
  /** Bucket start, ISO-8601. */
  bucket: string;
  estBytes: number;
}

export interface FlowTimeseriesResponse {
  fromMs: number;
  toMs: number;
  table: 'flow_agg_5m' | 'flow_agg_1h';
  bucket: '5m' | '1h';
  points: FlowTimeseriesPoint[];
}

/** Ingest queue counters of the flows worker on this API replica. */
export interface FlowIngestStats {
  queueDepth: number;
  enqueuedTotal: number;
  droppedTotal: number;
  insertedTotal: number;
  lastInsertAt: string | null;
  lastError: string | null;
}

/** Live stats of one flow-collector plugin instance (GET /flow-collectors). */
export interface FlowCollectorStats {
  id: string;
  name: string;
  reachable: boolean;
  samplesPerSec: number;
  tuplesPerSec: number;
  droppedTuplesTotal: number;
  queueDepth: number;
  pushesTotal: number;
  pushFailuresTotal: number;
}

export interface FlowCollectorsResponse {
  ingest: FlowIngestStats;
  collectors: FlowCollectorStats[];
}

/** Per-exporter source statistics (GET /flows/collectors/sources). */
export interface FlowCollectorSource {
  collectorId: string;
  collectorName: string | null;
  /** The exporter device's own IP (agentIp) — who sends the flow data. */
  agentIp: string;
  deviceId: string | null;
  deviceName: string | null;
  tuples: number;
  estBytes: number;
  lastSeenMs: number;
}

export interface FlowCollectorSourcesResponse {
  fromMs: number;
  toMs: number;
  totalTuples: number;
  totalEstBytes: number;
  sources: FlowCollectorSource[];
}

/** One security finding from the flow tiers (GET /flows/security). */
export interface FlowSecurityFinding {
  id: string;
  kind: FlowSecurityFindingKind;
  severity: 'info' | 'warning' | 'critical';
  srcIp: string;
  /** NULL for port-scan findings (the scan touched many destinations). */
  dstIp: string | null;
  detail: string;
  context: Record<string, unknown> | null;
  deviceId: string | null;
  deviceName: string | null;
  firstSeenAt: string;
  lastSeenAt: string;
  occurrences: number;
  status: 'open' | 'resolved';
  /** Suppression rule id that hides this row (null = visible). Suppressed rows never notify and never fire automations. */
  suppressedBy: string | null;
}

export interface FlowsSecurityResponse {
  findings: FlowSecurityFinding[];
  worker: {
    enabled: boolean;
    lastRunAt: string | null;
    lastError: string | null;
    cursorBucketMs: number;
    seenDstCount: number;
    beaconTrackedPairs: number;
    /** Historical backfill progress of the persistent seen-set baseline — null until the first state read. */
    seenBackfill: {
      pending: boolean;
      completedAt: string | null;
      cursorBucketMs: number | null;
    } | null;
  };
  /** DNS heuristic detectors (DGA + tunneling over dns_query_events) — same findings table, separate watermark scan. */
  dnsHeuristics?: {
    enabled: boolean;
    lastRunAt: string | null;
    lastError: string | null;
    watermarkMs: number;
    dgaDomainCacheSize: number;
    /** Clients with DGA-like domains tracked in the volume-gate window. */
    dgaTrackedClients: number;
    /** Clients that crossed the distinct-domain threshold (reporting every new domain for this boot). */
    dgaConfirmedClients: number;
    tunnelTrackedPairs: number;
  };
}

/** One network layer — a horizontal band of the topology view (GET /layers).
 * Built-ins (core/distribution/access/endpoint) are seeded at boot; custom
 * layers are user-created and deletable when unreferenced. */
export interface NetworkLayer {
  id: string;
  name: string;
  /** Band order — 1 is topmost. */
  sort: number;
  /** Hex accent color (e.g. "#e11d48") used for band headers + device chips. */
  color: string;
  isBuiltin: boolean;
}

export interface LayerCreateRequest {
  name: string;
  color?: string;
}

export interface LayerUpdateRequest {
  name?: string;
  color?: string;
  sort?: number;
}

/** One route entry from the cross-device inventory view. Rows are NOT merged
 * across devices — a route row is one entry on one device. Static and
 * dynamically-learned routes to the same destination appear as separate rows
 * (protocol is part of the identity). */
export interface RouteRow {
  deviceId: string;
  pluginId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  /** Display name of the reporting plugin instance (e.g. "OPNsense Plugin"). */
  pluginName?: string | null;
  /** Destination network as CIDR ("198.51.100.0/16", "0.0.0.0/0" for default). */
  destination: string;
  /** Next-hop gateway address or name ('' = directly connected / unknown). */
  gateway?: string;
  protocol: 'static' | 'connected' | 'ospf' | 'bgp' | 'rip' | 'other';
  /** Administrative distance (null when the source doesn't expose it). */
  distance?: number | null;
  /** Route metric / cost (null when n/a). */
  metric?: number | null;
  mtu?: number | null;
  status: 'active' | 'inactive' | 'unknown';
  /** Protocol-specific extras: uuid/description/gatewayStatus/gatewayLatencyMs
   * (OPNsense), rtgTag/peer/rawType (LCOS). */
  extra?: Record<string, unknown>;
  collectedAt: string;
}

// --- Static DNS entries (cross-device inventory, see GET /dns) -----------------

/** One device+plugin instance that holds a static DNS entry. */
export interface DnsDeviceMember {
  deviceId: string;
  pluginId: string;
  /** The addresses THIS device holds for the name (drift is visible per chip). Record type per address is derived from its shape (v4 = A, v6 = AAAA). */
  ips: string[];
  /** Distinct non-empty domain suffixes configured on this device for the name (empty when the vendor has no separate field — e.g. only OPNsense unbound splits hostname + domain). */
  domains?: string[];
  /** Distinct non-empty notes configured on this device for the name. */
  descriptions?: string[];
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  /** Display name of the reporting plugin instance. */
  pluginName?: string | null;
}

/** One static DNS name as presented by GET /dns — merged across devices.
 * `name` is lowercase (the grouping key); an entry present on several devices
 * carries one chip per device+plugin instance. */
export interface DnsRow {
  name: string;
  /** All addresses of this name anywhere, IPv4 first. Record type per address is derived from its shape (v4 = A, v6 = AAAA). */
  ips: string[];
  /** Distinct non-empty domain suffixes for the name across all devices (empty when no device splits hostname + domain — only OPNsense unbound does). */
  domains?: string[];
  /** Distinct non-empty notes for the name across all devices. */
  descriptions?: string[];
  devices: DnsDeviceMember[];
}

// --- DNS zones (authoritative side — DNS page Zones tab, GET /dns/zones) --------

/** One zone change event (device_dns_zone_events — appeared / serial-changed / disappeared). */
export interface DnsZoneEvent {
  detectedAt: string;
  kind: 'appeared' | 'serial-changed' | 'disappeared';
  /** Serial AFTER the change ('serial-changed'/'appeared'); null otherwise. */
  serial: string | null;
  /** Serial BEFORE the change ('serial-changed'); null for appeared/disappeared. */
  previousSerial: string | null;
}

/** One authoritative DNS zone (SOA summary + record counts + recent changes). */
export interface DnsZoneRow {
  deviceId: string;
  pluginId: string;
  domain: string;
  /** SOA serial — opaque change token (vendors render it numeric or as text). */
  serial: string | null;
  ttl: number | null;
  refresh: number | null;
  retry: number | null;
  expire: number | null;
  /** Vendor DNSSEC status text ('signed'/'unsigned' for netcup; null = vendor reports none). */
  dnssec: string | null;
  /** ISO timestamp of the last telemetry ingest that saw this zone. */
  lastSeenAt: string;
  /** True when the last ingest is older than 24h (plugin stopped reporting). */
  stale: boolean;
  /** Record count per type, e.g. { A: 2, MX: 1 } — empty when no records. */
  recordCounts: Record<string, number>;
  /** Recent change events, newest first, max 10. */
  recentEvents: DnsZoneEvent[];
  deviceName: string | null;
  managementAddress: string | null;
  siteName: string | null;
  pluginName: string | null;
}

/** One authoritative DNS zone record (drill-down, GET /dns/zones/:domain/records). */
export interface DnsZoneRecordRow {
  deviceId: string;
  pluginId: string;
  domain: string;
  hostname: string;
  type: string;
  priority: number | null;
  destination: string;
  /** Per-record TTL — null on vendors without one (netcup: the zone TTL applies). */
  ttl: number | null;
  state: string | null;
  /** Opaque vendor record id (netcup record `id`) — precise identity for dnszone.record.update/delete. */
  vendorRecordId: string | null;
  collectedAt: string;
  deviceName: string | null;
  siteName: string | null;
  pluginName: string | null;
}

// --- DHCP inventory (cross-device, see GET /dhcp) --------------------------------

/** One configured DHCP server network/pool range on one device. */
export interface DhcpNetworkRow {
  deviceId: string;
  pluginId: string;
  name: string;
  iface?: string | null;
  rangeStart: string;
  rangeEnd: string;
  cidr?: string | null;
  leaseTimeSeconds?: number | null;
  gateway?: string | null;
  dnsServers?: string | null;
  /** Vendor-side row identity used for deletion (dnsmasq range uuid, Kea subnet id…). */
  refId?: string | null;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
}

/** One static DHCP reservation (MAC → fixed IP) on one device. */
export interface DhcpReservationRow {
  deviceId: string;
  pluginId: string;
  mac: string;
  ip?: string | null;
  hostname?: string | null;
  /** Serving interface the mapping is scoped to (OPNsense staticmaps are per-interface). Null = not exposed. */
  iface?: string | null;
  /** Vendor-side row identity used for deletion (e.g. OPNsense uuid). Null = delete by MAC. */
  refId?: string | null;
  /** Vendor lease status when exposed (RouterOS 'bound'/'free') — badges live rows. */
  status?: string | null;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
}

/** Response of GET /dhcp — flat per-device rows (no cross-device merge). */
export interface DhcpOverview {
  networks: DhcpNetworkRow[];
  reservations: DhcpReservationRow[];
}

/** One structured log entry emitted by a plugin (see GET /logs). */
export interface LogEntry {
  id: string;
  /** Plugin instance id (the sender's effective UUID). */
  pluginId: string;
  /** Display name of the plugin instance. */
  pluginName?: string | null;
  /** Device the entry relates to; null for plugin-level events. */
  deviceId?: string | null;
  deviceName?: string | null;
  level: 'debug' | 'info' | 'warn' | 'error';
  message: string;
  /** Structured details ({endpoint, httpStatus, oid, ...}); null when absent. */
  context?: Record<string, unknown> | null;
  /** ISO-8601 timestamp from the plugin's clock (stored as received). */
  emittedAt: string;
}

/** Paged-mode envelope for GET /logs — returned when page/pageSize/all are sent; legacy callers get a plain LogEntry[]. */
export interface LogPagedResponse {
  rows: LogEntry[];
  total: number;
  /** Current 1-based page (1 in all-mode). */
  page: number;
  /** Rows per page (equals total in all-mode). */
  pageSize: number;
}

/** One row of the unified Logs view (GET /logs/unified) — plugin operational logs and device log lines merged into ONE time-ordered table. */
export interface UnifiedLogEntry {
  /** Source-prefixed id ("plugin:<uuid>" / "device:<uuid>") — unique across both tables. */
  id: string;
  source: 'plugin' | 'device';
  /** Epoch ms of the row's timestamp (normalized from each table's native format). */
  tsMs: number;
  level: 'debug' | 'info' | 'warn' | 'error';
  message: string;
  pluginId: string | null;
  pluginName?: string | null;
  deviceId: string | null;
  deviceName?: string | null;
  /** Device rows only — log file label / syslog tag. */
  appname?: string | null;
  /** Device rows only — originating hostname (management address). */
  hostname?: string | null;
  /** Device rows only — network origin of the syslog packet (socket remote address); set by the collector. */
  senderIp?: string | null;
  /** Plugin rows only — structured details ({endpoint, httpStatus, ...}). */
  context?: Record<string, unknown> | null;
}

/** Paged envelope for GET /logs/unified. */
export interface UnifiedLogsResponse {
  rows: UnifiedLogEntry[];
  total: number;
  page: number;
  pageSize: number;
}

/** Per-source syslog volume statistics (GET /logs/syslog-sources). */
export interface SyslogSourceStats {
  deviceId: string | null;
  senderIp: string | null;
  hostname: string | null;
  count: number;
  lastSeenMs: number;
}

export interface SyslogSourcesResponse {
  from: string;
  to: string;
  totalMessages: number;
  sources: SyslogSourceStats[];
}

// --- Notification center ------------------------------------------------------

export type NotificationSeverity = 'info' | 'warning' | 'critical';
export type NotificationSource = 'system' | 'device' | 'plugin';
export type NotificationKind =
  | 'new-destination' | 'port-scan' | 'egress-baseline' | 'beacon'
  | 'ioc-hit' | 'dns-ioc-hit' | 'dga' | 'dns-tunnel' | 'log-rule'
  | 'cve' | 'seccheck' | 'radius-auth-fail';
/** Mirror of the API's NOTIFICATION_KINDS — order matters for the editor grid. */
export const NOTIFICATION_KINDS: NotificationKind[] = [
  'new-destination', 'port-scan', 'egress-baseline', 'beacon',
  'ioc-hit', 'dns-ioc-hit', 'dga', 'dns-tunnel', 'log-rule',
  'cve', 'seccheck', 'radius-auth-fail',
];
export type NotificationStatus = 'open' | 'acknowledged' | 'resolved' | 'closed';

/** One notification-center row (see GET /notifications). */
export interface Notification {
  id: string;
  /** Stable identity of an ongoing condition; null for one-shot events. */
  dedupeKey?: string | null;
  severity: NotificationSeverity;
  source: NotificationSource;
  /** Security-alert family (a NOTIFICATION_KINDS value); null for non-security notifications. */
  kind?: string | null;
  pluginId?: string | null;
  pluginName?: string | null;
  deviceId?: string | null;
  deviceName?: string | null;
  title: string;
  message: string;
  context?: Record<string, unknown> | null;
  createdAt: string;
  lastSeenAt: string;
  occurrences: number;
  status: NotificationStatus;
  acknowledgedBy?: string | null;
  acknowledgedAt?: string | null;
  resolvedAt?: string | null;
}

/** Paged-mode envelope for GET /notifications — returned when page/pageSize are sent; legacy callers get a plain Notification[]. */
export interface NotificationPagedResponse {
  rows: Notification[];
  total: number;
  /** Current 1-based page. */
  page: number;
  /** Rows per page. */
  pageSize: number;
}

/** Per-user visibility prefs (source → allowed severities). */
export interface NotificationPrefs {
  userId: string;
  visibility: Record<string, NotificationSeverity[]>;
}

// --- Notification senders (rules + channels) ---------------------------------

/** One non-secret config field of a channel descriptor (drives dynamic forms). */
export interface NotificationChannelField {
  name: string;
  label: string;
  input: 'text' | 'number' | 'select' | 'boolean';
  required?: boolean;
  options?: string[];
  placeholder?: string;
}

/** One deliverable channel type a sender plugin supports (its catalog). */
export interface NotificationChannelDescriptor {
  type: string;
  label: string;
  description?: string;
  fields: NotificationChannelField[];
  /** Secret types acceptable as this channel's bound credential. Empty = none needed. */
  secretTypes?: string[];
}

/** One configured delivery endpoint (see GET /notification-channels). */
export interface NotificationChannel {
  id: string;
  name: string;
  pluginId: string;
  channelType: string;
  enabled: boolean;
  config: Record<string, unknown>;
  secretId?: string | null;
  /** Personal-channel owner (users.id); null = shared channel visible to everyone. */
  ownerId?: string | null;
  createdAt: string;
  updatedAt: string;
  pluginName?: string | null;
  typeLabel?: string | null;
  lastDelivery?: { status: 'sent' | 'failed'; sentAt: string; error: string | null } | null;
  ownerName?: string | null;
}

/** Create/update payload for a channel. */
export interface NotificationChannelInput {
  name: string;
  pluginId: string;
  channelType: string;
  enabled?: boolean;
  config?: Record<string, unknown>;
  secretId?: string | null;
  /** Personal channel for this user (yourself by default); immutable after creation. */
  ownerId?: string | null;
}

/** Rule filter — all fields optional (empty = matches everything). */
export interface NotificationRuleFilter {
  severities?: NotificationSeverity[];
  sources?: NotificationSource[];
  kinds?: NotificationKind[];
  deviceTags?: string[];
  vendors?: string[];
  deviceTypes?: string[];
  titleRegex?: string | null;
  messageRegex?: string | null;
}

/** WHO a rule targets (see the API's NotificationRuleAudience). */
export interface NotificationRuleAudience {
  type: 'all' | 'roles' | 'users';
  /** Required when type='roles': user matches if ANY of their roles is listed. */
  roleNames?: string[];
  /** Required when type='users': explicit user ids. */
  userIds?: string[];
  /** Channel types fanned out to each member's PERSONAL channels (empty = none). */
  fanOutTypes?: string[];
}

/** One notification rule (see GET /notification-rules). */
export interface NotificationRule {
  id: string;
  name: string;
  enabled: boolean;
  filter: NotificationRuleFilter;
  channelIds: string[];
  audience?: NotificationRuleAudience;
  titleTemplate: string;
  bodyTemplate: string;
  cooldownSec: number;
  createdAt: string;
  updatedAt: string;
  channelNames?: string[];
}

/** Create/update payload for a rule. */
export interface NotificationRuleInput {
  name: string;
  enabled?: boolean;
  filter?: NotificationRuleFilter;
  channelIds?: string[];
  audience?: NotificationRuleAudience;
  titleTemplate: string;
  bodyTemplate?: string;
  cooldownSec?: number;
}

/** One delivery attempt (audit trail; see GET /notification-deliveries). */
export interface NotificationDelivery {
  id: string;
  ruleId?: string | null;
  ruleName?: string | null;
  channelId: string;
  channelName?: string | null;
  channelType?: string | null;
  notificationId?: string | null;
  status: 'sent' | 'failed';
  error?: string | null;
  sentAt: string;
}

/** Which nav items can carry a badge count (mirrors the API's /counts keys). */
export type NavCountKey = 'notifications' | 'plans' | 'certificates' | 'updates' | 'securityChecks';

/** Per-user navigation preferences (order + hidden pages), additive over defaults. */
export interface NavPreferences {
  /** Nav path strings in the user's chosen order; unknown paths are ignored on merge. */
  navOrder: string[];
  /** Nav path strings the user has hidden from the sidebar. */
  hiddenPages: string[];
  // --- Date/time display preferences (see utils/time.tsx) ---------------------
  /** IANA timezone id for rendering timestamps; null/absent = follow the browser's local zone. */
  timezone?: string | null;
  /** Format preset: 'locale' (default), 'iso', 'us', 'eu'. */
  dateFormat?: string;
  /** Append a short timezone label in parentheses after rendered timestamps. */
  showTzSuffix?: boolean;
}

/** Aggregated nav-badge counts (keys present only when the caller may read that page). */
export type NavCounts = Partial<Record<NavCountKey, number>>;

// --- System/HA (Workers page) -------------------------------------------------

/** Runtime state of one worker role on THIS instance (GET /system/status). */
export interface WorkerRuntime {
  name: string;
  /** Advisory-lock key for this role (-1 = not leader-gated; every replica runs it). */
  leaderKey: number;
  isLeader: boolean;
  becameLeaderAt?: string | null;
  beatsCompleted: number;
  lastBeatStartedAt?: string | null;
  lastBeatFinishedAt?: string | null;
  lastBeatDurationMs?: number | null;
  beatErrors: number;
  lastError?: string | null;
  /** Nominal beat period in ms, or null when the worker schedules dynamically. */
  periodMs?: number | null;
  /** Estimated next scheduled execution (ISO), or null when unscheduled. */
  nextBeatAt?: string | null;
  /** Manual re-trigger availability (Workers page "Run now" button). */
  manualTrigger?: { registered: boolean; inFlight: boolean };
}

/** Telemetry poll-cycle counters (cycle guard + durations). */
export interface TelemetryCycleStats {
  cyclesCompleted: number;
  /** Beats skipped because the previous cycle was still running. */
  cyclesSkippedOverlap: number;
  devicesPolledLastCycle: number;
  assignmentsPolledLastCycle: number;
  lastCycleDurationMs?: number | null;
  /** /monitoring calls currently in flight (dispatcher budget gauge). */
  pollsInFlight?: number;
  /** Successful + failed polls completed in the trailing 60 s. */
  pollsPerMinute?: number;
  /** Assignments whose metrics deadline has passed but are waiting for a free slot. */
  overdueWaiting?: number;
  /** Duration of the most recent single /monitoring call (ms). */
  lastPollDurationMs?: number | null;
}

/** Live reverse-DNS wire-query counters (trailing-60s rate + totals). */
export interface RdnsStats {
  /** Live DNS requests sent since process start (cache hits excluded). */
  totalQueries?: number;
  /** Requests in the trailing 60 s. */
  queriesPerMinute?: number;
  /** Trailing-60s rate normalized to per-second. */
  reqPerSec?: number;
  /** ISO timestamp of the most recent wire query (null when none yet). */
  at?: string | null;
  /** Resolver mode used for the most recent query ('system' | 'custom' | 'doh'). */
  mode?: 'system' | 'custom' | 'doh' | null;
}

/** Recent leadership/error event (ring buffer, newest first). */
export interface SystemEvent {
  id: number;
  at: string;
  type: 'leadership-acquired' | 'leadership-lost' | 'worker-started' | 'beat-error' | 'manual-trigger';
  worker?: string | null;
  message: string;
}

/** One user table (or one partition, when listed in `partitions`). Regular and
 * partitioned-parent rows carry isPartitioned/partitionCount/partitionKey;
 * partition child rows carry bound + parent. */
export interface PostgresTableStat {
  name: string;
  approxRows: number;
  totalSizeBytes: number;
  totalSizePretty: string;
  /** True for partitioned parent tables (relkind 'p'). */
  isPartitioned?: boolean;
  /** Direct partition count (0/undefined when not partitioned). */
  partitionCount?: number;
  /** PARTITION BY definition, e.g. "RANGE (ts)" — set on partitioned parents only. */
  partitionKey?: string | null;
  /** Partition bound (e.g. "FOR VALUES FROM (...) TO (...)") — partition child rows only. */
  bound?: string | null;
  /** Parent table name — set on partition child rows only. */
    parent?: string;
  }

  export interface WaitEventStat {
    waitType: string;
    waitEvent: string;
    count: number;
  }

  export interface LongRunningTransaction {
    pid: number;
    usename: string;
    state: string;
    transactionDurationSec: number;
    queryDurationSec: number;
    query: string;
  }

  export interface TableBloatStat {
    name: string;
    liveTuples: number;
    deadTuples: number;
    deadTuplesPct: number;
    lastVacuum: string | null;
    lastAutovacuum: string | null;
  }

  /** Read-only Postgres snapshot (version, connections, ALL user tables + partitions). */
  export interface PostgresStats {
  version: string;
  databaseName: string;
  databaseSizePretty?: string;
  maxConnections: number;
  connectionsTotal: number;
  connectionsActive: number;
  connectionsIdle: number;
  /** Every user table (regular + partitioned parents), largest first. */
  tables: PostgresTableStat[];
  /** One row per partition of every user partitioned table (expandable detail). */
  partitions: PostgresTableStat[];
  /** Cache hit ratio (blks_hit / (blks_hit + blks_read)) — 0-1, higher is better. */
  cacheHitRatio: number;
  /** Current wait events for active connections. */
  waitEvents: WaitEventStat[];
  /** Long-running transactions (>60s) that may be blocking other operations. */
  longRunningTransactions: LongRunningTransaction[];
  /** Tables with highest dead tuple percentage (bloat candidates). */
  tableBloat: TableBloatStat[];
  /** Second-pool (tier-2 telemetry) snapshot — absent in single-instance mode.
   *  Mirrors the optional `telemetry` field that api/src/workers/stats.ts attaches
   *  to the system-status payload when DATABASE_URL_TELEMETRY is set. */
  telemetry?: PostgresStats;
}

/** Full system status payload (GET /system/status). */
export interface SystemStatus {
  instance: { hostname: string; pid: number; uptimeSeconds: number; nodeVersion: string };
  workers: WorkerRuntime[];
  telemetry: TelemetryCycleStats;
  /** Live rDNS wire-query rate (absent on older API versions). */
  rdns?: RdnsStats;
  events: SystemEvent[];
  postgres: PostgresStats;
}

/** Admin-tunable worker/HA settings (GET/PUT /system/settings). */
export interface SystemSettings {
  telemetryPollIntervalMs?: number;
  /** Inventory refresh window in ms — how often the slow/static collection runs. */
  telemetryInventoryWindowMs?: number;
  /** Max concurrent /monitoring calls in flight. */
  telemetryMaxConcurrency?: number;
  /** Random spread applied to each rescheduled deadline, percent of the window (0–90). */
  telemetryJitterPercent?: number;
  /** Unreachable-poll backoff cap in ms; delay doubles per consecutive failure up to this cap. 0 = disabled. */
  telemetryFailureBackoffCapMs?: number;
}

export interface SystemSettingsResponse extends SystemSettings {
  limits: {
    MIN_POLL_INTERVAL_MS: number;
    MAX_POLL_INTERVAL_MS: number;
    MIN_INVENTORY_WINDOW_MS: number;
    MAX_INVENTORY_WINDOW_MS: number;
    MIN_CONCURRENCY: number;
    MAX_CONCURRENCY: number;
    MIN_JITTER_PERCENT: number;
    MAX_JITTER_PERCENT: number;
  };
}

/** One central system setting (GET /settings). */
/** One built-in settings profile (metadata — no settings map; see /settings/profiles). */
export interface ProfileSummary {
  key: string;
  label: string;
  description: string;
  settingCount: number;
}

export interface ProfileApplyResult {
  profile: string;
  /** Keys whose stored rows were written (incl. the activeProfile marker). */
  applied: string[];
}

/** The JSON document produced by GET /settings/export. */
export interface ExportSettingsDocument {
  version: 1;
  exportedAt: string;
  app: string;
  profile: string;
  settings: Record<string, number | string | boolean>;
}

export interface ImportSettingsResult {
  applied: string[];
}

export interface SettingView {
  key: string;
  label: string;
  type: 'integer' | 'string' | 'boolean';
  category: string;
  help: string;
  unit?: string | null;
  /** Effective value (stored override ⊕ env default), already clamped. */
  value: number | string | boolean;
  /** Baseline the setting reverts to on reset. */
  defaultValue: number | string | boolean;
  isModified: boolean;
  min?: number | null;
  max?: number | null;
  pattern?: string | null;
  /** Set when the value is a plugin instance id — render a combobox (GET /settings/plugin-providers). */
  pluginCapability?: 'fileRepo' | 'webFetch' | null;
  /** Set when the value is a retention-policy id — render a policy combobox (GET /files/retention-policies); empty = no default. */
  retentionPolicyPicker?: boolean | null;
  /** Set when the value is a site id — render a site combobox (GET /sites); empty = all sites. */
  sitePicker?: boolean | null;
}

export interface SettingsListResponse {
  settings: SettingView[];
}

/** One registered plugin instance advertising a capability (Settings page pickers). */
export interface PluginProviderOption {
  id: string;
  name: string;
  endpoint: string;
  online: boolean;
}

/** One distinct (band, channel) pair broadcasting an SSID. */
export interface WifiChannelRef {
  /** '2.4' | '5' | '6'; '' when the device cannot say which band. */
  band: string;
  channel?: number | null;
}

/** One device broadcasting an SSID (one entry per device+plugin instance). */
export interface WifiDeviceRef {
  deviceId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
  /** Radio interface(s) broadcasting this SSID (e.g. "WLAN-1"). */
  interfaces: string[];
}

/** One SSID group in the cross-device WiFi overview (grouped by name). */
export interface WifiSsidGroup {
  name: string;
  channels: WifiChannelRef[];
  /** Distinct encryption values across the group; empty when not exposed. */
  security: string[];
  /** VLAN id — only set when unique across ALL rows of this SSID. */
  vlanId?: number | null;
  /** Connected clients currently associated with this SSID (all devices). */
  clientCount: number;
  airtimeMeanPct?: number | null;
  airtimeMaxPct?: number | null;
  devices: WifiDeviceRef[];
}

/** One channel bar in the per-band spectrum view (inSSIDer-style). */
export interface WifiChannelBar {
  channel: number;
  /** Worst-case airtime utilization across all devices on this channel. */
  utilizationPct?: number | null;
}

/** Own SSID marker at its channel position in the spectrum view. */
export interface WifiSsidMarker {
  name: string;
  channel: number;
}

/** Per-band spectrum data (2.4 / 5 / 6 GHz). */
export interface WifiBandView {
  band: '2.4' | '5' | '6';
  minChannel?: number | null;
  maxChannel?: number | null;
  /** Noisiest radio noise floor on this band (dBm) — shaded line under bars. */
  noiseFloorDbm?: number | null;
  channels: WifiChannelBar[];
  markers: WifiSsidMarker[];
}

/** Neighbor network seen by a device's scan engine (own BSSIDs excluded). */
export interface WifiNeighborRef {
  deviceId: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  bssid: string;
  ssid?: string | null;
  band: string;
  channel?: number | null;
  signalDbm?: number | null;
}

/** Response of GET /wifi — grouped SSIDs + per-band spectrum + neighbors. */
export interface WifiOverview {
  ssids: WifiSsidGroup[];
  bands: WifiBandView[];
  neighbors: WifiNeighborRef[];
}

// --- WLAN (canonical wlan_* mirror — Managed WLAN tab, phase 0) ------------
// Rows of the canonical wlan_* tables, mirrored from device controllers by the
// read-only import service (POST /wlan/import). Phase 0 is read-only against
// devices — device-side changes go through the plan/config workflow.

/** One logical WLAN network (SSID profile) row from GET /wlan/overview. */
export interface WlanSsidRecord {
  id: string;
  deviceId: string;
  /** Vendor-stable id: `wlan:<plugin>:<objectType>:<vendorName>` (spec §5). */
  vendorSsidId: string;
  name: string;
  enabled: boolean;
  hidden?: string | null;
  /** Bands the SSID is enabled on (e.g. 2.4 / 5 / 6). */
  bands?: string[];
  vlanMode?: string | null;
  vlanId?: number | null;
  tunnelMode?: string | null;
  security?: string | null;
  wpaVersions?: string[];
  /** RADIUS profile name; null = none. */
  radiusProfile?: string | null;
  clientIsolation?: boolean | null;
  maxClients?: number | null;
  /** RSSI threshold; null = not configured. */
  minRssi?: number | null;
  disassocRssi?: number | null;
  timeframe?: string | null;
  /** Name as it appears in the vendor config (pre-normalization). */
  rawName?: string | null;
  /** Unmapped vendor columns; passphrase-like values never land here. */
  vendorExt?: Record<string, string>;
  /** Epoch ms — when an import last wrote this row. */
  importedAt?: number;
  /** Epoch ms — last change to this row. */
  updatedAt?: number;
}

/** One physical WLAN parameter set (radio profile) row from GET /wlan/overview. */
export interface WlanRadioProfileRecord {
  id: string;
  deviceId: string;
  name: string;
  country?: string | null;
  channelProfile?: string | null;
  mgmtVlanId?: number | null;
  clientSteering?: string | null;
  txPower?: string | null;
  bandsEnabled?: string[];
  rawName?: string | null;
  vendorExt?: Record<string, string>;
  /** Epoch ms — when an import last wrote this row. */
  importedAt?: number;
}

/** One AP (or site default) → WLAN profile binding row from GET /wlan/overview. */
export interface WlanAssignmentRecord {
  id: string;
  deviceId: string;
  /** 'ap' = one Accesspoints row; 'default' = site-wide default. */
  targetType: 'ap' | 'default';
  /** AP MAC address, or the assignment-group name for 'default' rows. */
  targetRef: string;
  targetLabel?: string | null;
  profileName: string;
  /** Ordered logical-network vendorSsidIds referenced by the WLAN profile. */
  ssidRefs?: string[];
  radioProfileName?: string | null;
  apActive?: boolean | null;
  importedAt?: number;
}

/** One append-only drift event row from GET /wlan/drift (newest first). */
export interface WlanDriftEvent {
  id: string;
  /** Epoch ms — when the drift was detected. */
  tsMs: number;
  deviceId: string;
  /** wlan_imports row the drift was computed against. */
  importId: string;
  kind: 'added' | 'removed' | 'changed';
  /** 'ssid' | 'radioProfile' | 'assignment'. */
  objectType: string;
  objectName: string;
  /** For kind 'changed': the field that differs and its before/after values. */
  field?: string | null;
  before?: string | null;
  after?: string | null;
}

/** Per-family row counts of one import; null on failed imports. */
export interface WlanImportCounts {
  ssids: number;
  radioProfiles: number;
  assignments: number;
}

/** One wlan_imports row as surfaced by GET /wlan/imports + WlanOverview.lastImport. */
export interface WlanImportRow {
  id: string;
  /** Epoch ms — when the import ran. */
  importedAt: number;
  importedBy?: string | null;
  status: 'ok' | 'failed';
  counts?: WlanImportCounts | null;
  /** Drift total vs. the previous import; null when the row has no drift. */
  driftTotal?: number | null;
  /** Sanitized failure text (class/ids only); null on success. */
  error?: string | null;
}

/** Drift counts between two consecutive snapshots (WlanOverview.driftSummary). */
export interface WlanDriftCounts {
  added: number;
  removed: number;
  changed: number;
  total: number;
}

/**
 * Drift between two consecutive snapshots — the ARRAY shape stored in
 * wlan_imports.drift (added[]/removed[]/changed[] + total), NOT the
 * count-shaped WlanDriftSummary of the schema's TS type (Task 5 ruling).
 */
export interface WlanDriftDiff {
  added: Array<{ id: string; name: string }>;
  removed: Array<{ id: string; name: string }>;
  changed: Array<{
    objectType: string;
    objectName: string;
    field: string;
    before: string | null;
    after: string | null;
  }>;
  total: number;
}

/** Response of POST /wlan/import — the import service's summary (ids/counts only). */
export interface WlanImportSummary {
  importId: string;
  status: 'ok' | 'failed';
  counts: WlanImportCounts | null;
  /** Drift vs. the previous successful import (ARRAY shape); null on failed imports. */
  drift: WlanDriftDiff | null;
  capturedAt: string | null;
  /** Sanitized failure text (class/ids only); null on success. */
  error: string | null;
}

/** Response of GET /wlan/overview — canonical rows + last import + drift summary. */
export interface WlanOverview {
  ssids: WlanSsidRecord[];
  radioProfiles: WlanRadioProfileRecord[];
  assignments: WlanAssignmentRecord[];
  /** Latest import row (any status); null when the device has no imports. */
  lastImport?: WlanImportRow | null;
  /** Drift counts vs. the previous import (latest successful import); null when none. */
  driftSummary?: WlanDriftCounts | null;
}

/**
 * One broadcast SSID group from GET /wlan/mobileconfig-options — SSID discovery
 * for the .mobileconfig generator. Metadata only: secret values and secret
 * references NEVER appear here (ruling C4).
 */
export interface WlanMobileconfigSsid {
  /** Broadcast SSID (exact case) — the selection key sent to
   * POST /ca/wifi-certs/{serial}/mobileconfig. */
  rawName: string;
  /** Detected network type (psk wins over a vestigial RADIUS entry; a RADIUS
   * profile means EAP — UNM's own → eap-tls, else eap-peap). */
  type: 'eap-tls' | 'eap-peap' | 'psk' | 'open';
  /** Union of the member networks' WPA versions (WPA3 → WPA3, else WPA2, else None). */
  encryptionType: 'None' | 'WPA2' | 'WPA3' | 'Any';
  /** True when any member network is broadcast hidden. */
  hidden: boolean;
  /** Stored RADIUS profile value, mirrored faithfully (may be vestigial on psk rows). */
  radiusProfile: string | null;
  /** Logical network names sharing this broadcast SSID. */
  memberLogicalNetworks: string[];
  /** True when a credential binding exists AND the group needs one (psk/eap-peap).
   * Always false for eap-tls/open — a stray binding never surfaces (ruling C8). */
  credentialConfigured: boolean;
  /**
   * Kind of the bound credential ('psk' | 'peap'). OPTIONAL on the wire: the
   * key is OMITTED for eap-tls/open groups and for unbound SSIDs — treat
   * 'absent' as 'no credential' (Task 6 carry-item, Minor #2). Never the
   * secret value itself (ruling C4).
   */
  credentialType?: 'psk' | 'peap';
}

/** Response of GET /wlan/mobileconfig-options — SSID groups + credential metadata. */
export interface WlanMobileconfigOptions {
  ssids: WlanMobileconfigSsid[];
  /** Always [] at discovery — RADIUS trust anchors resolve server-side at
   * generation time, so this route never hard-fails on trust (ruling C3). */
  trustedServerNames: string[];
}

// --- Storage (cross-device filesystems + physical disks) -------------------

/** One filesystem/pool/dataset row from GET /storage. */
export interface StorageFilesystemRow {
  deviceId: string;
  pluginId: string;
  name: string;
  /** zfs-pool | zfs-dataset | ext4 | squashfs | usb | other (lowercase). */
  type: string;
  mountpoint?: string | null;
  sizeBytes?: number | null;
  usedBytes?: number | null;
  freeBytes?: number | null;
  /** ONLINE/DEGRADED/OFFLINE (ZFS) or up/down/unknown — lowercase. */
  status: string;
  /** Parent pool name for datasets; null for top-level pools/filesystems. */
  parent?: string | null;
  /** Plugin-specific details (JSON object): ZFS dataset props (quota, used-bytes,
   * compression, mount options), ... — consumed by expandable rows + future
   * config/state endpoints. */
  extra?: Record<string, unknown>;
  collectedAt: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
}

/** One physical disk/flash row from GET /storage. */
export interface StorageDiskRow {
  deviceId: string;
  pluginId: string;
  name: string;
  model?: string | null;
  serial?: string | null;
  capacityBytes?: number | null;
  /** hdd | ssd | flash | unknown (lowercase). */
  rotationRate: string;
  /** healthy | degraded | failed | unknown (lowercase). */
  health: string;
  poolName?: string | null;
  collectedAt: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
}

/** Response of GET /storage — filesystems (top table) + disks (bottom table). */
export interface StorageOverview {
  filesystems: StorageFilesystemRow[];
  disks: StorageDiskRow[];
}

// --- Shares (cross-device file-share exports + live client sessions) -------

/** One file-share export row from GET /shares. */
export interface ShareRow {
  deviceId: string;
  pluginId: string;
  /** Share/export name as reported (SMB share name, NFS path, iSCSI target, NVMe-oF NQN). */
  name: string;
  /** smb | nfs | iscsi | nvmeof (lowercase). */
  type: 'smb' | 'nfs' | 'iscsi' | 'nvmeof' | string;
  /** Dataset/path backing the share (null for block-protocol targets without a path). */
  path?: string | null;
  /** up | down | enabled | disabled | unknown (lowercase). */
  status: string;
  /** Number of active client sessions on this share (null when not observable). */
  sessionCount?: number | null;
  /** Plugin-specific details (JSON): smb {comment}, nfs {readOnly, hosts[]},
   * iscsi {id, iscsiName, datasets[]}, nvmeof {id, serialNumber, modelNumber, namespaces[]}. */
  extra?: Record<string, unknown>;
  collectedAt: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
}

/** One live file-share client session row from GET /shares (bottom panel). */
export interface ShareSessionRow {
  deviceId: string;
  pluginId: string;
  /** smb | nfs — the protocol of this session. */
  type: 'smb' | 'nfs';
  /** Share/export name the client is connected to ('' for NFS sessions without a resolvable share). */
  shareName: string;
  /** Client host address (IP or hostname as reported); '' = unknown. */
  clientAddress: string;
  /** Client username (SMB); null for NFS. */
  user?: string | null;
  /** Seconds this session has been open (null when not observable). */
  uptimeSeconds?: number | null;
  collectedAt: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
}

/** Response of GET /shares — share exports (top table) + live sessions (bottom panel). */
export interface SharesOverview {
  shares: ShareRow[];
  sessions: ShareSessionRow[];
}

// --- Containers (cross-device Apps/container workloads) --------------------

/** One docker network as reported in a container row's `extra.networks`. */
export interface ContainerNetwork {
  name: string;
  driver?: string | null;
  subnets?: string[];
}

/** One volume mount as declared in a container's compose config. */
export interface ContainerVolume {
  /** Host path or named volume (the source). */
  source: string;
  /** Path inside the container (the target); omitted when not resolvable. */
  target?: string;
  /** 'ro' | 'rw'. */
  mode?: string;
}

/** Per-service detail for multi-container apps (expandable rows).
 * mac/ip/startedAt are present when the plugin observed them via SSH
 * (`docker inspect`) — the vendor API exposes none of these. `volumes` come
 * from the compose config (app.config) and list this container's mounts. */
export interface ContainerServiceDetail {
  service?: string | null;
  image?: string | null;
  state?: string | null;
  /** Real container MAC (SSH `docker inspect` only). */
  mac?: string | null;
  /** Live IP on the primary network (SSH; falls back to compose static IP). */
  ip?: string | null;
  /** ISO start of the current RUNNING period (SSH only). */
  startedAt?: string | null;
  /** Volume mounts declared for this container (compose config). */
  volumes?: ContainerVolume[];
  // Live stats from `docker stats` over SSH (TrueNAS plugin) — absent until the
  // first enrichment cycle completes. CPU/RAM are instantaneous; the four rate
  // fields are AVERAGE throughput since the previous collection, bytes/s.
  /** Instantaneous CPU utilization in percent. */
  cpuPct?: number | null;
  memUsedBytes?: number | null;
  /** Memory limit in bytes — absent when the container has no limit. */
  memLimitBytes?: number | null;
  netRxRate?: number | null;
  netTxRate?: number | null;
  blkReadRate?: number | null;
  blkWriteRate?: number | null;
}

/** One App/container row from GET /containers. */
export interface ContainerRow {
  deviceId: string;
  pluginId: string;
  name: string;
  /** RUNNING | STOPPED | ... (uppercase). */
  state: string;
  image?: string | null;
  version?: string | null;
  upgradeAvailable?: boolean | null;
  /** Start of the current RUNNING period (ISO-8601). Real container start when
   * the plugin observed it via SSH (`docker inspect`); otherwise UNM-tracked from
   * state transitions — a lower bound that resets after restarts. Null for
   * non-RUNNING rows or apps observed already-running (UI shows "≥ X"). */
  startedAt?: string | null;
  /** Plugin-specific details (JSON): networks[], ips[], ports[], containerCount,
   * containers[] per-service detail, volumeMounts[]. */
  extra?: Record<string, unknown>;
  collectedAt: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
}

/** One docker image row from GET /containers (the `images` panel). */
export interface DockerImageRow {
  deviceId: string;
  pluginId: string;
  /** Full image reference (e.g. "nginx:1.27-alpine", "ghcr.io/x/y@sha256:..."). */
  name: string;
  sizeBytes?: number | null;
  /** ISO-8601 creation timestamp of the image. */
  createdAt?: string | null;
  /** True when a newer version is available (TrueNAS only; null elsewhere). */
  updateAvailable?: boolean | null;
  /** Dangling image (<none>:<none> / unreferenced layers). */
  dangling: boolean;
  extra?: Record<string, unknown>;
  collectedAt: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
}

/** Response of GET /containers — apps/containers (top table) + images (bottom panel). */
export interface ContainersOverview {
  containers: ContainerRow[];
  images: DockerImageRow[];
}

/** One durable application row from GET /applications — the app-observability
 *  identity layer (auto-seeded from container inventory; STALE-not-delete).
 *  Mirrors SerializedApplication in api/src/applications/rows.ts. */
export interface SerializedApplication {
  id: string;
  name: string;
  profileId: string | null;
  profileName: string | null;
  deviceName: string | null;
  sourceKind: string;
  status: string;
  /** Parsed health reasons (server parses the text column defensively —
   *  malformed data degrades to []). Field-for-field parity with
   *  api/src/applications/rows.ts SerializedApplication, plus the additive
   *  health-override flags below (optional — older writers omit them). */
  healthReasons: {
    severity: 'warning' | 'critical';
    message: string;
    /** Binds the reason to a catalog check id; absent = uncategorized. */
    checkId?: string;
    /** True when a health-override rule muted this reason. */
    muted?: boolean;
    /** The override rule that muted/re-graded this reason. */
    overrideId?: string;
  }[];
  image: string | null;
  lastSeenAt: string | null;
  staleSince: string | null;
  /** Live-inventory target (server-side containers join) — raw lists: `ports`
   *  published host ports, `exposedPorts` container-side image-EXPOSE ports.
   *  Endpoint display folds `ports[0] ?? exposedPorts[0]`. Empty when no
   *  container row matches the app's source. Field-for-field parity with
   *  api/src/applications/rows.ts SerializedApplication. */
  ips: string[];
  ports: string[];
  exposedPorts: string[];
  /** Container state at collection time ('RUNNING' | 'STOPPED' | …); null
   *  when no container row matches. */
  containerState: string | null;
}

// --- Collected app logs (Plan 3 — tier-2 log viewer) --------------------------

/** One collected app-log row (GET /applications/:id/logs over app_log_micro). */
export interface AppLogRow {
  id: string;
  tsMs: number;
  applicationId: string;
  deviceId: string | null;
  pluginId: string | null;
  level: 'debug' | 'info' | 'warn' | 'error';
  srcIp: string | null;
  user: string | null;
  method: string | null;
  path: string | null;
  status: number | null;
  bytes: number | null;
  message: string;
  extra: string;
}

/** One page of app logs. Keyset pagination: pass the previous page's
 *  `nextBefore` as `before` to walk further back in time. */
export interface AppLogPage {
  rows: AppLogRow[];
  nextBefore: number | null;
  hasMore: boolean;
}

// --- Collected app metrics (Plan 3b — metric sample viewer) -------------------

/** One collected metric sample (GET /applications/:id/metrics over
 *  app_metric_samples — one row per application per collection cycle). */
export interface AppMetricRow {
  collectedAt: string;
  metrics: Record<string, number>;
}

/** One page of metric samples. Limit-based (no keyset cursor in v1 — the
 *  viewer shows the newest window; `hasMore` reports older samples exist). */
export interface AppMetricPage {
  rows: AppMetricRow[];
  hasMore: boolean;
}

/** One per-application plugin binding — the broker's plain row (the POST/PATCH
 *  response shape; GET returns the enriched {@link SerializedApplicationPluginBinding}). */
export interface ApplicationPluginBinding {
  id: string;
  applicationId: string;
  pluginId: string;
  /** Credential source for this binding (null = no credentials). */
  secretId: string | null;
  /** Bound extra credential slots: slot name → secrets.id. */
  extraCredentials: Record<string, string>;
  createdAt: string;
}

/** Binding enriched with plugin identity + resolved credential labels for the
 *  Application Detail bindings section (GET /applications/:id/plugins view).
 *  Mirrors the broker's SerializedApplicationPluginBinding serializer field-for-field. */
export interface SerializedApplicationPluginBinding extends ApplicationPluginBinding {
  pluginName: string | null;
  /** Resolved label of the bound secret; null when unbound or the secret row is gone. */
  secretLabel: string | null;
  /** The plugin's declared credential slots with their bound state for display.
   *  `bound` is the UI's source of truth — `secretLabel` may be null while bound. */
  slots: { name: string; secretLabel: string | null; bound: boolean }[];
}

/** Body for POST /applications/:id/plugins (gated apps:write). */
export interface ApplicationPluginBindingInput {
  pluginId: string;
  /** Credential source (null or omitted = no credentials). */
  secretId?: string | null;
  /** Slot name → secrets.id; null clears a slot. Validated against the
   *  plugin's declared credentialSlots descriptors (no hardcoded vendor slots). */
  extraCredentials?: Record<string, string | null>;
}

// --- Device time (cross-device clock overview, Time page) -------------------

/** One device's reported clock from GET /device-time.
 * `available` is false when the assigned plugin can't read a wall clock
 * (SNMP-only / ICMP / …) or the reading has no resolvable instant — those
 * devices still appear so the page shows which boxes are covered. */
export interface DeviceTimeRow {
  deviceId: string;
  name: string;
  managementAddress: string;
  siteId?: string | null;
  /** Plugin that produced the latest snapshot (null when no telemetry yet). */
  pluginId?: string | null;
  /** ISO timestamp of the underlying telemetry row (null = never polled). */
  collectedAt?: string | null;
  available: boolean;
  /** Device's local wall clock as reported (ISO-8601, may carry an offset). */
  localIso?: string | null;
  /** IANA timezone identifier when known. */
  timezone?: string | null;
  /** Fixed UTC offset in minutes baked into the reading (when no IANA zone). */
  utcOffsetMinutes?: number | null;
  /** Absolute instant of the device clock, epoch ms (null = not resolvable). */
  deviceEpochMs?: number | null;
  /** UNM's own clock at response time, epoch ms. */
  unmNowMs: number;
  /** deviceEpochMs − unmNowMs — positive = device ahead, negative = behind. */
  driftMs?: number | null;

  // --- NTP-served time (generic-ntp plugin) ----------------------------------
  // The instant the device SERVES over its NTP/SNTP service — distinct from its
  // own system clock above (a box can serve accurate NTP while its wall clock is
  // off, or vice versa). All null when no NTP-capable plugin has reported.
  /** True when an NTP-served reading exists for this device. */
  ntpAvailable?: boolean;
  /** Plugin that produced the latest NTP-served reading (live-probe target). */
  ntpPluginId?: string | null;
  /** ISO timestamp of the underlying NTP telemetry row. */
  ntpCollectedAt?: string | null;
  /** UTC wall clock served by the device's NTP service (ISO-8601 "…Z"). */
  ntpTimeUtc?: string | null;
  /** Absolute instant served over NTP, epoch ms (null = not resolvable). */
  ntpEpochMs?: number | null;
  /** Stratum of the source (1 = reference clock … 15 = unsynchronized). */
  ntpStratum?: number | null;
  /** Reference ID (dotted IPv4 for stratum ≤ 1, else a 4-char tag like "GOOG"). */
  ntpReferenceId?: string | null;
  /** ntpEpochMs − reading instant — positive = serves ahead of UNM. */
  ntpDriftMs?: number | null;
}

/** Response of GET /device-time — every device with its clock + drift vs UNM. */
export interface DeviceTimeOverview {
  /** UNM's own clock at response time, epoch ms (the reference for all rows). */
  unmNowMs: number;
  devices: DeviceTimeRow[];
}

// --- Public NTP references (fleet time-base check, Time page) ---------------

/** One configured public NTP reference from GET /ntp-references. */
export interface NtpReferenceRow {
  /** Hostname or IP literal of the public reference. */
  server: string;
  port?: number | null;
  /** ok = healthy reply · unreachable = no reply/DNS failure · unsynced = server itself not synchronized (excluded from consensus). */
  status: 'ok' | 'unreachable' | 'unsynced';
  error?: string | null;
  rttMs?: number | null;
  /** Served instant − UNM clock at read time — positive = UNM behind, negative = ahead. Null when no usable instant. */
  driftMs?: number | null;
  stratum?: number | null;
  referenceId?: string | null;
  /** UTC wall clock served by the reference (ISO-8601 "…Z"). */
  timeUtc?: string | null;
  collectedAt: string;
}

/** Response of GET /ntp-references — all references + consensus verdict. */
export interface NtpReferenceOverview {
  /** UNM's own clock at response time, epoch ms. */
  unmNowMs: number;
  /** Median drift across healthy references (UNM vs international consensus). Null when no reference is currently healthy. */
  consensusMs?: number | null;
  /** How many healthy references contributed to the median. */
  sampleCount: number;
  references: NtpReferenceRow[];
}

/** One device attached to a VM — NIC, disk, display, CD-ROM, PCIe passthrough…
 * (from the plugin's `vms` metric, extra.devices[]). Generic across hypervisor
 * plugins: `dtype` is the appliance-native type; `label`/`detail` are pre-formatted. */
export interface VmDevice {
  /** Appliance-native device type (NIC | DISK | DISPLAY | CDROM | PCI | …). */
  dtype: string;
  /** The appliance's integer device id when known — target of vms.device-detach/edit. */
  id?: number;
  /** Primary display value (MAC, disk path, "Display (SPICE)", …). */
  label?: string;
  /** Secondary detail (model → bridge, controller type, resolution:port, …). */
  detail?: string;
}

/** @deprecated legacy shape — replaced by VmDevice[] in extra.devices. Kept so
 * older plugin versions' rows still parse (extra.nics) without breaking the UI. */
export interface VmNic {
  mac?: string;
  type?: string;
  nicAttach?: string;
}

/** One VM row from GET /vms. */
export interface VmRow {
  deviceId: string;
  pluginId: string;
  name: string;
  /** RUNNING | STOPPED | SUSPENDED | ... (uppercase). */
  state: string;
  vcpus?: number | null;
  /** Memory allocated in MiB. */
  memoryMiB?: number | null;
  /** Guest architecture / machine type when reported. */
  archType?: string | null;
  /** Start of the current RUNNING period (ISO-8601) — UNM-tracked from state
   * transitions, a lower bound that resets after restarts. Null for non-RUNNING rows. */
  startedAt?: string | null;
  /** Plugin-specific details (JSON): devices[] VmDevice (every attached device —
   * NICs, disks, displays, CD-ROMs, PCIe…), description, uuid, autostart. */
  extra?: Record<string, unknown>;
  collectedAt: string;
  deviceName?: string | null;
  managementAddress?: string | null;
  siteName?: string | null;
  pluginName?: string | null;
}

/** Response of GET /vms — one row per VM on one device (no cross-device merge). */
export interface VmsOverview {
  vms: VmRow[];
}

/** One file in the central repository (device-independent store of ISOs, firmware,
 * config backups and scripts — files live on a volume only the API mounts). */
export interface RepoFileEntry {
  id: string;
  /** Original file name as uploaded. */
  name: string;
  /** Open category set (iso | firmware | config-backup | script | other). */
  category: string;
  /** Flat feature tags (e.g. 'log-rules', 'threat-intel') — metadata for grouping/filtering only, never part of the storage path. */
  tags: string[];
  sizeBytes: number;
  sha256: string;
  uploadedBy: string | null;
  createdAt: string;
  /** File-repo plugin storing the bytes (capability `fileRepo`); null = api-local volume (legacy). */
  providerId?: string | null;
  /** Assigned retention policy id; NULL = NO policy → the file is kept FOREVER. */
  retentionPolicyId?: string | null;
  /** Display name for retentionPolicyId (resolved in list calls). */
  retentionPolicyName?: string | null;
  /** Display name for `uploadedBy` — user id resolved to username ('plugin' passes through). */
  uploadedByName?: string | null;
}

/** A registered file-repo storage backend (GET /files/providers). */
export interface RepoFileProvider {
  id: string;
  name: string;
  endpoint: string;
  online: boolean;
}

/** One usage record of a repo file (audit trail — which device, when). */
export interface RepoFileUse {
  id: string;
  fileId: string;
  deviceId: string | null;
  note: string | null;
  usedBy: string | null;
  createdAt: string;
  /** Display name for `usedBy` — user id resolved to username ('plugin' passes through). */
  usedByName?: string | null;
}

/** One retention lifecycle template (GET /files/retention-policies).
 * A file with NO assigned policy is kept forever; policies are ASSIGNED, never matched implicitly. */
export interface RetentionPolicy {
  id: string;
  name: string;
  description?: string | null;
  /** Exact category slug this policy applies to (null = any). */
  category?: string | null;
  /** JS regex source matched against the file NAME (null = any). */
  namePattern?: string | null;
  /** Delete files older than this many days (null/0 = no age limit). */
  maxAgeDays?: number | null;
  /** Per device key, keep only the newest N matching files (null/0 = none). */
  keepLatestPerDevice?: number | null;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
  /** Number of repo files currently assigned to this policy. */
  fileCount?: number;
}

/** Create/update payload for a retention policy (at least one retention dimension required). */
export interface RetentionPolicyInput {
  name: string;
  description?: string | null;
  category?: string | null;
  namePattern?: string | null;
  maxAgeDays?: number | null;
  keepLatestPerDevice?: number | null;
  enabled?: boolean;
}

/** Result of one retention sweep (worker or manual). */
export interface RetentionSweepResult {
  sweptAt: string;
  totalDeleted: number;
  /** backupsDeleted = backup archives removed by this policy — the sweep always emits it (0 when none). */
  perPolicy: Array<{ policyId: string; name: string; deleted: number; backupsDeleted: number }>;
}

// --- Certificate Authority (unm-ca / step-ca) types --------------------------
/** GET /ca/status — CA health + identity. */
export interface CaStatus {
  version: string;
  rootFingerprint: string;
  rootSubject: string;
  /** ISO expiry of the root certificate. */
  rootNotAfter: string;
  /** ISO expiry of the intermediate (signing) cert, when readable. */
  intermediateNotAfter?: string | null;
}

/** One certificate's public identity (GET /ca/identity). subject/issuer use Node's
 *  multiline "KEY=value" rendering; fingerprint256 is colon-separated hex. */
export interface CertIdentity {
  subject: string;
  issuer: string;
  fingerprint256: string;
  notBefore: string;
  notAfter: string;
  serial: string;
}

/** GET /ca/identity — the CA chain's current identity (root + intermediate).
 *  The provenance fields (source/importedAt/rootFingerprint/rootNotAfter/
 *  hasRootKey) are reported at the RESPONSE top level when the chain was
 *  imported (see CaIdentityResponse), not inside `identity` — they are
 *  optional here so callers that flatten the response still type-check. */
export interface CaIdentity {
  root: CertIdentity | null;
  intermediate: CertIdentity | null;
  /** 'imported' when an external chain was seeded via POST /ca/import. */
  source?: 'generated' | 'imported';
  /** ISO 8601 UTC — when the chain was imported (absent/null when generated). */
  importedAt?: string | null;
  /** SHA-256 fingerprint of the imported root, colon-separated hex. */
  rootFingerprint?: string | null;
  /** OpenSSL enddate string (e.g. "Dec 31 23:59:59 2027 GMT") — NOT ISO 8601. */
  rootNotAfter?: string | null;
  /** False when the imported chain had no root private key. */
  hasRootKey?: boolean | null;
}

/** POST /ca/rebootstrap body — optional CA subject-DN attributes (the
 *  dnSpec wire contract: unprefixed keys). Empty string = attribute omitted
 *  from the CA's certificate subjects; keys omitted entirely = inherit the
 *  server-side settings. */
export interface CaDnFields {
  organization: string;
  organizationalUnit: string;
  country: string;
  province: string;
  locality: string;
}

/** GET /ca/identity `configured` — the CA settings that seed the generated
 *  certificate subjects (ca-prefixed setting keys; empty string = attribute
 *  omitted). Mirrors the five CA-DN settings + caName. */
export interface CaConfigured {
  caName: string;
  caOrganization: string;
  caOrganizationalUnit: string;
  caCountry: string;
  caProvince: string;
  caLocality: string;
}

/** GET /ca/identity — full response: chain identity + configured name + import
 *  provenance. Per the committed route the provenance fields sit at the TOP
 *  LEVEL (not inside `identity`): null / 'generated' for a turnkey chain,
 *  marker values when an external chain was imported. */
export interface CaIdentityResponse {
  identity: CaIdentity;
  configured: CaConfigured;
  source: 'generated' | 'imported';
  importedAt: string | null;
  rootFingerprint: string | null;
  /** OpenSSL enddate string (e.g. "Dec 31 23:59:59 2027 GMT") — NOT ISO 8601. */
  rootNotAfter: string | null;
  hasRootKey: boolean | null;
}

/** POST /ca/rebootstrap — result of a destructive CA regeneration + client-cert re-issue. */
export interface CaRebootstrapResult {
  ok: boolean;
  identity: CaIdentity;
  reissue: { reissued: number; failed: { name: string; error: string }[] } | null;
  reissueError?: string;
  restartRequested: boolean;
  note?: string;
}

/** RADIUS server TLS identity summary (the cert the API renders for the
 *  RADIUS server onto the shared volume). */
export interface RadiusServerCertSummary {
  serial: string;
  subject: string;
  notBefore: string;
  notAfter: string;
  /** Issuer DN of the leaf (the intermediate). */
  issuer: string;
  certPath: string;
  keyPath: string;
  clamped?: boolean;
}

/** GET /ca/radius-server-cert — status of the RADIUS server TLS identity the
 *  API rendered onto the shared volume. present:false or selfSigned:true = the
 *  radius container is still on its self-signed fallback (clients that imported
 *  the UNM root will NOT trust it). */
export interface RadiusServerCertStatus {
  present: boolean;
  certPath: string;
  keyPath: string;
  serial?: string;
  subject?: string;
  issuer?: string;
  notBefore?: string;
  notAfter?: string;
  sanDns?: string[];
  /** True when subject === issuer (i.e. still the self-signed fallback). */
  selfSigned?: boolean;
  parseError?: boolean;
}

/** POST /ca/import — result of a successful external-chain import. Mirrors the
 *  rebootstrap result (the same post-handling runs), plus the RADIUS server
 *  identity re-issue. A 200 always means the import itself succeeded; the
 *  reissue/serverCert steps are isolated and reported, never fatal. */
export interface CaImportResult {
  ok: boolean;
  identity: CaIdentity;
  reissue: { reissued: number; failed: { name: string; error: string }[] } | null;
  reissueError?: string;
  serverCert: RadiusServerCertSummary | null;
  serverCertError?: string;
  restartRequested: boolean;
  /** Joined notes — e.g. the marker note ('WARNING root expired') and/or
   *  client-cert re-issue guidance. */
  note?: string;
}

/** Import-channel state token (GET /ca/import-status → status.state). The API
 *  spec enumerates a closed set, but the API parser is deliberately generic —
 *  typed as a union of the known values plus `string` so callers MUST handle
 *  unknown states defensively (never crash, never hang). Terminal for the UI:
 *  'done' (success) and 'failed-validation' (permanent rejection); 'failed' is
 *  transient — the request stays queued for the CA-side retry. */
export type CaImportState =
  | 'idle'
  | 'running'
  | 'done'
  | 'failed'
  | 'failed-validation'
  | (string & {});

/** The durable import-mode marker (public metadata only — no key material). */
export interface CaImportMarker {
  secretId: string;
  providerEndpoint: string;
  /** ISO 8601 UTC. */
  importedAt: string;
  /** SHA-256 fingerprint, colon-separated hex. */
  rootFingerprint: string;
  /** OpenSSL enddate string (e.g. "Dec 31 23:59:59 2027 GMT") — NOT ISO 8601. */
  rootNotAfter: string;
  hasRootKey: boolean;
  /** Present only when the imported root was already expired on import. */
  note?: string;
}

/** GET /ca/import-status — the import channel's state + the durable
 *  import-mode marker (non-null only while the CA is externally managed). */
export interface CaImportStatus {
  status: { state: CaImportState; detail: string };
  marker: CaImportMarker | null;
}

/** POST /ca/import/remove — result of leaving import mode. The imported chain
 *  stays active and serving; re-bootstrap becomes available again. */
export interface CaImportRemoveResult {
  ok: boolean;
  note?: string;
}

export type CaKeyType = 'ec-p256' | 'ec-p384' | 'rsa-2048' | 'rsa-3072' | 'rsa-4096';

/** POST /ca/enroll — issued EAP-TLS client cert (no key material in the response). */
export interface CaEnrollResult {
  serial: string;
  cn: string;
  notBefore: string;
  notAfter: string;
  /** True when the chain guard shortened the requested validity. */
  clamped?: boolean;
  clampReason?: string;
}

/** One enrolled WiFi (EAP-TLS) client cert (GET /ca/wifi-certs). No key material. */
/** One EAP-TLS enrollment invite (admin view — token fields never included). */
export interface WifiCertInviteView {
  id: string;
  name: string;
  serial: string;
  /** Computed server-side: pending + past expiresAt reads as 'expired'. */
  status: 'pending' | 'redeemed' | 'revoked' | 'expired';
  createdAt: string;
  expiresAt: string;
  redeemedAt?: string | null;
  redeemedIp?: string | null;
  redeemedUserAgent?: string | null;
  revokedAt?: string | null;
  revokedReason?: string | null;
  contactEmail?: string | null;
  contactPhone?: string | null;
  otpEnabled: boolean;
  otpTarget?: string | null;
  otpSends: number;
  otpAttempts: number;
  channelId?: string | null;
  createdBy: string;
}

/** POST /ca/wifi-cert-invites + GET .../link response — raw token shown ONCE. */
export interface WifiCertInviteCreateResult {
  invite: WifiCertInviteView;
  token: string;
  url: string;
}

/** One row of GET /ca/audit (password reveals, invite lifecycle, portal redemptions). */
export interface CaAuditEntry {
  id: string;
  tsMs: number;
  actor: string;
  action: string;
  targetType: string;
  targetId: string;
  /** Raw JSON string (server does not parse it). */
  detail?: string | null;
  ip?: string | null;
  userAgent?: string | null;
}

export interface WifiClientCert {
  name: string;
  cn: string;
  organization: string;
  organizationalUnit: string;
  sans: string[];
  keyType: CaKeyType;
  serial: string;
  issuer: string;
  notBefore: string;
  notAfter: string;
  status: 'issued' | 'revoked';
  revokedAt?: string | null;
  createdAt: string;
}

/** GET /ca/wifi-certs/:serial/download?format=p12 — PKCS#12 install bundle. */
export interface WifiP12Bundle {
  format: 'p12';
  /** Base64-encoded .p12 bytes (leaf + intermediates + private key). */
  p12Base64: string;
  /** Random import password — shown to the user for re-entry on import. Returned once. */
  password: string;
}

/** A reusable client-cert enrollment template (GET /ca/client-cert-templates).
 *  Pure metadata — creating/editing templates is NOT plan-gated, but USING a
 *  template still enrolls through the 'ca.client-cert.enroll' system plan. */
export interface ClientCertTemplate {
  id: string;
  name: string;
  cn: string;
  organization: string;
  organizationalUnit: string;
  sans: string[];
  keyType: CaKeyType;
  /** Validity in days; null = CA default. */
  days: number | null;
  createdAt: string;
  updatedAt: string;
}

export interface ClientCertTemplateInput {
  name?: string;
  cn?: string;
  organization?: string;
  organizationalUnit?: string;
  sans?: string[];
  keyType?: CaKeyType;
  days?: number | null;
}

// --- RADIUS server (unm-radius sidecar — FreeRADIUS EAP-TLS) -----------------
/** One NAS client allowed to send RADIUS requests (GET /radius/nas-clients).
 *  The shared secret is a reference to the secrets table — only metadata is
 *  returned, never the value. */
export interface RadiusNasClient {
  id: string;
  name?: string | null;
  ip: string;
  /** Radio BSSIDs — one per radio band on multi-band APs (e.g. tri-band:
   *  three) — resolves the NAS name in the auth log / notifications when the
   *  AP reports BSSID:SSID instead of its IP as Called-Station-Id. */
  bssids?: string[];
  /** Reference to secrets.id holding the shared secret; null = not configured. */
  secretId?: string | null;
  /** Display label of the referenced secret (metadata only). */
  secretLabel?: string | null;
  /** The secret's type (e.g. apiKeyNoSecret, tunnelPsk) for the picker UI. */
  secretType?: string | null;
  createdAt: string;
}

/** GET /radius/status — self-monitoring state of the unm-radius sidecar. */
export interface RadiusStatus {
  enabled: boolean;
  /** Latest probe outcome; null until the monitor worker has run once. */
  probe: {
    lastProbeAt: string | null;
    /** ok = well-formed reply (Access-Reject is expected for the EAP-only site). */
    outcome: 'ok' | 'bad-auth' | 'timeout' | null;
    packetType: string | null;
    latencyMs: number | null;
    detail: string | null;
  } | null;
  last24h: { rejects: number; accepts: number; lastAttemptAt: string | null };
}

/** One row of the RADIUS authentication log (GET /radius/auth-log). */
export interface RadiusAuthLogRow {
  id: number;
  username: string;
  result: 'accept' | 'reject' | string | null;
  calledStationId?: string | null;
  callingStationId?: string | null;
  authdate: string;
  /** Read-time inventory enrichment (null when unmatched or a lookup failed). */
  clientName?: string | null;
  clientKind?: 'documented-host' | 'live-host' | 'cert' | null;
  clientDetail?: string | null;
  nasName?: string | null;
}

/** Paged-mode envelope for GET /radius/auth-log — returned when page/pageSize are sent; legacy callers get a plain RadiusAuthLogRow[]. */
export interface RadiusAuthLogPagedResponse {
  rows: RadiusAuthLogRow[];
  total: number;
  /** Current 1-based page. */
  page: number;
  /** Rows per page. */
  pageSize: number;
}

/** Latest poll snapshot of ONE RADIUS failover slave (radius_slave_monitor row). */
export interface RadiusSlaveMonitorSnapshot {
  lastCheckAt: string | null;
  /** Whether the last poll reached the peer API (false = down/unreachable). */
  reachable: boolean;
  /** Whether RADIUS is enabled ON THE SLAVE (null = unknown yet). */
  radiusEnabled?: boolean | null;
  probeOutcome: 'ok' | 'bad-auth' | 'timeout' | null;
  packetType: string | null;
  latencyMs: number | null;
  detail: string | null;
  accepts24h: number;
  rejects24h: number;
  lastAttemptAt: string | null;
  /** Set when the peer was unreachable / answered an error. */
  error?: string | null;
}

/** One RADIUS failover slave = a push replication target carrying `radius` (GET /radius/slaves). */
export interface RadiusSlaveStatus {
  targetId: string;
  name: string;
  baseUrl: string;
  intervalMinutes: number | null;
  lastSyncAt: string | null;
  /** Outcome of the last config sync (null = never synced yet). */
  lastSyncStatus: 'ok' | 'error' | null;
  /** Latest poll snapshot; null until the monitor worker has polled once. */
  monitor: RadiusSlaveMonitorSnapshot | null;
}

/** Per-user RADIUS reply profile — keyed by client cert serial (EAP-TLS). */
export interface RadiusUserProfile {
  id: string;
  /** Client cert serial (lowercase hex, no 0x prefix) — unique. */
  serial: string;
  name?: string | null;
  /** Name of the matching wifi_client_certs row (metadata only). */
  certName?: string | null;
  /** VLAN for the session (Tunnel-Private-Group-ID + IEEE-802 tunnel pair). */
  vlanId?: number | null;
  /** Static IPv4 for the session (Framed-IP-Address). */
  framedIp?: string | null;
  /** Static IPv6 for the session (Framed-IPv6-Address). */
  framedIpv6?: string | null;
  /** Force re-auth after N seconds. */
  sessionTimeoutSec?: number | null;
  /** Drop the session after N seconds of inactivity. */
  idleTimeoutSec?: number | null;
  /** Human note on accept/reject (Reply-Message). */
  replyMessage?: string | null;
  createdAt: string;
}

// --- Backup / restore / replication types -----------------------------------
/** GET /backups/meta — section keys, presets and excluded-table info. */
export interface BackupMeta {
  sections: Array<{ key: string; tables: string[] }>;
  presets: Record<string, string[]>;
  excludedTables: string[];
}

/** The manifest inside a .unmbak.gz archive (also returned by restore upload). */
export interface BackupManifest {
  format: 'unm-backup';
  schemaVersion: number;
  exportedAt: string;
  instanceName?: string;
  buildTag?: string;
  scope: string;
  /** True when the archive carries a passphrase-encrypted device-credentials envelope. */
  secretsEncrypted?: boolean;
  sections: Record<string, { rowCount: number; tables: Record<string, number> }>;
}

/** A stored backup row (GET /backups). `sections` is a JSON-encoded string. */
export interface BackupEntry {
  id: string;
  name: string;
  scope: string;
  sections: string | string[];
  sizeBytes: number;
  sha256: string;
  source: 'local' | 'repo';
  providerId: string | null;
  createdAt: string;
  /** Destination display name (repo rows) — "unknown provider <id>" when gone. */
  providerName?: string | null;
  /** Retention policy assigned when the backup was created; null = keep forever. */
  retentionPolicyId: string | null;
  /** Automation whose internal backup action produced this backup; null for manual/API-created backups. */
  automationId: string | null;
  /** backupPassphrase secret linked to this backup's secrets envelope; null when unencrypted or the secret was reclaimed. */
  secretsPassphraseSecretId: string | null;
  /** Local bytes deleted out-of-band — metadata row remains. */
  fileMissing?: boolean;
}

/** Per-table merge counts inside a SectionMergeReport. */
export interface TableMergeResult {
  table: string;
  created: number;
  updated: number;
  skipped?: number;
}

/** Per-section result of a restore/replication apply (POST /backups/restore/apply). */
export interface SectionMergeReport {
  section: string;
  tables: TableMergeResult[];
  warnings: string[];
  /** Set when this section failed and rolled back — the other sections still applied. */
  error?: string;
}

/** A replication target row — the peer token and secrets passphrase are never returned. */
export interface ReplicationTarget {
  id: string;
  name: string;
  baseUrl: string;
  direction: 'push' | 'pull';
  enabled: boolean;
  intervalMinutes: number | null;
  excludeKeys: string[];
  /** Sections to sync; empty = all portable sections (e.g. ["radius"] for a failover slave). */
  sections: string[];
  lastSyncAt: string | null;
  lastSyncStatus: 'ok' | 'error' | null;
  lastError: string | null;
  lastReport: Record<string, unknown>;
  createdAt: string;
}

/** Create/update body for a replication target (PATCH requires name+baseUrl+token). */
export interface ReplicationTargetInput {
  name: string;
  baseUrl: string;
  token: string;
  direction?: 'push' | 'pull';
  enabled?: boolean;
  intervalMinutes?: number | null;
  excludeKeys?: string[];
  /** Sections to sync; empty/omitted = all portable sections. */
  sections?: string[] | null;
  /** Ship the passphrase-encrypted secrets section too (push direction only). */
  includeSecrets?: boolean;
  /** Passphrase for the secrets envelope — required when includeSecrets is set. */
  secretsPassphrase?: string | null;
}

/** Outcome of one replication sync (manual or scheduled). */
export interface SyncReport {
  status: 'ok' | 'error';
  at: string;
  direction: 'push' | 'pull';
  sections?: string[];
  tables?: TableMergeResult[];
  warnings?: string[];
  error?: string;
}

/** Device-level access scope rules — a user may see any device matching ANY rule. Empty = unrestricted. */
export interface DeviceScope {
  /** Visible devices assigned to any of these site ids. */
  siteIds?: string[];
  /** Visible devices carrying any of these tags. */
  tags?: string[];
  /** Explicitly visible device ids. */
  deviceIds?: string[];
  /** Visible devices belonging to any of these device groups. */
  groupIds?: string[];
}

/** A user account (never includes password hashes or TOTP secrets). */
export interface User {
  id: string;
  username: string;
  roles: string[];
  /** Explicit permission grants only (role-derived ones are added at login). */
  permissions: string[];
  /** The user's OWN device-scope rules (role scopes are unioned server-side). Empty = unrestricted. */
  deviceScope?: DeviceScope;
  /** True when ANY second factor is enrolled (TOTP or ≥1 passkey). */
  twoFactorEnabled: boolean;
  totpEnabled?: boolean;
  passkeyCount?: number;
  createdAt?: string;
  /** Disabled accounts are rejected at login and their live sessions terminate. */
  disabled?: boolean;
  /** Most recent successful authentication (drives the inactivity auto-disable sweep). */
  lastLoginAt?: string | null;
  /** Set when the first-run setup wizard is completed or skipped (null = not yet). */
  onboardedAt?: string | null;
}

/** Credential policy — 2FA requirements, password rules and session caps. A per-user override wins over the global default field by field. */
export interface CredentialPolicy {
  /** Enrolled methods that satisfy login step 2 (empty = no 2FA). */
  requiredMethods: ('totp' | 'webauthn')[];
  /** Session AMRs that satisfy require2FA (config-job submission etc.). */
  gateAmrs: string[];
  /** Minimum characters for new/reset passwords (null = built-in default of 8). */
  minPasswordLength: number | null;
  /** Force a password change after this many days (null = no forced rotation). */
  passwordMaxAgeDays: number | null;
  /** Auto-disable the account if it has not logged on for this many days (null = off). */
  inactiveDisableAfterDays: number | null;
  /** Per-user cap on session lifetime in seconds — sessions expire at min(global, this) (null = inherit global). */
  sessionTimeoutSeconds: number | null;
  /** Whether the user may extend their own session via a 2FA revalidation. False = hardening kill switch. */
  allowSessionExtension?: boolean;
}

export interface PolicyWithSource {
  /** The EFFECTIVE policy (per-user override merged onto the global default). */
  policy: CredentialPolicy;
  /** The raw per-user override row; null when no override exists. */
  override: CredentialPolicy | null;
  /** Where the effective policy comes from (user = has an override). */
  source: 'user' | 'global';
}

/** TOTP enrollment payload returned by user-create / totp-enroll. */
export interface TotpEnrollment {
  /** Base32 TOTP secret (shown as text + QR code). */
  secret: string;
  /** otpauth:// URI for authenticator-app setup. */
  otpauthUri: string;
}

/** A named bundle of permissions (roles are expanded at login time). */
export interface Role {
  name: string;
  description?: string | null;
  permissions: string[];
  /** Group-level device-scope default for every member carrying this role. Empty = unrestricted. */
  deviceScope?: DeviceScope;
  createdAt?: string;
}

export interface PermissionCatalog {
  permissions: { id: string; description: string; /** Set for plugin-declared permissions (fine-grained RBAC). */ pluginName?: string; /** Action ids the declaring plugin associated with this permission. */ actions?: string[] }[];
  roles: { name: string; description?: string | null; permissions: string[]; deviceScope?: DeviceScope }[];
}

export interface DeviceCreateRequest {
  groupId?: string | null;
  name: string;
  vendor: string;
  /** All roles this device fulfills, e.g. ["router", "firewall"] (required). */
  deviceTypes: string[];
  /** Free-form user tags for filtering / plan targeting (optional). */
  tags?: string[];
  /** Primary address — IPv4, IPv6 literal, or DNS name (no scheme). */
  managementAddress: string;
  /** Optional assigned site. */
  siteId?: string | null;
  /** Optional secondary IPs registered at creation time. */
  ips?: string[];
  /** At least one plugin assignment; the first becomes primary. */
  plugins: DevicePluginAssignmentInput[];
  /** Optional hardware model (from a plugin's advertised catalog). */
  model?: string | null;
  /** Optional firmware version for the selected model. */
  firmwareVersion?: string | null;
  /** Manual topology-layer override (a network_layers id); null/omitted = auto-classify. */
  layerOverride?: string | null;
  /** Per-device metrics poll window in ms; null/omitted = inherit plugin/system default. */
  pollIntervalMs?: number | null;
  /** Telemetry polling toggle (default true); disabled devices keep their history. */
  enabled?: boolean;
}

export interface Device {
  id: string;
  name: string;
  vendor: string;
  /** Legacy single type (first of `deviceTypes`) — kept for old clients. */
  deviceType?: string | null;
  /** All roles this device fulfills, e.g. ["router", "firewall"]. */
  deviceTypes: string[];
  /** Free-form user tags for filtering / plan targeting. */
  tags: string[];
  managementAddress: string;
  siteId?: string | null;
  /** Display name of the assigned site (null = unassigned). */
  siteName?: string | null;
  /** Device group this device belongs to (null = unassigned). */
  groupId?: string | null;
  /** Display name of the assigned group (null = unassigned). */
  groupName?: string | null;
  status: string;
  /** Human-readable reasons for a non-ok status — rendered as a badge tooltip. */
  healthReasons?: DeviceHealthReason[];
  /** All addresses, primary first (list endpoints include this). */
  ips?: DeviceAddress[];
  /** Assigned plugins (list endpoints include this). */
  plugins?: DevicePluginAssignment[];
  /** Headline metrics (marked `summary` by the plugin) for inline table display. */
  summaryMetrics?: SummaryMetric[];
  /** Hardware model selected from a plugin's advertised catalog (null = unset). */
  model?: string | null;
  /** Firmware version for the selected model (null = unset). */
  firmwareVersion?: string | null;
  /** Manual topology-layer override (a network_layers id); null = auto-classify. */
  layerOverride?: string | null;
  /** Per-device metrics poll window in ms (null = inherit plugin/system default). */
  pollIntervalMs?: number | null;
  /** Firmware version detected by the plugins' latest telemetry (list endpoints only; null = not reported). */
  detectedFirmwareVersion?: string | null;
  /** Serial number from the plugins' latest telemetry (list endpoints only; null = not reported). */
  serialNumber?: string | null;
  /** Telemetry polling toggle — disabled devices are not polled; their historical
   * data and last metrics stay preserved. Defaults to true when absent. */
  enabled?: boolean;
}

/** Per-device outcome of a forced refresh (POST /devices/refresh). */
export interface DeviceRefreshResult {
  deviceId: string;
  /** Device display name (empty for unknown ids). */
  name: string;
  /** True when at least one assignment was polled successfully. */
  ok: boolean;
  /** Number of plugin assignments re-polled (0 = none possible). */
  assignmentsPolled: number;
  results: { pluginId: string; health: string; reachable: boolean; error?: string }[];
  /** Device-level problem (unknown device / polling disabled) — no polls ran. */
  error?: string;
}

/** One supported device model as advertised by a plugin in /discover.
 * Drives the Model + Firmware dropdowns in the device create/edit form. */
export interface DeviceModelEntry {
  /** Vendor this entry applies to (matches one of the plugin's `vendors`). */
  vendor: string;
  /** Display name of the hardware model, e.g. "LX45". */
  model: string;
  /** Optional icon path relative to the plugin root (served via the API icon proxy). */
  iconPath?: string;
  /** Optional list of firmware versions for this model (plain strings). */
  firmwareVersions?: string[];
  /** Suggested topology layer for devices of this model (a network_layers id). */
  defaultLayerId?: string;
}

/** Builds the URL of a plugin's icon through the API proxy.
 * `path` overrides the plugin's default iconUrl (used for per-model icons). */
export function pluginIconUrl(pluginId: string, path?: string | null): string {
  const p = path ? encodeURIComponent(path) : '';
  return `${BASE}/plugins/${encodeURIComponent(pluginId)}/icon${p ? `?path=${p}` : ''}`;
}

/** Builds the URL of a plugin's static text asset (LICENSE.md, docs/*.md)
 * through the API proxy. `path` defaults to the plugin's advertised docPath. */
export function pluginAssetUrl(pluginId: string, path?: string | null): string {
  const p = path ? `?path=${encodeURIComponent(path)}` : '';
  return `${BASE}/plugins/${encodeURIComponent(pluginId)}/asset${p}`;
}

// ---------------------------------------------------------------------------
// Device support metadata (mirrors @unm/plugin-sdk deviceSupport.ts)
// ---------------------------------------------------------------------------

/** License metadata a plugin propagates to UNM. */
export interface PluginLicense {
  name: string;
  url?: string;
  /** Path of the bundled LICENSE.md relative to the plugin root (API asset proxy). */
  file?: string;
}

/** One gating condition on a capability/intent grant — all must hold. */
export interface SupportCondition {
  requiresFeatures?: string[];
  requiredSlots?: string[];
  minFirmware?: string;
  maxFirmware?: string;
}

/** One capability grant with optional gating conditions. */
export interface SupportCapabilityGrant {
  name: string;
  label?: string;
  conditions?: SupportCondition;
}

/** One intent (catalog action id) grant with optional gating conditions. */
export interface SupportIntentGrant {
  actionId: string;
  label?: string;
  conditions?: SupportCondition;
}

/** One row of the plugin's supported-device matrix (first match wins). */
export interface DeviceSupportProfile {
  vendor?: string;
  model?: string;
  minFirmware?: string;
  maxFirmware?: string;
  capabilities: SupportCapabilityGrant[];
  intents?: SupportIntentGrant[];
}

/** The full device-support document a plugin advertises in /discover. */
export interface DeviceSupport {
  license?: PluginLicense;
  helpUrl?: string;
  /** Path of the built-in markdown documentation (API asset proxy). */
  docPath?: string;
  defaultCapabilities?: SupportCapabilityGrant[];
  profiles?: DeviceSupportProfile[];
}

/** One evaluated capability/intent: effective for this device or not, with reasons. */
export interface CapabilityEvaluation {
  name: string;
  label?: string;
  effective: boolean;
  /** Human-readable reasons why it is NOT effective (empty when effective). */
  reasons: string[];
}

/** One human-readable reason for a non-ok monitoring health (plugin-reported). */
export interface HealthReason {
  severity: 'warning' | 'critical';
  message: string;
}

/** One line of a device's status tooltip — which plugin is non-ok and why. */
export interface DeviceHealthReason {
  pluginId: string;
  /** Plugin display name (null when the plugin row is gone). */
  pluginName?: string | null;
  severity: 'warning' | 'critical';
  message: string;
  /** Binds the reason to a catalog check id; absent = uncategorized. */
  checkId?: string;
  /** True when a health-override rule muted this reason. */
  muted?: boolean;
  /** The override rule that muted/re-graded this reason. */
  overrideId?: string;
}

/** One plugin's monitoring snapshot for a device. */
export interface PluginTelemetrySnapshot {
  pluginId: string;
  collectedAt?: string | null;
  health: string;
  /** Plugin-reported reasons for a non-ok health (empty when healthy). */
  healthReasons?: HealthReason[];
  metrics: Record<string, unknown>;
  metricDescriptors?: MetricDescriptor[];
}

/** GET /devices/:id/monitoring — one snapshot per assigned plugin. */
export interface DeviceMonitoring {
  deviceId: string;
  /** Overall device health = worst-wins across all assignments. */
  health: string;
  /** Worst-wins rollup of the last poll outcomes (same as devices.healthReasons). */
  healthReasons?: DeviceHealthReason[];
  snapshots: PluginTelemetrySnapshot[];
}

// ── Device health overrides (Health tab; api/src/routes/deviceHealth.ts) ─────
// Wire shapes mirror the API's composite health read + override CRUD exactly
// (field names and nullability). Reads are devices:read-gated; the PUT/DELETE
// are devices:write-gated server-side — the tab renders read-only without it.

/** One catalog check a plugin declares (mirrors HealthCheckDescriptorShape). */
export interface HealthCheckDescriptor {
  /** Stable id — the identity overrides bind to. */
  id: string;
  label: string;
  description?: string;
  /** Severity this condition carries by default (plugin-declared). */
  defaultSeverity: 'warning' | 'critical';
  /** Optional display grouping inside the plugin's section. */
  group?: string;
}

/** One override rule (device_health_overrides row, camelCased by the API). */
export interface HealthOverrideRule {
  id: string;
  deviceId: string;
  pluginId: string;
  /** Bound catalog check id; null for pattern/plugin-wide rules. */
  checkId: string | null;
  /** Wildcard pattern (only `*` is a wildcard); null for check-bound/plugin-wide rules. */
  matchPattern: string | null;
  action: 'ignore' | 'severity';
  severityOverride: 'warning' | 'critical' | null;
  enabled: boolean;
  note: string;
  createdAt: string;
  updatedAt: string;
}

/** PUT body for an override upsert — the API validates and defaults omissions.
 *  checkId and matchPattern are mutually exclusive; both null = plugin-wide. */
export interface HealthOverrideInput {
  pluginId: string;
  checkId?: string | null;
  matchPattern?: string | null;
  action: 'ignore' | 'severity';
  severityOverride?: 'warning' | 'critical' | null;
  enabled?: boolean;
  note?: string;
}

/** One per-check observation (device_health_check_state row). */
export interface DeviceHealthCheckObservation {
  checkId: string;
  status: string;
  message: string | null;
  observedAt: string;
}

/** One reason line in the composite health view (ReasonLike + the override
 *  bookkeeping the effective view adds). */
export interface DeviceHealthViewReason {
  severity: 'warning' | 'critical';
  message: string;
  /** Binds the reason to a catalog check id; absent = uncategorized. */
  checkId?: string;
  /** True when an enabled ignore override muted this reason. */
  muted?: boolean;
  /** The override rule that muted this reason. */
  overrideId?: string;
}

/** One assignment's composite health view — the Health tab renders `effective`
 *  (pinned decision 6), alongside the rules that produced it. */
export interface DeviceHealthAssignmentView {
  pluginId: string;
  pluginName: string | null;
  catalog: HealthCheckDescriptor[];
  checks: DeviceHealthCheckObservation[];
  latestSnapshot: { collectedAt: string; health: string; healthReasons: DeviceHealthViewReason[] } | null;
  /** Post-override view — what the tab shows. */
  effective: { health: string; reasons: DeviceHealthViewReason[] };
  overrides: HealthOverrideRule[];
  /** Snapshot reasons without a checkId (raw, pre-override). */
  uncategorized: DeviceHealthViewReason[];
}

/** GET /devices/:id/health — composite Health-tab read, one entry per assignment. */
export interface DeviceHealthResponse {
  deviceId: string;
  assignments: DeviceHealthAssignmentView[];
}

/** GET /info — stack identity for the sidebar (product name + API version + build tag). */
export interface StackInfo {
  name: string;
  version: string;
  /** Build tag baked into the API image at CI build time (branch/release); null = local/dev. */
  buildTag?: string | null;
}

export interface Plugin {
  id: string;
  name: string;
  /** Short human-readable description of what the plugin manages (advertised in /discover); null when undeclared. Rendered by the plugin catalog picker under the display name. */
  description?: string | null;
  version: string;
  /** Build tag baked into the plugin image at CI build time (branch/release); null = local/dev or not advertised. */
  buildTag?: string | null;
  vendors: string[];
  capabilities: string[];
  endpoint: string;
  authType: string;
  /** Icon path relative to the plugin root (null = no icon advertised). */
  iconUrl?: string | null;
  /** Supported device model catalog (null/absent = no catalog, e.g. ICMP). */
  deviceModels?: DeviceModelEntry[] | null;
  /** Additional named credential slots beyond the primary secret (null = none). */
  credentialSlots?: CredentialSlotDescriptor[] | null;
  /** Device support metadata — license/help/docs + supported-device matrix (null = not advertised). */
  deviceSupport?: DeviceSupport | null;
  /** Diagnostics descriptor (capability 'diagnostics') — cached verbatim from /discover; null when the plugin advertises none or has not been discovered. Drives the DeviceDetail diagnostics picker. */
  diagnosticsDescriptor?: PluginDiagnosticsDescriptor | null;
  /** Channel catalog of a notification-sender plugin (null for non-senders). */
  notificationChannels?: NotificationChannelDescriptor[] | null;
  /** Number of metric descriptors declared in /discover (how many metrics it can emit); null when unknown. */
  declaredMetricCount?: number | null;
  lastSeenAt?: string | null;
  /** True when the plugin's own mTLS listener is live (serving :4080 over TLS with a CA-issued leaf). */
  tlsLive?: boolean;
}

/** One self-metrics sample of a plugin process (GET /plugins/:id/self-metrics). */
export interface PluginSelfMetricsSample {
  id: string;
  pluginId: string;
  uptimeSeconds: number | null;
  heapUsedBytes: number | null;
  heapTotalBytes: number | null;
  rssBytes: number | null;
  /** % of one core (can exceed 100 on multi-core hosts). */
  cpuPercent: number | null;
  eventLoopLagMs: number | null;
  inFlight: number | null;
  lastPollMs: number | null;
  errorRatePercent: number | null;
  emittedMetricsCount: number | null;
  logQueueDepth: number | null;
  /** ISO-8601 sample time, stamped by the API at ingest (server clock). */
  sampledAt: string;
}

export interface MetricDescriptor {
  key: string;
  label: string;
  unit?: string;
  format?: 'bytes' | 'bits' | 'duration' | 'number' | 'text';
  type: 'number' | 'string' | 'boolean' | 'enum';
  visualization: 'gauge' | 'plot' | 'text' | 'table';
  group?: string;
  min?: number;
  max?: number;
  /** Gauge with explicit max renders the value as "current / max". */
  showMax?: boolean;
  color?: string;
  rows?: string[];
  /** Column field names for `table` visualizations (see MetricView). */
  columns?: string[];
  summary?: boolean;
  intervalMs?: number;
}

/** A headline metric shown inline in the device overview table. */
export interface SummaryMetric {
  key: string;
  label: string;
  value: unknown;
  unit?: string;
  format?: 'bytes' | 'bits' | 'duration' | 'number' | 'text';
  visualization: 'gauge' | 'plot' | 'text' | 'table';
  min?: number;
  max?: number;
  /** Gauge with explicit max renders the value as "current / max". */
  showMax?: boolean;
  color?: string;
}

export interface PluginMetrics {
  pluginId: string;
  metrics: MetricDescriptor[];
}

/** A single option a plugin declares in its /discover response. */
export interface PluginOptionBase {
  key: string;
  label: string;
  type: 'string' | 'integer' | 'boolean';
  default?: unknown;
  description?: string;
  docsUrl?: string;
}

export interface StringOption extends PluginOptionBase {
  type: 'string';
  /** Closed set of allowed values — rendered as a combobox (select). */
  enumOptions?: string[];
  pattern?: string;
  minLength?: number;
  maxLength?: number;
  /** "One per line" values render as a textarea — a text input cannot hold newlines. */
  multiline?: boolean;
}

export interface IntegerOption extends PluginOptionBase {
  type: 'integer';
  min?: number;
  max?: number;
}

export interface BooleanOption extends PluginOptionBase {
  type: 'boolean';
}

export type PluginOptionDescriptor = StringOption | IntegerOption | BooleanOption;

/** GET /plugins/:id/options response. */
export interface PluginOptionsResponse {
  pluginId: string;
  options: PluginOptionDescriptor[];
  /** Stored overrides only (key -> value). Empty when nothing was set. */
  values: Record<string, unknown>;
  /** Defaults merged with stored overrides — what the form should initialize to. */
  effectiveValues: Record<string, unknown>;
}

/** Per-field validation errors returned by PUT /plugins/:id/settings on failure. */
export interface PluginSettingsError {
  error: string;
  fieldErrors?: Record<string, string>;
}

// --- Execution plans ---------------------------------------------------------

/** One property of an action's input schema (JSON-Schema subset from the plugin). */
export interface InputSchemaProperty {
  type: 'string' | 'number' | 'boolean' | 'array' | 'object';
  label?: string;
  description?: string;
  required?: boolean;
  default?: unknown;
  pattern?: string;
  min?: number;
  max?: number;
  enum?: (string | number)[];
  /** Marker for inputs whose options come from a live endpoint instead of
   * `enum`: 'fileRepoProviders' → GET /files/providers (provider ids);
   * 'retentionPolicies' → GET /files/retention-policies (policy ids). */
  dynamicOptions?: 'fileRepoProviders' | 'retentionPolicies';
  items?: InputSchemaProperty;
  properties?: Record<string, InputSchemaProperty>;
}

/** A map of property name → schema (the catalog's `inputSchema`). */
export type InputSchema = Record<string, InputSchemaProperty>;

/** One entry of a plugin's action catalog (from /discover `actions`). */
/** One suggested input field from a plugin preflight probe. */
export interface PreflightValueDto {
  key: string;
  value: unknown;
  confidence: 'high' | 'medium' | 'low';
  note?: string;
}

/** Server-side overlap finding (name/subnet/vlan collision with the live inventory). */
export interface NetworkCheckWarningDto {
  kind: 'name' | 'subnet' | 'vlan';
  message: string;
  networkKey: string;
}

/** Per-device server check attached to a preflight result (network.create only). */
export interface PreflightNetworkCheckDto {
  /** true when the live inventory already shows this network on the device. */
  deployed: boolean;
  warnings: NetworkCheckWarningDto[];
}

/** One physical port entry from a preflight result (network.create). */
export interface PreflightPortDto {
  /** Vendor-local port name — the value that goes into `vlanPorts`. */
  name: string;
  /** Whether the port is currently a trunk/uplink (carries >1 VLAN, or user-marked). */
  trunk?: boolean;
  /** Untagged default VLAN id, when known. */
  pvid?: number | null;
  /** True when the user has persistently marked this port as an uplink in UNM. */
  uplink?: boolean;
}

/** One candidate interface for the `interface` input (network.create). */
export interface PreflightInterfaceOptionDto {
  /** The value that goes into the intent's `interface` input. */
  name: string;
  kind?: 'physical' | 'bridge' | 'bundle' | 'vlan';
  note?: string;
}

/** The preflight result for one device of one plugin (POST /plans/preflight). */
export interface PreflightResultDto {
  deviceId: string;
  values: PreflightValueDto[];
  degraded?: boolean;
  error?: string;
  check?: PreflightNetworkCheckDto;
  /** Physical ports with trunk status — feeds the dialog's All/Trunk/Uplinks/Select quick-selects. */
  ports?: PreflightPortDto[];
  /** Candidate interfaces for the `interface` input (NICs/bridges/bundles). */
  interfaces?: PreflightInterfaceOptionDto[];
  /** Capability flags advertised by the plugin (e.g. explicit vlanPorts lists). */
  capabilities?: { vlanPorts?: boolean };
}

/** One user-assigned port role row (GET /devices/:id/port-roles). */
export interface PortRoleDto {
  pluginId: string;
  portName: string;
  role: 'uplink' | 'trunk';
  note?: string;
}

/** Free-range suggestions from gaps in the live inventory (GET /networks/suggestions). */
export interface NetworkSuggestions {
  nextFreeSubnetV4: string | null;
  /** Next free ULA /64 — only when the fleet already uses IPv6. */
  nextFreeSubnetV6: string | null;
  lowestFreeVlanId: number | null;
}

/** Per-device rollout outcome from the server-side network check. */
export interface NetworkCheckDeviceDto {
  deviceId: string;
  deviceName: string;
  status: 'deployed' | 'new';
}

/** Next free host address(es) for one device, computed by the API (auto-assign). */
export interface IpSuggestionDto {
  v4?: string | null;
  v6?: string | null;
}

/** Server-side overlap-check result (POST /plans/network-check). */
export interface NetworkCheckResultDto {
  warnings: NetworkCheckWarningDto[];
  devices: NetworkCheckDeviceDto[];
  suggestions: NetworkSuggestions;
  /** deviceId → next free address(es); present only when `autoAssign` was requested. */
  ipSuggestions?: Record<string, IpSuggestionDto>;
}

export interface CatalogEntry {
  id: string;
  label: string;
  description?: string;
  module?: string;
  riskLevel?: 'read' | 'write' | 'dangerous';
  /** Exact device count for multi-device intents, or 'N' for fan-out. */
  deviceCount?: number | 'N';
  beOnly?: boolean;
  timeoutMs?: number;
  /** When false the plan executor never re-dispatches this action (flapping guard). */
  retryOnDispatchFailure?: boolean;
  /** Fine-grained RBAC: permission the session must carry for this action to be offered enabled. */
  requiredPermission?: string;
  inputSchema?: InputSchema;
}

// ---------------------------------------------------------------------------
// Device state (per-device Config page) — mirrored from @unm/plugin-sdk.
// The API brokers the plugin's GET /state document verbatim; actions reference
// catalog ids and are executed through the plan workflow.
// ---------------------------------------------------------------------------

/** A reference to an executable action of a plugin's catalog. */
export interface StateActionRef {
  actionId: string;
  /** Pre-filled input values merged under the schema defaults. */
  prefill?: Record<string, unknown>;
}

/** One row of a state section — e.g. a switch port or an appliance interface. */
export interface StateItem {
  key: string;
  title: string;
  subtitle?: string | null;
  /** up | down | enabled | disabled | ok | degraded | critical (free string). */
  status?: string | null;
  /** Label-ready values; arrays render as chip lists (e.g. per-port MACs). */
  fields: Record<string, string | number | null | unknown[]>;
  actions?: StateActionRef[];
}

/** One band of ports on a virtual switch face — e.g. one physical row, or an SFP+/PoE section. */
export interface SwitchPortGroup {
  id: string;
  /** Band header rendered above the ports (e.g. 'RJ45', 'SFP+'); null/omitted = unlabeled band. */
  label?: string | null;
  /** Item keys in panel order (left → right). Keys must match StateItem.key of this section's items. */
  portKeys: string[];
}

/** Plugin-propagated switch-face layout for a `kind: 'switch'` state section.
 *  When absent the webapp falls back to a generic layout (balanced rows, no labels). */
export interface SwitchLayout {
  /** Bands top → bottom. Items not referenced by any band are appended after all bands. */
  groups: SwitchPortGroup[];
}

/** A horizontal band of the Config page — e.g. Ports, Interfaces, Pools, System. */
export interface StateSection {
  id: string;
  label: string;
  description?: string | null;
  /** Rendering hint: 'table' (default) renders the item table; 'switch' renders a virtual switch face with per-port selection for bulk actions; 'enclosure' renders a disk-tray face — one LED bay per item, grouped into bands by `layout` (one band per physical enclosure). */
  kind?: 'table' | 'switch' | 'enclosure';
  /** Switch-face / enclosure-tray layout (only meaningful when kind === 'switch' or 'enclosure'). For enclosures each group is one physical chassis; its label renders as the tray header. */
  layout?: SwitchLayout | null;
  items?: StateItem[];
  /** Section-level actions with no item context (e.g. reboot system). */
  actions?: StateActionRef[];
}

/** The dynamic device-state document a plugin serves from GET /state. */
export interface DeviceStateResponse {
  collectedAt: string;
  sections: StateSection[];
}

/** GET /devices/:id/state response — the broker wraps the state with ids. */
export interface DeviceState {
  deviceId: string;
  pluginId: string;
  state: DeviceStateResponse;
}

/** The live probe snapshot a plugin serves from POST /probe (capability 'probe').
 * `metrics` is a free-form map keyed by probe key — the shape is plugin-owned. */
export interface ProbeResult {
  collectedAt: string;
  metrics: Record<string, unknown>;
}

/** GET /devices/:id/probe response — the broker wraps the snapshot with ids. */
export interface DeviceProbe {
  deviceId: string;
  pluginId: string;
  probe: ProbeResult;
}

// --- Filesystem (SFTP file manager, capability 'filesystem') -----------------

/** One file/directory entry from a filesystem `list` operation. */
export interface FilesystemEntry {
  name: string;
  isDirectory: boolean;
  sizeBytes: number | null;
  mtimeMs: number | null;
}

/** The file operation to perform (mirrors the SDK's FilesystemOp). */
export type FilesystemOp = 'list' | 'read' | 'stat' | 'write' | 'mkdir' | 'rmdir' | 'unlink' | 'rename';

/** Result of one filesystem operation — returned verbatim from the plugin. */
export interface FilesystemResult {
  collectedAt: string;
  /** Absolute path operated on (after root resolution). */
  path?: string;
  /** For `list`: the directory's entries. */
  entries?: FilesystemEntry[];
  /** For `read`: file contents, base64-encoded. */
  contentBase64?: string;
  sizeBytes?: number | null;
  mtimeMs?: number | null;
  isDirectory?: boolean;
}

/** POST /devices/:id/filesystem response — the broker wraps the result with ids. */
export interface FilesystemResponse {
  deviceId: string;
  pluginId: string;
  result: FilesystemResult;
}

// --- SSH console (capability 'sshConsole') -----------------------------------

/** Response of POST /devices/:id/console — a single-use, 60 s console ticket. */
export interface ConsoleTicketResponse {
  deviceId: string;
  /** Pass as ?ticket= on the console WebSocket endpoint (see openConsoleSocket). */
  ticket: string;
}

/** Builds the browser-facing console WebSocket URL for one minted ticket.
 *  The API proxies it verbatim to the plugin's /console endpoint — binary frames
 *  are raw terminal I/O, text frames carry JSON control messages ({ type: 'ready' |
 *  'resize' | 'exit' | 'error', … }).
 *
 *  WebSocket URLs must be absolute (ws:// or wss://). When BASE is a relative
 *  path (reverse-proxy / same-origin setup) the scheme + origin are derived from
 *  window.location — https pages get wss, http pages get ws. */
export function consoleSocketUrl(deviceId: string, ticket: string): string {
  const base = BASE.replace(/\/$/, '');
  let wsBase: string;
  if (/^https?:/i.test(base)) {
    wsBase = base.replace(/^http/i, 'ws');
  } else {
    // Relative BASE — same origin as the webapp (reverse proxy in front).
    const loc = window.location;
    wsBase = `${loc.protocol === 'https:' ? 'wss' : 'ws'}://${loc.host}${base}`;
  }
  return `${wsBase}/devices/${encodeURIComponent(deviceId)}/console/ws?ticket=${encodeURIComponent(ticket)}`;
}

/** One normalized port row (device_ports table). */
export interface DevicePortRow {
  pluginId: string;
  name: string;
  status: string;
  speed?: string | null;
  duplex?: string | null;
  vlanId?: number | null;
  poe?: string | null;
  extra?: Record<string, unknown>;
  collectedAt: string;
}

/** A provisioned secret attached to a plan (metadata only — never material). */
export interface PlanProvisionedSecret {
  ref: string;
  secretId: string;
  label?: string | null;
  type?: string;
}

/** One executable step of a plan. */
export interface PlanStep {
  id: string;
  planId: string;
  /** Final ordering; doubles as topological order. */
  stepIndex: number;
  deviceId: string;
  actionId: string;
  input: Record<string, unknown>;
  dependsOn?: number[];
  secretRefs?: string[];
  bestEffort?: boolean;
  status: 'pending' | 'running' | 'succeeded' | 'failed' | 'skipped';
  result?: Record<string, unknown> | null;
  startedAt?: string | null;
  finishedAt?: string | null;
}

/** Per-plan retry override for failed steps — partial; missing keys inherit the global defaults. */
export interface PlanRetryPolicy {
  /** Max dispatch attempts per step (0 = no retries). */
  maxAttempts?: number;
  /** Wait between attempts in ms when the plugin gives no per-failure hint. */
  waitMs?: number;
}

/** A persisted execution plan (list shape; detail adds `steps`). */
export interface Plan {
  id: string;
  pluginId: string;
  intentActionId: string;
  /** The raw intent inputs as submitted — the payload of every execution (re-runs and retries carry the same values). */
  intentInputs?: Record<string, unknown>;
  /** 'unverified' = applied without error but at least one write step could not be confirmed against device state. */
  status: 'draft' | 'ready' | 'scheduled' | 'executing' | 'succeeded' | 'unverified' | 'failed' | 'cancelled' | 'skipped';
  provisionedSecrets: PlanProvisionedSecret[];
  error?: string | null;
  createdBy: string;
  /** Display name of the creator (falls back to the raw user id). */
  createdByName?: string;
  /** User who started the CURRENT execution (null until executed; may differ from createdBy). */
  executedBy?: string | null;
  executedByName?: string | null;
  createdAt: string;
  updatedAt: string;
  /** When the current execution actually started (set by the executor); null while queued. */
  startedAt?: string | null;
  finishedAt?: string | null;
  /** Last terminal-status timestamp (cleared on re-execution) — drives the top-bar plans icon tick. */
  recentlyFinishedAt?: string | null;
  /** Set when this plan was created via retry — id of the duplicated plan. */
  retriedFrom?: string | null;
  /** Due instant of the current schedule (null when not scheduled). */
  scheduledAt?: string | null;
  /** What happens if the plugin is unreachable at the due instant: 'run-asap' retries with backoff, 'skip' marks it skipped. */
  schedulePolicy?: 'run-asap' | 'skip' | null;
  /** Per-plan retry override for failed steps; null = global defaults (only transient failures are retried). */
  retryPolicy?: PlanRetryPolicy | null;
  /** Present on list responses. */
  stepCount?: number;
  stepsDone?: number;
  /** Distinct device ids across the plan's steps (list responses). */
  deviceIds?: string[];
}

/** GET /plans/:id response — plan + ordered steps. */
export interface PlanDetail extends Plan {
  steps: PlanStep[];
}

// --- Automations (Actions & Schedules) ---------------------------------------

/** Which devices a trigger/action applies to — any-rule-matches, empty = all. */
export interface AutomationDeviceScope {
  siteIds?: string[];
  tags?: string[];
  deviceIds?: string[];
  /** Every member of any of these device groups. */
  groupIds?: string[];
}

export type AutomationScheduleSpec =
  | { kind: 'cron'; expr: string }
  | { kind: 'interval'; everyMinutes: number }
  | { kind: 'dailyAt'; time: string }; // "HH:MM" (24h, server local)

export interface AutomationScheduleTrigger { id: string; type: 'schedule'; schedule: AutomationScheduleSpec; }

export const METRIC_COMPARATORS = ['>', '>=', '<', '<=', '=', '!='] as const;
export type MetricComparator = (typeof METRIC_COMPARATORS)[number];

export interface AutomationMetricTrigger {
  id: string;
  type: 'metric';
  scope?: AutomationDeviceScope;
  pluginId?: string;
  /** When set, evaluate against the latest app_metric_samples row for this
   *  application; scope/pluginId are ignored in this mode. */
  applicationId?: string;
  metricKey: string;
  mode: 'compare' | 'regex';
  comparator?: MetricComparator;
  value?: number | string;
  pattern?: string;
  /** Seconds the condition must hold before firing (0/absent = immediate). */
  durationSec?: number;
}

export const LOG_LEVELS = ['debug', 'info', 'warn', 'error'] as const;
export type LogLevel = (typeof LOG_LEVELS)[number];

export interface AutomationLogTrigger {
  id: string;
  type: 'log';
  /** 'plugin' scans plugin_logs; 'firewall' scans firewall_events; 'security' scans syslog security_events; 'app' scans app_log_micro (application logs). */
  source: 'plugin' | 'firewall' | 'security' | 'app';
  scope?: AutomationDeviceScope;
  pluginId?: string;
  levels?: LogLevel[];
  pattern: string;
}

export const DEVICE_STATUSES = ['unknown', 'online', 'degraded', 'critical', 'offline'] as const;
export type DeviceStatusValue = (typeof DEVICE_STATUSES)[number];

export interface AutomationDeviceStatusTrigger {
  id: string;
  type: 'deviceStatus';
  scope?: AutomationDeviceScope;
  toStatuses: DeviceStatusValue[];
}

/** Flow direction a flow trigger watches (either endpoint of an observed tuple). */
export const FLOW_DIRECTIONS = ['any', 'src', 'dst'] as const;
export type FlowDirectionValue = (typeof FLOW_DIRECTIONS)[number];

/** Endpoint classification filter for flow triggers. */
export const FLOW_CLASSES = ['internal', 'internet', 'unknown'] as const;
export type FlowClassValue = (typeof FLOW_CLASSES)[number];

/**
 * Fires when network traffic observed by the flow collector crosses a threshold,
 * measured over a sliding window of the aggregate tables. durationSec>0 requires
 * the condition to hold continuously that long before firing.
 */
export interface AutomationFlowTrigger {
  id: string;
  type: 'flow';
  scope?: AutomationDeviceScope;
  direction?: FlowDirectionValue;
  endpointClass?: FlowClassValue;
  ip?: string;
  /** Sliding window length in seconds (default 300). */
  windowSec?: number;
  comparator: MetricComparator;
  thresholdBytes: number;
  durationSec?: number;
}

/**
 * Fires when NEW lines appear in a container's log output — the worker tails the
 * app through the plugin's containers.logs.read action and dedupes against a
 * persisted seen-line ring buffer. First run seeds without firing.
 */
export interface AutomationContainerLogTrigger {
  id: string;
  type: 'containerLog';
  scope?: AutomationDeviceScope;
  /** Plugin providing containers.logs.read (ix-truenas or docker). */
  pluginId: string;
  /** App / container name as shown on the Containers page. */
  appName: string;
  tail?: number;
  pattern: string;
}

/**
 * Fires on UPDATE transitions in device_updates (the Updates page's data): a row
 * appearing, its version advancing, or the row disappearing. `condition` selects
 * which transitions fire ('available' = appeared/advanced, 'resolved' = gone).
 * `defer` holds each firing until the next occurrence of its schedule spec;
 * `maxWaitHours` caps how long an event waits before firing immediately.
 */
export interface AutomationUpdateTrigger {
  id: string;
  type: 'updateAvailable';
  scope?: AutomationDeviceScope;
  pluginId?: string;
  kinds?: string[];
  names?: string[];
  namePattern?: string;
  condition: 'available' | 'resolved';
  rebootRequired?: boolean;
  defer?: { schedule: AutomationScheduleSpec; maxWaitHours?: number };
}

/** Finding kinds produced into flow_security_findings.kind. 'ioc-hit' + 'dns-ioc-hit' rows are written by the threat-intel worker, 'dga' + 'dns-tunnel' by the DNS security heuristics worker and 'log-rule' by the Sigma log-rule worker. */
export const FLOW_SECURITY_FINDING_KINDS = ['new-destination', 'port-scan', 'egress-baseline', 'beacon', 'ioc-hit', 'dns-ioc-hit', 'dga', 'dns-tunnel', 'log-rule'] as const;
export type FlowSecurityFindingKind = (typeof FLOW_SECURITY_FINDING_KINDS)[number];

/** Human labels for the flow security finding kinds (Security tab + suppression dialog chips). */
export const FLOW_SECURITY_FINDING_KIND_LABEL: Record<FlowSecurityFindingKind, string> = {
  'new-destination': 'New destination',
  'port-scan': 'Port scan',
  'egress-baseline': 'Egress spike',
  beacon: 'Beaconing',
  'ioc-hit': 'Threat intel hit',
  'dns-ioc-hit': 'DNS domain hit',
  dga: 'DGA domain',
  'dns-tunnel': 'DNS tunnel',
  'log-rule': 'Log rule hit',
};

/** One security-finding suppression rule — declares known-good devices fine so their findings stop alerting. */
export interface SecuritySuppression {
  id: string;
  name: string;
  enabled: boolean;
  deviceId: string | null;
  deviceTag: string | null;
  srcIp: string | null;
  srcCidr: string | null;
  dstIp: string | null;
  dstCidr: string | null;
  hostname: string | null;
  kinds: FlowSecurityFindingKind[];
  includeIocHits: boolean;
  note: string;
  createdAt: string;
  updatedAt: string;
}

/** POST/PUT body — at least one identity dimension is required (a kinds-only rule would silence the whole fleet). */
export interface SecuritySuppressionInput {
  name: string;
  enabled?: boolean;
  deviceId?: string | null;
  deviceTag?: string | null;
  srcIp?: string | null;
  srcCidr?: string | null;
  dstIp?: string | null;
  dstCidr?: string | null;
  hostname?: string | null;
  kinds?: FlowSecurityFindingKind[];
  includeIocHits?: boolean;
  note?: string;
}

/** Listing row — rule + how many open findings it currently hides. */
export interface SecuritySuppressionListing {
  rule: SecuritySuppression;
  suppressedCount: number;
  lastSuppressedAt: string | null;
}

// ── Threat intelligence (GET /threat-intel) ────────────────────────────────

/** One IOC feed source managed on the Security page. */
export interface ThreatIntelSource {
  id: string;
  name: string;
  url: string;
  /** 'ip-list' = one IP/CIDR per line; 'stix' = STIX 2.x bundle; 'domain-list' = Pi-hole-style one-domain-per-line blocklist. */
  format: 'ip-list' | 'stix' | 'domain-list';
  enabled: boolean;
  /** Notification severity for findings raised by this feed (a hit matching several feeds escalates to the highest). */
  severity: 'info' | 'warning' | 'critical';
  iocCount: number;
  lastSuccessAt: string | null;
  lastError: string | null;
  /** Central file-repo row holding the raw snapshot of the last successful fetch (downloadable); null until the first success. */
  repoFileId?: string | null;
  /** Manual (pasted) source body — present for sources with an empty url; null for URL feeds. */
  content: string | null;
  /** One "Name: value" HTTP header sent with URL fetches (e.g. an Authorization header with a bearer credential) — never logged server-side. */
  authHeader: string | null;
  /** Consecutive fetch failures — drives the auto-pause and the health pill. */
  failCount: number;
  /** Derived UI state: 'ok' | 'degraded' (one failure) | 'down' (disabled or two+ failures). */
  health: 'ok' | 'degraded' | 'down';
  createdAt: string;
}

export interface ThreatIntelSourceInput {
  name?: string;
  /** http(s) feed URL — empty string for a manual source whose body is pasted into "content". */
  url?: string;
  format?: 'ip-list' | 'stix' | 'domain-list';
  enabled?: boolean;
  severity?: 'info' | 'warning' | 'critical';
  /** Pasted feed body for manual sources (max 1 MiB). */
  content?: string;
  /** One "Name: value" HTTP header for authenticated feeds; empty string clears it. */
  authHeader?: string;
}

/** Built-in feed template from GET /threat-intel/source-templates — pre-fills the create dialog; nothing is created until saved. */
export interface ThreatIntelSourceTemplate {
  id: string;
  name: string;
  description: string;
  url: string;
  format: 'ip-list' | 'domain-list';
}

/** One recent threat-intel finding (traffic involving a feed-listed IP, or a DNS query for a listed domain). */
export interface ThreatIntelHit {
  id: string;
  /** 'ioc-hit' = address match; 'dns-ioc-hit' = queried-domain match. */
  kind: 'ioc-hit' | 'dns-ioc-hit';
  severity: 'info' | 'warning' | 'critical';
  srcIp: string;
  dstIp: string | null;
  /** The listed domain for dns-ioc-hit findings (null for ioc-hit). */
  domain: string | null;
  detail: string;
  deviceId: string | null;
  deviceName: string | null;
  firstSeenAt: string;
  lastSeenAt: string;
  occurrences: number;
}

export interface ThreatIntelResponse {
  enabled: boolean;
  worker: { lastRunAt: string | null; lastError: string | null; iocTotal: number };
  sources: ThreatIntelSource[];
  recentHits: ThreatIntelHit[];
}

// ── Log rules (GET /log-rules) — Sigma detection over ingested log lines ─────

/** One log rule: a built-in seeded at boot, or a user-created/imported rule. */
export interface LogRule {
  id: string;
  name: string;
  /** 'builtin' = YAML managed by UNM (disable/override only); 'user' = created or imported via the UI; 'feed' = synced from a URL feed. */
  source: 'builtin' | 'user' | 'feed';
  sigmaYaml: string;
  enabled: boolean;
  severityOverride: 'info' | 'warning' | 'critical' | null;
  /** Parse/compile error from the last worker beat (null = healthy). */
  lastError: string | null;
  /** Owning feed id (source='feed') — null for builtin/user rules. */
  feedId: string | null;
  createdAt: string;
  updatedAt: string;
  /** Open-finding stats for this rule (lastHitAt null = never fired / already resolved). */
  lastHitAt: string | null;
  occurrences: number;
}

/** A Sigma rule feed — a URL source of log rules synced by the leader worker. */
export interface LogRuleFeed {
  id: string;
  name: string;
  /** 'yaml-url' = one https URL serving a (multi-doc) YAML file; 'github-repo' = owner/repo (+ optional pathPrefix). */
  kind: 'yaml-url' | 'github-repo';
  url: string;
  pathPrefix: string | null;
  enabled: boolean;
  /** Sync cadence in minutes (0 = manual only). */
  intervalMinutes: number;
  lastSyncAt: string | null;
  lastSuccessAt: string | null;
  lastError: string | null;
  ruleCount: number;
  /** Central file-repo id of the raw snapshot from the last successful sync. */
  repoFileId: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface LogRuleFeedsResponse {
  feeds: LogRuleFeed[];
}

/** Outcome of one feed sync cycle (POST /log-rule-feeds/:id/sync). */
export interface FeedSyncResult {
  syncedAt: string;
  totalDocs: number;
  created: number;
  updated: number;
  unchanged: number;
  /** Rules owned by the feed that were missing from the sync → disabled. */
  disabled: number;
  skipped: Array<{ name: string | null; error: string }>;
  conflicts: Array<{ name: string; owner: 'builtin' | 'user' | 'feed'; ownerId?: string }>;
  repoFileId: string | null;
}

export interface LogRulesResponse {
  enabled: boolean;
  worker: { lastRunAt: string | null; lastError: string | null; watermarkMs: number; rulesEnabled: number | null; hitsLast24h: number };
  rules: LogRule[];
}

export interface LogRuleImportResult {
  name: string | null;
  status: 'created' | 'duplicate' | 'error';
  error?: string;
}

// ── DNS query events (GET /dns-queries) ────────────────────────────────────

/** One DNS query as seen by an appliance's resolver (OPNsense unbound qstats). */
export interface DnsQueryEvent {
  id: string;
  deviceId: string;
  deviceName: string | null;
  /** Epoch ms of the appliance's per-query timestamp. */
  tsMs: number;
  /** Verbatim as reported — an IP, or a hostname when the appliance reverse-resolved it. */
  client: string;
  /** Normalized (lowercase, trailing dot stripped). */
  domain: string;
  qtype: string | null;
  action: 'pass' | 'block' | 'drop';
  source: string | null;
  rcode: string | null;
  /** The appliance's own DNSBL list that blocked this query (null when none). */
  blocklist: string | null;
  dnssecStatus: string | null;
  resolveTimeMs: number | null;
  ttl: number | null;
}

export interface DnsQueriesResponse {
  fromMs: number;
  toMs: number;
  rows: DnsQueryEvent[];
  summary: {
    total: number;
    passed: number;
    blocked: number;
    dropped: number;
    topBlocked: { domain: string; blocklist: string | null; count: number }[];
  };
}

/**
 * Fires when the flow security worker records a NEW open finding after this
 * trigger's watermark (first run seeds without firing — no history replay).
 * At most one firing per tick: the newest in-scope finding, with matchCount.
 */
export interface AutomationSecurityFindingTrigger {
  id: string;
  type: 'securityFinding';
  scope?: AutomationDeviceScope;
  /** Only these finding kinds fire (absent = all kinds). */
  kinds?: FlowSecurityFindingKind[];
}

export type AutomationTriggerBlock =
  | AutomationScheduleTrigger
  | AutomationMetricTrigger
  | AutomationLogTrigger
  | AutomationDeviceStatusTrigger
  | AutomationFlowTrigger
  | AutomationContainerLogTrigger
  | AutomationUpdateTrigger
  | AutomationSecurityFindingTrigger;

/** Severity values for automation notification actions (same set as the notification center). */
export const AUTOMATION_NOTIFICATION_SEVERITIES = ['info', 'warning', 'critical'] as const;
export type AutomationNotificationSeverity = (typeof AUTOMATION_NOTIFICATION_SEVERITIES)[number];

export interface AutomationIntentAction {
  id: string;
  type: 'intent';
  /** Required unless resolveFromTrigger fills it at fire time. */
  pluginId?: string;
  /** Catalog action id (plugins.actionDescriptors). Required unless resolveFromTrigger fills it. */
  actionId?: string;
  /** Empty scope + no explicit ids = every device assigned to the plugin (incl. future); `all` is a UI hint for that mode. */
  devices: { scope?: AutomationDeviceScope; deviceIds?: string[]; all?: boolean };
  input?: Record<string, unknown>;
  /** Fill pluginId/actionId/input from the firing update row's apply path (updateAvailable triggers only). */
  resolveFromTrigger?: 'update';
  /** Skip execution when the firing update row requires a reboot. */
  requireNoReboot?: boolean;
}

export interface AutomationWebhookAction {
  id: string;
  type: 'webhook';
  url: string;
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH';
  headers?: Record<string, string>;
  bodyTemplate?: string;
}

export interface AutomationNotificationAction {
  id: string;
  type: 'notification';
  severity: AutomationNotificationSeverity;
  titleTemplate: string;
  messageTemplate: string;
}

export const BACKUP_PRESETS = ['config', 'planned', 'all'] as const;
export type BackupPresetValue = (typeof BACKUP_PRESETS)[number];

export interface AutomationInternalAction {
  id: string;
  type: 'internal';
  kind: 'backup' | 'replicationSync' | 'retentionSweep';
  preset?: BackupPresetValue;
  sections?: string[];
  destination?: 'local' | 'repo';
  /** backup + destination 'repo': file-repo instance id — REQUIRED by the API for repo backups. */
  providerId?: string;
  /** backup: optional custom archive-name template (engine tokens, e.g. {{run.at}}); empty uses automation-backup-<preset>-<date>. */
  nameTemplate?: string;
  /** backup + secrets section: passphrase secret bound at save time — the API never serves the passphrase itself. */
  secretsPassphraseSecretId?: string;
  /** TRANSIENT, write-only: sent once on save to provision/rotate the passphrase secret; the API strips it and never returns it. */
  secretsPassphrase?: string;
  /** backup only: retention policy bound to the produced backup row; null/absent = keep forever. A DISABLED policy keeps the binding — backups are kept until it is re-enabled. */
  retentionPolicyId?: string | null;
  targetId?: string;
}

export type AutomationActionBlock =
  | AutomationIntentAction
  | AutomationWebhookAction
  | AutomationNotificationAction
  | AutomationInternalAction;

/** Payload for POST /automations and PATCH /automations/:id. */
export interface AutomationDraft {
  name: string;
  description?: string | null;
  enabled?: boolean;
  triggers: AutomationTriggerBlock[];
  actions: AutomationActionBlock[];
  cooldownSec?: number;
}

/** One ready-made rule draft from the template catalog (built-in or plugin-advertised). */
export interface AutomationTemplate {
  id: string;
  name: string;
  description?: string;
  /** 'builtin' or the advertising plugin's id. */
  source: string;
  /** Display name of the source ('Built-in' for built-ins, else the plugin name). */
  sourceName: string;
  draft: AutomationDraft;
}

/** A rule as served by GET /automations (with computed next-run previews). */
export interface Automation {
  id: string;
  name: string;
  description?: string | null;
  enabled: boolean;
  triggers: AutomationTriggerBlock[];
  actions: AutomationActionBlock[];
  cooldownSec: number;
  lastFiredAt: string | null;
  createdBy?: string | null;
  createdAt: string;
  updatedAt: string;
  /** triggerId → next ISO occurrence (schedule triggers only). */
  schedulePreviews: Record<string, string | null>;
  /** Earliest firing time across open deferral windows of deferred updateAvailable triggers (null = none pending). */
  nextUpdateRun?: string | null;
}

/** One row of a rule's run history. */
export interface AutomationRun {
  id: string;
  automationId: string;
  firedAt: string;
  triggerType: 'schedule' | 'metric' | 'log' | 'deviceStatus' | 'flow' | 'containerLog' | 'updateAvailable';
  context: Record<string, unknown>;
  /** 'skipped' = every action was deliberately skipped (e.g. requireNoReboot guard). */
  status: 'succeeded' | 'failed' | 'partial' | 'skipped';
  error?: string | null;
  /** Non-fatal advisory from the firing (e.g. dangling retention policy) — the run status is unaffected. */
  warning?: string | null;
  planIds: string[];
}

/** Predicted outcome of one action block in a dry run (nothing was executed). */
export interface SimulatedAction {
  id: string;
  type: 'intent' | 'webhook' | 'notification' | 'internal';
  /** would-run = would execute; skipped = deliberately skipped; error = would fail to resolve/build. */
  status: 'would-run' | 'skipped' | 'error';
  summary: string;
  /** For intent actions that resolve cleanly — the exact plan a real apply would build (built then torn down). */
  plan?: {
    pluginId: string;
    actionId: string;
    deviceIds: string[];
    steps: Array<{ stepIndex: number; deviceId: string; actionId: string }>;
  };
  detail?: string | null;
}

/** One simulated firing of a trigger block in a dry run. */
export interface SimulatedFiring {
  trigger: AutomationTriggerBlock;
  label: string;
  actions: SimulatedAction[];
}

function getToken(): string | null {
  return localStorage.getItem('accessToken');
}

async function apiFetch<T>(path: string, opts?: RequestInit): Promise<T> {
  const token = getToken();
  const res = await fetch(`${BASE}${path}`, {
    ...opts,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: 'Bearer ' + token } : {}),
      ...opts?.headers,
    },
  });
  if (!res.ok) {
    let message = `API error ${res.status}`;
    let fieldErrors: Record<string, string> | undefined;
    let code: string | undefined;
    let candidates: SessionCredentialCandidate[] | undefined;
    let details: string[] | undefined;
    let failures: { key: string; reason: string }[] | undefined;
    let requestPending = false;
    try {
      const body = await res.json();
      if (body?.error) message = body.error;
      if (body?.fieldErrors && typeof body.fieldErrors === 'object') fieldErrors = body.fieldErrors;
      if (typeof body?.code === 'string') code = body.code;
      if (Array.isArray(body?.candidates)) candidates = body.candidates as SessionCredentialCandidate[];
      if (Array.isArray(body?.details) && body.details.every((d: unknown) => typeof d === 'string')) details = body.details as string[];
      else if (Array.isArray(body?.issues) && body.issues.every((d: unknown) => typeof d === 'string')) details = body.issues as string[]; // log-rule parse rejections
      if (Array.isArray(body?.failures) && body.failures.every((f: unknown) => f !== null && typeof f === 'object' && typeof (f as { key?: unknown }).key === 'string' && typeof (f as { reason?: unknown }).reason === 'string')) failures = body.failures as { key: string; reason: string }[];
      // CA chain-import: 502/504 with this flag means the request is STILL QUEUED
      // for the CA-side retry (transient) — not a hard failure.
      if (body?.requestPending === true) requestPending = true;
    } catch {
      // ignore body parse errors, fall back to generic message
    }
    // A 401 with a policy code means the session was terminated server-side —
    // either the account got DISABLED or its (per-user-capped) lifetime ended.
    // Drop the token and bounce to /login so the user sees why, not a wall of
    // failing requests. Only when we actually held a token (not on the login page).
    if (res.status === 401 && code && token && window.location.pathname !== '/login') {
      localStorage.removeItem('accessToken');
      window.location.assign('/login' + (code === 'user_disabled' ? '?reason=disabled' : ''));
    }
    throw new ApiError(message, res.status, fieldErrors, code, candidates, details, failures, requestPending || undefined);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return res.json();
}

/**
 * Query-string builder: skips undefined/null/'' values and coerces the rest with
 * String(), preserving key insertion order (URLSearchParams semantics). An explicit
 * 0 is KEPT — numeric 0 is meaningful to the API (e.g. page=0); only undefined/null/''
 * are omitted so server defaults apply. Returns '' when nothing remains.
 */
function buildQuery(params?: Record<string, string | number | boolean | undefined | null>): string {
  const qs = new URLSearchParams();
  for (const [key, value] of Object.entries(params ?? {})) {
    if (value === undefined || value === null || value === '') continue;
    qs.set(key, String(value));
  }
  const s = qs.toString();
  return s ? `?${s}` : '';
}

/** Query string for the two CVE list endpoints (shared filter/pagination params). */
function cveQuerySuffix(params?: CveListParams): string {
  return buildQuery({
    deviceId: params?.deviceId,
    siteId: params?.siteId,
    severityRank: params?.severityRank,
    ecosystem: params?.ecosystem,
    component: params?.component,
    q: params?.q,
    // all wins over pagination — page/pageSize are meaningless and omitted
    all: params?.all ? 'true' : undefined,
    page: params?.all ? undefined : params?.page && params.page > 1 ? params.page : undefined,
    pageSize: params?.all ? undefined : params?.pageSize && params.pageSize !== 50 ? params.pageSize : undefined,
    sort: params?.sort,
    // dir without sort is meaningless — the API ignores it too
    dir: params?.dir && params.sort ? params.dir : undefined,
  });
}

// --- Device diagnostics (device-as-vantage network troubleshooting) -----------
// Type mirrors of the Task 1 OpenAPI components / the SDK contract in
// packages/plugin-sdk/src/diagnostics.ts — identical shapes in both files.
// (Fetch helpers + UI arrive with the webapp plan; the API layer landed first.)

/** The six device-originated diagnostics test types — the SDK's DiagnosticsTestType verbatim. */
export type DiagnosticsTestType = 'ping' | 'port-check' | 'traceroute' | 'dns-check' | 'route-lookup' | 'capture';

/**
 * Default hard limits per test type — the SDK's DEFAULT_DIAGNOSTIC_LIMITS
 * verbatim. Plugins advertise (possibly stricter or looser) values in the
 * `limits` block of their /discover `diagnostics` descriptor; the API
 * validates request params against the EFFECTIVE limits before forwarding.
 * `defaultTimeoutMs` is the timeout applied when a request omits one — it is
 * not a cap.
 */
export const DEFAULT_DIAGNOSTIC_LIMITS: Record<DiagnosticsTestType, { maxCount?: number; maxHops?: number; maxPort?: number; maxDurationMs?: number; maxPackets?: number; maxBytes?: number; defaultTimeoutMs: number }> = {
  ping: { maxCount: 20, defaultTimeoutMs: 30000 },
  'port-check': { maxPort: 65535, defaultTimeoutMs: 10000 },
  traceroute: { maxHops: 30, defaultTimeoutMs: 60000 },
  'dns-check': { defaultTimeoutMs: 15000 },
  'route-lookup': { defaultTimeoutMs: 10000 },
  capture: { maxDurationMs: 60000, maxPackets: 20000, maxBytes: 10485760, defaultTimeoutMs: 60000 },
};

/** The /discover diagnostics descriptor — the SDK's PluginDiagnosticsDescriptor verbatim; cached per plugin in `Plugin.diagnosticsDescriptor`. */
export interface PluginDiagnosticsDescriptor {
  types: DiagnosticsTestType[];
  limits?: Partial<Record<DiagnosticsTestType, Partial<typeof DEFAULT_DIAGNOSTIC_LIMITS[DiagnosticsTestType]>>>;
}

/** One diagnostics run row (GET /diagnostics/runs) — the persisted run record
 *  minus params/result (those ride on the detail response). */
export interface DiagnosticRunSummary {
  id: string;
  /** Device the run executed on (device-as-vantage). */
  deviceId: string;
  /** Display name of that device (joined at read time). Null when the device
   *  has been deleted — runs outlive devices (no FKs by repo convention), so
   *  the key is always present but may be null. */
  deviceName: string | null;
  /** Plugin assignment the run was forwarded through. */
  pluginId: string;
  testType: 'ping' | 'port-check' | 'traceroute' | 'dns-check' | 'route-lookup' | 'capture';
  /** ok = structured result returned; error = device/plugin-side failure;
   *  timeout = the run timed out; rejected = the API rejected the request
   *  before forwarding. */
  status: 'ok' | 'error' | 'timeout' | 'rejected';
  /** Failure text; absent on clean runs. */
  error?: string;
  startedAt: string;
  /** Absent while still running or when it never finished. */
  finishedAt?: string;
  /** Wall-clock duration in ms; absent when not measured. */
  durationMs?: number;
  /** Username or token label that triggered the run (audit). */
  executedBy?: string;
  /** True when a downloadable artifact exists (captures). */
  artifactAvailable?: boolean;
}

/** Result of a ping run — the SDK's DiagnosticsPingResult. */
export interface DiagnosticPingResult {
  /** True when at least one reply came back. */
  reachable: boolean;
  /** Mean RTT in ms; null when nothing replied. */
  avgMs: number | null;
  /** Population std deviation of the RTT samples; null with fewer than 2 samples. */
  jitterMs: number | null;
  /** Packet loss clamped to 0–100. */
  lossPercent: number;
  sent: number;
  received: number;
  /** Device-side failure text; absent on clean runs. */
  error?: string;
}

/** Result of a port-check run — the SDK's DiagnosticsPortCheckResult. */
export interface DiagnosticPortCheckResult {
  host: string;
  port: number;
  protocol: 'tcp' | 'udp';
  /** True when the TCP connect succeeded / the UDP probe got a reply. */
  open: boolean;
  /** Connect latency in ms; null when the port never opened. */
  latencyMs: number | null;
  error?: string;
}

/** One traceroute hop — the SDK's DiagnosticsTracerouteHop. */
export interface DiagnosticTracerouteHop {
  /** Hop number (1-based). */
  hop: number;
  /** Hop IP; null when the hop timed out. */
  ip: string | null;
  /** [min, avg, max] RTT samples in ms; null when the hop timed out (`*` in terminals). */
  rttMs: [number, number, number] | null;
}

/** Result of a traceroute run — the SDK's DiagnosticsTracerouteResult. */
export interface DiagnosticTracerouteResult {
  target: string;
  /** True when the trace reached the target. */
  completed: boolean;
  hops: DiagnosticTracerouteHop[];
  error?: string;
}

/** Result of a dns-check run — the SDK's DiagnosticsDnsCheckResult. */
export interface DiagnosticDnsCheckResult {
  /** The resolved name. */
  name: string;
  /** Addresses found (A/AAAA), in resolver order. */
  addresses: string[];
  /** Resolvers actually queried (configured ones or the `server` override). */
  serversUsed: string[];
  /** Query latency in ms; null when nothing resolved. */
  latencyMs: number | null;
  error?: string;
}

/** Best route to a target from the device's routing table. */
export interface DiagnosticRouteEntry {
  interface?: string;
  gateway?: string;
  source?: string;
}

/** One ARP/neighbor entry for a route-lookup target. */
export interface DiagnosticArpEntry {
  ip: string;
  /** L2 address; null when unresolved. */
  mac: string | null;
  interface?: string;
}

/** Result of a route-lookup run — the SDK's DiagnosticsRouteLookupResult. */
export interface DiagnosticRouteLookupResult {
  target: string;
  /** Null when nothing in the routing table matches. */
  route: DiagnosticRouteEntry | null;
  /** ARP/neighbor entries for the target (empty when arp was not requested). */
  arp: DiagnosticArpEntry[];
  error?: string;
}

/** The five non-capture probe results — the 200 body of POST
 *  /devices/{id}/diagnostics/{testType}. Capture runs return
 *  DiagnosticCaptureResponse instead (summary + artifact id, no inline pcap). */
export type DiagnosticProbeResult = DiagnosticPingResult | DiagnosticPortCheckResult | DiagnosticTracerouteResult | DiagnosticDnsCheckResult | DiagnosticRouteLookupResult;

/** Request body of a capture run — the SDK's DiagnosticsCaptureParams (the
 *  OpenAPI capture request body). The BPF filter is MANDATORY (filterless
 *  captures are rejected 400); an oversize maxBytes is deliberately not
 *  capped at validation time — the plugin keeps the file and marks
 *  summary.truncated instead of failing. */
export interface DiagnosticCaptureParams {
  /** BPF filter expression — mandatory; trimmed before use. */
  filter: string;
  interface?: string;
  /** Default 60000; capped by the plugin's advertised maxDurationMs. */
  durationMs?: number;
  /** Default: the plugin's advertised maxPackets (default 20000). */
  maxPackets?: number;
  maxBytes?: number;
}

/** Capture result WITHOUT the pcap — the OpenAPI DiagnosticCaptureSummary
 *  component / the SDK's DiagnosticsCaptureSummary verbatim. The pcap never
 *  travels inline; it is a file-repo artifact downloaded via
 *  GET /diagnostics/runs/{id}/artifact. */
export interface DiagnosticCaptureSummary {
  /** Packets captured. */
  packetCount: number;
  /** Captured bytes. */
  byteCount: number;
  /** Capture duration in ms. */
  durationMs: number;
  /** BPF filter the capture ran with (trimmed). */
  filter: string;
  /** True when a hard cap (duration/packets/bytes) ended the capture early —
   *  the file is kept, not failed. */
  truncated: boolean;
  /** Most-seen source/destination IPs with packet counts. */
  topTalkers: { ip: string; count: number }[];
  /** Protocol mix by packet count. */
  protocols: { proto: string; count: number }[];
}

/** 200 body of POST /devices/{id}/diagnostics/capture — the capture summary
 *  plus the artifact id (null when the capture produced no file). */
export interface DiagnosticCaptureResponse {
  summary: DiagnosticCaptureSummary;
  /** Set when the device-side capture failed (passes through as 200). */
  error?: string;
  artifactId: string | null;
}

/** Paged envelope for GET /diagnostics/runs — the same { rows, total, page,
 *  pageSize } shape the other list routes use (consumed by useServerTable). */
export interface DiagnosticRunsPagedResponse {
  /** The requested slice of run summaries (newest first). */
  rows: DiagnosticRunSummary[];
  /** Total matching rows over the filters. */
  total: number;
  /** Current 1-based page; equals 1 in all-mode. */
  page: number;
  /** Rows per page; equals total in all-mode. */
  pageSize: number;
}

/** One run with everything (GET /diagnostics/runs/{id}): the summary fields
 *  plus the persisted params, the structured result, and the executor's
 *  display name when known. */
export interface DiagnosticRunDetail extends DiagnosticRunSummary {
  /** The validated request params as persisted (per-type shape — see each
   *  run path's request body). */
  params: Record<string, unknown>;
  /** Structured result matching the run's testType — capture runs carry the
   *  DiagnosticCaptureSummary (the pcap is an artifact, never inline). Null
   *  on error/rejected runs; the error field carries the failure text. */
  result:
    | DiagnosticPingResult
    | DiagnosticPortCheckResult
    | DiagnosticTracerouteResult
    | DiagnosticDnsCheckResult
    | DiagnosticRouteLookupResult
    | DiagnosticCaptureSummary
    | null;
  /** Display name of the executing user; absent when executedBy was a token
   *  label or the user is gone. */
  executedByName?: string;
}

export const api = {
  /** Stack identity (name/version/build tag) for the sidebar brand block. */
  info: () => apiFetch<StackInfo>('/info'),
  authFlow: () => apiFetch<AuthFlow>('/auth/flow'),
  authRedirect: () => apiFetch<AuthRedirect>('/auth/redirect'),
  login: (body: { username: string; password: string }) =>
    apiFetch<LoginResponse>('/auth/login', { method: 'POST', body: JSON.stringify(body) }),
  verify2fa: (body: { challengeToken: string; totpCode: string }) =>
    apiFetch<VerifyResponse>('/auth/2fa/verify', { method: 'POST', body: JSON.stringify(body) }),
  /** Password-only completion for a login whose account has no second factor enrolled. */
  completeLogin: (challengeToken: string) =>
    apiFetch<VerifyResponse>('/auth/login/complete', { method: 'POST', body: JSON.stringify({ challengeToken }) }),
  // Passkey (WebAuthn) step-2 — same session shape as verify2fa.
  webauthnAssertionOptions: (challengeToken: string) =>
    apiFetch<WebauthnAssertionOptions>(`/auth/webauthn/assertion-options?challengeToken=${encodeURIComponent(challengeToken)}`),
  verifyWebauthn: (body: { challengeToken: string; response: unknown; nonce: string }) =>
    apiFetch<VerifyResponse>('/auth/webauthn/verify', { method: 'POST', body: JSON.stringify(body) }),
  // Usernameless passkey PRIMARY login (passkeyLoginEnabled setting): fetch
  // discovery options, then verify the assertion. Verify resolves the session
  // shape OR the 2FA arm ({ challengeToken, twoFactorRequired }) when the
  // user's credential policy requires TOTP — discriminate with
  // `'twoFactorRequired' in res`.
  passkeyLoginOptions: () =>
    apiFetch<{ options: Record<string, unknown>; nonce: string }>('/auth/passkey/login/options', { method: 'POST' }),
  passkeyLoginVerify: (body: { response: Record<string, unknown>; nonce: string }) =>
    apiFetch<VerifyResponse | LoginResponse>('/auth/passkey/login/verify', { method: 'POST', body: JSON.stringify(body) }),
  /** The caller's own profile (no users:read needed). */
  me: () => apiFetch<User & { effectivePermissions: string[]; deviceAccessUnrestricted?: boolean; instanceName?: string; /** Rows-per-page choices for server-paginated tables (global `tablePageSizeOptions` setting). */ tablePageSizeOptions?: number[] }>('/auth/me'),
  /** Server-computed session expiry + warning lead time (top-bar countdown chip). */
  sessionInfo: () => apiFetch<SessionInfo>('/auth/session'),
  // Session extension — ALWAYS requires re-proving a second factor (TOTP or
  // passkey) against a fresh challenge; the server also enforces the policy's
  // allowSessionExtension kill switch and an enrolled-factor requirement.
  sessionExtendChallenge: () => apiFetch<RevalidateChallenge>('/auth/session/extend/challenge', { method: 'POST' }),
  verifySessionExtendTotp: (body: { challengeToken: string; totpCode: string }) =>
    apiFetch<VerifyResponse>('/auth/session/extend/totp', { method: 'POST', body: JSON.stringify(body) }),
  sessionExtendWebauthnOptions: (challengeToken: string, userId: string) =>
    apiFetch<WebauthnAssertionOptions>(`/auth/session/extend/webauthn/options?challengeToken=${encodeURIComponent(challengeToken)}&userId=${encodeURIComponent(userId)}`),
  verifySessionExtendWebauthn: (body: { challengeToken: string; response: unknown; nonce: string }) =>
    apiFetch<VerifyResponse>('/auth/session/extend/webauthn/verify', { method: 'POST', body: JSON.stringify(body) }),
  /** Rotate the caller's own password (forced-change flow after an expired login). */
  changeOwnPassword: (body: { currentPassword: string; newPassword: string }) =>
    apiFetch<User>('/auth/me/password', { method: 'POST', body: JSON.stringify(body) }),
  /** Mark the caller's first-run setup wizard as done/skipped (idempotent). */
  onboardingComplete: () => apiFetch<User>('/auth/onboarding/complete', { method: 'POST' }),
  devices: () => apiFetch<Device[]>('/devices'),
  /** Devices with filters (vendor/siteId/groupId). */
  listDevices: (params?: { vendor?: string; siteId?: string; groupId?: string }) => {
    return apiFetch<Device[]>(`/devices${buildQuery({
      vendor: params?.vendor,
      siteId: params?.siteId,
      groupId: params?.groupId,
    })}`);
  },
  createDevice: (body: DeviceCreateRequest) =>
    apiFetch<Device & { plugins?: DevicePluginAssignment[] }>('/devices', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Update identity fields of an existing device (plugins are managed separately). */
  updateDevice: (deviceId: string, body: Partial<Pick<Device, 'name' | 'vendor' | 'deviceTypes' | 'tags' | 'managementAddress' | 'model' | 'firmwareVersion' | 'layerOverride' | 'pollIntervalMs'>> & { siteId?: string | null; groupId?: string | null; enabled?: boolean }) =>
    apiFetch<Device>(`/devices/${deviceId}`, { method: 'PATCH', body: JSON.stringify(body) }),
  /** Clone a device — all settings (plugins + credentials, IPs, per-device
   * overrides) are reused; the clone gets a fresh id and "(copy)" name. */
  cloneDevice: (deviceId: string) =>
    apiFetch<Device & { plugins?: DevicePluginAssignment[] }>(`/devices/${deviceId}/clone`, { method: 'POST' }),
  // Device ↔ plugin assignments.
  devicePlugins: (deviceId: string) =>
    apiFetch<{ deviceId: string; plugins: DevicePluginAssignment[] }>(`/devices/${deviceId}/plugins`),
  addDevicePlugin: (deviceId: string, body: DevicePluginAssignmentInput) =>
    apiFetch<DevicePluginAssignment>(`/devices/${deviceId}/plugins`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  removeDevicePlugin: (deviceId: string, pluginId: string) =>
    apiFetch<void>(`/devices/${deviceId}/plugins/${pluginId}`, { method: 'DELETE' }),
  /** Promote an assigned plugin to primary (demotes the current one). */
  setPrimaryPlugin: (deviceId: string, pluginId: string) =>
    apiFetch<DevicePluginAssignment>(`/devices/${deviceId}/plugins/${pluginId}`, { method: 'PATCH' }),
  /** Update an existing assignment's credentials, slot bindings and/or primary flag. */
  updateDevicePlugin: (deviceId: string, pluginId: string, body: { secretId?: string | null; isPrimary?: boolean; extraCredentials?: Record<string, string | null> }) =>
    apiFetch<DevicePluginAssignment>(`/devices/${deviceId}/plugins/${pluginId}`, { method: 'PATCH', body: JSON.stringify(body) }),
  /** Reorder a device's plugin list (drag & drop). The first id becomes primary. */
  reorderDevicePlugins: (deviceId: string, order: string[]) =>
    apiFetch<{ deviceId: string; plugins: DevicePluginAssignment[] }>(`/devices/${deviceId}/plugins/order`, { method: 'PUT', body: JSON.stringify({ order }) }),
  // Device IP addresses (primary = managementAddress; secondaries managed here).
  deviceIps: (deviceId: string) =>
    apiFetch<{ deviceId: string; ips: DeviceAddress[] }>(`/devices/${deviceId}/ips`),
  addDeviceIp: (deviceId: string, address: string) =>
    apiFetch<DeviceIpRow>(`/devices/${deviceId}/ips`, { method: 'POST', body: JSON.stringify({ address }) }),
  removeDeviceIp: (deviceId: string, ipId: string) =>
    apiFetch<void>(`/devices/${deviceId}/ips/${ipId}`, { method: 'DELETE' }),
  /** Delete a device and everything that hangs off it. 409 while plans reference it. */
  deleteDevice: (deviceId: string) =>
    apiFetch<void>(`/devices/${deviceId}`, { method: 'DELETE' }),
  /** Delete MANY devices in one round-trip. All-or-nothing — 409 with the
   *  blocking plan references when ANY device is still referenced by a plan. */
  bulkDeleteDevices: (ids: string[]) =>
    apiFetch<{ deleted: number; missing: string[] }>('/devices/bulk-delete', { method: 'POST', body: JSON.stringify({ ids }) }),
  /** Toggle telemetry polling for one or more devices — single server-side UPDATE. */
  setDevicesEnabled: (deviceIds: string[], enabled: boolean) =>
    apiFetch<{ updated: number; missing: string[] }>('/devices/bulk-set-enabled', { method: 'POST', body: JSON.stringify({ deviceIds, enabled }) }),
  /** Force an immediate re-poll of one or more devices — bypasses the
   * staggered windows and refreshes BOTH live metrics and inventory now.
   * Requires devices:write. Returns per-device outcomes (reachability +
   * transport errors) for diagnostics. */
  refreshDevices: (deviceIds: string[]) =>
    apiFetch<{ results: DeviceRefreshResult[] }>('/devices/refresh', {
      method: 'POST',
      body: JSON.stringify({ deviceIds }),
    }),
  // Per-device settings overrides (inherit global → override per device).
  devicePluginOptions: (deviceId: string, pluginId: string) =>
    apiFetch<PluginOptionsResponse>(`/devices/${deviceId}/plugins/${pluginId}/options`),
  saveDevicePluginSettings: (deviceId: string, pluginId: string, settings: Record<string, unknown>) =>
    apiFetch<PluginOptionsResponse>(`/devices/${deviceId}/plugins/${pluginId}/settings`, {
      method: 'PUT',
      body: JSON.stringify({ settings }),
    }),
  resetDevicePluginSettings: (deviceId: string, pluginId: string) =>
    apiFetch<PluginOptionsResponse>(`/devices/${deviceId}/plugins/${pluginId}/settings`, { method: 'DELETE' }),
  monitoring: (deviceId: string) => apiFetch<DeviceMonitoring>(`/devices/${deviceId}/monitoring`),
  // ── Device health overrides (Health tab) ──
  // Composite read: catalog + per-check observations + the effective
  // (post-override) view + rules, one entry per assigned plugin.
  deviceHealth: (deviceId: string) => apiFetch<DeviceHealthResponse>(`/devices/${deviceId}/health`),
  // Upsert one override rule — keyed NULL-safely on (device, plugin, checkId,
  // matchPattern); both insert and update answer 200 with the stored rule.
  setHealthOverride: (deviceId: string, body: HealthOverrideInput) =>
    apiFetch<HealthOverrideRule>(`/devices/${deviceId}/health/overrides`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  // Delete one rule; 204 on success, 404 when it is not on this device.
  deleteHealthOverride: (deviceId: string, overrideId: string) =>
    apiFetch<void>(`/devices/${deviceId}/health/overrides/${overrideId}`, { method: 'DELETE' }),
  // Live device state from one assigned plugin's GET /state endpoint.
  deviceState: (deviceId: string, pluginId?: string) =>
    apiFetch<DeviceState>(`/devices/${deviceId}/state${pluginId ? `?pluginId=${encodeURIComponent(pluginId)}` : ''}`),
  // LIVE short-cycle telemetry from one assigned plugin's POST /probe endpoint
  // (capability 'probe'). The webapp polls this on demand (1–5 s) for data too
  // slow/heavy for the background worker. `keys` selects which probe keys to
  // collect; absent = the plugin's default set. `names` optionally restricts
  // state-style keys to a subset of containers (absent = full collection).
  deviceProbe: (deviceId: string, keys?: string[], pluginId?: string, names?: string[]) => {
    const params = new URLSearchParams();
    // Comma-joined list — URLSearchParams percent-encodes the comma, which the
    // API's OpenAPI validator requires (raw reserved chars in query values 400).
    if (keys && keys.length > 0) params.set('keys', keys.join(','));
    if (pluginId) params.set('pluginId', pluginId);
    if (names && names.length > 0) params.set('names', names.join(','));
    const qs = params.toString();
    return apiFetch<DeviceProbe>(`/devices/${deviceId}/probe${qs ? `?${qs}` : ''}`);
  },
  // One file operation on a device's filesystem, brokered to the assigned plugin's
  // POST /filesystem endpoint (capability 'filesystem'). The Storage page browses
  // dataset contents and the Containers page browses container volume mounts.
  // `context` names WHAT to browse; the plugin maps it onto an SFTP root and confines
  // every path to it. Gated on devices:write — file ops mutate device state.
  filesystem: (
    deviceId: string,
    op: FilesystemOp,
    params: { path?: string; targetPath?: string; contentBase64?: string; parents?: boolean; context?: Record<string, unknown>; pluginId?: string; secretId?: string } = {},
  ) =>
    apiFetch<FilesystemResponse>(`/devices/${deviceId}/filesystem`, {
      method: 'POST',
      body: JSON.stringify({ op, ...params }),
    }),
  // Mint a single-use, 60 s ticket for an interactive SSH console (capability
  // 'sshConsole'). Gated on devices:write; the plugin's capability is checked here.
  // `secretId` = the user's chosen session credential (from the picker); absent =
  // auto-use (stored default / sole candidate) or a 409 with candidates to prompt.
  mintConsoleTicket: (deviceId: string, params: { pluginId?: string; context?: Record<string, unknown>; secretId?: string } = {}) =>
    apiFetch<ConsoleTicketResponse>(`/devices/${deviceId}/console`, {
      method: 'POST',
      body: JSON.stringify(params),
    }),
  // Session credentials (interactive SSH console / SFTP file access).
  /** The caller's eligible session credentials for a device+purpose, ordered by
   *  their stored preference; `defaultSecretId` = auto-used (null = must prompt). */
  sessionCredentials: (deviceId: string, purpose: SessionPurpose) =>
    apiFetch<SessionCredentialOptions>(`/devices/${deviceId}/session-credentials?purpose=${encodeURIComponent(purpose)}`),
  /** Store the caller's ORDERED preference for a device+purpose (first = default). */
  setSessionCredentials: (deviceId: string, purpose: SessionPurpose, secretIds: string[]) =>
    apiFetch<{ deviceId: string; purpose: SessionPurpose; secretIds: string[]; candidates: SessionCredentialCandidate[] }>(
      `/devices/${deviceId}/session-credentials`,
      { method: 'PUT', body: JSON.stringify({ purpose, secretIds }) },
    ),
  // Normalized port inventory for a device across all plugins.
  devicePorts: (deviceId: string) =>
    apiFetch<{ deviceId: string; ports: DevicePortRow[] }>(`/devices/${deviceId}/ports`),
  // User-assigned port roles (uplink/trunk markers). role=null clears the mark.
  devicePortRoles: (deviceId: string, pluginId?: string) =>
    apiFetch<{ deviceId: string; roles: PortRoleDto[] }>(`/devices/${deviceId}/port-roles${pluginId ? `?pluginId=${encodeURIComponent(pluginId)}` : ''}`),
  setDevicePortRole: (deviceId: string, body: { pluginId: string; portName: string; role: 'uplink' | 'trunk' | null }) =>
    apiFetch<{ deviceId: string; pluginId: string; portName: string; role: 'uplink' | 'trunk' | null }>(
      `/devices/${deviceId}/port-roles`,
      { method: 'PUT', body: JSON.stringify(body) },
    ),
  deviceTelemetry: (deviceId: string, limit = 30) =>
    apiFetch<{ deviceId: string; history: { collectedAt: string; health: string; pluginId?: string; metrics: Record<string, unknown> }[] }>(
      `/devices/${deviceId}/telemetry?limit=${limit}`
    ),
  plugins: () => apiFetch<Plugin[]>('/plugins'),
  /** Remove a plugin from the registry (purges its exclusively-sourced permission grants). */
  deletePlugin: (pluginId: string) =>
    apiFetch<{ ok: true; purgedPermissions: string[]; removedDeviceAssignments: number; removedSettings: number }>(
      `/plugins/${pluginId}`,
      { method: 'DELETE' },
    ),
  secrets: () => apiFetch<Secret[]>('/secrets'),
  secretProviders: () => apiFetch<SecretProvider[]>('/secrets/providers'),
  createSecret: (body: {
    type: string;
    providerId?: string;
    fields: Record<string, string>;
    label: string;
    expiresAt?: string;
    /** Opt the secret in for interactive SSH console sessions. */
    interactiveLoginAllowed?: boolean;
    /** Opt the secret in for SFTP file-access sessions. */
    fileAccessAllowed?: boolean;
  }) => apiFetch<Secret>('/secrets', { method: 'POST', body: JSON.stringify(body) }),
  /** Provider creates the key material itself (generatable types only). `fields` carries non-material context.
   *  Response may include `publicFields` = non-secret generated values to show the user (e.g. public key line). */
  generateSecret: (body: {
    type: string;
    providerId?: string;
    fields?: Record<string, string>;
    label?: string;
    expiresAt?: string;
  }) => apiFetch<{ id: string; createdAt?: string; type?: string; publicFields?: Record<string, string> }>('/secrets/generate', { method: 'POST', body: JSON.stringify(body) }),
  /** Re-roll a generatable secret's key material in place — same id, references keep working. */
  regenerateSecret: (id: string) =>
    apiFetch<Secret>(`/secrets/${id}/regenerate`, { method: 'POST' }),
  /** Re-roll MANY generatable secrets in one round-trip; per-id errors reported, never fatal. */
  bulkRegenerateSecrets: (ids: string[]) =>
    apiFetch<{ regenerated: string[]; errors: Array<{ id: string; error: string }> }>('/secrets/bulk-regenerate', { method: 'POST', body: JSON.stringify({ ids }) }),
  /** Fetch a secret's decrypted fields for editing (works for all types). */
  getSecret: (id: string) =>
    apiFetch<{ type: string; fields: Record<string, string> }>(`/secrets/${id}`),
  /** Update a secret's fields in place — same id, references keep working. All types supported.
   *  The two usage flags are only sent when provided (omitted = leave unchanged). */
  updateSecret: (id: string, body: { fields: Record<string, string>; label?: string; expiresAt?: string | null; interactiveLoginAllowed?: boolean; fileAccessAllowed?: boolean }) =>
    apiFetch<{ id: string }>(`/secrets/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteSecret: (id: string) =>
    apiFetch<void>(`/secrets/${id}`, { method: 'DELETE' }),
  /** Delete MANY secrets in one round-trip; per-id errors reported, never fatal. */
  bulkDeleteSecrets: (ids: string[]) =>
    apiFetch<{ deleted: string[]; errors: Array<{ id: string; error: string }> }>('/secrets/bulk-delete', { method: 'POST', body: JSON.stringify({ ids }) }),
  // Sites.
  sites: () => apiFetch<Site[]>('/sites'),
  createSite: (body: SiteCreateRequest) =>
    apiFetch<Site>('/sites', { method: 'POST', body: JSON.stringify(body) }),
  updateSite: (id: string, body: Partial<SiteCreateRequest>) =>
    apiFetch<Site>(`/sites/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteSite: (id: string) => apiFetch<void>(`/sites/${id}`, { method: 'DELETE' }),
  /** Delete MANY sites in one round-trip. All-or-nothing — 409 with the
   *  blocking device/host references when ANY site is still in use. */
  bulkDeleteSites: (ids: string[]) =>
    apiFetch<{ deleted: number; missing: string[] }>('/sites/bulk', { method: 'POST', body: JSON.stringify({ ids }) }),
  // Device groups (Phase 3).
  groups: () => apiFetch<DeviceGroup[]>('/device-groups'),
  getGroup: (id: string) => apiFetch<DeviceGroup>(`/device-groups/${id}`),
  createGroup: (body: DeviceGroupCreateRequest) =>
    apiFetch<DeviceGroup>('/device-groups', { method: 'POST', body: JSON.stringify(body) }),
  updateGroup: (id: string, body: DeviceGroupUpdateRequest) =>
    apiFetch<DeviceGroup>(`/device-groups/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  setGroupMembers: (id: string, deviceIds: string[]) =>
    apiFetch<DeviceGroup>(`/device-groups/${id}/members`, { method: 'PUT', body: JSON.stringify({ deviceIds }) }),
  deleteGroup: (id: string) => apiFetch<void>(`/device-groups/${id}`, { method: 'DELETE' }),
  // Network layer registry (topology bands). Read is open; write needs layers:write.
  layers: () => apiFetch<NetworkLayer[]>('/layers'),
  createLayer: (body: LayerCreateRequest) =>
    apiFetch<NetworkLayer>('/layers', { method: 'POST', body: JSON.stringify(body) }),
  updateLayer: (id: string, body: LayerUpdateRequest) =>
    apiFetch<NetworkLayer>(`/layers/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteLayer: (id: string) => apiFetch<void>(`/layers/${id}`, { method: 'DELETE' }),
  // Cross-device inventory views (Networks + Hosts pages).
  networks: (params?: { deviceId?: string; siteId?: string }) => {
    return apiFetch<NetworkRow[]>(`/networks${buildQuery({deviceId: params?.deviceId, siteId: params?.siteId})}`);
  },
  /** Free-range suggestions from gaps in the live inventory (rollout dialog one-click fills). */
  networksSuggestions: () => apiFetch<NetworkSuggestions>('/networks/suggestions'),
  /** Cross-device host inventory. Paged mode: pass page/pageSize/all → returns a
   * HostPagedResponse envelope instead of a plain array (legacy callers, e.g.
   * the DHCP page's lease reference data, keep the full plain list). */
  hosts: (params?: {
    deviceId?: string;
    siteId?: string;
    /** Discovery source — every value a plugin can emit (see GET /hosts). */
    source?: HostSource;
    q?: string;
    page?: number;
    pageSize?: number;
    all?: boolean;
    sort?: 'mac' | 'hostname' | 'lastSeenAt';
    dir?: 'asc' | 'desc';
  }) => {
    return apiFetch<HostRow[] | HostPagedResponse>(`/hosts${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
      source: params?.source,
      q: params?.q,
      page: params?.page,
      pageSize: params?.pageSize,
      all: params?.all ? 'true' : undefined,
      sort: params?.sort,
      dir: params?.dir,
    })}`);
  },
  /** Per-endpoint firewall state snapshots + churn over a window (default 24h).
   * Powers the "States" columns on the Hosts and Networks pages. */
  hostStates: (params?: { deviceId?: string; siteId?: string; windowHours?: number }) => {
    return apiFetch<{ rows: HostStateRow[]; devices: Record<string, HostStateDeviceView>; windowHours: number }>(`/host-states${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
      windowHours: params?.windowHours,
    })}`);
  },
  // Documented hosts — the user-maintained host documentation page.
  // Paged mode: pass page/pageSize/all → returns a DocumentedHostPagedResponse
  // envelope instead of a plain array (legacy callers keep the full list).
  documentedHosts: (params?: {
    siteId?: string;
    q?: string;
    page?: number;
    pageSize?: number;
    all?: boolean;
    sort?: 'updatedAt' | 'createdAt' | 'lastSeenAt';
    dir?: 'asc' | 'desc';
  }) => {
    return apiFetch<DocumentedHost[] | DocumentedHostPagedResponse>(`/documented-hosts${buildQuery({
      siteId: params?.siteId,
      q: params?.q,
      page: params?.page,
      pageSize: params?.pageSize,
      all: params?.all ? 'true' : undefined,
      sort: params?.sort,
      dir: params?.dir,
    })}`);
  },
  createDocumentedHost: (body: DocumentedHostRequest) =>
    apiFetch<DocumentedHost>('/documented-hosts', { method: 'POST', body: JSON.stringify(body) }),
  updateDocumentedHost: (id: string, body: Partial<DocumentedHostRequest>) =>
    apiFetch<DocumentedHost>(`/documented-hosts/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteDocumentedHost: (id: string) =>
    apiFetch<void>(`/documented-hosts/${id}`, { method: 'DELETE' }),
  /** Delete MANY documented hosts (+ their addresses) in one round-trip; unknown ids reported, never fatal. */
  bulkDeleteDocumentedHosts: (ids: string[]) =>
    apiFetch<{ deleted: number; missing: string[] }>('/documented-hosts/bulk-delete', { method: 'POST', body: JSON.stringify({ ids }) }),
  /** Batch lifecycle update — marks the given hosts active or stale in one call. */
  bulkUpdateDocumentedHosts: (ids: string[], isActive: boolean) =>
    apiFetch<DocumentedHostBulkResult>('/documented-hosts/bulk', { method: 'POST', body: JSON.stringify({ ids, isActive }) }),
  /** Bulk site/layer placement — sets the given fields on every id (null clears). */
  bulkSetDocumentedHostPlacement: (ids: string[], placement: { siteId?: string | null; layerId?: string | null }) =>
    apiFetch<DocumentedHostBulkResult>('/documented-hosts/bulk', { method: 'POST', body: JSON.stringify({ ids, ...placement }) }),
  mergeDocumentedHosts: (ids: string[]) =>
    apiFetch<DocumentedHostMergeResult>('/documented-hosts/merge', { method: 'POST', body: JSON.stringify({ ids }) }),
  /** Replaces documented per-address MACs with the currently observed ones for a set of hosts. */
  syncDocumentedHostMacs: (ids: string[]) =>
    apiFetch<DocumentedHostMacSyncResult>('/documented-hosts/sync-macs', { method: 'POST', body: JSON.stringify({ ids }) }),
  importDocumentedHosts: (body: { hosts: DocumentedHostRequest[]; matchBy?: 'dns' | 'mac'; updateExisting?: boolean }) =>
    apiFetch<DocumentedHostImportResult>('/documented-hosts/import', { method: 'POST', body: JSON.stringify(body) }),
  /** Copy the live host inventory into the documented hosts (additive merge).
   *  dryRun defaults to true — returns a per-host plan without writing. */
  importDocumentedHostsFromInventory: (body: DocumentedHostInventoryImportOptions = {}) =>
    apiFetch<DocumentedHostInventoryImportResult>('/documented-hosts/import-from-inventory', { method: 'POST', body: JSON.stringify(body) }),
  // Documented networks — the user-maintained network documentation page.
  documentedNetworks: (params?: { siteId?: string }) => {
    return apiFetch<DocumentedNetwork[]>(`/documented-networks${buildQuery({siteId: params?.siteId})}`);
  },
  createDocumentedNetwork: (body: DocumentedNetworkRequest) =>
    apiFetch<DocumentedNetwork>('/documented-networks', { method: 'POST', body: JSON.stringify(body) }),
  updateDocumentedNetwork: (id: string, body: Partial<DocumentedNetworkRequest>) =>
    apiFetch<DocumentedNetwork>(`/documented-networks/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteDocumentedNetwork: (id: string) =>
    apiFetch<void>(`/documented-networks/${id}`, { method: 'DELETE' }),
  /** Delete MANY documented networks in one round-trip; unknown ids reported, never fatal. */
  bulkDeleteDocumentedNetworks: (ids: string[]) =>
    apiFetch<{ deleted: number; missing: string[] }>('/documented-networks/bulk-delete', { method: 'POST', body: JSON.stringify({ ids }) }),
  /** Batch lifecycle update — marks the given networks active or stale in one call. */
  bulkUpdateDocumentedNetworks: (ids: string[], isActive: boolean) =>
    apiFetch<DocumentedNetworkBulkResult>('/documented-networks/bulk', { method: 'POST', body: JSON.stringify({ ids, isActive }) }),
  /** Bulk site/layer placement — sets the given fields on every id (null clears). */
  bulkSetDocumentedNetworkPlacement: (ids: string[], placement: { siteId?: string | null; layerId?: string | null }) =>
    apiFetch<DocumentedNetworkBulkResult>('/documented-networks/bulk', { method: 'POST', body: JSON.stringify({ ids, ...placement }) }),
  mergeDocumentedNetworks: (ids: string[]) =>
    apiFetch<DocumentedNetworkMergeResult>('/documented-networks/merge', { method: 'POST', body: JSON.stringify({ ids }) }),
  importDocumentedNetworks: (body: { networks: DocumentedNetworkRequest[]; matchBy?: 'name' | 'subnet'; updateExisting?: boolean }) =>
    apiFetch<DocumentedNetworkImportResult>('/documented-networks/import', { method: 'POST', body: JSON.stringify(body) }),
  /** Copy the live network inventory into the documented networks (additive merge).
   *  dryRun defaults to true — returns a per-network plan without writing. */
  importDocumentedNetworksFromInventory: (body: DocumentedNetworkInventoryImportOptions = {}) =>
    apiFetch<DocumentedNetworkInventoryImportResult>('/documented-networks/import-from-inventory', { method: 'POST', body: JSON.stringify(body) }),
  tunnels: (params?: { deviceId?: string; siteId?: string; type?: 'wireguard' | 'openvpn' | 'ipsec' | 'pppoe' | 'gre' }) => {
    return apiFetch<TunnelRow[]>(`/tunnels${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
      type: params?.type,
    })}`);
  },
  services: (params?: { deviceId?: string; siteId?: string; type?: string; status?: 'running' | 'stopped' | 'failed' | 'unknown' }) => {
    return apiFetch<ServiceRow[]>(`/services${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
      type: params?.type,
      status: params?.status,
    })}`);
  },
  mailDomains: (params?: { deviceId?: string; siteId?: string }) => {
    return apiFetch<MailDomainRow[]>(`/mail/domains${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
    })}`);
  },
  mailMailboxes: (params?: { deviceId?: string; siteId?: string; domain?: string }) => {
    return apiFetch<MailMailboxRow[]>(`/mail/mailboxes${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
      domain: params?.domain,
    })}`);
  },
  mailAliases: (params?: { deviceId?: string; siteId?: string; domain?: string }) => {
    return apiFetch<MailAliasRow[]>(`/mail/aliases${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
      domain: params?.domain,
    })}`);
  },
  certificates: (params?: { deviceId?: string; siteId?: string; type?: 'https' | 'ssh' | 'mtls' }) => {
    return apiFetch<CertificateRow[]>(`/certificates${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
      type: params?.type,
    })}`);
  },
  /** Fingerprint history of one endpoint (newest first). */
  certificateHistory: (deviceId: string, name: string, limit = 20) => {
    const qs = new URLSearchParams({ deviceId, name, limit: String(limit) });
    return apiFetch<CertificateHistoryRow[]>(`/certificates/history?${qs.toString()}`);
  },
  /** Accept the currently observed key (or a previously-seen one) as trusted. */
  acceptCertificate: (deviceId: string, name: string, fingerprint?: string) =>
    apiFetch<{ ok: boolean; deviceId: string; name: string; trustedFingerprint: string }>('/certificates/accept', {
      method: 'POST',
      body: JSON.stringify({ deviceId, name, ...(fingerprint ? { fingerprint } : {}) }),
    }),
  firewallRules: (params?: { deviceId?: string; siteId?: string; ruleType?: 'filter' | 'dnat' | 'snat' | 'one-to-one' | 'npt' }) => {
    return apiFetch<FirewallRuleRow[]>(`/firewall-rules${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
      ruleType: params?.ruleType,
    })}`);
  },
  /** Firewall event-log rows (blocked/allowed traffic) across devices. Paged mode: pass page/pageSize/all → response gains total/page/pageSize. */
  firewallEvents: (params?: { from?: string; to?: string; deviceId?: string; siteId?: string; action?: 'pass' | 'block' | 'rdr' | 'nat' | 'binat' | 'other'; search?: string; limit?: number; page?: number; pageSize?: number; all?: boolean; sort?: 'tsMs'; dir?: 'asc' | 'desc' }) => {
    return apiFetch<FirewallEventsResponse>(`/firewall-events${buildQuery({
      from: params?.from,
      to: params?.to,
      deviceId: params?.deviceId,
      siteId: params?.siteId,
      action: params?.action,
      search: params?.search,
      limit: params?.limit || undefined,
      page: params?.page,
      pageSize: params?.pageSize,
      all: params?.all ? 'true' : undefined,
      sort: params?.sort,
      dir: params?.dir,
    })}`);
  },
  /** Cross-device reverse-proxy host inventory (Nginx Proxy Manager) with the
   * upstream/DNS enrichment mirrored from the API — same firewallRules-style
   * apiFetch + buildQuery shape. */
  reverseProxyHosts: (params?: { deviceId?: string; siteId?: string }) => {
    return apiFetch<ReverseProxyHostRow[]>(`/reverse-proxy-hosts${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
    })}`);
  },
  /** Per-device live connection-state overview (sessions + adaptive timeouts). */
  firewallSessions: () => apiFetch<{ devices: FirewallSessionRow[] }>('/firewall-sessions'),
  /**
   * LIVE session rows replicated from all firewall devices. Paged mode: pass
   * page/pageSize/all → response gains total/page/pageSize (same contract as
   * /firewall-events). Rows are the most recent state-table sample per device;
   * collectedAtMs shows how fresh each snapshot is.
   */
  firewallSessionsPaged: (params?: { deviceId?: string; siteId?: string; search?: string; page?: number; pageSize?: number; all?: boolean; sort?: 'collectedAtMs' | 'srcIp' | 'dstIp' | 'state'; dir?: 'asc' | 'desc' }) => {
    return apiFetch<FirewallSessionsPagedResponse>(`/firewall-sessions${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
      search: params?.search,
      page: params?.page,
      pageSize: params?.pageSize,
      all: params?.all !== undefined ? '1' : undefined,
      sort: params?.sort,
      dir: params?.dir,
    })}`);
  },
  routes: (params?: { deviceId?: string; siteId?: string; protocol?: 'static' | 'connected' | 'ospf' | 'bgp' | 'rip' | 'other' }) => {
    return apiFetch<RouteRow[]>(`/routes${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
      protocol: params?.protocol,
    })}`);
  },
  /** Gateway groups (routing/groupsettings) with per-member live health. */
  getGatewayGroups: (params?: { deviceId?: string; siteId?: string }) => {
    return apiFetch<GatewayGroupRow[]>(`/gateway-groups${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
    })}`);
  },
  /** Static DNS entries across devices, grouped by lowercase name. */
  dns: (params?: { deviceId?: string; siteId?: string }) => {
    return apiFetch<DnsRow[]>(`/dns${buildQuery({deviceId: params?.deviceId, siteId: params?.siteId})}`);
  },
  /** Authoritative DNS zones across devices (DNS page Zones tab). */
  dnsZones: (params?: { deviceId?: string; siteId?: string }) => {
    return apiFetch<DnsZoneRow[]>(`/dns/zones${buildQuery({deviceId: params?.deviceId, siteId: params?.siteId})}`);
  },
  /** All records of one authoritative DNS zone (drill-down). */
  dnsZoneRecords: (domain: string) => {
    return apiFetch<DnsZoneRecordRow[]>(`/dns/zones/${encodeURIComponent(domain)}/records`);
  },
  /** Configured DHCP networks + static reservations across devices. */
  dhcp: (params?: { deviceId?: string; siteId?: string }) => {
    return apiFetch<DhcpOverview>(`/dhcp${buildQuery({deviceId: params?.deviceId, siteId: params?.siteId})}`);
  },
  wifi: (params?: { siteId?: string }) => {
    return apiFetch<WifiOverview>(`/wifi${buildQuery({siteId: params?.siteId})}`);
  },
  /** Per-device WLAN configuration mirror (Managed WLAN tab; needs wifi:read). */
  wlanOverview: (params: { deviceId: string }) => {
    const qs = new URLSearchParams();
    qs.set('deviceId', params.deviceId);
    return apiFetch<WlanOverview>(`/wlan/overview?${qs.toString()}`);
  },
  /** WLAN import history for one device, newest first (needs wifi:read). */
  wlanImports: (params: { deviceId: string; limit?: number }) => {
    const qs = new URLSearchParams();
    qs.set('deviceId', params.deviceId);
    if (params.limit != null) qs.set('limit', String(params.limit));
    return apiFetch<WlanImportRow[]>(`/wlan/imports?${qs.toString()}`);
  },
  /** WLAN drift events for one device, newest first (needs wifi:read). */
  wlanDrift: (params: { deviceId: string; limit?: number }) => {
    const qs = new URLSearchParams();
    qs.set('deviceId', params.deviceId);
    if (params.limit != null) qs.set('limit', String(params.limit));
    return apiFetch<WlanDriftEvent[]>(`/wlan/drift?${qs.toString()}`);
  },
  /** Trigger a read-only WLAN config import from the device's controller (needs wifi:write). */
  wlanImport: (body: { deviceId: string }) =>
    apiFetch<WlanImportSummary>('/wlan/import', { method: 'POST', body: JSON.stringify(body) }),
  storage: (params?: { deviceId?: string; siteId?: string }) => {
    return apiFetch<StorageOverview>(`/storage${buildQuery({deviceId: params?.deviceId, siteId: params?.siteId})}`);
  },
  shares: (params?: { deviceId?: string; siteId?: string }) => {
    return apiFetch<SharesOverview>(`/shares${buildQuery({deviceId: params?.deviceId, siteId: params?.siteId})}`);
  },
  containers: (params?: { deviceId?: string; siteId?: string }) => {
    return apiFetch<ContainersOverview>(`/containers${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
    })}`);
  },
  // Durable application identities (GET /applications returns a bare array).
  applications: () => apiFetch<SerializedApplication[]>('/applications'),
  /** One durable application identity (Plan 2 Task 9 — detail view). */
  application: (id: string) => apiFetch<SerializedApplication>(`/applications/${encodeURIComponent(id)}`),
  /** Collected app-log page (Plan 3 Task 10 read API, gated applogs:read).
   *  `before` is the previous page's `nextBefore` keyset cursor; `from`/`to`
   *  are epoch-ms bounds (the viewer's range selector sends `from`). */
  appLogs: (
    id: string,
    params?: { from?: number; to?: number; before?: number; level?: string; q?: string; limit?: number },
  ) => {
    return apiFetch<AppLogPage>(`/applications/${encodeURIComponent(id)}/logs${buildQuery({
      from: params?.from,
      to: params?.to,
      before: params?.before,
      level: params?.level,
      q: params?.q,
      limit: params?.limit,
    })}`);
  },
  /** Collected app metric samples (Plan 3b Task 5 read API, gated
   *  appmetrics:read). `from`/`to` are epoch-ms bounds (the API normalizes
   *  them to ISO strings for the text-ISO collectedAt column). */
  appMetrics: (id: string, params?: { from?: number; to?: number; limit?: number }) => {
    return apiFetch<AppMetricPage>(`/applications/${encodeURIComponent(id)}/metrics${buildQuery({
      from: params?.from,
      to: params?.to,
      limit: params?.limit,
    })}`);
  },
  // Per-application plugin bindings (per-app-bindings Task 6). GET returns the
  // enriched view (apps:read); POST/PATCH return the plain row (apps:write);
  // DELETE is 204 no-body.
  applicationBindings: (id: string) =>
    apiFetch<SerializedApplicationPluginBinding[]>(`/applications/${encodeURIComponent(id)}/plugins`),
  addApplicationBinding: (id: string, body: ApplicationPluginBindingInput) =>
    apiFetch<ApplicationPluginBinding>(`/applications/${encodeURIComponent(id)}/plugins`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  /** Update a binding's credential source / slot bindings (omitted fields
   *  unchanged; null clears). The Application Detail page binds on add only —
   *  kept for parity with the broker's PATCH route. */
  updateApplicationBinding: (
    id: string,
    pluginId: string,
    body: { secretId?: string | null; extraCredentials?: Record<string, string | null> },
  ) =>
    apiFetch<ApplicationPluginBinding>(
      `/applications/${encodeURIComponent(id)}/plugins/${encodeURIComponent(pluginId)}`,
      { method: 'PATCH', body: JSON.stringify(body) },
    ),
  removeApplicationBinding: (id: string, pluginId: string) =>
    apiFetch<void>(`/applications/${encodeURIComponent(id)}/plugins/${encodeURIComponent(pluginId)}`, { method: 'DELETE' }),
  /** Cross-device clock overview — every device's local time + drift vs UNM. */
  deviceTime: (params?: { deviceId?: string; siteId?: string }) => {
    return apiFetch<DeviceTimeOverview>(`/device-time${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
    })}`);
  },
  /** Public NTP reference overview — the fleet's time-base check (Time page). */
  ntpReferences: () => apiFetch<NtpReferenceOverview>('/ntp-references'),
  vms: (params?: { deviceId?: string; siteId?: string }) => {
    return apiFetch<VmsOverview>(`/vms${buildQuery({deviceId: params?.deviceId, siteId: params?.siteId})}`);
  },
  // --- Central file repository (device-independent store) ---------------------
  /** Lists repo files, newest first. Optional category and/or tag filter. */
  repoFiles: (category?: string, tag?: string) => {
    return apiFetch<{ files: RepoFileEntry[] }>(`/files${buildQuery({category, tag})}`);
  },
  /** Distinct tags across all repo files (filter chips). */
  listRepoTags: () => apiFetch<{ tags: string[] }>('/files/tags'),
  /** Replaces the flat tag list of one file ([] clears all). */
  setRepoFileTags: (id: string, tags: string[]) => apiFetch<{ file: RepoFileEntry }>(`/files/${encodeURIComponent(id)}/tags`, { method: 'PATCH', body: JSON.stringify({ tags }) }),
  /** Renames and/or recategorizes one repo file — METADATA ONLY, the stored
   * bytes are never touched (provider blobs are content-addressed by sha256). */
  updateRepoFile: (id: string, meta: { name?: string; category?: string }) => apiFetch<{ file: RepoFileEntry }>(`/files/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(meta) }),
  /** Bulk operations on selected repo files (add/remove tags, set category,
   * delete). Returns how many files were actually changed/deleted. */
  bulkRepoFiles: (body: { ids: string[]; op: 'add-tags' | 'remove-tags' | 'set-category' | 'delete'; tags?: string[]; category?: string }) => apiFetch<{ affected: number }>('/files/bulk', { method: 'POST', body: JSON.stringify(body) }),
  /** Lists the registered file-repo storage backends + online state, plus the
   * effective default (what new uploads go to when no repo is picked). */
  repoFileProviders: () => apiFetch<{ providers: RepoFileProvider[]; defaultProviderId: string | null }>('/files/providers'),
  /** Uploads a file to the repo. RAW octet-stream body + x-file-name header —
   * multi-GB ISOs stream through without base64/buffering. Identical content is
   * deduplicated (existing entry returned, deduplicated: true). `providerId`
   * optionally targets a specific file-repo backend (multi-segment repos). */
  uploadRepoFile: async (file: File, category?: string, providerId?: string, tags?: string[]): Promise<{ file: RepoFileEntry; deduplicated: boolean }> => {
    const token = getToken();
    const res = await fetch(`${BASE}/files`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'x-file-name': file.name,
        ...(category ? { 'x-file-category': category } : {}),
        ...(providerId ? { 'x-file-provider': providerId } : {}),
        ...(tags && tags.length > 0 ? { 'x-file-tags': tags.join(',') } : {}),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: file,
    });
    if (!res.ok) {
      let message = `API error ${res.status}`;
      try { const b = await res.json(); if (b?.error) message = b.error; } catch { /* keep generic */ }
      throw new ApiError(message, res.status);
    }
    return res.json() as Promise<{ file: RepoFileEntry; deduplicated: boolean }>;
  },
  /** Downloads a repo file as a Blob (authed — the API records a usage row). */
  downloadRepoFile: async (id: string): Promise<Blob> => {
    const token = getToken();
    const res = await fetch(`${BASE}/files/${encodeURIComponent(id)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      let message = `API error ${res.status}`;
      try { const b = await res.json(); if (b?.error) message = b.error; } catch { /* keep generic */ }
      throw new ApiError(message, res.status);
    }
    return res.blob();
  },
  /** Deletes a repo file (content + metadata). Usage rows are kept. */
  deleteRepoFile: (id: string) => apiFetch<void>(`/files/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  /** The usage audit trail of one repo file (newest first). */
  repoFileUses: (id: string) => apiFetch<{ fileId: string; uses: RepoFileUse[] }>(`/files/${encodeURIComponent(id)}/uses`),
  // --- File-repo retention lifecycle -----------------------------------------
  /** Lists all retention policies + assigned file counts. */
  listRetentionPolicies: () => apiFetch<{ policies: RetentionPolicy[] }>('/files/retention-policies'),
  /** Creates a retention policy template (409 on duplicate name). */
  createRetentionPolicy: (body: RetentionPolicyInput) => apiFetch<{ policy: RetentionPolicy }>('/files/retention-policies', { method: 'POST', body: JSON.stringify(body) }),
  /** Updates a retention policy (partial; null clears a field). */
  updateRetentionPolicy: (id: string, body: Partial<RetentionPolicyInput>) => apiFetch<{ policy: RetentionPolicy }>(`/files/retention-policies/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(body) }),
  /** Deletes a policy — its files are unassigned (kept forever), never deleted. */
  deleteRetentionPolicy: (id: string) => apiFetch<void>(`/files/retention-policies/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  /** Bulk-assigns the policy to currently UNASSIGNED matching files (backfill). */
  applyRetentionPolicyToMatching: (id: string, override?: { category?: string | null; namePattern?: string | null }) =>
    apiFetch<{ assigned: number }>(`/files/retention-policies/${encodeURIComponent(id)}/apply`, { method: 'POST', body: JSON.stringify(override ?? {}) }),
  /** Assigns (or clears with null) the retention policy of one file. */
  setFileRetentionPolicy: (fileId: string, policyId: string | null) => apiFetch<{ file: RepoFileEntry }>(`/files/${encodeURIComponent(fileId)}/retention`, { method: 'PATCH', body: JSON.stringify({ policyId }) }),
  /** Runs the retention sweep now (same code path as the hourly worker). */
  runRetentionSweep: () => apiFetch<RetentionSweepResult>('/files/retention/sweep', { method: 'POST' }),
  // --- Device diagnostics (webapp plan) --------------------------------------
  /** Run a non-capture diagnostics test (ping / port-check / traceroute /
   *  dns-check / route-lookup) on a device via its diagnostics-capable plugin.
   *  `body` carries the per-type request params; the API validates them against
   *  the plugin's advertised limits before forwarding. `pluginId` (amendment
   *  R-T2) pins WHICH diagnostics-capable plugin serves the run — the UI's
   *  explicit choice is authoritative; the backend only falls back to the
   *  first capable plugin when it is absent. Defined-only, like the other
   *  query params here. */
  runProbe: (
    deviceId: string,
    testType: Exclude<DiagnosticsTestType, 'capture'>,
    body: Record<string, unknown>,
    pluginId?: string,
  ) =>
    apiFetch<DiagnosticProbeResult>(
      `/devices/${encodeURIComponent(deviceId)}/diagnostics/${testType}${pluginId !== undefined ? `?pluginId=${encodeURIComponent(pluginId)}` : ''}`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
    ),
  /** Run a packet capture on a device — the BPF `filter` is mandatory (a
   *  filterless capture is rejected 400). Returns the summary + artifact id;
   *  the pcap itself is a file-repo artifact fetched via
   *  downloadDiagnosticArtifact. `pluginId` pins the serving plugin as in
   *  runProbe (defined-only). */
  runCapture: (deviceId: string, body: DiagnosticCaptureParams, pluginId?: string) =>
    apiFetch<DiagnosticCaptureResponse>(
      `/devices/${encodeURIComponent(deviceId)}/diagnostics/capture${pluginId !== undefined ? `?pluginId=${encodeURIComponent(pluginId)}` : ''}`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
    ),
  /** Paged run history (newest first), filterable by device / test type /
   *  status / time window. Only DEFINED params ride the query string —
   *  undefined ones are omitted so the server defaults apply. */
  listDiagnosticRuns: (params: { deviceId?: string; testType?: string; status?: string; from?: string; to?: string; page?: number; pageSize?: number; all?: boolean }) => {
    return apiFetch<DiagnosticRunsPagedResponse>(`/diagnostics/runs${buildQuery({
      deviceId: params.deviceId,
      testType: params.testType,
      status: params.status,
      from: params.from,
      to: params.to,
      page: params.page,
      pageSize: params.pageSize,
      all: params.all ? 'true' : undefined,
    })}`);
  },
  /** One run with everything: summary fields + persisted params + structured
   *  result (capture runs carry the DiagnosticCaptureSummary; the pcap is an
   *  artifact, never inline). */
  getDiagnosticRun: (id: string) => apiFetch<DiagnosticRunDetail>(`/diagnostics/runs/${encodeURIComponent(id)}`),
  /** Downloads a capture run's pcap artifact as a Blob (authed — the API
   *  records a usage row; 404 when the run has no artifact). */
  downloadDiagnosticArtifact: async (runId: string): Promise<Blob> => {
    const token = getToken();
    const res = await fetch(`${BASE}/diagnostics/runs/${encodeURIComponent(runId)}/artifact`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      let message = `API error ${res.status}`;
      try { const b = await res.json(); if (b?.error) message = b.error; } catch { /* keep generic */ }
      throw new ApiError(message, res.status);
    }
    return res.blob();
  },
  // --- Backup / restore / replication ---------------------------------------
  /** Section keys, presets and excluded-table info for the backup UI. */
  backupMeta: () => apiFetch<BackupMeta>('/backups/meta'),
  /** Lists stored backups, newest first (enriched with destination state). */
  listBackups: () => apiFetch<{ backups: BackupEntry[] }>('/backups'),
  /** Creates a backup into the local volume or a file-repo instance.
   * `passphrase` is required when sections contains 'secrets' — it encrypts the
   * decrypted credentials into a portable envelope (never stored).
   * (legacy — prefer secretsPassphraseSecretId/secretsPassphrase)
   * `secretsPassphrase` is TRANSIENT, write-only: it provisions a backupPassphrase
   * secret; never stored, never returned. */
  createBackup: (body: { name?: string; preset?: string; sections?: string[]; destination: 'local' | 'repo'; providerId?: string; passphrase?: string; retentionPolicyId?: string; secretsPassphraseSecretId?: string; secretsPassphrase?: string }) =>
    apiFetch<{ backup: BackupEntry }>('/backups', { method: 'POST', body: JSON.stringify(body) }),
  /** Deletes a stored backup (metadata + bytes on its bound destination). */
  deleteBackup: (id: string) => apiFetch<void>(`/backups/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  /** Downloads a stored backup as raw gzip bytes. */
  downloadBackup: async (id: string): Promise<Blob> => {
    const token = getToken();
    const res = await fetch(`${BASE}/backups/${encodeURIComponent(id)}/download`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      let message = `API error ${res.status}`;
      try { const b = await res.json(); if (b?.error) message = b.error; } catch { /* keep generic */ }
      throw new ApiError(message, res.status);
    }
    return res.blob();
  },
  /** Stages an uploaded archive for restore — RAW octet-stream + x-backup-name header. Returns the manifest preview. */
  uploadBackupForRestore: async (file: File): Promise<{ pendingId: string; manifest: BackupManifest }> => {
    const token = getToken();
    const res = await fetch(`${BASE}/backups/restore/upload`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'x-backup-name': file.name,
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: file,
    });
    if (!res.ok) {
      let message = `API error ${res.status}`;
      try { const b = await res.json(); if (b?.error) message = b.error; } catch { /* keep generic */ }
      throw new ApiError(message, res.status);
    }
    return res.json() as Promise<{ pendingId: string; manifest: BackupManifest }>;
  },
  /** Merge-applies a staged upload or stored backup (safe upsert-by-PK).
   * `passphrase` unlocks the secrets envelope when the archive carries one. */
  applyBackupRestore: (body: { pendingId?: string; backupId?: string; sections?: string[]; passphrase?: string }) =>
    apiFetch<{ report: SectionMergeReport[] }>('/backups/restore/apply', { method: 'POST', body: JSON.stringify(body) }),
  /** Discards a staged restore upload without applying. */
  discardPendingRestore: (pendingId: string) => apiFetch<void>(`/backups/restore/pending/${encodeURIComponent(pendingId)}`, { method: 'DELETE' }),
  // Replication targets + sync
  listReplicationTargets: () => apiFetch<{ targets: ReplicationTarget[] }>('/replication/targets'),
  createReplicationTarget: (body: ReplicationTargetInput) =>
    apiFetch<{ target: ReplicationTarget }>('/replication/targets', { method: 'POST', body: JSON.stringify(body) }),
  updateReplicationTarget: (id: string, body: ReplicationTargetInput) =>
    apiFetch<{ target: ReplicationTarget }>(`/replication/targets/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteReplicationTarget: (id: string) => apiFetch<void>(`/replication/targets/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  /** Manual "Sync now" — returns the report even when the sync itself failed. */
  replicationSyncNow: (targetId: string) =>
    apiFetch<{ report: SyncReport }>('/replication/sync', { method: 'POST', body: JSON.stringify({ targetId }) }),
  /** Cross-device update center — available updates + stack self-update info. */
  updates: (params?: { deviceId?: string; siteId?: string; kind?: 'firmware' | 'os-package' | 'docker-image' | 'app' }) => {
    return apiFetch<UpdatesResponse>(`/updates${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
      kind: params?.kind,
    })}`);
  },
  /** Cross-device security findings — actionable checks only (warning/critical). */
  securityChecks: (params?: { deviceId?: string; siteId?: string; kind?: string; status?: 'info' | 'warning' | 'critical' }) => {
    return apiFetch<SecurityChecksResponse>(`/security-checks${buildQuery({
      deviceId: params?.deviceId,
      siteId: params?.siteId,
      kind: params?.kind,
      status: params?.status,
    })}`);
  },
  /** CVE matches on installed packages — one row per (device × package × advisory).
   * Server-side paginated: pass page/pageSize; the response carries `total`. */
  cveVulnerabilities: (params?: CveListParams) => {
    const suffix = cveQuerySuffix(params);
    return apiFetch<CveVulnerabilitiesResponse>(`/cve/vulnerabilities${suffix}`);
  },
  /** Grouped CVE view — one row per vulnerable package instance (the Security page's smart default). */
  cvePackages: (params?: CveListParams) => {
    const suffix = cveQuerySuffix(params);
    return apiFetch<CvePackagesResponse>(`/cve/packages${suffix}`);
  },
  /** Fleet-wide CVE tracking status + severity distribution (Security page header). */
  cveSummary: () => apiFetch<CveSummaryResponse>('/cve/summary'),
  /** Run one advisory fetch cycle now — blocks ~3.5 min, so the UI must not await it inline. */
  refreshCveAdvisories: () => apiFetch<{ lastAttemptAt?: string | null; lastSuccessAt?: string | null; lastError?: string }>(
    '/cve/refresh', { method: 'POST' }),
  /** Physical + logical topology graph for the Topology page. */
  topology: (params?: { siteId?: string; includeHosts?: boolean; tags?: string[]; layer?: string; hostLimit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.siteId) qs.set('siteId', params.siteId);
    if (params?.includeHosts) qs.set('includeHosts', 'true');
    if (params?.tags && params.tags.length > 0) qs.set('tags', params.tags.join(','));
    if (params?.layer) qs.set('layer', params.layer);
    if (params?.hostLimit) qs.set('hostLimit', String(params.hostLimit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiFetch<TopologyResponse>(`/topology${suffix}`);
  },
  // Flows page — sFlow/NetFlow traffic visibility (aggregate tables only).
  flowsTopTalkers: (params?: { from?: string; to?: string; limit?: number; siteId?: string }) => {
    return apiFetch<FlowTopTalkersResponse>(`/flows/top-talkers${buildQuery({
      from: params?.from,
      to: params?.to,
      limit: params?.limit || undefined,
      siteId: params?.siteId,
    })}`);
  },
  flowsInternet: (params?: { from?: string; to?: string; deviceId?: string; siteId?: string }) => {
    return apiFetch<FlowInternetResponse>(`/flows/internet${buildQuery({
      from: params?.from,
      to: params?.to,
      deviceId: params?.deviceId,
      siteId: params?.siteId,
    })}`);
  },
  flowsPairs: (params?: { from?: string; to?: string; limit?: number; siteId?: string }) => {
    return apiFetch<FlowPairsResponse>(`/flows/pairs${buildQuery({
      from: params?.from,
      to: params?.to,
      limit: params?.limit || undefined,
      siteId: params?.siteId,
    })}`);
  },
  /** Connection history for one IP — abuse-notice triage ("what did this IP
   *  talk to, when, how much, which device owns it"). `ip` is required;
   *  `peerIp` pins an exact pair (either orientation). */
  flowsIpHistory: (params: { ip: string; from?: string; to?: string; peerIp?: string; direction?: 'in' | 'out'; proto?: number; limit?: number; siteId?: string }) => {
    const qs = new URLSearchParams();
    qs.set('ip', params.ip);
    if (params.from) qs.set('from', params.from);
    if (params.to) qs.set('to', params.to);
    if (params.peerIp) qs.set('peerIp', params.peerIp);
    if (params.direction) qs.set('direction', params.direction);
    if (params.proto !== undefined) qs.set('proto', String(params.proto));
    if (params.limit) qs.set('limit', String(params.limit));
    if (params.siteId) qs.set('siteId', params.siteId);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiFetch<FlowIpHistoryResponse>(`/flows/ip-history${suffix}`);
  },
  /** Traffic pairs for the world-map tab — international country→country and
   * national site→site (Flows page "Map" tab). */
  flowsMap: (params?: { from?: string; to?: string; siteId?: string }) => {
    return apiFetch<FlowMapResponse>(`/flows/map${buildQuery({
      from: params?.from,
      to: params?.to,
      siteId: params?.siteId,
    })}`);
  },
  /** World-map basemap: worker status + stored GeoJSON (refetch while building). */
  mapBasemap: () => apiFetch<MapBasemapResponse>('/flows/map/basemap'),
  /** "Fetch now" — sets the flag consumed by the next worker beat (≤60 s). */
  fetchMapBasemap: () =>
    apiFetch<{ requested: boolean; lastAttemptAt: string | null; lastSuccessAt: string | null; lastError: string; progress: string }>('/flows/map/fetch-basemap', { method: 'POST' }),
  /** Per-device TOTAL traffic over the window — topology node sizing. */
  flowsDevices: (params?: { from?: string; to?: string; siteId?: string }) => {
    return apiFetch<FlowDevicesResponse>(`/flows/devices${buildQuery({
      from: params?.from,
      to: params?.to,
      siteId: params?.siteId,
    })}`);
  },
  flowsTimeseries: (params?: { from?: string; to?: string; bucket?: '5m' | '1h'; deviceId?: string; class?: 'internet' | 'internal'; siteId?: string }) => {
    return apiFetch<FlowTimeseriesResponse>(`/flows/timeseries${buildQuery({
      from: params?.from,
      to: params?.to,
      bucket: params?.bucket,
      deviceId: params?.deviceId,
      class: params?.class,
      siteId: params?.siteId,
    })}`);
  },
  flowsPorts: (params?: { from?: string; to?: string; limit?: number; ip?: string; siteId?: string }) => {
    return apiFetch<FlowPortsResponse>(`/flows/ports${buildQuery({
      from: params?.from,
      to: params?.to,
      limit: params?.limit || undefined,
      ip: params?.ip,
      siteId: params?.siteId,
    })}`);
  },
  flowsNetworks: (params?: { from?: string; to?: string; limit?: number; siteId?: string }) => {
    return apiFetch<FlowNetworksResponse>(`/flows/networks${buildQuery({
      from: params?.from,
      to: params?.to,
      limit: params?.limit || undefined,
      siteId: params?.siteId,
    })}`);
  },
  /** Traffic statistics keyed for the Hosts/Networks pages (per endpoint IP +
   * per logical network) — powers their "Traffic" columns. */
  flowsInventory: (params?: { from?: string; to?: string; siteId?: string }) => {
    return apiFetch<FlowsInventoryResponse>(`/flows/inventory${buildQuery({
      from: params?.from,
      to: params?.to,
      siteId: params?.siteId,
    })}`);
  },
  flowCollectors: () => apiFetch<FlowCollectorsResponse>('/flow-collectors'),
  /** Per-exporter source stats — which IPs send flow data to which collector, and when they last spoke (window clamped to the raw tier retention). */
  flowCollectorSources: (params?: { from?: string; to?: string }) => {
    return apiFetch<FlowCollectorSourcesResponse>(`/flows/collectors/sources${buildQuery({
      from: params?.from,
      to: params?.to,
    })}`);
  },
  /** Security findings from the flow tiers (new destinations, port scans, egress baseline breaches). */
  flowsSecurity: (params?: { limit?: number; kind?: FlowSecurityFindingKind; status?: 'open' | 'resolved' | 'all'; suppressed?: 'exclude' | 'include' | 'only' }) => {
    return apiFetch<FlowsSecurityResponse>(`/flows/security${buildQuery({
      limit: params?.limit || undefined,
      kind: params?.kind,
      status: params?.status,
      suppressed: params?.suppressed,
    })}`);
  },
  // Security-finding suppressions (Flows → Security) — rules that declare
  // known-good devices fine. Mutations reload + reconcile server-side, so
  // matching findings hide immediately; refetch both queries after calling.
  flowsSecuritySuppressions: () => apiFetch<{ suppressions: SecuritySuppressionListing[] }>('/flows/security/suppressions'),
  createFlowSecuritySuppression: (body: SecuritySuppressionInput) =>
    apiFetch<{ suppression: SecuritySuppression }>('/flows/security/suppressions', { method: 'POST', body: JSON.stringify(body) }),
  updateFlowSecuritySuppression: (id: string, body: SecuritySuppressionInput) =>
    apiFetch<{ suppression: SecuritySuppression }>(`/flows/security/suppressions/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(body) }),
  deleteFlowSecuritySuppression: (id: string) =>
    apiFetch<{ deleted: boolean }>(`/flows/security/suppressions/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  // Threat intelligence (Security page) — IOC feed sources + worker status.
  threatIntel: () => apiFetch<ThreatIntelResponse>('/threat-intel'),
  threatIntelSourceTemplates: () => apiFetch<{ templates: ThreatIntelSourceTemplate[] }>('/threat-intel/source-templates'),
  addThreatIntelSource: (body: ThreatIntelSourceInput) =>
    apiFetch<ThreatIntelSource>('/threat-intel/sources', { method: 'POST', body: JSON.stringify(body) }),
  updateThreatIntelSource: (id: string, body: ThreatIntelSourceInput) =>
    apiFetch<ThreatIntelSource>(`/threat-intel/sources/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteThreatIntelSource: (id: string) =>
    apiFetch<{ deleted: boolean }>(`/threat-intel/sources/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  fetchThreatIntelNow: () => apiFetch<{ triggered: number }>('/threat-intel/fetch', { method: 'POST' }),
  // Log rules (Security page) — Sigma detection over ingested log lines.
  logRules: () => apiFetch<LogRulesResponse>('/log-rules'),
  createLogRule: (body: { yaml: string; name?: string }) =>
    apiFetch<LogRule>('/log-rules', { method: 'POST', body: JSON.stringify(body) }),
  updateLogRule: (id: string, body: { enabled?: boolean; severityOverride?: 'info' | 'warning' | 'critical' | null; yaml?: string }) =>
    apiFetch<LogRule>(`/log-rules/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteLogRule: (id: string) =>
    apiFetch<{ deleted: boolean }>(`/log-rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  importLogRules: (yaml: string) =>
    apiFetch<{ imported: number; total: number; results: LogRuleImportResult[] }>('/log-rules/import', { method: 'POST', body: JSON.stringify({ yaml }) }),

  // Sigma rule feeds (Phase 2) — URL sources of log rules.
  logRuleFeeds: () => apiFetch<LogRuleFeedsResponse>('/log-rule-feeds'),
  createLogRuleFeed: (body: { name: string; kind: 'yaml-url' | 'github-repo'; url: string; pathPrefix?: string | null; intervalMinutes?: number }) =>
    apiFetch<LogRuleFeed>('/log-rule-feeds', { method: 'POST', body: JSON.stringify(body) }),
  updateLogRuleFeed: (id: string, body: Partial<{ name: string; kind: 'yaml-url' | 'github-repo'; url: string; pathPrefix: string | null; intervalMinutes: number; enabled: boolean }>) =>
    apiFetch<LogRuleFeed>(`/log-rule-feeds/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteLogRuleFeed: (id: string) =>
    apiFetch<{ deleted: boolean; convertedRules: number }>(`/log-rule-feeds/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  syncLogRuleFeed: (id: string) =>
    apiFetch<FeedSyncResult & { feed: LogRuleFeed }>(`/log-rule-feeds/${encodeURIComponent(id)}/sync`, { method: 'POST', body: '{}' }),
  /** DNS query events from appliance resolvers (unbound qstats) + window aggregates. */
  dnsQueries: (params?: { sinceHours?: number; deviceId?: string; action?: 'pass' | 'block' | 'drop'; q?: string; limit?: number }) => {
    return apiFetch<DnsQueriesResponse>(`/dns-queries${buildQuery({
      sinceHours: params?.sinceHours || undefined,
      deviceId: params?.deviceId,
      action: params?.action,
      q: params?.q,
      limit: params?.limit || undefined,
    })}`);
  },
  // Plugin log entries (global Logs page + per-device section in DeviceDetail).
  // Paged mode: pass page/pageSize/all → returns a LogPagedResponse envelope instead of a plain array.
  logs: (params?: {
    deviceId?: string;
    pluginId?: string;
    level?: 'debug' | 'info' | 'warn' | 'error';
    search?: string;
    from?: string;
    to?: string;
    limit?: number;
    page?: number;
    pageSize?: number;
    all?: boolean;
    sort?: 'emittedAt';
    dir?: 'asc' | 'desc';
  }) => {
    return apiFetch<LogEntry[] | LogPagedResponse>(`/logs${buildQuery({
      deviceId: params?.deviceId,
      pluginId: params?.pluginId,
      level: params?.level,
      search: params?.search,
      from: params?.from,
      to: params?.to,
      limit: params?.limit || undefined,
      page: params?.page,
      pageSize: params?.pageSize,
      all: params?.all ? 'true' : undefined,
      sort: params?.sort,
      dir: params?.dir,
    })}`);
  },
  /** Unified Logs view — plugin operational logs + device log lines (syslog, tailed files) in ONE time-ordered table. Paged mode only. */
  unifiedLogs: (params?: {
    source?: 'plugin' | 'device';
    level?: string;
    pluginId?: string;
    deviceId?: string;
    search?: string;
    from?: string;
    to?: string;
    page?: number;
    pageSize?: number;
    all?: boolean;
    sort?: 'emittedAt';
    dir?: 'asc' | 'desc';
  }) => {
    return apiFetch<UnifiedLogsResponse>(`/logs/unified${buildQuery({
      source: params?.source,
      level: params?.level,
      pluginId: params?.pluginId,
      deviceId: params?.deviceId,
      search: params?.search,
      from: params?.from,
      to: params?.to,
      page: params?.page,
      pageSize: params?.pageSize,
      all: params?.all ? 'true' : undefined,
      sort: params?.sort,
      dir: params?.dir,
    })}`);
  },
  /** Per-source syslog volume — which IP/device sent how many log messages in [from, to). Default window: last 24h (server-side cap: 31d). */
  syslogSources: (params?: { from?: string; to?: string }) => {
    return apiFetch<SyslogSourcesResponse>(`/logs/syslog-sources${buildQuery({from: params?.from, to: params?.to})}`);
  },
  // Notification center (bell badge + panel + full page with filters).
  // Paged mode: pass page/pageSize → returns a NotificationPagedResponse envelope instead of a plain array.
  notifications: (params?: {
    status?: string;
    severity?: string;
    source?: string;
    deviceId?: string;
    pluginId?: string;
    search?: string;
    /** true = ignore personal visibility prefs (full history view). */
    all?: boolean;
    limit?: number;
    page?: number;
    pageSize?: number;
    sort?: 'lastSeenAt' | 'createdAt';
    dir?: 'asc' | 'desc';
  }) => {
    return apiFetch<Notification[] | NotificationPagedResponse>(`/notifications${buildQuery({
      status: params?.status,
      severity: params?.severity,
      source: params?.source,
      deviceId: params?.deviceId,
      pluginId: params?.pluginId,
      search: params?.search,
      all: params?.all ? 'true' : undefined,
      limit: params?.limit || undefined,
      page: params?.page,
      pageSize: params?.pageSize,
      sort: params?.sort,
      dir: params?.dir,
    })}`);
  },
  notificationCount: () => apiFetch<{ count: number }>('/notifications/count'),
  acknowledgeNotifications: (ids?: string[], all?: boolean) =>
    apiFetch<{ acknowledged: number }>(
      '/notifications/ack',
      { method: 'POST', body: JSON.stringify(all ? { all: true } : { ids }) }
    ),
  /** Close rows locally; with `propagate`, mirrored appliance alerts (e.g. TrueNAS) are also dismissed on the box. */
  closeNotifications: (ids: string[], propagate = false) =>
    apiFetch<{ closed: number }>('/notifications/close', { method: 'POST', body: JSON.stringify({ ids, propagate }) }),
  resolveNotification: (id: string) => apiFetch<{ ok: boolean }>(`/notifications/${id}`, { method: 'DELETE' }),
  /** Bulk "condition fixed" — same transition as resolveNotification, for many rows at once. */
  resolveNotifications: (ids: string[]) =>
    apiFetch<{ resolved: number }>('/notifications/resolve', { method: 'POST', body: JSON.stringify({ ids }) }),
  notificationPrefs: () => apiFetch<NotificationPrefs>('/notifications/prefs'),
  setNotificationPrefs: (visibility: Record<string, NotificationSeverity[]>) =>
    apiFetch<NotificationPrefs>('/notifications/prefs', { method: 'PUT', body: JSON.stringify({ visibility }) }),

  // Notification senders — channels + rules + delivery audit trail.
  notificationChannels: () => apiFetch<NotificationChannel[]>('/notification-channels'),
  createNotificationChannel: (input: NotificationChannelInput) =>
    apiFetch<NotificationChannel>('/notification-channels', { method: 'POST', body: JSON.stringify(input) }),
  updateNotificationChannel: (id: string, input: Partial<NotificationChannelInput>) =>
    apiFetch<NotificationChannel>(`/notification-channels/${id}`, { method: 'PUT', body: JSON.stringify(input) }),
  deleteNotificationChannel: (id: string) =>
    apiFetch<void>(`/notification-channels/${id}`, { method: 'DELETE' }),
  testNotificationChannel: (id: string) =>
    apiFetch<{ sent: boolean }>(`/notification-channels/${id}/test`, { method: 'POST' }),

  notificationRules: () => apiFetch<NotificationRule[]>('/notification-rules'),
  createNotificationRule: (input: NotificationRuleInput) =>
    apiFetch<NotificationRule>('/notification-rules', { method: 'POST', body: JSON.stringify(input) }),
  updateNotificationRule: (id: string, input: Partial<NotificationRuleInput>) =>
    apiFetch<NotificationRule>(`/notification-rules/${id}`, { method: 'PUT', body: JSON.stringify(input) }),
  deleteNotificationRule: (id: string) =>
    apiFetch<void>(`/notification-rules/${id}`, { method: 'DELETE' }),

  notificationDeliveries: (params?: { ruleId?: string; channelId?: string; limit?: number }) => {
    return apiFetch<NotificationDelivery[]>(`/notification-deliveries${buildQuery({
      ruleId: params?.ruleId,
      channelId: params?.channelId,
      limit: params?.limit || undefined,
    })}`);
  },
  // Per-user navigation preferences (order + hidden pages) — self-service.
  getNavPrefs: () => apiFetch<NavPreferences>('/auth/me/preferences'),
  setNavPrefs: (prefs: Partial<NavPreferences>) =>
    apiFetch<NavPreferences>('/auth/me/preferences', { method: 'PUT', body: JSON.stringify(prefs) }),
  // Aggregated nav-badge counts for the sidebar (permission-aware).
  navCounts: () => apiFetch<NavCounts>('/counts'),
  // Runtime self-metrics of a plugin process (CPU/memory/lag/poll stats).
  pluginSelfMetrics: (pluginId: string, limit = 120) =>
    apiFetch<{ pluginId: string; latest: PluginSelfMetricsSample | null; history: PluginSelfMetricsSample[] }>(
      `/plugins/${pluginId}/self-metrics?limit=${limit}`
    ),
  // Static text asset of a plugin (LICENSE.md, docs/*.md) via the API proxy.
  // `path` defaults to the plugin's advertised docPath on the server side.
  // Plain fetch (not apiFetch): the response is raw markdown/text, not JSON.
  pluginAsset: async (pluginId: string, path?: string | null) => {
    const p = path ? `?path=${encodeURIComponent(path)}` : '';
    const token = getToken();
    const res = await fetch(`${BASE}/plugins/${encodeURIComponent(pluginId)}/asset${p}`, {
      headers: token ? { Authorization: 'Bearer ' + token } : {},
    });
    if (!res.ok) throw new Error(`Failed to load plugin asset (HTTP ${res.status})`);
    return res.text();
  },
  // Users + permission catalog.
  users: () => apiFetch<User[]>('/users'),
  createUser: (body: { username: string; password: string; roles?: string[]; permissions?: string[]; deviceScope?: DeviceScope }) =>
    apiFetch<{ user: User; enrollment: TotpEnrollment }>('/users', { method: 'POST', body: JSON.stringify(body) }),
  updateUser: (id: string, body: { roles?: string[]; permissions?: string[]; deviceScope?: DeviceScope }) =>
    apiFetch<User>(`/users/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteUser: (id: string) => apiFetch<void>(`/users/${id}`, { method: 'DELETE' }),
  /** Enable/disable a user account (requires users:write). */
  setUserStatus: (id: string, disabled: boolean) =>
    apiFetch<User>(`/users/${id}/status`, { method: 'PATCH', body: JSON.stringify({ disabled }) }),
  // Credential management (self needs users:self-credentials, others need users:manage-credentials).
  resetUserPassword: (id: string, body: { newPassword: string; currentPassword?: string }) =>
    apiFetch<User>(`/users/${id}/password`, { method: 'POST', body: JSON.stringify(body) }),
  enrollTotp: (id: string) =>
    apiFetch<{ user: User; enrollment: TotpEnrollment }>(`/users/${id}/totp/enroll`, { method: 'POST' }),
  /** Self-only: verify a TOTP code against the caller's own enrolled secret. */
  confirmTotp: (id: string, code: string) =>
    apiFetch<{ valid: boolean }>(`/users/${id}/totp/confirm`, { method: 'POST', body: JSON.stringify({ code }) }),
  disableTotp: (id: string) => apiFetch<void>(`/users/${id}/totp`, { method: 'DELETE' }),
  // Passkeys (multiple per user — one row per device).
  passkeys: (userId: string) => apiFetch<PasskeyCredential[]>(`/users/${userId}/passkeys`),
  /** Step 1 of enrollment: fetch registration options for navigator.credentials.create(). */
  startPasskeyEnrollment: (userId: string, body?: { label?: string }) =>
    apiFetch<WebauthnRegistrationOptions>(`/users/${userId}/passkeys`, {
      method: 'POST',
      body: JSON.stringify(body ?? {}),
    }),
  /** Step 2 of enrollment: verify the attestation and store the credential. */
  completePasskeyEnrollment: (userId: string, body: { nonce: string; response: unknown; label?: string }) =>
    apiFetch<{ credential: PasskeyCredential }>(`/users/${userId}/passkeys/verify`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  deletePasskey: (userId: string, credentialId: string) =>
    apiFetch<void>(`/users/${userId}/passkeys/${encodeURIComponent(credentialId)}`, { method: 'DELETE' }),
  // Credential policies (global default + per-user overrides; user wins).
  globalCredentialPolicy: () => apiFetch<{ policy: CredentialPolicy }>('/auth/policies/global'),
  setGlobalCredentialPolicy: (body: Partial<CredentialPolicy>) =>
    apiFetch<{ policy: CredentialPolicy }>('/auth/policies/global', { method: 'PUT', body: JSON.stringify(body) }),
  userCredentialPolicy: (userId: string) => apiFetch<PolicyWithSource>(`/users/${userId}/policy`),
  setUserCredentialPolicy: (userId: string, body: Partial<CredentialPolicy>) =>
    apiFetch<PolicyWithSource>(`/users/${userId}/policy`, { method: 'PUT', body: JSON.stringify(body) }),
  clearUserCredentialPolicy: (userId: string) =>
    apiFetch<PolicyWithSource>(`/users/${userId}/policy`, { method: 'DELETE' }),
  permissionCatalog: () => apiFetch<PermissionCatalog>('/permissions'),
  // API tokens (self-service; ?all=true needs users:read).
  tokens: (all = false) =>
    apiFetch<ApiToken[]>(`/tokens${all ? '?all=true' : ''}`),
  // userId = mint on behalf of another user (requires users:write) — used to
  // provision API tokens for service-only accounts that can't sign in.
  createToken: (body: { label?: string; permissions?: string[]; expiresAt?: string | null; userId?: string }) =>
    apiFetch<ApiTokenCreated>('/tokens', { method: 'POST', body: JSON.stringify(body) }),
  deleteToken: (id: string) => apiFetch<void>(`/tokens/${id}`, { method: 'DELETE' }),
  // Roles.
  roles: () => apiFetch<Role[]>('/roles'),
  createRole: (body: { name: string; description?: string; permissions: string[]; deviceScope?: DeviceScope }) =>
    apiFetch<Role>('/roles', { method: 'POST', body: JSON.stringify(body) }),
  updateRole: (name: string, body: { description?: string | null; permissions?: string[]; deviceScope?: DeviceScope }) =>
    apiFetch<Role>(`/roles/${encodeURIComponent(name)}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteRole: (name: string) => apiFetch<void>(`/roles/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  /** Primary secret type + any additional named credential slots the plugin declares. */
  requiredSecretType: (pluginId: string) =>
    apiFetch<{
      requiredSecretType: string | null;
      /** All acceptable PRIMARY secret types (empty = any / undeclared). */
      requiredSecretTypes?: string[];
      credentialSlots?: CredentialSlotDescriptor[] | null;
    }>(`/plugins/${pluginId}/required-secret-type`),
  pluginMetrics: (pluginId: string) =>
    apiFetch<PluginMetrics>(`/plugins/${pluginId}/metrics`),
  // Plugin options & settings (descriptor-driven, API-validated).
  pluginOptions: (pluginId: string) =>
    apiFetch<PluginOptionsResponse>(`/plugins/${pluginId}/options`),
  savePluginSettings: (pluginId: string, settings: Record<string, unknown>) =>
    apiFetch<PluginOptionsResponse>(`/plugins/${pluginId}/settings`, {
      method: 'PUT',
      body: JSON.stringify({ settings }),
    }),
  resetPluginSettings: (pluginId: string) =>
    apiFetch<PluginOptionsResponse>(`/plugins/${pluginId}/settings`, { method: 'DELETE' }),
  // Action catalog (drives plan creation).
  pluginActions: (pluginId: string) =>
    apiFetch<{ pluginId: string; actions: CatalogEntry[] }>(`/plugins/${pluginId}/actions`),
  // Execution plans.
  plans: () => apiFetch<Plan[]>('/plans'),
  /** Top-bar plans icon feed — executing + recently-finished (default 5 min window). */
  planActivity: (windowMs = 300_000) => apiFetch<Plan[]>(`/plans/activity?windowMs=${windowMs}`),
  createPlan: (body: {
    pluginId: string;
    intentActionId: string;
    inputs?: Record<string, unknown>;
    devices: { deviceId: string }[];
    /** Optional per-device input overrides for fan-out intents — the rollout
     * wizard's confirmed preflight values (merged over `inputs` per device). */
    deviceInputs?: Record<string, Record<string, unknown>>;
    /** Optional per-plan retry override; wins over the plugin's suggestion and the global defaults. */
    retryPolicy?: PlanRetryPolicy | null;
  }) => apiFetch<PlanDetail>('/plans', { method: 'POST', body: JSON.stringify(body) }).then((r) => { emitPlanMutated(); return r; }),
  /** Read-only best-guess resolution for a fleet intent — one result per device
   * (suggested values + confidence + notes from the plugin's live-state probe). */
  plansPreflight: (body: {
    pluginId: string;
    intentActionId: string;
    inputs?: Record<string, unknown>;
    deviceIds: string[];
  }, opts?: RequestInit) => apiFetch<{ results: PreflightResultDto[] }>('/plans/preflight', { method: 'POST', body: JSON.stringify(body), ...opts }),
  /** Server-side network-overlap check for a rollout (warnings + per-device
   * deployed/new status + free-range suggestions). Read-only, no 2FA. */
  plansNetworkCheck: (body: {
    inputs?: Record<string, unknown>;
    deviceIds?: string[];
    /** Ask the API to compute per-device next-free-address suggestions. */
    autoAssign?: boolean;
  }) =>
    apiFetch<NetworkCheckResultDto>('/plans/network-check', { method: 'POST', body: JSON.stringify(body) }),
  /** Create a SYSTEM plan for one local RADIUS/CA mutation — no device, no plugin.
   *  Requires a 2FA-completed session + configs:apply + the domain permission
   *  (radius:write / ca:manage). `inputs` = single step; `steps` = bulk (one step
   *  per item, same action id, max 500). Execution goes through executePlan. */
  createSystemPlan: (body: {
    intentActionId: string;
    inputs?: Record<string, unknown>;
    steps?: Array<{ input: Record<string, unknown> }>;
  }) => apiFetch<PlanDetail>('/plans/system', { method: 'POST', body: JSON.stringify(body) }).then((r) => { emitPlanMutated(); return r; }),
  getPlan: (id: string) => apiFetch<PlanDetail>(`/plans/${id}`),
  /** Update plan-level settings (currently: the per-plan retry policy). Draft/ready/scheduled only. */
  updatePlan: (id: string, body: { retryPolicy?: PlanRetryPolicy | null }) =>
    apiFetch<PlanDetail>(`/plans/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deletePlan: (id: string) => apiFetch<void>(`/plans/${id}`, { method: 'DELETE' }).then(() => { emitPlanMutated(); }),
  executePlan: (id: string) => apiFetch<PlanDetail>(`/plans/${id}/execute`, { method: 'POST' }).then((r) => { emitPlanMutated(); return r; }),
  /** Start execution of MANY plans in one round-trip (2FA-gated). Per-plan
   *  outcomes reported — non-executable plans are skipped, errors never fatal. */
  bulkExecutePlans: (ids: string[]) =>
    apiFetch<{ started: string[]; skipped: Array<{ id: string; status: string }>; errors: Array<{ id: string; error: string }> }>('/plans/bulk-execute', { method: 'POST', body: JSON.stringify({ ids }) }).then((r) => { emitPlanMutated(); return r; }),
  /** Resolve a kind:'url' quick action into the device's management web-UI URL. */
  resolveQuickAction: (deviceId: string, actionId: string, pluginId?: string) =>
    apiFetch<{ deviceId: string; url: string }>(`/devices/${deviceId}/quick-action`, {
      method: 'POST',
      body: JSON.stringify({ actionId, ...(pluginId ? { pluginId } : {}) }),
    }),
  /** Duplicate this plan (same payload + provisioned secrets) and execute the copy. */
  retryPlan: (id: string) => apiFetch<PlanDetail>(`/plans/${id}/retry`, { method: 'POST' }).then((r) => { emitPlanMutated(); return r; }),
  /** (Re-)schedule a saved or finished plan for later execution. Relative (`inMinutes`) or absolute (`at`). */
  schedulePlan: (id: string, body: { at?: string; inMinutes?: number; policy?: 'run-asap' | 'skip' }) =>
    apiFetch<PlanDetail>(`/plans/${id}/schedule`, { method: 'POST', body: JSON.stringify(body) }).then((r) => { emitPlanMutated(); return r; }),
  /** Remove the schedule — the plan returns to its pre-schedule status. */
  unschedulePlan: (id: string) => apiFetch<PlanDetail>(`/plans/${id}/schedule`, { method: 'DELETE' }).then((r) => { emitPlanMutated(); return r; }),
  /** Remove the schedule from MANY plans in one round-trip; non-scheduled plans skipped, never fatal. */
  bulkUnschedulePlans: (ids: string[]) =>
    apiFetch<{ unscheduled: string[]; skipped: Array<{ id: string; status: string }>; errors: Array<{ id: string; error: string }> }>('/plans/bulk-unschedule', { method: 'POST', body: JSON.stringify({ ids }) }).then((r) => { emitPlanMutated(); return r; }),
  /** Delete MANY non-executing plans in one round-trip; executing/unknown plans reported, never fatal. */
  bulkDeletePlans: (ids: string[]) =>
    apiFetch<{ deleted: string[]; errors: Array<{ id: string; error: string }> }>('/plans/bulk-delete', { method: 'POST', body: JSON.stringify({ ids }) }).then((r) => { emitPlanMutated(); return r; }),
  cancelPlan: (id: string) => apiFetch<PlanDetail>(`/plans/${id}/cancel`, { method: 'POST' }).then((r) => { emitPlanMutated(); return r; }),
  addPlanStep: (planId: string, body: {
    deviceId: string;
    actionId: string;
    input?: Record<string, unknown>;
    secretRefs?: string[];
    bestEffort?: boolean;
  }) => apiFetch<PlanDetail>(`/plans/${planId}/steps`, { method: 'POST', body: JSON.stringify(body) }),
  updatePlanStep: (planId: string, stepId: string, body: {
    actionId?: string;
    input?: Record<string, unknown>;
    secretRefs?: string[];
    dependsOn?: number[];
    bestEffort?: boolean;
  }) => apiFetch<PlanDetail>(`/plans/${planId}/steps/${stepId}`, { method: 'PATCH', body: JSON.stringify(body) }),
  removePlanStep: (planId: string, stepId: string) =>
    apiFetch<PlanDetail>(`/plans/${planId}/steps/${stepId}`, { method: 'DELETE' }),
  reorderPlanSteps: (planId: string, from: number, to: number) =>
    apiFetch<PlanDetail>(`/plans/${planId}/steps/reorder`, { method: 'PATCH', body: JSON.stringify({ from, to }) }),
  /** Append MANY single-device steps in one round-trip (bulk actions). */
  addPlanStepsBulk: (planId: string, steps: Array<{ deviceId: string; actionId: string; input?: Record<string, unknown>; bestEffort?: boolean }>) =>
    apiFetch<PlanDetail>(`/plans/${planId}/steps/bulk`, { method: 'POST', body: JSON.stringify({ steps }) }),
  regeneratePlanSecret: (planId: string, ref: string) =>
    apiFetch<{ id: string; type?: string }>(`/plans/${planId}/secrets/${encodeURIComponent(ref)}/regenerate`, { method: 'POST' }),
  // Run ONE single-device READ action against a device's assignment and return its
  // result details (no plan row). Only riskLevel 'read' actions are allowed server-side.
  executePluginAction: (pluginId: string, body: { deviceId: string; actionId: string; input?: Record<string, unknown> }) =>
    apiFetch<{ details: Record<string, unknown> }>(`/plugins/${pluginId}/actions/execute`, { method: 'POST', body: JSON.stringify(body) }),
  // Force a fresh mTLS leaf for one plugin (rotation — the old leaf stays valid until expiry).
  renewPluginTls: (pluginId: string) =>
    apiFetch<{ renewed: boolean; ok: boolean }>(`/plugins/${pluginId}/tls/renew`, { method: 'POST' }),
  // Force a fresh mTLS leaf for one of UNM's own services ('api' | 'mcp').
  renewServiceTls: (subject: 'api' | 'mcp') =>
    apiFetch<{ renewed: boolean; ok: boolean }>('/ca/renew', { method: 'POST', body: JSON.stringify({ subject }) }),
  // --- Certificate Authority (unm-ca / step-ca) ------------------------------
  /** CA health + identity — version, root fingerprint/expiry, intermediate expiry. */
  caStatus: () => apiFetch<{ status: CaStatus }>('/ca/status'),
  // NOTE: there is deliberately NO direct enroll/revoke method for WiFi client
  // certs — those mutations are plan-gated (createSystemPlan with intentActionId
  // 'ca.client-cert.enroll' | 'ca.client-cert.revoke' | 'ca.client-cert.bulk-revoke',
  // then executePlan). The new serial lands in the executed step's result.
  /** List enrolled WiFi client certs (metadata only — no keys). */
  caWifiCerts: () => apiFetch<{ certificates: WifiClientCert[] }>('/ca/wifi-certs'),
  // --- Client-cert enrollment templates (pure metadata, NOT plan-gated) -----
  /** List reusable client-cert enrollment templates. */
  caClientCertTemplates: () => apiFetch<{ templates: ClientCertTemplate[] }>('/ca/client-cert-templates'),
  /** Create a template (requires ca:manage). */
  createClientCertTemplate: (body: ClientCertTemplateInput & { name: string }) =>
    apiFetch<ClientCertTemplate>('/ca/client-cert-templates', { method: 'POST', body: JSON.stringify(body) }),
  /** Update a template (partial; requires ca:manage). */
  updateClientCertTemplate: (id: string, body: ClientCertTemplateInput) =>
    apiFetch<ClientCertTemplate>(`/ca/client-cert-templates/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(body) }),
  /** Delete a template (requires ca:manage). */
  deleteClientCertTemplate: (id: string) =>
    apiFetch<void>(`/ca/client-cert-templates/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  /** Trigger an intermediate CA renewal now (same key, clamped to root expiry −7d). */
  caRenewIntermediate: () =>
    apiFetch<{ renewed: boolean; intermediateNotAfter?: string }>('/ca/renew-intermediate', { method: 'POST' }),
  /** GET /ca/identity — the CA chain's current identity (root + intermediate subject /
   *  fingerprint / validity) plus the configured CA name and the import provenance
   *  (source/importedAt/rootFingerprint/rootNotAfter/hasRootKey — top-level, null
   *  when the chain is turnkey-generated). Backs the "CA" tab. */
  caIdentity: () => apiFetch<CaIdentityResponse>('/ca/identity'),
  /** POST /ca/rebootstrap — DESTRUCTIVE: regenerate the entire CA (root + intermediate)
   *  under a new name, re-issue every enrolled client cert from its stored key, and ask
   *  FreeRADIUS for a full restart. Gated by require2FA (401 → ReauthDialog).
   *  409 when the CA is externally managed (imported chain) — remove import mode first.
   *  `fields` = optional CA subject-DN attributes (empty strings omit an attribute;
   *  omitted keys inherit the server-side settings). */
  caRebootstrap: (caName: string, fields?: CaDnFields) =>
    apiFetch<CaRebootstrapResult>('/ca/rebootstrap', {
      method: 'POST',
      body: JSON.stringify({ caName, ...(fields ?? {}) }),
    }),
  /** POST /ca/import — import an external CA chain (root + optional intermediate,
   *  optional root key) from a caChain secret, REPLACING the current chain. Enrolled
   *  client certs are re-issued from their stored keys; the RADIUS server identity is
   *  re-issued too. Gated by require2FA (401 → ReauthDialog). The route polls the
   *  entrypoint for up to 150 s, so this client timeout (170 s) must outlast it — a
   *  shorter one would turn slow successes into spurious aborts. If the client DOES
   *  time out the request may still be queued: resolve via caImportStatus().
   *  400 = permanent validation rejection (existing CA untouched — never retry);
   *  502/504 with requestPending = transient (stays queued for the CA-side retry). */
  caImport: (secretId: string) =>
    apiFetch<CaImportResult>('/ca/import', {
      method: 'POST',
      body: JSON.stringify({ secretId }),
      signal: AbortSignal.timeout(170_000),
    }),
  /** GET /ca/import-status — the import channel's state + the durable import-mode
   *  marker (non-null only while the CA is externally managed). */
  caImportStatus: () => apiFetch<CaImportStatus>('/ca/import-status'),
  /** POST /ca/import/remove — leave import mode (the imported chain STAYS active and
   *  serving; re-bootstrap becomes available again). The route requires an explicit
   *  `{ confirm: true }`. Gated by require2FA (401 → ReauthDialog). */
  caImportRemove: () =>
    apiFetch<CaImportRemoveResult>('/ca/import/remove', {
      method: 'POST',
      body: JSON.stringify({ confirm: true }),
    }),
  /** GET /ca/radius-server-cert — status of the RADIUS server TLS identity the
   *  API rendered onto the shared volume (selfSigned/present:false = the radius
   *  container is still on its self-signed fallback clients will not trust). */
  caRadiusServerCertStatus: () => apiFetch<RadiusServerCertStatus>('/ca/radius-server-cert'),
  /** POST /ca/radius-server-cert — issue/re-issue the RADIUS server certificate
   *  from UNM's CA, replacing the container's self-signed server.crt, and write
   *  the restart marker so FreeRADIUS adopts it (full restart). ADDITIVE and
   *  fail-safe: on any CA error nothing is written and radius keeps its current
   *  certificate — a broken CA can never take RADIUS auth down. Optional body
   *  customizes the identity: cn (subject CN, default unm-radius) and sans
   *  (extra dNSNames beyond CN + localhost). */
  caRadiusServerCertIssue: (body?: { cn?: string; sans?: string[] }) =>
    apiFetch<RadiusServerCertSummary & { ok: boolean }>('/ca/radius-server-cert', {
      method: 'POST',
      ...(body ? { body: JSON.stringify(body) } : {}),
    }),
  // --- RADIUS NAS clients (unm-radius sidecar) -------------------------------
  // NOTE: there are deliberately NO direct mutation methods for NAS clients or
  // user profiles — every change is plan-gated (createSystemPlan with an
  // intentActionId like 'radius.nas-client.create' / 'radius.profile.bulk-delete',
  // then executePlan). The executor runs the shared functions in api/src/radius/
  // mutations.ts locally; results land in each step's result.
  /** List NAS clients allowed to send RADIUS requests (+ resolved secret metadata). */
  radiusNasClients: () => apiFetch<RadiusNasClient[]>('/radius/nas-clients'),
  // --- RADIUS per-user reply profiles (VLAN / static IP / session limits) ----
  /** List per-user RADIUS reply profiles (+ resolved cert name). */
  radiusUserProfiles: () => apiFetch<RadiusUserProfile[]>('/radius/user-profiles'),
  // --- RADIUS self-monitoring + auth log ------------------------------------
  /** Latest probe outcome of the sidecar (+ 24h accept/reject counters). */
  radiusStatus: () => apiFetch<RadiusStatus>('/radius/status'),
  /** Recent auth attempts (accept AND reject) — the failed-login audit trail.
   * Paged mode: pass page/pageSize → returns a RadiusAuthLogPagedResponse envelope instead of a plain array. */
  radiusAuthLog: (params?: { result?: 'reject' | 'accept'; search?: string; limit?: number; page?: number; pageSize?: number }) => {
    return apiFetch<RadiusAuthLogRow[] | RadiusAuthLogPagedResponse>(`/radius/auth-log${buildQuery({
      result: params?.result,
      search: params?.search,
      limit: params?.limit || undefined,
      page: params?.page,
      pageSize: params?.pageSize,
    })}`);
  },
  // --- RADIUS failover slaves (monitored from the primary) -------------------
  /** Every push replication target carrying `radius`, with its monitor snapshot. */
  radiusSlaves: () => apiFetch<{ slaves: RadiusSlaveStatus[] }>('/radius/slaves'),
  /** Auth attempts MIRRORED from one slave (best-effort copy of its radpostauth). */
  radiusSlaveEvents: (targetId: string, params?: { result?: 'reject' | 'accept'; limit?: number }) => {
    return apiFetch<{ targetId: string; events: RadiusAuthLogRow[] }>(`/radius/slaves/${encodeURIComponent(targetId)}/events${buildQuery({
      result: params?.result,
      limit: params?.limit || undefined,
    })}`);
  },
  /** Download a WiFi client cert bundle + private key as one PEM file. */
  caWifiDownload: async (serial: string): Promise<Blob> => {
    const token = getToken();
    const res = await fetch(`${BASE}/ca/wifi-certs/${encodeURIComponent(serial)}/download`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      let message = `API error ${res.status}`;
      try { const b = await res.json(); if (b?.error) message = b.error; } catch { /* keep generic */ }
      throw new ApiError(message, res.status);
    }
    return res.blob();
  },
  /** SSID discovery for the .mobileconfig generator (metadata only — never
   * secrets). deviceId is an access gate (the API 400s without it); the param
   * is optional here so callers can omit it and surface the typed error. */
  wlanMobileconfigOptions: (deviceId?: string) =>
    apiFetch<WlanMobileconfigOptions>(`/wlan/mobileconfig-options${deviceId ? `?deviceId=${encodeURIComponent(deviceId)}` : ''}`),

  /** Generate an Apple .mobileconfig enrollment profile for one WiFi client
   * cert. Body carries ONLY the selected broadcast SSID rawNames (from
   * GET /wlan/mobileconfig-options) — secrets resolve server-side from the
   * wlanSsidCredentials bindings and are never accepted here. Typed assembler
   * errors → 400/404/409 with { error, kind }; never a half-profile. */
  caWifiMobileconfig: async (serial: string, ssids: string[]): Promise<Blob> => {
    const token = getToken();
    const res = await fetch(`${BASE}/ca/wifi-certs/${encodeURIComponent(serial)}/mobileconfig`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ ssids }),
    });
    if (!res.ok) {
      let message = `API error ${res.status}`;
      try { const b = await res.json(); if (b?.error) message = b.error; } catch { /* keep generic */ }
      throw new ApiError(message, res.status);
    }
    return res.blob();
  },
  /** Download a WiFi client cert as PKCS#12 (.p12) — for Windows/Android/iOS/macOS import. */
  caWifiDownloadP12: async (serial: string): Promise<WifiP12Bundle> => {
    const token = getToken();
    const res = await fetch(`${BASE}/ca/wifi-certs/${encodeURIComponent(serial)}/download?format=p12`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      let message = `API error ${res.status}`;
      try { const b = await res.json(); if (b?.error) message = b.error; } catch { /* keep generic */ }
      throw new ApiError(message, res.status);
    }
    return (await res.json()) as WifiP12Bundle;
  },
  /** Download the CA root certificate for client trust stores / RADIUS servers.
   * format: 'pem' (default), 'cer' (DER — Windows import dialog) or 'p7b' (PKCS#7). */
  caRootBundle: async (format: 'pem' | 'cer' | 'p7b' = 'pem'): Promise<Blob> => {
    const token = getToken();
    const res = await fetch(`${BASE}/ca/root-bundle?format=${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      let message = `API error ${res.status}`;
      try { const b = await res.json(); if (b?.error) message = b.error; } catch { /* keep generic */ }
      throw new ApiError(message, res.status);
    }
    return res.blob();
  },
  /** Reveal the stored P12 import password (ca:passwords:read + fresh 2FA, audited). */
  caWifiPassword: async (serial: string) =>
    apiFetch<{ serial: string; cn: string; password: string }>(`/ca/wifi-certs/${encodeURIComponent(serial)}/password`),
  /** EAP-TLS enrollment invites — single-use portal links for pre-enrolled certs. */
  caWifiCertInvites: () => apiFetch<{ invites: WifiCertInviteView[] }>('/ca/wifi-cert-invites'),
  caCreateWifiCertInvite: (body: {
    serial: string;
    name?: string;
    contactEmail?: string;
    contactPhone?: string;
    otpEnabled?: boolean;
    otpTarget?: string;
    channelId?: string;
    ttlHours?: number;
  }) => apiFetch<WifiCertInviteCreateResult>('/ca/wifi-cert-invites', { method: 'POST', body: JSON.stringify(body) }),
  /** Re-show a pending invite's URL (ca:manage + fresh 2FA). */
  caWifiCertInviteLink: (id: string) =>
    apiFetch<WifiCertInviteCreateResult>(`/ca/wifi-cert-invites/${encodeURIComponent(id)}/link`),
  caResendWifiCertInvite: (id: string) =>
    apiFetch<{ ok: boolean }>(`/ca/wifi-cert-invites/${encodeURIComponent(id)}/resend`, { method: 'POST', body: '{}' }),
  caRevokeWifiCertInvite: (id: string, reason?: string) =>
    apiFetch<{ ok: boolean }>(`/ca/wifi-cert-invites/${encodeURIComponent(id)}/revoke`, { method: 'POST', body: JSON.stringify({ reason: reason ?? null }) }),
  /** CA security audit trail (password reveals, invite lifecycle, portal redemptions). */
  caAudit: (params?: { limit?: number; offset?: number }) => {
    return apiFetch<{ entries: CaAuditEntry[] }>(`/ca/audit${buildQuery({
      limit: params?.limit,
      offset: params?.offset,
    })}`);
  },
  // In-session 2FA re-validation (mint a fresh token without a full re-login).
  revalidateChallenge: () => apiFetch<RevalidateChallenge>('/auth/revalidate/challenge', { method: 'POST' }),
  verifyRevalidateTotp: (body: { challengeToken: string; totpCode: string }) =>
    apiFetch<VerifyResponse>('/auth/revalidate/totp', { method: 'POST', body: JSON.stringify(body) }),
  revalidateWebauthnOptions: (challengeToken: string, userId: string) =>
    apiFetch<WebauthnAssertionOptions>(`/auth/revalidate/webauthn/options?challengeToken=${encodeURIComponent(challengeToken)}&userId=${encodeURIComponent(userId)}`),
  verifyRevalidateWebauthn: (body: { challengeToken: string; response: unknown; nonce: string }) =>
    apiFetch<VerifyResponse>('/auth/revalidate/webauthn/verify', { method: 'POST', body: JSON.stringify(body) }),
  // System/HA observability + runtime tuning (Workers page).
  systemStatus: () => apiFetch<SystemStatus>('/system/status'),
  /** Fire ONE manual beat of a running worker (troubleshooting). Answers 202 immediately — the beat runs async. */
  runWorker: (name: string) =>
    apiFetch<{ status: 'started'; worker: string }>(`/system/workers/${encodeURIComponent(name)}/trigger`, { method: 'POST', body: '{}' }),
  systemSettings: () => apiFetch<SystemSettingsResponse>('/system/settings'),
  saveSystemSettings: (body: SystemSettings) =>
    apiFetch<SystemSettingsResponse>('/system/settings', { method: 'PUT', body: JSON.stringify(body) }),
  // Central system settings (the Settings page).
  listSettings: () => apiFetch<SettingsListResponse>('/settings'),
  updateSetting: (key: string, value: number | string | boolean) =>
    apiFetch<{ setting: SettingView }>(`/settings/${encodeURIComponent(key)}`, { method: 'PUT', body: JSON.stringify({ value }) }),
  // Built-in settings profiles + JSON export/import.
  listProfiles: () => apiFetch<{ profiles: ProfileSummary[] }>('/settings/profiles'),
  applyProfile: (name: string) =>
    apiFetch<ProfileApplyResult>('/settings/profiles/apply', { method: 'POST', body: JSON.stringify({ name }) }),
  exportSettingsJSON: (mode: 'all' | 'non-default' = 'non-default') =>
    apiFetch<ExportSettingsDocument>(`/settings/export?mode=${encodeURIComponent(mode)}`),
  importSettings: (document: unknown) =>
    apiFetch<ImportSettingsResult>('/settings/import', { method: 'POST', body: JSON.stringify(document) }),
  resetSetting: (key: string) =>
    apiFetch<{ setting: SettingView }>(`/settings/${encodeURIComponent(key)}`, { method: 'DELETE' }),
  /** Registered plugin instances advertising a capability — feeds the provider comboboxes. */
  listPluginProviders: (capability: 'fileRepo' | 'webFetch') =>
    apiFetch<{ capability: string; providers: PluginProviderOption[] }>(`/settings/plugin-providers?capability=${capability}`),
  // Actions & Schedules (automation rules).
  automations: () => apiFetch<{ automations: Automation[] }>('/automations'),
  /** Template catalog — built-ins + plugin-advertised rule drafts. */
  automationTemplates: () => apiFetch<{ templates: AutomationTemplate[] }>('/automations/templates'),
  createAutomation: (body: AutomationDraft) =>
    apiFetch<Automation>('/automations', { method: 'POST', body: JSON.stringify(body) }),
  updateAutomation: (id: string, body: Partial<AutomationDraft>) =>
    apiFetch<Automation>(`/automations/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteAutomation: (id: string) =>
    apiFetch<{ deleted: boolean }>(`/automations/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  /** Manually trigger the rule now. mode "apply" runs for real against currently-available update rows; default is a wiring check. */
  testAutomation: (id: string, opts?: { mode?: 'test' | 'apply' }) =>
    apiFetch<{ run: AutomationRun; runs?: AutomationRun[] }>(`/automations/${encodeURIComponent(id)}/test`, { method: 'POST', body: JSON.stringify(opts?.mode ? { mode: opts.mode } : {}) }),
  /** Simulate the rule without executing anything — predicts what a manual apply would do (zero side effects). */
  dryRunAutomation: (id: string) =>
    apiFetch<{ firings: SimulatedFiring[] }>(`/automations/${encodeURIComponent(id)}/dry-run`, { method: 'POST', body: JSON.stringify({}) }),
  automationRuns: (id: string, limit = 50) =>
    apiFetch<{ runs: AutomationRun[] }>(`/automations/${encodeURIComponent(id)}/runs?limit=${limit}`),
  /** Upcoming occurrences of a schedule spec (builder "next runs" hint). */
  previewSchedule: (kind: 'cron' | 'interval' | 'dailyAt', expr: string, count = 5) => {
    // The OpenAPI validator rejects unencoded reserved chars — `*` must be %2A.
    const fullEncode = (s: string) => encodeURIComponent(s).replace(/\*/g, '%2A');
    return apiFetch<{ runs: string[] }>(`/automations/preview-schedule?kind=${kind}&expr=${fullEncode(expr)}&count=${count}`);
  },
  /** Dry-run a log trigger's pattern against recent logs (no firing, no state). */
  testAutomationPattern: (body: { source: 'plugin' | 'firewall' | 'security' | 'app'; pluginId?: string; levels?: LogLevel[]; pattern: string }) =>
    apiFetch<{ count: number; matches: Array<{ deviceId: string | null; message: string; axisValue: string | number }> }>(
      '/automations/test-pattern', { method: 'POST', body: JSON.stringify(body) }),
};
