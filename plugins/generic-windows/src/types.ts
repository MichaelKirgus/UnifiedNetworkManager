/**
 * generic-windows plugin types — settings + collector JSON contracts.
 *
 * The PowerShell collectors in collect.ts emit JSON; the types here pin the
 * shapes so the TS side stays honest. All collector values arrive as JSON
 * (numbers may come back as strings in edge cases — parsers coerce).
 */

// ---------------------------------------------------------------------------
// Plugin settings (declared in PLUGIN_OPTIONS, injected via x-unm-settings)
// ---------------------------------------------------------------------------

export interface WindowsSettings {
  /** Ship structured log entries (poll failures) to the UNM API. */
  logToApi?: boolean;
  /** WinRM port (5985 = HTTP/NTLM; 5986 = HTTPS, not yet configured on targets). */
  winrmPort?: number;
  /** Allow http:// (NTLM over cleartext). WinRM targets are LAN-scoped; the
   *  design doc gates HTTPS/5986 as a deployment hardening step. */
  allowHttp?: boolean;
  /** WUA search cadence — the search takes ~80 s on the reference VM, so it
   *  runs on a slow background timer, never on the fast poll. */
  updateSearchIntervalHours?: number;
  /** Gate the WUA update search entirely (rows omitted when off). */
  collectUpdates?: boolean;
  /** Gate the slow inventory collector (interfaces/arp/routes/services/disks). */
  collectInventory?: boolean;
  /** Gate the software BOM collector (registry Uninstall keys → installedPackages). */
  collectSoftware?: boolean;
  /** Software BOM refresh cadence in hours (default 24 — software changes slowly). */
  softwareIntervalHours?: number;
}

// ---------------------------------------------------------------------------
// Fast collector (every poll — one WinRM round-trip, must stay < 9 s warm)
// ---------------------------------------------------------------------------

export interface NetCounters {
  [ifaceName: string]: { rx: number; tx: number };
}

export interface MonitorSnapshot {
  cpuPercent: number | null;
  memTotalKB: number | null;
  memFreeKB: number | null;
  /** Page-file totals in MB (Win32_PageFileUsage); null = no page file. */
  swapTotalMB: number | null;
  swapUsedMB: number | null;
  uptimeSec: number;
  hostname: string;
  osCaption: string;
  osVersion: string;
  buildNumber: string;
  privilege: 'admin' | 'user';
  /** Per-adapter byte counters (Get-NetAdapterStatistics), loopback excluded. */
  counters: NetCounters;
}

// ---------------------------------------------------------------------------
// Slow inventory collector (INVENTORY_INTERVAL_MS cadence)
// ---------------------------------------------------------------------------

export interface NetworkRow {
  name: string;
  ip: string;
  prefix: number | null;
  version: 'ipv4' | 'ipv6';
  mac: string | null;
  status: string;
}

export interface NeighborRow {
  mac: string;
  ip: string;
  intf: string;
}

export interface RouteRow {
  destination: string;
  gateway: string;
  protocol: string;
  status: string;
}

export interface ServiceRow {
  name: string;
  type: string;
  status: string;
  description: string;
}

export interface FilesystemRow {
  name: string;
  type: string;
  sizeBytes: number | null;
  usedBytes: number | null;
  availBytes: number | null;
  mountpoint: string;
}

export interface DiskRow {
  model: string;
  serial: string | null;
  sizeBytes: number | null;
  interfaceType: string | null;
  partitions: number | null;
}

export interface PendingRebootInfo {
  /** Component Based Servicing has a pending reboot. */
  csvm: boolean;
  /** Windows Update Auto Update reports RebootRequired. */
  wua: boolean;
  /** Session Manager has PendingFileRenameOperations queued. */
  fileRename: boolean;
  /** True when ANY of the three is set. */
  any: boolean;
}

export interface InventorySnapshot {
  networks: NetworkRow[];
  arp: NeighborRow[];
  ndp: NeighborRow[];
  routes: RouteRow[];
  services: ServiceRow[];
  filesystems: FilesystemRow[];
  disks: DiskRow[];
  pendingReboot: PendingRebootInfo;
  /** OS info for system.* inventory metrics. */
  osCaption: string;
  osVersion: string;
  buildNumber: string;
  hostname: string;
  uptimeSec: number;
}

// ---------------------------------------------------------------------------
// Windows Update (WUA COM)
// ---------------------------------------------------------------------------

/** One update as reported by the WUA search (extended from spike probe T4). */
export interface WuaUpdate {
  title: string;
  /** Comma-joined KBArticleIDs ('' when the catalog entry carries none). */
  kb: string;
  /** IUpdate.Identity — the stable handle for the install action. */
  id: string;
  mb: number | null;
  reboot: boolean;
  url: string | null;
}

/** Parsed WUA search envelope. */
export interface WuaSearchResult {
  /** IResultCollection.ResultCode of the SEARCH (2 = succeeded). */
  resultCode: number;
  updates: WuaUpdate[];
}

// ---------------------------------------------------------------------------
// Software BOM (slow window — registry Uninstall keys + OS identity)
// ---------------------------------------------------------------------------

/** One installed application as reported by a registry Uninstall key. */
export interface SoftwareAppEntry {
  /** DisplayName verbatim (localized prose — honest BOM, no normalization). */
  name: string;
  /** DisplayVersion; null when the key carries none. */
  version: string | null;
  publisher: string | null;
  /** REG_SZ 'YYYYMMDD' verbatim; null when absent. */
  installDate: string | null;
}

/** OS identity for the BOM's OS row (feeds future NVD/CPE matching). */
export interface SoftwareOsInfo {
  caption: string | null;
  /** Win32_OperatingSystem.Version — '10.0.26300' (no UBR). */
  version: string | null;
  build: string | null;
  arch: string | null;
  /** Registry DisplayVersion — the marketing release ('24H2'). */
  displayVersion: string | null;
  currentBuild: string | null;
  /** Registry UBR — the revision beyond the build number. */
  ubr: string | null;
}

/** Parsed software inventory (one collector round-trip). */
export interface SoftwareInventory {
  /** Deduped by name, capped at 4000. */
  apps: SoftwareAppEntry[];
  os: SoftwareOsInfo;
}