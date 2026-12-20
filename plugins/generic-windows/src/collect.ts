/**
 * PowerShell collector scripts + their parsers.
 *
 * Design rules (docs/superpowers/specs/2026-12-18-generic-windows-plugin-design.md):
 *  - ONE batched script per collection tier → ONE WinRM round-trip per poll
 *    (shell-create ~160 ms + command ~35 ms + receive ~190 ms per round-trip).
 *  - LOCALE-SAFE: only WMI/CIM classes and built-in cmdlets with stable
 *    English names (Win32_*, Get-Net*), never Get-Counter with localized
 *    counter paths — the reference VM runs a German locale (spike T4 proved
 *    localized prose on stderr; stdout JSON stays clean).
 *  - Every script ends with `| ConvertTo-Json` (or -InputObject for arrays)
 *    so the parser only ever sees JSON on stdout.
 *  - Parsers are pure (string in → typed object out) and unit-tested.
 */

import type {
  DiskRow,
  FilesystemRow,
  InventorySnapshot,
  MonitorSnapshot,
  NeighborRow,
  NetworkRow,
  PendingRebootInfo,
  RouteRow,
  ServiceRow,
  SoftwareAppEntry,
  SoftwareInventory,
  SoftwareOsInfo,
  WuaSearchResult,
  WuaUpdate,
} from './types';

// ---------------------------------------------------------------------------
// Fast collector — every poll (target: < 9 s warm; cold PS start is 2.5–14 s)
// ---------------------------------------------------------------------------

/**
 * One script: CPU (Win32_Processor.LoadPercentage — locale-safe, unlike
 * Get-Counter), memory (Win32_OperatingSystem), swap (Win32_PageFileUsage),
 * uptime, identity, privilege, per-adapter byte counters.
 */
export const MONITOR_SCRIPT = [
  "$ErrorActionPreference='Stop';",
  '$os=Get-CimInstance Win32_OperatingSystem;',
  '$cs=Get-CimInstance Win32_ComputerSystem;',
  '$cpu=(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average;',
  '$pf=@(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue);',
  '$pfSum=($pf | Measure-Object -Property AllocatedBaseSize -Sum).Sum;',
  '$pfUse=($pf | Measure-Object -Property CurrentUsage -Sum).Sum;',
  '$up=(New-TimeSpan -Start $os.LastBootUpTime -End (Get-Date)).TotalSeconds;',
  '$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);',
  '$counters=@{};',
  "try { Get-NetAdapterStatistics -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch 'Loopback' } | ForEach-Object { $counters[$_.Name]=@{rx=[double]$_.ReceivedBytes; tx=[double]$_.SentBytes} } } catch {};",
  '$o=[ordered]@{',
  '  cpuPercent=if($null -eq $cpu){$null}else{[math]::Round($cpu,1)};',
  '  memTotalKB=[int64]$os.TotalVisibleMemorySize;',
  '  memFreeKB=[int64]$os.FreePhysicalMemory;',
  '  swapTotalMB=if($pfSum -and $pfSum -gt 0){[int64]$pfSum}else{$null};',
  '  swapUsedMB=if($pfUse -and $pfUse -gt 0){[int64]$pfUse}else{$null};',
  '  uptimeSec=[math]::Round($up);',
  '  hostname=$cs.Name;',
  '  osCaption=$os.Caption;',
  '  osVersion=$os.Version;',
  '  buildNumber=$os.BuildNumber;',
  "  privilege=if($admin){'admin'}else{'user'};",
  '  counters=$counters',
  '};',
  '$o | ConvertTo-Json -Compress -Depth 5',
].join(' ');

function num(v: unknown): number | null {
  const n = typeof v === 'string' ? Number(v) : (v as number);
  return typeof n === 'number' && Number.isFinite(n) ? n : null;
}

export function parseMonitorSnapshot(stdout: string): MonitorSnapshot {
  const raw = JSON.parse(stdout) as Record<string, unknown>;
  const counters: MonitorSnapshot['counters'] = {};
  const rawCounters = raw.counters as Record<string, { rx?: unknown; tx?: unknown }> | undefined;
  if (rawCounters && typeof rawCounters === 'object') {
    for (const [name, c] of Object.entries(rawCounters)) {
      const rx = num(c?.rx);
      const tx = num(c?.tx);
      if (rx !== null && tx !== null && Number.isFinite(rx) && Number.isFinite(tx)) {
        counters[name] = { rx, tx };
      }
    }
  }
  return {
    cpuPercent: num(raw.cpuPercent),
    memTotalKB: num(raw.memTotalKB),
    memFreeKB: num(raw.memFreeKB),
    swapTotalMB: num(raw.swapTotalMB),
    swapUsedMB: num(raw.swapUsedMB),
    uptimeSec: num(raw.uptimeSec) ?? 0,
    hostname: String(raw.hostname ?? ''),
    osCaption: String(raw.osCaption ?? ''),
    osVersion: String(raw.osVersion ?? ''),
    buildNumber: String(raw.buildNumber ?? ''),
    privilege: raw.privilege === 'admin' ? 'admin' : 'user',
    counters,
  };
}

// ---------------------------------------------------------------------------
// Slow inventory collector — INVENTORY_INTERVAL_MS cadence (one round-trip)
// ---------------------------------------------------------------------------

/**
 * Inventory is collected in TWO scripts (WINRM command-length limit — measured
 * on the reference VM: 2682 chars OK, 3132 fails with "Die Befehlszeile ist
 * zu lang"; keep every script under ~2600). Net tier: interfaces+addresses,
 * ARP/NDP neighbors, routes. Sys tier: services (Win32_Service — has
 * Description), volumes (Win32_LogicalDisk), physical disks (Win32_DiskDrive),
 * pending-reboot registry keys, OS info.
 *
 * PowerShell single quotes inside these single-quoted TS strings are escaped
 * as \' — the COMPILED script text must contain plain ' chars (verify the
 * compiled bytes with node before live runs; a doubled '' would land as a
 * literal quote inside the PS regex and silently break matching).
 */
export const INVENTORY_NET_SCRIPT = [
  "$ErrorActionPreference='Stop';",
  // --- interfaces + addresses ------------------------------------------------
  '$adapters=@(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { @{ name=$_.Name; mac=$_.MacAddress; status=$_.Status; ifIndex=[int]$_.ifIndex } });',
  '$addrs=@(Get-NetIPAddress -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -and $_.IPAddress -notmatch \'^127\\.\' -and $_.IPAddress -ne \'::1\' } | ForEach-Object { @{ ifIndex=[int]$_.InterfaceIndex; ip=$_.IPAddress; prefix=[int]$_.PrefixLength; version=if($_.AddressFamily -eq \'IPv6\'){\'ipv6\'}else{\'ipv4\'} } });',
  '$byIdx=@{}; foreach($a in $adapters){ $byIdx[$a.ifIndex]=$a };',
  '$networks=@($addrs | ForEach-Object {',
  '  $a=$byIdx[$_.ifIndex];',
  '  @{ name=if($a){$a.name}else{\'?\'}; ip=$_.ip; prefix=$_.prefix; version=$_.version; mac=if($a){$a.mac}else{$null}; status=if($a){$a.status}else{\'Unknown\'} }',
  '});',
  // --- neighbors (ARP = IPv4, NDP = IPv6; link-local fe80 excluded) -----------
  '$neighbors=@(Get-NetNeighbor -ErrorAction SilentlyContinue | Where-Object { $_.LinkLayerAddress -and $_.IPAddress -notmatch \'^fe80\' -and $_.IPAddress -notmatch \'^127\\.\' } | ForEach-Object {',
  '  @{ mac=$_.LinkLayerAddress; ip=$_.IPAddress; intf=$_.InterfaceAlias; v6=($_.AddressFamily -eq \'IPv6\') }',
  '});',
  '$arp=@($neighbors | Where-Object { -not $_.v6 } | ForEach-Object { @{ mac=$_.mac; ip=$_.ip; intf=$_.intf } });',
  '$ndp=@($neighbors | Where-Object { $_.v6 } | ForEach-Object { @{ mac=$_.mac; ip=$_.ip; intf=$_.intf } });',
  // --- routes -----------------------------------------------------------------
  '$routes=@(Get-NetRoute -ErrorAction SilentlyContinue | ForEach-Object {',
  '  @{ destination=$_.DestinationPrefix; gateway=$_.NextHop; protocol=$_.PolicyStore; status=$_.State }',
  '});',
  '$o=[ordered]@{ networks=$networks; arp=$arp; ndp=$ndp; routes=$routes };',
  '$o | ConvertTo-Json -Compress -Depth 6',
].join(' ');

export const INVENTORY_SYS_SCRIPT = [
  "$ErrorActionPreference='Stop';",
  // --- services ---------------------------------------------------------------
  '$services=@(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {',
  '  @{ name=$_.Name; type=$_.StartMode; status=$_.State; description=$_.Description }',
  '});',
  // --- volumes + physical disks ------------------------------------------------
  '$filesystems=@(Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue | Where-Object { $_.DriveType -eq 3 } | ForEach-Object {',
  '  @{ name=if($_.VolumeName){$_.VolumeName}else{$_.DeviceID}; type=$_.FileSystem;',
  '     sizeBytes=[int64]$_.Size; availBytes=[int64]$_.FreeSpace;',
  '     usedBytes=if($_.Size -and $_.FreeSpace -ne $null){[int64]$_.Size - [int64]$_.FreeSpace}else{$null};',
  '     mountpoint=$_.DeviceID }',
  '});',
  '$disks=@(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | ForEach-Object {',
  '  @{ model=$_.Model; serial=$_.SerialNumber; sizeBytes=[int64]$_.Size; interfaceType=$_.InterfaceType;',
  '     partitions=if($_.Partitions){[int]$_.Partitions}else{$null} }',
  '});',
  // --- pending reboot (three independent signals) --------------------------------
  '$prCsvm=[bool](Test-Path \'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending\');',
  '$prWua=[bool](Test-Path \'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired\');',
  '$prFr=[bool](Get-ItemProperty -Path \'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue);',
  '$pendingReboot=@{ csvm=$prCsvm; wua=$prWua; fileRename=$prFr; any=($prCsvm -or $prWua -or $prFr) };',
  // --- OS info -------------------------------------------------------------------
  '$os=Get-CimInstance Win32_OperatingSystem;',
  '$cs=Get-CimInstance Win32_ComputerSystem;',
  '$up=(New-TimeSpan -Start $os.LastBootUpTime -End (Get-Date)).TotalSeconds;',
  '$o=[ordered]@{',
  '  services=$services; filesystems=$filesystems; disks=$disks; pendingReboot=$pendingReboot;',
  '  osCaption=$os.Caption; osVersion=$os.Version; buildNumber=$os.BuildNumber;',
  '  hostname=$cs.Name; uptimeSec=[math]::Round($up)',
  '};',
  '$o | ConvertTo-Json -Compress -Depth 6',
].join(' ');

function asArray(v: unknown): Record<string, unknown>[] {
  if (Array.isArray(v)) return v as Record<string, unknown>[];
  if (v && typeof v === 'object') return [v as Record<string, unknown>];
  return [];
}

function str(v: unknown): string {
  return v === null || v === undefined ? '' : String(v);
}

/** Net-tier parser: networks + ARP/NDP neighbors + routes. */
export function parseInventoryNet(
  stdout: string,
): Pick<InventorySnapshot, 'networks' | 'arp' | 'ndp' | 'routes'> {
  const raw = JSON.parse(stdout) as Record<string, unknown>;
  const networks: NetworkRow[] = asArray(raw.networks).map((r) => ({
    name: str(r.name),
    ip: str(r.ip),
    prefix: num(r.prefix),
    version: r.version === 'ipv6' ? 'ipv6' : 'ipv4',
    mac: r.mac ? str(r.mac) : null,
    status: str(r.status),
  }));
  const neighbors = (rows: unknown[]): NeighborRow[] =>
    asArray(rows)
      .filter((r) => r.mac && r.ip)
      .map((r) => ({ mac: str(r.mac), ip: str(r.ip), intf: str(r.intf) }));
  const routes: RouteRow[] = asArray(raw.routes)
    .filter((r) => r.destination)
    .map((r) => ({
      destination: str(r.destination),
      gateway: str(r.gateway),
      protocol: str(r.protocol),
      status: str(r.status),
    }));
  return {
    networks,
    arp: neighbors((raw.arp ?? []) as Record<string, unknown>[]),
    ndp: neighbors((raw.ndp ?? []) as Record<string, unknown>[]),
    routes,
  };
}

/** Sys-tier parser: services + volumes + disks + pending-reboot + OS info. */
export function parseInventorySys(
  stdout: string,
): Pick<
  InventorySnapshot,
  | 'services'
  | 'filesystems'
  | 'disks'
  | 'pendingReboot'
  | 'osCaption'
  | 'osVersion'
  | 'buildNumber'
  | 'hostname'
  | 'uptimeSec'
> {
  const raw = JSON.parse(stdout) as Record<string, unknown>;
  const services: ServiceRow[] = asArray(raw.services)
    .filter((r) => r.name)
    .map((r) => ({
      name: str(r.name),
      type: str(r.type),
      status: str(r.status),
      description: str(r.description),
    }));
  const filesystems: FilesystemRow[] = asArray(raw.filesystems)
    .filter((r) => r.mountpoint)
    .map((r) => ({
      name: str(r.name) || str(r.mountpoint),
      type: str(r.type),
      sizeBytes: num(r.sizeBytes),
      usedBytes: num(r.usedBytes),
      availBytes: num(r.availBytes),
      mountpoint: str(r.mountpoint),
    }));
  const disks: DiskRow[] = asArray(raw.disks).map((r) => ({
    model: str(r.model),
    serial: r.serial ? str(r.serial) : null,
    sizeBytes: num(r.sizeBytes),
    interfaceType: r.interfaceType ? str(r.interfaceType) : null,
    partitions: num(r.partitions),
  }));
  const pr = (raw.pendingReboot ?? {}) as Record<string, unknown>;
  const pendingReboot: PendingRebootInfo = {
    csvm: pr.csvm === true,
    wua: pr.wua === true,
    fileRename: pr.fileRename === true,
    any: pr.any === true,
  };
  return {
    services,
    filesystems,
    disks,
    pendingReboot,
    osCaption: str(raw.osCaption),
    osVersion: str(raw.osVersion),
    buildNumber: str(raw.buildNumber),
    hostname: str(raw.hostname),
    uptimeSec: num(raw.uptimeSec) ?? 0,
  };
}

/** Merge the two tier results into one InventorySnapshot. */
export function mergeInventory(
  net: Pick<InventorySnapshot, 'networks' | 'arp' | 'ndp' | 'routes'>,
  sys: Pick<
    InventorySnapshot,
    | 'services'
    | 'filesystems'
    | 'disks'
    | 'pendingReboot'
    | 'osCaption'
    | 'osVersion'
    | 'buildNumber'
    | 'hostname'
    | 'uptimeSec'
  >,
): InventorySnapshot {
  return { ...net, ...sys };
}

// ---------------------------------------------------------------------------
// Windows Update — WUA COM search (slow: ~80 s on the reference VM)
// ---------------------------------------------------------------------------

/**
 * WUA search — extended from spike probe T4 (proven on the German-locale VM).
 * -InputObject guarantees `[]` (not empty output) when nothing is pending.
 */
export const WUA_SEARCH_SCRIPT = [
  "$ErrorActionPreference='Stop';",
  '$s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher();',
  "$r=$s.Search('IsInstalled=0');",
  '$updates=@($r.Updates);',
  '$out=@($updates | ForEach-Object {',
  '  @{ title=$_.Title; kb=($_.KBArticleIDs -join \',\'); id=$_.Identity;',
  '     mb=if($_.MaxDownloadSize -gt 0){[math]::Round($_.MaxDownloadSize/1MB,1)}else{$null};',
  '     reboot=[bool]$_.RebootRequired; url=$_.MoreInfoURL }',
  '});',
  "if($updates.Count -eq 0){'[]'}else{ConvertTo-Json -InputObject $out -Compress -Depth 4}",
].join(' ');

export function parseWuaSearch(stdout: string): WuaSearchResult {
  const trimmed = stdout.trim();
  if (!trimmed) return { resultCode: 2, updates: [] };
  const parsed = JSON.parse(trimmed) as unknown;
  const rows = Array.isArray(parsed) ? parsed : [parsed];
  const updates: WuaUpdate[] = rows
    .filter((r): r is Record<string, unknown> => !!r && typeof r === 'object')
    .map((r) => ({
      title: str(r.title),
      kb: str(r.kb),
      id: str(r.id),
      mb: num(r.mb),
      reboot: r.reboot === true,
      url: r.url ? str(r.url) : null,
    }))
    .filter((u) => u.id);
  return { resultCode: 2, updates };
}

// ---------------------------------------------------------------------------
// WUA install (action — long-running; plan settle+refresh per design doc)
// ---------------------------------------------------------------------------

/** Validate a WUA update Identity (GUID-like, hex + dashes only). */
export function isValidUpdateId(id: string): boolean {
  return /^[0-9a-fA-F-]{8,64}$/.test(id);
}

/**
 * Max update Identities per install script. WINRM command-length budget is
 * ~2600 chars (measured); identities are ~40 chars each and the script
 * boilerplate ~700, so 20 keeps us far under. Larger batches are the plan
 * layer's problem (fan-out), not ours.
 */
export const MAX_UPDATE_IDS = 20;

/**
 * Build the install script for the given update Identities. Canonical WUA COM
 * pattern (Microsoft.Update.UpdateColl + IUpdateInstaller.Install). NOTE: the
 * install path was NOT live-tested in the spike (read-only phase) — the search
 * side is proven; verify install on the VM before trusting results in prod.
 */
export function buildWuaInstallScript(updateIds: string[]): string {
  const ids = updateIds.filter(isValidUpdateId);
  if (ids.length === 0) throw new Error('No valid update ids');
  if (ids.length > MAX_UPDATE_IDS) {
    throw new Error(`Too many update ids (${ids.length} > ${MAX_UPDATE_IDS}) — split into multiple actions`);
  }
  const idArray = ids.map((id) => `'${id}'`).join(',');
  return [
    "$ErrorActionPreference='Stop';",
    '$ids=@(' + idArray + ');',
    '$s=New-Object -ComObject Microsoft.Update.Session;',
    '$searcher=$s.CreateUpdateSearcher();',
    "$r=$searcher.Search('IsInstalled=0');",
    '$toInstall=New-Object -ComObject Microsoft.Update.UpdateColl;',
    '$matched=0;',
    'foreach($u in @($r.Updates)){ if($ids -contains $u.Identity){ $toInstall.Add($u) | Out-Null; $matched++ } };',
    "if($matched -eq 0){ throw 'No matching updates found (already installed or unknown id)' }",
    '$installer=$s.CreateUpdateInstaller();',
    '$installer.Updates=$toInstall;',
    '$result=$installer.Install();',
    '$codes=@(); for($i=0;$i -lt $matched;$i++){ $codes += [int]$installer.GetUpdateResult($i).ResultCode };',
    '$out=@{ installResult=[int]$result.ResultCode; rebootRequired=[bool]$result.RebootRequired; matched=$matched; perUpdate=$codes };',
    '$out | ConvertTo-Json -Compress -Depth 4',
  ].join(' ');
}

export interface WuaInstallResult {
  /** IInstallationResult.ResultCode: 2 = Succeeded, 3 = SucceededWithErrors, 4 = Failed. */
  installResult: number;
  rebootRequired: boolean;
  matched: number;
  perUpdate: number[];
}

export function parseWuaInstall(stdout: string): WuaInstallResult {
  const raw = JSON.parse(stdout) as Record<string, unknown>;
  return {
    installResult: num(raw.installResult) ?? -1,
    rebootRequired: raw.rebootRequired === true,
    matched: num(raw.matched) ?? 0,
    perUpdate: Array.isArray(raw.perUpdate) ? (raw.perUpdate as unknown[]).map((v) => num(v) ?? -1) : [],
  };
}

// ---------------------------------------------------------------------------
// Reboot (native Windows action — generic-ssh has no equivalent)
// ---------------------------------------------------------------------------

/**
 * Reboot via shutdown.exe (NOT Restart-Computer) so a scheduled reboot can be
 * CANCELLED with `shutdown /a` — Restart-Computer reboots immediately and is
 * irreversible. /f forces running apps to close; the plan settle step waits
 * for the device to drop and come back.
 */
export function buildRebootScript(delaySec: number): string {
  const d = Math.max(0, Math.min(3600, Math.round(delaySec)));
  return `shutdown /r /t ${d} /f /d p:4:1 /c "UNM reboot"`;
}

/** Cancel a pending scheduled shutdown/reboot (no-op error when none is pending). */
export const REBOOT_CANCEL_SCRIPT = 'shutdown /a';

// ---------------------------------------------------------------------------
// Software BOM — installed applications + OS identity (phase 2a)
//
// Feeds the `installedPackages` metric → API device_packages table (the fleet
// BOM) → future CVE matching. Sources, in order of trust:
//  - registry Uninstall keys (HKLM 64-bit + WOW6432Node + HKCU): fast, no
//    side effects. NEVER Win32_Product — enumerating it triggers MSI
//    self-repair/reconciliation storms on every install.
//  - Win32_OperatingSystem + CurrentVersion registry: OS identity (caption,
//    build, marketing release, UBR) for the OS row.
// Windows Update entries ('Update for …', 'Hotfix…') are filtered out — they
// are patch telemetry, not software, and would flood the BOM.
// ---------------------------------------------------------------------------

export const INVENTORY_SOFTWARE_SCRIPT = [
  "$ErrorActionPreference='Stop';",
  '$roots=@(',
  "  'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall',",
  "  'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall',",
  "  'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall'",
  ');',
  '$apps=@(foreach($r in $roots){',
  '  if(Test-Path $r){',
  '    Get-ChildItem $r -ErrorAction SilentlyContinue |',
  "      Where-Object { $_.GetValue('DisplayName') -and $_.GetValue('SystemComponent') -ne 1 -and $_.GetValue('DisplayName') -notmatch '^(Update for |Security Update|Update Rollup|Hotfix)' } |",
  "      ForEach-Object { [pscustomobject]@{ name=$_.GetValue('DisplayName'); version=$_.GetValue('DisplayVersion'); publisher=$_.GetValue('Publisher'); installDate=$_.GetValue('InstallDate'); key=$_.PSChildName } }",
  '  }',
  '});',
  "$cv=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' -ErrorAction SilentlyContinue;",
  '$os=Get-CimInstance Win32_OperatingSystem;',
  '$o=[ordered]@{',
  '  apps=@($apps | Select-Object -First 4000);',
  '  os=@{ caption=$os.Caption; version=$os.Version; build=$os.BuildNumber; arch=$os.OSArchitecture; displayVersion=$cv.DisplayVersion; currentBuild=$cv.CurrentBuildNumber; ubr=$cv.UBR }',
  '};',
  '$o | ConvertTo-Json -Depth 5 -Compress',
].join(' ');

function strOrNull(v: unknown): string | null {
  if (v === null || v === undefined) return null;
  const s = String(v).trim();
  return s !== '' ? s : null;
}

/**
 * Parse the software collector output. Returns null on unusable output
 * (caller omits the metric key / keeps the previous cache) — never throws.
 * Handles ConvertTo-Json's single-object collapse (one app → object, not
 * array) like every other collector parser here.
 */
export function parseSoftwareInventory(stdout: string): SoftwareInventory | null {
  let raw: unknown;
  try {
    raw = JSON.parse(stdout);
  } catch {
    return null;
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const root = raw as Record<string, unknown>;

  const appsRaw = root.apps;
  const list: unknown[] = Array.isArray(appsRaw) ? appsRaw : appsRaw && typeof appsRaw === 'object' ? [appsRaw] : [];
  const byName = new Map<string, SoftwareAppEntry>();
  for (const a of list) {
    if (!a || typeof a !== 'object') continue;
    const r = a as Record<string, unknown>;
    const name = strOrNull(r.name);
    if (!name || byName.has(name)) continue; // dedupe by name (multi-hive duplicates)
    byName.set(name, {
      name,
      version: strOrNull(r.version),
      publisher: strOrNull(r.publisher),
      installDate: strOrNull(r.installDate),
    });
    if (byName.size >= 4000) break;
  }

  const osRaw = (root.os && typeof root.os === 'object' ? root.os : {}) as Record<string, unknown>;
  const os: SoftwareOsInfo = {
    caption: strOrNull(osRaw.caption),
    version: strOrNull(osRaw.version),
    build: strOrNull(osRaw.build),
    arch: strOrNull(osRaw.arch),
    displayVersion: strOrNull(osRaw.displayVersion),
    currentBuild: strOrNull(osRaw.currentBuild),
    ubr: strOrNull(osRaw.ubr),
  };

  // No OS identity AND no apps = unusable collector output.
  if (os.caption === null && os.version === null && byName.size === 0) return null;
  return { apps: Array.from(byName.values()), os };
}

/**
 * One row of the `installedPackages` metric (API ingests into device_packages;
 * see api/src/workers/telemetry.ts ingestInstalledPackages).
 */
export interface InstalledPackageRow {
  name: string;
  version?: string;
  ecosystem: string;
  extra?: Record<string, unknown>;
}

/** OS product slug for the BOM row name: 'Microsoft Windows 11 Pro' → 'windows_11_pro'.
 *  Predictable + stable so future NVD/CPE matching can key on it. */
export function osProductSlug(caption: string): string {
  return caption
    .replace(/^microsoft\s+/i, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

/**
 * Turn a parsed software inventory into `installedPackages` rows. The OS row
 * comes first (kind:'os' in extra), then apps (kind:'app', source:'registry').
 * ecosystem 'windows' — the tag the future Windows CVE provider routes on.
 */
export function toInstalledPackagesRows(soft: SoftwareInventory): InstalledPackageRow[] {
  const rows: InstalledPackageRow[] = [];
  const os = soft.os;
  if (os.caption !== null || os.version !== null) {
    rows.push({
      name: osProductSlug(os.caption ?? '') || 'windows',
      version: os.version ?? undefined,
      ecosystem: 'windows',
      extra: { kind: 'os', build: os.build, displayVersion: os.displayVersion, ubr: os.ubr, arch: os.arch },
    });
  }
  for (const a of soft.apps) {
    rows.push({
      name: a.name,
      version: a.version ?? undefined,
      ecosystem: 'windows',
      extra: { kind: 'app', publisher: a.publisher, installDate: a.installDate, source: 'registry' },
    });
  }
  return rows;
}