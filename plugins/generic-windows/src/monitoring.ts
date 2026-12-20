/**
 * Windows metric emission — descriptors + metric builder + live-rate baselines
 * + slow-tier inventory cache.
 *
 * Contract notes (mirror generic-ssh's descriptorsFromMetrics):
 *  - metricDescriptors are generated DYNAMICALLY per poll from the metrics this
 *    specific box returned (a VM without a page file gets no swap.* keys).
 *  - absent key = "no data" (never wipes); present-but-empty = authoritative
 *    wipe. Updates follow the same rule (null → omit, [] → wipe).
 *  - bandwidth.rx/tx are aggregate bit rates from per-adapter byte-counter
 *    deltas (CounterTracker samples, ×8 default); `traffic` carries the RAW
 *    counters (bytes since adapter init) as a table keyed by interface.
 */

import { CounterTracker, INVENTORY_INTERVAL_MS } from '@unm/plugin-sdk';
import type { MetricDescriptor, UpdateRow } from '@unm/plugin-sdk';
import { toInstalledPackagesRows } from './collect';
import type { InventorySnapshot, MonitorSnapshot, SoftwareInventory } from './types';

// ---------------------------------------------------------------------------
// Live-rate machinery — CounterTracker defaults to octets→bits/s (×8), so
// samples ARE bps. First sample of a counter yields null (cold-start rule).
// ---------------------------------------------------------------------------

const counterTracker = new CounterTracker();

// ---------------------------------------------------------------------------
// Slow-tier inventory cache (15-min window; survives across polls)
// ---------------------------------------------------------------------------

const inventoryCache = new Map<string, { at: number; inv: InventorySnapshot }>();

export function setInventoryCache(hostKey: string, inv: InventorySnapshot): void {
  inventoryCache.set(hostKey, { at: Date.now(), inv });
}

export function getInventoryCache(hostKey: string): InventorySnapshot | null {
  const e = inventoryCache.get(hostKey);
  return e ? e.inv : null;
}

// ---------------------------------------------------------------------------
// Software BOM cache (slow window — default 24 h; survives across polls)
// ---------------------------------------------------------------------------

const softwareCache = new Map<string, { at: number; soft: SoftwareInventory }>();

export function setSoftwareCache(hostKey: string, soft: SoftwareInventory): void {
  softwareCache.set(hostKey, { at: Date.now(), soft });
}

export function getSoftwareCache(hostKey: string): SoftwareInventory | null {
  const e = softwareCache.get(hostKey);
  return e ? e.soft : null;
}

/** Age of the cached BOM in ms; null = never collected (collect immediately). */
export function softwareCacheAgeMs(hostKey: string): number | null {
  const e = softwareCache.get(hostKey);
  return e ? Date.now() - e.at : null;
}

// ---------------------------------------------------------------------------
// Metric builder
// ---------------------------------------------------------------------------

export interface BuildWindowsMetricsInput {
  /** host:port — baseline + cache key. */
  hostKey: string;
  /** Fast collector result (every poll). */
  snap: MonitorSnapshot;
  /** Cached inventory (null = not collected yet). */
  inv: InventorySnapshot | null;
  /** Cached WUA rows: null = omit the key; [] = authoritative empty. */
  updates: UpdateRow[] | null;
  /** Cached software BOM (null = not collected yet → key omitted). */
  software?: SoftwareInventory | null;
  nowMs?: number;
}

export interface BuildWindowsMetricsResult {
  metrics: Record<string, unknown>;
  health: 'ok' | 'warning' | 'critical';
}

export function buildWindowsMetrics(input: BuildWindowsMetricsInput): BuildWindowsMetricsResult {
  const { hostKey, snap, inv, updates, software } = input;
  const nowMs = input.nowMs ?? Date.now();
  const metrics: Record<string, unknown> = {};

  // --- CPU (Win32_Processor.LoadPercentage, locale-safe) ---------------------
  if (snap.cpuPercent !== null) {
    metrics['cpu.percent'] = Math.max(0, Math.min(100, snap.cpuPercent));
  }

  // --- memory (KB → bytes) ----------------------------------------------------
  if (snap.memTotalKB !== null && snap.memTotalKB > 0) {
    const total = snap.memTotalKB * 1024;
    const free = (snap.memFreeKB ?? 0) * 1024;
    metrics['memory.total'] = total;
    metrics['memory.used'] = Math.max(0, total - free);
    metrics['memory.percent'] = Math.round(((total - free) / total) * 1000) / 10;
  }

  // --- swap / page file (MB → bytes; absent when no page file) ---------------
  if (snap.swapTotalMB !== null && snap.swapTotalMB > 0) {
    const total = snap.swapTotalMB * 1024 * 1024;
    const used = Math.min((snap.swapUsedMB ?? 0) * 1024 * 1024, total);
    metrics['swap.total'] = total;
    metrics['swap.used'] = used;
    metrics['swap.percent'] = Math.round((used / total) * 1000) / 10;
  }

  // --- identity (fresh from the fast collector every poll) ---------------------
  if (snap.hostname) metrics['system.hostname'] = snap.hostname;
  metrics['system.swVersion'] = `${snap.osCaption} ${snap.osVersion} (build ${snap.buildNumber})`.trim();
  if (snap.osVersion) metrics['system.osRelease'] = `${snap.osVersion} build ${snap.buildNumber}`;
  metrics['system.privilege'] = snap.privilege;
  if (snap.uptimeSec > 0) metrics['system.uptime'] = snap.uptimeSec;

  // --- traffic: raw per-adapter counters + aggregate bit rates -----------------
  const counterNames = Object.keys(snap.counters);
  if (counterNames.length > 0) {
    metrics['traffic'] = snap.counters;
    let rxRate: number | null = null;
    let txRate: number | null = null;
    for (const name of counterNames) {
      const c = snap.counters[name];
      const rx = counterTracker.sample(`rx:${hostKey}:${name}`, c.rx, nowMs);
      const tx = counterTracker.sample(`tx:${hostKey}:${name}`, c.tx, nowMs);
      if (rx !== null) rxRate = (rxRate ?? 0) + rx;
      if (tx !== null) txRate = (txRate ?? 0) + tx;
    }
    if (rxRate !== null) metrics['bandwidth.rx'] = rxRate;
    if (txRate !== null) metrics['bandwidth.tx'] = txRate;
    // Prune trackers for adapters that disappeared (unplugged NIC).
    counterTracker.evictStale(nowMs);
  }

  // --- slow-tier inventory tables ----------------------------------------------
  if (inv) {
    if (inv.networks.length > 0) metrics['networks'] = inv.networks;
    if (inv.arp.length > 0) metrics['arp'] = inv.arp;
    if (inv.ndp.length > 0) metrics['ndp'] = inv.ndp;
    if (inv.routes.length > 0) metrics['routes'] = inv.routes;
    if (inv.services.length > 0) metrics['services'] = inv.services;
    if (inv.filesystems.length > 0) metrics['filesystems'] = inv.filesystems;
    if (inv.disks.length > 0) metrics['disks'] = inv.disks;
    // Pending reboot — ALWAYS emitted when inventory is present (0 = authoritative none).
    metrics['system.rebootPending'] = inv.pendingReboot.any ? 1 : 0;
  }

  // --- Windows Update rows ------------------------------------------------------
  if (updates !== null) metrics['updates'] = updates;

  // --- software BOM (installedPackages → API device_packages → CVE tracking) ----
  if (software) {
    const rows = toInstalledPackagesRows(software);
    if (rows.length > 0) metrics['installedPackages'] = rows;
  }

  // --- health verdict (same rule as generic-ssh) --------------------------------
  const health: BuildWindowsMetricsResult['health'] =
    Object.keys(metrics).length === 0
      ? 'critical'
      : metrics['cpu.percent'] === undefined && metrics['memory.total'] === undefined
        ? 'warning'
        : 'ok';

  return { metrics, health };
}

// ---------------------------------------------------------------------------
// Descriptor builder (dynamic, per-poll — mirrors generic-ssh exactly)
// ---------------------------------------------------------------------------

export function buildWindowsDescriptors(metrics: Record<string, unknown>): MetricDescriptor[] {
  const descriptors: MetricDescriptor[] = [];
  const seen = new Set<string>();
  const push = (d: MetricDescriptor): void => {
    if (!seen.has(d.key)) {
      seen.add(d.key);
      descriptors.push(d);
    }
  };

  if (typeof metrics['cpu.percent'] === 'number') {
    push({ key: 'cpu.percent', label: 'CPU', unit: '%', type: 'number', visualization: 'gauge', group: 'System', min: 0, max: 100, color: '#f59e0b', summary: true });
  }
  if (typeof metrics['memory.percent'] === 'number') {
    push({ key: 'memory.percent', label: 'Memory', unit: '%', type: 'number', visualization: 'gauge', group: 'System', min: 0, max: 100, color: '#8b5cf6', summary: true });
  }
  if (typeof metrics['swap.percent'] === 'number') {
    push({ key: 'swap.percent', label: 'Swap', unit: '%', type: 'number', visualization: 'gauge', group: 'System', min: 0, max: 100, color: '#64748b' });
  }
  if (typeof metrics['bandwidth.rx'] === 'number') {
    push({ key: 'bandwidth.rx', label: 'Bandwidth RX', unit: 'bps', format: 'bits', type: 'number', visualization: 'gauge', group: 'Network', color: '#22c55e', summary: true });
  }
  if (typeof metrics['bandwidth.tx'] === 'number') {
    push({ key: 'bandwidth.tx', label: 'Bandwidth TX', unit: 'bps', format: 'bits', type: 'number', visualization: 'gauge', group: 'Network', color: '#06b6d4', summary: true });
  }
  if (typeof metrics['memory.used'] === 'number') {
    push({ key: 'memory.used', label: 'Memory Used', unit: 'bytes', format: 'bytes', type: 'number', visualization: 'text', group: 'System' });
  }
  if (typeof metrics['memory.total'] === 'number') {
    push({ key: 'memory.total', label: 'Memory Total', unit: 'bytes', format: 'bytes', type: 'number', visualization: 'text', group: 'System' });
  }
  if (typeof metrics['swap.used'] === 'number') {
    push({ key: 'swap.used', label: 'Swap Used', unit: 'bytes', format: 'bytes', type: 'number', visualization: 'text', group: 'System' });
  }
  if (typeof metrics['swap.total'] === 'number') {
    push({ key: 'swap.total', label: 'Swap Total', unit: 'bytes', format: 'bytes', type: 'number', visualization: 'text', group: 'System' });
  }
  if (typeof metrics['system.privilege'] === 'string') {
    push({ key: 'system.privilege', label: 'Execution mode', type: 'string', visualization: 'text', group: 'System' });
  }
  // Canonical contract: system.swVersion is emitted on every poll (no interval).
  if (metrics['system.swVersion'] !== undefined) {
    push({ key: 'system.swVersion', label: 'Software version', type: 'string', visualization: 'text', group: 'System' });
  }
  if (metrics['system.hostname'] !== undefined) {
    push({ key: 'system.hostname', label: 'Hostname', type: 'string', visualization: 'text', group: 'Inventory', intervalMs: INVENTORY_INTERVAL_MS });
  }
  if (metrics['system.osRelease'] !== undefined) {
    push({ key: 'system.osRelease', label: 'OS Release', type: 'string', visualization: 'text', group: 'Inventory', intervalMs: INVENTORY_INTERVAL_MS });
  }
  if (typeof metrics['system.uptime'] === 'number') {
    push({ key: 'system.uptime', label: 'Uptime', unit: 's', format: 'duration', type: 'number', visualization: 'text', group: 'Inventory', intervalMs: INVENTORY_INTERVAL_MS });
  }
  if (typeof metrics['system.rebootPending'] === 'number') {
    push({ key: 'system.rebootPending', label: 'Reboot pending', unit: '', type: 'number', visualization: 'gauge', group: 'System', min: 0, max: 1, color: '#ef4444', summary: true, intervalMs: INVENTORY_INTERVAL_MS });
  }

  const traffic = metrics['traffic'];
  if (traffic && typeof traffic === 'object' && !Array.isArray(traffic)) {
    const rows = Object.keys(traffic as Record<string, unknown>);
    if (rows.length > 0) {
      push({ key: 'traffic', label: 'Interface Traffic', unit: 'bytes', format: 'bytes', type: 'number', visualization: 'table', group: 'Network', rows, columns: ['rx', 'tx'] });
    }
  }

  const tables: Array<[string, string, string[]]> = [
    ['networks', 'Network Interfaces', ['name', 'ip', 'prefix', 'version', 'mac', 'status']],
    ['arp', 'ARP Table', ['mac', 'ip', 'intf']],
    ['ndp', 'NDP Table', ['mac', 'ip', 'intf']],
    ['routes', 'Routes', ['destination', 'gateway', 'protocol', 'status']],
    ['services', 'Services', ['name', 'type', 'status', 'description']],
    ['filesystems', 'Filesystems', ['name', 'type', 'sizeBytes', 'usedBytes', 'availBytes', 'mountpoint']],
    // Windows-specific: physical disk inventory (model/serial/capacity).
    ['disks', 'Physical Disks', ['model', 'serial', 'sizeBytes', 'interfaceType', 'partitions']],
    // Installed software BOM (CVE-tracking input) — same columns as generic-ssh.
    ['installedPackages', 'Installed Packages', ['name', 'version', 'ecosystem']],
  ];
  for (const [key, label, columns] of tables) {
    const v = metrics[key];
    if (Array.isArray(v) && v.length > 0) {
      push({ key, label, type: 'string', visualization: 'table', group: 'Inventory', columns, intervalMs: INVENTORY_INTERVAL_MS });
    }
  }

  // Fallback: any other numeric metric becomes a text card so nothing is lost.
  for (const [key, value] of Object.entries(metrics)) {
    if (seen.has(key)) continue;
    if (typeof value === 'number') push({ key, label: key, type: 'number', visualization: 'text', group: 'Other' });
  }

  return descriptors;
}