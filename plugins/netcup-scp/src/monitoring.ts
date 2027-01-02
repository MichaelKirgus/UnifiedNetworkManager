/**
 * Monitoring collection for netcup SCP devices.
 *
 * One UNM device = one SCP account (token). Each poll:
 *   1. ping (no auth) — API reachability;
 *   2. listServers (auth probe) — the server inventory table;
 *   3. per-server getServer (live info: state, CPUs, RAM, interfaces/IPs);
 *   4. recent tasks table;
 *   5. generic vms[] + vmHosts[] — the same servers mapped to UNM's VMs page
 *      (normalized vms table) and Hosts page (NIC MAC rows);
 *   6. inventory propagation: networks[] (every IP alias of every interface)
 *      and firewallRules[] (unified rows from each interface's firewall).
 *
 * Budget discipline: everything after the auth probe runs in parallel with a
 * hard cap on fan-out, and any sub-read failure degrades to `warning` + partial
 * data — never critical. A failed firewall read OMITS that interface's rules
 * (null-on-failure contract) so stale rows are not wiped by one flaky call.
 */

import { Health } from '@unm/plugin-sdk';
import type { ScpClient, ScpServer, ScpServerMinimal, ScpInterface, ScpFirewallPolicy, ScpServerFirewall } from './client/scpClient';
import { isAuthError } from './client/scpClient';

/** Cap on per-server detail fetches per poll (a huge fleet must not blow the 10 s budget). */
const MAX_SERVER_DETAILS = 25;
/** Cap on firewall reads per poll. */
const MAX_FIREWALL_READS = 40;

export interface ScpMonitoringOptions {
  /** When false, skip the per-interface firewall reads (faster polls, no firewallRules key). */
  collectFirewall: boolean;
}

export interface ScpMonitoringResult {
  health: Health;
  metrics: Record<string, unknown>;
  errors: string[];
  /**
   * Additive (device-health-catalog wave 3): which critical gate the poll
   * stopped at — set ONLY on the three critical early returns (ping fail,
   * auth fail, server-list fail) so the /monitoring route can fire the
   * matching health check route-side WITHOUT string-matching the error
   * messages (Ruling W3-1). Absent on every other path. Advisory only —
   * `health`/`metrics`/`errors` are untouched.
   */
  failedCheck?: 'reachable' | 'authentication' | 'server-list';
}

// --- Inventory row shapes (consumed by the API's ingestInventory) -----------------

interface NetworkRow {
  name: string;
  ip: string;
  prefix: number | null;
  version: '4' | '6';
  vlanId: number | null;
  mac: string | null;
  status: string | null;
}

/** Unified firewall-rule row (same shape the API's Firewall page ingests). */
interface FirewallRuleRow {
  ruleType: 'filter';
  vendorRuleId: string;
  position: number;
  protocol: string; // lowercase name ('tcp','udp',…); '' = any
  sourceIp: string; // '' = any
  destIp: string; // '' = any
  sourcePort: string | null;
  destPort: string | null;
  action: 'allow' | 'deny' | 'other';
  enabled: boolean;
  description: string;
  scope: string;
  ipVersion: 'v4' | 'v6' | 'both';
  packets: number | null;
  bytes: number | null;
  extra: Record<string, unknown>;
}

/** "255.255.255.0" → 24 (null when unparseable). */
function netmaskToPrefix(netmask?: string): number | null {
  if (!netmask) return null;
  const parts = netmask.split('.').map((p) => parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return null;
  let prefix = 0;
  for (const octet of parts) {
    if (octet === 255) prefix += 8;
    else if (octet === 0) break;
    else return null; // non-contiguous — not a plain prefix
  }
  return prefix;
}

function ipVersionOf(...addrs: string[]): 'v4' | 'v6' | 'both' {
  const hasV4 = addrs.some((a) => /^\d+\.\d+\.\d+\.\d+$/.test(a));
  const hasV6 = addrs.some((a) => a.includes(':'));
  if (hasV4 && hasV6) return 'both';
  return hasV6 ? 'v6' : 'v4';
}

/** Relative policy source referenced by an interface firewall entry. */
export interface PolicySource {
  policy: ScpFirewallPolicy;
  source: 'user' | 'copied';
}

/**
 * Expands an interface firewall's policy IDs into concrete policies, in the
 * same order the interface references them (user policies first). Duplicates
 * and missing policies are skipped.
 */
export function policiesForInterface(fw: ScpServerFirewall, policyById: Map<number, ScpFirewallPolicy> | null): PolicySource[] {
  const out: PolicySource[] = [];
  if (!policyById) return out;
  const seen = new Set<number>();
  for (const ref of [...(fw.userPolicies ?? []), ...(fw.copiedPolicies ?? [])]) {
    const id = typeof ref === 'number' ? ref : (ref as { id?: number }).id;
    if (typeof id !== 'number' || seen.has(id)) continue;
    const policy = policyById.get(id);
    if (!policy) continue;
    seen.add(id);
    out.push({ policy, source: (fw.userPolicies ?? []).some((r) => (typeof r === 'number' ? r : (r as { id?: number }).id) === id) ? 'user' : 'copied' });
  }
  return out;
}

/**
 * Canonical firewall-rule row — ONE row per (policy × interface) pair.
 * The identity is `scp:<policyId>:<UPPERCASED-MAC>` (Option A, Phase 2).
 * Display fields come from the policy's FIRST rule (the policy is the unit).
 */
export function toUnifiedPolicyRow(policy: ScpFirewallPolicy, mac: string): FirewallRuleRow {
  const rule = policy.rules?.[0];
  const sources = Array.isArray(rule?.sources) ? rule.sources.filter((s) => typeof s === 'string' && s.trim() !== '') : [];
  const destinations = Array.isArray(rule?.destinations) ? rule.destinations.filter((d) => typeof d === 'string' && d.trim() !== '') : [];
  const protocol = (rule?.protocol ?? '').toLowerCase();
  return {
    ruleType: 'filter',
    vendorRuleId: `scp:${policy.id}:${mac.toUpperCase()}`,
    position: 0,
    protocol: protocol === 'icmpv6' ? 'icmp' : protocol,
    sourceIp: sources.join(', '),
    destIp: destinations.join(', '),
    sourcePort: typeof rule?.sourcePorts === 'string' && rule.sourcePorts !== '' ? rule.sourcePorts : null,
    destPort: typeof rule?.destinationPorts === 'string' && rule.destinationPorts !== '' ? rule.destinationPorts : null,
    action: rule?.action === 'ACCEPT' ? 'allow' : rule?.action === 'DROP' ? 'deny' : 'other',
    enabled: true, // the row exists because the interface references the policy — it IS active
    description: typeof policy.name === 'string' ? policy.name : '',
    scope: '', // SCP has no zone/chain notion — scope is unused (documented)
    ipVersion: ipVersionOf(...sources, ...destinations),
    packets: null, // SCP does not expose per-rule hit counters via the REST API
    bytes: null,
    extra: { policyId: policy.id, mac: mac.toUpperCase(), direction: rule?.direction ?? null },
  };
}

/** Collects networks[] rows from one server's interfaces. */
function networkRowsForServer(serverName: string, ifaces: ScpInterface[]): NetworkRow[] {
  const rows: NetworkRow[] = [];
  for (const iface of ifaces) {
    const mac = typeof iface.mac === 'string' ? iface.mac.toLowerCase() : null;
    for (const v4 of iface.ipv4Addresses ?? []) {
      if (!v4?.ip) continue;
      rows.push({ name: serverName, ip: v4.ip, prefix: netmaskToPrefix(v4.netmask), version: '4', vlanId: null, mac, status: 'up' });
    }
    for (const v6 of iface.ipv6Addresses ?? []) {
      if (!v6?.networkPrefix) continue;
      rows.push({ name: serverName, ip: v6.networkPrefix, prefix: typeof v6.networkPrefixLength === 'number' ? v6.networkPrefixLength : null, version: '6', vlanId: null, mac, status: 'up' });
    }
  }
  return rows;
}

/** Generic UNM VM row (ingested by the API's telemetry worker into the vms table). */
export interface VmRow {
  name: string;
  state?: string;
  vcpus?: number | null;
  memoryMiB?: number | null;
  archType?: string | null;
  /**
   * Vendor-reported uptime in seconds (SCP live info). The telemetry worker
   * derives the VMs-page `startedAt` boot instant from it when plausible;
   * without it the stamp falls back to UNM-observed RUNNING transitions.
   */
  uptimeSeconds?: number | null;
  extra?: Record<string, unknown>;
}

/** Maps SCP server states to the canonical uppercase VM states the webapp badges. */
export function normalizeVmState(state: string | undefined): string {
  switch (state) {
    case 'RUNNING': return 'RUNNING';
    case 'SHUTOFF':
    case 'SHUTDOWN':
    case 'NOSTATE': return 'STOPPED';
    case 'PMSUSPENDED': return 'SUSPENDED';
    case 'PAUSED': return 'PAUSED';
    case 'CRASHED': return 'ERROR';
    default: return state && state !== '' ? state.toUpperCase() : 'UNKNOWN';
  }
}

/** One generic vms[] row per SCP server — feeds UNM's VMs page. NIC MACs ride in
 * extra.devices (child rows) and vmHosts (Hosts page), same contract as TrueNAS. */
export function buildVmRows(servers: ScpServerMinimal[], byId: Map<number, ScpServer>): VmRow[] {
  const rows: VmRow[] = [];
  for (const s of servers) {
    const full = byId.get(s.id);
    const live = full?.serverLiveInfo;
    const state = normalizeVmState(live?.state);

    // NICs — MAC + driver/speed detail, one child row per interface.
    const devices: { dtype: string; label?: string; detail?: string }[] = [];
    for (const iface of live?.interfaces ?? []) {
      if (!iface.mac) continue;
      const speed = typeof iface.speedInMBits === 'number' ? `${iface.speedInMBits} MBit/s` : '';
      devices.push({ dtype: 'NIC', label: iface.mac.toLowerCase(), detail: [iface.driver, speed].filter(Boolean).join(' · ') || undefined });
    }

    rows.push({
      name: s.name,
      state,
      vcpus: typeof live?.cpuCount === 'number' ? live.cpuCount : null,
      memoryMiB: typeof live?.currentServerMemoryInMiB === 'number' ? live.currentServerMemoryInMiB : null,
      archType: live?.machineType ?? null,
      // First-class vendor uptime — the telemetry worker turns this into the
      // vms.startedAt boot instant (real SCP uptime, not time-since-first-
      // observed). extra.uptimeSeconds stays for backward compat.
      uptimeSeconds: typeof live?.uptimeInSeconds === 'number' ? live.uptimeInSeconds : null,
      extra: {
        devices,
        ...(full?.nickname || s.nickname ? { description: full?.nickname || s.nickname } : {}),
        autostart: typeof live?.autostart === 'boolean' ? live.autostart : undefined,
        ...(typeof live?.uptimeInSeconds === 'number' && state === 'RUNNING' ? { uptimeSeconds: live.uptimeInSeconds } : {}),
      },
    });
  }
  return rows.sort((a, b) => a.name.localeCompare(b.name));
}

/** vmHosts[] rows — one per NIC MAC of a RUNNING server (feeds the Hosts page). */
function buildVmHostRows(servers: ScpServerMinimal[], byId: Map<number, ScpServer>): { mac: string; ip?: string; hostname?: string }[] {
  const out: { mac: string; ip?: string; hostname?: string }[] = [];
  for (const s of servers) {
    const full = byId.get(s.id);
    const live = full?.serverLiveInfo;
    if (!live || normalizeVmState(live.state) !== 'RUNNING') continue; // stopped VMs: no live IP
    for (const iface of live.interfaces ?? []) {
      if (!iface.mac) continue;
      const v4 = (iface.ipv4Addresses ?? []).map((a) => a.ip).find(Boolean);
      out.push({ mac: iface.mac.toLowerCase(), ...(v4 ? { ip: v4 } : {}), hostname: s.name });
    }
  }
  return out;
}

/**
 * One updates[] row per RUNNING server netcup flags as running the outdated
 * QEMU stack (latestQemu=false) — the "vendor wants a power cycle" signal
 * (cf. the CVE-2026-137688 advisory). The apply path is the HARD power cycle
 * (server.reboot / POWERCYCLE): a guest-internal reboot does NOT replace the
 * host QEMU process, only a full stop+start does. Stopped servers are
 * deliberately NOT flagged — they run no old process and a fresh start loads
 * the current stack, so flagging them would make automations boot servers
 * the user left off. Present-but-empty is authoritative: once netcup clears
 * the flag the row disappears (an updateAvailable trigger's 'resolved' side).
 */
export interface QemuUpdateRow {
  available: true;
  kind: 'hypervisor';
  name: string;
  rebootRequired: true;
  applyActionId: 'server.reboot';
  applyInput: { serverId: number; stateOption: 'POWERCYCLE' };
  releaseNotes: string;
  extra: { state: string };
}

export function buildUpdateRows(servers: ScpServerMinimal[], byId: Map<number, ScpServer>): QemuUpdateRow[] {
  const rows: QemuUpdateRow[] = [];
  for (const s of servers) {
    const full = byId.get(s.id);
    const live = full?.serverLiveInfo;
    // Only RUNNING servers can run the outdated QEMU process.
    if (!live || normalizeVmState(live.state) !== 'RUNNING') continue;
    // Strict false: true / null / absent means nothing to do.
    if (live.latestQemu !== false) continue;
    rows.push({
      available: true,
      kind: 'hypervisor',
      name: s.name || s.nickname || `server-${s.id}`,
      rebootRequired: true,
      applyActionId: 'server.reboot',
      applyInput: { serverId: s.id, stateOption: 'POWERCYCLE' },
      releaseNotes:
        'netcup: this VPS runs the outdated QEMU stack (latestQemu=false). ' +
        'A full power cycle (stop + start) applies the vendor update — a guest-internal reboot does not.',
      extra: { state: normalizeVmState(live.state) },
    });
  }
  return rows.sort((a, b) => a.name.localeCompare(b.name));
}

// --- Main collection -----------------------------------------------------------------

export async function collectScpMonitoring(client: ScpClient, opts: ScpMonitoringOptions): Promise<ScpMonitoringResult> {
  const errors: string[] = [];
  const metrics: Record<string, unknown> = {};

  // 1. Liveness (no auth).
  try {
    await client.ping();
  } catch (err) {
    // Additive (wave 3): failedCheck marks the gate for route-side health
    // checks; the verdict object below is unchanged.
    return { health: 'critical', metrics: { 'system.error': `SCP API unreachable: ${errMsg(err)}` }, errors, failedCheck: 'reachable' };
  }

  // 2. Auth probe + inventory list.
  let servers;
  try {
    servers = await client.listServers();
  } catch (err) {
    if (isAuthError(err)) {
      const msg = errMsg(err);
      // Keycloak realms are PER-HOST: a refresh token minted against www.
      // servercontrolpanel.de is rejected by the non-www realm and vice versa.
      const hint = /token issuer/i.test(msg)
        ? ' The token was issued by another host — set the management address to the SAME host you logged in with (the netcup CLI uses www.servercontrolpanel.de).' : '';
      return { health: 'critical', metrics: { 'system.error': `Invalid or expired SCP credential (${msg}). For a static access token: re-create it in your netcup account and update the bound secret. For a refresh token: log in again (e.g. via the netcup CLI) and replace the "OAuth2 Refresh Token" secret.${hint}` }, errors, failedCheck: 'authentication' };
    }
    // Additive (wave 3): failedCheck marks the gate for route-side health
    // checks; the verdict object below is unchanged.
    return { health: 'critical', metrics: { 'system.error': `SCP server list failed: ${errMsg(err)}` }, errors, failedCheck: 'server-list' };
  }

  // 3. Per-server detail (live info + IPs), capped & parallel.
  const details = servers.slice(0, MAX_SERVER_DETAILS);
  const detailResults = await Promise.allSettled(details.map((s) => client.getServer(s.id)));
  const byId = new Map<number, ScpServer>();
  for (let i = 0; i < detailResults.length; i++) {
    const r = detailResults[i];
    if (r.status === 'fulfilled') byId.set(details[i].id, r.value);
    else errors.push(`server ${details[i].name}: ${errMsg(r.reason)}`);
  }

  // Servers table — one row per server in the account.
  const rows = servers.map((s) => {
    const full = byId.get(s.id);
    const live = full?.serverLiveInfo;
    return {
      name: s.name,
      nickname: (full?.nickname ?? s.nickname) || '',
      state: live?.state ?? 'unknown',
      cpu: typeof live?.cpuCount === 'number' ? `${live.cpuCount} vCPU` : (typeof full?.maxCpuCount === 'number' ? `${full.maxCpuCount} vCPU max` : ''),
      ramMiB: typeof live?.currentServerMemoryInMiB === 'number' ? String(live.currentServerMemoryInMiB) : '',
      ips: summarizeIps(full),
    };
  });
  metrics['netcup.servers'] = rows;

  // Generic vms[] — the same servers mapped to UNM's VMs page (the telemetry
  // worker ingests this into the normalized vms table). Present-but-empty is
  // authoritative: an account with zero servers must clear stale rows.
  metrics['vms'] = buildVmRows(servers, byId);
  metrics['vmHosts'] = buildVmHostRows(servers, byId);

  // updates[] — servers netcup flags as running the outdated QEMU stack
  // (latestQemu=false): the "vendor wants a power cycle" signal (cf. the
  // CVE-2026-137688 advisory). NO metric descriptor by house contract — the
  // API ingests the raw key into device_updates (cf. shelly/wled). Present-
  // but-empty is authoritative: once netcup clears the flag the rows
  // disappear and updateAvailable automations see the 'resolved' transition.
  metrics['updates'] = buildUpdateRows(servers, byId);

  // 4. Recent tasks (account-wide — shows what SCP is doing right now).
  try {
    const tasks = await client.listTasks({ limit: 10 });
    metrics['netcup.tasks'] = tasks.map((t) => ({ task: t.name || t.uuid, state: t.state, startedAt: t.startedAt ?? '' }));
  } catch (err) {
    errors.push(`tasks: ${errMsg(err)}`);
  }

  // 5. Inventory propagation — networks[] + firewallRules[].
  const networks: NetworkRow[] = [];
  const firewallRules: FirewallRuleRow[] = [];
  let firewallReadsFailed = false;

  // The interface-firewall endpoint returns POLICY IDS (+ implicit rules); the
  // actual rule definitions live in the user's firewall policies. Resolve the
  // policy set ONCE per poll, then map each interface's policy IDs onto it.
  let policyById: Map<number, ScpFirewallPolicy> | null = null;
  if (opts.collectFirewall) {
    const userId = await client.resolveUserId();
    if (userId !== null) {
      try {
        const policies = await client.listFirewallPolicies(userId);
        policyById = new Map(policies.map((p) => [p.id, p]));
      } catch (err) {
        errors.push(`firewall policies: ${errMsg(err)}`);
        firewallReadsFailed = true;
      }
    } else {
      // No task with an executing user yet — policy rules cannot be resolved.
      // Treat as a failed read so previously ingested rows are preserved.
      firewallReadsFailed = true;
    }
  }

  // networks[] rows for every server (cheap — already fetched).
  const firewallTargets: { serverId: number; mac: string; serverName: string }[] = [];
  for (const s of details) {
    const full = byId.get(s.id);
    const ifaces = full?.serverLiveInfo?.interfaces ?? [];
    networks.push(...networkRowsForServer(full?.name || s.name, ifaces));
    if (!opts.collectFirewall) continue;
    for (const iface of ifaces) {
      if (!iface.mac) continue;
      if (firewallTargets.length >= MAX_FIREWALL_READS) break; // cap across the whole poll
      firewallTargets.push({ serverId: s.id, mac: iface.mac, serverName: full?.name || s.name });
    }
  }

  // Firewall reads — parallel (a sequential loop would blow the 10 s budget).
  if (opts.collectFirewall && firewallTargets.length > 0) {
    const fwResults = await Promise.allSettled(firewallTargets.map((t) => readFirewallSafe(client, t.serverId, t.mac)));
    for (let i = 0; i < fwResults.length; i++) {
      const r = fwResults[i];
      if (r.status === 'rejected') { firewallReadsFailed = true; continue; } // omit — keep previous rows for this interface
      const fw = r.value;
      if (fw === null) { firewallReadsFailed = true; continue; }
      for (const entry of policiesForInterface(fw, policyById)) {
        firewallRules.push(toUnifiedPolicyRow(entry.policy, firewallTargets[i].mac));
      }
    }
  }

  if (networks.length > 0) metrics['networks'] = networks;
  // Present-but-empty is authoritative ONLY when every read succeeded — a failed
  // read must not wipe previously ingested rules.
  if (!firewallReadsFailed) metrics['firewallRules'] = firewallRules;

  const health: Health = errors.length > 0 ? 'warning' : 'ok';
  if (errors.length > 0 && !('system.error' in metrics)) metrics['system.error'] = errors.slice(0, 3).join('; ');
  return { health, metrics, errors };
}

/** Firewall read with null-on-failure semantics. */
async function readFirewallSafe(client: ScpClient, serverId: number, mac: string): Promise<ScpServerFirewall | null> {
  try {
    return await client.getInterfaceFirewall(serverId, mac);
  } catch {
    return null;
  }
}

function summarizeIps(full: ScpServer | undefined): string {
  if (!full) return '';
  const v4 = (full.ipv4Addresses ?? []).map((a) => a.ip).filter(Boolean);
  const v6 = (full.ipv6Addresses ?? []).map((a) => a.networkPrefix).filter(Boolean);
  return [...v4, ...v6].slice(0, 4).join(', ');
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
