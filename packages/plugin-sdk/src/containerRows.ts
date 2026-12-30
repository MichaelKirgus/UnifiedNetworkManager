/**
 * Shared container-row contract + compose-project grouping helpers — the ONE
 * implementation of the webapp `containers[]` / `images[]` inventory-metric row
 * shapes (docs/PLUGIN-DEVELOPMENT.md §5) and of the compose grouping rule:
 *
 *   one row per "App" = compose project (label com.docker.compose.project);
 *   non-compose containers each become their own single-container row.
 *
 * Extracted from the two mirrored plugin implementations:
 *   - plugins/docker/src/inventory.ts       (Engine API /containers/json)
 *   - plugins/generic-ssh/src/containers.ts (docker inspect over SSH)
 *
 * The two plugins read DIFFERENT raw docker shapes (Engine API list entries vs
 * `docker inspect` documents), so DockerContainerRaw / DockerImageRaw below are
 * the documented SUPERSET of both — each plugin's local raw type stays
 * structurally assignable to them. The one genuinely divergent pure helper —
 * per-container network-detail extraction — is injectable via
 * ContainerRowsOptions.netDetail so each plugin keeps its exact behavior:
 *   - engineApiNetDetail: IP from IPAMConfig statics / GlobalIPv6Address
 *     (plugins/docker's original behavior — the default).
 *   - inspectNetDetail:   IP from Networks[].IPAddress
 *     (plugins/generic-ssh's original behavior).
 * State handling is unified through stateOf(), which accepts BOTH the Engine
 * API string state and the inspect `{ Status }` object — identical to each
 * plugin's original behavior for its own data shape.
 *
 * NOT moved here (they diverge per plugin and stay plugin-local):
 * buildImageRows (the two implementations emit different `extra` contracts),
 * normalizeContainerRaw / imageCreatedAt (generic-ssh transport normalization),
 * and all SSH / Engine-API transport code.
 */

// --- Raw docker JSON shapes (superset of BOTH sources — defensive reads
//     everywhere: field sets vary by engine version, and a missing field must
//     never break a poll). ---------------------------------------------------

export interface DockerPort {
  IP?: string;
  PrivatePort?: number;
  PublicPort?: number | null;
  Type?: string;
}

export interface DockerNetworkEntry {
  MacAddress?: string;
  /** `docker inspect` (generic-ssh): the network's assigned IP. */
  IPAddress?: string;
  /** Engine API /containers/json (docker): static-IP config. */
  IPAMConfig?: { IPv4Address?: string; IPv6Address?: string };
  GlobalIPv6Address?: string;
}

export interface DockerNetworkSettings {
  Networks?: Record<string, DockerNetworkEntry>;
}

export interface DockerMount {
  Name?: string;
  Source?: string;
  Destination?: string;
  Mode?: string;
  Type?: string; // bind | volume | tmpfs
  RW?: boolean;
}

export interface DockerContainerRaw {
  Id?: string;
  /** Engine API (inspect): singular STRING. CLI `ps --format json`: array. */
  Name?: string;
  Names?: string[];
  Image?: string;
  /** Engine API list (docker): plain string. `docker inspect` (generic-ssh):
   *  an object with Status (+ StartedAt). Both are read via stateOf(). */
  State?: string | { Status?: string; StartedAt?: string };
  Status?: string;
  /** Top-level ISO start of the current run (newer Engine API versions; read
   *  defensively by startedAtOf). */
  StartedAt?: string;
  /** Exit code for exited containers (0 = clean). Absent while running. */
  ExitCode?: number;
  Ports?: DockerPort[];
  /** Engine API list: top-level labels. inspect: under Config.Labels. */
  Labels?: Record<string, string>;
  /** Engine API (inspect): labels live under Config.Labels; the image's
   *  EXPOSE declarations under Config.ExposedPorts ("80/tcp" → {}). Absent on
   *  Engine-API list payloads (no Config) — read defensively by exposedPortsOf. */
  Config?: { Labels?: Record<string, string>; ExposedPorts?: Record<string, unknown> };
  /** Engine API (inspect): published ports as "80/tcp" → bindings. */
  HostConfig?: { PortBindings?: Record<string, Array<{ HostIp?: string; HostPort?: string }>> };
  NetworkSettings?: DockerNetworkSettings;
  Mounts?: DockerMount[];
}

export interface DockerImageRaw {
  Id?: string; // sha256:<hex>
  /** `/images/json` (docker): string[] (["nginx:1.27", "<none>:<none>"]).
   *  `docker image inspect` (generic-ssh): null when untagged (dangling). */
  RepoTags?: string[] | null;
  RepoDigests?: string[];
  /** `/images/json` (docker): unix seconds. `docker image inspect`
   *  (generic-ssh): ISO-8601 string. */
  Created?: number | string;
  Size?: number;
  VirtualSize?: number;
  Containers?: number;
}

// --- UNM row shapes (mirror webapp/src/api/client.ts) -------------------------

export interface ContainerVolume {
  source: string;
  target?: string;
  mode?: 'ro' | 'rw';
}

/** Published port with the full host→container mapping (clone prefill). */
export interface PortMapping {
  hostPort: number;
  containerPort: number;
  protocol: 'tcp' | 'udp';
}

/** Per-container detail row for the expandable tree. */
export interface ContainerServiceDetail {
  service?: string | null;
  image?: string | null;
  state?: string | null;
  mac?: string | null;
  ip?: string | null;
  startedAt?: string | null;
  volumes?: ContainerVolume[];
  /** Container-side listen ports from the image EXPOSE (sorted, deduped;
   *  [] when the source data carries no Config). Always present. */
  exposedPorts: number[];
}

/** One UNM "App" row → `metrics['containers']`. */
export interface ContainerRow {
  name: string;
  state: string; // UPPERCASE — the API uppercases at ingest anyway
  image?: string | null;
  version?: string | null;
  upgradeAvailable?: boolean | null;
  startedAt?: string | null;
  extra?: Record<string, unknown>;
}

/** Historical plugins/generic-ssh name for the identical row shape — kept so
 *  both plugins can migrate without renaming call sites. */
export type UnmContainerRow = ContainerRow;

/** One row of the images inventory (shape consumed by the API's ingestInventory). */
export interface ImageRow {
  name: string;
  sizeBytes?: number | null;
  createdAt?: string | null;
  /** Plain Docker hosts do no registry checks — always null. */
  updateAvailable?: boolean | null;
  dangling?: boolean;
  extra?: Record<string, unknown>;
}

/** Historical plugins/generic-ssh name for the identical row shape. */
export type UnmImageRow = ImageRow;

// --- Compose project summary (device-page gauges, every poll) ------------------

/** Per-project detail for the compose summary. */
export interface ComposeProjectEntry {
  name: string;
  state: 'RUNNING' | 'STOPPED'; // RUNNING = at least one member container is running
  containers: number;
  runningContainers: number;
}

export interface ComposeProjectSummary {
  /** Distinct compose projects (label com.docker.compose.project). */
  total: number;
  /** Projects with at least one container currently running. */
  running: number;
  entries: ComposeProjectEntry[];
}

// --- Shared constants -----------------------------------------------------------

/** The compose-project label — the grouping key for "App" rows. */
export const COMPOSE_PROJECT_LABEL = 'com.docker.compose.project';

const MAC_RE = /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i;

// --- Pure helpers ---------------------------------------------------------------

/** Container display name — first of Names with the leading "/" stripped. */
export function containerName(c: DockerContainerRaw): string {
  const raw = Array.isArray(c.Names) && c.Names.length > 0 ? String(c.Names[0]) : '';
  return raw.replace(/^\/+/, '') || 'unknown';
}

/** Normalizes the two `State` shapes (Engine API string vs inspect object) to
 *  a lowercase state word. Identical to each plugin's original behavior for
 *  its own data shape (string in → toLowerCase; inspect object → Status). */
export function stateOf(c: DockerContainerRaw): string {
  const s = c.State;
  if (typeof s === 'string') return s.toLowerCase();
  if (s && typeof s === 'object' && typeof s.Status === 'string') return s.Status.toLowerCase();
  return '';
}

/** Go zero-time ("0001-01-01T00:00:00Z") and empty strings → null. */
export function cleanStartedAt(v: unknown): string | null {
  if (typeof v !== 'string' || !v) return null;
  if (v.startsWith('0001-')) return null; // Go zero time = never started
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : v;
}

/** ISO start of the current RUNNING period — read defensively from wherever an
 *  engine version puts it: top-level `StartedAt` (newer engines) or nested under
 *  a State object. Older engines expose neither → undefined, and UNM then
 *  tracks uptime itself from RUNNING state transitions at ingest. */
export function startedAtOf(c: DockerContainerRaw): unknown {
  const rec = c as Record<string, unknown>;
  if (typeof rec['StartedAt'] === 'string') return rec['StartedAt'];
  const s = rec['State'];
  if (s && typeof s === 'object') return (s as Record<string, unknown>)['StartedAt'];
  return undefined;
}

export interface ContainerNetDetail {
  ip?: string | null;
  mac?: string | null;
}

/** Per-container network-detail resolver (see ContainerRowsOptions.netDetail).
 *  First net with a real IP wins for ip+mac; else the first net that at least
 *  carries a MAC. The two exported resolvers differ ONLY in where the IP comes
 *  from — the MAC/fallback logic is identical in both plugins. */
export type ContainerNetDetailResolver = (c: DockerContainerRaw) => ContainerNetDetail;

/** Engine API /containers/json reader (plugins/docker's original): IP from
 *  static IPAMConfig or GlobalIPv6Address. */
export function engineApiNetDetail(c: DockerContainerRaw): ContainerNetDetail {
  const nets = c.NetworkSettings?.Networks ?? {};
  let fallbackMac: string | null = null;
  for (const entry of Object.values(nets)) {
    if (!entry) continue;
    const mac = typeof entry.MacAddress === 'string' && MAC_RE.test(entry.MacAddress) ? entry.MacAddress : null;
    if (!fallbackMac && mac) fallbackMac = mac;
    const ip = entry.IPAMConfig?.IPv4Address || entry.IPAMConfig?.IPv6Address || entry.GlobalIPv6Address || undefined;
    if (ip) return { ip, mac: mac ?? fallbackMac };
  }
  return { ip: null, mac: fallbackMac };
}

/** `docker inspect` reader (plugins/generic-ssh's original): IP from
 *  Networks[].IPAddress. */
export function inspectNetDetail(c: DockerContainerRaw): ContainerNetDetail {
  const nets = c.NetworkSettings?.Networks ?? {};
  let fallbackMac: string | null = null;
  for (const entry of Object.values(nets)) {
    if (!entry) continue;
    const mac = typeof entry.MacAddress === 'string' && MAC_RE.test(entry.MacAddress) ? entry.MacAddress : null;
    if (!fallbackMac && mac) fallbackMac = mac;
    const ip = entry.IPAddress || undefined;
    if (ip) return { ip, mac: mac ?? fallbackMac };
  }
  return { ip: null, mac: fallbackMac };
}

/** Volume mounts from Mounts[] — bind + named volumes only (tmpfs is noise). */
export function volumeMounts(c: DockerContainerRaw): ContainerVolume[] {
  const out: ContainerVolume[] = [];
  for (const m of c.Mounts ?? []) {
    if (!m || typeof m.Source !== 'string' || !m.Source) continue;
    if (m.Type && m.Type !== 'bind' && m.Type !== 'volume') continue; // skip tmpfs & friends
    const mode: 'ro' | 'rw' = typeof m.Mode === 'string' && m.Mode.includes('ro') ? 'ro' : 'rw';
    out.push({ source: m.Source, target: typeof m.Destination === 'string' ? m.Destination : undefined, mode });
  }
  return out;
}

/** Container-side listen ports from the image EXPOSE (`Config.ExposedPorts`
 *  keys like "80/tcp"). Ranges and malformed keys are skipped, never guessed.
 *  Absent on Engine-API list payloads (no Config) → []. Sorted, deduped. */
export function exposedPortsOf(c: DockerContainerRaw): number[] {
  const keys = Object.keys(c.Config?.ExposedPorts ?? {});
  const out = new Set<number>();
  for (const k of keys) {
    const port = k.split('/')[0];
    if (!port || port.includes('-')) continue;
    const n = Number(port);
    if (Number.isInteger(n) && n > 0 && n <= 65535) out.add(n);
  }
  return [...out].sort((a, b) => a - b);
}

/** Per-container detail row for the expandable tree. */
export function serviceDetail(c: DockerContainerRaw, netDetail: ContainerNetDetailResolver = engineApiNetDetail): ContainerServiceDetail {
  const { ip, mac } = netDetail(c);
  const image = typeof c.Image === 'string' && c.Image && c.Image !== '<none>' ? c.Image : null;
  return {
    service: containerName(c),
    image,
    state: stateOf(c) || null,
    ip: ip ?? null,
    mac: mac ?? null,
    startedAt: cleanStartedAt(startedAtOf(c)),
    volumes: volumeMounts(c),
    exposedPorts: exposedPortsOf(c),
  };
}

/** Aggregates an app-level state from its containers' Docker states. */
export function aggregateState(states: string[]): string {
  const has = (s: string) => states.includes(s);
  if (has('running')) return 'RUNNING';
  if (has('restarting')) return 'RESTARTING';
  if (has('paused')) return 'PAUSED';
  if (has('dead')) return 'ERROR';
  return 'STOPPED'; // exited | created | removing | unknown
}

/** Deduped port-mapping list (same triple keeps the first). */
export function dedupePortMappings(ms: PortMapping[]): PortMapping[] {
  const seen = new Set<string>();
  const out: PortMapping[] = [];
  for (const m of ms) {
    const k = `${m.hostPort}→${m.containerPort}/${m.protocol}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(m);
  }
  return out.sort((a, b) => a.hostPort - b.hostPort || a.containerPort - b.containerPort);
}

/** App-level deduped mount list (same source+target keeps the first). */
export function dedupeVolumes(vols: ContainerVolume[]): ContainerVolume[] {
  const seen = new Set<string>();
  const out: ContainerVolume[] = [];
  for (const v of vols) {
    const k = `${v.source}→${v.target ?? ''}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(v);
  }
  return out.sort((a, b) => a.source.localeCompare(b.source));
}

// --- Main mapping ----------------------------------------------------------------

export interface ContainerRowsOptions {
  /** Per-container network-detail extraction. Default: engineApiNetDetail
   *  (plugins/docker's behavior). Pass inspectNetDetail for `docker inspect`-
   *  sourced data (plugins/generic-ssh's behavior). */
  netDetail?: ContainerNetDetailResolver;
}

/** Groups raw containers by compose project and builds one UNM row per group. */
export function buildContainerRows(raw: DockerContainerRaw[], options: ContainerRowsOptions = {}): ContainerRow[] {
  const net = options.netDetail ?? engineApiNetDetail;
  const groups = new Map<string, DockerContainerRaw[]>();
  for (const c of raw) {
    if (!c || typeof c !== 'object') continue;
    const project = typeof c.Labels?.[COMPOSE_PROJECT_LABEL] === 'string' && c.Labels[COMPOSE_PROJECT_LABEL] ? c.Labels[COMPOSE_PROJECT_LABEL] : null;
    const key = project ?? `__single__:${containerName(c)}`;
    const list = groups.get(key);
    if (list) list.push(c);
    else groups.set(key, [c]);
  }

  const rows: ContainerRow[] = [];
  for (const [key, members] of groups) {
    const name = key.startsWith('__single__:') ? containerName(members[0]) : key;
    const sorted = [...members].sort((a, b) => containerName(a).localeCompare(containerName(b)));

    // Per-container detail for the tree.
    const containers: ContainerServiceDetail[] = sorted.map((c) => serviceDetail(c, net));

    // App-level aggregates.
    const states = sorted.map(stateOf);
    const state = aggregateState(states);

    const networks = new Map<string, { name: string }>();
    const ips = new Set<string>();
    const ports = new Set<number>();
    const exposedAll = new Set<number>();
    const portMappingsAll: PortMapping[] = [];
    const volumeMountsAll: ContainerVolume[] = [];
    for (const c of sorted) {
      for (const netName of Object.keys(c.NetworkSettings?.Networks ?? {})) networks.set(netName, { name: netName });
      const { ip } = net(c);
      if (ip) ips.add(ip);
      for (const p of c.Ports ?? []) {
        if (typeof p.PublicPort === 'number' && p.PublicPort > 0) ports.add(p.PublicPort);
        // Full host→container mapping — used by the webapp's clone/duplicate flow.
        if (typeof p.PublicPort === 'number' && p.PublicPort > 0 && typeof p.PrivatePort === 'number') {
          portMappingsAll.push({ hostPort: p.PublicPort, containerPort: p.PrivatePort, protocol: p.Type === 'udp' ? 'udp' : 'tcp' });
        }
      }
      for (const p of exposedPortsOf(c)) exposedAll.add(p);
      volumeMountsAll.push(...volumeMounts(c));
    }

    // App-level image/startedAt only for single-container rows (mirrors ix-truenas).
    const single = sorted.length === 1 ? serviceDetail(sorted[0], net) : null;
    const runningSingle = single && states.includes('running') ? single : null;

    rows.push({
      name,
      state,
      image: single?.image ?? null,
      startedAt: runningSingle ? runningSingle.startedAt : null,
      extra: {
        networks: [...networks.values()].sort((a, b) => a.name.localeCompare(b.name)),
        ips: [...ips].sort(),
        ports: [...ports].sort((a, b) => a - b),
        // Container-side image-EXPOSE ports — the health/metrics `{port}`
        // fallback when `ports` (published) is empty. Always present (may be
        // [] when the source data carries no Config, e.g. Engine-API lists).
        exposedPorts: [...exposedAll].sort((a, b) => a - b),
        portMappings: dedupePortMappings(portMappingsAll),
        containerCount: sorted.length,
        containers,
        volumeMounts: dedupeVolumes(volumeMountsAll),
      },
    });
  }

  return rows.sort((a, b) => a.name.localeCompare(b.name));
}

/** Groups the raw container list by its `com.docker.compose.project` label and
 *  summarizes each project's state — pure in-memory work over data /monitoring
 *  already fetches every poll (no extra Engine API calls). Standalone containers
 *  (no project label) are NOT projects and are excluded. State is read via
 *  stateOf() — identical to the docker plugin's original string check for
 *  Engine API data, and it also handles inspect `{ Status }` objects. */
export function summarizeComposeProjects(raw: DockerContainerRaw[]): ComposeProjectSummary {
  const groups = new Map<string, { total: number; running: number }>();
  for (const c of raw) {
    if (!c || typeof c !== 'object') continue;
    const project = typeof c.Labels?.[COMPOSE_PROJECT_LABEL] === 'string' && c.Labels[COMPOSE_PROJECT_LABEL] ? c.Labels[COMPOSE_PROJECT_LABEL] : null;
    if (!project) continue;
    const g = groups.get(project) ?? { total: 0, running: 0 };
    g.total++;
    if (stateOf(c) === 'running') g.running++;
    groups.set(project, g);
  }
  const entries: ComposeProjectEntry[] = [...groups.entries()]
    .map(([name, g]): ComposeProjectEntry => ({ name, state: g.running > 0 ? 'RUNNING' : 'STOPPED', containers: g.total, runningContainers: g.running }))
    .sort((a, b) => a.name.localeCompare(b.name));
  return { total: entries.length, running: entries.filter((e) => e.state === 'RUNNING').length, entries };
}
