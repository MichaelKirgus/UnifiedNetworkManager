/**
 * Workload access contracts (capability 'workloadAccess') — the app-
 * observability layer's read surface. A host plugin (docker, ix-truenas,
 * generic-ssh) resolves a workload's v1 identity locator (device, pluginId,
 * container name) to what the health engine needs — IPs, ports, volume
 * mounts — and optionally executes READ-ONLY probes inside the workload's
 * network/mount context.
 *
 * v1 scope is CONTAINERS ONLY. All four primitives are typed here so the
 * wire shape is stable when logs/files land in Plan 3; a plugin's descriptor
 * says which ones its transport can actually serve, and the API gates on
 * `capabilities` + the descriptor before forwarding.
 *
 * No app image is ever modified: everything here is volume/host/sidecar-side
 * observation (binding constraint from the app-observability spec).
 */

/** What a plugin advertises in /discover as its `workloadAccess` block. */
export interface WorkloadAccessDescriptor {
  /** (device, pluginId, container name) → IPs/ports/volume mounts. */
  resolve: boolean;
  /** Bounded log tail — served from Plan 3; typed now for a stable wire shape. */
  logs: boolean;
  /** Filesystem read of known container paths — Plan 3. */
  files: boolean;
  /** READ-ONLY command execution inside the workload's context (opt-in,
   *  gated by the API's appExecHealthEnabled setting). */
  exec: boolean;
}

/** Resolve request body. `locator` is the plugin-side portion of the v1
 *  identity locator (device, pluginId, container name): the container name
 *  on the plugin's host. The API broker resolves the triple to the right
 *  plugin before forwarding. */
export interface WorkloadResolveRequestBody {
  /** Container name (docker) / workload name on the host. */
  locator: string;
}

/** What resolve returns — the health engine's inputs, nothing else. */
export interface WorkloadResolveResult {
  /** IP addresses the workload holds (any family). */
  ips: string[];
  /** Published host ports (string form — the exact emit form is pinned by
   *  the SDK parser tests + the plugin route tests). */
  ports: string[];
  /** Mounts visible to the workload (host source → in-workload destination). */
  volumeMounts: Array<{ source: string; destination: string; mode?: string }>;
  /** Docker container id when the transport has one (docker: inspect `Id`). */
  containerId?: string;
}

/** Exec request body — READ-ONLY probes only. `command` is an argv (not a
 *  shell string): no shell interpolation, matching the Docker Engine exec
 *  API's Cmd array. The broker caps command length; plugins enforce their
 *  own ceiling. */
export interface WorkloadExecRequestBody {
  /** Container name (the plugin-side locator; see WorkloadResolveRequestBody). */
  locator: string;
  /** Command argv — e.g. ['wget', '-qO-', 'http://localhost/health']. */
  command: string[];
  /** Hard timeout (ms); plugins clamp to their own ceiling. */
  timeoutMs?: number;
}

export interface WorkloadExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  /** True when output was cut at the plugin's ceiling. */
  truncated: boolean;
}

/** Log tail (Plan 3) — typed now, not served yet. */
export interface WorkloadLogsRequestBody {
  container: string;
  /** Max lines requested; plugins clamp. */
  tail?: number;
}

export interface WorkloadLogsResult {
  lines: string[];
  truncated: boolean;
}

/** Filesystem read (Plan 3) — typed now, not served yet. */
export interface WorkloadFilesRequestBody {
  container: string;
  /** Path inside the container's mount namespace (broker-allowlisted). */
  path: string;
  maxBytes?: number;
}

export interface WorkloadFilesResult {
  content: string;
  truncated: boolean;
}