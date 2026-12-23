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
  /** Only return lines newer than this epoch-ms cursor (stdout time cursor;
   *  the collector persists it in app_log_cursors between polls). */
  sinceMs?: number;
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
  /** Read from this byte offset instead of the start (cursor continuation). */
  offset?: number;
  /** Inode the caller's offset was recorded against — a mismatch (rotation)
   *  makes the plugin restart from the beginning and report the new inode. */
  inode?: number;
}

export interface WorkloadFilesResult {
  content: string;
  truncated: boolean;
  /** Inode of the file the content came from (rotation detector). */
  inode?: number;
  /** Current file size in bytes (for the cursor bookkeeping). */
  size?: number;
  /** Byte offset to pass as `offset` on the next request (content.length from
   *  the read start, absolute within the file). */
  nextOffset?: number;
}

// ---------------------------------------------------------------------------
// Helpers — shared by the host plugins. The Engine API's
// GET /containers/{name}/json and SSH `docker inspect` return the SAME
// inspect document, and exec output needs one tail-preserving cap — so both
// live here (spec §7: extraction justified at docker + ix-truenas). Pure
// functions, unit-tested in workload.test.ts.
// ---------------------------------------------------------------------------

/**
 * Maps a docker-inspect document to the health engine's WorkloadResolveResult.
 * Throws on malformed input (plugin routes map the throw to 404/502); absent
 * or wrongly-shaped Networks/Ports/Mounts are tolerated (→ empty arrays).
 *
 * Emit forms, pinned by the unit tests:
 * - ips: legacy NetworkSettings.IPAddress + each Networks[*].IPAddress +
 *   each Networks[*].IPAMConfig.IPv4Address/IPv6Address — non-empty only,
 *   deduped, first-seen order.
 * - ports: published HostPort strings only ("8080" — plain port, no IP or
 *   protocol suffix); empty/unpublished entries skipped, deduped.
 * - volumeMounts: Mounts[] → { source, destination, mode? }; entries with
 *   empty/non-string Source or Destination skipped; mode omitted when empty.
 */
export function parseDockerInspect(json: unknown): WorkloadResolveResult {
  if (!json || typeof json !== 'object' || Array.isArray(json)) {
    throw new Error('docker inspect: expected a JSON object');
  }
  const doc = json as Record<string, unknown>;
  if (typeof doc.Id !== 'string' || doc.Id === '') {
    throw new Error('docker inspect: missing container Id');
  }

  const asRecord = (v: unknown): Record<string, unknown> =>
    v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};

  // IPs: legacy + per-network + IPAM statics, deduped, first-seen order.
  const ips: string[] = [];
  const pushIp = (v: unknown): void => {
    if (typeof v === 'string' && v !== '' && !ips.includes(v)) ips.push(v);
  };
  const ns = asRecord(doc.NetworkSettings);
  pushIp(ns.IPAddress);
  for (const net of Object.values(asRecord(ns.Networks))) {
    const n = asRecord(net);
    pushIp(n.IPAddress);
    const ipam = asRecord(n.IPAMConfig);
    pushIp(ipam.IPv4Address);
    pushIp(ipam.IPv6Address);
  }

  // Ports: published HostPort strings only — unpublished entries carry an
  // empty HostPort and are skipped (the health engine probes host-published
  // ports from its own vantage point).
  const ports: string[] = [];
  for (const bindings of Object.values(asRecord(ns.Ports))) {
    if (!Array.isArray(bindings)) continue;
    for (const b of bindings) {
      const hp = asRecord(b).HostPort;
      if (typeof hp === 'string' && hp !== '' && !ports.includes(hp)) ports.push(hp);
    }
  }

  // Mounts: host source → in-workload destination (+ mode when reported).
  const volumeMounts: WorkloadResolveResult['volumeMounts'] = [];
  if (Array.isArray(doc.Mounts)) {
    for (const m of doc.Mounts) {
      const mount = asRecord(m);
      const source = typeof mount.Source === 'string' ? mount.Source : '';
      const destination = typeof mount.Destination === 'string' ? mount.Destination : '';
      if (source === '' || destination === '') continue;
      const entry: { source: string; destination: string; mode?: string } = { source, destination };
      if (typeof mount.Mode === 'string' && mount.Mode !== '') entry.mode = mount.Mode;
      volumeMounts.push(entry);
    }
  }

  return { ips, ports, volumeMounts, containerId: doc.Id };
}

/**
 * Tail-preserving output cap: keeps the LAST `maxBytes` bytes of `text` (the
 * tail of command output — recent log lines / the final error — is the
 * useful part). Byte-exact on UTF-8; a multi-byte char split at the cut
 * boundary decodes to a leading U+FFFD, which is stripped. Non-positive or
 * non-finite caps clamp to empty output.
 */
export function capOutput(text: string, maxBytes: number): { text: string; truncated: boolean } {
  if (text === '') return { text: '', truncated: false };
  const cap = Number.isFinite(maxBytes) ? Math.max(0, Math.floor(maxBytes)) : 0;
  const bytes = Buffer.from(text, 'utf8');
  if (bytes.length <= cap) return { text, truncated: false };
  let out = bytes.subarray(bytes.length - cap).toString('utf8');
  if (out.charCodeAt(0) === 0xfffd) out = out.slice(1); // split multi-byte char at the boundary
  return { text: out, truncated: true };
}