/**
 * wireguardDiagnostics — pure join of configured WireGuard state with the
 * appliance's live runtime state (`wg show`), powering the
 * `wireguard.tunnel.diagnose` action.
 *
 * Firmware contract (OPNsense core 26.7, read from source — see
 * docs/superpowers/specs/2026-12-13-wireguard-diagnostics-design.md):
 *  - service/show    → searchRecordsetBase envelope `{rows: [...]}`; rows are
 *    enriched per-record by the firmware: `name`, `ifname`,
 *    `latest-handshake-age` (seconds | null), `latest-handshake-epoch` (a
 *    'Y-m-d H:i:s' STRING in appliance-local time — NOT an epoch integer,
 *    despite the name), `peer-status` (online when age ≤ 300 s, stale when
 *    > 300 s, offline when there is no handshake; firmware comment: "wg
 *    handshakes approx every 120s").
 *  - service/status  → `{status: running|stopped|disabled|unknown}`.
 *  - client/get      → peers keyed by uuid (Client.xml fields: enabled as
 *    '1'/'0' strings, name, pubkey, tunneladdress = AllowedIPs list,
 *    serveraddress, server = comma-separated parent uuids).
 *  - client/listServers → `{rows: [{uuid, name, …}]}`.
 *
 * Everything here is tolerant by necessity: appliance JSON is untyped, key
 * casing varies across firmware (hyphen vs underscore), and the four reads
 * degrade independently. Unknown shapes are REPORTED via findings — they are
 * never silently dropped and never faked as healthy.
 */

/** Mirror of the firmware's online threshold (ServiceController::showAction). */
export const WG_STALE_AFTER_S = 300;

export type WgPeerVerdict =
  | 'healthy'
  | 'stale'
  | 'no-handshake'
  | 'not-running'
  | 'disabled'
  | 'unconfigured';

export interface WgPublicRuntimeRow {
  if: string | null;
  ifname: string | null;
  endpoint: string | null;
  latestHandshakeAge: number | null;
  /** Firmware 'Y-m-d H:i:s' string (appliance-local time). */
  latestHandshakeEpoch: string | null;
  transferRx: number | null;
  transferTx: number | null;
  peerStatus: string | null;
}

export interface WgPeerDiagnostic {
  name: string | null;
  pubkey: string | null;
  verdict: WgPeerVerdict;
  /** Configured `enabled`; null when the peer comes from runtime state only. */
  enabled: boolean | null;
  /** Display list: resolved server names when available, else raw uuids. */
  servers: string[] | null;
  allowedIps: string[] | null;
  endpoint: string | null;
  runtime: WgPublicRuntimeRow[];
  notes: string[];
}

export interface WgInterfaceInfo {
  if: string | null;
  ifname: string | null;
  listenPort: number | null;
  publicKey: string | null;
}

export interface WgDiagnosticsSummary {
  configuredPeers: number;
  enabledPeers: number;
  healthy: number;
  stale: number;
  noHandshake: number;
  notRunning: number;
  disabled: number;
  unconfiguredRuntime: number;
}

export interface WgDiagnosticsResult {
  service: { status: string | null; message: string | null };
  findings: string[];
  peers: WgPeerDiagnostic[];
  interfaces: WgInterfaceInfo[];
  summary: WgDiagnosticsSummary;
}

export interface WgDiagnosticsInput {
  /** Parsed service/status body; null when the read failed. */
  serviceStatus: Record<string, unknown> | null;
  /** service/show rows; never null here (the action fails fast on a bad envelope). */
  runtimeRows: Record<string, unknown>[];
  /** client/get peers keyed by uuid; null when the read failed. */
  configuredPeers: Record<string, Record<string, unknown>> | null;
  /** uuid → server name; null when the read failed. */
  serverNames: Record<string, string> | null;
  /** Human-readable notes for failed/degraded reads (passed through to findings). */
  failures: string[];
}

// --- tolerant scalar extraction -----------------------------------------------

export function isRecord(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

function str(v: unknown): string | null {
  if (typeof v === 'string') return v.length > 0 ? v : null;
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  return null;
}

function pickStr(rec: Record<string, unknown>, ...keys: string[]): string | null {
  for (const k of keys) {
    const s = str(rec[k]);
    if (s !== null) return s;
  }
  return null;
}

/** Join-key normalisation: base64 keys can carry trailing whitespace from
 *  dump parsing on either side of the join; trim both, empty → null. */
function trimOrNull(s: string | null): string | null {
  return s !== null ? s.trim() || null : null;
}

function pickNum(rec: Record<string, unknown>, ...keys: string[]): number | null {
  for (const k of keys) {
    const v = rec[k];
    if (typeof v === 'number' && Number.isFinite(v)) return v;
    if (typeof v === 'string' && v.trim().length > 0) {
      const n = Number(v);
      if (Number.isFinite(n)) return n;
    }
  }
  return null;
}

/** Comma-separated string or array → trimmed non-empty string list, else null. */
function strList(v: unknown): string[] | null {
  if (Array.isArray(v)) {
    const out = v.filter((x): x is string => typeof x === 'string' && x.length > 0);
    return out.length > 0 ? out : null;
  }
  if (typeof v === 'string' && v.length > 0) {
    const parts = v.split(',').map((s) => s.trim()).filter((s) => s.length > 0);
    return parts.length > 0 ? parts : null;
  }
  return null;
}

// --- envelope extractors (firmware-version drift guards) ----------------------

/**
 * service/show payload → rows[]. Accepts the searchRecordsetBase envelope
 * `{rows: [...]}` and a bare array; returns null for anything else (the action
 * treats null as fatal — an unrecognisable runtime envelope is not guessable).
 */
export function extractShowRows(data: unknown): Record<string, unknown>[] | null {
  if (Array.isArray(data)) return data as Record<string, unknown>[];
  if (isRecord(data) && Array.isArray(data.rows)) return data.rows as Record<string, unknown>[];
  return null;
}

/**
 * client/get payload → peers keyed by uuid. Accepts a keyed record (the shape
 * the appliance returns), a `{rows: [...]}` search envelope, or a bare array;
 * returns null for non-object payloads (error strings et al.).
 */
export function extractKeyedPeers(data: unknown): Record<string, Record<string, unknown>> | null {
  if (!isRecord(data) && !Array.isArray(data)) return null;
  if (Array.isArray(data)) return keyBy(data);
  const obj = data as Record<string, unknown>;
  if (Array.isArray(obj.rows)) return keyBy(obj.rows as unknown[]);
  // Keyed record: keep object values (peer entries), skip envelope metadata.
  const out: Record<string, Record<string, unknown>> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (isRecord(v)) out[k] = v;
  }
  return out;
}

function keyBy(list: unknown[]): Record<string, Record<string, unknown>> {
  const out: Record<string, Record<string, unknown>> = {};
  list.forEach((e, i) => {
    if (isRecord(e)) {
      const k = str(e.uuid) ?? str(e.name) ?? String(i);
      out[k] = e;
    }
  });
  return out;
}

/** listServers payload → uuid → name map; `{}` when valid but empty, null when malformed. */
export function extractServerNames(data: unknown): Record<string, string> | null {
  if (!isRecord(data) && !Array.isArray(data)) return null;
  const rows = extractShowRows(data);
  if (rows !== null) {
    const out: Record<string, string> = {};
    for (const r of rows) {
      if (!isRecord(r)) continue;
      const u = str(r.uuid);
      const n = str(r.name);
      if (u !== null && n !== null) out[u] = n;
    }
    return out;
  }
  if (!isRecord(data)) return null;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(data)) {
    if (isRecord(v)) {
      const n = str(v.name);
      if (n !== null) out[k] = n;
    }
  }
  return out;
}

// --- row parsing ---------------------------------------------------------------

interface ParsedRow extends WgPublicRuntimeRow {
  type: string | null;
  name: string | null;
  publicKey: string | null;
  listenPort: number | null;
}

function parseRow(rec: Record<string, unknown>): ParsedRow {
  return {
    type: pickStr(rec, 'type'),
    if: pickStr(rec, 'if', 'interface'),
    ifname: pickStr(rec, 'ifname'),
    name: pickStr(rec, 'name'),
    publicKey: trimOrNull(pickStr(rec, 'public-key', 'public_key', 'pubkey')),
    endpoint: pickStr(rec, 'endpoint'),
    latestHandshakeAge: pickNum(rec, 'latest-handshake-age', 'latest_handshake_age'),
    // NOTE: the firmware sends a 'Y-m-d H:i:s' string here despite the name.
    latestHandshakeEpoch: pickStr(rec, 'latest-handshake-epoch', 'latest_handshake_epoch'),
    transferRx: pickNum(rec, 'transfer-rx', 'transfer_rx'),
    transferTx: pickNum(rec, 'transfer-tx', 'transfer_tx'),
    peerStatus: pickStr(rec, 'peer-status', 'peer_status'),
    listenPort: pickNum(rec, 'listen-port', 'listen_port'),
  };
}

function toPublic(row: ParsedRow): WgPublicRuntimeRow {
  return {
    if: row.if,
    ifname: row.ifname,
    endpoint: row.endpoint,
    latestHandshakeAge: row.latestHandshakeAge,
    latestHandshakeEpoch: row.latestHandshakeEpoch,
    transferRx: row.transferRx,
    transferTx: row.transferTx,
    peerStatus: row.peerStatus,
  };
}

/**
 * Server assignment display list. The live read hydrates a `servers` relation
 * `{ <server-uuid>: { selected: 0|1, value: <server-name> } }` (the same data
 * the OPNsense UI uses to pre-check instance assignment); the write path uses
 * the comma-separated `server` uuid field. Both are handled.
 */
function serverAssignment(
  p: Record<string, unknown>,
  serverNames: Record<string, string> | null,
): string[] | null {
  const rel = p.servers;
  if (isRecord(rel)) {
    const out: string[] = [];
    for (const [uuid, v] of Object.entries(rel)) {
      if (!isRecord(v)) continue;
      const selected = v.selected === 1 || v.selected === '1' || v.selected === true;
      if (!selected) continue;
      out.push(str(v.value) ?? serverNames?.[uuid] ?? uuid);
    }
    // An all-unselected relation is an inconsistent-but-possible shape: fall
    // through to the comma-separated `server` field rather than losing the
    // assignment information.
    if (out.length > 0) return out;
  }
  const list = strList(p.server) ?? strList(p.servers);
  if (list === null) return null;
  return serverNames !== null ? list.map((u) => serverNames[u] ?? u) : list;
}

/** Verdict for one runtime row: firmware peer-status when recognised, else age-derived. */
function verdictFromRow(row: ParsedRow, notes: string[]): WgPeerVerdict {
  if (row.peerStatus === 'online') return 'healthy';
  if (row.peerStatus === 'stale') return 'stale';
  if (row.peerStatus === 'offline') return 'no-handshake';
  if (row.peerStatus !== null) {
    notes.push(`unrecognised peer-status '${row.peerStatus}' — verdict derived from handshake age`);
  }
  if (row.latestHandshakeAge === null) return 'no-handshake';
  return row.latestHandshakeAge <= WG_STALE_AFTER_S ? 'healthy' : 'stale';
}

/** Best row for a (possibly multi-server) peer: the most recent handshake wins. */
function bestRow(rows: ParsedRow[]): ParsedRow {
  let best = rows[0];
  let bestAge = best.latestHandshakeAge;
  for (const r of rows.slice(1)) {
    if (r.latestHandshakeAge === null) continue;
    if (bestAge === null || r.latestHandshakeAge < bestAge) {
      best = r;
      bestAge = r.latestHandshakeAge;
    }
  }
  return best;
}

const SUMMARY_KEY: Record<WgPeerVerdict, keyof WgDiagnosticsSummary> = {
  healthy: 'healthy',
  stale: 'stale',
  'no-handshake': 'noHandshake',
  'not-running': 'notRunning',
  disabled: 'disabled',
  unconfigured: 'unconfiguredRuntime',
};

function displayName(name: string | null, pubkey: string | null, fallback: string): string {
  return name ?? (pubkey !== null && pubkey.length > 12 ? pubkey.slice(0, 12) : pubkey) ?? fallback;
}

// --- the mapper -----------------------------------------------------------------

export function buildWgDiagnostics(input: WgDiagnosticsInput): WgDiagnosticsResult {
  const findings: string[] = [...input.failures];

  // --- service block ---
  const serviceStatus = input.serviceStatus !== null ? pickStr(input.serviceStatus, 'status') : null;
  const serviceMessage = input.serviceStatus !== null ? pickStr(input.serviceStatus, 'message', 'msg') : null;
  if (serviceStatus === 'running') {
    // Expected state — no finding.
  } else if (serviceStatus === 'stopped') {
    findings.push('WireGuard service is stopped — no runtime tunnel state is expected');
  } else if (serviceStatus === 'disabled') {
    findings.push('WireGuard service is disabled in the appliance configuration');
  } else if (serviceStatus === 'unknown') {
    findings.push('WireGuard service status could not be classified by the appliance');
  } else if (serviceStatus !== null) {
    findings.push(`unrecognised WireGuard service status '${serviceStatus}' — passed through uninterpreted`);
  } else if (input.serviceStatus !== null) {
    findings.push('WireGuard service status field missing from the response — see failure notes');
  } else {
    findings.push('WireGuard service status unavailable — see failure notes');
  }

  // --- split runtime rows ---
  const rows = input.runtimeRows.map(parseRow);
  const peerRows = rows.filter((r) => r.type === 'peer');
  const interfaceRows = rows.filter((r) => r.type === 'interface');
  const unknownRows = rows.filter((r) => r.type !== 'peer' && r.type !== 'interface');
  if (unknownRows.length > 0) {
    findings.push(`${unknownRows.length} runtime row(s) with unrecognised type — reported, not interpreted`);
  }
  const unattributable = peerRows.filter((r) => r.publicKey === null);
  if (unattributable.length > 0) {
    findings.push(
      `${unattributable.length} runtime peer row(s) carry no public-key — cannot be attributed to a configured peer`,
    );
  }

  const interfaces: WgInterfaceInfo[] = interfaceRows.map((r) => ({
    if: r.if,
    ifname: r.ifname,
    listenPort: r.listenPort,
    publicKey: r.publicKey,
  }));
  if (serviceStatus === 'running' && interfaceRows.length === 0) {
    findings.push(
      'WireGuard service reports as running but no WireGuard interfaces are up — configuration may not be applied',
    );
  }

  // --- group runtime peer rows by public key ---
  const byPubkey = new Map<string, ParsedRow[]>();
  for (const r of peerRows) {
    if (r.publicKey === null) continue;
    const list = byPubkey.get(r.publicKey);
    if (list) list.push(r);
    else byPubkey.set(r.publicKey, [r]);
  }

  const peers: WgPeerDiagnostic[] = [];
  const summary: WgDiagnosticsSummary = {
    configuredPeers: 0,
    enabledPeers: 0,
    healthy: 0,
    stale: 0,
    noHandshake: 0,
    notRunning: 0,
    disabled: 0,
    unconfiguredRuntime: 0,
  };
  const count = (v: WgPeerVerdict) => {
    summary[SUMMARY_KEY[v]] += 1;
  };

  if (input.configuredPeers !== null) {
    const matched = new Set<string>();
    for (const [uuid, p] of Object.entries(input.configuredPeers)) {
      if (!isRecord(p)) continue;
      summary.configuredPeers += 1;
      const name = pickStr(p, 'name');
      const pubkey = trimOrNull(pickStr(p, 'pubkey', 'public-key', 'public_key'));
      const enabled = p.enabled === '1' || p.enabled === 1 || p.enabled === true;
      if (enabled) summary.enabledPeers += 1;
      const serverDisplay = serverAssignment(p, input.serverNames);
      const allowedIps = strList(p.tunneladdress) ?? strList(p.allowedips) ?? strList(p.allowed_ips);
      const endpoint = pickStr(p, 'serveraddress', 'endpoint');
      const rowsForPeer = pubkey !== null ? byPubkey.get(pubkey) ?? [] : [];
      if (pubkey !== null) matched.add(pubkey);

      const notes: string[] = [];
      let verdict: WgPeerVerdict;
      if (!enabled) {
        verdict = 'disabled';
        if (rowsForPeer.length > 0) {
          notes.push('disabled in configuration but has runtime state — config/runtime drift');
          findings.push(
            `peer '${displayName(name, pubkey, uuid)}': disabled in configuration but has runtime state — config/runtime drift`,
          );
        }
      } else if (rowsForPeer.length === 0) {
        verdict = 'not-running';
      } else {
        verdict = verdictFromRow(bestRow(rowsForPeer), notes);
        const trafficKnown = rowsForPeer.some((r) => r.transferRx !== null || r.transferTx !== null);
        const totalTraffic = rowsForPeer.reduce((acc, r) => acc + (r.transferRx ?? 0) + (r.transferTx ?? 0), 0);
        if (trafficKnown && totalTraffic === 0) {
          notes.push('no traffic since service start (rx+tx = 0)');
        }
      }

      const label = displayName(name, pubkey, uuid);
      if (verdict === 'stale') {
        const best = bestRow(rowsForPeer);
        const agePart =
          best.latestHandshakeAge !== null
            ? ` — last seen ${best.latestHandshakeAge}s ago (> ${WG_STALE_AFTER_S}s)`
            : '';
        findings.push(
          `peer '${label}'${best.ifname !== null ? ` (${best.ifname})` : ''}: stale handshake${agePart}`,
        );
      } else if (verdict === 'no-handshake') {
        findings.push(
          `peer '${label}': no handshake recorded — tunnel has never come up (check endpoint, PSK and AllowedIPs on both sides)`,
        );
      } else if (verdict === 'not-running') {
        const assign =
          serverDisplay !== null && serverDisplay.length > 0
            ? ` assigned to '${serverDisplay.join("', '")}'`
            : '';
        findings.push(
          `peer '${label}': no runtime state${assign} — interface not running (service stopped or configuration not applied)`,
        );
      }

      peers.push({
        name: name ?? rowsForPeer[0]?.name ?? null,
        pubkey,
        verdict,
        enabled,
        servers: serverDisplay,
        allowedIps,
        endpoint: endpoint ?? rowsForPeer[0]?.endpoint ?? null,
        runtime: rowsForPeer.map(toPublic),
        notes,
      });
      count(verdict);
    }

    // --- drift: runtime peers matching no configured peer ---
    for (const [pubkey, rows2] of byPubkey) {
      if (matched.has(pubkey)) continue;
      const best = bestRow(rows2);
      const runtimeName = rows2.find((r) => r.name !== null)?.name ?? null;
      const label = displayName(runtimeName, pubkey, pubkey);
      peers.push({
        name: runtimeName,
        pubkey,
        verdict: 'unconfigured',
        enabled: null,
        servers: null,
        allowedIps: null,
        endpoint: best.endpoint,
        runtime: rows2.map(toPublic),
        notes: [
          'no configured peer matches this runtime public key — staged changes may not be applied (service/reconfigure), or the peer was deleted from the configuration',
        ],
      });
      count('unconfigured');
      findings.push(`runtime peer '${label}' has no configured entry — config/runtime drift`);
    }
  } else {
    // --- runtime-only mode (configured list unavailable) ---
    for (const [pubkey, rows2] of byPubkey) {
      const notes = ['configured list unavailable — verdict reflects runtime state only'];
      const best = bestRow(rows2);
      const verdict = verdictFromRow(best, notes);
      const runtimeName = rows2.find((r) => r.name !== null)?.name ?? null;
      // Degraded mode still reports unhealthy peers in findings — an operator
      // reading only findings must not miss a broken tunnel.
      const label = displayName(runtimeName, pubkey, pubkey);
      if (verdict === 'stale') {
        const agePart =
          best.latestHandshakeAge !== null
            ? ` — last seen ${best.latestHandshakeAge}s ago (> ${WG_STALE_AFTER_S}s)`
            : '';
        findings.push(
          `peer '${label}'${best.ifname !== null ? ` (${best.ifname})` : ''}: stale handshake${agePart}`,
        );
      } else if (verdict === 'no-handshake') {
        findings.push(
          `peer '${label}': no handshake recorded — tunnel has never come up (check endpoint, PSK and AllowedIPs on both sides)`,
        );
      }
      peers.push({
        name: runtimeName,
        pubkey,
        verdict,
        enabled: null,
        servers: null,
        allowedIps: null,
        endpoint: best.endpoint,
        runtime: rows2.map(toPublic),
        notes,
      });
      count(verdict);
    }
  }

  return {
    service: { status: serviceStatus, message: serviceMessage },
    findings,
    peers,
    interfaces,
    summary,
  };
}
