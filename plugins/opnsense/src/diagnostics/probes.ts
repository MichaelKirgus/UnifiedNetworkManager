/**
 * Diagnostics probe runners (diagnostics Task 2: ping; Task 3 adds the
 * synchronous runners port-check, traceroute, dns-check and route-lookup;
 * Task 4 adds the capture runner).
 *
 * runPing drives the firmware's persistent ping job (references/
 * PingController.php + references/scripts_interfaces_ping.py): create →
 * start → poll search_jobs until `count` echoes have arrived (or the
 * deadline hits) → stop → remove. The job is removed on EVERY exit path
 * (finally) — a leaked job keeps pinging the target from the appliance.
 *
 * The Task 3 runners are synchronous one-shot calls: the firmware controller
 * validates the model, runs `configdpRun` to completion INSIDE the HTTP
 * request and answers {result:'ok', response: <script JSON>} — no job
 * lifecycle, no uuid (references/PortprobeController.php,
 * TracerouteController.php, DnsDiagnosticsController.php all extend
 * ApiMutableModelControllerBase and override setAction the same way).
 *
 * Stats arrive as structured JSON parsed by the firmware scripts, not as raw
 * stdout text — so these runners map fields instead of parsing prose.
 * Row/envelope shapes are script-derived until Task 6 confirms them live;
 * anything unrecognisable surfaces as JobError, never a silent empty result.
 */

import type { AxiosInstance } from 'axios'
import type {
  DiagnosticsPingResult,
  DiagnosticsDnsCheckParams,
  DiagnosticsDnsCheckResult,
  DiagnosticsPortCheckParams,
  DiagnosticsPortCheckResult,
  DiagnosticsRouteLookupParams,
  DiagnosticsRouteLookupResult,
  DiagnosticsTracerouteHop,
  DiagnosticsTracerouteParams,
  DiagnosticsTracerouteResult,
} from '@unm/plugin-sdk'
import { post, type OpnsenseApiResult } from '../client/http'
import { getArpTable, getNdpTable } from '../client/diagnostics'
import { bodySummary, createJobOps, extractRows, pollUntil, jobFailure, JobError } from './jobs'

/**
 * Default echo count. Mirrors generic-ssh: its diagnostics routes pass the
 * request params straight through, so the effective default is the SDK's
 * validateDiagnosticsRequest default (packages/plugin-sdk/src/diagnostics.ts:
 * `count: p.count ?? 4`). runPing applies the same default for direct callers.
 */
const DEFAULT_PING_COUNT = 4

/** Deadline when the request carries none — the SDK's ping defaultTimeoutMs. */
const DEFAULT_PING_DEADLINE_MS = 30_000

/** search_jobs poll interval (fixed by the diagnostics plan). */
const PING_POLL_INTERVAL_MS = 2_000

const CONTROLLER = 'ping'
const NODE = 'ping'

/** IPv6 literals contain ':'; hostnames and IPv4 literals never do. */
function isIPv6Literal(host: string): boolean {
  return host.includes(':')
}

/** Device stat → number|undefined (JSON numbers; numeric strings defensively). */
function asNumber(v: unknown): number | undefined {
  if (typeof v === 'number' && Number.isFinite(v)) return v
  if (typeof v === 'string' && v.trim() !== '') {
    const n = Number(v)
    if (Number.isFinite(n)) return n
  }
  return undefined
}

/**
 * First percentage number in a device loss string. The firmware emits two
 * shapes (references/scripts_interfaces_ping.py): the IPv4 branch computes
 * "%0.2f %%" ("25.00 %"), the IPv6 branch takes the summary-line token as-is
 * ("0.0%"). Exact live format is confirmed in Task 6.
 */
function parseLossPercent(loss: unknown): number | undefined {
  if (typeof loss !== 'string') return undefined
  const m = /(-?\d+(?:\.\d+)?)\s*%/.exec(loss)
  if (m === null) return undefined
  const n = Number(m[1])
  return Number.isFinite(n) ? n : undefined
}

function round2(n: number): number {
  return Math.round(n * 100) / 100
}

function clampPercent(n: number): number {
  return Math.min(100, Math.max(0, n))
}

/**
 * True when the row carries at least one measurement. A freshly started job
 * reports every stat as null until the first echo is parsed; such a row must
 * not masquerade as a (zero) measurement at the deadline.
 */
function hasMeasurements(row: Record<string, unknown>): boolean {
  return ['send', 'received', 'min', 'avg', 'max', 'std-dev'].some((key) => asNumber(row[key]) !== undefined)
}

/**
 * Map one job row onto the SDK result type. sent/received verbatim; avg/jitter
 * null when the device has no measurement; lossPercent from the device loss
 * string, falling back to (sent − received) / sent × 100 when it is missing
 * or unparsable (the SDK's parsePingOutput uses the same fallback).
 */
function mapPingResult(row: Record<string, unknown> | undefined, requestedCount: number): DiagnosticsPingResult {
  if (row === undefined || !hasMeasurements(row)) {
    // Deadline without any measurement — mirrors generic-ssh's timeout shape
    // (lossPercent 100, sent = requested count, received 0, error set).
    return {
      reachable: false,
      avgMs: null,
      jitterMs: null,
      lossPercent: 100,
      sent: requestedCount,
      received: 0,
      error: 'ping deadline exceeded',
    }
  }
  const sent = asNumber(row['send']) ?? 0
  const received = asNumber(row['received']) ?? 0
  const parsed = parseLossPercent(row['loss'])
  const lossPercent =
    parsed !== undefined ? parsed : sent > 0 ? ((sent - received) / sent) * 100 : received > 0 ? 0 : 100
  return {
    reachable: received > 0,
    avgMs: asNumber(row['avg']) ?? null,
    jitterMs: asNumber(row['std-dev']) ?? null,
    lossPercent: clampPercent(round2(lossPercent)),
    sent,
    received,
  }
}

/**
 * Ping `host` from the appliance and return the structured result.
 *
 * Flow: validate host → create the ping job {hostname, fam, interval: 1} →
 * start → poll search_jobs until the row for this uuid shows received ≥ count
 * (or the deadline passes) → stop → remove in finally. The fam field is
 * auto-detected (IPv6 literal → ip6, else ip); the model also accepts it
 * explicitly, but auto-detection keeps the caller surface minimal.
 *
 * Errors: JobError for device-side failures (routes map it); transport errors
 * (axios) propagate unchanged. A deadline without measurements is NOT an
 * error throw — it returns the typed result with error: 'ping deadline
 * exceeded' (partial measurements, if any, are reported as the result).
 */
export async function runPing(
  client: AxiosInstance,
  params: { host: string; count?: number; timeoutMs?: number },
): Promise<DiagnosticsPingResult> {
  // Defence in depth — the route validates via the SDK before calling.
  const host = typeof params.host === 'string' ? params.host.trim() : ''
  if (host === '') {
    throw new JobError('ping: host is required')
  }

  const count = params.count ?? DEFAULT_PING_COUNT
  const deadlineMs = params.timeoutMs ?? DEFAULT_PING_DEADLINE_MS
  const fam = isIPv6Literal(host) ? 'ip6' : 'ip'

  const jobs = createJobOps(client)
  // create() runs before the try: if set/ fails the device never generated a
  // uuid, so there is no job to clean up (and nothing to remove).
  const uuid = await jobs.create(CONTROLLER, NODE, { hostname: host, fam, interval: 1 })

  // Last row seen for this job — the deadline path reports partial stats from it.
  let lastRow: Record<string, unknown> | undefined
  try {
    await jobs.start(CONTROLLER, uuid)
    const completed = await pollUntil(
      async () => {
        const rows = await jobs.search(CONTROLLER)
        const mine = rows.find((row) => row['id'] === uuid)
        if (mine !== undefined) lastRow = mine
        return rows
      },
      (rows) => {
        const mine = rows.find((row) => row['id'] === uuid)
        if (mine === undefined) return undefined
        const received = asNumber(mine['received']) ?? 0
        return received >= count ? mine : undefined
      },
      { deadlineMs, intervalMs: PING_POLL_INTERVAL_MS },
    )
    await jobs.stop(CONTROLLER, uuid)
    return mapPingResult(completed ?? lastRow, count)
  } finally {
    // Job hygiene: a leaked job = persistent ping load on the appliance.
    // R-T2: cleanup must never mask the primary outcome — a failing remove
    // surfaces as a warning and the ping result/error stands (the capture
    // runner's finally follows the same discipline).
    try {
      await jobs.remove(CONTROLLER, uuid)
    } catch (err) {
      console.warn(
        `[opnsense] ping job ${uuid} cleanup failed: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
  }
}

// =================================================================================================
// Task 3 — synchronous runners: port-check, traceroute, dns-check, route-lookup
// =================================================================================================

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/**
 * Fixed call budget for the portprobe set/ call (plan Task 3): the firmware
 * script runs `nc -w 10` to completion inside the HTTP request and the model
 * exposes no timeout field, so the axios timeout is the device bound plus
 * margin. params.timeoutMs is accepted (SDK shape) but not forwarded — the
 * device-side timeout is fixed.
 */
const PORTPROBE_CALL_TIMEOUT_MS = 15_000

/**
 * Unwrap one synchronous diagnostics set/ response into the firmware script's
 * JSON payload. On validation failure the base controller answers
 * {result:'failed', ...messages}; on success the subclass overrides result to
 * 'ok' and attaches `response` — json_decode of the script output, which is
 * null when the script printed nothing parsable. Everything else (non-2xx,
 * a missing/blank payload) is a device-side failure → JobError; transport
 * errors never reach here (axios throws through the post() helper).
 */
function syncSetPayload(operation: string, result: OpnsenseApiResult<unknown>): Record<string, unknown> {
  if (!result.ok) throw jobFailure(operation, result)
  if (isRecord(result.data) && result.data.result === 'ok') {
    if (isRecord(result.data.response)) return result.data.response
    throw new JobError(
      `OPNsense ${operation} reported success but carried no script payload: ${bodySummary(result.data)}`,
    )
  }
  throw jobFailure(operation, result)
}

/**
 * TCP port check `host:port` from the appliance.
 *
 * The firmware portprobe (references/PortprobeController.php +
 * scripts_interfaces_portprobe.py) runs `nc -4|-6 -v -w 10 [-z] <host> <port>`
 * synchronously and reports nc's stderr as `message`. R-T3 rules:
 *   - TCP only — the route 400s `udp` before calling; this runner answers udp
 *     with an honest typed error as defence in depth (never faked);
 *   - open = the nc success marker (/succeeded/i — netcat.c prints
 *     "Connection to <host> <port> port [<proto>/<svc>] succeeded!" under -v,
 *     which the script always passes); connection refused is a definitive
 *     negative → open:false with NO error; timeout/unreachable and any
 *     unrecognised device text → open:false WITH the device's message;
 *   - latencyMs is always null — nc reports no timing (documented limitation).
 *
 * showtext: 0 keeps the script in -z scan mode (it appends -z when showtext
 * != '1'); the brief's showtext: 1 would leave nc in interactive readwrite,
 * idling for the full -w 10 on every OPEN port (netcat.c readwrite() polls
 * with the -w timeout) — the success marker prints in both modes, so scan
 * mode loses nothing. Deviation noted in the task report; Task 6 confirms.
 *
 * Errors: JobError for device-side failures (routes map it); transport errors
 * (axios) propagate unchanged.
 */
export async function runPortCheck(
  client: AxiosInstance,
  params: DiagnosticsPortCheckParams,
): Promise<DiagnosticsPortCheckResult> {
  // Defence in depth — the route validates via the SDK before calling.
  const host = typeof params.host === 'string' ? params.host.trim() : ''
  if (host === '') {
    throw new JobError('port-check: host is required')
  }
  const port = params.port
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new JobError(`port-check: port must be an integer between 1 and 65535 (got ${String(params.port)})`)
  }
  // R-T3 defence in depth: the firmware probe is TCP-only (the script never
  // passes nc's -u flag). The route 400s udp first; if one ever arrives here
  // anyway, answer honestly instead of probing TCP and lying about it.
  if (params.protocol === 'udp') {
    return { host, port, protocol: 'udp', open: false, latencyMs: null, error: 'OPNsense portprobe is TCP-only' }
  }

  const ipproto = isIPv6Literal(host) ? 'inet6' : 'inet'
  const result = await post(
    client,
    '/api/diagnostics/portprobe/set/',
    { portprobe: { settings: { hostname: host, port, ipproto, showtext: 0 } } },
    { timeoutMs: PORTPROBE_CALL_TIMEOUT_MS },
  )
  const response = syncSetPayload('portprobe set', result)

  const message = typeof response.message === 'string' ? response.message.trim() : ''
  if (message === '') {
    // nc -v always prints to stderr (success marker or warn()); an empty
    // message means the probe did not really run — surface it, never guess.
    throw new JobError(
      `OPNsense portprobe set returned an unrecognisable probe result: ${bodySummary(response)}`,
    )
  }
  if (/succeeded/i.test(message)) {
    return { host, port, protocol: 'tcp', open: true, latencyMs: null }
  }
  if (/refused/i.test(message)) {
    // Connection refused = a definitive negative answer (the host answered),
    // not a failure — R-T3: open:false with no error.
    return { host, port, protocol: 'tcp', open: false, latencyMs: null }
  }
  // Timeout ("Operation timed out" from the -w 10 connect poll), unreachable,
  // DNS failure, or any other unrecognised device text: the check could not
  // get a definitive answer — open:false with the device's own words (fail
  // loudly, never guess).
  return { host, port, protocol: 'tcp', open: false, latencyMs: null, error: message }
}

/**
 * Fixed call budget for the traceroute set/ call (plan Task 3): the firmware
 * script kills traceroute at its own 20s budget, so 30s leaves room for the
 * POST round-trip. params.maxHops/timeoutMs are accepted but NOT forwarded —
 * the model exposes no max-hops or timeout field (documented limitation).
 */
const TRACEROUTE_CALL_TIMEOUT_MS = 30_000

/**
 * Map one firmware traceroute row to a hop.
 *
 * rttMs mirrors generic-ssh parseTracerouteHop exactly: numeric `N ms` tokens
 * in order (star markers and !-annotations never match the token rule), 0
 * samples → {ip:null, rttMs:null} (a hop that never replied), 1 → [t,t,t], 2
 * → [t0,t1,t1], ≥3 → [t0,t1,t2]. ip prefers the script's `address` field (the
 * parenthesised form of the reply), falls back to `host`; a '*' host (all-star
 * hop — only reachable with -q > 1, which the REST path never sets) never
 * surfaces as an IP.
 */
function mapTracerouteRow(row: Record<string, unknown>): DiagnosticsTracerouteHop {
  const ttl = Number.parseInt(String(row.ttl ?? ''), 10)
  if (!Number.isFinite(ttl)) {
    throw new JobError(`OPNsense traceroute set returned an unrecognisable hop row: ${bodySummary(row)}`)
  }
  const probes = typeof row.probes === 'string' ? row.probes : ''
  const times: number[] = []
  for (const m of probes.matchAll(/(\d+(?:\.\d+)?)\s*ms/g)) {
    times.push(Number.parseFloat(m[1]))
  }
  if (times.length === 0) {
    return { hop: ttl, ip: null, rttMs: null }
  }
  const address = typeof row.address === 'string' ? row.address.trim() : ''
  const hostRaw = typeof row.host === 'string' ? row.host.trim() : ''
  const host = hostRaw === '*' ? '' : hostRaw
  const ip = address || host || null
  const t0 = times[0] as number
  const t1 = times[1] as number
  const tuple: [number, number, number] =
    times.length === 1 ? [t0, t0, t0] : times.length === 2 ? [t0, t1, t1] : [t0, t1, times[2] as number]
  return { hop: ttl, ip, rttMs: tuple }
}

/**
 * Traceroute `target` from the appliance.
 *
 * The firmware traceroute (references/TracerouteController.php +
 * scripts_interfaces_traceroute.py) runs `/usr/sbin/traceroute -a -w 2 -q 1
 * [-I] <target>` (UDP probes by default), parses rows {ttl, AS, host, address,
 * probes} and answers inline — the script kills the trace at its own 20s
 * budget and reports the partial rows plus error:'timeout reached'.
 *
 * completed = !error && hops.length > 0 — with the script's fixed -q 1 every
 * emitted row is a responding hop (all-star lines are dropped by the script
 * itself), so "hops present" coincides with generic-ssh's "last hop
 * answered"; its budget-reached clause is unusable without a max-hops field.
 *
 * The script's `notice` channel always carries the traceroute run header
 * (FreeBSD prints it to stderr), so it is dropped, never mapped to error.
 *
 * Errors: JobError for device-side failures (routes map it); transport errors
 * (axios) propagate unchanged.
 */
export async function runTraceroute(
  client: AxiosInstance,
  params: DiagnosticsTracerouteParams,
): Promise<DiagnosticsTracerouteResult> {
  const target = typeof params.target === 'string' ? params.target.trim() : ''
  if (target === '') {
    throw new JobError('traceroute: target is required')
  }

  const ipproto = isIPv6Literal(target) ? 'inet6' : 'inet'
  const result = await post(
    client,
    '/api/diagnostics/traceroute/set/',
    { traceroute: { settings: { hostname: target, ipproto, protocol: 'udp' } } },
    { timeoutMs: TRACEROUTE_CALL_TIMEOUT_MS },
  )
  const response = syncSetPayload('traceroute set', result)

  if (!Array.isArray(response.rows)) {
    throw new JobError(`OPNsense traceroute set returned an unrecognisable response: ${bodySummary(response)}`)
  }
  const hops = response.rows.map((row) => {
    if (!isRecord(row)) {
      throw new JobError(`OPNsense traceroute set returned an unrecognisable hop row: ${bodySummary(row)}`)
    }
    return mapTracerouteRow(row)
  })

  const error = typeof response.error === 'string' && response.error !== '' ? response.error : undefined
  const out: DiagnosticsTracerouteResult = { target, completed: !error && hops.length > 0, hops }
  if (error !== undefined) out.error = error
  return out
}

/**
 * Fixed call budget for the dns set/ call (plan Task 3): query_dns.py runs
 * one drill per type (A,AAAA,MX,TXT) sequentially inside the HTTP request;
 * 10s covers four sub-second queries plus the round-trip. params.timeoutMs is
 * accepted but not forwarded — the model exposes no timeout field.
 */
const DNS_CALL_TIMEOUT_MS = 10_000

/**
 * Pull addresses out of a drill answer list: only `name ttl IN <A|AAAA>
 * value` lines contribute (CNAME lines ride along in the ANSWER section of an
 * A query and their trailing token is a name, not an address). Whitespace-
 * agnostic; the value is the last token of the line.
 */
function extractAnswerAddresses(answers: unknown): string[] {
  if (!Array.isArray(answers)) return []
  const out: string[] = []
  for (const line of answers) {
    if (typeof line !== 'string') continue
    const parts = line.trim().split(/\s+/)
    if (parts.length < 5 || parts[2] !== 'IN') continue
    if (parts[3] !== 'A' && parts[3] !== 'AAAA') continue
    out.push(parts[parts.length - 1])
  }
  return out
}

/**
 * DNS check `name` from the appliance.
 *
 * The firmware dns_diagnostics (references/DnsDiagnosticsController.php +
 * query_dns.py) runs `drill <name> [@server] <type>` per type (A,AAAA,MX,TXT)
 * and answers inline with {<TYPE>: {answers, query_time, server}} — a type key
 * appears only when that type returned answers — plus error_message when a
 * drill run wrote to stderr (the script then stops querying further types, so
 * answers collected before the failure are still present). An empty `server`
 * means the appliance's system resolver.
 *
 * Mapping: addresses = A/AAAA answer values in response order, deduped (PTR —
 * the shape returned for IP-literal input — contributes nothing; documented
 * limitation, dns-check is a forward lookup); serversUsed = deduped `server`
 * values in order; latencyMs = the first parseable query_time ("3 msec"),
 * rounded to whole ms, null when absent; error_message → error. An NXDOMAIN
 * (no answers anywhere, no stderr) is an honest empty result, not a fake
 * failure — drill's exit code is not captured by the firmware script.
 *
 * Errors: JobError for device-side failures / unrecognisable shapes (routes
 * map it); transport errors (axios) propagate unchanged.
 */
export async function runDnsCheck(
  client: AxiosInstance,
  params: DiagnosticsDnsCheckParams,
): Promise<DiagnosticsDnsCheckResult> {
  const name = typeof params.name === 'string' ? params.name.trim() : ''
  if (name === '') {
    throw new JobError('dns-check: name is required')
  }
  const server = typeof params.server === 'string' ? params.server.trim() : ''

  const result = await post(
    client,
    '/api/diagnostics/dns_diagnostics/set/',
    { dns: { settings: { hostname: name, server } } },
    { timeoutMs: DNS_CALL_TIMEOUT_MS },
  )
  const response = syncSetPayload('dns set', result)

  const addresses: string[] = []
  const serversUsed: string[] = []
  let latencyMs: number | null = null

  for (const [key, value] of Object.entries(response)) {
    if (key === 'error_message') continue
    // Every other key must be a {answers, query_time, server} type object —
    // anything else means the response shape drifted; fail loudly.
    if (!isRecord(value) || !Array.isArray(value.answers)) {
      throw new JobError(`OPNsense dns set returned an unrecognisable response: ${bodySummary(response)}`)
    }
    if (key === 'A' || key === 'AAAA') {
      for (const address of extractAnswerAddresses(value.answers)) {
        if (!addresses.includes(address)) addresses.push(address)
      }
    }
    if (typeof value.server === 'string' && value.server !== '' && !serversUsed.includes(value.server)) {
      serversUsed.push(value.server)
    }
    if (latencyMs === null && typeof value.query_time === 'string') {
      const m = /(\d+(?:\.\d+)?)\s*MSEC/i.exec(value.query_time)
      if (m) latencyMs = Math.round(Number.parseFloat(m[1]))
    }
  }

  const errorMessage =
    typeof response.error_message === 'string' && response.error_message !== ''
      ? response.error_message
      : undefined
  const out: DiagnosticsDnsCheckResult = { name, addresses, serversUsed, latencyMs }
  if (errorMessage !== undefined) out.error = errorMessage
  return out
}

/**
 * Route lookup for `target` from the appliance.
 *
 * OPNsense exposes no kernel-route REST API (design-doc ruling: the result's
 * `route` is always null — documented limitation), so this runner answers with
 * the appliance's neighbor table instead: IPv4 target → search_arp, IPv6
 * target → search_ndp (both reused from src/client/diagnostics.ts — the web
 * UI uses the POST "search" endpoints; GET /getArp returns 403). The table is
 * returned unfiltered (entries carry their own ip, per the result contract);
 * a hostname target selects the v4 table (no ':' → inet).
 *
 * `arp === false` skips the lookup (empty arp array). Unlike generic-ssh —
 * which defaults ARP off (`p.arp === true`) — the lookup runs by default
 * here; deviation noted in the task report.
 *
 * Errors: device failure (non-2xx) → error field on the typed result (the
 * routes' 200+error path); an unrecognisable 200 envelope → JobError (fail
 * loudly, never a silent empty table); transport errors propagate unchanged.
 */
export async function runRouteLookup(
  client: AxiosInstance,
  params: DiagnosticsRouteLookupParams,
): Promise<DiagnosticsRouteLookupResult> {
  const target = typeof params.target === 'string' ? params.target.trim() : ''
  if (target === '') {
    throw new JobError('route-lookup: target is required')
  }

  const out: DiagnosticsRouteLookupResult = { target, route: null, arp: [] }
  if (params.arp === false) {
    return out
  }

  const isV6 = isIPv6Literal(target)
  const lookup = isV6 ? 'search_ndp' : 'search_arp'
  // Transport errors throw through the client helpers unchanged; HTTP-level
  // failures come back as {ok:false} and become the error field below.
  const table = isV6 ? await getNdpTable(client) : await getArpTable(client)
  if (!table.ok) {
    out.error = jobFailure(lookup, table).message
    return out
  }
  const rows = extractRows(table.data)
  if (rows === undefined) {
    throw new JobError(`OPNsense ${lookup} returned an unrecognisable payload: ${bodySummary(table.data)}`)
  }
  for (const row of rows) {
    const ip = typeof row.ip === 'string' ? row.ip.trim() : ''
    if (ip === '') continue // no target address → no usable neighbor entry
    const macRaw = typeof row.mac === 'string' ? row.mac.trim() : ''
    const intfRaw = typeof row.intf === 'string' ? row.intf.trim() : ''
    const entry: { ip: string; mac: string | null; interface?: string } = {
      ip,
      mac: macRaw === '' ? null : macRaw, // incomplete entries have no lladdr yet
    }
    if (intfRaw !== '') entry.interface = intfRaw
    out.arp.push(entry)
  }
  return out
}
