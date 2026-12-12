/**
 * Diagnostics probe runners (diagnostics Task 2: ping; Tasks 3-4 add the
 * remaining runners to this module).
 *
 * runPing drives the firmware's persistent ping job (references/
 * PingController.php + references/scripts_interfaces_ping.py): create →
 * start → poll search_jobs until `count` echoes have arrived (or the
 * deadline hits) → stop → remove. The job is removed on EVERY exit path
 * (finally) — a leaked job keeps pinging the target from the appliance.
 *
 * Stats arrive as structured JSON merged onto the job row (the firmware
 * script parses ping's own output), not as stdout text — so this runner maps
 * fields instead of parsing prose. Row/envelope shapes are script-derived
 * until Task 6 confirms them live; anything unrecognisable surfaces as
 * JobError, never a silent empty result.
 */

import type { AxiosInstance } from 'axios'
import type { DiagnosticsPingResult } from '@unm/plugin-sdk'
import { createJobOps, pollUntil, JobError } from './jobs'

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
    await jobs.remove(CONTROLLER, uuid)
  }
}
