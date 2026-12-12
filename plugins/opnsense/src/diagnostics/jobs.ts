/**
 * Diagnostics job-lifecycle helpers (diagnostics Task 2).
 *
 * Every OPNsense diagnostics controller follows one job pattern
 * (references/PingController.php + references/scripts_interfaces_ping.py):
 *
 *   POST set/          body {[node]: {settings}}  -> {result:'ok', uuid}
 *   POST start/<uuid>/                             -> configd payload {status:'ok'}
 *   GET  search_jobs/                              -> recordset of job rows
 *   POST stop/<uuid>/                              -> configd payload {status:'ok'}
 *   POST remove/<uuid>/                            -> configd payload {status:'ok'}
 *
 * Firmware jobs are persistent (the ping script runs until stopped), so every
 * created job must be stopped and removed on every exit path — probes.ts does
 * that in a finally block.
 *
 * Error contract:
 *   - device-reported failures (non-2xx, {result:'failed'}, {status:'failed'},
 *     a success envelope without a uuid, an unrecognisable payload) surface as
 *     JobError carrying the device's own messages, joined with '; ';
 *   - transport failures (axios throws) propagate unchanged — routes map them
 *     to 502, and wrapping them here would disguise connectivity loss as a
 *     device-side failure.
 *
 * The failure/payload helpers (jobFailure, bodySummary, extractRows) are
 * exported for the Task 3 synchronous runners in probes.ts — the sync
 * controllers answer {result:'ok', response} on the same set/ endpoint and
 * share this error contract.
 *
 * Exact live envelope details (the search_jobs wrapper shape, failure
 * payloads) are confirmed against a live appliance in Task 6; the parsing
 * below accepts the shapes the firmware references and this repo's existing
 * fixtures already attest to, and throws on anything unrecognised instead of
 * silently returning an empty list.
 */

import type { AxiosInstance } from 'axios'
import { get, post, type OpnsenseApiResult } from '../client/http'

/** Device API failure for a diagnostics job (device messages joined). */
export class JobError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'JobError'
  }
}

export interface JobOps {
  /** Create a job; resolves with the device-assigned uuid. */
  create(controller: string, node: string, settings: Record<string, unknown>): Promise<string>
  /** Start a created job (the device-side process begins running). */
  start(controller: string, uuid: string): Promise<void>
  /** Stop a running job. */
  stop(controller: string, uuid: string): Promise<void>
  /** Remove a job (stops it if still running, then deletes its state). */
  remove(controller: string, uuid: string): Promise<void>
  /** Current job rows for the controller (settings + live stats merged). */
  search(controller: string): Promise<Record<string, unknown>[]>
}

export interface JobOpsOptions {
  /** Per-call request timeout; defaults to the client's own (10s). */
  timeoutMs?: number
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/**
 * Collect human-readable messages from a device failure payload. OPNsense
 * emits several shapes: {messages:[...]} (configd passthrough), {status_msg}
 * (the controller scripts), {message}, and ApiMutableModelControllerBase
 * validation failures ({validations:{field: msg}}). All are folded into one
 * list in emission order so the joined message reads naturally.
 */
function collectMessages(data: unknown): string[] {
  if (!isRecord(data)) return []
  const out: string[] = []
  const push = (v: unknown, prefix = ''): void => {
    if (typeof v === 'string' && v.trim() !== '') out.push(prefix + v)
    else if (Array.isArray(v)) for (const item of v) push(item, prefix)
  }
  push(data.messages)
  push(data.message)
  push(data.status_msg)
  if (isRecord(data.validations)) {
    for (const [field, msg] of Object.entries(data.validations)) push(msg, `${field}: `)
  }
  return out
}

/** Compact body excerpt for error messages when the device sent no message. */
export function bodySummary(data: unknown): string {
  if (data === undefined || data === null || data === '') return 'empty response body'
  try {
    const s = JSON.stringify(data)
    return s.length > 200 ? `${s.slice(0, 200)}...` : s
  } catch {
    return String(data)
  }
}

export function jobFailure(operation: string, result: OpnsenseApiResult<unknown>): JobError {
  const messages = collectMessages(result.data)
  const detail = messages.length > 0 ? messages.join('; ') : `${bodySummary(result.data)} (HTTP ${result.status})`
  return new JobError(`OPNsense ${operation} failed: ${detail}`)
}

/**
 * Unwrap the job recordset. The live shape is confirmed in Task 6; until then
 * the three envelopes seen in this repo are accepted — {rows:[...]} (the
 * searchRecordsetBase output the ping controller hands back), {response:{rows}}
 * (the wrapper sibling controllers emit, cf. frrRest.test.ts fixtures), and a
 * bare array. Anything else throws: a silently empty list would spin the
 * caller's poll until its deadline and report a misleading timeout.
 */
export function extractRows(data: unknown): Record<string, unknown>[] | undefined {
  if (Array.isArray(data)) return data.filter(isRecord)
  if (isRecord(data)) {
    if (Array.isArray(data.rows)) return data.rows.filter(isRecord)
    if (isRecord(data.response) && Array.isArray(data.response.rows)) return data.response.rows.filter(isRecord)
  }
  return undefined
}

/**
 * Build the job operations for one appliance client. Every call goes through
 * the plugin's existing get()/post() helpers (src/client/http.ts), so auth,
 * the self-signed-cert agent, and the non-2xx-as-result behaviour apply
 * uniformly.
 */
export function createJobOps(client: AxiosInstance, opts?: JobOpsOptions): JobOps {
  const options = opts?.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : undefined

  async function action(controller: string, verb: 'start' | 'stop' | 'remove', uuid: string): Promise<void> {
    const result = await post(client, `/api/diagnostics/${controller}/${verb}/${uuid}`, {}, options)
    if (!result.ok) throw jobFailure(`${controller} ${verb}`, result)
    if (!isRecord(result.data) || result.data.status !== 'ok') throw jobFailure(`${controller} ${verb}`, result)
  }

  return {
    async create(controller: string, node: string, settings: Record<string, unknown>): Promise<string> {
      const result = await post(client, `/api/diagnostics/${controller}/set/`, { [node]: { settings } }, options)
      if (!result.ok) throw jobFailure(`${controller} set`, result)
      if (isRecord(result.data) && result.data.result === 'ok') {
        if (typeof result.data.uuid === 'string' && result.data.uuid !== '') return result.data.uuid
        throw new JobError(`OPNsense ${controller} set reported success but carried no uuid`)
      }
      throw jobFailure(`${controller} set`, result)
    },
    start: (controller: string, uuid: string) => action(controller, 'start', uuid),
    stop: (controller: string, uuid: string) => action(controller, 'stop', uuid),
    remove: (controller: string, uuid: string) => action(controller, 'remove', uuid),
    async search(controller: string): Promise<Record<string, unknown>[]> {
      const result = await get(client, `/api/diagnostics/${controller}/search_jobs/`, undefined, options)
      if (!result.ok) throw jobFailure(`${controller} search_jobs`, result)
      const rows = extractRows(result.data)
      if (rows === undefined) {
        throw new JobError(
          `OPNsense ${controller} search_jobs returned an unrecognisable payload: ${bodySummary(result.data)}`,
        )
      }
      return rows
    },
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/**
 * Poll `read` until `predicate` finds something or the deadline passes.
 * Reads once immediately, then every intervalMs (default 2000); the final
 * sleep is clipped to the remaining budget so the deadline is honoured within
 * one interval. Errors from `read` propagate immediately — a failing endpoint
 * is not retried (an endpoint missing on old firmware surfaces as a typed
 * error, never an infinite poll). Resolves undefined when the deadline passes
 * without a hit.
 */
export async function pollUntil<T>(
  read: () => Promise<T[]>,
  predicate: (rows: T[]) => T | undefined,
  opts: { deadlineMs: number; intervalMs?: number },
): Promise<T | undefined> {
  const intervalMs = opts.intervalMs ?? 2000
  const start = Date.now()
  for (;;) {
    const rows = await read()
    const hit = predicate(rows)
    if (hit !== undefined) return hit
    const remainingMs = opts.deadlineMs - (Date.now() - start)
    if (remainingMs <= 0) return undefined
    await delay(Math.min(intervalMs, remainingMs))
  }
}
