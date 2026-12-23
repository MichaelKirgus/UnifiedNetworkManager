/**
 * Diagnostics packet-capture runner (diagnostics Task 4).
 *
 * runCapture drives the firmware's packet_capture job
 * (references/PacketCaptureController.php + references/scripts_interfaces_capture.py):
 *
 *   POST set/            body {packetcapture:{settings}} -> {result:'ok', uuid}
 *   POST start/<uuid>/   configd 'interface capture start' — daemonizes tcpdump
 *   GET  search_jobs/    job rows; the row's `status` is 'running' while
 *                        capture_pids() finds a live tcpdump, 'stopped' after
 *                        it exited — that is how the count-driven stop (-c)
 *                        and any early exit surface
 *   POST stop/<uuid>/    kills any live tcpdump for the job (no-op otherwise)
 *   GET  download/<uuid>/ the controller zips <TEMP_DIR><job>* (one
 *                        <job>_<intf>.pcap per interface + <job>.json) and
 *                        streams it as application/octet-stream
 *   POST remove/<uuid>/  always — in a finally (R-T2: cleanup never masks
 *                        the primary result or error)
 *
 * The filter is translated up front by filter.ts (no silent drops); the ZIP
 * is parsed by zip.ts and the pcap summarized by pcapSummary.ts — a parse
 * failure does NOT lose the capture (R1: zeroed summary + `error`, the raw
 * pcapBase64 is still returned).
 *
 * Caps (design doc §4): on a cap hit the capture is kept and flagged
 * `summary.truncated: true` — the duration cap (poll deadline passed while
 * tcpdump still ran) or an oversize pcap (byteCount > maxBytes). The count
 * cap is the requested stop condition itself: the capture contains exactly
 * maxPackets packets, so natural completion is NOT flagged (mirrors
 * generic-ssh's capture.ts, which marks exit-0 completions truncated:false
 * and only window-elapsed/oversize runs true — the web UI renders both
 * plugins identically).
 *
 * Row/envelope shapes are script-derived until Task 6 confirms them live;
 * anything unrecognisable surfaces as JobError/CaptureValidationError, never
 * a silent empty result.
 */

import type { AxiosInstance } from 'axios'
import type {
  DiagnosticsCaptureParams,
  DiagnosticsCaptureResult,
  DiagnosticsCaptureSummary,
} from '@unm/plugin-sdk'
import { createJobOps, JobError, pollUntil } from './jobs'
import { translateCaptureFilter, type OpnsenseCaptureFields } from './filter'
import { readZipEntries } from './zip'
import { summarizePcap } from './pcapSummary'

/** Validation failure raised before ANY device call (routes map it to 400). */
export class CaptureValidationError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'CaptureValidationError'
  }
}

const CONTROLLER = 'packet_capture'
/** The model node name — the set/ body key (PacketCaptureController's internalModelName). */
const NODE = 'packetcapture'

/**
 * Default capture window when the request carries none.
 *
 * Half the broker's capture default (packages/plugin-sdk/src/diagnostics.ts:
 * DEFAULT_DIAGNOSTIC_LIMITS.capture.defaultTimeoutMs = 60s). The broker adds
 * +10s of transport headroom on top of defaultTimeoutMs, and a full window
 * must leave room for stop + ZIP download + summary inside that budget — a
 * 60s window plus a 30s download would blow through it.
 */
const DEFAULT_CAPTURE_WINDOW_MS = 30_000

/** search_jobs poll interval (fixed by the diagnostics plan). */
const CAPTURE_POLL_INTERVAL_MS = 2_000

/** Download call timeout — the archive endpoint zips and streams the pcap. */
const DOWNLOAD_TIMEOUT_MS = 30_000

/**
 * Explicit axios bound on the buffered download: the caller's maxBytes plus
 * 1MB of slack for the ZIP container overhead (<job>.json + headers). Axios
 * defaults to unlimited (maxContentLength: -1), so the bound is set here —
 * an oversize capture WITHIN the bound is returned flagged truncated; one
 * beyond it fails at the download call rather than buffering the device
 * without limit (documented limitation).
 */
const DOWNLOAD_MARGIN_BYTES = 1_048_576

const DEFAULT_MAX_BYTES = 10_485_760
const DEFAULT_MAX_PACKETS = 20_000

/**
 * Build the set/ settings node. The model
 * (references/mvc_app_models_OPNsense_Diagnostics_PacketCapture.xml) marks
 * interface/fam/promiscuous/protocol/protocol_not/port_not/count Required;
 * the fields the translator left unset are sent with the firmware's own
 * defaults rather than relying on model-default application — same
 * convention as runPortCheck's explicit `showtext: 0`. snaplen stays out:
 * the model has no Default/Required and capture.py only passes `-s` when the
 * value is digits.
 */
function buildSettings(
  iface: string,
  fields: OpnsenseCaptureFields,
  maxPackets: number,
): Record<string, unknown> {
  const settings: Record<string, unknown> = {
    // Multiple field — but the firmware's own form serializes a multi-select
    // to a comma-separated STRING (www/js/opnsense.js getFormData), and the
    // model's BaseField::setNodes() throws "expected a single value" on an
    // array for a non-structured leaf field (InterfaceField extends
    // BaseListField, not IStructuredInput). Send the bare interface name.
    interface: iface,
    fam: fields.fam ?? 'any',
    promiscuous: 0,
    protocol: fields.protocol ?? 'any',
    protocol_not: fields.protocol_not ?? 0,
    port_not: fields.port_not ?? 0,
    count: maxPackets,
  }
  if (fields.host !== undefined) settings.host = fields.host
  if (fields.port !== undefined) settings.port = fields.port
  return settings
}

/**
 * Run a packet capture and return the summary + the raw pcap (base64).
 *
 * Errors: CaptureValidationError for anything wrong before the device call
 * (or an archive without a pcap — routes map to 400); JobError for
 * device-reported failures; axios transport errors propagate unchanged
 * (routes map them to 502). The created job is stopped+removed on EVERY
 * exit path; a failing remove never masks the outcome (R-T2).
 */
export async function runCapture(
  client: AxiosInstance,
  params: DiagnosticsCaptureParams,
): Promise<DiagnosticsCaptureResult> {
  // Defence in depth — the route validates via the SDK before calling.
  const iface = typeof params.interface === 'string' ? params.interface.trim() : ''
  if (iface === '') {
    // The capture model has no interface default (the firmware UI makes the
    // operator pick one); a filterless/wildcard capture is never allowed.
    throw new CaptureValidationError('OPNsense packet capture requires an interface — specify one')
  }
  const translation = translateCaptureFilter(params.filter)
  if (!translation.ok) {
    throw new CaptureValidationError(translation.error)
  }

  const maxBytes = params.maxBytes ?? DEFAULT_MAX_BYTES
  const maxPackets = params.maxPackets ?? DEFAULT_MAX_PACKETS
  const windowMs = params.durationMs ?? DEFAULT_CAPTURE_WINDOW_MS

  const jobs = createJobOps(client)
  // create() runs before the try: if set/ fails the device never generated a
  // uuid, so there is no job to clean up (and nothing to remove).
  const uuid = await jobs.create(CONTROLLER, NODE, buildSettings(iface, translation.fields, maxPackets))

  try {
    const startedAt = Date.now()
    await jobs.start(CONTROLLER, uuid)
    // Poll until the job's tcpdump has exited — the row's status flips to
    // 'stopped' when capture_pids() finds no live process, which is how both
    // the count-driven stop (-c maxPackets) and any early exit surface — or
    // until the window deadline hits.
    const completed = await pollUntil(
      () => jobs.search(CONTROLLER),
      (rows) => rows.find((row) => row['id'] === uuid && row['status'] === 'stopped'),
      { deadlineMs: windowMs, intervalMs: CAPTURE_POLL_INTERVAL_MS },
    )
    // Stop unconditionally: on the natural-completion path the device-side
    // stop is a no-op (the script kills only live pids); on the deadline
    // path it ends tcpdump BEFORE the archive step reads the pcap file.
    await jobs.stop(CONTROLLER, uuid)
    const durationMs = Date.now() - startedAt

    // The download endpoint streams the device-side ZIP of the job's files.
    // http.ts's request() cannot carry a responseType, so this one call goes
    // straight to the axios instance (same shape as client/backup.ts).
    const response = await client.get(`/api/diagnostics/${CONTROLLER}/download/${uuid}/`, {
      responseType: 'arraybuffer',
      timeout: DOWNLOAD_TIMEOUT_MS,
      maxContentLength: maxBytes + DOWNLOAD_MARGIN_BYTES,
    })
    if (response.status < 200 || response.status >= 300) {
      throw new JobError(`OPNsense ${CONTROLLER} download failed: HTTP ${response.status}`)
    }
    const archive = Buffer.from(response.data as ArrayBuffer)

    let entries: { name: string; data: Buffer }[]
    try {
      entries = readZipEntries(archive)
    } catch (err) {
      // A corrupt/unsupported archive is a device-side failure — JobError so
      // the route maps it like every other device error (Task 5).
      throw new JobError(
        `OPNsense ${CONTROLLER} download failed: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
    // The archive holds one <job>_<intf>.pcap per interface plus <job>.json;
    // the runner always creates a single-interface job, so at most one .pcap
    // is expected — take the first by name deterministically if that ever
    // changes, and never treat the .json entry as a capture.
    const pcaps = entries
      .filter((entry) => entry.name.endsWith('.pcap'))
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    if (pcaps.length === 0) {
      throw new CaptureValidationError('capture archive contains no pcap')
    }
    const pcap = pcaps[0].data

    // truncated: the duration cap bit (the poll deadline passed while
    // tcpdump still ran) or the pcap is bigger than the byte cap. Either way
    // the file is still returned, flagged (design doc §4: "on cap hit: stop,
    // keep what was captured, mark truncated"). The count cap is the
    // requested stop condition, not a truncation (see file header).
    const truncated = completed === undefined || pcap.length > maxBytes

    let summary: DiagnosticsCaptureSummary
    let parseError: string | undefined
    try {
      const parsed = summarizePcap(pcap)
      summary = {
        packetCount: parsed.packetCount,
        // File bytes — what generic-ssh reports from `stat -c %s` — not the
        // parser's Σ-caplen byte count.
        byteCount: pcap.length,
        durationMs,
        filter: params.filter,
        truncated,
        topTalkers: parsed.topTalkers,
        protocols: parsed.protocols,
      }
    } catch (err) {
      // R1: a malformed/unsupported pcap must not lose the capture — the raw
      // file is still returned for download, with a zeroed summary.
      summary = {
        packetCount: 0,
        byteCount: pcap.length,
        durationMs,
        filter: params.filter,
        truncated,
        topTalkers: [],
        protocols: [],
      }
      parseError = `pcap parse failed: ${err instanceof Error ? err.message : String(err)}`
    }

    const result: DiagnosticsCaptureResult = { summary, pcapBase64: pcap.toString('base64') }
    if (parseError !== undefined) result.error = parseError
    return result
  } finally {
    // R-T2: job hygiene — a leaked job keeps tcpdump running (and files on
    // /tmp) on the appliance. Cleanup must never mask the primary result or
    // error: a failing remove surfaces as a warning, the outcome stands
    // (generic-ssh's capture.ts finally is the in-repo precedent).
    try {
      await jobs.remove(CONTROLLER, uuid)
    } catch (err) {
      console.warn(
        `[opnsense] capture job ${uuid} cleanup failed: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
  }
}