/**
 * tcpdump packet-capture runner (Task 3) — the one diagnostics type that is
 * not a single exec. Pinned flow (task-3 brief / spec §4):
 *
 *   1. capture   `timeout <sec> tcpdump -s 0 -c <maxPackets> -i <iface> -w <tmp> <filter>`
 *   2. size      `stat -c %s <tmp>`           → exact byteCount; oversize → truncated
 *   3. summary   `tcpdump -nn -r <tmp> 2>/dev/null | head -c <cap>`  (best effort)
 *   4. fetch     SFTP readFile(<tmp>) → pcapBase64 (the ONLY pcap egress form)
 *   5. cleanup   `rm -f <tmp>` in a finally — ALWAYS, on every exit path
 *                (success, device error, timeout, oversize, summary failure,
 *                fetch failure): never leave artifacts on vantage devices.
 *
 * Exit-code semantics (spec §4): the device-side `timeout` wrapper's exit 124
 * means "capture window elapsed, partial file kept" → SUCCESS with
 * truncated: true. Any other non-zero is a device-side failure → error result
 * (cleanup still runs). Exit 127/"not found" → tcpdump not installed.
 *
 * Oversize (stat > maxBytes) is NOT a failure: the validator deliberately
 * does not cap maxBytes, so this runtime is its only enforcement point — the
 * capture is kept, flagged truncated, and still fetched (never re-captured).
 *
 * Security: the filter is free-form (the SDK validator only enforces
 * non-empty-after-trim, by design). Shell injection is handled by shQuote in
 * commands.ts; `captureFilterProblem` refuses leading '-' (tcpdump option
 * injection) and control characters (channel safety) — the route enforces it
 * as a 400 before any SSH call, the builder re-asserts it. See commands.ts
 * for the full decision record.
 */

import { randomUUID } from 'node:crypto';
import {
  DEFAULT_DIAGNOSTIC_LIMITS,
  SshTimeoutError,
  type DiagnosticsCaptureResult,
  type SshCredentials,
} from '@unm/plugin-sdk';
import {
  buildCaptureCleanupCommand,
  buildCaptureCommand,
  buildCaptureSizeCommand,
  buildCaptureSummaryCommand,
} from './commands';
import { parseTcpdumpTextOutput } from './parsers';
import { type DiagnosticsExecBackend, execOrTimeout, isToolMissing } from './runners';

/**
 * Minimal SFTP surface the capture runner needs — the SDK's `SftpSession`
 * (from the same `createSftpPool` POST /filesystem uses) satisfies it.
 * Structural on purpose so tests can fake the fetch.
 */
export interface CaptureSftpSession {
  readFile(path: string, credentials: SshCredentials, maxBytes?: number): Promise<Buffer>;
}

export interface CaptureRunnerParams {
  filter: string;
  interface?: string;
  durationMs?: number;
  maxPackets?: number;
  maxBytes?: number;
}

/**
 * DiagnosticsCaptureResult (Task 1 contract) carries no `error` field; every
 * other diagnostics result does. Device-side failures therefore ride as an
 * ADDITIVE `error` on the same shape — the API persists results verbatim, so
 * consumers see one stable shape either way.
 */
export type CaptureRunResult = DiagnosticsCaptureResult & { error?: string };

/** Wall-clock budgets for the bounded helper execs (all fast, local commands). */
const SIZE_EXEC_BUDGET_MS = 10_000;
const SUMMARY_EXEC_BUDGET_MS = 30_000;
const CLEANUP_EXEC_BUDGET_MS = 5_000;
/** Margin on the SSH exec budget: the device-side `timeout` wrapper fires at
 *  ceil(durationMs/1000) s, so the channel budget only guards a stalled exec. */
const CAPTURE_EXEC_MARGIN_MS = 10_000;

export async function runCapture(
  backend: DiagnosticsExecBackend,
  sftp: CaptureSftpSession,
  credentials: SshCredentials,
  p: CaptureRunnerParams,
): Promise<CaptureRunResult> {
  const limits = DEFAULT_DIAGNOSTIC_LIMITS.capture;
  const durationMs = p.durationMs ?? limits.defaultTimeoutMs;
  const maxPackets = p.maxPackets ?? limits.maxPackets ?? 20_000;
  const maxBytes = p.maxBytes ?? limits.maxBytes ?? 10_485_760;
  // Random suffix: unique per request even under concurrent captures, and
  // never predictable enough for a third party to plant a file at the path.
  const tmpPath = `/tmp/unm-capture-${randomUUID()}.pcap`;

  const emptyResult = (wallMs: number, error?: string): CaptureRunResult => ({
    summary: {
      packetCount: 0,
      byteCount: 0,
      durationMs: wallMs,
      filter: p.filter,
      truncated: false,
      topTalkers: [],
      protocols: [],
    },
    pcapBase64: '',
    ...(error !== undefined ? { error } : {}),
  });

  // Built BEFORE the try: if the filter guard trips, no device file was ever
  // created, so there is nothing to clean up (and nothing to paper over).
  const command = buildCaptureCommand({
    filter: p.filter,
    ...(p.interface !== undefined ? { interface: p.interface } : {}),
    durationMs,
    maxPackets,
    tmpPath,
  });

  try {
    // 1. Capture. Exit 124 = the device-side `timeout` wrapper fired: the
    //    partial file is a valid, truncated capture (spec §4), NOT an error.
    const started = Date.now();
    const r = await execOrTimeout(backend, command, durationMs + CAPTURE_EXEC_MARGIN_MS);
    const wallMs = Date.now() - started;
    if (r === null) {
      return emptyResult(wallMs, 'timed out');
    }
    if (isToolMissing(r.code, r.stderr)) {
      return emptyResult(wallMs, 'tcpdump not installed');
    }
    if (r.code !== 0 && r.code !== 124) {
      return emptyResult(wallMs, r.stderr.trim() || `tcpdump failed (exit ${r.code})`);
    }
    const captureWindowElapsed = r.code === 124;

    // 2. Exact size — the summary's byteCount and the oversize check.
    const sizeR = await execOrTimeout(backend, buildCaptureSizeCommand(tmpPath), SIZE_EXEC_BUDGET_MS);
    if (sizeR === null) {
      return emptyResult(wallMs, 'timed out');
    }
    if (sizeR.code !== 0) {
      return emptyResult(wallMs, sizeR.stderr.trim() || `capture file unavailable (stat exit ${sizeR.code})`);
    }
    const byteCount = Number.parseInt(sizeR.stdout.trim(), 10);
    if (!Number.isFinite(byteCount) || byteCount < 0) {
      return emptyResult(wallMs, 'capture file size unreadable');
    }
    const oversized = byteCount > maxBytes;

    // 3. Summary pass — best effort over a bounded text window. Any failure
    //    (timeout, garbage, missing tcpdump -r support) degrades to zero
    //    stats; it never fails the capture itself.
    let text = '';
    const summaryR = await execOrTimeout(backend, buildCaptureSummaryCommand(tmpPath), SUMMARY_EXEC_BUDGET_MS);
    if (summaryR !== null) text = summaryR.stdout;
    const stats = parseTcpdumpTextOutput(text);
    const truncated = captureWindowElapsed || oversized;

    const summary = {
      packetCount: stats.packetCount,
      byteCount,
      durationMs: wallMs,
      filter: p.filter,
      truncated,
      topTalkers: stats.topTalkers,
      protocols: stats.protocols,
    };

    // 4. Fetch the pcap bytes — the only egress form (Plan 2 moves artifact
    //    storage to the central file repo). The transfer is capped at the
    //    exact stat size; the file is static (tcpdump has exited).
    try {
      const buf = await sftp.readFile(tmpPath, credentials, Math.max(byteCount, 1));
      return { summary, pcapBase64: buf.toString('base64') };
    } catch (err) {
      const message =
        err instanceof SshTimeoutError ? 'timed out' : `pcap fetch failed: ${err instanceof Error ? err.message : String(err)}`;
      return { summary, pcapBase64: '', error: message };
    }
  } finally {
    // 5. Cleanup — ALWAYS (success, device error, timeout, oversize, summary
    //    failure, fetch failure). Best effort: a failing rm must not mask the
    //    capture result; the device-side `timeout` wrapper bounds any tcpdump
    //    that somehow survived, and the next capture uses a fresh path.
    try {
      await backend.exec(buildCaptureCleanupCommand(tmpPath), CLEANUP_EXEC_BUDGET_MS);
    } catch {
      /* best effort — never throw out of the finally */
    }
  }
}