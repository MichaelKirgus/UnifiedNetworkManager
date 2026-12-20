/**
 * @unm/plugin-sdk/winrm — agent-less Windows management over WS-Man.
 *
 * Public surface:
 *  - `WinrmClient` — NTLM-authenticated WS-Man client with per-message
 *    session encryption (MS-WSMV). One in-flight request per instance.
 *  - Error classes: `WinrmError`, `WinrmOpTimeout`, `TransportBroken`,
 *    `NtlmError`.
 *  - `decodeStream` — codepage-aware stream decoding (65001/437).
 *  - Envelope/parsing helpers (`buildEnvelope`, `escapeXml`, `parseFault`,
 *    `parseShellId`, `parseCommandId`, `parseReceiveResponse`,
 *    `extractChallengeToken`) — exported for tests and plugin diagnostics.
 *
 * Protocol/crypto internals (NTLM messages, MD4, RC4, session security)
 * live in sibling modules and are NOT part of the supported subpath API.
 *
 * Proven against Windows 11 Pro build 26300 on 2026-12-19 — see
 * docs/superpowers/specs/2026-12-18-generic-windows-plugin-design.md §4.2.
 */

export {
  WinrmClient,
  buildEnvelope,
  escapeXml,
  parseFault,
  parseShellId,
  parseCommandId,
  parseReceiveResponse,
  extractChallengeToken,
  decodeStream,
  SHELL_CMD_URI,
  A_TRANSFER_CREATE,
  A_TRANSFER_DELETE,
  A_COMMAND,
  A_RECEIVE,
  A_SIGNAL,
  SIGNAL_TERMINATE,
  WSMAN_FAULT_OP_TIMEOUT,
} from './client';

export type {
  WinrmClientOptions,
  PsResult,
  PsOptions,
  NegotiatedInfo,
} from './client';

export { WinrmError, WinrmOpTimeout, TransportBroken, NtlmError } from './errors';