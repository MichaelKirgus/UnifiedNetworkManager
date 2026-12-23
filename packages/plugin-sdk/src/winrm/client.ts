/**
 * Minimal WS-Man (MS-WSMV) client over HTTP with NTLM authentication and
 * per-message session encryption.
 *
 * TypeScript port of the spike client (`winrm_spike.py`) that was proven
 * end-to-end against Windows 11 Pro build 26300 on 2026-12-19 — shell
 * lifecycle, WUA search, unicode output, concurrent shells (see
 * docs/superpowers/specs/2026-12-18-generic-windows-plugin-design.md §4.2).
 *
 * Proven wire facts this client encodes (do not "simplify" without re-proof):
 *
 *  1. Auth is an empty-body NTLM dance: POST with Content-Length: 0 three
 *     times (probe → type-1 → type-3). Any request body on the auth legs
 *     makes this server class answer with an empty HTTP 500.
 *  2. The server offers only the `Negotiate` scheme label but accepts bare
 *     (unwrapped) NTLM tokens under it — no SPNEGO ASN.1 wrapper needed.
 *  3. After the dance, plain SOAP is REJECTED (401). Every subsequent
 *     message must be sealed/signed with the NTLM session key inside a
 *     `multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted"`
 *     body (MS-WSMV 2.2.9.1.1), boundary `Encrypted Boundary`.
 *  4. Shell command body is `<rsp:CommandLine><rsp:Command>…` (the server
 *     500s on other shapes); shell deletion uses the *transfer* namespace
 *     action `http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete`.
 *  5. Completion = `CommandState/@State` ending `CommandState/Done` plus
 *     `rsp:ExitCode`; terminate-before-delete (busy-shell delete 500s).
 *  6. Socket timeout must EXCEED the WS-Man OperationTimeout (here:
 *     opTimeout + 15 s), else the client socket dies before the server's
 *     timeout fault (WSManFault Code 2150858793) arrives.
 *
 * Concurrency contract: ONE in-flight request per client instance. The
 * NTLM sealing sequence numbers are per-connection and advance per message;
 * interleaved requests would desync them. For concurrent shells, either
 * serialize requests on one client (proven: T5) or use one client per
 * connection.
 *
 * Response parsing is regex-based on the exact element shapes the Microsoft
 * WinRM service emits (spiked 2026-12-19). This keeps the SDK
 * dependency-free and avoids XML-parser attack surface; if a future target
 * deviates, the parse helpers fail loudly (missing ShellId/CommandId) rather
 * than silently.
 */

import * as http from 'node:http';
import { randomUUID } from 'node:crypto';
import { WinrmError, WinrmOpTimeout, TransportBroken } from './errors';
import {
  AvId,
  NegotiateFlags,
  SessionSecurity,
  TargetInfo,
  buildAuthenticateMessage,
  createNegotiateMessage,
  parseChallengeMessage,
} from './ntlm';
import { decodeCp } from './cp437';

// ---------------------------------------------------------------------------
// Protocol constants (proven values — see header comment)
// ---------------------------------------------------------------------------

const NS =
  'xmlns:s="http://www.w3.org/2003/05/soap-envelope" ' +
  'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" ' +
  'xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" ' +
  'xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" ' +
  'xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer" ' +
  'xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell" ' +
  'xmlns:cfg="http://schemas.microsoft.com/wbem/wsman/1/config"';

export const SHELL_CMD_URI = 'http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd';
export const A_TRANSFER_CREATE = 'http://schemas.xmlsoap.org/ws/2004/09/transfer/Create';
export const A_TRANSFER_DELETE = 'http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete';
export const A_COMMAND = 'http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command';
export const A_RECEIVE = 'http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive';
export const A_SIGNAL = 'http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal';
export const SIGNAL_TERMINATE = 'http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/terminate';

/** WS-Man operation-timeout fault code (pywinrm parity). */
export const WSMAN_FAULT_OP_TIMEOUT = 2150858793;

// MS-WSMV NTLM message encryption framing (proven against the spike VM).
const MB = Buffer.from('--Encrypted Boundary');
const MB_CRLF = Buffer.concat([MB, Buffer.from('\r\n')]);
const MB_FINAL_CRLF = Buffer.concat([MB, Buffer.from('--\r\n')]); // 24 bytes
const PROTO = 'application/HTTP-SPNEGO-session-encrypted';
const ENC_CONTENT_TYPE =
  'multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"';
const PLAIN_CONTENT_TYPE = 'application/soap+xml;charset=UTF-8';
const OCTET_STREAM_LINE = Buffer.from('\tContent-Type: application/octet-stream\r\n');

const USER_AGENT = 'UNM-plugin-sdk-winrm/0.1';

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

export interface WinrmClientOptions {
  /** Hostname or IP of the WinRM service. */
  host: string;
  /** TCP port (default 5985 for HTTP; 5986 for HTTPS is NOT yet wired). */
  port?: number;
  /** Endpoint path (default '/wsman'). */
  path?: string;
  /** Local account or DOMAIN\\user. */
  user: string;
  /** Plaintext password (never logged; hold it in a secret store). */
  password: string;
  /** Base socket timeout in seconds for auth legs (default 45). */
  readTimeoutSec?: number;
}

/** Result of a one-shot PowerShell execution. */
export interface PsResult {
  shellId: string;
  stdout: Buffer;
  stderr: Buffer;
  exitCode: number | null;
  /** Seconds between command dispatch and Done. */
  elapsedSec: number;
  /** Seconds including shell open/close (wall time of powershell()). */
  totalSec: number;
}

export interface PsOptions {
  /** Windows code page for the shell (default 65001 = UTF-8; spike proved 437 and 65001). */
  codepage?: number;
  /** Shell idle timeout in minutes (server default applies when omitted). */
  idleTimeoutMin?: number;
  /** Max wall seconds to wait for command completion (default 240). */
  maxWaitSec?: number;
  /** WS-Man OperationTimeout per request in seconds (default 30). */
  opTimeoutSec?: number;
}

/** Facts about the server's NTLM challenge (no secrets), recorded post-handshake. */
export interface NegotiatedInfo {
  scheme: string;
  serverFlags: string;
  serverChallengeLen: number;
  messageEncryption: boolean;
  targetInfo: Record<string, string | number>;
}

interface RawResponse {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

interface ReceiveResult {
  stdout: Buffer;
  stderr: Buffer;
  exitCode: number | null;
  done: boolean;
}

// ---------------------------------------------------------------------------
// Envelope construction (exported for unit tests)
// ---------------------------------------------------------------------------

/** XML-escape text content (saxutils.escape parity: & < > only). */
export function escapeXml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export interface EnvelopeOptions {
  shellId?: string;
  options?: Record<string, string>;
  opTimeoutSec?: number;
}

/**
 * Build a SOAP envelope. Header bit order and namespace set mirror the
 * proven spike byte-for-byte (a:To, anonymous ReplyTo, MaxEnvelopeSize
 * 153600, MessageID, locales, OperationTimeout, ResourceURI, Action,
 * optional SelectorSet/OptionSet).
 */
export function buildEnvelope(
  to: string,
  action: string,
  resourceUri: string,
  body: string,
  opts: EnvelopeOptions = {},
): string {
  const opTimeout = opts.opTimeoutSec ?? 30;
  const headerBits = [
    `<a:To>${escapeXml(to)}</a:To>`,
    '<a:ReplyTo><a:Address mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>',
    '<w:MaxEnvelopeSize mustUnderstand="true">153600</w:MaxEnvelopeSize>',
    `<a:MessageID>uuid:${randomUUID()}</a:MessageID>`,
    '<w:Locale mustUnderstand="false" xml:lang="en-US"/>',
    '<p:DataLocale mustUnderstand="false" xml:lang="en-US"/>',
    `<w:OperationTimeout>PT${opTimeout}S</w:OperationTimeout>`,
    `<w:ResourceURI mustUnderstand="true">${escapeXml(resourceUri)}</w:ResourceURI>`,
    `<a:Action mustUnderstand="true">${escapeXml(action)}</a:Action>`,
  ];
  if (opts.shellId) {
    headerBits.push(
      `<w:SelectorSet><w:Selector Name="ShellId">${escapeXml(opts.shellId)}</w:Selector></w:SelectorSet>`,
    );
  }
  if (opts.options) {
    const optXml = Object.entries(opts.options)
      .map(([k, v]) => `<w:Option Name="${escapeXml(k)}">${escapeXml(String(v))}</w:Option>`)
      .join('');
    headerBits.push(`<w:OptionSet>${optXml}</w:OptionSet>`);
  }
  return (
    '<?xml version="1.0" encoding="utf-8"?>' +
    `<s:Envelope ${NS}>` +
    `<s:Header>${headerBits.join('')}</s:Header>` +
    `<s:Body>${body}</s:Body>` +
    '</s:Envelope>'
  );
}

// ---------------------------------------------------------------------------
// Response parsing helpers (exported for unit tests)
// ---------------------------------------------------------------------------

/** Extract the WS-Man fault Code + reason text, or [null, null]. */
export function parseFault(body: Buffer): [string | null, string | null] {
  const text = body.toString('utf8');
  const faultStart = text.indexOf('<');
  if (faultStart < 0 || !/Fault/i.test(text)) return [null, null];
  const tagMatch = /<[\w:]*WSManFault\b[^>]*>/.exec(text);
  let code: string | null = null;
  if (tagMatch) {
    const codeMatch = /Code="(\d+)"/.exec(tagMatch[0]);
    if (codeMatch) code = codeMatch[1];
  }
  const reasonMatch = /<[\w:]*Text\b[^>]*>([\s\S]*?)<\/[\w:]*Text>/.exec(text);
  const reason = reasonMatch ? reasonMatch[1] : null;
  return [code, reason];
}

/** Extract the ShellId selector text from a Create-Shell response. */
export function parseShellId(body: Buffer): string | null {
  const m = /<[\w:]*Selector\b[^>]*Name="ShellId"[^>]*>([\s\S]*?)<\/[\w:]*Selector>/.exec(
    body.toString('utf8'),
  );
  return m ? m[1].trim() : null;
}

/** Extract the first CommandId element text from a Command response. */
export function parseCommandId(body: Buffer): string | null {
  const m = /<[\w:]*CommandId\b[^>]*>([\s\S]*?)<\/[\w:]*CommandId>/.exec(body.toString('utf8'));
  return m ? m[1].trim() : null;
}

/**
 * Extract streams, completion state and exit code from a Receive response.
 * Shapes are the Microsoft WinRM service's (proven 2026-12-19).
 */
export function parseReceiveResponse(body: Buffer): ReceiveResult {
  const text = body.toString('utf8');
  const stdout: Buffer[] = [];
  const stderr: Buffer[] = [];
  let done = false;

  // Stream elements (optional namespace prefix; DesiredStream never appears
  // in responses, and even if it did it lacks the `:Stream`/bare-Stream shape
  // with a base64 body).
  const streamRe = /<(?:[\w]+:)?Stream\b[^>]*>([\s\S]*?)<\/(?:[\w]+:)?Stream>/g;
  let sm: RegExpExecArray | null;
  while ((sm = streamRe.exec(text)) !== null) {
    const whole = sm[0];
    const payload = sm[1].trim();
    if (!payload) continue;
    const nameMatch = /Name="([^"]*)"/.exec(whole);
    const name = nameMatch ? nameMatch[1] : '';
    const data = Buffer.from(payload, 'base64');
    if (name === 'stdout') stdout.push(data);
    else if (name === 'stderr') stderr.push(data);
  }

  // CommandState: State attribute lives on the opening tag, self-closed or not.
  const stateRe = /<[\w:]*CommandState\b[^>]*State="([^"]*)"/g;
  let cm: RegExpExecArray | null;
  while ((cm = stateRe.exec(text)) !== null) {
    if (cm[1].endsWith('CommandState/Done')) done = true;
  }

  // ExitCode element text.
  let exitCode: number | null = null;
  const ecMatch = /<[\w:]*ExitCode\b[^>]*>([\s\S]*?)<\/[\w:]*ExitCode>/.exec(text);
  if (ecMatch) {
    const parsed = parseInt(ecMatch[1].trim(), 10);
    if (!Number.isNaN(parsed)) exitCode = parsed;
  }

  return { stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr), exitCode, done };
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

export class WinrmClient {
  private readonly host: string;
  private readonly port: number;
  private readonly path: string;
  private readonly user: string;
  private readonly password: string;
  private readonly readTimeoutSec: number;

  private agent: http.Agent | null = null;
  private authenticated = false;
  private scheme = 'NTLM';
  private ss: SessionSecurity | null = null;
  private username = '';
  private domain: string | null = null;

  /** Facts about the last handshake (no secrets). Null before first use. */
  negotiated: NegotiatedInfo | null = null;

  constructor(opts: WinrmClientOptions) {
    this.host = opts.host;
    this.port = opts.port ?? 5985;
    this.path = opts.path ?? '/wsman';
    this.user = opts.user;
    this.password = opts.password;
    this.readTimeoutSec = opts.readTimeoutSec ?? 45;
  }

  private get targetUrl(): string {
    return `http://${this.host}:${this.port}${this.path}`;
  }

  /** Tear down the connection and all per-connection state. */
  close(): void {
    if (this.agent) {
      this.agent.destroy();
      this.agent = null;
    }
    this.authenticated = false;
    this.ss = null;
  }

  // -- connection / auth ---------------------------------------------------

  /** Reset the connection state machine (fresh TCP connection on next use). */
  private connect(): void {
    this.close();
    this.agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    this.scheme = 'NTLM';
  }

  private rawPost(
    body: Buffer,
    authValue: string | null,
    ctype: string | null,
    timeoutSec: number,
  ): Promise<RawResponse> {
    return new Promise<RawResponse>((resolve, reject) => {
      if (!this.agent) {
        reject(new TransportBroken('no connection'));
        return;
      }
      const headers: Record<string, string> = {
        'User-Agent': USER_AGENT,
        Connection: 'Keep-Alive',
        'Content-Length': String(body.length),
      };
      if (ctype) headers['Content-Type'] = ctype;
      if (authValue) headers['Authorization'] = authValue;

      let settled = false;
      const req = http.request(
        { host: this.host, port: this.port, path: this.path, method: 'POST', headers, agent: this.agent },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('error', (err: Error) => {
            if (settled) return;
            settled = true;
            this.authenticated = false;
            reject(new TransportBroken(`response stream error: ${err.message}`));
          });
          res.on('end', () => {
            if (settled) return;
            settled = true;
            const hdrs: Record<string, string> = {};
            for (const [k, v] of Object.entries(res.headers)) {
              if (typeof v === 'string') hdrs[k.toLowerCase()] = v;
              else if (Array.isArray(v)) hdrs[k.toLowerCase()] = v.join(', ');
            }
            // Server signalled it will close: next request needs a fresh dance.
            if ((hdrs['connection'] || '').toLowerCase().includes('close')) {
              this.authenticated = false;
            }
            resolve({ status: res.statusCode ?? 0, headers: hdrs, body: Buffer.concat(chunks) });
          });
        },
      );
      req.setTimeout(timeoutSec * 1000, () => {
        req.destroy(new TransportBroken(`request timed out after ${timeoutSec}s`));
      });
      req.on('error', (err: Error) => {
        if (settled) return;
        settled = true;
        this.authenticated = false;
        reject(new TransportBroken(`transport error: ${err.message}`));
      });
      req.end(body);
    });
  }

  /**
   * NTLM dance on EMPTY bodies (proven 2026-12-19 against the spike VM):
   *   1. unauthenticated probe -> 401 + scheme offer (learn NTLM vs Negotiate)
   *   2. type-1 negotiate       -> 401 + challenge token
   *   3. type-3 authenticate    -> 200, session security established
   * Any request body on the auth legs makes this server class answer with an
   * empty HTTP 500; afterwards it rejects plain SOAP (401) unless messages
   * are MS-WSMV session-encrypted.
   */
  private async handshake(): Promise<void> {
    // Leg 1: unauthenticated empty probe -> expect 401 + scheme offer
    let res = await this.rawPost(Buffer.alloc(0), null, null, this.readTimeoutSec);
    if (res.status !== 401) {
      throw new WinrmError(`expected 401 on unauthenticated probe, got HTTP ${res.status}`);
    }
    const www = res.headers['www-authenticate'] || '';
    const wwwUp = www.toUpperCase();
    if (wwwUp.includes('NTLM')) {
      this.scheme = 'NTLM';
    } else if (wwwUp.includes('NEGOTIATE')) {
      // This WinRM build only honours the Negotiate scheme label, and it
      // accepts raw (unwrapped) NTLM payloads under it (spike proof §4.2).
      this.scheme = 'Negotiate';
    } else {
      throw new WinrmError(`401 without NTLM/Negotiate challenge: ${www}`);
    }

    // Split DOMAIN\user; build the type-1 negotiate message.
    if (this.user.includes('\\')) {
      const idx = this.user.indexOf('\\');
      this.domain = this.user.slice(0, idx);
      this.username = this.user.slice(idx + 1);
    } else {
      this.domain = null;
      this.username = this.user;
    }
    const type1 = createNegotiateMessage(clientNegotiateFlags(), this.domain, null);

    // Leg 2: type-1 negotiate (empty body) -> expect 401 + challenge token
    res = await this.rawPost(Buffer.alloc(0), `${this.scheme} ${type1.toString('base64')}`, null, this.readTimeoutSec);
    if (res.status !== 401) {
      throw new WinrmError(`expected 401 with challenge after type-1, got HTTP ${res.status}`);
    }
    const tokenB64 = extractChallengeToken(res.headers['www-authenticate'] || '');
    if (!tokenB64) {
      throw new WinrmError(`no NTLM challenge token after type-1: ${res.headers['www-authenticate'] || ''}`);
    }
    const challengeRaw = Buffer.from(tokenB64, 'base64');
    const parsed = parseChallengeMessage(challengeRaw);

    // Leg 3: type-3 authenticate (empty body) -> expect non-401
    const auth = buildAuthenticateMessage(
      type1, challengeRaw, parsed, this.username, this.password, this.domain, null,
    );
    res = await this.rawPost(Buffer.alloc(0), `${this.scheme} ${auth.message.toString('base64')}`, null, this.readTimeoutSec);
    if (res.status === 401) {
      throw new WinrmError('authentication rejected (401 after NTLM type-3)');
    }
    this.authenticated = true;

    // Session security exists iff the server accepted SEAL/SIGN (then every
    // subsequent message must be encrypted; otherwise plain SOAP only).
    this.ss =
      auth.flags & (NegotiateFlags.SEAL | NegotiateFlags.SIGN)
        ? new SessionSecurity(auth.flags, auth.exportedSessionKey)
        : null;

    this.negotiated = {
      scheme: this.scheme,
      serverFlags: `0x${parsed.flags.toString(16)}`,
      serverChallengeLen: parsed.serverChallenge.length,
      messageEncryption: this.ss !== null,
      targetInfo: describeTargetInfo(parsed.targetInfo),
    };
  }

  // -- MS-WSMV message encryption -------------------------------------------

  /** Seal + sign `message` into a multipart/encrypted body (MS-WSMV 2.2.9.1.1). */
  private encryptRequest(message: Buffer): Buffer {
    if (!this.ss) throw new WinrmError('no session security — cannot encrypt');
    const { sealed, signature } = this.ss.wrap(message);
    if (signature === null) {
      throw new WinrmError('server did not enable NTLM sealing/signing');
    }
    const sigLen = Buffer.alloc(4);
    sigLen.writeInt32LE(signature.length, 0);
    const stream = Buffer.concat([sigLen, signature, sealed]);
    return Buffer.concat([
      MB_CRLF,
      Buffer.from(`\tContent-Type: ${PROTO}\r\n`, 'latin1'),
      Buffer.from(
        `\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=${message.length}\r\n`,
        'latin1',
      ),
      MB_CRLF,
      OCTET_STREAM_LINE,
      stream,
      MB_FINAL_CRLF,
    ]);
  }

  /** Unseal/verify a multipart/encrypted response body; passthrough otherwise. */
  private decryptResponse(headers: Record<string, string>, body: Buffer): Buffer {
    const ctype = headers['content-type'] || '';
    if (!ctype.includes(`protocol="${PROTO}"`)) return body;
    if (!this.ss) throw new WinrmError('encrypted response but no session security');
    const parts = bufSplit(body, MB_CRLF).filter((p) => p.length > 0);
    const out: Buffer[] = [];
    for (let i = 0; i + 1 < parts.length; i += 2) {
      let payload = parts[i + 1];
      if (payload.subarray(payload.length - 24).equals(MB_FINAL_CRLF)) {
        payload = payload.subarray(0, payload.length - 24);
      }
      payload = bufReplaceAll(payload, OCTET_STREAM_LINE);
      const sigLen = payload.readInt32LE(0);
      const sig = payload.subarray(4, sigLen + 4);
      out.push(this.ss.unwrap(payload.subarray(sigLen + 4), sig));
    }
    return Buffer.concat(out);
  }

  // -- request pipeline ------------------------------------------------------

  /**
   * Send one SOAP envelope (encrypted when session security exists).
   * Performs the empty-body NTLM dance on a fresh connection as needed.
   * Returns the decrypted body with status/headers.
   */
  private async doRequest(envelope: string, opTimeoutSec = 30): Promise<RawResponse> {
    // pywinrm rule: socket/read timeout must EXCEED the wsman operation
    // timeout, otherwise the client socket dies before the server's timeout
    // fault arrives.
    const reqTimeout = opTimeoutSec + 15;
    if (!this.agent) this.connect();

    let lastErr: unknown = null;
    for (let attempt = 0; attempt < 4; attempt++) {
      try {
        if (!this.authenticated) await this.handshake();
        if (this.ss) {
          const res = await this.rawPost(
            this.encryptRequest(Buffer.from(envelope, 'utf8')),
            null,
            ENC_CONTENT_TYPE,
            reqTimeout,
          );
          return { status: res.status, headers: res.headers, body: this.decryptResponse(res.headers, res.body) };
        }
        // No session security: plain SOAP (only works on servers that keep
        // the connection authenticated without message encryption).
        return await this.rawPost(Buffer.from(envelope, 'utf8'), null, PLAIN_CONTENT_TYPE, reqTimeout);
      } catch (err) {
        if (err instanceof TransportBroken) {
          lastErr = err;
          this.connect();
          if (attempt >= 3) {
            throw new WinrmError(`transport failed after 4 attempts: ${(err as Error).message}`);
          }
          continue;
        }
        throw err;
      }
    }
    throw new WinrmError(`transport failed after 4 attempts: ${String(lastErr)}`);
  }

  private checkFault(status: number, body: Buffer): void {
    if (status === 200) return;
    const snippet = body.subarray(0, 2000).toString('utf8');
    throw new WinrmError(`HTTP ${status}: ${snippet}`);
  }

  // -- shell lifecycle --------------------------------------------------------

  /** Open a shell; returns its ShellId. */
  async openShell(opts: { codepage?: number; idleTimeoutMin?: number } = {}): Promise<string> {
    const codepage = opts.codepage ?? 65001;
    const body =
      '<rsp:Shell>' +
      '<rsp:InputStreams>stdin</rsp:InputStreams>' +
      '<rsp:OutputStreams>stdout stderr</rsp:OutputStreams>' +
      (opts.idleTimeoutMin ? `<rsp:IdleTimeOut>PT${opts.idleTimeoutMin}M</rsp:IdleTimeOut>` : '') +
      '</rsp:Shell>';
    const envelope = buildEnvelope(this.targetUrl, A_TRANSFER_CREATE, SHELL_CMD_URI, body, {
      options: { WINRS_NOPROFILE: 'FALSE', WINRS_CODEPAGE: String(codepage) },
      opTimeoutSec: 30,
    });
    const res = await this.doRequest(envelope, 30);
    this.checkFault(res.status, res.body);
    const shellId = parseShellId(res.body);
    if (!shellId) throw new WinrmError('no ShellId in create response');
    return shellId;
  }

  /** Dispatch a command in an existing shell; returns its CommandId. */
  async runCommand(shellId: string, command: string, arguments_ = '', opTimeoutSec = 30): Promise<string> {
    let body = '<rsp:CommandLine>';
    body += `<rsp:Command>${escapeXml(command)}</rsp:Command>`;
    if (arguments_) body += `<rsp:Arguments>${escapeXml(arguments_)}</rsp:Arguments>`;
    body += '</rsp:CommandLine>';
    const envelope = buildEnvelope(this.targetUrl, A_COMMAND, SHELL_CMD_URI, body, {
      shellId,
      options: { WINRS_CONSOLEMODE_STDIN: 'TRUE', WINRS_SKIP_CMD_SHELL: 'FALSE' },
      opTimeoutSec,
    });
    const res = await this.doRequest(envelope, opTimeoutSec);
    this.checkFault(res.status, res.body);
    const commandId = parseCommandId(res.body);
    if (!commandId) throw new WinrmError('no CommandId in command response');
    return commandId;
  }

  /**
   * One Receive op. Returns accumulated streams, exit code (once Done) and
   * the Done flag. Throws WinrmOpTimeout when the server's OperationTimeout
   * fault arrives (expected while the command runs — keep polling).
   */
  async receive(shellId: string, commandId: string, opTimeoutSec = 30): Promise<ReceiveResult> {
    const body =
      `<rsp:Receive><rsp:DesiredStream CommandId="${escapeXml(commandId)}">stdout stderr</rsp:DesiredStream></rsp:Receive>`;
    const envelope = buildEnvelope(this.targetUrl, A_RECEIVE, SHELL_CMD_URI, body, {
      shellId,
      opTimeoutSec,
    });
    const res = await this.doRequest(envelope, opTimeoutSec);
    if (res.status !== 200) {
      const [code] = parseFault(res.body);
      if (code !== null && parseInt(code, 10) === WSMAN_FAULT_OP_TIMEOUT) {
        throw new WinrmOpTimeout(`receive op timeout (fault ${code})`);
      }
      this.checkFault(res.status, res.body);
    }
    return parseReceiveResponse(res.body);
  }

  /**
   * Poll Receive until Done. Returns concatenated streams, exit code and
   * wall seconds. WinrmOpTimeout faults are expected mid-run and retried.
   */
  async runToCompletion(
    shellId: string,
    commandId: string,
    opts: { maxWaitSec?: number; opTimeoutSec?: number } = {},
  ): Promise<{ stdout: Buffer; stderr: Buffer; exitCode: number | null; elapsedSec: number }> {
    const maxWaitSec = opts.maxWaitSec ?? 240;
    const opTimeoutSec = opts.opTimeoutSec ?? 30;
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    const start = Date.now();
    for (;;) {
      if ((Date.now() - start) / 1000 > maxWaitSec) {
        throw new WinrmError(`command exceeded max_wait=${maxWaitSec}s`);
      }
      try {
        const r = await this.receive(shellId, commandId, opTimeoutSec);
        out.push(r.stdout);
        err.push(r.stderr);
        if (r.done) {
          return {
            stdout: Buffer.concat(out),
            stderr: Buffer.concat(err),
            exitCode: r.exitCode,
            elapsedSec: (Date.now() - start) / 1000,
          };
        }
      } catch (e) {
        if (e instanceof WinrmOpTimeout) continue; // expected while the command runs
        throw e;
      }
    }
  }

  /** Delete a shell. Returns false on any failure (best-effort cleanup). */
  async closeShell(shellId: string): Promise<boolean> {
    const envelope = buildEnvelope(this.targetUrl, A_TRANSFER_DELETE, SHELL_CMD_URI, '', {
      shellId,
      opTimeoutSec: 30,
    });
    try {
      const res = await this.doRequest(envelope, 30);
      return res.status === 200;
    } catch {
      return false;
    }
  }

  /** Send the terminate signal to a running command. Best-effort. */
  async signalTerminate(shellId: string, commandId: string): Promise<boolean> {
    const body =
      `<rsp:Signal CommandId="${escapeXml(commandId)}"><rsp:Code>${SIGNAL_TERMINATE}</rsp:Code></rsp:Signal>`;
    const envelope = buildEnvelope(this.targetUrl, A_SIGNAL, SHELL_CMD_URI, body, {
      shellId,
      opTimeoutSec: 30,
    });
    try {
      const res = await this.doRequest(envelope, 30);
      return res.status === 200;
    } catch {
      return false;
    }
  }

  /**
   * Full one-shot: open shell -> encoded PowerShell command -> receive ->
   * close (close always runs, even on failure).
   *
   * NOTE: PowerShell writes progress records as CLIXML to *stderr* even on
   * success (spike T4). Ignore stderr unless exitCode != 0 or stdout is empty.
   */
  async powershell(script: string, opts: PsOptions = {}): Promise<PsResult> {
    const codepage = opts.codepage ?? 65001;
    const maxWaitSec = opts.maxWaitSec ?? 240;
    const opTimeoutSec = opts.opTimeoutSec ?? 30;
    const encoded = Buffer.from(script, 'utf16le').toString('base64');
    const args = `-NoProfile -NonInteractive -EncodedCommand ${encoded}`;
    const t0 = Date.now();
    const shellId = await this.openShell({ codepage, idleTimeoutMin: opts.idleTimeoutMin });
    try {
      const commandId = await this.runCommand(shellId, 'powershell', args, opTimeoutSec);
      const r = await this.runToCompletion(shellId, commandId, { maxWaitSec, opTimeoutSec });
      return {
        shellId,
        stdout: r.stdout,
        stderr: r.stderr,
        exitCode: r.exitCode,
        elapsedSec: r.elapsedSec,
        totalSec: (Date.now() - t0) / 1000,
      };
    } finally {
      await this.closeShell(shellId);
    }
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** ntlm-auth compat-3 client flags + the spike's spec-typical additions. */
function clientNegotiateFlags(): number {
  return (
    NegotiateFlags.TARGET_INFO |
    NegotiateFlags.NEGOTIATE_128 |
    NegotiateFlags.NEGOTIATE_56 |
    NegotiateFlags.UNICODE |
    NegotiateFlags.VERSION |
    NegotiateFlags.KEY_EXCH |
    NegotiateFlags.ALWAYS_SIGN |
    NegotiateFlags.SIGN |
    NegotiateFlags.SEAL |
    // compat >= 2 → extended session security (ntlm-auth _set_ntlm_compatibility_flags)
    NegotiateFlags.EXTENDED_SESSIONSECURITY |
    // spike additions: spec-typical type-1 (ntlm-auth omits these)
    NegotiateFlags.NTLM |
    NegotiateFlags.OEM |
    NegotiateFlags.REQUEST_TARGET
  );
}

/** Extract the base64 NTLM token from a WWW-Authenticate header. */
export function extractChallengeToken(www: string): string | null {
  const up = www.toUpperCase();
  if (!up.includes('NTLM') && !up.includes('NEGOTIATE')) return null;
  for (const part of www.split(',')) {
    const trimmed = part.trim();
    const partUp = trimmed.toUpperCase();
    if (partUp.startsWith('NTLM ') || partUp.startsWith('NEGOTIATE ')) {
      return trimmed.split(' ').slice(1).join(' ').trim();
    }
  }
  return null;
}

/** Human-readable target-info dump for diagnostics (no secrets). */
function describeTargetInfo(ti: TargetInfo | null): Record<string, string | number> {
  const out: Record<string, string | number> = {};
  if (!ti) return out;
  const names: Record<number, string> = {
    [AvId.NB_COMPUTER_NAME]: 'NetbiosComputer',
    [AvId.NB_DOMAIN_NAME]: 'NetbiosDomain',
    [AvId.DNS_COMPUTER_NAME]: 'DnsComputerName',
    [AvId.DNS_DOMAIN_NAME]: 'DnsDomainName',
    [AvId.DNS_TREE_NAME]: 'DnsTreeName',
    [AvId.FLAGS]: 'Flags',
    [AvId.TIMESTAMP]: 'Timestamp',
    [AvId.SINGLE_HOST]: 'SingleHost',
    [AvId.TARGET_NAME]: 'TargetName',
    [AvId.CHANNEL_BINDINGS]: 'ChannelBindings',
  };
  for (const [avId, val] of ti.entries()) {
    const name = names[avId] ?? `AV_${avId}`;
    if (avId === AvId.TIMESTAMP && val.length === 8) {
      // 100ns ticks since 1601 — display only; precision beyond 2^53 is fine here.
      out[name] = Number(val.readBigUInt64LE(0));
    } else if (
      avId === AvId.NB_COMPUTER_NAME || avId === AvId.NB_DOMAIN_NAME ||
      avId === AvId.DNS_COMPUTER_NAME || avId === AvId.DNS_DOMAIN_NAME ||
      avId === AvId.TARGET_NAME
    ) {
      out[name] = val.toString('ascii').replace(/\0/g, '');
    } else {
      out[name] = val.toString('hex');
    }
  }
  return out;
}

/** Buffer.prototype.split equivalent (separator = Buffer). */
function bufSplit(haystack: Buffer, needle: Buffer): Buffer[] {
  if (needle.length === 0) return [haystack];
  const parts: Buffer[] = [];
  let off = 0;
  for (;;) {
    const idx = haystack.indexOf(needle, off);
    if (idx < 0) break;
    parts.push(haystack.subarray(off, idx));
    off = idx + needle.length;
  }
  parts.push(haystack.subarray(off));
  return parts;
}

/** Buffer.prototype.replaceAll equivalent (needle = Buffer). */
function bufReplaceAll(haystack: Buffer, needle: Buffer): Buffer {
  if (needle.length === 0) return haystack;
  const parts: Buffer[] = [];
  let off = 0;
  for (;;) {
    const idx = haystack.indexOf(needle, off);
    if (idx < 0) break;
    parts.push(haystack.subarray(off, idx));
    off = idx + needle.length;
  }
  parts.push(haystack.subarray(off));
  return Buffer.concat(parts);
}

/**
 * Decode WinRM stream bytes. Codepage 65001 = UTF-8; 437 = cp437 (embedded
 * table); anything else falls back to UTF-8. See ./cp437.ts.
 */
export function decodeStream(data: Buffer, codepage = 437): string {
  return decodeCp(data, codepage);
}