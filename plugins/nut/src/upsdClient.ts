/**
 * upsd wire-protocol client — NUT network protocol (RFC 9271 / NUT
 * net-protocol.txt) over raw TCP, no dependencies beyond node:net.
 *
 * Conversation per call (one poll = one round-trip sequence):
 *   PROTVER            → version line (ERR on pre-2.8 servers → NETVER fallback)
 *   [USERNAME/PASSWORD]→ only when credentials are given (NUT historically
 *                        allows anonymous read-only access)
 *   LIST VAR <ups>     → BEGIN LIST VAR / VAR lines / END LIST VAR
 *
 * Every failure mode maps to a typed UpsdError code:
 *   connect   — TCP-level failure (refused, unreachable, DNS)
 *   timeout   — server accepted but did not answer within timeoutMs
 *   auth      — upsd rejected USERNAME/PASSWORD (ERR ACCESS-DENIED & co.)
 *   notfound  — the UPS name is not configured on this upsd
 *   protocol  — any other ERR response / unexpected close
 */

import net from 'net';

export type UpsdErrorCode = 'connect' | 'timeout' | 'protocol' | 'auth' | 'notfound';

export class UpsdError extends Error {
  readonly code: UpsdErrorCode;
  constructor(code: UpsdErrorCode, message: string) {
    super(message);
    this.name = 'UpsdError';
    this.code = code;
  }
}

export interface UpsdClientOptions {
  host: string;
  port: number;
  /** Overall per-request deadline in ms — covers connect AND conversation. */
  timeoutMs: number;
  /** The UPS name as configured in upsd's ups.conf (e.g. "nut" on TrueNAS). */
  upsName: string;
  /** Optional upsd.users login — omit for anonymous read-only access. */
  username?: string;
  password?: string;
}

/** Unescape a quoted VAR value: \" → " and \\ → \. */
function unescapeValue(v: string): string {
  return v.replace(/\\(["\\])/g, '$1');
}

/** Map an upsd ERR line to a typed UpsdError. */
function mapErrLine(line: string, upsName: string): UpsdError {
  if (/ACCESS-DENIED|PASSWORD|USERNAME|AUTH/i.test(line)) {
    return new UpsdError('auth', `upsd authentication failed: ${line}`);
  }
  if (/not in list|UNKNOWN-UPS|NO-SUCH/i.test(line)) {
    return new UpsdError('notfound', `UPS '${upsName}' not available on upsd: ${line}`);
  }
  return new UpsdError('protocol', `upsd protocol error: ${line}`);
}

function connectSocket(host: string, port: number, timeoutMs: number): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host, port });
    const detach = () => {
      socket.removeListener('connect', onConnect);
      socket.removeListener('error', onError);
      socket.removeListener('timeout', onTimeout);
    };
    const onConnect = () => {
      detach();
      socket.setTimeout(0); // conversation deadline takes over below
      resolve(socket);
    };
    const onError = (err: NodeJS.ErrnoException) => {
      detach();
      socket.destroy();
      reject(
        new UpsdError(
          'connect',
          `cannot reach upsd at ${host}:${port}: ${err.message}`,
        ),
      );
    };
    const onTimeout = () => {
      detach();
      socket.destroy();
      reject(
        new UpsdError('timeout', `connect to upsd at ${host}:${port} timed out after ${timeoutMs} ms`),
      );
    };
    socket.once('connect', onConnect);
    socket.once('error', onError);
    socket.once('timeout', onTimeout);
    socket.setTimeout(timeoutMs);
  });
}

/**
 * Fetch all variables of one UPS from upsd in a single LIST VAR round-trip.
 * Resolves with the variable map (variable name → value); rejects with
 * UpsdError on any failure. Never leaks the socket.
 */
export async function listUpsVars(opts: UpsdClientOptions): Promise<Map<string, string>> {
  const socket = await connectSocket(opts.host, opts.port, opts.timeoutMs);

  // Overall conversation deadline: an accepted-but-silent server must not
  // hold the poll past timeoutMs.
  let deadlineError: UpsdError | null = null;
  const timer = setTimeout(() => {
    deadlineError = new UpsdError(
      'timeout',
      `upsd at ${opts.host}:${opts.port} did not answer within ${opts.timeoutMs} ms`,
    );
    socket.destroy();
  }, opts.timeoutMs);

  const lines: string[] = [];
  const waiters: Array<{ resolve: (line: string) => void; reject: (err: Error) => void }> = [];
  let closed = false;

  socket.setEncoding('utf8');
  let buf = '';
  socket.on('data', (chunk: string) => {
    buf += chunk;
    let nl: number;
    while ((nl = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, nl).replace(/\r$/, '');
      buf = buf.slice(nl + 1);
      const w = waiters.shift();
      if (w) w.resolve(line);
      else lines.push(line);
    }
  });
  const failWaiters = (err: UpsdError) => {
    closed = true;
    while (waiters.length) waiters.shift()!.reject(err);
  };
  socket.on('error', (err: Error) => {
    failWaiters(new UpsdError('connect', `upsd connection error at ${opts.host}:${opts.port}: ${err.message}`));
  });
  socket.on('close', () => {
    failWaiters(
      deadlineError ??
        new UpsdError('protocol', `upsd at ${opts.host}:${opts.port} closed the connection`),
    );
  });

  const readLine = (): Promise<string> => {
    if (lines.length) return Promise.resolve(lines.shift() as string);
    if (closed) {
      return Promise.reject(
        deadlineError ?? new UpsdError('protocol', 'upsd connection closed'),
      );
    }
    return new Promise((resolve, reject) => waiters.push({ resolve, reject }));
  };

  try {
    // Handshake: PROTVER (NUT >= 2.8); pre-2.8 servers only know NETVER.
    socket.write('PROTVER\n');
    let ver = await readLine();
    if (ver.startsWith('ERR')) {
      socket.write('NETVER\n');
      ver = await readLine();
      if (ver.startsWith('ERR')) throw mapErrLine(ver, opts.upsName);
    }

    // Optional authentication (upsd.users). NUT default installs allow
    // anonymous read-only access, so this only runs when credentials exist.
    if (opts.username !== undefined) {
      socket.write(`USERNAME ${opts.username}\n`);
      let r = await readLine();
      if (r.startsWith('ERR')) throw mapErrLine(r, opts.upsName);
      socket.write(`PASSWORD ${opts.password ?? ''}\n`);
      r = await readLine();
      if (r.startsWith('ERR')) throw mapErrLine(r, opts.upsName);
    }

    // Data: one LIST VAR round-trip returns every variable of the UPS.
    socket.write(`LIST VAR ${opts.upsName}\n`);
    const first = await readLine();
    if (first.startsWith('ERR')) throw mapErrLine(first, opts.upsName);

    const vars = new Map<string, string>();
    for (;;) {
      const line = await readLine();
      if (line.startsWith('END LIST')) break;
      const m = /^VAR\s+\S+\s+(\S+)\s+"(.*)"$/.exec(line);
      if (m) vars.set(m[1] as string, unescapeValue(m[2] as string));
    }
    return vars;
  } finally {
    clearTimeout(timer);
    socket.destroy();
  }
}