/**
 * Mock upsd TCP server for the NUT plugin's tests — implements just enough of
 * the NUT network protocol (RFC 9271 / net-protocol.txt) to exercise the real
 * client over real sockets: PROTVER/NETVER handshake, optional USERNAME/
 * PASSWORD auth, LIST VAR with canned values, and configurable failure modes
 * (hang, netverOnly, auth).
 *
 * Pitfalls honored (from the plugin-dev skill): the caller-passed port goes
 * straight to listen() — never undefined/ephemeral-by-accident; commands are
 * routed by first token.
 */

import net from 'net';

export interface MockUpsddOptions {
  /** Port to listen on; 0 = ephemeral (the returned `port` is the real one). */
  port: number;
  /** When set, LIST VAR requires a matching USERNAME/PASSWORD first. */
  auth?: { username: string; password: string };
  /** Canned variable values served by LIST VAR. */
  vars?: Record<string, string>;
  /** The only UPS name this mock knows (LIST VAR of anything else → ERR). */
  knownUps?: string;
  /** When set, accept connections but never answer anything. */
  hangMs?: number;
  /** When set, answer ERR to PROTVER (pre-2.8 upsd behaviour) — forces NETVER. */
  netverOnly?: boolean;
}

export interface MockUpsdd {
  /** The real bound port (resolved even when 0 was requested). */
  port: number;
  stop(): Promise<void>;
}

const DEFAULT_VARS: Record<string, string> = {
  'ups.status': 'OL',
  'battery.charge': '100',
};

/** Escape a value for the wire: backslash and quote get backslash-escaped. */
function escapeValue(v: string): string {
  return v.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

export async function startMockUpsdd(opts: MockUpsddOptions): Promise<MockUpsdd> {
  const vars = opts.vars ?? DEFAULT_VARS;
  const knownUps = opts.knownUps ?? 'nut';
  const sockets = new Set<net.Socket>();

  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));

    if (opts.hangMs !== undefined) {
      // Accept and hold — never answer, never close.
      return;
    }

    let buf = '';
    let authenticated = opts.auth === undefined;
    let pendingUser: string | null = null;

    socket.on('data', (chunk: Buffer) => {
      buf += chunk.toString('utf8');
      let nl: number;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl).replace(/\r$/, '').trim();
        buf = buf.slice(nl + 1);
        if (line) socket.write(handle(line) + '\n');
      }
    });

    function handle(line: string): string {
      const parts = line.split(/\s+/);
      const cmd = (parts[0] ?? '').toUpperCase();

      switch (cmd) {
        case 'PROTVER':
          return opts.netverOnly ? 'ERR UNKNOWN-CMD PROTVER' : '1.3';
        case 'NETVER':
          return '1.3';
        case 'USERNAME':
          pendingUser = parts[1] ?? '';
          return 'OK';
        case 'PASSWORD': {
          const pw = parts[1] ?? '';
          if (
            opts.auth &&
            pendingUser === opts.auth.username &&
            pw === opts.auth.password
          ) {
            authenticated = true;
            pendingUser = null;
            return 'OK';
          }
          pendingUser = null;
          return 'ERR ACCESS-DENIED';
        }
        case 'LIST': {
          const sub = (parts[1] ?? '').toUpperCase();
          const ups = parts[2] ?? '';
          if (sub !== 'VAR') return `ERR UNKNOWN-CMD ${line}`;
          if (opts.auth && !authenticated) return 'ERR ACCESS-DENIED';
          if (ups !== knownUps) return `ERR UPS [${ups}] not in list`;
          const out = [`BEGIN LIST VAR ${ups}`];
          for (const [name, value] of Object.entries(vars)) {
            out.push(`VAR ${ups} ${name} "${escapeValue(value)}"`);
          }
          out.push(`END LIST VAR ${ups}`);
          return out.join('\n');
        }
        default:
          return `ERR UNKNOWN-CMD ${cmd}`;
      }
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(opts.port, '127.0.0.1', resolve);
  });

  const address = server.address() as net.AddressInfo;

  return {
    port: address.port,
    stop: () =>
      new Promise<void>((resolve) => {
        for (const s of sockets) s.destroy();
        server.close(() => resolve());
      }),
  };
}