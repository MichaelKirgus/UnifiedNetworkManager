import type { WebSocket } from 'ws';

/**
 * WS ping/pong keepalive for ONE console socket (browser hop or plugin hop).
 *
 * Sends a protocol-level ping every `intervalMs`; each pong resets the
 * deadline. A socket that misses pongs for `pongTimeoutMs` — sleeping tab,
 * hung plugin, silently dead network path — is terminated, so the peer sees
 * a close and the console client can reconnect instead of hanging forever.
 *
 * Ping/pong are protocol frames, never 'message' events: invisible to
 * consoleProxy's verbatim byte pump and to the plugin's console protocol.
 * The `ws` library answers pings automatically while its event loop lives,
 * which is what makes the plugin hop reapeable without any SDK change.
 */
export interface ConsoleKeepaliveOptions {
  /** Ping interval in ms (default 15 s). */
  intervalMs?: number;
  /** Terminate after this long without a pong (default 45 s ≈ 2-3 missed pings). */
  pongTimeoutMs?: number;
  /** Invoked when the socket is terminated for missed pongs. */
  onMissed?: () => void;
}

/**
 * Starts the keepalive on `ws`. Returns a stop function that clears the
 * interval and removes the pong listener; safe to call more than once.
 */
export function startConsoleKeepalive(ws: WebSocket, opts: ConsoleKeepaliveOptions = {}): () => void {
  const intervalMs = opts.intervalMs ?? 15_000;
  const pongTimeoutMs = opts.pongTimeoutMs ?? 45_000;

  let lastPong = Date.now();
  let stopped = false;

  const onPong = (): void => {
    lastPong = Date.now();
  };
  ws.on('pong', onPong);

  const timer = setInterval(() => {
    if (stopped) return;
    if (Date.now() - lastPong > pongTimeoutMs) {
      stop();
      try { ws.terminate(); } catch { /* socket already gone */ }
      opts.onMissed?.();
      return;
    }
    try { ws.ping(); } catch { /* socket gone — close/error follows */ }
  }, intervalMs);

  function stop(): void {
    if (stopped) return;
    stopped = true;
    clearInterval(timer);
    try { ws.off('pong', onPong); } catch { /* noop */ }
  }

  return stop;
}