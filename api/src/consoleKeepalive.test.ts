/**
 * consoleKeepalive unit tests (plan 2026-12-28-console-robustness, Task 1).
 *
 * Fake-socket timing tests pin the ping/pong arithmetic under jest fake
 * timers; one real `ws` pair proves the auto-pong contract the design relies
 * on (the `ws` library answers protocol pings from the event loop).
 */
import http from 'http';
import WebSocket, { WebSocketServer } from 'ws';
import { startConsoleKeepalive } from './consoleKeepalive';

/** Minimal socket stand-in: the helper only touches ping/terminate/on/off. */
function fakeSocket() {
  const listeners: Record<string, Array<(...a: unknown[]) => void>> = {};
  return {
    ping: jest.fn(),
    terminate: jest.fn(),
    on: jest.fn((ev: string, cb: (...a: unknown[]) => void) => { (listeners[ev] ??= []).push(cb); }),
    off: jest.fn((ev: string, cb: (...a: unknown[]) => void) => {
      const arr = listeners[ev] ?? [];
      const i = arr.indexOf(cb);
      if (i >= 0) arr.splice(i, 1);
    }),
    emit: (ev: string, ...a: unknown[]) => (listeners[ev] ?? []).forEach((cb) => cb(...a)),
  };
}

describe('startConsoleKeepalive (fake socket, fake timers)', () => {
  beforeEach(() => { jest.useFakeTimers(); });
  afterEach(() => { jest.useRealTimers(); });

  it('pings every intervalMs', () => {
    const s = fakeSocket();
    startConsoleKeepalive(s as unknown as WebSocket, { intervalMs: 100, pongTimeoutMs: 10_000 });
    jest.advanceTimersByTime(300);
    expect(s.ping).toHaveBeenCalledTimes(3);
  });

  it('terminates when no pong arrives within pongTimeoutMs', () => {
    const s = fakeSocket();
    const onMissed = jest.fn();
    startConsoleKeepalive(s as unknown as WebSocket, { intervalMs: 100, pongTimeoutMs: 300, onMissed });
    jest.advanceTimersByTime(500); // no pong ever emitted
    expect(s.terminate).toHaveBeenCalledTimes(1);
    expect(onMissed).toHaveBeenCalledTimes(1);
  });

  it('stays alive while pongs arrive', () => {
    const s = fakeSocket();
    startConsoleKeepalive(s as unknown as WebSocket, { intervalMs: 100, pongTimeoutMs: 300 });
    for (let i = 0; i < 10; i++) {
      jest.advanceTimersByTime(100);
      s.emit('pong');
    }
    expect(s.terminate).not.toHaveBeenCalled();
  });

  it('stop() halts pinging', () => {
    const s = fakeSocket();
    const stop = startConsoleKeepalive(s as unknown as WebSocket, { intervalMs: 100, pongTimeoutMs: 10_000 });
    jest.advanceTimersByTime(100);
    stop();
    jest.advanceTimersByTime(500);
    expect(s.ping).toHaveBeenCalledTimes(1);
  });
});

describe('startConsoleKeepalive (real ws pair)', () => {
  it('survives real auto-pongs and stops cleanly', async () => {
    const server = http.createServer();
    const wss = new WebSocketServer({ server });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const port = (server.address() as { port: number }).port;
    const connected = new Promise<WebSocket>((r) => wss.on('connection', (ws) => r(ws)));
    const client = new WebSocket(`ws://127.0.0.1:${port}`);
    const serverConn = await connected;

    const stop = startConsoleKeepalive(serverConn, { intervalMs: 50, pongTimeoutMs: 200 });
    await new Promise((r) => setTimeout(r, 300)); // ~6 ping cycles
    expect(serverConn.readyState).toBe(WebSocket.OPEN);
    stop();

    client.close();
    serverConn.close();
    wss.close();
    server.close();
  });
});