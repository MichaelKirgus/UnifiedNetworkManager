// @vitest-environment jsdom
/**
 * useConsoleSession reconnect-loop tests (plan 2026-12-28-console-robustness,
 * Task 3). jsdom + fakes: xterm is a recorder (writes + resize/data callbacks),
 * WebSocket is an instance-collecting fake, and the mint endpoint is a vi.fn —
 * the REAL ApiError class is kept via the partial client mock so `instanceof`
 * checks in the hook behave exactly as in production. Timers are faked so the
 * backoff ladder is deterministic.
 */
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { render, act, cleanup } from '@testing-library/react';
import { useConsoleSession, type CredentialPrompt } from './ConsoleDialog';
import { ApiError, type SessionCredentialCandidate } from '../api/client';

type Session = ReturnType<typeof useConsoleSession>;

// --- xterm fake: records writes, captures resize/data callbacks ----------------
const termState = vi.hoisted(() => ({
  writes: [] as string[],
  resizeCbs: [] as Array<(s: { cols: number; rows: number }) => void>,
  dataCbs: [] as Array<(d: string) => void>,
}));
vi.mock('@xterm/xterm', () => ({
  Terminal: class {
    cols = 80;
    rows = 24;
    onData(cb: (d: string) => void) { termState.dataCbs.push(cb); return { dispose() {} }; }
    onResize(cb: (s: { cols: number; rows: number }) => void) { termState.resizeCbs.push(cb); return { dispose() {} }; }
    focus() {}
    write(s: string | Uint8Array) { termState.writes.push(String(s)); }
    dispose() {}
    loadAddon() {}
    open() {}
  },
}));
vi.mock('@xterm/addon-fit', () => ({ FitAddon: class { fit() {} } }));

// --- api fake: only mintConsoleTicket is stubbed; ApiError/consoleSocketUrl stay real
const apiMock = vi.hoisted(() => ({ mintConsoleTicket: vi.fn() }));
vi.mock('../api/client', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../api/client')>();
  return { ...orig, api: { ...orig.api, ...apiMock } };
});

// --- WebSocket fake: collects every instance; tests drive open/close/message ---
class FakeWebSocket {
  static OPEN = 1;
  static CONNECTING = 0;
  static CLOSING = 2;
  static CLOSED = 3;
  static instances: FakeWebSocket[] = [];
  readyState = 0;
  binaryType = '';
  sent: unknown[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onerror: (() => void) | null = null;
  onclose: ((ev: { code: number; reason: string }) => void) | null = null;
  constructor(public url: string) { FakeWebSocket.instances.push(this); }
  send(d: unknown) { this.sent.push(d); }
  close() { this.readyState = 3; }
  // test helpers
  open() { this.readyState = 1; this.onopen?.(); }
  emitClose(code: number) { this.readyState = 3; this.onclose?.({ code, reason: '' }); }
  emitMessage(data: string) { this.onmessage?.({ data }); }
}

beforeAll(() => {
  vi.stubGlobal('WebSocket', FakeWebSocket);
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
});

// The session effect early-returns without a host element, so the hook must be
// rendered inside a component that mounts `hostRef` — same contract as the real
// dialog/page consumers.
function Harness({ onSession, onNeedCredential }: {
  onSession: (s: Session) => void;
  onNeedCredential?: (p: CredentialPrompt) => void;
}) {
  const session = useConsoleSession('dev1', undefined, '{}', undefined, onNeedCredential);
  onSession(session);
  return <div ref={session.hostRef} className="h-full w-full" />;
}

let session: Session;
/** render() — NOT renderHook(): the hook's effect needs a mounted host element,
 *  and renderHook never mounts JSX returned from its callback. */
function renderSession(onNeedCredential?: (p: CredentialPrompt) => void) {
  return render(<Harness onSession={(s) => { session = s; }} onNeedCredential={onNeedCredential} />);
}
/** Flush the mint microtask, then open the most recently constructed socket. */
async function connectNewest(): Promise<FakeWebSocket> {
  await act(async () => {});
  const ws = FakeWebSocket.instances[FakeWebSocket.instances.length - 1];
  if (!ws) throw new Error('no WebSocket constructed');
  await act(async () => { ws.open(); });
  return ws;
}

describe('useConsoleSession reconnect loop', () => {
  beforeEach(() => {
    FakeWebSocket.instances = [];
    termState.writes.length = 0;
    termState.resizeCbs.length = 0;
    termState.dataCbs.length = 0;
    apiMock.mintConsoleTicket.mockReset();
    vi.useFakeTimers();
  });
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  it('connects and renders connected status', async () => {
    apiMock.mintConsoleTicket.mockResolvedValue({ ticket: 't1' });
    renderSession();
    const ws = await connectNewest();
    expect(session.status).toBe('connected');
    expect(apiMock.mintConsoleTicket).toHaveBeenCalledTimes(1);
    expect(apiMock.mintConsoleTicket).toHaveBeenCalledWith('dev1', { context: {} });
    expect(ws.url).toContain('dev1');
    expect(ws.binaryType).toBe('arraybuffer');
  });

  it('reconnects after an unexpected drop', async () => {
    apiMock.mintConsoleTicket.mockResolvedValue({ ticket: 't1' });
    renderSession();
    const ws1 = await connectNewest();
    expect(session.status).toBe('connected');

    act(() => { ws1.emitClose(1006); });
    expect(session.status).toBe('reconnecting');
    expect(termState.writes.some((w) => /connection lost/.test(w))).toBe(true);

    await act(async () => { await vi.advanceTimersByTimeAsync(1500); });
    await act(async () => {}); // flush the re-mint microtask chain
    expect(apiMock.mintConsoleTicket).toHaveBeenCalledTimes(2);
    expect(FakeWebSocket.instances).toHaveLength(2);

    const ws2 = FakeWebSocket.instances[1];
    await act(async () => { ws2.open(); });
    expect(session.status).toBe('connected');
    expect(termState.writes.some((w) => /new shell session/.test(w))).toBe(true);
  });

  it('does not reconnect after a clean exit', async () => {
    apiMock.mintConsoleTicket.mockResolvedValue({ ticket: 't1' });
    renderSession();
    const ws = await connectNewest();

    act(() => { ws.emitMessage(JSON.stringify({ type: 'exit', code: 0 })); });
    act(() => { ws.emitClose(1000); });
    await act(async () => { await vi.advanceTimersByTimeAsync(5000); });

    expect(session.status).toBe('closed');
    expect(session.exitCode).toBe(0);
    expect(apiMock.mintConsoleTicket).toHaveBeenCalledTimes(1);
    expect(FakeWebSocket.instances).toHaveLength(1);
  });

  it('stops on 401 at re-mint', async () => {
    apiMock.mintConsoleTicket.mockResolvedValue({ ticket: 't1' });
    renderSession();
    const ws = await connectNewest();
    act(() => { ws.emitClose(1006); });

    apiMock.mintConsoleTicket.mockRejectedValueOnce(new ApiError('jwt expired', 401));
    await act(async () => { await vi.advanceTimersByTimeAsync(1500); });

    expect(session.status).toBe('closed');
    expect(session.error).toBe('Session expired — sign in again.');
    expect(apiMock.mintConsoleTicket).toHaveBeenCalledTimes(2);
    expect(FakeWebSocket.instances).toHaveLength(1); // mint failed before a second socket

    await act(async () => { await vi.advanceTimersByTimeAsync(10000); });
    expect(apiMock.mintConsoleTicket).toHaveBeenCalledTimes(2); // no further retries
  });

  it('opens the credential picker on 409 at re-mint and stops', async () => {
    apiMock.mintConsoleTicket.mockResolvedValue({ ticket: 't1' });
    const onNeedCredential = vi.fn();
    renderSession(onNeedCredential);
    const ws = await connectNewest();
    act(() => { ws.emitClose(1006); });

    const candidate: SessionCredentialCandidate = { id: 'sec1', label: 'root', type: 'ssh', own: true };
    apiMock.mintConsoleTicket.mockRejectedValueOnce(
      new ApiError('pick one', 409, undefined, 'credential_selection_required', [candidate])
    );
    await act(async () => { await vi.advanceTimersByTimeAsync(1500); });

    expect(onNeedCredential).toHaveBeenCalledTimes(1);
    expect(onNeedCredential.mock.calls[0][0]).toMatchObject({ candidates: [candidate], defaultId: null });
    await act(async () => { await vi.advanceTimersByTimeAsync(10000); });
    expect(apiMock.mintConsoleTicket).toHaveBeenCalledTimes(2); // no retry after picker
  });

  it('unmount during reconnect leaks nothing', async () => {
    apiMock.mintConsoleTicket.mockResolvedValue({ ticket: 't1' });
    const { unmount } = renderSession();
    await act(async () => {});
    const ws = FakeWebSocket.instances[0];
    await act(async () => { ws.open(); });
    act(() => { ws.emitClose(1006); });

    unmount();
    await act(async () => { await vi.advanceTimersByTimeAsync(10000); });
    expect(apiMock.mintConsoleTicket).toHaveBeenCalledTimes(1); // timer cleared on unmount
  });

  it('input and resize while reconnecting are no-ops', async () => {
    apiMock.mintConsoleTicket.mockResolvedValue({ ticket: 't1' });
    renderSession();
    const ws = await connectNewest();
    act(() => { ws.emitClose(1006); });

    const sentBefore = FakeWebSocket.instances.map((w) => w.sent.length);
    expect(() => {
      for (const cb of termState.resizeCbs) cb({ cols: 100, rows: 30 });
      for (const cb of termState.dataCbs) cb('ls\r');
    }).not.toThrow();
    expect(FakeWebSocket.instances.map((w) => w.sent.length)).toEqual(sentBefore);
  });
});