# Console Robustness Implementation Plan (detect + auto-reconnect)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the SSH console self-heal: dead connections are detected via WS ping/pong heartbeat and the browser client auto-reconnects (fresh shell) with backoff, while clean exits stay clean.

**Architecture:** API-side keepalive helper (new `consoleKeepalive.ts`) pings both proxy sockets and reaps silent ones; `consoleProxy.ts` wires it into the existing verbatim pipe. Webapp side: pure backoff/close-classification utils + a reconnect loop inside `useConsoleSession` (re-mint ticket per attempt) + `reconnecting` status surfaced in the pill and a banner with a manual "Reconnect now" button.

**Tech Stack:** api — TypeScript, `ws`, jest (ts-jest, node env). webapp — React 19, vitest (jsdom via docblock), @testing-library/react, @xterm/xterm.

**Spec:** `docs/superpowers/specs/2026-12-28-console-file-robustness-design.md` (section "Console" + §1 Heartbeat, §2 Client reconnect loop)

## Global Constraints

- Work in a dedicated git worktree `.worktrees/console-file-robustness`, branch `feat/console-file-robustness` (created per superpowers:using-git-worktrees). The shared checkout may have another session's WIP — never touch it.
- Worktree base: run `git merge-base --is-ancestor origin/main feat/gateway-groups-health && echo OK`. If OK, base on `origin/main` (node_modules in the main checkout match that dependency era); otherwise base on local `main`. Then symlink `node_modules` from the main checkout into the worktree (`api/`, `webapp/`, `packages/plugin-sdk/`) and RUN THE BASELINE SUITES (Task 5 commands) on the pristine worktree — they must be green before any change. If red for dependency reasons, `npm ci` in the affected package instead of symlinking.
- **Commits only on explicit user authorization** (standing user rule): every "Commit" step below is a PROPOSAL — batch them and ask the user before running any `git commit`. Never `git add -A`; stage files explicitly by path.
- Test budgets (8 GiB cgroup): api `npx jest --maxWorkers=2`, webapp `npx vitest run --maxWorkers=1`.
- No changes to the plugin SDK, no plugins, no new HTTP routes (no OpenAPI churn). The proxy stays a verbatim byte pump — heartbeat uses protocol-level WS ping/pong frames only.
- Constants pinned by the spec: heartbeat interval **15 s**, pong timeout **45 s**, backoff ladder **1→15 s cap, ±25 % jitter**, retry-pause when `navigator.onLine === false`.

## Review Focus

Failure modes the spec implies but no single test pins on its own — each is pinned by the named test in the owning task:

1. Clean remote exit (`exit` control message) must NOT trigger reconnect — pin: Task 3 test "does not reconnect after a clean exit".
2. Re-mint 409 mid-reconnect must open the credential picker exactly once and stop retrying — pin: Task 3 test "opens the credential picker on 409 at re-mint".
3. Unmount while `reconnecting` must leak no timers and fire no state updates — pin: Task 3 test "unmount during reconnect leaks nothing".
4. Resize/keystrokes while the socket is down must be no-ops, not throws — pin: Task 3 test "input and resize while reconnecting are no-ops".
5. Two consoles open at once (dialog + popped-out window) are independent sessions; a drop in one must not affect the other — no cheap automation; pin: Task 5 manual QA checklist item, reported to the user.

---

### Task 1: API keepalive helper + proxy wiring

**Files:**
- Create: `api/src/consoleKeepalive.ts`
- Create: `api/src/consoleKeepalive.test.ts`
- Modify: `api/src/consoleProxy.ts` (`pipePair` ~line 79-99; wiring at ~line 202)

**Interfaces:**
- Consumes: nothing (Task 1 is independent).
- Produces (used only inside api; no later task depends on it):
  ```ts
  export interface ConsoleKeepaliveOptions {
    intervalMs?: number;     // default 15_000
    pongTimeoutMs?: number;  // default 45_000
    onMissed?: () => void;   // invoked right before terminate()
  }
  export function startConsoleKeepalive(ws: WebSocket, opts?: ConsoleKeepaliveOptions): () => void; // stop fn, idempotent
  ```
  `pipePair(a, b, onFinish?)` — third optional arg invoked once inside `finish()` after both sockets close (used to stop keepalives when the chain unwinds).
- Note: Tasks 1-2 were implemented and ledger-recorded by an earlier session of this plan; the interface block above reflects the shipped code (concrete `ws` `WebSocket` type, stop-function return).

- [ ] **Step 1: Write the failing test** — `api/src/consoleKeepalive.test.ts` (jest, node env, no docblock needed):

```ts
import { startConsoleKeepalive } from './consoleKeepalive';

class FakeSocket {
  pings = 0;
  terminated = false;
  private pongListeners: Array<() => void> = [];
  ping(): void { this.pings++; }
  on(_ev: string, fn: () => void): void { this.pongListeners.push(fn); }
  off(_ev: string, fn: () => void): void { this.pongListeners = this.pongListeners.filter((f) => f !== fn); }
  terminate(): void { this.terminated = true; }
  emitPong(): void { for (const f of [...this.pongListeners]) f(); }
}
```

Five tests (all fake-timer tests use `jest.useFakeTimers()` — modern timers also mock `Date.now`, which the helper's deadline check relies on):

1. `it('pings every intervalMs')` — `{ intervalMs: 1000, pongTimeoutMs: 5000 }`; `jest.advanceTimersByTime(3000)` → `pings === 3`, `terminated === false`.
2. `it('reaps a socket with no pongs within pongTimeoutMs')` — `{ intervalMs: 1000, pongTimeoutMs: 2500, onMissed }`; advance 3000 → `terminated === true`, `onMissed` called exactly once, `pings === 2` (ticks at 1000/2000 ping; the 3000 tick reaps instead); advance 5000 more → `pings` still 2 (interval cleared).
3. `it('stays alive while pongs arrive')` — `{ intervalMs: 1000, pongTimeoutMs: 2500 }`; loop 10×: `advanceTimersByTime(1000)` then `emitPong()` → `terminated === false`.
4. `it('stop() halts pinging and removes the pong listener')` — advance 1000 (pings=1), `stop()`, advance 5000 → `pings === 1`.
5. `it('keeps a real ws connection alive (auto-pong)')` — REAL timers: `http.createServer()` + `new WebSocketServer({ server })` on port 0; connect a `new WebSocket(ws://127.0.0.1:port)` client; `startConsoleKeepalive(serverConn, { intervalMs: 50, pongTimeoutMs: 200 })`; `await new Promise(r => setTimeout(r, 300))` → `serverConn.readyState === WebSocket.OPEN` (the `ws` client auto-pongs); then `stop()`, close client+server, close the test.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd api && npx jest consoleKeepalive --maxWorkers=2`
Expected: FAIL — "Cannot find module './consoleKeepalive'".

- [ ] **Step 3: Implement `api/src/consoleKeepalive.ts`**

Signature per the Interfaces block. Behavior: `lastPong = Date.now()` at start; `setInterval` every `intervalMs`: if `Date.now() - lastPong >= pongTimeoutMs` → `stop()`, `socket.terminate()`, `opts.onMissed?.()`; else `socket.ping()`. `'pong'` listener refreshes `lastPong`. `stop()` = `clearInterval` + `socket.off('pong', listener)`; idempotent. Defaults `intervalMs = 15_000`, `pongTimeoutMs = 45_000`. Wrap `ping()`/`terminate()` in try/catch (socket may be mid-close).

- [ ] **Step 4: Run test to verify it passes**

Run: `cd api && npx jest consoleKeepalive --maxWorkers=2`
Expected: PASS (5 tests).

- [ ] **Step 5: Wire into `consoleProxy.ts`**

(a) `pipePair` gains the optional third parameter and calls it inside `finish()` after the close loop:
```ts
function pipePair(a: WebSocket, b: WebSocket, onFinish?: () => void): void {
```
(b) Replace the bare `pipePair(client, upstream);` call (~line 202) with:
```ts
const stopClientKa = startConsoleKeepalive(client);
const stopUpstreamKa = startConsoleKeepalive(upstream);
pipePair(client, upstream, () => { stopClientKa(); stopUpstreamKa(); });
```
plus `import { startConsoleKeepalive } from './consoleKeepalive';`. No `onMissed` — terminate → 'close' → `finish()` unwinds the chain and the browser sees the drop.

- [ ] **Step 6: Typecheck + full api suite**

Run: `cd api && npx tsc --noEmit && npx jest --maxWorkers=2`
Expected: typecheck clean; full suite green (baseline from setup must still hold).

- [ ] **Step 7: Commit (PROPOSAL — needs user authorization)**

```bash
git add api/src/consoleKeepalive.ts api/src/consoleKeepalive.test.ts api/src/consoleProxy.ts
git commit -m "feat(api): WS ping/pong keepalive for the console proxy — reap dead sockets in ~45s"
```

---

### Task 2: Webapp reconnect utils

**Files:**
- Create: `webapp/src/utils/reconnect.ts`
- Create: `webapp/src/utils/reconnect.test.ts`

**Interfaces:**
- Consumes: nothing.
- Produces (Task 3 imports these):
  ```ts
  export interface BackoffOptions { baseMs?: number; capMs?: number; jitter?: number } // defaults 1000 / 15000 / 0.25
  export function nextBackoffMs(attempt: number, opts?: BackoffOptions): number; // attempt 1-based; <1 clamps to 1
  export function isUnexpectedWsClose(code: number): boolean; // code !== 1000
  ```

- [ ] **Step 1: Write the failing test** — `webapp/src/utils/reconnect.test.ts` (node env, no jsdom docblock):

```ts
import { describe, it, expect } from 'vitest';
import { nextBackoffMs, isUnexpectedWsClose } from './reconnect';
```

Tests:
1. `it('grows exponentially to the cap with jitter off')` — `nextBackoffMs(n, { jitter: 0 })` for n=1..7 → `[1000, 2000, 4000, 8000, 15000, 15000, 15000]`.
2. `it('clamps attempts below 1 to the base delay')` — n=0 and n=-3 with `{ jitter: 0 }` → 1000.
3. `it('keeps jittered values within ±jitter of the raw ladder')` — for n=1..7, 200 samples of `nextBackoffMs(n)` (defaults) each within `[round(raw*0.75), round(raw*1.25)]` where raw is the jitter-0 value.
4. `it('classifies close codes')` — `isUnexpectedWsClose(1000) === false`; 1001, 1006, 1011, 1012 → true.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/utils/reconnect.test.ts --maxWorkers=1`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `webapp/src/utils/reconnect.ts`**

`nextBackoffMs`: `a = max(1, floor(attempt))`; `raw = min(baseMs * 2^(a-1), capMs)`; jittered = `round(raw * (1 + (Math.random()*2 - 1) * jitter))`. `isUnexpectedWsClose`: `code !== 1000`. JSDoc on both referencing the console reconnect loop.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd webapp && npx vitest run src/utils/reconnect.test.ts --maxWorkers=1`
Expected: PASS (4 tests).

- [ ] **Step 5: Commit (PROPOSAL — needs user authorization)**

```bash
git add webapp/src/utils/reconnect.ts webapp/src/utils/reconnect.test.ts
git commit -m "feat(webapp): reconnect backoff + close-classification utils"
```

---

### Task 3: `useConsoleSession` reconnect loop

**Files:**
- Modify: `webapp/src/components/ConsoleDialog.tsx` (hook at lines 64-246; status type line 46)
- Create: `webapp/src/components/useConsoleSession.test.tsx`

**Interfaces:**
- Consumes: Task 2's `nextBackoffMs`, `isUnexpectedWsClose` from `../utils/reconnect`.
- Produces (Task 4 uses):
  - `ConsoleStatus` gains `'reconnecting'`: `type ConsoleStatus = 'connecting' | 'connected' | 'reconnecting' | 'closed';`
  - Hook return: `{ hostRef, status, error, exitCode, reconnectNow }` where `reconnectNow: () => void` (immediate attempt, resets backoff; safe to call any time).

**Behavior contract (pin these exactly):**
- Connection logic moves into a `connect()` closure inside the existing effect; terminal setup/subscriptions/cleanup stay as-is. Effect deps unchanged: `[deviceId, pluginId, contextKey, secretId]`.
- Per-connection state: `ws`, `attempt = 0`, `exitMsgSeen = false`, `hadDrop = false`, `reconnectTimer`, plus a `scheduleGuard` so only one schedule is pending at a time.
- `onopen`: `attempt = 0`; if `hadDrop` → `term.write('\r\n\x1b[2m--- new shell session — previous output is scrollback only ---\x1b[0m\r\n')`, `hadDrop = false`; `setStatus('connected')`; `term.focus()`; `sendResize()`.
- `onmessage`: unchanged, except `'exit'` also sets `exitMsgSeen = true`.
- `onerror`: no-op (close always follows; drop handling lives in onclose).
- `onclose(ev)`: if `disposed` return. If `exitMsgSeen || ev.code === 1000` → existing clean behavior (`setStatus(s => s === 'connected' ? 'closed' : s)`; error banner only when `exitCodeRef.current === null && ev.code !== 1000`). Else if `isUnexpectedWsClose(ev.code)` → `scheduleReconnect(ev.code)`.
- `scheduleReconnect(code?)`: if already scheduled or disposed → return. `hadDrop = true`; `term.write('\r\n\x1b[2m--- connection lost' + (code != null ? ` (code ${code})` : '') + ' — reconnecting… ---\x1b[0m\r\n')`; `setStatus('reconnecting')`; `setError(null)`; if `navigator.onLine === false` → return (the one-shot `'online'` listener resumes; register it once per effect); else `attempt += 1` and `reconnectTimer = window.setTimeout(() => { reconnectTimer = undefined; void connect(); }, nextBackoffMs(attempt))`.
- Mint failure inside `connect()`: 409 `credential_selection_required` → `onNeedCredentialRef.current?.(...)` + `setStatus('connecting')` + STOP (no retry — user must pick; picking re-runs the effect). `ApiError` with `status === 401 || status === 403` → `setStatus('closed')` + `setError('Session expired — sign in again.')` + STOP. Any other error (network, 5xx) → `scheduleReconnect()` (no code). A throw from the `new WebSocket(...)` constructor is treated the same as a network mint failure → `scheduleReconnect()` (no code).
- `online` listener (window): when it fires and status is reconnecting → `attempt = 0`; clear timer; `void connect()`.
- `visibilitychange` (document): when `document.visibilityState === 'visible'` and status is reconnecting → same as online.
- `reconnectNow`: clears pending timer, `attempt = 0`, `void connect()` immediately (works even while offline — failure re-enters scheduleReconnect which re-pauses). Exposed through a ref set inside the effect so the hook's return stays stable.
- Cleanup: clear reconnect timer, remove `online`/`visibilitychange` listeners, close ws (existing), dispose term (existing).
- Wording of the two separator lines may be tweaked by the implementer; their structure (drop separator on schedule, success separator on the first open after a drop) and the ANSI dim escape are pinned.

- [ ] **Step 1: Write the failing test** — `webapp/src/components/useConsoleSession.test.tsx`, jsdom docblock first line:

```tsx
/**
 * @vitest-environment jsdom
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook, act } from '@testing-library/react';
```

Mock setup (hoisted; the hook module imports these at load):
```tsx
const writes: string[] = [];
const resizeCbs: Array<(s: { cols: number; rows: number }) => void> = [];
const dataCbs: Array<(d: string) => void> = [];
vi.mock('@xterm/xterm', () => ({
  Terminal: class {
    cols = 80; rows = 24;
    onData(cb: (d: string) => void) { dataCbs.push(cb); return { dispose() {} }; }
    onResize(cb: (s: { cols: number; rows: number }) => void) { resizeCbs.push(cb); return { dispose() {} }; }
    focus() {} write(s: string) { writes.push(String(s)); } dispose() {} loadAddon() {} open() {}
  },
}));
vi.mock('@xterm/addon-fit', () => ({ FitAddon: class { fit() {} } }));

class MockApiError extends Error {
  status: number; code?: string; candidates?: unknown[];
  constructor(msg: string, status: number, code?: string) { super(msg); this.name = 'ApiError'; this.status = status; this.code = code; }
}
const mintConsoleTicket = vi.fn();
vi.mock('../api/client', () => ({
  api: { mintConsoleTicket: (...a: unknown[]) => mintConsoleTicket(...a) },
  consoleSocketUrl: (d: string, t: string) => `wss://test.invalid/${d}/${t}`,
  ApiError: MockApiError,
}));

class FakeWebSocket {
  static OPEN = 1; static CONNECTING = 0; static CLOSING = 2; static CLOSED = 3;
  static instances: FakeWebSocket[] = [];
  readyState = 0; binaryType = ''; sent: unknown[] = [];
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
vi.stubGlobal('WebSocket', FakeWebSocket);
vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
```
Reset in `beforeEach`: `FakeWebSocket.instances = []; writes.length = 0; resizeCbs.length = 0; mintConsoleTicket.mockReset(); jest.useFakeTimers()` → in vitest: `vi.useFakeTimers()`; `afterEach`: `vi.useRealTimers()`.

Tests (each renders `renderHook(() => useConsoleSession('dev1'))`; helper `const firstWs = () => FakeWebSocket.instances[0]`):

1. `it('connects and renders connected status')` — mint resolves `{ ticket: 't1' }`; `await act(async () => { firstWs().open(); })` → `result.current.status === 'connected'`, one mint call with `{ context: {} }`.
2. `it('reconnects after an unexpected drop')` — connect as above; `act(() => firstWs().emitClose(1006))` → status `'reconnecting'`, `writes` contains a line matching `/connection lost/`; `await act(async () => { await vi.advanceTimersByTimeAsync(1500); })` → mint called twice, `FakeWebSocket.instances.length === 2`; open the second ws → status `'connected'`, `writes` contains `/new shell session/`.
3. `it('does not reconnect after a clean exit')` — connect; `act(() => firstWs().emitMessage(JSON.stringify({ type: 'exit', code: 0 })))`; `act(() => firstWs().emitClose(1000))`; `await act(async () => { await vi.advanceTimersByTimeAsync(5000); })` → status `'closed'`, `exitCode === 0`, mint called once, `instances.length === 1`.
4. `it('stops on 401 at re-mint')` — connect; drop; `mintConsoleTicket.mockRejectedValueOnce(new MockApiError('jwt expired', 401))`; advance 1500 → status `'closed'`, `error === 'Session expired — sign in again.'`, mint called twice, `instances.length === 1` (no second socket — mint failed first), advance 10000 more → mint still twice.
5. `it('opens the credential picker on 409 at re-mint and stops')` — connect; drop; mint rejects with `new MockApiError('pick one', 409, 'credential_selection_required')` with `candidates` set to `[{ id: 'sec1', label: 'root' }]` (the mock class has the field); `onNeedCredential` spy called once with those candidates; advance 10000 → mint still twice.
6. `it('unmount during reconnect leaks nothing')` — connect; drop (status reconnecting); `unmount()`; `await act(async () => { await vi.advanceTimersByTimeAsync(10000); })` → mint called once total, no throw.
7. `it('input and resize while reconnecting are no-ops')` — connect; drop; call each `resizeCbs` entry with `{ cols: 100, rows: 30 }` and each `dataCbs` entry with `'ls\r'` → no throw, and `sent` arrays on all instances unchanged after the drop (the `ws.readyState === WebSocket.OPEN` guards hold).

Note: the hook reads `navigator.onLine` — jsdom defaults it to `true`; no override needed. The backoff jitter means the retry timer fires anywhere in [750, 1250] ms for attempt 1 — `advanceTimersByTimeAsync(1500)` covers it deterministically.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/components/useConsoleSession.test.tsx --maxWorkers=1`
Expected: FAIL — reconnect tests fail (no reconnect logic yet); test 1 may already pass (baseline behavior).

- [ ] **Step 3: Implement the reconnect loop in `useConsoleSession`** per the Behavior contract above. Keep the diff surgical: terminal setup, fit loop, data/resize subscriptions, ResizeObserver and cleanup structure stay; the mint+connect IIFE becomes `connect()` plus the scheduling/listener machinery. Add `'reconnecting'` to `ConsoleStatus`. Return `reconnectNow` (ref-backed).

- [ ] **Step 4: Run test to verify it passes**

Run: `cd webapp && npx vitest run src/components/useConsoleSession.test.tsx --maxWorkers=1`
Expected: PASS (7 tests).

- [ ] **Step 5: Full webapp suite + typecheck**

Run: `cd webapp && npx vitest run --maxWorkers=1 && npx tsc --noEmit`
Expected: green (no regressions in the 475-test baseline).

- [ ] **Step 6: Commit (PROPOSAL — needs user authorization)**

```bash
git add webapp/src/components/ConsoleDialog.tsx webapp/src/components/useConsoleSession.test.tsx
git commit -m "feat(webapp): auto-reconnect loop in useConsoleSession (fresh shell, backoff, offline pause)"
```

---

### Task 4: Reconnecting UI — status pill + banner + both surfaces

**Files:**
- Modify: `webapp/src/components/ConsoleDialog.tsx` (`ConsoleStatusPill` ~line 340; `ConsoleDialog` body ~line 277-337; new exported `ConsoleReconnectBanner`)
- Modify: `webapp/src/pages/ConsolePage.tsx` (header ~line 56, banner area ~line 63)
- Create: `webapp/src/components/console-reconnect-ui.test.tsx`

**Interfaces:**
- Consumes: Task 3's `'reconnecting'` status + `reconnectNow` from the hook.
- Produces: `export function ConsoleReconnectBanner({ onReconnect }: { onReconnect: () => void })` — amber strip, text "Connection lost — reconnecting…" + button "Reconnect now". Used by both surfaces when `status === 'reconnecting'`.

- [ ] **Step 1: Write the failing test** — `webapp/src/components/console-reconnect-ui.test.tsx` (jsdom docblock). Mock `../api/client` minimally (not needed — test the pure components only):

1. `ConsoleStatusPill` with `status="reconnecting"` → renders text "Reconnecting…" and a spinner element (`Loader2` renders an svg with the animate-spin class — assert via container text + `svg` presence).
2. `ConsoleStatusPill` with `status="connected"` → "Connected" (regression guard).
3. `ConsoleReconnectBanner` with a spy `onReconnect` → renders "Connection lost — reconnecting…"; clicking "Reconnect now" calls the spy once.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/components/console-reconnect-ui.test.tsx --maxWorkers=1`
Expected: FAIL — `ConsoleReconnectBanner` not exported / pill lacks the branch.

- [ ] **Step 3: Implement**

- `ConsoleStatusPill`: add `status === 'reconnecting' && 'bg-warning text-warning-fg border-warning-border'` to the clsx chain; render `<Loader2 size={12} className="animate-spin" />` for reconnecting; label chain: connected → 'Connected', closed → exit-aware, reconnecting → 'Reconnecting…', else 'Connecting…'.
- New `ConsoleReconnectBanner({ onReconnect })`: mirror the error banner's markup but amber — `border-warning-border bg-warning text-white` strip, `<span>Connection lost — reconnecting…</span>` + button "Reconnect now" → `onReconnect()`.
- `ConsoleDialog`: destructure `reconnectNow` from the hook; render `{status === 'reconnecting' && <ConsoleReconnectBanner onReconnect={reconnectNow} />}` above the error banner.
- `ConsolePage`: same destructure + same conditional banner in the same position.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd webapp && npx vitest run src/components/console-reconnect-ui.test.tsx --maxWorkers=1`
Expected: PASS (3 tests).

- [ ] **Step 5: Full webapp suite + typecheck**

Run: `cd webapp && npx vitest run --maxWorkers=1 && npx tsc --noEmit`
Expected: green.

- [ ] **Step 6: Commit (PROPOSAL — needs user authorization)**

```bash
git add webapp/src/components/ConsoleDialog.tsx webapp/src/pages/ConsolePage.tsx webapp/src/components/console-reconnect-ui.test.tsx
git commit -m "feat(webapp): reconnecting status pill + banner with manual reconnect (dialog + standalone page)"
```

---

### Task 5: Verification sweep

**Files:** none (verification only).

- [ ] **Step 1: Full automated sweep**

Run: `cd api && npx tsc --noEmit && npx jest --maxWorkers=2` then `cd ../webapp && npx tsc --noEmit && npx vitest run --maxWorkers=1`
Expected: all green; api suite count ≥ baseline; webapp ≥ 475 + new tests.

- [ ] **Step 2: No-spec-churn check**

Run: `git diff --stat -- api/openapi/ packages/plugin-sdk/`
Expected: empty (no route/SDK changes). If non-empty, stop and report.

- [ ] **Step 3: Manual QA checklist — hand to the user (agent cannot execute)**

1. Open the console on any device → pill "Connected", shell works.
2. Restart the API (or drop it with a firewall rule) mid-session → pill flips to "Reconnecting…", terminal shows the dim separator line; after the API returns, the console reconnects by itself with the "new shell session" separator.
3. Disable Wi-Fi (or sleep the laptop) for >45 s → socket reaped within ~45-60 s; on network return the console reconnects without clicking anything.
4. Type `exit` → pill "Closed"/"Exited (0)", NO reconnect attempts.
5. Pop the console into its own window → identical behavior there.
6. Open a VM serial console + the dialog console simultaneously → killing one does not affect the other (Review Focus #5).

- [ ] **Step 4: Report + commit proposal summary**

Report to the user: test counts, sweep results, manual-QA checklist, and the batched commit proposals (Tasks 1-4) awaiting authorization. Do NOT commit without explicit approval.