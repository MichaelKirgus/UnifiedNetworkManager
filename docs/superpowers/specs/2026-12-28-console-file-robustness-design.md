# Console + File Browser robustness — detect & auto-reconnect (design)

Date: 2026-12-28 · Status: draft for approval · Scope: webapp + api (no SDK/plugin changes)

## Intent and why

The SSH console (`useConsoleSession` → API `consoleProxy` → plugin `/console`) and the
device file browser (`FileBrowser` → API filesystem broker → plugin SFTP) both die on any
connection blip: the console shows a frozen terminal or an error banner with no recovery,
and every file op failure is manual-retry only. The most common real-world failure —
laptop sleep, Wi-Fi switch, API restart — produces a *silent* death (no close event ever
fires) because nothing on any hop sends a heartbeat. Goal: connections self-heal when the
network recovers, and dead connections are detected in seconds instead of never.

## Goals

- Console: on any unexpected drop, automatically re-mint + reconnect with backoff; user
  sees "reconnecting…" and the scrollback survives with a visible separator.
- Console: silent TCP deaths detected via WS ping/pong heartbeat (API-side, both hops).
- Console: browser `online` / `visibilitychange` events trigger an immediate reconnect
  attempt when the network comes back or the tab wakes.
- File browser: transient failures auto-retried once; offline banner; refresh on
  window-focus/visibility; client-side upload size guard under the 12 mb JSON limit.

## Non-goals / anti-goals

- **No session resumption** (approach B): the SSH session does NOT survive a drop —
  reconnect opens a fresh shell. Surviving output replay is explicitly out; anti-goal is
  building a stateful session registry.
- No changes to the plugin SDK or any plugin (`consoleWs.ts` untouched — `ws` auto-pongs).
- No new HTTP routes → no OpenAPI spec changes (CI parity gate untouched).
- No upload size *increase*; only a guard that fails early with a clear message.

## Constraints

- The API proxy must stay a verbatim byte pump for console frames — heartbeat uses
  protocol-level WS ping/pong frames only (invisible to the pipe).
- Ticket flow is single-use 60 s: every reconnect attempt re-mints; the 409
  `credential_selection_required` path must keep working on re-mint.
- Repo test budgets: api jest `--maxWorkers=2`, webapp vitest `--maxWorkers=1` (8 GiB
  cgroup). Git hygiene: no `git add -A`; commits only on explicit authorization.

## Approaches considered

- **A — detect + auto-reconnect (fresh shell)** ← chosen. Heartbeat + client reconnect
  loop + file-op retries. Moderate effort, no new server state, covers silent death.
- **B — A + session resumption** (output buffered server-side, replayed on reconnect).
  Better UX but a stateful session registry with TTL/GC + SDK/plugin changes. Rejected
  for now; revisit only if "half-typed command must survive" becomes the real pain.
- **C — client-side reconnect only, no heartbeat.** Cheap but misses silent death —
  the dominant failure mode. Rejected.

## Design

### 1. Heartbeat (api/src/consoleProxy.ts)

After `pipePair` wiring, a keepalive interval (ping every **15 s**) on both sockets:

- Browser hop: `ws.ping()` → track `pong` per socket; if **no pong within 45 s**
  (≈2 missed pings), `terminate()` that socket → the other side sees a close/reset and
  the chain unwinds. Browsers auto-pong from the network stack, so an asleep/dead tab
  stops ponging and the API reaps it within ~45 s.
- Plugin hop: same interval/timeout against the plugin socket (`ws` auto-pongs while the
  plugin event loop lives; a hung plugin gets reaped the same way).
- Interval cleared in `pipePair`'s `finish()`; terminate-on-missed-pong uses close code
  **1011** semantics via `terminate()` (client treats any non-1000 close as unexpected).

### 2. Client reconnect loop (webapp `useConsoleSession`)

Refactor the effect into: terminal setup (once, unchanged) + a `connect()` function
re-invoked per attempt. New status `'reconnecting'` in `ConsoleStatus` + status pill.

- **Reconnect trigger**: `ws.onclose` without a preceding `exit` control message and
  `code !== 1000` → unexpected drop.
- **Backoff**: 1 s, 2 s, 4 s, 8 s, 15 s cap, ±25 % jitter (pure function, unit-tested).
  Retry indefinitely at the cap; a **"Reconnect now"** button on the banner resets it.
- **Pause when offline**: if `navigator.onLine === false`, hold until the `online` event;
  `visibilitychange` → visible triggers an immediate attempt (resets backoff).
- **Re-mint per attempt**: fresh ticket; 409 credential picker reopens via existing
  `onNeedCredential`; **mint 401/403 → stop retrying** ("session expired — sign in
  again"), everything else keeps retrying.
- **Terminal continuity**: same xterm instance across attempts; on drop write a
  separator line (`--- connection lost (code N) — reconnecting… ---`), on success
  (`--- new shell session — previous output is scrollback only ---`), then re-send
  geometry (existing onopen/ready resize path covers this).
- **Clean exit unchanged**: `exit` control message or user close → `closed`, no retry.
- Dialog + standalone `ConsolePage` + VM-serial/container consoles all share the hook —
  one change covers all entry points.

### 3. File browser (webapp `FileBrowserDialog.tsx`)

- **Auto-retry once** (~750 ms) inside `runOp` on transient failures only: network
  `TypeError`, HTTP 5xx, timeout. Never on 4xx (incl. 409 → picker as today).
- **Offline banner**: `navigator.onLine` listeners → persistent "Offline — showing last
  known state" strip; mutations disabled while offline.
- **Refresh on focus**: `visibilitychange`/`focus` re-lists the current dir (throttled
  to ≥5 s apart).
- **Upload guard**: files > **8 MB** rejected client-side with a clear message
  (base64 inflates ~33 %; 12 mb express limit ⇒ ~9 MB raw ceiling).

### 4. Tests

- api (jest): keepalive logic against real localhost `ws` server pairs — pong received
  → socket survives; pong withheld → terminated within timeout. Extract the timer logic
  into a small testable helper if inline wiring proves untestable.
- webapp (vitest): backoff schedule pure function (sequence, cap, jitter bounds);
  `runOp` retry classification (retries 5xx/network, not 4xx) with mocked `api.filesystem`;
  upload guard threshold.
- Manual QA checklist: kill API mid-session → console reconnects after restart;
  sleep/wake laptop → reconnect ≤ heartbeat window; offline banner + recovery.

## Left to the builder

- Exact constants (15 s/45 s heartbeat, backoff ladder, 8 MB guard) are starting points —
  tune if tests/manual QA disagree.
- Where the keepalive helper lives (inline in consoleProxy vs. `consoleKeepalive.ts`).
- Separator-line wording/format.