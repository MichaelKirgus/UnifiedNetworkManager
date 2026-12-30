import { useEffect, useRef, useState } from 'react';
import clsx from 'clsx';
import { Loader2, Terminal as TerminalIcon } from 'lucide-react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { api, ApiError, consoleSocketUrl, SessionCredentialCandidate } from '../api/client';
import { nextBackoffMs, isUnexpectedWsClose } from '../utils/reconnect';
import { CredentialPicker } from './CredentialPicker';
import { ResizableDialog } from './ResizableDialog';

/**
 * A full interactive SSH terminal (capability 'sshConsole') — the web-UI
 * counterpart of connecting with PuTTY/ssh. The caller passes a plugin-owned
 * `context` naming WHAT to attach to: `{ kind: 'host' }` for a login shell on the
 * device, or `{ kind: 'container', name?, service? }` for an exec into a container.
 *
 * Flow (mirrors the API's console broker):
 *   1. mintConsoleTicket(deviceId) → single-use 60 s ticket (JWT + devices:write
 *      + capability checks happen server-side at mint time).
 *   2. Open ws(s)://…/devices/:id/console/ws?ticket=… — the API proxies it VERBATIM
 *      to the plugin's /console endpoint, which opens a PTY over the bound ssh slot.
 *   3. Binary frames = raw terminal I/O both directions; text frames carry JSON
 *      control messages (ready / resize / exit / error). xterm.js renders.
 *
 * Two shells share one session hook (`useConsoleSession`):
 *   - `ConsoleDialog` (this file) — in-app dialog, draggable + resizable by default;
 *     its header has an "open in new window" button that pops the same session out
 *     into a full-window tab.
 *   - `pages/ConsolePage.tsx` (`/console/:deviceId`) — the standalone full-window
 *     console for that popped-out tab.
 */

export interface ConsoleDialogProps {
  deviceId: string;
  pluginId?: string;
  /** Plugin-owned context naming what to attach to (host shell / container exec). */
  context: Record<string, unknown>;
  /** Dialog title (e.g. "Shell — truenas-01" or "Console — mysql"). */
  title: string;
  /** Subtitle shown under the title (device address, container name hint, …). */
  subtitle?: string;
  onClose: () => void;
}

/** Connection lifecycle as surfaced in the status bar. */
type ConsoleStatus = 'connecting' | 'connected' | 'reconnecting' | 'closed';

/** The credential-selection prompt state (409 from the mint endpoint). */
export interface CredentialPrompt {
  candidates: SessionCredentialCandidate[];
  defaultId: string | null;
}

/**
 * Core SSH-console session: mints a ticket, opens the proxied WebSocket and wires
 * xterm.js to it. Returns the host element ref (mount the terminal here) plus the
 * status/error/exit-code state for the surrounding shell UI.
 *
 * `secretId` = an explicit credential pick (from the picker); absent = auto-use
 * (stored default / sole candidate). When the mint endpoint answers 409 with code
 * `credential_selection_required`, `onNeedCredential` fires so the caller can show
 * the CredentialPicker; picking a secret re-runs this hook with that id.
 */
export function useConsoleSession(
  deviceId: string,
  pluginId?: string,
  contextKey = '{}',
  secretId?: string,
  onNeedCredential?: (prompt: CredentialPrompt) => void
) {
  const hostRef = useRef<HTMLDivElement>(null);

  const [status, setStatus] = useState<ConsoleStatus>('connecting');
  const [error, setError] = useState<string | null>(null);
  /** Remote exit code (present once the shell/command finished). */
  const [exitCode, setExitCode] = useState<number | null>(null);
  // Ref mirror of exitCode — the ws.onclose closure must not read stale state.
  const exitCodeRef = useRef<number | null>(null);
  useEffect(() => { exitCodeRef.current = exitCode; }, [exitCode]);

  // Callback ref — the mint effect runs once per (device, plugin, context, secret)
  // and must not re-run just because the parent passed a fresh closure.
  const onNeedCredentialRef = useRef(onNeedCredential);
  useEffect(() => { onNeedCredentialRef.current = onNeedCredential; }, [onNeedCredential]);

  // Manual "Reconnect now" trigger (status banner button) — installed by the
  // session effect, consumed by the surrounding shell UI.
  const reconnectNowRef = useRef<(() => void) | null>(null);

  // One session per (device, plugin, context) tuple; the connection inside it
  // self-heals (see the reconnect loop below).
  useEffect(() => {
    let disposed = false;
    let ws: WebSocket | null = null;

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
      // Terminal surface — centralized in index.css (--console-*), fixed dark
      // across themes (terminals are always dark).
      theme: {
        background: 'rgb(var(--console-bg))',
        foreground: 'rgb(var(--console-fg))',
        cursor: 'rgb(var(--console-cursor))',
        selectionBackground: 'rgb(var(--console-selection))',
      },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);

    const host = hostRef.current;
    if (!host) return;
    term.open(host);

    const sendResize = (): void => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
      }
    };

    // Fit until the layout has settled. The first measurement can run before
    // fonts/flex sizing are ready (dialog mount, new-window tab paint) and then
    // yields a grid SMALLER than the usable area — one that looks plausible but
    // is wrong, so "retry while at default 80x24" would stop too early. Keep
    // re-fitting on a short timer for ~2 s after open instead; any change
    // propagates to the PTY via the onResize subscription below (xterm dedupes
    // no-op resizes, so steady-state ticks are free).
    let fitTicks = 0;
    const tryFit = (): void => {
      if (disposed) return;
      try { fit.fit(); } catch { /* not laid out yet */ }
      if (++fitTicks < 20) window.setTimeout(tryFit, 100);
    };
    requestAnimationFrame(tryFit);
    // Font metrics change when web fonts finish loading (cell width/height shift) —
    // re-fit exactly at that moment too, in case it lands after the settle loop.
    if (typeof document !== 'undefined' && document.fonts?.ready) {
      void document.fonts.ready.then(() => tryFit()).catch(() => { /* noop */ });
    }

    // Keyboard → binary frames (xterm emits the exact escape sequences).
    const dataSub = term.onData((data) => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(new TextEncoder().encode(data));
      }
    });

    // THE resize path: whenever xterm's grid changes — initial fit, container
    // resize, font load — tell the remote PTY immediately. This is authoritative;
    // the ResizeObserver below only triggers re-fits.
    const resizeSub = term.onResize(({ cols, rows }) => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'resize', cols, rows }));
      }
    });

    // ResizeObserver re-fits the grid when the container changes size; the
    // onResize subscription above then propagates the new geometry to the PTY.
    let resizeTimer: number | undefined;
    const ro = new ResizeObserver(() => {
      window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(() => {
        try { fit.fit(); } catch { /* not laid out yet */ }
      }, 120);
    });
    if (host) ro.observe(host);

    // Connection lifecycle: mint → connect → observe; reconnect with capped
    // backoff on unexpected drops, re-minting a fresh ticket per attempt.
    let attempt = 0;
    let exitMsgSeen = false;
    let hadDrop = false;
    let reconnecting = false;
    let reconnectTimer: number | undefined;
    let schedulePending = false;

    const clearReconnectTimer = (): void => {
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
      reconnectTimer = undefined;
      schedulePending = false;
    };

    const scheduleReconnect = (code?: number): void => {
      if (disposed || schedulePending) return;
      schedulePending = true;
      reconnecting = true;
      hadDrop = true;
      term.write(`\r\n\x1b[2m--- connection lost${code != null ? ` (code ${code})` : ''} — reconnecting… ---\x1b[0m\r\n`);
      setStatus('reconnecting');
      setError(null);
      if (navigator.onLine === false) return; // the 'online' listener resumes
      attempt += 1;
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = undefined;
        schedulePending = false;
        void connect();
      }, nextBackoffMs(attempt));
    };

    const connect = async (): Promise<void> => {
      let ticket: string;
      try {
        const ctx = JSON.parse(contextKey) as Record<string, unknown>;
        const res = await api.mintConsoleTicket(deviceId, { ...(pluginId ? { pluginId } : {}), context: ctx, ...(secretId ? { secretId } : {}) });
        ticket = res.ticket;
      } catch (err) {
        if (disposed) return;
        // Several eligible credentials + no stored default → ask the user to pick.
        if (err instanceof ApiError && err.code === 'credential_selection_required') {
          onNeedCredentialRef.current?.({ candidates: err.candidates ?? [], defaultId: null });
          setStatus('connecting');
          return; // STOP — the user must pick; picking re-runs this effect.
        }
        // Auth problems are not transient — stop retrying.
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          reconnecting = false;
          setStatus('closed');
          setError('Session expired — sign in again.');
          return;
        }
        scheduleReconnect(); // network failure / 5xx / anything else
        return;
      }
      if (disposed) return;

      try {
        ws = new WebSocket(consoleSocketUrl(deviceId, ticket));
      } catch {
        scheduleReconnect();
        return;
      }

      ws.binaryType = 'arraybuffer';
      ws.onopen = () => {
        if (disposed) return;
        attempt = 0;
        if (hadDrop) {
          term.write('\r\n\x1b[2m--- new shell session — previous output is scrollback only ---\x1b[0m\r\n');
          hadDrop = false;
        }
        reconnecting = false;
        setStatus('connected');
        term.focus();
        sendResize(); // advertise the initial geometry immediately
      };
      ws.onmessage = (ev: MessageEvent) => {
        if (disposed) return;
        if (typeof ev.data === 'string') {
          // Control message.
          let msg: { type?: string; code?: number; message?: string };
          try { msg = JSON.parse(ev.data); } catch { return; }
          if (msg.type === 'ready') {
            term.focus();
            // Re-advertise the current geometry: our initial resize may have
            // reached the plugin before its SSH session existed. The SDK now
            // buffers + applies it, but sending again is harmless and removes
            // any residual race (xterm dedupes identical PTY sizes).
            sendResize();
          }
          else if (msg.type === 'exit') {
            exitMsgSeen = true;
            setExitCode(typeof msg.code === 'number' ? msg.code : null);
            setStatus('closed');
          } else if (msg.type === 'error') setError(msg.message ?? 'Console error');
          return;
        }
        // Binary frame = raw terminal output.
        term.write(new Uint8Array(ev.data as ArrayBuffer));
      };
      // No-op: close always follows error, and drop handling lives in onclose —
      // a transient error must not surface as a fatal banner mid-reconnect.
      ws.onerror = () => { /* noop */ };
      ws.onclose = (ev: CloseEvent) => {
        if (disposed) return;
        if (exitMsgSeen || ev.code === 1000) {
          // Clean end (remote exited, or a normal closure).
          reconnecting = false;
          setStatus((s) => (s === 'connected' ? 'closed' : s));
          if (exitCodeRef.current === null && ev.code !== 1000) {
            // Closed without an exit message: surface the close reason.
            setError(ev.reason || `Connection closed (${ev.code})`);
          }
          return;
        }
        if (isUnexpectedWsClose(ev.code)) scheduleReconnect(ev.code);
      };
    };

    // Resume triggers: the network came back, or the tab became visible again
    // while a reconnect was pending/paused.
    const resumeNow = (): void => {
      if (disposed || !reconnecting) return;
      clearReconnectTimer();
      attempt = 0;
      void connect();
    };
    const onOnline = (): void => resumeNow();
    const onVisibilityChange = (): void => {
      if (document.visibilityState === 'visible') resumeNow();
    };
    window.addEventListener('online', onOnline);
    document.addEventListener('visibilitychange', onVisibilityChange);

    // Manual "Reconnect now" (status banner button) — also works while offline:
    // a failed attempt re-enters scheduleReconnect, which re-pauses.
    reconnectNowRef.current = () => {
      if (disposed) return;
      clearReconnectTimer();
      attempt = 0;
      void connect();
    };

    void connect();

    return () => {
      disposed = true;
      clearReconnectTimer();
      reconnectNowRef.current = null;
      window.removeEventListener('online', onOnline);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      ro.disconnect();
      window.clearTimeout(resizeTimer);
      dataSub.dispose();
      resizeSub.dispose();
      if (ws) {
        ws.onclose = null; // suppress post-unmount state updates
        try { ws.close(1000, 'session closed'); } catch { /* noop */ }
      }
      term.dispose();
    };
  }, [deviceId, pluginId, contextKey, secretId]);

  return { hostRef, status, error, exitCode, reconnectNow: () => reconnectNowRef.current?.() };
}

export function ConsoleDialog({ deviceId, pluginId, context, title, subtitle, onClose }: ConsoleDialogProps) {
  // Stable key for the (caller-supplied) context object — it must reach the mint
  // endpoint but must not re-trigger the session effect on every render.
  const contextKey = JSON.stringify(context);

  // Session-credential selection: when several eligible credentials exist and no
  // stored default applies, the mint endpoint answers 409 → we show the picker;
  // picking a secret restarts the session with that id (and optionally persists it).
  const [chosenSecretId, setChosenSecretId] = useState<string | undefined>(undefined);
  const [credentialPrompt, setCredentialPrompt] = useState<CredentialPrompt | null>(null);
  /** True when the user dismissed the picker without choosing — show a hint instead of "Connecting…" forever. */
  const [promptDismissed, setPromptDismissed] = useState(false);

  const { hostRef, status, error, exitCode, reconnectNow } = useConsoleSession(deviceId, pluginId, contextKey, chosenSecretId, (prompt) => {
    setCredentialPrompt(prompt);
    setPromptDismissed(false);
  });

  /** Pop the session out into its own full-window tab (same ticket flow). */
  const openInWindow = () => {
    const params = new URLSearchParams();
    if (pluginId) params.set('plugin', pluginId);
    params.set('context', contextKey);
    params.set('title', title);
    if (subtitle) params.set('subtitle', subtitle);
    if (chosenSecretId) params.set('secret', chosenSecretId);
    window.open(`${window.location.origin}/console/${deviceId}?${params.toString()}`, '_blank');
  };

  return (
    <ResizableDialog
      title={title}
      subtitle={subtitle}
      icon={<TerminalIcon size={16} />}
      onClose={onClose}
      onOpenInWindow={openInWindow}
      headerExtra={<ConsoleStatusPill status={status} exitCode={exitCode} />}
      defaultSize={{ w: 960, h: 720 }}
      bodyClassName="min-h-0 flex-1 flex flex-col"
      footer={
        <span className="text-xs text-faint">
          Interactive session over the bound SSH credential — input goes straight to the device. Drag the header to move, pull an edge or corner to resize; close to end the session.
        </span>
      }
    >
      {/* Reconnecting strip — the session auto-retries; this nudges it. */}
      {status === 'reconnecting' && <ConsoleReconnectBanner onReconnect={reconnectNow} />}

      {/* Error banner */}
      {error && (
        <div className="flex items-center justify-between gap-3 border-b border-danger-border bg-danger px-4 py-2 text-sm text-white">
          <span className="min-w-0 truncate" title={error}>{error}</span>
          <button type="button" onClick={onClose} className="shrink-0 rounded px-2 py-0.5 text-xs font-semibold hover:bg-white/10">Dismiss</button>
        </div>
      )}

      {/* Dismissed-picker hint — the session can't start until a credential is chosen. */}
      {promptDismissed && !chosenSecretId && status === 'connecting' && (
        <div className="flex items-center justify-between gap-3 border-b border-warning-border bg-warning px-4 py-2 text-sm text-white">
          <span>Choose an SSH credential to start the session.</span>
          <button type="button" onClick={() => setCredentialPrompt({ candidates: [], defaultId: null })} className="shrink-0 rounded px-2 py-0.5 text-xs font-semibold hover:bg-white/10">
            Choose…
          </button>
        </div>
      )}

      {/* Terminal host — xterm.js renders here; the dark theme is fixed (terminals are dark). */}
      <div className="min-h-0 flex-1 bg-console-bg p-2">
        <div ref={hostRef} className="h-full w-full" />
      </div>

      {/* Credential picker — shown when the mint endpoint needs a choice. */}
      {credentialPrompt && (
        <CredentialPicker
          deviceId={deviceId}
          purpose="console"
          initialCandidates={credentialPrompt.candidates}
          initialDefaultId={credentialPrompt.defaultId}
          title={`Choose an SSH credential — ${title}`}
          onPick={(secretId) => {
            // Re-running the session hook with the chosen id re-mints + reconnects.
            setChosenSecretId(secretId);
            setCredentialPrompt(null);
          }}
          onClose={() => {
            setCredentialPrompt(null);
            setPromptDismissed(true);
          }}
        />
      )}
    </ResizableDialog>
  );
}

/** Shared status pill (dialog + standalone window). */
export function ConsoleStatusPill({ status, exitCode }: { status: ConsoleStatus; exitCode: number | null }) {
  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold',
        status === 'connected' && 'bg-success text-success-fg border-success-border',
        status === 'connecting' && 'bg-muted text-secondary',
        status === 'reconnecting' && 'bg-warning text-warning-fg border-warning-border',
        status === 'closed' && (exitCode !== null ? 'bg-warning text-warning-fg border-warning-border' : 'bg-danger text-white'),
      )}
    >
      {(status === 'connecting' || status === 'reconnecting') && <Loader2 size={12} className="animate-spin" />}
      {status === 'connected'
        ? 'Connected'
        : status === 'reconnecting'
          ? 'Reconnecting…'
          : status === 'closed'
            ? (exitCode !== null ? `Exited (${exitCode})` : 'Closed')
            : 'Connecting…'}
    </span>
  );
}

/**
 * Amber strip shown while the session auto-reconnects (dialog + standalone
 * page): the loop already retries with backoff — the button just nudges it.
 */
export function ConsoleReconnectBanner({ onReconnect }: { onReconnect: () => void }) {
  return (
    <div className="flex items-center justify-between gap-3 border-b border-warning-border bg-warning px-4 py-2 text-sm text-white">
      <span>Connection lost — reconnecting…</span>
      <button type="button" onClick={onReconnect} className="shrink-0 rounded px-2 py-0.5 text-xs font-semibold hover:bg-white/10">
        Reconnect now
      </button>
    </div>
  );
}
