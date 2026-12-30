/**
 * @unm/plugin-sdk — shared security-check primitives (capability 'securityChecks').
 *
 * Additive module (Task 4 of the code-dedup plan). The security-check machinery
 * previously duplicated near-verbatim (difflib 0.79) between
 * plugins/generic-ssh/src/security.ts and plugins/openwrt/src/security.ts is
 * extracted here so both plugins can adopt it without any behavior change.
 * The two plugins differ ONLY in log source (journald vs busybox logread) and
 * in their rate-limiting probes (fail2ban vs uci firewall); the rate-limiting
 * check is deliberately NOT extracted — it is genuinely divergent (see the
 * Task-4 report). Everything below reproduces the plugins' exact row shapes,
 * statuses and message strings byte-for-byte.
 *
 * Semantics preserved:
 *  - File integrity is TOFU: first sight of a file saves a silent baseline; a
 *    later DIFFERENT hash is a critical row and the baseline is deliberately
 *    NOT auto-updated (an attacker who can edit the file must not be able to
 *    make the finding disappear on its own). Re-baselining is an explicit
 *    action (security.rebaseline).
 *  - Auth-failure counting classifies against warn/critical thresholds with the
 *    plugins' exact clamping (warnAt floored at 1, criticalAt floored at
 *    warnAt + 1 so a misconfigured pair can never invert the ladder).
 *  - Account hygiene flags unexpected uid-0 accounts and shadow entries with an
 *    EMPTY password field (locked '!'/'*' accounts are excluded by the probe).
 *  - The wiring block is best-effort: a failed collection is swallowed and
 *    metrics['securityChecks'] is left ABSENT, which the ingestion contract
 *    reads as "no wipe" — a clean or failed poll must never erase prior
 *    findings nor sink the inventory poll.
 *
 * Nothing here talks to a device directly: every primitive takes an injected
 * exec function (SecurityChecksExecFn — satisfied structurally by generic-ssh's
 * CommandRunner.exec and openwrt's SshBackend.exec) and/or a PluginStateStore,
 * so each is unit-testable with fakes (securityChecks.test.ts).
 */

import type { SecurityCheckRow } from './security';
import type { PluginStateStore } from './stateStore';
import { shQuote } from './sshPrimitives';
import type { ExecResult } from './sshPrimitives';

// ---------------------------------------------------------------------------
// Exec surface
// ---------------------------------------------------------------------------

/**
 * The minimal exec surface every security check needs — both plugins' backends
 * satisfy it structurally (generic-ssh's CommandRunner.exec, openwrt's
 * SshBackend.exec). Injected so the checks stay transport-agnostic and testable.
 */
export type SecurityChecksExecFn = (command: string, timeoutMs?: number) => Promise<ExecResult>;

// ---------------------------------------------------------------------------
// File integrity (TOFU baselines in the UNM database)
// ---------------------------------------------------------------------------

/**
 * State namespace for file-integrity baselines. Must stay 'file-integrity' —
 * both plugins' security.ts and plugins/generic-ssh/src/actions/security.ts key
 * their baseline rows under exactly this namespace.
 */
export const FILE_INTEGRITY_NAMESPACE = 'file-integrity';

/**
 * Hashes every watched file in ONE round-trip and compares against the TOFU
 * baselines persisted in `store` under FILE_INTEGRITY_NAMESPACE, keyed
 * "<host>|<path>" (the plugins' exact key scheme — derived from `host` here so
 * it cannot drift).
 *
 * - First sight of a file → baseline saved silently, NO row (TOFU).
 * - Changed hash → critical row; the baseline is deliberately NOT updated, so
 *   the finding persists until an explicit re-baseline.
 * - Unchanged hash → no row ('ok' rows are dropped by the API at ingest).
 * - File missing but baselined → warning row; never seen before → no row.
 * - exec failure / nonzero exit / no sha256sum → [] (check not applicable).
 *
 * Reproduces checkFileIntegrity() in both plugins byte-for-byte (the only
 * divergence was the store plumbing: generic-ssh's `store` vs openwrt's
 * module-level `stateStore` — both are a PluginStateStore passed in here).
 */
export async function checkFiles(
  exec: SecurityChecksExecFn,
  host: string,
  deviceId: string | null,
  store: PluginStateStore,
  watchedFiles: string[],
): Promise<SecurityCheckRow[]> {
  if (watchedFiles.length === 0) return [];

  // ONE round-trip: hash every watched file that exists; report missing ones.
  const list = watchedFiles.map(shQuote).join(' ');
  const r = await exec(
    `for f in ${list}; do if [ -f "$f" ]; then printf 'HASH %s %s\\n' "$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)" "$f"; else printf 'MISSING %s\\n' "$f"; fi; done`,
    20_000,
  ).catch(() => null);
  if (!r || r.code !== 0) return []; // no sha256sum / exec failed — check not applicable

  const current = new Map<string, string>(); // path → hash
  const missing = new Set<string>();
  for (const line of (r.stdout ?? '').split('\n')) {
    if (line.startsWith('HASH ')) {
      const [hash, ...rest] = line.slice(5).trim().split(/\s+/);
      const path = rest.join(' ');
      if (hash && path) current.set(path, hash);
    } else if (line.startsWith('MISSING ')) {
      missing.add(line.slice(8).trim());
    }
  }

  // Baselines live in UNM's database keyed "<host>|<path>" — they survive plugin
  // container rebuilds and are scoped to the device for cascade-on-delete.
  const baselines = await store.list(FILE_INTEGRITY_NAMESPACE);
  const prefix = `${host}|`;
  const baselineFor = (path: string): { hash: string } | undefined => {
    const v = baselines[`${prefix}${path}`];
    if (!v || typeof v !== 'object') return undefined;
    const b = v as Record<string, unknown>;
    return typeof b['hash'] === 'string' ? (b as unknown as { hash: string }) : undefined;
  };

  const rows: SecurityCheckRow[] = [];
  const toStore: { key: string; value: unknown }[] = [];

  for (const path of watchedFiles) {
    const hash = current.get(path);
    if (hash !== undefined) {
      const base = baselineFor(path);
      if (!base) {
        // First sight — TOFU: save the baseline silently, no finding.
        toStore.push({ key: `${prefix}${path}`, value: { hash } });
      } else if (base.hash !== hash) {
        rows.push({
          name: path,
          kind: 'file-integrity',
          status: 'critical',
          detail: `changed since last check (sha256 ${base.hash.slice(0, 12)}… → ${hash.slice(0, 12)}…) — re-baseline via the security.rebaseline action once verified`,
          extra: { baselineHash: base.hash, currentHash: hash },
        });
        // Deliberately NOT updating the baseline — an attacker who can edit the
        // file must not be able to make the finding disappear on its own.
      }
      // else: unchanged → 'ok' (dropped by the API)
    } else if (missing.has(path)) {
      const base = baselineFor(path);
      if (base) {
        rows.push({
          name: path,
          kind: 'file-integrity',
          status: 'warning',
          detail: 'no longer present on the device (was baselined earlier)',
          extra: { baselineHash: base.hash },
        });
      }
      // never seen before → simply not applicable on this box, no finding
    }
  }

  if (toStore.length > 0) {
    await store.put(toStore.map((e) => ({ namespace: FILE_INTEGRITY_NAMESPACE, key: e.key, value: e.value, deviceId: deviceId ?? undefined })));
  }
  return rows;
}

// ---------------------------------------------------------------------------
// Failed logins (shared classification + row assembly; the probe script and the
// journal-vs-logread line selection stay in the plugins — genuinely divergent)
// ---------------------------------------------------------------------------

/**
 * Line matcher for auth-failure log lines — identical in both plugins
 * (AUTH_FAIL_RE). Covers the dropbear / sshd / syslog wordings. No /g flag, so
 * .test() is stateless and safe to share.
 */
export const AUTH_FAILURE_LINE_RE = /failed password|invalid user|authentication failure/i;

/**
 * Extracts the lines between two markers in a multi-section probe output — the
 * plugins' `section(start, end?)` closure, verbatim. Returns trimmed lines;
 * callers apply their own line filter (AUTH_FAILURE_LINE_RE for auth-failures,
 * Boolean for account hygiene). [] when the start marker is absent; an absent
 * `end` marker (or one not found) runs to the end of the output.
 */
export function extractMarkedSection(out: string, start: string, end?: string): string[] {
  const i = out.indexOf(start);
  if (i === -1) return [];
  let body = out.slice(i + start.length);
  if (end) {
    const j = body.indexOf(end);
    if (j !== -1) body = body.slice(0, j);
  }
  return body.split('\n').map((l) => l.trim());
}

/** A source IP and how many auth failures were attributed to it. */
export interface AuthSourceCount {
  ip: string;
  count: number;
}

/**
 * Aggregates source IPs across auth-failure lines ("… from 1.2.3.4 port …" /
 * "Invalid user x from 1.2.3.4"), most-count-first, top `limit` (default 5) —
 * the plugins' byIp/topIps block, verbatim. Matches IPv4 and IPv6.
 */
export function topAuthSources(lines: string[], limit = 5): AuthSourceCount[] {
  const byIp = new Map<string, number>();
  for (const line of lines) {
    const m = line.match(/from\s+(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+)/i);
    if (m) byIp.set(m[1], (byIp.get(m[1]) ?? 0) + 1);
  }
  return [...byIp.entries()].sort((a, b) => b[1] - a[1]).slice(0, limit).map(([ip, n]) => ({ ip, count: n }));
}

/** Warn/critical thresholds for auth-failure classification. */
export interface AuthFailureThresholds {
  warnAt: number;
  criticalAt: number;
}

/** Classification outcome for an auth-failure count. */
export type AuthFailureStatus = 'info' | 'warning' | 'critical';

/**
 * Classifies an auth-failure count against the warn/critical thresholds with
 * the plugins' exact clamping: warnAt is floored at 1 and criticalAt is floored
 * at warnAt + 1, so a misconfigured pair (criticalAt <= warnAt) can never invert
 * the ladder. A handful of failures is normal scanner noise → 'info'; the count
 * is still worth seeing.
 */
export function classifyAuthFailures(count: number, thresholds: AuthFailureThresholds): AuthFailureStatus {
  const warnAt = Math.max(1, thresholds.warnAt);
  const critAt = Math.max(warnAt + 1, thresholds.criticalAt);
  if (count >= critAt) return 'critical';
  if (count >= warnAt) return 'warning';
  return 'info'; // a handful of failures is normal scanner noise — still worth seeing
}

/** Inputs for assembling the shared 'auth-failures' row. */
export interface AuthFailureRowOptions {
  /** Number of failure lines counted in the window. */
  count: number;
  /** Classification from classifyAuthFailures(). */
  status: AuthFailureStatus;
  /** Clamped look-back window (hours), echoed into extra.windowHours. */
  windowHours: number;
  /**
   * The one genuinely divergent fragment: the window phrase spliced into the
   * detail line. generic-ssh passes `in the last ${hours}h`; openwrt passes
   * `(dropbear, recent log window)`. Pass it byte-exactly with NO leading space
   * — the builder supplies the separating space.
   */
  windowPhrase: string;
  /** Source-IP breakdown from topAuthSources(). */
  sources: AuthSourceCount[];
}

/**
 * Assembles the 'auth-failures' row — name/kind/status/count/extra and the
 * "— top source:" suffix are shared verbatim by both plugins; only the window
 * phrase diverges (passed in). The caller owns the probe script and the
 * journal-vs-logread line selection (genuinely divergent — not extracted).
 */
export function buildAuthFailureRow(opts: AuthFailureRowOptions): SecurityCheckRow {
  const { count, status, windowHours, windowPhrase, sources } = opts;
  return {
    name: 'auth-failures',
    kind: 'auth-failures',
    status,
    detail: `${count} unsuccessful login attempt${count === 1 ? '' : 's'} ${windowPhrase}` +
      (sources.length > 0 ? ` — top source: ${sources[0].ip} (${sources[0].count})` : ''),
    count,
    extra: { windowHours, sources },
  };
}

// ---------------------------------------------------------------------------
// Account hygiene (uid-0 / empty-shadow)
// ---------------------------------------------------------------------------

/**
 * The account-hygiene probe — byte-identical in both plugins. Emits two
 * marker-delimited sections: uid-0 accounts (from /etc/passwd) and shadow
 * entries with an EMPTY password field (from /etc/shadow; locked '!'/'*'
 * accounts are excluded by the awk itself).
 */
export const ACCOUNT_HYGIENE_PROBE = [
  'echo __UID0__',
  "awk -F: '$3==0 {print $1}' /etc/passwd 2>/dev/null",
  'echo __EMPTYPASS__',
  '[ -r /etc/shadow ] && awk -F: \'($2==""){print $1}\' /etc/shadow 2>/dev/null || true',
].join('\n');

/**
 * Parses account-hygiene probe output into rows — the plugins' checkAccounts
 * parsing + row assembly, verbatim. Any uid-0 account besides root is a
 * privilege-escalation red flag (critical); a shadow entry with an EMPTY
 * password field allows login without a password (critical). Clean output → [].
 */
export function accountHygieneRows(out: string): SecurityCheckRow[] {
  const section = (start: string, end?: string): string[] =>
    extractMarkedSection(out, start, end).filter(Boolean);

  const rows: SecurityCheckRow[] = [];

  // Any uid-0 account besides root is a privilege-escalation red flag.
  const uid0 = section('__UID0__', '__EMPTYPASS__').filter((u) => u !== 'root');
  if (uid0.length > 0) {
    rows.push({
      name: 'uid0-accounts',
      kind: 'account',
      status: 'critical',
      detail: `unexpected uid-0 account(s): ${uid0.join(', ')}`,
      count: uid0.length,
      extra: { accounts: uid0 },
    });
  }

  // A shadow entry with an EMPTY password field allows login without a password.
  // ('!' / '*' = locked — those are fine and must not be flagged.)
  const emptyPass = section('__EMPTYPASS__');
  if (emptyPass.length > 0) {
    rows.push({
      name: 'empty-passwords',
      kind: 'account',
      status: 'critical',
      detail: `account(s) with an EMPTY password field in /etc/shadow: ${emptyPass.join(', ')}`,
      count: emptyPass.length,
      extra: { accounts: emptyPass },
    });
  }

  return rows;
}

/**
 * Runs the account-hygiene probe and parses the result — the plugins'
 * checkAccounts() end-to-end, verbatim (15 s timeout; best-effort: a failed or
 * nonzero-exit probe yields []).
 */
export async function collectAccountHygiene(exec: SecurityChecksExecFn): Promise<SecurityCheckRow[]> {
  const r = await exec(ACCOUNT_HYGIENE_PROBE, 15_000).catch(() => null);
  if (!r || r.code !== 0) return [];
  return accountHygieneRows(r.stdout ?? '');
}

// ---------------------------------------------------------------------------
// Best-effort wiring (index.ts: settings parse → collect → metrics)
// ---------------------------------------------------------------------------

/** The parsed security-check settings — field-for-field the plugins' SecuritySettings. */
export interface SecurityChecksSettings {
  enabled: boolean;
  /** Important files to watch for changes (absolute paths). */
  watchedFiles: string[];
  /** Look-back window for failed-login counting. */
  authFailureWindowHours: number;
  /** ≥ this many failures in the window → warning. */
  authFailureWarnThreshold: number;
  /** ≥ this many failures in the window → critical. */
  authFailureCriticalThreshold: number;
}

/**
 * Parses the raw plugin settings bag into SecurityChecksSettings — the plugins'
 * identical settings-parse block, verbatim (defaults 24 h / 10 / 50; watched
 * files split on commas, trimmed, non-absolute paths dropped). `enabled` is
 * passed in pre-computed because the two plugins derive it differently
 * (generic-ssh folds lightweight-mode in; openwrt uses the plain
 * `settings.securityChecksEnabled !== false`). `defaultWatchedFiles` is the
 * plugin's own fallback list.
 */
export function parseSecurityChecksSettings(
  settings: Record<string, unknown>,
  opts: { enabled: boolean; defaultWatchedFiles: string[] },
): SecurityChecksSettings {
  return {
    enabled: opts.enabled,
    watchedFiles: String(settings.securityWatchedFiles ?? opts.defaultWatchedFiles.join(', '))
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.startsWith('/')),
    authFailureWindowHours: Number(settings.securityAuthFailureWindowHours ?? 24),
    authFailureWarnThreshold: Number(settings.securityAuthFailureWarnThreshold ?? 10),
    authFailureCriticalThreshold: Number(settings.securityAuthFailureCriticalThreshold ?? 50),
  };
}

/** Inputs for the best-effort security-checks wiring block. */
export interface SecurityChecksWiringOptions {
  /** The `collectInventory` gate — wiring runs only on the inventory window. */
  collectInventory: boolean;
  /** Pre-computed enabled flag (see parseSecurityChecksSettings). */
  enabled: boolean;
  /** The raw settings bag (readSettings output). */
  settings: Record<string, unknown>;
  /** The plugin's fallback watched-files list. */
  defaultWatchedFiles: string[];
  /** The plugin's collectSecurityChecks, pre-bound to its transport/store. */
  collect: (secSettings: SecurityChecksSettings) => Promise<SecurityCheckRow[]>;
  /** The metrics bag to write `securityChecks` into (result.metrics). */
  metrics: Record<string, unknown>;
}

/**
 * The shared index.ts wiring block: on the inventory window, parse the security
 * settings, run the plugin's collectSecurityChecks, and stash the rows under
 * metrics['securityChecks']. Best-effort — any failure is swallowed and the key
 * is left ABSENT, which the ingestion contract reads as "no wipe" (a clean or
 * failed poll must never erase prior findings nor sink the inventory poll).
 *
 * Reproduces generic-ssh/src/index.ts and openwrt/src/index.ts verbatim modulo
 * the divergent `enabled` derivation (passed in) and the plugin's own default
 * watched-files list + collect binding.
 */
export async function securityChecksWiring(opts: SecurityChecksWiringOptions): Promise<void> {
  if (!opts.collectInventory) return;
  try {
    const secSettings = parseSecurityChecksSettings(opts.settings, {
      enabled: opts.enabled,
      defaultWatchedFiles: opts.defaultWatchedFiles,
    });
    opts.metrics['securityChecks'] = await opts.collect(secSettings);
  } catch {
    /* best-effort — a failed check must never sink the poll */
  }
}
