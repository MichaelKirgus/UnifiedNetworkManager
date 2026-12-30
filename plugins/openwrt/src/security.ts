/**
 * OpenWRT plugin — per-appliance security checks (capability 'securityChecks').
 *
 * Emits `metrics['securityChecks']` = SecurityCheckRow[] during inventory
 * collection. The API persists only non-'ok' rows into the cross-device
 * Security page; a clean device emits no persisted findings. Every check is
 * best-effort POSIX/busybox — OpenWRT boxes vary wildly (full distro images to
 * stripped router builds), so a missing tool degrades that check to "not
 * applicable" and never sinks the poll. All checks need the SSH transport; in
 * forced 'luci' mode (no SSH) they are simply skipped.
 *
 * The shared machinery — TOFU file-integrity baselines, auth-failure line
 * matching / source aggregation / threshold classification / row assembly,
 * account hygiene, settings parse and the best-effort metrics wiring — lives
 * in @unm/plugin-sdk's securityChecks module (code-dedup Task 5). What stays
 * plugin-local is what genuinely diverges per platform: the log source
 * (busybox logread + /var/log/messages here vs journald in generic-ssh), the
 * rate-limiting probe (uci firewall/nftables here vs fail2ban there) and the
 * default watched-files list. Row shapes, statuses and detail strings are
 * byte-identical to the pre-migration implementation.
 *
 * Checks:
 *  - file-integrity   sha256 of important identity/config files (/etc/passwd,
 *                     /etc/shadow, uci firewall/network config, dropbear keys)
 *                     against a TOFU baseline persisted in UNM's database
 *                     (plugin state store). First sight = baseline saved
 *                     silently; a later DIFFERENT hash is critical and the
 *                     baseline is NOT auto-updated — an attacker editing the
 *                     file must not be able to re-baseline. Re-baselining is an
 *                     explicit action (security.rebaseline).
 *  - auth-failures    unsuccessful dropbear login attempts in the last N hours
 *                     via `logread` (busybox syslog) with /var/log/messages as
 *                     fallback. A few failures are background scanner noise →
 *                     'info'; configurable warn/critical thresholds escalate it.
 *  - rate-limiting    brute-force protection ACTIVE on the box: uci firewall
 *                     rules carrying a `limit` option (fw4 rate limiting) and,
 *                     where present, nftables `limit rate` rules. Positive state
 *                     → 'info' (the user asked to see when rate limits are active).
 *  - account          hygiene findings: unexpected uid-0 accounts, shadow entries
 *                     with an EMPTY password field.
 */

import type {
  SecurityCheckRow,
  SecurityChecksExecFn,
  SecurityChecksSettings,
} from '@unm/plugin-sdk';
import {
  AUTH_FAILURE_LINE_RE,
  buildAuthFailureRow,
  checkFiles,
  classifyAuthFailures,
  collectAccountHygiene,
  extractMarkedSection,
  topAuthSources,
} from '@unm/plugin-sdk';
import type { Backend } from './client/backend';
// The shared instance-scoped store (see ./stateStore) — baselines are keyed by
// host+path and scoped to THIS plugin instance's effective uuid.
import { stateStore } from './stateStore';

// ---------------------------------------------------------------------------
// Settings (resolved per request in index.ts from plugin options)
// ---------------------------------------------------------------------------

export const DEFAULT_WATCHED_FILES = [
  '/etc/passwd',
  '/etc/shadow',
  '/etc/config/firewall',
  '/etc/config/network',
];

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/** Runs every check in parallel; each is independently best-effort (never throws). */
export async function collectSecurityChecks(
  backend: Backend,
  deviceId: string | null,
  settings: SecurityChecksSettings,
): Promise<SecurityCheckRow[]> {
  if (!settings.enabled) return [];
  // Every check rides the SSH transport — in forced 'luci' mode there is none.
  const ssh = backend.ssh;
  if (!ssh) return [];

  const host = backend.host;
  // The SDK primitives take a plain exec function; this adapter keeps the
  // SshBackend method binding and types the surface as SecurityChecksExecFn.
  const exec: SecurityChecksExecFn = (command, timeoutMs) => ssh.exec(command, timeoutMs);

  const [fileRows, authRows, rateRows, accountRows] = await Promise.all([
    // File integrity (TOFU baselines) — SDK checkFiles, writing through the
    // SAME module-level store the security.rebaseline action reads/writes.
    checkFiles(exec, host, deviceId, stateStore, settings.watchedFiles).catch(() => [] as SecurityCheckRow[]),
    checkAuthFailures(exec, settings).catch(() => [] as SecurityCheckRow[]),
    checkRateLimiting(exec).catch(() => [] as SecurityCheckRow[]),
    // Account hygiene — SDK collectAccountHygiene (same probe, same rows).
    collectAccountHygiene(exec).catch(() => [] as SecurityCheckRow[]),
  ]);

  return [...fileRows, ...authRows, ...rateRows, ...accountRows];
}

// ---------------------------------------------------------------------------
// Failed logins (dropbear via busybox syslog / logread)
// ---------------------------------------------------------------------------

async function checkAuthFailures(exec: SecurityChecksExecFn, settings: SecurityChecksSettings): Promise<SecurityCheckRow[]> {
  const hours = Math.max(1, Math.min(720, settings.authFailureWindowHours));
  // OpenWRT's syslog is busybox: `logread` reads the ring buffer (no time-window
  // flag on older builds), so we take a generous tail and count. dropbear logs
  // "Failed password for <user> from <ip> port <n>" / "Invalid user ...".
  const r = await exec([
    'echo __LOGREAD__',
    "if command -v logread >/dev/null 2>&1; then logread 2>/dev/null | grep -Ei 'failed password|invalid user' | tail -n 500; fi",
    'echo __FILES__',
    '[ -r /var/log/messages ] && tail -n 3000 /var/log/messages 2>/dev/null | grep -Ei \'failed password|invalid user\' | tail -n 500 || true',
  ].join('\n'), 20_000).catch(() => null);
  if (!r || r.code !== 0) return [];

  const out = r.stdout ?? '';
  const section = (start: string, end?: string): string[] =>
    extractMarkedSection(out, start, end).filter((l) => AUTH_FAILURE_LINE_RE.test(l));

  // Prefer logread (the live ring buffer); fall back to the file. On boxes where
  // both carry the same lines, using both would double-count — hence the fallback.
  const logreadLines = section('__LOGREAD__', '__FILES__');
  const fileLines = section('__FILES__');
  const lines = logreadLines.length > 0 ? logreadLines : fileLines;

  if (lines.length === 0) return []; // no failures in the window → 'ok' (dropped)

  return [buildAuthFailureRow({
    count: lines.length,
    status: classifyAuthFailures(lines.length, {
      warnAt: settings.authFailureWarnThreshold,
      criticalAt: settings.authFailureCriticalThreshold,
    }),
    windowHours: hours,
    windowPhrase: '(dropbear, recent log window)',
    sources: topAuthSources(lines),
  })];
}

// ---------------------------------------------------------------------------
// Rate limiting / brute-force protection active on the box
// ---------------------------------------------------------------------------

async function checkRateLimiting(exec: SecurityChecksExecFn): Promise<SecurityCheckRow[]> {
  const r = await exec([
    'echo __UCI__',
    "uci show firewall 2>/dev/null | grep -c \"option limit\" || true",
    'echo __NFT__',
    'if command -v nft >/dev/null 2>&1; then nft list ruleset 2>/dev/null | grep -c \'limit rate\'; fi',
  ].join('\n'), 20_000).catch(() => null);
  if (!r || r.code !== 0) return [];

  const out = r.stdout ?? '';
  const rows: SecurityCheckRow[] = [];

  // uci firewall rules carrying a `limit` option — fw4 rate limiting (the
  // standard OpenWRT brute-force mitigation, e.g. on the dropbear/ssh rule).
  const uciSection = out.split('__UCI__')[1]?.split('__NFT__')[0] ?? '';
  const uciCount = Number(uciSection.trim().split('\n')[0]) || 0;
  if (uciCount > 0) {
    rows.push({
      name: 'firewall-limit',
      kind: 'rate-limiting',
      status: 'info',
      detail: `${uciCount} firewall rule(s) with an active rate limit (uci option "limit")`,
      count: uciCount,
    });
  }

  // nftables rate-limit rules present in the live ruleset (fw4 compiles to nft).
  const nftSection = out.split('__NFT__')[1] ?? '';
  const nftCount = Number(nftSection.trim().split('\n')[0]) || 0;
  if (nftCount > 0) {
    rows.push({
      name: 'nftables-limit',
      kind: 'rate-limiting',
      status: 'info',
      detail: `${nftCount} nftables rate-limit rule(s) active in the ruleset`,
      count: nftCount,
    });
  }

  return rows;
}
