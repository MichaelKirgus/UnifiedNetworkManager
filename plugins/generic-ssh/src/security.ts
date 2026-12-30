/**
 * Generic SSH plugin — per-appliance security checks (capability 'securityChecks').
 *
 * Emits `metrics['securityChecks']` = SecurityCheckRow[] during inventory
 * collection. The API persists only non-'ok' rows into the cross-device
 * Security page; a clean device emits no persisted findings. Every check is
 * best-effort POSIX — a missing tool (no journalctl, no fail2ban) degrades that
 * check to "not applicable" and never sinks the poll.
 *
 * The shared machinery — TOFU file-integrity baselines, auth-failure line
 * matching / source aggregation / threshold classification / row assembly,
 * account hygiene, settings parse and the best-effort metrics wiring — lives
 * in @unm/plugin-sdk's securityChecks module (code-dedup Task 5). What stays
 * plugin-local is what genuinely diverges per platform: the log source
 * (journald here vs busybox logread in openwrt), the rate-limiting probe
 * (fail2ban/nftables here vs uci firewall there) and the default watched-files
 * list. Row shapes, statuses and detail strings are byte-identical to the
 * pre-migration implementation.
 *
 * Checks:
 *  - file-integrity   sha256 of important identity/config files (/etc/passwd,
 *                     /etc/shadow, /etc/sudoers, sshd_config, …) against a TOFU
 *                     baseline persisted in UNM's database (plugin state store).
 *                     First sight = baseline saved silently; a later DIFFERENT
 *                     hash is critical and the baseline is NOT auto-updated — an
 *                     attacker editing the file must not be able to re-baseline.
 *                     Re-baselining is an explicit action (security.rebaseline).
 *  - auth-failures    unsuccessful login attempts in the last N hours from
 *                     journald (preferred) or /var/log/{auth.log,secure,messages}.
 *                     A few failures are background scanner noise → 'info';
 *                     configurable warn/critical thresholds escalate it.
 *  - rate-limiting    brute-force protection ACTIVE on the box: fail2ban jails +
 *                     banned counts, nftables `limit rate` rules. Positive state
 *                     → 'info' (the user asked to see when rate limits are active).
 *  - account          hygiene findings: unexpected uid-0 accounts, shadow entries
 *                     with an EMPTY password field.
 */

import type {
  PluginStateStore,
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
import type { CommandRunner } from './client/privilege';

export const DEFAULT_WATCHED_FILES = ['/etc/passwd', '/etc/shadow', '/etc/sudoers', '/etc/ssh/sshd_config'];

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/** Runs every check in parallel; each is independently best-effort (never throws). */
export async function collectSecurityChecks(
  host: string,
  deviceId: string | null,
  backend: CommandRunner,
  store: PluginStateStore,
  settings: SecurityChecksSettings,
): Promise<SecurityCheckRow[]> {
  if (!settings.enabled) return [];

  // The SDK primitives take a plain exec function; this adapter keeps the
  // CommandRunner's method binding (privilege escalation rides on `this`).
  const exec: SecurityChecksExecFn = (command, timeoutMs) => backend.exec(command, timeoutMs);

  const [fileRows, authRows, rateRows, accountRows] = await Promise.all([
    // File integrity (TOFU baselines) — SDK checkFiles, writing through the
    // SAME store the security.rebaseline action reads/writes.
    checkFiles(exec, host, deviceId, store, settings.watchedFiles).catch(() => [] as SecurityCheckRow[]),
    checkAuthFailures(backend, settings).catch(() => [] as SecurityCheckRow[]),
    checkRateLimiting(backend).catch(() => [] as SecurityCheckRow[]),
    // Account hygiene — SDK collectAccountHygiene (same probe, same rows).
    collectAccountHygiene(exec).catch(() => [] as SecurityCheckRow[]),
  ]);

  return [...fileRows, ...authRows, ...rateRows, ...accountRows];
}

// ---------------------------------------------------------------------------
// Failed logins (journald preferred, syslog files as fallback)
// ---------------------------------------------------------------------------
// The probe script and the journal-vs-file line selection stay plugin-local
// (genuinely divergent from openwrt's logread probe); line matching, source
// aggregation, threshold classification and the row assembly come from the SDK.

async function checkAuthFailures(backend: CommandRunner, settings: SecurityChecksSettings): Promise<SecurityCheckRow[]> {
  const hours = Math.max(1, Math.min(720, settings.authFailureWindowHours));
  // `date -d` is GNU coreutils; busybox date lacks it → fall back to a plain tail.
  const r = await backend.exec([
    'echo __JOURNAL__',
    `if command -v journalctl >/dev/null 2>&1; then`,
    `  since=$(date -d '${hours} hours ago' '+%Y-%m-%d %H:%M:%S' 2>/dev/null) || since=`,
    '  if [ -n "$since" ]; then',
    `    journalctl --no-pager -u sshd -u ssh --since "$since" 2>/dev/null | grep -Ei 'failed password|invalid user|authentication failure' | tail -n 500`,
    '  fi',
    'fi',
    'echo __FILES__',
    'for f in /var/log/auth.log /var/log/secure /var/log/messages; do [ -r "$f" ] && { echo "# $f"; tail -n 3000 "$f" | grep -Ei \'failed password|invalid user|authentication failure\' | tail -n 500; }; done',
  ].join('\n'), 20_000).catch(() => null);
  if (!r || r.code !== 0) return [];

  const out = r.stdout ?? '';
  const section = (start: string, end?: string): string[] =>
    extractMarkedSection(out, start, end).filter((l) => AUTH_FAILURE_LINE_RE.test(l));

  // Prefer journald (real time window); fall back to the syslog files. On boxes
  // where sshd logs to BOTH, using both would double-count — hence the fallback.
  const journalLines = section('__JOURNAL__', '__FILES__');
  const fileLines = section('__FILES__').filter((l) => !l.startsWith('#'));
  const lines = journalLines.length > 0 ? journalLines : fileLines;

  if (lines.length === 0) return []; // no failures in the window → 'ok' (dropped)

  return [buildAuthFailureRow({
    count: lines.length,
    status: classifyAuthFailures(lines.length, {
      warnAt: settings.authFailureWarnThreshold,
      criticalAt: settings.authFailureCriticalThreshold,
    }),
    windowHours: hours,
    windowPhrase: `in the last ${hours}h`,
    sources: topAuthSources(lines),
  })];
}

// ---------------------------------------------------------------------------
// Rate limiting / brute-force protection active on the box
// ---------------------------------------------------------------------------

async function checkRateLimiting(backend: CommandRunner): Promise<SecurityCheckRow[]> {
  const r = await backend.exec([
    'echo __FAIL2BAN__',
    'if command -v fail2ban-client >/dev/null 2>&1; then',
    "  jails=$(fail2ban-client status 2>/dev/null | awk '/Jail list/{sub(/.*Jail list:[ \\t]*/,\" \"); print}')",
    '  for j in $jails; do',
    "    banned=$(fail2ban-client status \"$j\" 2>/dev/null | awk -F': *' '/Banned:/{print $2}')",
    '    echo "JAIL|$j|${banned:-0}"',
    '  done',
    'fi',
    'echo __NFT__',
    'if command -v nft >/dev/null 2>&1; then nft list ruleset 2>/dev/null | grep -c \'limit rate\'; fi',
  ].join('\n'), 20_000).catch(() => null);
  if (!r || r.code !== 0) return [];

  const out = r.stdout ?? '';
  const rows: SecurityCheckRow[] = [];

  // fail2ban — one info row summarizing all jails (positive state: protection active).
  const jailLines = out.split('\n').filter((l) => l.startsWith('JAIL|'));
  if (jailLines.length > 0) {
    const jails = jailLines.map((l) => {
      const [, name, banned] = l.split('|');
      return { name: name ?? 'unknown', banned: Number(banned) || 0 };
    });
    const totalBanned = jails.reduce((a, j) => a + j.banned, 0);
    rows.push({
      name: 'fail2ban',
      kind: 'rate-limiting',
      status: 'info',
      detail: `fail2ban active — ${totalBanned} IP(s) banned across ${jails.length} jail${jails.length === 1 ? '' : 's'}`,
      count: totalBanned,
      extra: { jails },
    });
  }

  // nftables rate-limit rules present in the live ruleset.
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
