/**
 * Unit tests for the shared security-check primitives (securityChecks.ts) —
 * the code extracted verbatim from plugins/generic-ssh/src/security.ts and
 * plugins/openwrt/src/security.ts (Task 4 of the code-dedup plan). Pure
 * functions plus injected fake exec / in-memory state-store fakes; no device,
 * no SSH, no real journald/logread.
 *
 * Covers the semantics the SDK must preserve byte-for-byte: TOFU first-sight
 * baselining, changed-hash critical rows with NO auto-rebaseline, auth-failure
 * threshold boundaries + clamping, account-hygiene rows, settings-parse
 * defaults, and the best-effort wiring block's error swallowing.
 */
import {
  FILE_INTEGRITY_NAMESPACE,
  AUTH_FAILURE_LINE_RE,
  ACCOUNT_HYGIENE_PROBE,
  checkFiles,
  extractMarkedSection,
  topAuthSources,
  classifyAuthFailures,
  buildAuthFailureRow,
  accountHygieneRows,
  collectAccountHygiene,
  parseSecurityChecksSettings,
  securityChecksWiring,
} from './securityChecks';
import type { SecurityChecksExecFn, SecurityChecksSettings } from './securityChecks';
import type { ExecResult } from './sshPrimitives';
import type { PluginStateEntry, PluginStateStore } from './stateStore';

// --- Fakes ------------------------------------------------------------------

function ok(stdout: string): ExecResult {
  return { code: 0, stdout, stderr: '' };
}

function fail(stdout = ''): ExecResult {
  return { code: 1, stdout, stderr: 'boom' };
}

/** Records every exec call; replays a queue of canned results (or throws). */
function fakeExec(results: Array<ExecResult | Error>): {
  exec: SecurityChecksExecFn;
  calls: Array<{ command: string; timeoutMs?: number }>;
} {
  const calls: Array<{ command: string; timeoutMs?: number }> = [];
  let i = 0;
  const exec: SecurityChecksExecFn = async (command, timeoutMs) => {
    calls.push({ command, timeoutMs });
    const next = results[i++];
    if (next === undefined) throw new Error(`fakeExec: no canned result for call #${i}`);
    if (next instanceof Error) throw next;
    return next;
  };
  return { exec, calls };
}

/**
 * In-memory PluginStateStore fake; records put() batches. Single implicit
 * namespace (the tests only ever use FILE_INTEGRITY_NAMESPACE), so list()
 * returns every seeded row — matching the plugins' list(NAMESPACE) usage.
 */
function fakeStore(seed: Record<string, unknown> = {}): {
  store: PluginStateStore;
  putCalls: PluginStateEntry[][];
  rows: Map<string, unknown>;
} {
  const rows = new Map<string, unknown>(Object.entries(seed));
  const putCalls: PluginStateEntry[][] = [];
  const store: PluginStateStore = {
    async list() {
      const out: Record<string, unknown> = {};
      for (const [k, v] of rows) out[k] = v;
      return out;
    },
    async get(_namespace: string, key: string) {
      return rows.get(key);
    },
    async put(entries: PluginStateEntry[]) {
      putCalls.push(entries);
      for (const e of entries) rows.set(e.key, e.value);
      return entries.length;
    },
    async delete(_namespace: string, keys?: string[]) {
      if (keys) for (const k of keys) rows.delete(k);
      else rows.clear();
    },
  };
  return { store, putCalls, rows };
}

// --- checkFiles: TOFU file integrity ----------------------------------------

describe('checkFiles — TOFU file integrity', () => {
  const HOST = 'router1';
  const PASSWD = '/etc/passwd';

  test('first sight saves a silent baseline and emits no row', async () => {
    const { exec, calls } = fakeExec([ok(`HASH aaa111 ${PASSWD}`)]);
    const { store, putCalls } = fakeStore();
    const rows = await checkFiles(exec, HOST, 'dev1', store, [PASSWD]);
    expect(rows).toEqual([]);
    expect(calls).toHaveLength(1);
    expect(calls[0].timeoutMs).toBe(20_000);
    expect(putCalls).toHaveLength(1);
    expect(putCalls[0]).toEqual([
      { namespace: FILE_INTEGRITY_NAMESPACE, key: `${HOST}|${PASSWD}`, value: { hash: 'aaa111' }, deviceId: 'dev1' },
    ]);
  });

  test('deviceId null is stored as undefined', async () => {
    const { exec } = fakeExec([ok(`HASH aaa ${PASSWD}`)]);
    const { store, putCalls } = fakeStore();
    await checkFiles(exec, HOST, null, store, [PASSWD]);
    expect(putCalls[0][0].deviceId).toBeUndefined();
  });

  test('unchanged hash emits no row', async () => {
    const { exec } = fakeExec([ok(`HASH aaa ${PASSWD}`)]);
    const { store } = fakeStore({ [`${HOST}|${PASSWD}`]: { hash: 'aaa' } });
    const rows = await checkFiles(exec, HOST, 'dev1', store, [PASSWD]);
    expect(rows).toEqual([]);
  });

  test('changed hash emits a critical row and does NOT re-baseline', async () => {
    const { exec } = fakeExec([ok(`HASH bbb222 ${PASSWD}`)]);
    const { store, putCalls } = fakeStore({ [`${HOST}|${PASSWD}`]: { hash: 'aaa111' } });
    const rows = await checkFiles(exec, HOST, 'dev1', store, [PASSWD]);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toEqual({
      name: PASSWD,
      kind: 'file-integrity',
      status: 'critical',
      detail: `changed since last check (sha256 aaa111… → bbb222…) — re-baseline via the security.rebaseline action once verified`,
      extra: { baselineHash: 'aaa111', currentHash: 'bbb222' },
    });
    expect(putCalls).toHaveLength(0); // no auto-rebaseline
  });

  test('no auto-rebaseline: a second changed-hash poll still reports critical', async () => {
    const { exec } = fakeExec([ok(`HASH bbb ${PASSWD}`), ok(`HASH bbb ${PASSWD}`)]);
    const { store } = fakeStore({ [`${HOST}|${PASSWD}`]: { hash: 'aaa' } });
    const first = await checkFiles(exec, HOST, 'dev1', store, [PASSWD]);
    const second = await checkFiles(exec, HOST, 'dev1', store, [PASSWD]);
    expect(first).toHaveLength(1);
    expect(second).toHaveLength(1);
    expect(second[0].status).toBe('critical');
  });

  test('baseline + current hashes are truncated to 12 chars in the detail', async () => {
    const base = 'abcdef1234567890abcdef1234567890abcdef12';
    const curr = 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz';
    const { exec } = fakeExec([ok(`HASH ${curr} ${PASSWD}`)]);
    const { store } = fakeStore({ [`${HOST}|${PASSWD}`]: { hash: base } });
    const rows = await checkFiles(exec, HOST, 'dev1', store, [PASSWD]);
    expect(rows[0].detail).toContain(`sha256 ${base.slice(0, 12)}…`);
    expect(rows[0].detail).toContain(`→ ${curr.slice(0, 12)}…`);
  });

  test('missing file with a baseline emits a warning row', async () => {
    const { exec } = fakeExec([ok(`MISSING ${PASSWD}`)]);
    const { store } = fakeStore({ [`${HOST}|${PASSWD}`]: { hash: 'aaa' } });
    const rows = await checkFiles(exec, HOST, 'dev1', store, [PASSWD]);
    expect(rows).toEqual([
      {
        name: PASSWD,
        kind: 'file-integrity',
        status: 'warning',
        detail: 'no longer present on the device (was baselined earlier)',
        extra: { baselineHash: 'aaa' },
      },
    ]);
  });

  test('missing file never seen before emits no row', async () => {
    const { exec } = fakeExec([ok(`MISSING ${PASSWD}`)]);
    const { store } = fakeStore();
    expect(await checkFiles(exec, HOST, 'dev1', store, [PASSWD])).toEqual([]);
  });

  test('nonzero exit yields no rows', async () => {
    const { exec } = fakeExec([fail()]);
    const { store, putCalls } = fakeStore();
    expect(await checkFiles(exec, HOST, null, store, [PASSWD])).toEqual([]);
    expect(putCalls).toHaveLength(0);
  });

  test('exec rejection yields no rows', async () => {
    const { exec } = fakeExec([new Error('ssh down')]);
    const { store } = fakeStore();
    expect(await checkFiles(exec, HOST, null, store, [PASSWD])).toEqual([]);
  });

  test('empty watchedFiles short-circuits without exec', async () => {
    const { exec, calls } = fakeExec([]);
    const { store } = fakeStore();
    expect(await checkFiles(exec, HOST, null, store, [])).toEqual([]);
    expect(calls).toHaveLength(0);
  });

  test('watched files are shell-quoted into the probe', async () => {
    const { exec, calls } = fakeExec([ok('')]);
    const { store } = fakeStore();
    await checkFiles(exec, HOST, null, store, ['/etc/my file']);
    expect(calls[0].command).toContain("'/etc/my file'");
  });

  test('paths with spaces survive the HASH parse', async () => {
    const { exec } = fakeExec([ok('HASH aaa /etc/my file')]);
    const { store, putCalls } = fakeStore();
    await checkFiles(exec, HOST, null, store, ['/etc/my file']);
    expect(putCalls[0][0].key).toBe(`${HOST}|/etc/my file`);
  });

  test('multiple files: baselines only the ones seen for the first time', async () => {
    const { exec } = fakeExec([ok(`HASH aaa ${PASSWD}\nHASH bbb /etc/shadow`)]);
    const { store, putCalls } = fakeStore({ [`${HOST}|${PASSWD}`]: { hash: 'aaa' } });
    const rows = await checkFiles(exec, HOST, 'dev1', store, [PASSWD, '/etc/shadow']);
    expect(rows).toEqual([]);
    // /etc/passwd unchanged → no put; /etc/shadow first sight → one put.
    expect(putCalls).toHaveLength(1);
    expect(putCalls[0]).toEqual([
      { namespace: FILE_INTEGRITY_NAMESPACE, key: `${HOST}|/etc/shadow`, value: { hash: 'bbb' }, deviceId: 'dev1' },
    ]);
  });
});

// --- extractMarkedSection ---------------------------------------------------

describe('extractMarkedSection', () => {
  const OUT = 'header\n__START__\na\nb\n__END__\ntrailer';

  // The extractor returns RAW trimmed lines (empty marker-adjacent elements
  // included) — the plugins' section() closures filter at the call site
  // (.filter(Boolean) for account hygiene, .filter(AUTH_FAIL_RE) for auth).
  test('extracts lines between markers, trimmed', () => {
    expect(extractMarkedSection(OUT, '__START__', '__END__')).toEqual(['', 'a', 'b', '']);
  });

  test('no end marker runs to end of output', () => {
    expect(extractMarkedSection('x\n__S__\na\nb', '__S__')).toEqual(['', 'a', 'b']);
  });

  test('absent start marker yields []', () => {
    expect(extractMarkedSection(OUT, '__NOPE__')).toEqual([]);
  });

  test('end marker absent from the body runs to the end', () => {
    expect(extractMarkedSection('x\n__S__\na\nb', '__S__', '__NOPE__')).toEqual(['', 'a', 'b']);
  });

  test('call-site filtering reproduces the plugins\' section() semantics', () => {
    const out = '__UID0__\nroot\nbackdoor\n__EMPTYPASS__\n';
    expect(extractMarkedSection(out, '__UID0__', '__EMPTYPASS__').filter(Boolean)).toEqual(['root', 'backdoor']);
    const journal = '__JOURNAL__\nFailed password for root from 1.1.1.1\nAccepted password\n__FILES__';
    expect(
      extractMarkedSection(journal, '__JOURNAL__', '__FILES__').filter((l) => AUTH_FAILURE_LINE_RE.test(l)),
    ).toEqual(['Failed password for root from 1.1.1.1']);
  });
});

// --- AUTH_FAILURE_LINE_RE ---------------------------------------------------

describe('AUTH_FAILURE_LINE_RE', () => {
  test('matches the three plugin wordings, case-insensitively', () => {
    expect(AUTH_FAILURE_LINE_RE.test('Failed password for root from 1.2.3.4')).toBe(true);
    expect(AUTH_FAILURE_LINE_RE.test('Invalid user admin from 5.6.7.8')).toBe(true);
    expect(AUTH_FAILURE_LINE_RE.test('sshd[1]: authentication failure; rhost=9.9.9.9')).toBe(true);
    expect(AUTH_FAILURE_LINE_RE.test('Accepted password for root')).toBe(false);
  });
});

// --- topAuthSources ---------------------------------------------------------

describe('topAuthSources', () => {
  test('aggregates IPv4 sources, most-count first', () => {
    const lines = [
      'Failed password for root from 1.1.1.1 port 22',
      'Failed password for root from 1.1.1.1 port 22',
      'Invalid user admin from 2.2.2.2 port 22',
    ];
    expect(topAuthSources(lines)).toEqual([
      { ip: '1.1.1.1', count: 2 },
      { ip: '2.2.2.2', count: 1 },
    ]);
  });

  test('matches IPv6 sources', () => {
    expect(topAuthSources(['Failed password from fe80::1 port 22'])).toEqual([{ ip: 'fe80::1', count: 1 }]);
  });

  test('lines without a source are ignored', () => {
    expect(topAuthSources(['no ip here'])).toEqual([]);
  });

  test('respects a custom limit', () => {
    const lines = Array.from({ length: 7 }, (_, i) => `Failed password from 10.0.0.${i}`);
    expect(topAuthSources(lines, 3)).toHaveLength(3);
  });
});

// --- classifyAuthFailures: threshold boundaries -----------------------------

describe('classifyAuthFailures — threshold boundaries', () => {
  const T = { warnAt: 10, criticalAt: 50 };

  test('below warnAt → info', () => {
    expect(classifyAuthFailures(0, T)).toBe('info');
    expect(classifyAuthFailures(9, T)).toBe('info');
  });

  test('exactly warnAt → warning', () => {
    expect(classifyAuthFailures(10, T)).toBe('warning');
  });

  test('between warnAt and criticalAt → warning', () => {
    expect(classifyAuthFailures(49, T)).toBe('warning');
  });

  test('exactly criticalAt → critical', () => {
    expect(classifyAuthFailures(50, T)).toBe('critical');
  });

  test('above criticalAt → critical', () => {
    expect(classifyAuthFailures(51, T)).toBe('critical');
  });

  test('warnAt is floored at 1', () => {
    expect(classifyAuthFailures(1, { warnAt: 0, criticalAt: 50 })).toBe('warning');
    expect(classifyAuthFailures(0, { warnAt: 0, criticalAt: 50 })).toBe('info');
  });

  test('criticalAt is floored at warnAt + 1 (no inverted ladder)', () => {
    expect(classifyAuthFailures(11, { warnAt: 10, criticalAt: 5 })).toBe('critical');
    expect(classifyAuthFailures(10, { warnAt: 10, criticalAt: 5 })).toBe('warning');
  });
});

// --- buildAuthFailureRow ----------------------------------------------------

describe('buildAuthFailureRow', () => {
  test('assembles the shared row with the window phrase + top source', () => {
    const row = buildAuthFailureRow({
      count: 3,
      status: 'warning',
      windowHours: 24,
      windowPhrase: 'in the last 24h',
      sources: [{ ip: '1.1.1.1', count: 2 }],
    });
    expect(row).toEqual({
      name: 'auth-failures',
      kind: 'auth-failures',
      status: 'warning',
      detail: '3 unsuccessful login attempts in the last 24h — top source: 1.1.1.1 (2)',
      count: 3,
      extra: { windowHours: 24, sources: [{ ip: '1.1.1.1', count: 2 }] },
    });
  });

  test('singular attempt + openwrt-style parenthetical phrase', () => {
    const row = buildAuthFailureRow({
      count: 1,
      status: 'info',
      windowHours: 24,
      windowPhrase: '(dropbear, recent log window)',
      sources: [],
    });
    expect(row.detail).toBe('1 unsuccessful login attempt (dropbear, recent log window)');
    expect(row.extra).toEqual({ windowHours: 24, sources: [] });
  });

  test('no top-source suffix when sources is empty', () => {
    const row = buildAuthFailureRow({
      count: 2,
      status: 'warning',
      windowHours: 12,
      windowPhrase: 'in the last 12h',
      sources: [],
    });
    expect(row.detail).toBe('2 unsuccessful login attempts in the last 12h');
  });
});

// --- accountHygieneRows -----------------------------------------------------

describe('accountHygieneRows', () => {
  test('flags non-root uid-0 accounts and empty-shadow entries', () => {
    const out = ['__UID0__', 'root', 'backdoor', '__EMPTYPASS__', 'daemon', ''].join('\n');
    const rows = accountHygieneRows(out);
    expect(rows).toEqual([
      {
        name: 'uid0-accounts',
        kind: 'account',
        status: 'critical',
        detail: 'unexpected uid-0 account(s): backdoor',
        count: 1,
        extra: { accounts: ['backdoor'] },
      },
      {
        name: 'empty-passwords',
        kind: 'account',
        status: 'critical',
        detail: 'account(s) with an EMPTY password field in /etc/shadow: daemon',
        count: 1,
        extra: { accounts: ['daemon'] },
      },
    ]);
  });

  test('root alone is not flagged', () => {
    expect(accountHygieneRows('__UID0__\nroot\n__EMPTYPASS__\n')).toEqual([]);
  });

  test('empty output yields no rows', () => {
    expect(accountHygieneRows('')).toEqual([]);
  });

  test('multiple accounts join with commas', () => {
    const rows = accountHygieneRows('__UID0__\nroot\nx\ny\n__EMPTYPASS__\n');
    expect(rows[0].detail).toBe('unexpected uid-0 account(s): x, y');
    expect(rows[0].extra).toEqual({ accounts: ['x', 'y'] });
  });
});

// --- collectAccountHygiene --------------------------------------------------

describe('collectAccountHygiene', () => {
  test('runs the probe and parses rows', async () => {
    const { exec, calls } = fakeExec([ok('__UID0__\nroot\n__EMPTYPASS__\nghost\n')]);
    const rows = await collectAccountHygiene(exec);
    expect(calls[0].command).toBe(ACCOUNT_HYGIENE_PROBE);
    expect(calls[0].timeoutMs).toBe(15_000);
    expect(rows).toHaveLength(1);
    expect(rows[0].name).toBe('empty-passwords');
  });

  test('nonzero exit yields no rows', async () => {
    const { exec } = fakeExec([fail()]);
    expect(await collectAccountHygiene(exec)).toEqual([]);
  });

  test('exec rejection yields no rows', async () => {
    const { exec } = fakeExec([new Error('down')]);
    expect(await collectAccountHygiene(exec)).toEqual([]);
  });
});

// --- parseSecurityChecksSettings --------------------------------------------

describe('parseSecurityChecksSettings', () => {
  const DEFAULTS = ['/etc/passwd', '/etc/shadow'];

  test('applies documented defaults when settings are absent', () => {
    const s = parseSecurityChecksSettings({}, { enabled: true, defaultWatchedFiles: DEFAULTS });
    expect(s).toEqual({
      enabled: true,
      watchedFiles: DEFAULTS,
      authFailureWindowHours: 24,
      authFailureWarnThreshold: 10,
      authFailureCriticalThreshold: 50,
    });
  });

  test('parses watched-files CSV: trim + drop non-absolute', () => {
    const s = parseSecurityChecksSettings(
      { securityWatchedFiles: ' /etc/a , relative/path ,/etc/b ' },
      { enabled: false, defaultWatchedFiles: DEFAULTS },
    );
    expect(s.watchedFiles).toEqual(['/etc/a', '/etc/b']);
    expect(s.enabled).toBe(false);
  });

  test('parses numeric thresholds', () => {
    const s = parseSecurityChecksSettings(
      {
        securityAuthFailureWindowHours: '48',
        securityAuthFailureWarnThreshold: '5',
        securityAuthFailureCriticalThreshold: '20',
      },
      { enabled: true, defaultWatchedFiles: DEFAULTS },
    );
    expect(s.authFailureWindowHours).toBe(48);
    expect(s.authFailureWarnThreshold).toBe(5);
    expect(s.authFailureCriticalThreshold).toBe(20);
  });
});

// --- securityChecksWiring: best effort --------------------------------------

describe('securityChecksWiring — best effort', () => {
  const DEFAULTS = ['/etc/passwd'];

  test('does nothing when collectInventory is false', async () => {
    const metrics: Record<string, unknown> = {};
    let collected = false;
    await securityChecksWiring({
      collectInventory: false,
      enabled: true,
      settings: {},
      defaultWatchedFiles: DEFAULTS,
      collect: async () => {
        collected = true;
        return [];
      },
      metrics,
    });
    expect(collected).toBe(false);
    expect(metrics).toEqual({});
  });

  test('writes rows under metrics["securityChecks"] on success', async () => {
    const metrics: Record<string, unknown> = {};
    await securityChecksWiring({
      collectInventory: true,
      enabled: true,
      settings: {},
      defaultWatchedFiles: DEFAULTS,
      collect: async (s: SecurityChecksSettings) => {
        expect(s.enabled).toBe(true);
        return [{ name: 'auth-failures', kind: 'auth-failures', status: 'info' }];
      },
      metrics,
    });
    expect(metrics['securityChecks']).toHaveLength(1);
  });

  test('swallows collect errors and leaves the key ABSENT (no wipe)', async () => {
    const metrics: Record<string, unknown> = { other: 1 };
    await expect(
      securityChecksWiring({
        collectInventory: true,
        enabled: true,
        settings: {},
        defaultWatchedFiles: DEFAULTS,
        collect: async () => {
          throw new Error('boom');
        },
        metrics,
      }),
    ).resolves.toBeUndefined();
    expect(metrics['securityChecks']).toBeUndefined();
    expect(metrics['other']).toBe(1);
  });

  test('passes parsed settings through to collect', async () => {
    let seen: SecurityChecksSettings | undefined;
    await securityChecksWiring({
      collectInventory: true,
      enabled: false,
      settings: { securityWatchedFiles: '/etc/x' },
      defaultWatchedFiles: DEFAULTS,
      collect: async (s) => {
        seen = s;
        return [];
      },
      metrics: {},
    });
    expect(seen).toEqual({
      enabled: false,
      watchedFiles: ['/etc/x'],
      authFailureWindowHours: 24,
      authFailureWarnThreshold: 10,
      authFailureCriticalThreshold: 50,
    });
  });
});
