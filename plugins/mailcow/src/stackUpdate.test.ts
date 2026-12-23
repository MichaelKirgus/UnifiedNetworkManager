/**
 * Unit tests for the mailcow stack-update apply logic (src/stackUpdate.ts).
 *
 * The SSH transport is INJECTED (deps.exec) — every test drives a state-aware
 * fake backend: commands dispatch on their markers (UNM_PF_BEGIN / nohup /
 * UNM_STATE=), scenario state mutates as polls consume it, and every call is
 * recorded for assertion. No real SSH; sleeps are 1 ms.
 */
import {
  resolveUpdateScriptPath,
  runStackUpdate,
  buildPreflightScript,
  parsePreflight,
  UPDATE_SCRIPT_STATE_NAMESPACE,
  type StackUpdateDeps,
} from './stackUpdate';
import type { PluginStateEntry, PluginStateStore } from '@unm/plugin-sdk';

// ---------------------------------------------------------------------------
// Fakes
// ---------------------------------------------------------------------------

interface ExecCall {
  command: string;
  timeoutMs?: number;
}

interface PreflightScenario {
  uid?: string; // '0' = root
  script?: 'yes' | 'no';
  conf?: 'yes' | 'no';
  running?: 'yes' | 'no';
  git?: 'yes' | 'no';
}

interface Scenario {
  preflight?: PreflightScenario;
  detectStdout?: string;
  launchCode?: number;
  /** Consumed one per status poll; the last entry repeats once exhausted. */
  statusStates?: Array<'running' | 'done' | 'failed'>;
  tail?: string;
  /** Consumed one per verify call; the last entry repeats once exhausted. */
  versions?: Array<string | null>;
}

function preflightStdout(s: PreflightScenario = {}): string {
  const p = { uid: '0', script: 'yes', conf: 'yes', running: 'no', git: 'yes', ...s };
  return [
    'UNM_PF_BEGIN',
    p.uid,
    `SCRIPT=${p.script}`,
    `CONF=${p.conf}`,
    `RUNNING=${p.running}`,
    `GIT=${p.git}`,
    'UNM_PF_END',
  ].join('\n');
}

function makeBackend(scenario: Scenario = {}) {
  const calls: ExecCall[] = [];
  const state = {
    launched: false,
    statusPolls: 0,
    detectCalls: 0,
  };
  const exec = async (command: string, timeoutMs?: number): Promise<{ code: number; stdout: string; stderr?: string }> => {
    calls.push({ command, timeoutMs });
    if (command.includes('UNM_PF_BEGIN')) {
      return { code: 0, stdout: preflightStdout(scenario.preflight), stderr: '' };
    }
    if (command.includes('nohup')) {
      state.launched = true;
      return { code: scenario.launchCode ?? 0, stdout: `launched ${4242}`, stderr: '' };
    }
    if (command.includes('UNM_STATE=')) {
      const states = scenario.statusStates ?? ['done'];
      const s = states[Math.min(state.statusPolls, states.length - 1)];
      state.statusPolls += 1;
      const tail = scenario.tail ?? 'container recreation complete';
      return {
        code: 0,
        stdout: `UNM_STATE=${s}\nUNM_TAIL_BEGIN\n${tail}\nUNM_TAIL_END`,
        stderr: '',
      };
    }
    // Detection exec (candidate loop + find).
    state.detectCalls += 1;
    return { code: 0, stdout: scenario.detectStdout ?? '', stderr: '' };
  };
  return { calls, exec, state };
}

function makeFakeStore(initial: Record<string, { value: unknown; deviceId?: string | null }> = {}) {
  const rows = new Map<string, { value: unknown; deviceId?: string | null }>(Object.entries(initial));
  const putCalls: PluginStateEntry[] = [];
  const deleteCalls: Array<[string, string[] | undefined]> = [];
  const store = {
    list: async () => ({}),
    get: async (ns: string, key: string) => rows.get(`${ns}|${key}`)?.value,
    put: async (entries: PluginStateEntry[]) => {
      putCalls.push(...entries);
      for (const e of entries) rows.set(`${e.namespace}|${e.key}`, { value: e.value, deviceId: e.deviceId });
      return entries.length;
    },
    delete: async (ns: string, keys?: string[]) => {
      deleteCalls.push([ns, keys]);
      const targets = keys ?? [...rows.keys()].map((k) => k.split('|')[0] === ns ? k.slice(ns.length + 1) : '').filter(Boolean);
      for (const k of targets) rows.delete(`${ns}|${k}`);
    },
  };
  return { store: store as unknown as PluginStateStore, rows, putCalls, deleteCalls };
}

const SSH = { username: 'root', privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n' };

function makeDeps(overrides: Partial<StackUpdateDeps> & { exec: StackUpdateDeps['exec'] }): StackUpdateDeps {
  return {
    host: 'mail04.example.net',
    port: 22,
    ssh: SSH,
    settings: {},
    deviceId: 'dev-1',
    store: makeFakeStore().store,
    getVersion: async () => '2026-11b',
    pollIntervalMs: 1,
    pollBudgetMs: 5_000,
    verifyIntervalMs: 1,
    verifyBudgetMs: 30,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// buildPreflightScript / parsePreflight
// ---------------------------------------------------------------------------

describe('buildPreflightScript', () => {
  test('carries markers and every check, paths quoted', () => {
    const s = buildPreflightScript("/opt/my dir/update.sh");
    expect(s).toContain('UNM_PF_BEGIN');
    expect(s).toContain('UNM_PF_END');
    expect(s).toContain('id -u');
    expect(s).toContain('SCRIPT=');
    expect(s).toContain('CONF=');
    expect(s).toContain('RUNNING=');
    expect(s).toContain('GIT=');
    expect(s).toContain("'/opt/my dir/update.sh'"); // shQuote applied
  });
});

describe('parsePreflight', () => {
  test('all-good fixture parses to all-true', () => {
    expect(parsePreflight(preflightStdout())).toEqual({ root: true, script: true, conf: true, running: false, git: true });
  });

  test('every negative variant flips its flag', () => {
    expect(parsePreflight(preflightStdout({ uid: '1000' })).root).toBe(false);
    expect(parsePreflight(preflightStdout({ script: 'no' })).script).toBe(false);
    expect(parsePreflight(preflightStdout({ conf: 'no' })).conf).toBe(false);
    expect(parsePreflight(preflightStdout({ running: 'yes' })).running).toBe(true);
    expect(parsePreflight(preflightStdout({ git: 'no' })).git).toBe(false);
  });

  test('garbage output parses to the safest shape (not root, nothing present)', () => {
    const p = parsePreflight('command not found');
    expect(p).toEqual({ root: false, script: false, conf: false, running: false, git: false });
  });
});

// ---------------------------------------------------------------------------
// resolveUpdateScriptPath
// ---------------------------------------------------------------------------

describe('resolveUpdateScriptPath', () => {
  test('an explicitly configured path wins over a cached one, with zero exec calls', async () => {
    const { store } = makeFakeStore({ [`${UPDATE_SCRIPT_STATE_NAMESPACE}|mail04.example.net`]: { value: { path: '/cached/update.sh' } } });
    const backend = makeBackend();
    const r = await resolveUpdateScriptPath(makeDeps({ exec: backend.exec, store, settings: { updateScriptPath: '/srv/mc/update.sh' } }));
    expect(r).toEqual({ path: '/srv/mc/update.sh', source: 'setting' });
    expect(backend.calls).toHaveLength(0);
  });

  test('cached path is reused with zero exec calls', async () => {
    const { store } = makeFakeStore({ [`${UPDATE_SCRIPT_STATE_NAMESPACE}|mail04.example.net`]: { value: { path: '/cached/update.sh', detectedAt: 'x' } } });
    const backend = makeBackend();
    const r = await resolveUpdateScriptPath(makeDeps({ exec: backend.exec, store }));
    expect(r).toEqual({ path: '/cached/update.sh', source: 'cache' });
    expect(backend.calls).toHaveLength(0);
  });

  test('no setting/cache → one detection exec; result cached with deviceId', async () => {
    const { store, rows, putCalls } = makeFakeStore();
    const backend = makeBackend({ detectStdout: '/opt/mailcow-dockerized/update.sh' });
    const r = await resolveUpdateScriptPath(makeDeps({ exec: backend.exec, store }));
    expect(r).toEqual({ path: '/opt/mailcow-dockerized/update.sh', source: 'detected' });
    expect(backend.calls).toHaveLength(1);
    // The detection command must carry BOTH the candidate loop and the find fallback.
    expect(backend.calls[0].command).toContain('/opt/mailcow-dockerized');
    expect(backend.calls[0].command).toContain('find /opt /home /root /srv /data');
    expect(putCalls).toHaveLength(1);
    expect(putCalls[0]).toMatchObject({ namespace: UPDATE_SCRIPT_STATE_NAMESPACE, key: 'mail04.example.net', deviceId: 'dev-1' });
    expect(rows.get(`${UPDATE_SCRIPT_STATE_NAMESPACE}|mail04.example.net`)).toBeDefined();
  });

  test('detection finds nothing → actionable error naming the option', async () => {
    const { store } = makeFakeStore();
    const backend = makeBackend({ detectStdout: '' });
    await expect(resolveUpdateScriptPath(makeDeps({ exec: backend.exec, store }))).rejects.toThrow(/updateScriptPath/);
  });
});

// ---------------------------------------------------------------------------
// runStackUpdate
// ---------------------------------------------------------------------------

describe('runStackUpdate — happy path', () => {
  test('detects → launches detached ./update.sh -f → polls to done → verifies new version', async () => {
    const backend = makeBackend({ detectStdout: '/opt/mailcow-dockerized/update.sh', statusStates: ['running', 'done'] });
    const versions = ['2026-11', '2026-11b'];
    let vi = 0;
    const deps = makeDeps({
      exec: backend.exec,
      oldVersion: '2026-11',
      getVersion: async () => versions[Math.min(vi++, versions.length - 1)],
    });
    const r = await runStackUpdate(deps);
    expect(r.ok).toBe(true);
    expect(r.scriptPath).toBe('/opt/mailcow-dockerized/update.sh');
    expect(r.scriptSource).toBe('detected');
    expect(r.oldVersion).toBe('2026-11');
    expect(r.newVersion).toBe('2026-11b');
    // Launch must be detached (nohup) and run update.sh -f from the install dir.
    const launch = backend.calls.find((c) => c.command.includes('nohup'));
    expect(launch).toBeDefined();
    expect(launch!.command).toContain('./update.sh -f');
    expect(launch!.command).toContain('/opt/mailcow-dockerized');
    // stdin must be /dev/null so a stray prompt cannot hang the run.
    expect(launch!.command).toContain('< /dev/null');
  });
});

describe('runStackUpdate — refusals', () => {
  test('pid-file guard (launch exit 97) → already-running error', async () => {
    const backend = makeBackend({ detectStdout: '/opt/mailcow-dockerized/update.sh', launchCode: 97 });
    const r = await runStackUpdate(makeDeps({ exec: backend.exec, oldVersion: '2026-11' }));
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/already/i);
  });

  test('pre-flight sees a running update.sh → refuses BEFORE any launch', async () => {
    const backend = makeBackend({ detectStdout: '/opt/mailcow-dockerized/update.sh', preflight: { running: 'yes' } });
    const r = await runStackUpdate(makeDeps({ exec: backend.exec, oldVersion: '2026-11' }));
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/already/i);
    expect(backend.calls.some((c) => c.command.includes('nohup'))).toBe(false);
  });

  test('non-root SSH user → actionable error', async () => {
    const backend = makeBackend({ detectStdout: '/opt/mailcow-dockerized/update.sh', preflight: { uid: '1000' } });
    const r = await runStackUpdate(makeDeps({ exec: backend.exec, oldVersion: '2026-11' }));
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/root/i);
  });

  test('missing mailcow.conf next to the script → error', async () => {
    const backend = makeBackend({ detectStdout: '/opt/mailcow-dockerized/update.sh', preflight: { conf: 'no' } });
    const r = await runStackUpdate(makeDeps({ exec: backend.exec, oldVersion: '2026-11' }));
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/mailcow\.conf/);
  });

  test('install dir not a git work tree → error', async () => {
    const backend = makeBackend({ detectStdout: '/opt/mailcow-dockerized/update.sh', preflight: { git: 'no' } });
    const r = await runStackUpdate(makeDeps({ exec: backend.exec, oldVersion: '2026-11' }));
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/git/i);
  });

  test('explicit setting whose script is missing → hard error (no detection fallback)', async () => {
    const backend = makeBackend({ preflight: { script: 'no' } });
    const r = await runStackUpdate(
      makeDeps({ exec: backend.exec, settings: { updateScriptPath: '/gone/update.sh' }, oldVersion: '2026-11' }),
    );
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/\/gone\/update\.sh/);
    expect(backend.state.detectCalls).toBe(0); // setting wins — never silently re-detect
  });
});

describe('runStackUpdate — failure + budget', () => {
  test('update.sh fails → ok:false with the log tail', async () => {
    const backend = makeBackend({
      detectStdout: '/opt/mailcow-dockerized/update.sh',
      statusStates: ['failed'],
      tail: 'ERROR: docker compose failed',
    });
    const r = await runStackUpdate(makeDeps({ exec: backend.exec, oldVersion: '2026-11' }));
    expect(r.ok).toBe(false);
    expect(r.logTail).toContain('docker compose failed');
  });

  test('budget exceeded while still running → ok:false, note says it may still be running', async () => {
    const backend = makeBackend({
      detectStdout: '/opt/mailcow-dockerized/update.sh',
      statusStates: ['running'],
      tail: 'pulling mailcow-dockerized-ipv6 ...',
    });
    const r = await runStackUpdate(makeDeps({ exec: backend.exec, oldVersion: '2026-11', pollBudgetMs: 20, pollIntervalMs: 1 }));
    expect(r.ok).toBe(false);
    expect(`${r.error} ${r.note ?? ''}`.toLowerCase()).toMatch(/still running|budget/i);
  });
});

describe('runStackUpdate — post-update verification', () => {
  test('version never changes → ok:true, newVersion = old, "already current" note', async () => {
    const backend = makeBackend({ detectStdout: '/opt/mailcow-dockerized/update.sh', statusStates: ['done'] });
    const r = await runStackUpdate(
      makeDeps({ exec: backend.exec, oldVersion: '2026-11', getVersion: async () => '2026-11', verifyBudgetMs: 20, verifyIntervalMs: 1 }),
    );
    expect(r.ok).toBe(true);
    expect(r.newVersion).toBe('2026-11');
    expect(r.note).toMatch(/already current/i);
  });

  test('no pre-update version → verification skipped, still ok:true', async () => {
    const backend = makeBackend({ detectStdout: '/opt/mailcow-dockerized/update.sh', statusStates: ['done'] });
    const r = await runStackUpdate(makeDeps({ exec: backend.exec, oldVersion: null }));
    expect(r.ok).toBe(true);
    expect(r.newVersion).toBeNull();
    expect(r.note).toMatch(/skipped|unavailable/i);
  });

  test('version API failing during verify → ok:true, newVersion null', async () => {
    const backend = makeBackend({ detectStdout: '/opt/mailcow-dockerized/update.sh', statusStates: ['done'] });
    const r = await runStackUpdate(
      makeDeps({
        exec: backend.exec,
        oldVersion: '2026-11',
        getVersion: async () => {
          throw new Error('mailcow API unreachable');
        },
        verifyBudgetMs: 20,
        verifyIntervalMs: 1,
      }),
    );
    expect(r.ok).toBe(true);
    expect(r.newVersion).toBeNull();
  });
});

describe('runStackUpdate — stale cache', () => {
  test('cached path fails the pre-flight existence check → cache cleared, re-detect, update proceeds', async () => {
    const { store, deleteCalls } = makeFakeStore({
      [`${UPDATE_SCRIPT_STATE_NAMESPACE}|mail04.example.net`]: { value: { path: '/old/gone/update.sh', detectedAt: 'x' } },
    });
    // Pre-flight reports SCRIPT=no for the FIRST path; after re-detection the
    // fake serves the new path's pre-flight as all-good (script existence is
    // keyed on the path the command carries).
    const calls: ExecCall[] = [];
    const exec = async (command: string, timeoutMs?: number) => {
      calls.push({ command, timeoutMs });
      if (command.includes('UNM_PF_BEGIN')) {
        const stale = command.includes('/old/gone/update.sh');
        return { code: 0, stdout: preflightStdout(stale ? { script: 'no' } : {}), stderr: '' };
      }
      if (command.includes('nohup')) return { code: 0, stdout: 'launched 1', stderr: '' };
      if (command.includes('UNM_STATE=')) {
        return { code: 0, stdout: 'UNM_STATE=done\nUNM_TAIL_BEGIN\nok\nUNM_TAIL_END', stderr: '' };
      }
      return { code: 0, stdout: '/new/mailcow-dockerized/update.sh', stderr: '' }; // re-detection
    };
    const r = await runStackUpdate(makeDeps({ exec, store, oldVersion: '2026-11' }));
    expect(r.ok).toBe(true);
    expect(r.scriptPath).toBe('/new/mailcow-dockerized/update.sh');
    expect(r.scriptSource).toBe('detected');
    expect(deleteCalls.some(([ns]) => ns === UPDATE_SCRIPT_STATE_NAMESPACE)).toBe(true);
  });
});