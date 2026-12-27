/**
 * Unit tests for the canonical fw4 firewall actions (add/update/toggle/delete,
 * alias.add, reload). Pure — no SSH (the `SshBackend` is a mock). Verifies input
 * validation, the uci command batch, the idempotency path and the
 * verification-by-re-read loop.
 */

import { FIREWALL_ACTIONS } from './firewall';

type ExecResult = { code: number; stdout: string; stderr: string };
type MockCtx = {
  backend: { ssh: { exec: (script: string) => Promise<ExecResult> }; firewallRules: () => Promise<Array<{ vendorRuleId?: string; enabled?: boolean; action?: string; description?: string }> | null> };
  settings: Record<string, unknown>;
};

function makeCtx(opts: {
  /** Config returned by `uci show` reads issued BEFORE any write batch. */
  uciShow?: string;
  /** Config returned by `uci show` reads issued AFTER a write batch — models
   *  "the mutation landed", so verification-by-re-read tests are state-aware
   *  (a mock that always returns the desired state would prove nothing). */
  uciShowAfterWrite?: string;
  rulesForVerify?: Array<{ vendorRuleId?: string; enabled?: boolean; action?: string; description?: string }>;
  execOk?: boolean;
  /** `firewall.reload` runtime probe: false = fw4 not running after restart. */
  probeOk?: boolean;
}): { ctx: MockCtx; execScripts: string[] } {
  const execScripts: string[] = [];
  const execOk = opts.execOk !== false;
  const afterWrite = opts.uciShowAfterWrite;
  let mutated = false; // flipped once a write batch (uci add/set/del/commit, restart) has been issued
  const ctx: MockCtx = {
    backend: {
      ssh: {
        exec: async (script: string) => {
          execScripts.push(script);
          if (script.includes('uci show')) {
            const stdout = mutated && afterWrite !== undefined ? afterWrite : opts.uciShow ?? '';
            return { code: 0, stdout, stderr: '' };
          }
          if (script.includes('pgrep')) {
            return { code: opts.probeOk === false ? 1 : 0, stdout: '', stderr: '' };
          }
          // Anything else is a mutation batch — later `uci show` reads then
          // return the post-write fixture.
          mutated = true;
          return execOk ? { code: 0, stdout: '', stderr: '' } : { code: 1, stdout: '', stderr: 'simulated exec failure' };
        },
      },
      firewallRules: async () => opts.rulesForVerify ?? [],
    },
    settings: {},
  };
  return { ctx, execScripts };
}

const actionById = (id: string) => {
  const a = FIREWALL_ACTIONS.find((x) => x.id === id);
  if (!a) throw new Error(`action ${id} not found`);
  return a;
};

const EXISTING_NAME = 'old-rule';
const EXISTING_UCI = `firewall.@rule[0].name = '${EXISTING_NAME}'\nfirewall.@rule[0].target = 'ACCEPT'\nfirewall.@rule[0].enabled = '1'\n`;

describe('firewall.rule.add', () => {
  const action = actionById('firewall.rule.add');

  it('rejects a missing description', async () => {
    const { ctx } = makeCtx({ uciShow: EXISTING_UCI });
    const r = await action.execute(ctx as never, {});
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/description/i);
  });

  it('creates the rule via uci + commit + restart and verifies it', async () => {
    const { ctx, execScripts } = makeCtx({
      uciShow: EXISTING_UCI,
      rulesForVerify: [{ vendorRuleId: 'fw4:@rule[1]', enabled: true, action: 'allow', description: 'new-rule' }],
    });
    const r = await action.execute(ctx as never, { description: 'new-rule', action: 'allow' });
    expect(r.success).toBe(true);
    const script = execScripts.join('\n');
    expect(script).toContain('uci add firewall rule');
    expect(script).toContain('uci set firewall.@rule[1].name=\'new-rule\'');
    expect(script).toContain('target=\'ACCEPT\'');
    expect(script).toContain('uci commit');
    expect(script).toContain('/etc/init.d/firewall restart');
  });

  it('is idempotent — an existing rule with the same name is skipped', async () => {
    const { ctx, execScripts } = makeCtx({ uciShow: EXISTING_UCI });
    const r = await action.execute(ctx as never, { description: EXISTING_NAME });
    expect(r.success).toBe(true);
    expect((r.details as { skipped?: string }).skipped).toMatch(/already exists/);
    // no mutation script was issued
    expect(execScripts.filter((s) => s.includes('uci add firewall rule')).length).toBe(0);
  });

  it('maps canonical scope → src_zone/dest_zone', async () => {
    const { ctx, execScripts } = makeCtx({
      uciShow: EXISTING_UCI,
      rulesForVerify: [{ vendorRuleId: 'fw4:@rule[1]', enabled: true, action: 'allow', description: 'scoped-rule' }],
    });
    const r = await action.execute(ctx as never, { description: 'scoped-rule', scope: 'lan → wan' });
    expect(r.success).toBe(true);
    const script = execScripts.join('\n');
    expect(script).toContain('src_zone=\'lan\'');
    expect(script).toContain('dest_zone=\'wan\'');
  });

  it('reports failure when the verify re-read finds no rule', async () => {
    const { ctx } = makeCtx({ uciShow: EXISTING_UCI, rulesForVerify: [] });
    const r = await action.execute(ctx as never, { description: 'new-rule' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Verification failed/);
  });
});

describe('firewall.rule.update', () => {
  const action = actionById('firewall.rule.update');

  it('rejects an invalid vendorRuleId', async () => {
    const { ctx } = makeCtx({});
    const r = await action.execute(ctx as never, { vendorRuleId: 'garbage' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Invalid vendorRuleId/);
  });

  it('rejects a patch with no fields', async () => {
    const { ctx } = makeCtx({});
    const r = await action.execute(ctx as never, { vendorRuleId: 'fw4:@rule[3]' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Nothing to change/);
  });

  it('sets changed scalars and unsets null ones', async () => {
    const { ctx, execScripts } = makeCtx({
      rulesForVerify: [{ vendorRuleId: 'fw4:@rule[3]', enabled: true, action: 'deny', description: 'renamed' }],
    });
    const r = await action.execute(ctx as never, { vendorRuleId: 'fw4:@rule[3]', description: 'renamed', action: 'deny', protocol: '' });
    expect(r.success).toBe(true);
    const script = execScripts.join('\n');
    expect(script).toContain('uci set firewall.@rule[3].name=\'renamed\'');
    expect(script).toContain('target=\'DROP\'');
    expect(script).toContain('uci del firewall.@rule[3].proto'); // cleared protocol → unset
    expect(script).toContain('uci commit');
  });

  it('propagates the failure when the verify re-read misses the rule', async () => {
    const { ctx } = makeCtx({ rulesForVerify: [] });
    const r = await action.execute(ctx as never, { vendorRuleId: 'fw4:@rule[3]', description: 'renamed' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Verification failed/);
  });
});

describe('firewall.rule.toggle', () => {
  const action = actionById('firewall.rule.toggle');

  it('rejects an invalid vendorRuleId', async () => {
    const { ctx } = makeCtx({});
    const r = await action.execute(ctx as never, { vendorRuleId: 'nope', enabled: false });
    expect(r.success).toBe(false);
  });

  it('writes enabled=0 and verifies the new state', async () => {
    const { ctx, execScripts } = makeCtx({
      rulesForVerify: [{ vendorRuleId: 'fw4:@rule[2]', enabled: false, action: 'allow' }],
    });
    const r = await action.execute(ctx as never, { vendorRuleId: 'fw4:@rule[2]', enabled: false });
    expect(r.success).toBe(true);
    expect(execScripts.join('\n')).toContain('enabled=\'0\'');
  });

  it('fails verification when the re-read disagrees', async () => {
    const { ctx } = makeCtx({
      rulesForVerify: [{ vendorRuleId: 'fw4:@rule[2]', enabled: true, action: 'allow' }],
    });
    const r = await action.execute(ctx as never, { vendorRuleId: 'fw4:@rule[2]', enabled: false });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Verification failed/);
  });
});

describe('firewall.rule.delete', () => {
  const action = actionById('firewall.rule.delete');

  it('rejects an invalid vendorRuleId', async () => {
    const { ctx } = makeCtx({});
    const r = await action.execute(ctx as never, { vendorRuleId: 'nope' });
    expect(r.success).toBe(false);
  });

  it('deletes the section and verifies its absence', async () => {
    const { ctx, execScripts } = makeCtx({ rulesForVerify: [] });
    const r = await action.execute(ctx as never, { vendorRuleId: 'fw4:@rule[3]' });
    expect(r.success).toBe(true);
    const script = execScripts.join('\n');
    expect(script).toContain('uci del firewall.@rule[3]');
    expect(script).toContain('uci commit');
  });

  it('fails verification when the rule is still present', async () => {
    const { ctx } = makeCtx({
      rulesForVerify: [{ vendorRuleId: 'fw4:@rule[3]', enabled: true, action: 'allow' }],
    });
    const r = await action.execute(ctx as never, { vendorRuleId: 'fw4:@rule[3]' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/still present/);
  });
});

// --- Tier-1 read-back verification: alias.add + reload -------------------------

const ALIAS_NAME = 'sweep';
const ALIAS_VALUE = '10.0.0.1';
/** Pre-write config: sections exist but no alias yet → uciSectionCount = 0. */
const NO_ALIAS_UCI = `firewall.@rule[0].name = 'old-rule'\nfirewall.@rule[0].target = 'ACCEPT'\n`;
/** Post-write config: the new alias landed with the expected name/value. */
const ALIAS_UCI = `firewall.@alias[0].name = '${ALIAS_NAME}'\nfirewall.@alias[0].value = '${ALIAS_VALUE}'\n`;

describe('firewall.alias.add', () => {
  const action = actionById('firewall.alias.add');

  it('creates the alias via uci + commit + restart and verifies it', async () => {
    const { ctx, execScripts } = makeCtx({ uciShow: NO_ALIAS_UCI, uciShowAfterWrite: ALIAS_UCI });
    const r = await action.execute(ctx as never, { name: ALIAS_NAME, value: ALIAS_VALUE });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    const script = execScripts.join('\n');
    expect(script).toContain('uci add firewall alias');
    expect(script).toContain(`uci set firewall.@alias[0].name='${ALIAS_NAME}'`);
    expect(script).toContain(`uci set firewall.@alias[0].value='${ALIAS_VALUE}'`);
    expect(script).toContain('uci commit');
    expect(script).toContain('/etc/init.d/firewall restart');
  });

  it('fails with "Verification failed" when the re-read misses the alias', async () => {
    // The write batch succeeds, but the post-write re-read shows no alias —
    // the mutation silently did not land; verification must hard-fail.
    const { ctx } = makeCtx({ uciShow: NO_ALIAS_UCI });
    const r = await action.execute(ctx as never, { name: ALIAS_NAME, value: ALIAS_VALUE });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Verification failed/);
  });

  it('propagates the exec failure', async () => {
    const { ctx } = makeCtx({ execOk: false });
    const r = await action.execute(ctx as never, { name: ALIAS_NAME, value: ALIAS_VALUE });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/firewall\.alias\.add failed/);
  });
});

describe('firewall.reload', () => {
  const action = actionById('firewall.reload');

  it('restarts fw4 and reports verified:true when the probe finds it running', async () => {
    const { ctx, execScripts } = makeCtx({});
    const r = await action.execute(ctx as never, {});
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect((r.details as { restarted?: boolean }).restarted).toBe(true);
    const script = execScripts.join('\n');
    expect(script).toContain('/etc/init.d/firewall restart');
    expect(script).toContain('pgrep');
    // The probe must run AFTER the restart, not before it.
    expect(script.indexOf('pgrep')).toBeGreaterThan(script.indexOf('/etc/init.d/firewall restart'));
  });

  it('fails verification when fw4 is not running after restart', async () => {
    const { ctx } = makeCtx({ probeOk: false });
    const r = await action.execute(ctx as never, {});
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/not running after reload/);
    expect(r.error).toMatch(/^Verification failed/);
  });

  it('propagates the restart failure', async () => {
    const { ctx } = makeCtx({ execOk: false });
    const r = await action.execute(ctx as never, {});
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/firewall reload failed/);
  });
});
