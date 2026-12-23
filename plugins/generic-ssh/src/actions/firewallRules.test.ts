/**
 * Action-level tests for firewall.rule.add/update/delete with a mocked SSH
 * runner. The mock dispatches on command content (probe markers, read
 * commands, write scripts) and serves canned rulesets from the real docker
 * fixtures, so the full read → write → verify-by-re-read flow is exercised
 * without a live device.
 */

import * as fs from 'fs';
import * as path from 'path';
import type { ActionContext } from './types';
import { DISABLED_MSG, FIREWALL_RULES_ACTIONS } from './firewallRules';
import { parseIptablesSave, parseNftRuleset } from '../firewallRules/parse';
import { resetFirewallDetectionCache } from '../firewallRules/detect';
import type { FirewallRuleRow } from '../firewallRules/types';

const FIX = path.join(__dirname, '..', '..', 'test', 'fixtures');
const NFT_JSON = fs.readFileSync(path.join(FIX, 'nft-ruleset.json'), 'utf-8');
const IPT_TXT = fs.readFileSync(path.join(FIX, 'iptables-save.txt'), 'utf-8');

function probeOut(kv: Record<string, string>): string {
  return ['UNM_FW_PROBE_BEGIN', ...Object.entries(kv).map(([k, v]) => `${k}=${v}`), 'UNM_FW_PROBE_END'].join('\n');
}
const NFT_PROBE = probeOut({ NFT_BIN: '1', NFT_BYTES: '4096', IPT_SAVE_BIN: '0', IPT_RULES: '0', UFW_BIN: '0', FWM_BIN: '0' });
const IPT_PROBE = probeOut({ NFT_BIN: '0', NFT_BYTES: '0', IPT_SAVE_BIN: '1', IPT_RULES: '2048', UFW_BIN: '0', FWM_BIN: '0' });

// The nft fixture ruleset as a plain array (nft -j top level is {"nftables":[...]}).
type NftDoc = { nftables: Array<Record<string, unknown>> };
function nftDoc(): NftDoc {
  return JSON.parse(NFT_JSON) as NftDoc;
}
function nftText(doc: NftDoc): string {
  return JSON.stringify(doc);
}
/** Insert a rule object at the end of the nftables array. */
function nftWithExtraRule(rule: Record<string, unknown>): string {
  const doc = nftDoc();
  doc.nftables.push({ rule });
  return nftText(doc);
}
/** The ssh rule from the fixture, with dport replaced (for update verification). */
function nftSshRuleWithDport(dport: number): Record<string, unknown> {
  const doc = nftDoc();
  const entry = doc.nftables.find((e) => {
    const r = e['rule'] as Record<string, unknown> | undefined;
    return r !== undefined && r['chain'] === 'input' && JSON.stringify(r).includes('"UNM-FW:ssh"');
  });
  const orig = (entry?.['rule']) as Record<string, unknown>;
  const expr = JSON.parse(JSON.stringify(orig['expr'])) as Array<Record<string, unknown>>;
  for (const e of expr) {
    const m = e['match'] as Record<string, unknown> | undefined;
    if (m !== undefined) m['right'] = dport;
  }
  return { family: orig['family'], table: orig['table'], chain: orig['chain'], handle: 99, comment: orig['comment'], expr };
}

// Locate the ssh row in each fixture (for vendorRuleIds / rawPositions).
function nftRows(): FirewallRuleRow[] {
  const p = parseNftRuleset(NFT_JSON, { maxRows: 500 });
  if (p === null) throw new Error('fixture parse failed');
  return p.rows;
}
function iptRows(): FirewallRuleRow[] {
  const p = parseIptablesSave(IPT_TXT, { maxRows: 500 });
  if (p === null) throw new Error('fixture parse failed');
  return p.rows;
}

interface MockOpts {
  probe?: string;
  /** Canned responses for successive ruleset reads (last one repeats). */
  reads?: string[];
  /** Canned response for the write command. */
  write?: { code?: number; stdout?: string; stderr?: string };
  /** iptables read/write flavours (default: nftables). */
  iptables?: boolean;
}

function mockRunner(opts: MockOpts = {}) {
  const calls: string[] = [];
  let readCount = 0;
  const reads = opts.reads ?? [NFT_JSON];
  const runner = {
    host: 'testhost',
    calls,
    async exec(command: string): Promise<{ code: number; stdout: string; stderr: string }> {
      calls.push(command);
      if (command.includes('UNM_FW_PROBE_BEGIN')) return { code: 0, stdout: opts.probe ?? NFT_PROBE, stderr: '' };
      if (command.includes('nft -j list ruleset')) {
        const out = reads[Math.min(readCount, reads.length - 1)] ?? NFT_JSON;
        readCount += 1;
        return { code: 0, stdout: out, stderr: '' };
      }
      if (command.includes('iptables-save 2')) {
        const out = reads[Math.min(readCount, reads.length - 1)] ?? IPT_TXT;
        readCount += 1;
        return { code: 0, stdout: out, stderr: '' };
      }
      // Write scripts.
      const w = opts.write ?? { code: 0, stdout: 'UNM_FW_APPLIED_OK\n', stderr: '' };
      return { code: w.code ?? 0, stdout: w.stdout ?? '', stderr: w.stderr ?? '' };
    },
    async runSections(): Promise<Record<string, string>> {
      throw new Error('runSections not used by actions');
    },
  };
  return runner;
}

function ctxFor(runner: ReturnType<typeof mockRunner>, settings: Record<string, unknown> = {}): ActionContext {
  return {
    backend: runner as unknown as ActionContext['backend'],
    host: 'testhost',
    deviceId: 'dev-1',
    credentials: {},
    settings: { firewallRulesEnabled: true, firewallRulesBackend: 'auto', firewallRulesMaxRows: 500, ...settings },
  };
}

const add = FIREWALL_RULES_ACTIONS.find((a) => a.id === 'firewall.rule.add');
const upd = FIREWALL_RULES_ACTIONS.find((a) => a.id === 'firewall.rule.update');
const del = FIREWALL_RULES_ACTIONS.find((a) => a.id === 'firewall.rule.delete');

beforeEach(() => resetFirewallDetectionCache());

// --- Gating (D3) ----------------------------------------------------------------------------------

describe('gating', () => {
  it('refuses with the verbatim D3 message when the setting is off, without touching the host', async () => {
    const runner = mockRunner();
    const ctx = ctxFor(runner, { firewallRulesEnabled: false });
    const r = await add!.execute(ctx, { table: 'filter', scope: 'input', action: 'allow', description: 'x' });
    expect(r.success).toBe(false);
    expect(r.error).toBe(DISABLED_MSG);
    expect(runner.calls.length).toBe(0);
  });

  it('refuses writes on ufw-managed devices', async () => {
    const runner = mockRunner({ probe: probeOut({ NFT_BIN: '1', NFT_BYTES: '4096', IPT_SAVE_BIN: '0', IPT_RULES: '0', UFW_BIN: '1', FWM_BIN: '0' }) });
    const r = await add!.execute(ctxFor(runner), { table: 'filter', scope: 'input', action: 'allow', description: 'x' });
    expect(r.success).toBe(false);
    expect(r.error).toContain('ufw');
    expect(r.error).toContain('refused');
  });

  it('refuses writes when no firewall backend exists', async () => {
    const runner = mockRunner({ probe: probeOut({ NFT_BIN: '0', NFT_BYTES: '0', IPT_SAVE_BIN: '0', IPT_RULES: '0', UFW_BIN: '0', FWM_BIN: '0' }) });
    const r = await add!.execute(ctxFor(runner), { table: 'filter', scope: 'input', action: 'allow', description: 'x' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/No nftables\/iptables/);
  });

  it('still refuses when the setting is present but not boolean-true', async () => {
    const runner = mockRunner();
    const r = await add!.execute(ctxFor(runner, { firewallRulesEnabled: 'yes' }), { table: 'filter', scope: 'input', action: 'allow', description: 'x' });
    expect(r.error).toBe(DISABLED_MSG);
  });
});

// --- ADD (nftables) ------------------------------------------------------------------------------------

describe('firewall.rule.add (nftables)', () => {
  // The fixture has an `input` chain in TWO tables (inet unmfix + ip unmfixv4) —
  // the ambiguity guard requires an explicit nftTable, exactly as on real hosts.
  const input = { table: 'filter', scope: 'input', action: 'allow', description: 'test-add', protocol: 'tcp', destPort: '8080', nftTable: 'unmfix' };

  it('appends, validates first, and verifies by re-read', async () => {
    const verify = nftWithExtraRule({
      family: 'inet',
      table: 'unmfix',
      chain: 'input',
      handle: 99,
      comment: 'UNM-FW:test-add',
      expr: [
        { match: { op: '==', left: { payload: { protocol: 'tcp', field: 'dport' } }, right: 8080 } },
        { accept: null },
      ],
    });
    const runner = mockRunner({ reads: [NFT_JSON, verify] });
    const r = await add!.execute(ctxFor(runner), input);
    expect(r.success).toBe(true);
    expect(r.applied).toBe(true);
    expect(r.verified).toBe(true);
    expect(typeof r.details?.vendorRuleId).toBe('string');

    const write = runner.calls.find((c) => c.includes('mktemp'));
    expect(write).toBeDefined();
    expect(write!.indexOf('nft -c -f')).toBeLessThan(write!.indexOf('nft -f "$TMPF"')); // validate before apply
    expect(write).toContain('add rule');
    expect(write).toContain('meta l4proto tcp tcp dport 8080 accept comment "UNM-FW:test-add"');
    expect(write).toContain('inet unmfix input');
  });

  it('is a confirmed no-op when an identical rule already exists (D6)', async () => {
    const runner = mockRunner();
    const r = await add!.execute(ctxFor(runner), {
      table: 'filter', scope: 'input', action: 'allow', description: 'ssh', protocol: 'tcp', destPort: '22', nftTable: 'unmfix',
    });
    expect(r.success).toBe(true);
    expect(r.applied).toBe(false);
    expect(r.verified).toBe(true);
    expect(r.details?.skipped).toContain('already exists');
    expect(runner.calls.filter((c) => c.includes('mktemp')).length).toBe(0); // no write
  });

  it('refuses when the description exists with DIFFERENT content', async () => {
    const runner = mockRunner();
    const r = await add!.execute(ctxFor(runner), {
      table: 'filter', scope: 'input', action: 'allow', description: 'ssh', protocol: 'tcp', destPort: '2222', nftTable: 'unmfix',
    });
    expect(r.success).toBe(false);
    expect(r.error).toContain('already exists in input but with different content');
    expect(runner.calls.filter((c) => c.includes('mktemp')).length).toBe(0);
  });

  it('refuses an ambiguous chain name shared by several tables', async () => {
    const runner = mockRunner();
    const r = await add!.execute(ctxFor(runner), { table: 'filter', scope: 'input', action: 'allow', description: 'x' });
    expect(r.success).toBe(false);
    expect(r.error).toContain('exists in 2 tables');
    expect(r.error).toContain('nftTable');
  });

  it('refuses an unknown chain', async () => {
    const runner = mockRunner();
    const r = await add!.execute(ctxFor(runner), { ...input, scope: 'nope' });
    expect(r.success).toBe(false);
    expect(r.error).toContain('No filter chain named "nope"');
  });

  it('refuses NAT action on a filter chain', async () => {
    const runner = mockRunner();
    const r = await add!.execute(ctxFor(runner), { table: 'filter', scope: 'input', action: 'dst-nat', description: 'x' });
    expect(r.success).toBe(false);
  });

  it('refuses dst-nat without toAddresses', async () => {
    const runner = mockRunner({ reads: [nftWithExtraRule({ family: 'inet', table: 'unmnat', chain: 'prerouting', handle: 50, expr: [{ accept: null }] })] });
    // unmnat/prerouting does not exist in the fixture chains list either — the chain check fires first.
    const r = await add!.execute(ctxFor(runner), { table: 'nat', scope: 'prerouting', action: 'dst-nat', description: 'x' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/chain|toAddresses/);
  });

  it('reports failure honestly when the script fails validation', async () => {
    const runner = mockRunner({
      write: { code: 1, stdout: 'Error: ruleset error: syntax error\nUNM_FW_CHECK_FAILED\n', stderr: '' },
    });
    const r = await add!.execute(ctxFor(runner), input);
    expect(r.success).toBe(false);
    expect(r.error).toContain('failed validation');
    expect(r.error).toContain('NOTHING was applied');
  });

  it('reports unverified success when the verification read fails', async () => {
    const runner = mockRunner({ reads: [NFT_JSON, 'not-json{{{'] });
    const r = await add!.execute(ctxFor(runner), input);
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
    expect(r.details?.note).toContain('verification read failed');
  });
});

// --- ADD (iptables) ----------------------------------------------------------------------------------------

describe('firewall.rule.add (iptables)', () => {
  function iptTextWithRule(): string {
    return IPT_TXT.replace('*filter\n', '*filter\n-A INPUT -p tcp -m tcp --dport 8080 -m comment --comment "UNM-FW:test-add" -j ACCEPT\n');
  }

  it('appends via -A and verifies by re-read', async () => {
    const runner = mockRunner({
      probe: IPT_PROBE,
      iptables: true,
      reads: [IPT_TXT, iptTextWithRule()],
    });
    const r = await add!.execute(ctxFor(runner), { table: 'filter', scope: 'INPUT', action: 'allow', description: 'test-add', protocol: 'tcp', destPort: '8080' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    const write = runner.calls.find((c) => c.includes('iptables -A'));
    expect(write).toBeDefined();
    expect(write).toContain('--comment');
    expect(write).toContain('UNM-FW:test-add');
    expect(write).toContain('-j ACCEPT');
  });

  it('refuses non-built-in chains', async () => {
    const runner = mockRunner({ probe: IPT_PROBE, iptables: true });
    const r = await add!.execute(ctxFor(runner), { table: 'filter', scope: 'MYCHAIN', action: 'allow', description: 'x' });
    expect(r.success).toBe(false);
    expect(r.error).toContain('built-in chain');
  });

  it('reports iptables refusals with stderr', async () => {
    const runner = mockRunner({ probe: IPT_PROBE, iptables: true, write: { code: 1, stdout: '', stderr: 'iptables v1.8.13: unknown option' } });
    const r = await add!.execute(ctxFor(runner), { table: 'filter', scope: 'INPUT', action: 'allow', description: 'test-add', protocol: 'tcp', destPort: '8080' });
    expect(r.success).toBe(false);
    expect(r.error).toContain('unknown option');
  });
});

// --- UPDATE -------------------------------------------------------------------------------------------

describe('firewall.rule.update (nftables)', () => {
  function sshRef() {
    const ssh = nftRows().find((r) => r.description === 'ssh');
    if (ssh === undefined) throw new Error('ssh fixture row missing');
    return ssh;
  }

  it('rebuilds the chain, replacing the target by fingerprint', async () => {
    const ssh = sshRef();
    const verify = nftText((() => {
      const doc = nftDoc();
      const entry = doc.nftables.find((e) => {
        const r = e['rule'] as Record<string, unknown> | undefined;
        return r !== undefined && r['chain'] === 'input' && JSON.stringify(r).includes('"UNM-FW:ssh"');
      });
      if (entry !== undefined) entry['rule'] = nftSshRuleWithDport(2222);
      return doc;
    })());
    const runner = mockRunner({ reads: [NFT_JSON, verify] });
    const r = await upd!.execute(ctxFor(runner), { vendorRuleId: ssh.vendorRuleId, destPort: '2222' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    const write = runner.calls.find((c) => c.includes('mktemp'));
    expect(write).toBeDefined();
    expect(write).toContain("-v MODE='replace'");
    expect(write).toContain('flush chain');
    expect(write).toContain('meta l4proto tcp tcp dport 2222 accept comment "UNM-FW:ssh"');
    expect(r.details?.note).toContain('counters reset');
  });

  it('keeps fields the caller omits (dialog sends only what changed)', async () => {
    const ssh = sshRef();
    const runner = mockRunner({ reads: [NFT_JSON, NFT_JSON] }); // verify read unchanged → still matches? no: dport edit expected
    const r = await upd!.execute(ctxFor(runner), { vendorRuleId: ssh.vendorRuleId, destPort: '2222' });
    // Applied (exit ok) but the canned verify read still shows dport 22 → honest unverified result.
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
    const write = runner.calls.find((c) => c.includes('mktemp'));
    expect(write).toContain('tcp dport 2222'); // the merged spec kept protocol tcp + description ssh
    expect(write).toContain('UNM-FW:ssh');
  });

  it('REFUSES when the rule drifted on the device since the read (D4)', async () => {
    const ssh = sshRef();
    const drifted = nftText((() => {
      const doc = nftDoc();
      const entry = doc.nftables.find((e) => {
        const r = e['rule'] as Record<string, unknown> | undefined;
        return r !== undefined && r['chain'] === 'input' && JSON.stringify(r).includes('"UNM-FW:ssh"');
      });
      if (entry !== undefined) entry['rule'] = nftSshRuleWithDport(2222); // someone else edited it
      return doc;
    })());
    const runner = mockRunner({ reads: [drifted] });
    const r = await upd!.execute(ctxFor(runner), { vendorRuleId: ssh.vendorRuleId, destPort: '2222' });
    expect(r.success).toBe(false);
    expect(r.error).toContain('modified since it was read');
    expect(runner.calls.filter((c) => c.includes('mktemp')).length).toBe(0);
  });

  it('refuses when the rule vanished', async () => {
    const ssh = sshRef();
    const removed = nftText((() => {
      const doc = nftDoc();
      doc.nftables = doc.nftables.filter((e) => !(JSON.stringify(e).includes('"UNM-FW:ssh"')));
      return doc;
    })());
    const runner = mockRunner({ reads: [removed] });
    const r = await upd!.execute(ctxFor(runner), { vendorRuleId: ssh.vendorRuleId, destPort: '2222' });
    expect(r.success).toBe(false);
    expect(r.error).toContain('no longer exists');
  });

  it('refuses a vendorRuleId from the other backend', async () => {
    const runner = mockRunner({ reads: [NFT_JSON] });
    const r = await upd!.execute(ctxFor(runner), { vendorRuleId: 'ipt:filter:INPUT:1:abcdef012345', destPort: '2222' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/backend/);
  });
});

describe('firewall.rule.update (iptables)', () => {
  it('replaces the rule in place via -R CHAIN POS', async () => {
    const ssh = iptRows().find((r) => r.description === 'ssh');
    if (ssh === undefined) throw new Error('ssh fixture row missing');
    const rawPos = ssh.extra['rawPosition'];
    const replaced = IPT_TXT.replace(
      '-A INPUT -p tcp -m tcp --dport 22 -m comment --comment "UNM-FW:ssh" -j ACCEPT',
      '-A INPUT -p tcp -m tcp --dport 2222 -m comment --comment "UNM-FW:ssh" -j ACCEPT',
    );
    const runner = mockRunner({ probe: IPT_PROBE, iptables: true, reads: [IPT_TXT, replaced] });
    const r = await upd!.execute(ctxFor(runner), { vendorRuleId: ssh.vendorRuleId, destPort: '2222' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    const write = runner.calls.find((c) => c.includes('iptables -t') || c.includes('iptables -R'));
    expect(write).toBeDefined();
    expect(write).toContain('-R INPUT');
    expect(write).toContain(String(rawPos));
    expect(write).toContain('--dport 2222');
  });
});

// --- DELETE ---------------------------------------------------------------------------------------------

describe('firewall.rule.delete', () => {
  it('rebuilds the chain without the target (nftables) and verifies absence', async () => {
    const ssh = nftRows().find((r) => r.description === 'ssh');
    if (ssh === undefined) throw new Error('ssh fixture row missing');
    const removed = nftText((() => {
      const doc = nftDoc();
      doc.nftables = doc.nftables.filter((e) => !JSON.stringify(e).includes('"UNM-FW:ssh"'));
      return doc;
    })());
    const runner = mockRunner({ reads: [NFT_JSON, removed] });
    const r = await del!.execute(ctxFor(runner), { vendorRuleId: ssh.vendorRuleId });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    const write = runner.calls.find((c) => c.includes('mktemp'));
    expect(write).toContain("-v MODE='delete'");
    expect(write).toContain('flush chain');
  });

  it('refuses (not a silent no-op) when the rule is already absent', async () => {
    const ssh = nftRows().find((r) => r.description === 'ssh');
    if (ssh === undefined) throw new Error('ssh fixture row missing');
    const removed = nftText((() => {
      const doc = nftDoc();
      doc.nftables = doc.nftables.filter((e) => !JSON.stringify(e).includes('"UNM-FW:ssh"'));
      return doc;
    })());
    const runner = mockRunner({ reads: [removed] });
    const r = await del!.execute(ctxFor(runner), { vendorRuleId: ssh.vendorRuleId });
    // A missing fingerprint could mean "edited" rather than "deleted" — refusing
    // is the safe answer; the caller refreshes and the row is simply gone.
    expect(r.success).toBe(false);
    expect(r.error).toContain('no longer exists');
    expect(runner.calls.filter((c) => c.includes('mktemp')).length).toBe(0);
  });

  it('refuses when the rule drifted since the read', async () => {
    const ssh = nftRows().find((r) => r.description === 'ssh');
    if (ssh === undefined) throw new Error('ssh fixture row missing');
    const drifted = nftText((() => {
      const doc = nftDoc();
      const entry = doc.nftables.find((e) => {
        const r = e['rule'] as Record<string, unknown> | undefined;
        return r !== undefined && r['chain'] === 'input' && JSON.stringify(r).includes('"UNM-FW:ssh"');
      });
      if (entry !== undefined) (entry['rule'] as Record<string, unknown>)['comment'] = 'UNM-FW:ssh (changed on device)';
      return doc;
    })());
    const runner = mockRunner({ reads: [drifted] });
    const r = await del!.execute(ctxFor(runner), { vendorRuleId: ssh.vendorRuleId });
    expect(r.success).toBe(false);
    expect(r.error).toContain('modified since it was read');
  });

  it('deletes by position via -D (iptables)', async () => {
    const ssh = iptRows().find((r) => r.description === 'ssh');
    if (ssh === undefined) throw new Error('ssh fixture row missing');
    const rawPos = ssh.extra['rawPosition'];
    const removed = IPT_TXT.split('\n')
      .filter((l) => !l.includes('"UNM-FW:ssh"'))
      .join('\n');
    const runner = mockRunner({ probe: IPT_PROBE, iptables: true, reads: [IPT_TXT, removed] });
    const r = await del!.execute(ctxFor(runner), { vendorRuleId: ssh.vendorRuleId });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    const write = runner.calls.find((c) => c.includes('iptables -D'));
    expect(write).toBeDefined();
    expect(write).toContain(`-D INPUT ${String(rawPos)}`);
    expect(write).not.toContain('--dport'); // position deletes carry no match args
  });
});