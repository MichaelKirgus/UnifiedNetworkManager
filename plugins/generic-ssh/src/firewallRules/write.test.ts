/**
 * Write-path builder tests (plan D6–D10): input validation, nft spec + script
 * assembly, iptables argument assembly, live-row matching. All pure — no I/O.
 */

import {
  buildIptArgs,
  buildIptCommand,
  buildNftAddScript,
  buildNftRebuildScript,
  buildNftSpec,
  currentActionOf,
  currentTargetOf,
  findLiveRow,
  IPT_BUILTIN_CHAINS,
  MARK_APPLIED,
  MARK_CHECK_FAILED,
  MARK_TARGET_NOT_FOUND,
  normalizeWriteSpec,
  rowMatchesSpec,
} from './write';
import type { WriteSpec } from './write';
import type { FirewallRuleRow } from './types';
import { UNM_COMMENT_PREFIX } from './parse';

function spec(over: Partial<WriteSpec> = {}): WriteSpec {
  return {
    table: 'filter',
    scope: 'input',
    action: 'allow',
    description: 'test',
    protocol: '',
    sourceIp: '',
    destIp: '',
    sourcePort: '',
    destPort: '',
    toAddresses: '',
    toPorts: '',
    nftTable: '',
    ...over,
  };
}

function row(over: Partial<FirewallRuleRow> = {}): FirewallRuleRow {
  return {
    ruleType: 'filter',
    vendorRuleId: 'nft:inet:unmfix:input:1:abcdef012345',
    position: 1,
    protocol: 'tcp',
    sourceIp: '',
    destIp: '',
    sourcePort: null,
    destPort: null,
    action: 'allow',
    enabled: true,
    description: 'test',
    scope: 'input',
    ipVersion: 'v4',
    packets: null,
    bytes: null,
    states: null,
    extra: { backend: 'nftables', family: 'inet', table: 'unmfix', comment: `${UNM_COMMENT_PREFIX}test`, rawPosition: 1 },
    ...over,
  };
}

// --- normalizeWriteSpec -------------------------------------------------------------------

describe('normalizeWriteSpec', () => {
  it('accepts a valid filter add', () => {
    const r = normalizeWriteSpec(
      { table: 'filter', scope: 'input', action: 'allow', description: 'ssh', protocol: 'tcp', destPort: '22' },
      { op: 'add' },
    );
    expect(r.error).toBeUndefined();
    expect(r.spec?.protocol).toBe('tcp');
    expect(r.spec?.description).toBe('ssh');
  });

  it('requires table + scope + description on add', () => {
    expect(normalizeWriteSpec({ scope: 'input', action: 'allow', description: 'x' }, { op: 'add' }).error).toMatch(/table/);
    expect(normalizeWriteSpec({ table: 'filter', action: 'allow', description: 'x' }, { op: 'add' }).error).toMatch(/scope/);
    expect(normalizeWriteSpec({ table: 'filter', scope: 'input', action: 'allow' }, { op: 'add' }).error).toMatch(/description/);
    expect(normalizeWriteSpec({ table: 'filter', scope: 'input', action: 'allow', description: '   ' }, { op: 'add' }).error).toMatch(/description/);
  });

  it('rejects shell-breaking descriptions', () => {
    for (const bad of ['say "hi"', 'back\\slash', 'line\nbreak']) {
      const r = normalizeWriteSpec({ table: 'filter', scope: 'input', action: 'allow', description: bad }, { op: 'add' });
      expect(r.error).toMatch(/description/);
    }
  });

  it('enforces action sets per table', () => {
    expect(normalizeWriteSpec({ table: 'filter', scope: 'input', action: 'dst-nat', description: 'x' }, { op: 'add' }).error).toMatch(/allow.*deny/);
    expect(normalizeWriteSpec({ table: 'nat', scope: 'prerouting', action: 'allow', description: 'x' }, { op: 'add' }).error).toMatch(/dst-nat/);
    // update allows 'other' (= keep current translation) on nat only
    const u = normalizeWriteSpec({ table: 'nat', scope: 'prerouting', action: 'other', description: 'x' }, { op: 'update' });
    expect(u.error).toBeUndefined();
    expect(normalizeWriteSpec({ table: 'filter', scope: 'input', action: 'other', description: 'x' }, { op: 'update' }).error).toBeDefined();
  });

  it('validates protocols, ports and addresses', () => {
    const base = { table: 'filter', scope: 'input', action: 'allow', description: 'x' };
    expect(normalizeWriteSpec({ ...base, protocol: '6' }, { op: 'add' }).error).toMatch(/protocol/);
    expect(normalizeWriteSpec({ ...base, protocol: 'tcp', destPort: '99999' }, { op: 'add' }).error).toMatch(/destPort/);
    expect(normalizeWriteSpec({ ...base, protocol: 'tcp', destPort: '9000-8000' }, { op: 'add' }).error).toMatch(/destPort/);
    expect(normalizeWriteSpec({ ...base, protocol: 'icmp', destPort: '80' }, { op: 'add' }).error).toMatch(/tcp or udp/);
    expect(normalizeWriteSpec({ ...base, protocol: 'tcp', destPort: '80,443' }, { op: 'add' }).error).toBeUndefined();
    expect(normalizeWriteSpec({ ...base, protocol: 'tcp', destPort: '8000-9000' }, { op: 'add' }).error).toBeUndefined();
    expect(normalizeWriteSpec({ ...base, sourceIp: 'not an ip; rm -rf' }, { op: 'add' }).error).toMatch(/sourceIp/);
    expect(normalizeWriteSpec({ ...base, protocol: 'tcp', sourceIp: 'fe80::1' }, { op: 'add' }).error).toBeUndefined();
  });

  it('enforces NAT target rules', () => {
    const nat = { table: 'nat', scope: 'prerouting', action: 'dst-nat', description: 'x' };
    expect(normalizeWriteSpec({ ...nat, protocol: 'tcp', destPort: '8080' }, { op: 'add' }).error).toBeUndefined(); // target checked at action layer (update may keep current)
    expect(normalizeWriteSpec({ ...nat, toAddresses: '1.2.3.4', toPorts: '80;evil' }, { op: 'add' }).error).toMatch(/toPorts/);
    expect(normalizeWriteSpec({ ...nat, toAddresses: '1.2.3.4', toPorts: '80' }, { op: 'add' }).error).toBeUndefined();
    expect(normalizeWriteSpec({ ...nat, action: 'src-nat', toAddresses: '1.2.3.4', toPorts: '80' }, { op: 'add' }).error).toMatch(/only valid for dst-nat/);
    expect(normalizeWriteSpec({ ...nat, toAddresses: '1.2.3.4:80' }, { op: 'add' }).error).toMatch(/toAddresses/);
  });
});

// --- nftables builders ------------------------------------------------------------------------

describe('buildNftSpec', () => {
  it('builds a filter rule with matches + verdict + comment', () => {
    const s = buildNftSpec(spec({ protocol: 'tcp', sourceIp: '10.0.0.0/24', destPort: '22', description: 'ssh' }));
    expect(s).toBe('meta l4proto tcp ip saddr 10.0.0.0/24 tcp dport 22 accept comment "UNM-FW:ssh"');
  });

  it('maps deny → drop and omits empty matches', () => {
    expect(buildNftSpec(spec({ action: 'deny' }))).toBe('drop comment "UNM-FW:test"');
    expect(buildNftSpec(spec({ description: '' }))).toBe('accept');
  });

  it('uses ip6 keywords for v6 addresses', () => {
    const s = buildNftSpec(spec({ protocol: 'tcp', sourceIp: 'fe80::1', destIp: '2001:db8::/32', description: '' }));
    expect(s).toBe('meta l4proto tcp ip6 saddr fe80::1 ip6 daddr 2001:db8::/32 accept');
  });

  it('builds NAT translations', () => {
    expect(buildNftSpec(spec({ table: 'nat', scope: 'prerouting', action: 'dst-nat', protocol: 'tcp', destPort: '8080', toAddresses: '192.168.1.10', toPorts: '80', description: '' })))
      .toBe('meta l4proto tcp tcp dport 8080 dnat ip to 192.168.1.10:80');
    expect(buildNftSpec(spec({ table: 'nat', scope: 'postrouting', action: 'src-nat', sourceIp: '10.10.0.0/24', toAddresses: '203.0.113.5', description: '' })))
      .toBe('ip saddr 10.10.0.0/24 snat ip to 203.0.113.5');
    expect(buildNftSpec(spec({ table: 'nat', scope: 'postrouting', action: 'masquerade', sourceIp: '192.168.1.0/24', description: '' })))
      .toBe('ip saddr 192.168.1.0/24 masquerade');
  });

  it('throws on unsupported nat action', () => {
    expect(() => buildNftSpec(spec({ table: 'nat', scope: 'prerouting', action: 'allow' }))).toThrow();
  });
});

describe('buildNftAddScript', () => {
  const s = buildNftAddScript('inet', 'unmfix', 'input', 'meta l4proto tcp tcp dport 22 accept comment "UNM-FW:ssh"');
  it('validates first, then applies', () => {
    expect(s).toContain('nft -c -f');
    expect(s.indexOf('nft -c -f')).toBeLessThan(s.indexOf('nft -f "$TMPF"'));
  });
  it('carries the spec and the completion markers', () => {
    expect(s).toContain('UNM-FW:ssh');
    expect(s).toContain(MARK_APPLIED);
    expect(s).toContain(MARK_CHECK_FAILED);
  });
});

describe('buildNftRebuildScript', () => {
  const s = buildNftRebuildScript({ family: 'inet', table: 'unmfix', chain: 'input', mode: 'replace', position: 3, newSpec: 'accept' });
  it('targets the chain by family+table+name and raw position', () => {
    expect(s).toContain("-v TFAM='inet'");
    expect(s).toContain("-v TTAB='unmfix'");
    expect(s).toContain("-v TCHAIN='input'");
    expect(s).toContain('-v POS=3');
    expect(s).toContain("-v MODE='replace'");
    expect(s).toContain("-v NEWSPEC='accept'");
  });
  it('emits flush + re-add and fails loudly when the target is missing', () => {
    expect(s).toContain('flush chain');
    expect(s).toContain(MARK_TARGET_NOT_FOUND);
    expect(s).toContain(MARK_APPLIED);
  });
  it('delete mode needs no newSpec', () => {
    const d = buildNftRebuildScript({ family: 'inet', table: 'unmfix', chain: 'input', mode: 'delete', position: 1 });
    expect(d).toContain("-v MODE='delete'");
  });
  it('rejects shell-breaking chain coordinates', () => {
    expect(() => buildNftRebuildScript({ family: 'inet', table: 'un;mfix', chain: 'input', mode: 'delete', position: 1 })).toThrow();
  });
});

// --- iptables builders ---------------------------------------------------------------------------

describe('buildIptArgs / buildIptCommand', () => {
  it('append (filter)', () => {
    expect(buildIptArgs(spec({ protocol: 'tcp', destPort: '22', description: 'ssh' }), 'A', 'INPUT'))
      .toEqual(['-A', 'INPUT', '-p', 'tcp', '--dport', '22', '-m', 'comment', '--comment', 'UNM-FW:ssh', '-j', 'ACCEPT']);
  });

  it('replace carries -t nat + position', () => {
    const a = buildIptArgs(spec({ table: 'nat', scope: 'PREROUTING', action: 'dst-nat', protocol: 'tcp', destPort: '8080', toAddresses: '192.168.1.10', toPorts: '80' }), 'R', 'PREROUTING', 2);
    expect(a.slice(0, 5)).toEqual(['-t', 'nat', '-R', 'PREROUTING', '2']);
    expect(a).toContain('DNAT');
    expect(a).toContain('--to-destination');
    expect(a[a.indexOf('--to-destination') + 1]).toBe('192.168.1.10:80');
  });

  it('delete is position-only (no match args)', () => {
    expect(buildIptArgs(spec({ table: 'nat', scope: 'POSTROUTING', action: 'masquerade' }), 'D', 'POSTROUTING', 4))
      .toEqual(['-t', 'nat', '-D', 'POSTROUTING', '4']);
  });

  it('converts port lists/ranges to multiport syntax', () => {
    expect(buildIptArgs(spec({ protocol: 'tcp', destPort: '80,443' }), 'A', 'INPUT')).toContain('--dports');
    expect(buildIptArgs(spec({ protocol: 'tcp', destPort: '80,443' }), 'A', 'INPUT')).not.toContain('--dport');
    const range = buildIptArgs(spec({ protocol: 'tcp', destPort: '8000-9000' }), 'A', 'INPUT');
    expect(range[range.indexOf('--dports') + 1]).toBe('8000:9000');
  });

  it('maps verdicts and NAT targets', () => {
    expect(buildIptArgs(spec({ action: 'deny' }), 'A', 'INPUT')).toContain('DROP');
    expect(buildIptArgs(spec({ table: 'nat', scope: 'POSTROUTING', action: 'src-nat', toAddresses: '203.0.113.5' }), 'A', 'POSTROUTING')).toContain('SNAT');
    expect(buildIptArgs(spec({ table: 'nat', scope: 'POSTROUTING', action: 'masquerade' }), 'A', 'POSTROUTING')).toContain('MASQUERADE');
  });

  it('builds a shell-quoted command line', () => {
    const cmd = buildIptCommand(spec({ protocol: 'tcp', description: 'spaced comment' }), 'A', 'INPUT');
    expect(cmd.startsWith('iptables ')).toBe(true);
    expect(cmd).toContain('UNM-FW:spaced comment');
    expect(() => buildIptArgs(spec(), 'R', 'INPUT')).toThrow(/position/);
  });

  it('exposes the built-in chain sets', () => {
    expect(IPT_BUILTIN_CHAINS.filter.has('INPUT')).toBe(true);
    expect(IPT_BUILTIN_CHAINS.nat.has('PREROUTING')).toBe(true);
    expect(IPT_BUILTIN_CHAINS.filter.has('input')).toBe(false); // case-sensitive
  });
});

// --- live-row matching -------------------------------------------------------------------------------

describe('findLiveRow (drift check)', () => {
  const ref = { backend: 'nftables' as const, family: 'inet', table: 'unmfix', chain: 'input', position: 3, fp: 'abcdef012345' };

  it('matches by fingerprint, ignoring a stale position', () => {
    const rows = [row({ vendorRuleId: 'nft:inet:unmfix:input:7:abcdef012345', position: 7 })];
    expect(findLiveRow(rows, ref)?.vendorRuleId).toBe('nft:inet:unmfix:input:7:abcdef012345');
  });

  it('does NOT match a drifted fingerprint (rule edited on device)', () => {
    const rows = [row({ vendorRuleId: 'nft:inet:unmfix:input:3:ffffffffffff' })];
    expect(findLiveRow(rows, ref)).toBeUndefined();
  });

  it('does not cross families, tables or chains', () => {
    expect(findLiveRow([row({ vendorRuleId: 'nft:ip:unmfix:input:1:abcdef012345' })], ref)).toBeUndefined();
    expect(findLiveRow([row({ vendorRuleId: 'nft:inet:other:input:1:abcdef012345' })], ref)).toBeUndefined();
    expect(findLiveRow([row({ vendorRuleId: 'nft:inet:unmfix:output:1:abcdef012345' })], ref)).toBeUndefined();
  });

  it('routes iptables ids to iptables rows only', () => {
    const iptRef = { backend: 'iptables' as const, table: 'filter', chain: 'INPUT', position: 1, fp: 'abcdef012345' };
    expect(findLiveRow([row({ vendorRuleId: 'ipt:filter:INPUT:1:abcdef012345', scope: 'INPUT', extra: { backend: 'iptables', table: 'filter', rawPosition: 1 } })], iptRef)).toBeDefined();
    expect(findLiveRow([row({ vendorRuleId: 'nft:inet:unmfix:input:1:abcdef012345' })], iptRef)).toBeUndefined();
  });
});

describe('rowMatchesSpec', () => {
  it('matches filter rules on protocol/ports/verdict/description', () => {
    const s = spec({ protocol: 'tcp', sourceIp: '10.0.0.0/24', destPort: '22', description: 'ssh' });
    expect(rowMatchesSpec(row({ protocol: 'tcp', sourceIp: '10.0.0.0/24', destPort: '22', description: 'ssh', vendorRuleId: 'nft:inet:unmfix:input:1:aaa' }), s)).toBe(true);
    expect(rowMatchesSpec(row({ protocol: 'tcp', sourceIp: '10.0.0.0/24', destPort: '2222', description: 'ssh' }), s)).toBe(false);
    expect(rowMatchesSpec(row({ protocol: 'udp', destPort: '22', description: 'ssh' }), s)).toBe(false);
    expect(rowMatchesSpec(row({ protocol: 'tcp', destPort: '22', description: 'other' }), s)).toBe(false);
    expect(rowMatchesSpec(row({ protocol: 'tcp', destPort: '22', action: 'deny', description: 'ssh' }), s)).toBe(false);
  });

  it('matches NAT rows via extra targets', () => {
    const dnat = spec({ table: 'nat', scope: 'prerouting', action: 'dst-nat', protocol: 'tcp', destPort: '8080', toAddresses: '192.168.1.10', toPorts: '80', description: 'web' });
    const dnatRow = row({
      ruleType: 'dnat', action: 'other', scope: 'prerouting', protocol: 'tcp', destPort: '8080', description: 'web',
      extra: { backend: 'nftables', family: 'inet', table: 'unmnat', forwardTo: '192.168.1.10', forwardPort: 80, rawPosition: 1 },
    });
    expect(rowMatchesSpec(dnatRow, dnat)).toBe(true);
    expect(rowMatchesSpec({ ...dnatRow, extra: { ...dnatRow.extra, forwardPort: 81 } }, dnat)).toBe(false);

    const masq = spec({ table: 'nat', scope: 'postrouting', action: 'masquerade', sourceIp: '192.168.1.0/24', description: 'masq' });
    const masqRow = row({ ruleType: 'snat', action: 'other', protocol: '', scope: 'postrouting', sourceIp: '192.168.1.0/24', description: 'masq', extra: { snatAddress: 'masquerade', rawPosition: 1 } });
    expect(rowMatchesSpec(masqRow, masq)).toBe(true);

    const snat = spec({ table: 'nat', scope: 'postrouting', action: 'src-nat', toAddresses: '203.0.113.5', description: 's' });
    expect(rowMatchesSpec(row({ ruleType: 'snat', action: 'other', protocol: '', description: 's', extra: { snatAddress: '203.0.113.5', rawPosition: 1 } }), snat)).toBe(true);
    expect(rowMatchesSpec(row({ ruleType: 'snat', action: 'other', protocol: '', description: 's', extra: { snatAddress: 'masquerade', rawPosition: 1 } }), snat)).toBe(false);
  });
});

describe('currentActionOf / currentTargetOf', () => {
  it('derives the verb of live rows', () => {
    expect(currentActionOf(row({ action: 'allow' }))).toBe('allow');
    expect(currentActionOf(row({ action: 'deny' }))).toBe('deny');
    expect(currentActionOf(row({ ruleType: 'dnat', action: 'other', extra: { forwardTo: '1.2.3.4', forwardPort: 80 } }))).toBe('dst-nat');
    expect(currentActionOf(row({ ruleType: 'snat', action: 'other', extra: { snatAddress: 'masquerade' } }))).toBe('masquerade');
    expect(currentActionOf(row({ ruleType: 'snat', action: 'other', extra: { snatAddress: '203.0.113.5' } }))).toBe('src-nat');
  });

  it('extracts the current translation target', () => {
    expect(currentTargetOf(row({ ruleType: 'dnat', action: 'other', extra: { forwardTo: '192.168.1.10', forwardPort: 80 } })))
      .toEqual({ toAddresses: '192.168.1.10', toPorts: '80' });
    expect(currentTargetOf(row({ ruleType: 'dnat', action: 'other', extra: { forwardTo: '192.168.1.10' } })))
      .toEqual({ toAddresses: '192.168.1.10', toPorts: '' });
    expect(currentTargetOf(row({ ruleType: 'snat', action: 'other', extra: { snatAddress: 'masquerade' } })))
      .toEqual({ toAddresses: '', toPorts: '' });
    expect(currentTargetOf(row({ ruleType: 'snat', action: 'other', extra: { snatAddress: '203.0.113.5' } })))
      .toEqual({ toAddresses: '203.0.113.5', toPorts: '' });
    expect(currentTargetOf(row())).toEqual({ toAddresses: '', toPorts: '' });
  });
});