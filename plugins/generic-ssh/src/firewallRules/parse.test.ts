/**
 * Parser tests against committed fixtures captured from a real container
 * netns (docker --cap-add NET_ADMIN, nftables 1.1.7 / iptables 1.8.13
 * nf_tables). Fixture sources: test/fixtures/fixture.nft + fixture-iptables.sh.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  MAX_RULESET_TEXT_BYTES,
  parseIptablesSave,
  parseNftRuleset,
  parseVendorRuleId,
  tokenizeIptablesLine,
  UNM_COMMENT_PREFIX,
} from './parse';
import type { FirewallRuleRow } from './types';

const FIXTURES = path.join(__dirname, '..', '..', 'test', 'fixtures');
const NFT_JSON = fs.readFileSync(path.join(FIXTURES, 'nft-ruleset.json'), 'utf8');
const IPT_TEXT = fs.readFileSync(path.join(FIXTURES, 'iptables-save.txt'), 'utf8');
const DEFAULT_OPTS = { maxRows: 500 };

function parseNft(text = NFT_JSON, opts = DEFAULT_OPTS): FirewallRuleRow[] {
  const res = parseNftRuleset(text, opts);
  if (res === null) throw new Error('parseNftRuleset returned null');
  return res.rows;
}

function parseIpt(text = IPT_TEXT, opts = DEFAULT_OPTS): FirewallRuleRow[] {
  const res = parseIptablesSave(text, opts);
  if (res === null) throw new Error('parseIptablesSave returned null');
  return res.rows;
}

function byDesc(rows: FirewallRuleRow[], description: string): FirewallRuleRow {
  const hit = rows.find((r) => r.description === description);
  if (!hit) throw new Error(`no row with description "${description}"`);
  return hit;
}

// --- nftables -------------------------------------------------------------------

describe('parseNftRuleset — fixture', () => {
  const rows = parseNft();

  it('emits exactly the hooked-chain rules (filter 13, dnat 3, snat 2)', () => {
    expect(rows).toHaveLength(18);
    const byType = { filter: 0, dnat: 0, snat: 0 } as Record<string, number>;
    for (const r of rows) byType[r.ruleType] = (byType[r.ruleType] ?? 0) + 1;
    expect(byType).toEqual({ filter: 13, dnat: 3, snat: 2 });
  });

  it('skips custom and ufw-named chains entirely', () => {
    expect(rows.some((r) => r.scope === 'unm_custom')).toBe(false);
    expect(rows.some((r) => r.scope === 'ufw-before-input')).toBe(false);
    expect(rows.some((r) => r.extra['table'] === 'unmnat' && r.ruleType === 'filter')).toBe(false);
  });

  it('parses the ssh rule fully (match, counter, comment, position, id)', () => {
    const ssh = byDesc(rows, 'ssh');
    expect(ssh.ruleType).toBe('filter');
    expect(ssh.protocol).toBe('tcp');
    expect(ssh.destPort).toBe('22');
    expect(ssh.action).toBe('allow');
    expect(ssh.scope).toBe('input');
    expect(ssh.position).toBe(3);
    expect(ssh.ipVersion).toBe('both'); // inet table
    expect(ssh.packets).toBe(0);
    expect(ssh.bytes).toBe(0);
    expect(ssh.extra['backend']).toBe('nftables');
    expect(ssh.extra['family']).toBe('inet');
    expect(ssh.extra['table']).toBe('unmfix');
    expect(ssh.extra['comment']).toBe('UNM-FW:ssh');
    expect(ssh.vendorRuleId).toMatch(/^nft:inet:unmfix:input:3:[0-9a-f]{12}$/);
  });

  it('parses CIDR source + port range (lan-https)', () => {
    const r = byDesc(rows, 'lan-https');
    expect(r.sourceIp).toBe('192.168.1.0/24');
    expect(r.destPort).toBe('443-445');
    expect(r.protocol).toBe('tcp');
  });

  it('maps drop → deny and reject → other', () => {
    expect(byDesc(rows, 'blocked-host').action).toBe('deny');
    expect(byDesc(rows, 'blocked-host').sourceIp).toBe('10.0.0.5');
    const rej = byDesc(rows, 'mysql-reject');
    expect(rej.action).toBe('other');
    expect(rej.destPort).toBe('3306');
  });

  it('handles protocol-less, comment-less and match-ignored rules', () => {
    const udp = rows.find((r) => r.protocol === 'udp' && r.destPort === '51820' && r.scope === 'input');
    expect(udp).toBeDefined();
    expect(udp?.description).toBe('');
    expect(udp?.action).toBe('allow');

    const icmp = rows.find((r) => r.protocol === 'icmp');
    expect(icmp).toBeDefined();
    expect(icmp?.action).toBe('allow');

    // ct state + accept: match ignored, verdict kept
    const est = byDesc(rows, 'established');
    expect(est.action).toBe('allow');

    // log twin + drop: log/limit ignored, verdict kept
    const logDrop = rows.find((r) => r.scope === 'input' && r.action === 'deny' && r.description === '');
    expect(logDrop).toBeDefined();
  });

  it('keeps spaced comments intact (quote-aware)', () => {
    const r = byDesc(rows, 'spaced comment here');
    expect(r.extra['comment']).toBe(`${UNM_COMMENT_PREFIX}spaced comment here`);
    expect(r.scope).toBe('forward');
  });

  it('maps table families to ipVersion', () => {
    const v4 = byDesc(rows, 'v4-dns');
    expect(v4.ipVersion).toBe('v4');
    expect(v4.extra['family']).toBe('ip');
    expect(v4.protocol).toBe('udp');
    expect(v4.sourceIp).toBe('172.16.0.0/16');
    expect(v4.destPort).toBe('53');
  });

  it('parses NAT rules per-statement (OPNsense extra shape)', () => {
    const dnat = byDesc(rows, 'web-forward');
    expect(dnat.ruleType).toBe('dnat');
    expect(dnat.action).toBe('other');
    expect(dnat.protocol).toBe('tcp');
    expect(dnat.destPort).toBe('8080'); // original destination port
    expect(dnat.scope).toBe('prerouting');
    expect(dnat.extra['forwardTo']).toBe('192.168.1.10');
    expect(dnat.extra['forwardPort']).toBe(80);

    const masq = byDesc(rows, 'lan-masq');
    expect(masq.ruleType).toBe('snat');
    expect(masq.extra['snatAddress']).toBe('masquerade');
    expect(masq.sourceIp).toBe('192.168.1.0/24');
    expect(masq.scope).toBe('postrouting');

    const snat = rows.find((r) => r.extra['snatAddress'] === '203.0.113.5');
    expect(snat).toBeDefined();
    expect(snat?.ruleType).toBe('snat');
    expect(snat?.sourceIp).toBe('10.10.0.0/24');

    // nat output chain with meta l4proto + daddr
    const outDnat = rows.find((r) => r.ruleType === 'dnat' && r.scope === 'output' && r.extra['table'] === 'unmnat');
    expect(outDnat).toBeDefined();
    expect(outDnat?.protocol).toBe('tcp');
    expect(outDnat?.destIp).toBe('192.168.5.0/24');
    expect(outDnat?.extra['forwardTo']).toBe('192.168.1.30');
    expect(outDnat?.extra['forwardPort']).toBe(443);
  });

  it('rawPosition counts skipped rules (write path rebuilds by raw chain order)', () => {
    const ssh0 = byDesc(rows, 'ssh');
    expect(typeof ssh0.extra['rawPosition']).toBe('number');

    const doc = JSON.parse(NFT_JSON) as { nftables: Record<string, unknown>[] };
    const idx = doc.nftables.findIndex((it) => {
      const r = it['rule'] as Record<string, unknown> | undefined;
      return r !== undefined && r['comment'] === 'UNM-FW:ssh';
    });
    expect(idx).toBeGreaterThan(-1);
    // A verdict-less rule (counter only) right before ssh: skipped as a row,
    // but it consumes a raw chain index — that is the whole point.
    doc.nftables.splice(idx, 0, {
      rule: {
        family: 'inet', table: 'unmfix', chain: 'input',
        expr: [{ counter: { packets: 0, bytes: 0 } }],
      },
    });
    const ssh1 = byDesc(parseNft(JSON.stringify(doc)), 'ssh');
    expect(ssh1.position).toBe(ssh0.position); // emitted-row order unchanged
    expect(ssh1.extra['rawPosition']).toBe((ssh0.extra['rawPosition'] as number) + 1);
  });

  it('produces stable fingerprints across identical parses', () => {
    const a = parseNft().map((r) => r.vendorRuleId);
    const b = parseNft().map((r) => r.vendorRuleId);
    expect(a).toEqual(b);
  });

  it('collapses identical rules (idempotency) and changes fp on content drift', () => {
    const doc = JSON.parse(NFT_JSON) as { nftables: Record<string, unknown>[] };
    // duplicate the ssh rule verbatim → one row
    const sshRule = doc.nftables.find((it) => {
      const r = it['rule'] as Record<string, unknown> | undefined;
      return r !== undefined && r['comment'] === 'UNM-FW:ssh';
    }) as { rule: Record<string, unknown> };
    doc.nftables.push(JSON.parse(JSON.stringify(sshRule)));
    expect(parseNft(JSON.stringify(doc))).toHaveLength(18);

    // edit the match (dport 22 → 2222) → different fingerprint
    const edited = JSON.parse(JSON.stringify(sshRule)) as { rule: { expr: Record<string, unknown>[] } };
    for (const e of edited.rule.expr) {
      const m = e['match'] as Record<string, unknown> | undefined;
      if (m && JSON.stringify(m['left']).includes('dport')) m['right'] = 2222;
    }
    doc.nftables.push(edited);
    const rows2 = parseNft(JSON.stringify(doc));
    expect(rows2).toHaveLength(19);
    const fps = rows2.filter((r) => r.description === 'ssh').map((r) => r.vendorRuleId.split(':').pop());
    expect(new Set(fps).size).toBe(2);
  });

  it('counts are excluded from fingerprints (counter-only change keeps fp)', () => {
    const doc = JSON.parse(NFT_JSON) as { nftables: Record<string, unknown>[] };
    for (const it of doc.nftables) {
      const r = it['rule'] as Record<string, unknown> | undefined;
      if (r === undefined) continue;
      for (const e of r['expr'] as Record<string, unknown>[]) {
        if ('counter' in e) e['counter'] = { packets: 999, bytes: 424242 };
      }
    }
    const rows2 = parseNft(JSON.stringify(doc));
    const orig = parseNft();
    for (const r2 of rows2) {
      const o = orig.find((x) => x.description === r2.description && x.scope === r2.scope && x.position === r2.position);
      if (o !== undefined && o.extra['comment'] !== '') {
        // same identity except counters changed — fp must match for commented rules
        expect(r2.vendorRuleId.split(':').pop()).toBe(o.vendorRuleId.split(':').pop());
      }
    }
  });

  it('respects maxRows with an accurate truncated flag', () => {
    const capped = parseNftRuleset(NFT_JSON, { maxRows: 5 });
    expect(capped).not.toBeNull();
    expect(capped?.rows).toHaveLength(5);
    expect(capped?.truncated).toBe(true);
    const full = parseNftRuleset(NFT_JSON, { maxRows: 100 });
    expect(full?.truncated).toBe(false);
  });

  it('returns null for oversized or malformed input', () => {
    expect(parseNftRuleset('x'.repeat(MAX_RULESET_TEXT_BYTES + 1), DEFAULT_OPTS)).toBeNull();
    expect(parseNftRuleset('{not json', DEFAULT_OPTS)).toBeNull();
    expect(parseNftRuleset('{"foo": 1}', DEFAULT_OPTS)).toBeNull();
  });

  it('treats an empty ruleset as authoritative-empty (rows [], not null)', () => {
    const empty = '{"nftables": [{"metainfo": {"version": "1.1.7", "auditPort": 0}}]}';
    const res = parseNftRuleset(empty, DEFAULT_OPTS);
    expect(res).toEqual({ rows: [], truncated: false });
  });
});

// --- iptables --------------------------------------------------------------------

describe('parseIptablesSave — fixture', () => {
  const rows = parseIpt();

  it('emits exactly the built-in-chain rules (filter 10, dnat 1, snat 2)', () => {
    expect(rows).toHaveLength(13);
    const byType = { filter: 0, dnat: 0, snat: 0 } as Record<string, number>;
    for (const r of rows) byType[r.ruleType] = (byType[r.ruleType] ?? 0) + 1;
    expect(byType).toEqual({ filter: 10, dnat: 1, snat: 2 });
    expect(rows.every((r) => r.vendorRuleId.startsWith('ipt:'))).toBe(true);
  });

  it('skips custom chains', () => {
    expect(rows.some((r) => r.scope === 'UNMFIX_CUSTOM')).toBe(false);
    expect(rows.some((r) => r.scope === 'UNMNAT_CUSTOM')).toBe(false);
  });

  it('parses the ssh rule (position, comment, iptables extra)', () => {
    const ssh = byDesc(rows, 'ssh');
    expect(ssh.ruleType).toBe('filter');
    expect(ssh.protocol).toBe('tcp');
    expect(ssh.destPort).toBe('22');
    expect(ssh.action).toBe('allow');
    expect(ssh.scope).toBe('INPUT');
    expect(ssh.position).toBe(2); // lo ACCEPT is position 1
    expect(ssh.ipVersion).toBe('v4');
    expect(ssh.packets).toBeNull();
    expect(ssh.extra['backend']).toBe('iptables');
    expect(ssh.extra['table']).toBe('filter');
    expect(ssh.extra['comment']).toBe('UNM-FW:ssh');
    expect(ssh.vendorRuleId).toMatch(/^ipt:filter:INPUT:2:[0-9a-f]{12}$/);
  });

  it('normalises multiport lists, ranges and /32 host suffixes', () => {
    const mp = rows.find((r) => r.destPort === '80,443');
    expect(mp).toBeDefined();
    expect(mp?.sourceIp).toBe('192.168.1.0/24');
    expect(mp?.protocol).toBe('tcp');

    const range = rows.find((r) => r.destPort === '8000-9000');
    expect(range).toBeDefined();
    expect(range?.sourceIp).toBe('172.16.0.0/16');

    // bare host normalised to /32 by iptables-save → stripped for display
    const blocked = byDesc(rows, 'blocked-host');
    expect(blocked.sourceIp).toBe('10.0.0.5');
    expect(blocked.action).toBe('deny');
  });

  it('maps REJECT → other and keeps protocol-less rules', () => {
    const rej = byDesc(rows, 'mysql-reject');
    expect(rej.action).toBe('other');
    expect(rej.protocol).toBe('tcp');
    expect(rej.destPort).toBe('3306');
    expect(rej.sourceIp).toBe('10.0.0.0/24');

    const lo = rows.find((r) => r.scope === 'INPUT' && r.position === 1);
    expect(lo).toBeDefined();
    expect(lo?.action).toBe('allow');
    expect(lo?.description).toBe('');
    expect(lo?.protocol).toBe('');
  });

  it('keeps spaced comments intact (quote-aware tokenizer)', () => {
    const r = byDesc(rows, 'spaced comment here');
    expect(r.extra['comment']).toBe(`${UNM_COMMENT_PREFIX}spaced comment here`);
    expect(r.scope).toBe('INPUT');
    expect(r.position).toBe(8);
  });

  it('parses FORWARD/OUTPUT policy-like accepts', () => {
    const fwOut = rows.filter((r) => r.description === '' && (r.scope === 'FORWARD' || r.scope === 'OUTPUT'));
    expect(fwOut).toHaveLength(2);
    expect(fwOut.every((r) => r.action === 'allow')).toBe(true);
  });

  it('parses NAT rules (OPNsense extra shape)', () => {
    const dnat = byDesc(rows, 'web-forward');
    expect(dnat.ruleType).toBe('dnat');
    expect(dnat.action).toBe('other');
    expect(dnat.scope).toBe('PREROUTING');
    expect(dnat.protocol).toBe('tcp');
    expect(dnat.destPort).toBe('8080');
    expect(dnat.extra['table']).toBe('nat');
    expect(dnat.extra['forwardTo']).toBe('192.168.1.10');
    expect(dnat.extra['forwardPort']).toBe(80);

    const masq = byDesc(rows, 'lan-masq');
    expect(masq.ruleType).toBe('snat');
    expect(masq.extra['snatAddress']).toBe('masquerade');
    expect(masq.sourceIp).toBe('192.168.1.0/24');

    const snat = rows.find((r) => r.extra['snatAddress'] === '203.0.113.5');
    expect(snat).toBeDefined();
    expect(snat?.ruleType).toBe('snat');
    expect(snat?.scope).toBe('POSTROUTING');
  });

  it('rawPosition counts skipped rules (iptables -R/-D address raw chain order)', () => {
    const ssh0 = byDesc(rows, 'ssh');
    expect(typeof ssh0.extra['rawPosition']).toBe('number');

    const lines = IPT_TEXT.split('\n');
    const tIdx = lines.indexOf('*filter');
    expect(tIdx).toBeGreaterThan(-1);
    // A custom-chain jump right before the first rule: not a row model match,
    // but it consumes a raw chain index.
    lines.splice(tIdx + 1, 0, '-A INPUT -j UNMFIX_CUSTOM');
    const ssh1 = byDesc(parseIpt(lines.join('\n')), 'ssh');
    expect(ssh1.position).toBe(ssh0.position);
    expect(ssh1.extra['rawPosition']).toBe((ssh0.extra['rawPosition'] as number) + 1);
  });

  it('respects maxRows and rejects oversized input', () => {
    const capped = parseIptablesSave(IPT_TEXT, { maxRows: 4 });
    expect(capped?.rows).toHaveLength(4);
    expect(capped?.truncated).toBe(true);
    expect(parseIptablesSave('x'.repeat(MAX_RULESET_TEXT_BYTES + 1), DEFAULT_OPTS)).toBeNull();
  });

  it('treats garbage / empty output as authoritative-empty (rows [], not null)', () => {
    expect(parseIptablesSave('', DEFAULT_OPTS)).toEqual({ rows: [], truncated: false });
    expect(parseIptablesSave('# comment only\n*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n', DEFAULT_OPTS)).toEqual({ rows: [], truncated: false });
  });
});

// --- tokenizer + vendorRuleId ------------------------------------------------------

describe('tokenizeIptablesLine', () => {
  it('splits plain tokens', () => {
    expect(tokenizeIptablesLine('-A INPUT -p tcp --dport 22 -j ACCEPT')).toEqual([
      '-A', 'INPUT', '-p', 'tcp', '--dport', '22', '-j', 'ACCEPT',
    ]);
  });

  it('keeps quoted comments with spaces as ONE token', () => {
    expect(tokenizeIptablesLine('-A INPUT -m comment --comment "UNM-FW:spaced comment here" -j ACCEPT')).toEqual([
      '-A', 'INPUT', '-m', 'comment', '--comment', 'UNM-FW:spaced comment here', '-j', 'ACCEPT',
    ]);
  });

  it('handles escaped quotes inside comments', () => {
    expect(tokenizeIptablesLine('-A INPUT -m comment --comment "say \\"hi\\" ok" -j ACCEPT')).toEqual([
      '-A', 'INPUT', '-m', 'comment', '--comment', 'say "hi" ok', '-j', 'ACCEPT',
    ]);
  });
});

describe('parseVendorRuleId', () => {
  it('round-trips nft ids', () => {
    const rows = parseNft();
    const parsed = parseVendorRuleId(rows[0]?.vendorRuleId ?? '');
    expect(parsed).not.toBeNull();
    expect(parsed?.backend).toBe('nftables');
    if (parsed?.backend === 'nftables') {
      expect(parsed.family).toBeTruthy();
      expect(parsed.table).toBeTruthy();
      expect(parsed.chain).toBeTruthy();
      expect(parsed.position).toBeGreaterThan(0);
      expect(parsed.fp).toMatch(/^[0-9a-f]{12}$/);
    }
  });

  it('round-trips ipt ids', () => {
    const rows = parseIpt();
    const parsed = parseVendorRuleId(rows[0]?.vendorRuleId ?? '');
    expect(parsed?.backend).toBe('iptables');
    if (parsed?.backend === 'iptables') {
      expect(parsed.table).toBeTruthy();
      expect(parsed.position).toBeGreaterThan(0);
    }
  });

  it('rejects foreign ids', () => {
    expect(parseVendorRuleId('')).toBeNull();
    expect(parseVendorRuleId('garbage')).toBeNull();
    expect(parseVendorRuleId('nft:inet:t:c:abc:0123456789abc')).toBeNull(); // non-hex fp
    expect(parseVendorRuleId('fw:@rule[3]')).toBeNull(); // openwrt style
  });
});