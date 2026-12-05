/**
 * Firewall backend detection for generic-ssh devices (plan D2).
 *
 * ONE cheap probe exec per host (TTL-cached, default 10 min) answers:
 *   - is `nft` present, and does it have a ruleset?
 *   - is `iptables-save` present, and how many rules does it emit?
 *   - are ufw / firewalld present? (reads keep working; WRITES are refused —
 *     those frontends regenerate the ruleset and would clobber direct edits)
 *
 * Selection order (D2):
 *   1. explicit override (`firewallRulesBackend` setting: auto|nftables|iptables)
 *   2. iptables-save content when it actually has rules — on iptables-nft shim
 *      hosts `nft list ruleset` also shows the translated iptables rules, but
 *      iptables-save is the consistent source for BOTH read and write paths
 *   3. nftables when the nft binary answers (even an empty ruleset is a valid
 *      authoritative answer)
 *   4. iptables-save as last resort (authoritative-empty)
 *   5. nothing → backend null (collect emits [], write actions refuse)
 *
 * The probe never fails on "no firewall" — only transport errors throw, and
 * those are NOT cached (the next poll retries).
 */

import type { CommandRunner } from '../client/privilege';
import type { FirewallDetection, FirewallRuleBackend } from './types';

const DETECT_TTL_MS = 600_000; // 10 min — backend presence is stable
const PROBE_TIMEOUT_MS = 15_000;
const BEGIN = 'UNM_FW_PROBE_BEGIN';
const END = 'UNM_FW_PROBE_END';

const PROBE_SCRIPT = [
  `echo ${BEGIN}`,
  'command -v nft >/dev/null 2>&1 && echo NFT_BIN=1 || echo NFT_BIN=0',
  'if command -v nft >/dev/null 2>&1; then echo NFT_BYTES=$(nft -j list ruleset 2>/dev/null | wc -c); else echo NFT_BYTES=0; fi',
  'command -v iptables-save >/dev/null 2>&1 && echo IPT_SAVE_BIN=1 || echo IPT_SAVE_BIN=0',
  'if command -v iptables-save >/dev/null 2>&1; then echo IPT_RULES=$(iptables-save 2>/dev/null | grep -c "^-A"); else echo IPT_RULES=0; fi',
  'command -v ufw >/dev/null 2>&1 && echo UFW_BIN=1 || echo UFW_BIN=0',
  'command -v firewall-cmd >/dev/null 2>&1 && echo FWM_BIN=1 || echo FWM_BIN=0',
  `echo ${END}`,
].join('\n');

/** host|override → detection (process-wide; cleared by resetFirewallDetectionCache). */
const cache = new Map<string, FirewallDetection>();

/** Test hook — drop every cached detection. */
export function resetFirewallDetectionCache(): void {
  cache.clear();
}

function makeDetection(backend: FirewallRuleBackend | null, reason: string, ufw: boolean, firewalld: boolean): FirewallDetection {
  return { backend, reason, ufw, firewalld, probedAt: Date.now() };
}

function selectBackend(kv: Record<string, string>, override: string): FirewallDetection {
  const nftBin = kv['NFT_BIN'] === '1';
  const nftBytes = Number(kv['NFT_BYTES'] ?? 0);
  const iptBin = kv['IPT_SAVE_BIN'] === '1';
  const iptRules = Number(kv['IPT_RULES'] ?? 0);
  const ufw = kv['UFW_BIN'] === '1';
  const fwm = kv['FWM_BIN'] === '1';
  const managed = [ufw ? 'ufw' : null, fwm ? 'firewalld' : null].filter((s): s is string => s !== null).join('+');
  const managedNote = managed !== '' ? `; note: ${managed} present — writes will be refused` : '';

  if (override === 'nftables') {
    return nftBin
      ? makeDetection('nftables', `override: nftables${managedNote}`, ufw, fwm)
      : makeDetection(null, 'override "nftables" but the nft binary was not found', ufw, fwm);
  }
  if (override === 'iptables') {
    return iptBin
      ? makeDetection('iptables', `override: iptables${managedNote}`, ufw, fwm)
      : makeDetection(null, 'override "iptables" but iptables-save was not found', ufw, fwm);
  }
  if (override !== '' && override !== 'auto') {
    return makeDetection(null, `unknown firewallRulesBackend override "${override}" (expected auto|nftables|iptables)`, ufw, fwm);
  }

  if (iptBin && iptRules > 0) {
    return makeDetection('iptables', `iptables-save content preferred (${iptRules} rule(s))${managedNote}`, ufw, fwm);
  }
  if (nftBin && Number.isFinite(nftBytes) && nftBytes > 2) {
    return makeDetection('nftables', `nftables ruleset (${nftBytes} bytes)${managedNote}`, ufw, fwm);
  }
  if (nftBin) {
    return makeDetection('nftables', `nftables present, empty ruleset${managedNote}`, ufw, fwm);
  }
  if (iptBin) {
    return makeDetection('iptables', `iptables-save present, no rules${managedNote}`, ufw, fwm);
  }
  return makeDetection(
    null,
    managed !== '' ? `${managed} present but unsupported in this version (reads only via its underlying backend)` : 'no nft/iptables firewall backend found',
    ufw,
    fwm,
  );
}

/**
 * Detect (and cache) the firewall backend for one host.
 * Throws only on transport-level failures (probe never ran / no markers).
 */
export async function detectFirewallBackend(
  host: string,
  backend: CommandRunner,
  opts: { override?: string; ttlMs?: number } = {},
): Promise<FirewallDetection> {
  const override = (opts.override ?? 'auto').trim().toLowerCase();
  const ttl = opts.ttlMs ?? DETECT_TTL_MS;
  const key = `${host}|${override}`;
  const hit = cache.get(key);
  if (hit && Date.now() - hit.probedAt < ttl) return hit;

  const r = await backend.exec(PROBE_SCRIPT, PROBE_TIMEOUT_MS);
  const stdout = r.stdout ?? '';
  const beginIdx = stdout.indexOf(BEGIN);
  const endIdx = stdout.indexOf(END);
  if (beginIdx === -1 || endIdx === -1 || endIdx < beginIdx) {
    // Probe did not run to completion — do NOT cache; the next poll retries.
    throw new Error(`Firewall backend probe produced no markers for ${host}`);
  }
  const kv: Record<string, string> = {};
  for (const line of stdout.slice(beginIdx + BEGIN.length, endIdx).split('\n')) {
    const m = line.trim().match(/^([A-Z_]+)=(.*)$/);
    if (m) kv[m[1] as string] = m[2] as string;
  }
  const det = selectBackend(kv, override);
  cache.set(key, det);
  return det;
}