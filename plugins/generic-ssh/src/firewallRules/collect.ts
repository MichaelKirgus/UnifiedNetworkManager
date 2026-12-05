/**
 * Firewall-rules collection orchestration (plan D3/D5):
 *
 *   enabled=false        → [] (authoritative empty — stale rows vanish at ingest)
 *   enabled + no backend → [] (nothing to show; write actions refuse)
 *   enabled + backend    → ONE batched read (runSections), parsed to rows
 *   read/parse failure   → THROW — the caller omits the metric key (absent =
 *                          no wipe), so a transient SSH hiccup never blanks the page
 *
 * The detection result is TTL-cached (detect.ts), so steady-state cost is a
 * single small exec per poll per enabled device.
 */

import type { CommandRunner } from '../client/privilege';
import { detectFirewallBackend } from './detect';
import { parseIptablesSave, parseNftRuleset } from './parse';
import type { FirewallRuleRow } from './types';

export interface FirewallRulesOpts {
  /** `firewallRulesEnabled` — default OFF (most appliances have a safer plugin). */
  enabled: boolean;
  /** `firewallRulesBackend` — auto|nftables|iptables. */
  backendOverride?: string;
  /** `firewallRulesMaxRows` — hard cap on emitted rows (default 500). */
  maxRows?: number;
}

export async function collectFirewallRules(
  host: string,
  backend: CommandRunner,
  opts: FirewallRulesOpts,
): Promise<FirewallRuleRow[]> {
  if (!opts.enabled) return [];

  const det = await detectFirewallBackend(host, backend, { override: opts.backendOverride });
  if (det.backend === null) return [];

  const maxRows = opts.maxRows && opts.maxRows > 0 ? opts.maxRows : 500;
  const sections = det.backend === 'iptables'
    ? [{ name: 'fw', cmd: 'iptables-save 2>/dev/null' }]
    : [{ name: 'fw', cmd: 'nft -j list ruleset 2>/dev/null' }];

  const out = await backend.runSections(sections, 20_000);
  const text = out.get('fw') ?? '';
  const parsed = det.backend === 'iptables'
    ? parseIptablesSave(text, { maxRows })
    : parseNftRuleset(text, { maxRows });

  if (parsed === null) {
    throw new Error(`Firewall ruleset (${det.backend}) unreadable or oversized for ${host}`);
  }
  return parsed.rows;
}