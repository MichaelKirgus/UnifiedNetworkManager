/**
 * Firewall-rule read model for the generic-ssh plugin — shared types.
 *
 * The row shape mirrors the unified cross-device contract (same fields the
 * openwrt/opnsense plugins emit and the API's firewall-rules ingest expects —
 * see api/src/workers/telemetry.ts). Rule identity is vendorRuleId:
 *
 *   nft:  nft:<family>:<table>:<chain>:<position>:<fingerprint12>
 *   ipt:  ipt:<table>:<chain>:<position>:<fingerprint12>
 *
 * The fingerprint is a content hash (matches + verdict + NAT target + comment,
 * WITHOUT counter values or handle) so an unchanged rule keeps a stable id
 * across polls, while an edited rule gets a new id — the write path uses the
 * embedded fingerprint for drift detection (refuse to write a rule whose
 * content changed since it was read).
 */

/** Firewall backends this plugin can read AND write (ufw/firewalld: read-only guard). */
export type FirewallRuleBackend = 'nftables' | 'iptables';

/** One firewall rule row — the unified cross-device shape. */
export interface FirewallRuleRow {
  ruleType: 'filter' | 'dnat' | 'snat';
  vendorRuleId: string;
  position: number;
  /** Lowercase protocol name ('tcp', 'udp', 'icmp', …) or '' for any. */
  protocol: string;
  sourceIp: string;
  destIp: string;
  sourcePort: string | null;
  destPort: string | null;
  action: 'allow' | 'deny' | 'other';
  enabled: boolean;
  description: string;
  /** Chain the rule lives in (INPUT, forward, PREROUTING, …). */
  scope: string;
  ipVersion: 'v4' | 'v6' | 'both';
  packets?: number | null;
  bytes?: number | null;
  states?: number | null;
  extra: Record<string, unknown>;
}

/** Result of parsing one ruleset dump. null = unreadable/oversized (caller omits the key). */
export interface ParsedRuleset {
  rows: FirewallRuleRow[];
  /** true when the device had more rules than the maxRows cap allowed. */
  truncated: boolean;
}

/** Backend detection result for one host (cached, see detect.ts). */
export interface FirewallDetection {
  /** Chosen backend, or null when nothing supported was found. */
  backend: FirewallRuleBackend | null;
  /** Human-readable rationale (logs + action error messages). */
  reason: string;
  /** ufw/firewalld present — reads work, writes must be REFUSED (they regenerate the ruleset). */
  ufw: boolean;
  firewalld: boolean;
  probedAt: number;
}

/** Parsed vendorRuleId (write path drift check + routing). */
export type ParsedVendorRuleId =
  | { backend: 'nftables'; family: string; table: string; chain: string; position: number; fp: string }
  | { backend: 'iptables'; table: string; chain: string; position: number; fp: string };