import { AxiosInstance } from 'axios';
import { OpnsenseApiResult } from './client/http';
import { searchGatewayGroups } from './client/routes';

/**
 * Gateway groups (routing/groupsettings) — membership, failover tiers, trigger
 * and per-member live health. The appliance's searchAction joins the config
 * with `interface gateways status` itself, so one call yields everything;
 * members whose gateway is missing from the status payload come back as
 * `{name, label:'danger', status_translated:'Disabled or inactive'}`.
 *
 * Endpoint slug derived from GroupSettingsController.php + searchAction (same
 * convention as settings/filter/alias); live-wire pinning deferred to deploy —
 * the parser is defensive by construction and never throws on odd shapes.
 */

/** One member (gateway) of a group tier, normalized from the appliance join. */
export interface GatewayGroupMember {
  name: string;
  /** 0-based tier index; tiers[0] is the highest-priority tier. */
  tier: number;
  /** Machine status code ('', 'online', … — varies by version). */
  status: string;
  loss: number | null;
  delay: number | null;
  /** Human-facing verdict ('Online', 'Offline', 'Disabled or inactive', …). */
  statusTranslated: string;
  /** The appliance's own rollup label ('success' | 'warning' | 'danger' | 'default'). */
  label: string;
}

/** One configured gateway group. */
export interface GatewayGroupRow {
  name: string;
  /** down | downloss | downlatency | downlosslatency ('' = unknown). */
  trigger: string;
  /** '' (default) | roundrobin | roundrobinsticky. */
  poolopts: string;
  descr: string;
  /** tiers[tierIdx] = members of that tier (empty array = tier without members). */
  tiers: GatewayGroupMember[][];
}

function isObj(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

/** Trimmed string field; '' for anything else. */
function str(r: Record<string, unknown>, key: string): string {
  return typeof r[key] === 'string' ? (r[key] as string).trim() : '';
}

/**
 * Display-string number ('9.2 ms' → 9.2, '0.0' → 0) or null — the same
 * normalization the route enrichment applies to gateway delay/loss.
 */
function numOrNull(r: Record<string, unknown>, key: string): number | null {
  const raw = r[key];
  if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
  if (typeof raw === 'string') {
    const m = raw.match(/(-?\d+(?:\.\d+)?)/);
    if (m) return Number(m[1]);
  }
  return null;
}

function parseMember(m: Record<string, unknown>, tier: number): GatewayGroupMember | null {
  const name = str(m, 'name');
  if (!name) return null;
  return {
    name,
    tier,
    status: str(m, 'status'),
    loss: numOrNull(m, 'loss'),
    delay: numOrNull(m, 'delay'),
    statusTranslated: str(m, 'status_translated'),
    label: str(m, 'label'),
  };
}

/**
 * Tier structure: prefer the controller-joined `gateways` (array of arrays);
 * fall back to the legacy inline `item`/`item2`..`item5` fields (one member per
 * non-empty slot, dense tier positions) for firmware that predates the join.
 */
function parseTiers(r: Record<string, unknown>): GatewayGroupMember[][] {
  const gw = r['gateways'];
  if (Array.isArray(gw)) {
    return gw.map((tier, tierIdx) => {
      if (!Array.isArray(tier)) return [];
      const members: GatewayGroupMember[] = [];
      for (const m of tier) {
        if (!isObj(m)) continue;
        const member = parseMember(m, tierIdx);
        if (member) members.push(member);
      }
      return members;
    });
  }
  const itemKeys = ['item', 'item2', 'item3', 'item4', 'item5'];
  const tiers: GatewayGroupMember[][] = [];
  for (const key of itemKeys) {
    const name = str(r, key);
    if (!name) continue;
    tiers.push([{
      name, tier: tiers.length, status: '', loss: null, delay: null,
      statusTranslated: '', label: '',
    }]);
  }
  return tiers;
}

/**
 * Parse a `/api/routing/groupsettings/search` payload (or a bare rows array).
 * Never throws — malformed input yields [].
 */
export function parseGatewayGroupsResponse(data: unknown): GatewayGroupRow[] {
  if (!isObj(data) && !Array.isArray(data)) return [];
  const rows: unknown[] = Array.isArray(data)
    ? data
    : Array.isArray((data as Record<string, unknown>)['rows'])
      ? ((data as Record<string, unknown>)['rows'] as unknown[])
      : [];
  const out: GatewayGroupRow[] = [];
  for (const r of rows) {
    if (!isObj(r)) continue;
    const name = str(r, 'name');
    if (!name) continue;
    out.push({
      name,
      trigger: str(r, 'trigger'),
      poolopts: str(r, 'poolopts'),
      descr: str(r, 'descr'),
      tiers: parseTiers(r),
    });
  }
  return out;
}

/**
 * Collect gateway groups for one appliance. Transport/HTTP failures propagate
 * (the caller wraps in try/catch and omits the metric key, so a transient
 * outage never wipes stored rows); a successful response with no rows is an
 * authoritative empty result.
 */
export async function collectGatewayGroups(client: AxiosInstance): Promise<GatewayGroupRow[]> {
  const res: OpnsenseApiResult = await searchGatewayGroups(client);
  if (!res.ok || !res.data) {
    throw new Error(`groupsettings/search returned HTTP ${res.status ?? '?'}`);
  }
  return parseGatewayGroupsResponse(res.data);
}