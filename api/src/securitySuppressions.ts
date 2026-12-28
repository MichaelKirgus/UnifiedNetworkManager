/**
 * Security-finding suppression rules — known-good declarations that quiet
 * findings from intentional infrastructure (Tor relays, snowflake proxies,
 * zabbix agents) without blinding the pipeline: suppressed findings are still
 * stored, counted and auditable, they just stop shouting.
 *
 * This module is the SINGLE SOURCE OF TRUTH for rule semantics:
 *  - validateSuppressionInput — route-layer validation (pure),
 *  - findSuppression — the matcher, used by BOTH the upsertFinding gate
 *    (incremental stamping) and reconcileSuppressions (bulk reconciliation
 *    after mutations). No SQL-side inet matching anywhere — one matcher,
 *    no divergence.
 *
 * Import direction rule: workers/flowSecurity.ts imports THIS module; this
 * module must never runtime-import from workers/flowSecurity.ts (cycle).
 * SUPPRESSION_KINDS mirrors FLOW_SECURITY_KINDS (workers/flowSecurity.ts) —
 * the parity guard test pins them element-for-element (house precedent:
 * the mirror comment in automations/types.ts).
 */

import { v4 as uuidv4 } from 'uuid';

import { pool } from './db';
import { ipInCidr, isValidCidr, isValidIp } from './utils/ipCidr';

/** Mirror of FLOW_SECURITY_KINDS (workers/flowSecurity.ts) — keep in sync; parity guard test pins it. */
export const SUPPRESSION_KINDS = ['new-destination', 'port-scan', 'egress-baseline', 'beacon', 'ioc-hit', 'dns-ioc-hit', 'dga', 'dns-tunnel', 'log-rule'] as const;

const SUPPRESSION_KIND_SET: ReadonlySet<string> = new Set(SUPPRESSION_KINDS);

/** Kinds exempt from suppression unless a rule explicitly opts in — a typo'd CIDR must never hide a real threat-intel match. */
export const IOC_KINDS: ReadonlySet<string> = new Set(['ioc-hit', 'dns-ioc-hit']);

export interface SuppressionRule {
  id: string;
  name: string;
  enabled: boolean;
  deviceId: string | null;
  deviceTag: string | null;
  srcIp: string | null;
  srcCidr: string | null;
  dstIp: string | null;
  dstCidr: string | null;
  hostname: string | null;
  /** Empty = all kinds. Entries ∈ SUPPRESSION_KINDS. */
  kinds: string[];
  /** When false, IOC_KINDS never match this rule (typo safety). */
  includeIocHits: boolean;
  note: string;
  createdAt: string;
  updatedAt: string;
}

export interface SuppressionRuleInput {
  name: string;
  enabled?: boolean;
  deviceId?: string | null;
  deviceTag?: string | null;
  srcIp?: string | null;
  srcCidr?: string | null;
  dstIp?: string | null;
  dstCidr?: string | null;
  hostname?: string | null;
  kinds?: string[];
  includeIocHits?: boolean;
  note?: string;
}

/** Structural subset of FindingInput (workers/flowSecurity.ts) — imported as a type there would be a runtime cycle. */
export interface SuppressibleFinding {
  kind: string;
  srcIp: string | null;
  dstIp: string | null;
  deviceId: string | null;
  context: Record<string, unknown>;
}

export type SuppressionValidation =
  | { ok: true; rule: SuppressionRuleInput }
  | { ok: false; error: string };

const MAX_NAME = 200;
const MAX_NOTE = 2000;

function cleanText(v: unknown): string {
  return typeof v === 'string' ? v.trim() : '';
}

function nullableText(v: unknown): string | null {
  return cleanText(v) || null;
}

/**
 * Whole-object validation for rule create/update. Returns the normalized
 * input on success (trimmed dimensions, defaults filled) or an error naming
 * the offending value (house 400 shape). A kinds-only rule is REJECTED —
 * without an identity dimension it would silence the whole fleet.
 */
export function validateSuppressionInput(input: SuppressionRuleInput): SuppressionValidation {
  const name = cleanText(input?.name);
  if (!name) return { ok: false, error: 'name is required' };
  if (name.length > MAX_NAME) return { ok: false, error: `name must be at most ${MAX_NAME} characters` };

  const kinds = input?.kinds ?? [];
  if (!Array.isArray(kinds)) return { ok: false, error: 'kinds must be an array' };
  for (const k of kinds) {
    if (!SUPPRESSION_KIND_SET.has(k)) {
      return { ok: false, error: `unknown kind '${k}' — allowed: ${SUPPRESSION_KINDS.join(', ')}` };
    }
  }

  const deviceId = nullableText(input?.deviceId);
  const deviceTag = nullableText(input?.deviceTag);
  const srcIp = nullableText(input?.srcIp);
  const srcCidr = nullableText(input?.srcCidr);
  const dstIp = nullableText(input?.dstIp);
  const dstCidr = nullableText(input?.dstCidr);
  const hostname = nullableText(input?.hostname);

  if (srcIp !== null && !isValidIp(srcIp)) return { ok: false, error: `srcIp '${srcIp}' is not a valid IP address` };
  if (dstIp !== null && !isValidIp(dstIp)) return { ok: false, error: `dstIp '${dstIp}' is not a valid IP address` };
  if (srcCidr !== null && !isValidCidr(srcCidr)) return { ok: false, error: `srcCidr '${srcCidr}' is not a valid CIDR (e.g. 10.0.0.0/8 or 2001:db8::/32)` };
  if (dstCidr !== null && !isValidCidr(dstCidr)) return { ok: false, error: `dstCidr '${dstCidr}' is not a valid CIDR (e.g. 10.0.0.0/8 or 2001:db8::/32)` };

  if (![deviceId, deviceTag, srcIp, srcCidr, dstIp, dstCidr, hostname].some((v) => v !== null)) {
    return {
      ok: false,
      error: 'at least one identity dimension is required (deviceId, deviceTag, srcIp, srcCidr, dstIp, dstCidr or hostname) — a kinds-only rule would silence the whole fleet',
    };
  }

  const note = cleanText(input?.note);
  if (note.length > MAX_NOTE) return { ok: false, error: `note must be at most ${MAX_NOTE} characters` };

  return {
    ok: true,
    rule: {
      name,
      enabled: input?.enabled ?? true,
      deviceId,
      deviceTag,
      srcIp,
      srcCidr,
      dstIp,
      dstCidr,
      hostname,
      kinds: [...kinds],
      includeIocHits: input?.includeIocHits ?? false,
      note,
    },
  };
}

/**
 * Exact-IP dimensions match via CIDR containment with a family-suffixed
 * host bits — non-canonical user input (2001:0DB8::1) then matches PG-
 * normalized finding IPs without string equality, and an invalid stored
 * value simply never matches (fail-safe).
 */
function withHostSuffix(ip: string): string {
  return ip.includes(':') ? `${ip}/128` : `${ip}/32`;
}

/**
 * The matcher — single source of truth for rule semantics. First matching
 * rule in array order wins. Dimension semantics (all AND-combined):
 *  - kinds empty = all kinds; otherwise exact membership.
 *  - IOC kinds (ioc-hit, dns-ioc-hit) only match rules with includeIocHits.
 *  - deviceId exact; deviceTag against the resolved tag list (null list
 *    never matches); srcIp/dstIp/dstCidr/srcCidr via CIDR containment with
 *    the finding side required non-null (dst dimensions therefore never
 *    match port-scan rows); hostname against context.hostname ??
 *    context.srcHostname ?? context.client, trimmed + case-insensitive.
 */
export function findSuppression(
  f: SuppressibleFinding,
  rules: SuppressionRule[],
  deviceTags: string[] | null,
): SuppressionRule | null {
  for (const rule of rules) {
    if (!rule.enabled) continue;
    if (rule.kinds.length > 0 && !rule.kinds.includes(f.kind)) continue;
    if (IOC_KINDS.has(f.kind) && !rule.includeIocHits) continue;
    if (rule.deviceId !== null && f.deviceId !== rule.deviceId) continue;
    if (rule.deviceTag !== null && !(deviceTags !== null && deviceTags.includes(rule.deviceTag))) continue;
    if (rule.srcIp !== null && !(f.srcIp !== null && ipInCidr(f.srcIp, withHostSuffix(rule.srcIp)))) continue;
    if (rule.srcCidr !== null && !(f.srcIp !== null && ipInCidr(f.srcIp, rule.srcCidr))) continue;
    if (rule.dstIp !== null && !(f.dstIp !== null && ipInCidr(f.dstIp, withHostSuffix(rule.dstIp)))) continue;
    if (rule.dstCidr !== null && !(f.dstIp !== null && ipInCidr(f.dstIp, rule.dstCidr))) continue;
    if (rule.hostname !== null) {
      // hostname ?? srcHostname (log-rule / flow findings) ?? client (dnsSecurity dga / dns-tunnel rows).
      const ctxHost = f.context?.hostname ?? f.context?.srcHostname ?? f.context?.client ?? null;
      const norm = typeof ctxHost === 'string' ? ctxHost.trim().toLowerCase() : '';
      if (!norm || norm !== rule.hostname.trim().toLowerCase()) continue;
    }
    return rule;
  }
  return null;
}

// ── Task 4: db-backed cache, CRUD, reconciliation ─────────────────────────
// Rules are small and operator-curated. The worker gate reads them through
// the 60s-TTL cache (getActiveSuppressions); mutation routes force a reload
// (reloadSuppressions) and then reconcileSuppressions() so existing open
// findings are re-stamped immediately — that is what makes the "Suppress…"
// bridge hide its originating row at once, dormant rows included.

const RULE_COLUMNS =
  'id, name, enabled, device_id, device_tag, src_ip, src_cidr, dst_ip, dst_cidr, hostname, kinds, include_ioc_hits, note, created_at, updated_at';

const CACHE_TTL_MS = 60_000;
let cachedRules: SuppressionRule[] | null = null;
let cachedAt = 0;

/** snake_case DB row → camelCase SuppressionRule (kinds is a JSON TEXT column). */
export function mapSuppressionRow(r: Record<string, unknown>): SuppressionRule {
  let kinds: string[] = [];
  try {
    const parsed = JSON.parse(String(r.kinds ?? '[]'));
    if (Array.isArray(parsed)) kinds = parsed.map((k) => String(k));
  } catch {
    /* malformed kinds → treat as "all kinds" */
  }
  const nullable = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);
  return {
    id: String(r.id),
    name: String(r.name ?? ''),
    enabled: Boolean(r.enabled),
    deviceId: nullable(r.device_id),
    deviceTag: nullable(r.device_tag),
    srcIp: nullable(r.src_ip),
    srcCidr: nullable(r.src_cidr),
    dstIp: nullable(r.dst_ip),
    dstCidr: nullable(r.dst_cidr),
    hostname: nullable(r.hostname),
    kinds,
    includeIocHits: Boolean(r.include_ioc_hits),
    note: typeof r.note === 'string' ? r.note : '',
    createdAt: String(r.created_at ?? ''),
    updatedAt: String(r.updated_at ?? ''),
  };
}

/**
 * Enabled rules, cached for 60s. Order: created_at ASC, id — findSuppression
 * takes the first match in this order, so overlapping rules resolve
 * deterministically (oldest rule wins).
 */
export async function getActiveSuppressions(): Promise<SuppressionRule[]> {
  if (cachedRules !== null && Date.now() - cachedAt < CACHE_TTL_MS) return cachedRules;
  return reloadSuppressions();
}

/** Force-refresh the cache. Mutation routes call this BEFORE reconciling. */
export async function reloadSuppressions(): Promise<SuppressionRule[]> {
  const { rows } = await pool.query(
    `SELECT ${RULE_COLUMNS} FROM security_suppressions WHERE enabled = TRUE ORDER BY created_at ASC, id`,
  );
  cachedRules = (rows as Record<string, unknown>[]).map(mapSuppressionRow);
  cachedAt = Date.now();
  return cachedRules;
}

export interface SuppressionListing {
  rule: SuppressionRule;
  suppressedCount: number;
  lastSuppressedAt: string | null;
}

/** All rules (enabled + disabled) plus per-rule stamp counts over findings within the retention window (all statuses — rows age out with the sweep). */
export async function listSuppressions(): Promise<SuppressionListing[]> {
  const { rows } = await pool.query(
    `SELECT ${RULE_COLUMNS} FROM security_suppressions ORDER BY created_at ASC, id`,
  );
  const rules = (rows as Record<string, unknown>[]).map(mapSuppressionRow);
  if (rules.length === 0) return [];
  const { rows: countRows } = await pool.query(
    `SELECT "suppressedBy" AS rule_id, COUNT(*)::int AS suppressed_count, MAX("lastSeenAt") AS last_suppressed_at
       FROM flow_security_findings
      WHERE "suppressedBy" = ANY($1::text[])
      GROUP BY 1`,
    [rules.map((r) => r.id)],
  );
  const byRule = new Map<string, { suppressed_count: number; last_suppressed_at: string | null }>(
    (countRows as { rule_id: string; suppressed_count: number; last_suppressed_at: string | null }[]).map((c) => [
      String(c.rule_id),
      c,
    ]),
  );
  return rules.map((rule) => ({
    rule,
    suppressedCount: Number(byRule.get(rule.id)?.suppressed_count ?? 0),
    lastSuppressedAt: byRule.get(rule.id)?.last_suppressed_at ?? null,
  }));
}

/**
 * Insert a rule. The caller (route) has already run validateSuppressionInput —
 * this does not re-validate. Does NOT touch the cache: the route must call
 * reloadSuppressions() + reconcileSuppressions() afterwards, in that order
 * (reconcile reads the cache).
 */
export async function createSuppression(input: SuppressionRuleInput): Promise<SuppressionRule> {
  const nowIso = new Date().toISOString();
  const id = uuidv4();
  await pool.query(
    `INSERT INTO security_suppressions
       (id, name, enabled, device_id, device_tag, src_ip, src_cidr, dst_ip, dst_cidr, hostname, kinds, include_ioc_hits, note, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
    [
      id,
      input.name,
      input.enabled ?? true,
      input.deviceId ?? null,
      input.deviceTag ?? null,
      input.srcIp ?? null,
      input.srcCidr ?? null,
      input.dstIp ?? null,
      input.dstCidr ?? null,
      input.hostname ?? null,
      JSON.stringify(input.kinds ?? []),
      input.includeIocHits ?? false,
      input.note ?? '',
      nowIso,
      nowIso,
    ],
  );
  return {
    id,
    name: input.name,
    enabled: input.enabled ?? true,
    deviceId: input.deviceId ?? null,
    deviceTag: input.deviceTag ?? null,
    srcIp: input.srcIp ?? null,
    srcCidr: input.srcCidr ?? null,
    dstIp: input.dstIp ?? null,
    dstCidr: input.dstCidr ?? null,
    hostname: input.hostname ?? null,
    kinds: input.kinds ?? [],
    includeIocHits: input.includeIocHits ?? false,
    note: input.note ?? '',
    createdAt: nowIso,
    updatedAt: nowIso,
  };
}

/** Full-object update (same validation contract as create). Null when the rule is gone. */
export async function updateSuppression(id: string, input: SuppressionRuleInput): Promise<SuppressionRule | null> {
  const nowIso = new Date().toISOString();
  const { rows } = await pool.query(
    `UPDATE security_suppressions
        SET name = $2, enabled = $3, device_id = $4, device_tag = $5, src_ip = $6, src_cidr = $7,
            dst_ip = $8, dst_cidr = $9, hostname = $10, kinds = $11, include_ioc_hits = $12,
            note = $13, updated_at = $14
      WHERE id = $1
      RETURNING ${RULE_COLUMNS}`,
    [
      id,
      input.name,
      input.enabled ?? true,
      input.deviceId ?? null,
      input.deviceTag ?? null,
      input.srcIp ?? null,
      input.srcCidr ?? null,
      input.dstIp ?? null,
      input.dstCidr ?? null,
      input.hostname ?? null,
      JSON.stringify(input.kinds ?? []),
      input.includeIocHits ?? false,
      input.note ?? '',
      nowIso,
    ],
  );
  if (!rows.length) return null;
  return mapSuppressionRow(rows[0] as Record<string, unknown>);
}

/** Deletes the rule row only — clearing stale stamps is reconcileSuppressions' job (routes call it after). */
export async function deleteSuppression(id: string): Promise<boolean> {
  const { rowCount } = await pool.query(`DELETE FROM security_suppressions WHERE id = $1`, [id]);
  return (rowCount ?? 0) > 0;
}

/** devices.tags JSON → string[]; null / malformed / non-array → [] (automations.ts convention). */
export async function resolveDeviceTags(deviceId: string): Promise<string[]> {
  const { rows } = await pool.query(`SELECT tags FROM devices WHERE id = $1`, [deviceId]);
  return parseTagsJson(rows[0]?.tags);
}

function parseTagsJson(raw: unknown): string[] {
  if (typeof raw !== 'string') return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((t): t is string => typeof t === 'string');
  } catch {
    return [];
  }
}

function parseContextJson(raw: unknown): Record<string, unknown> {
  if (typeof raw !== 'string') return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

/**
 * Bulk reconciliation (builder-check Q1 ruling): re-evaluate ALL open findings
 * against the current rules and apply the stamp diff in one batched UPDATE
 * pair. JS-side matcher is the single source of truth (no SQL inet matching);
 * device tags arrive via the sweep's LEFT JOIN, never per-row lookups.
 */
export async function reconcileSuppressions(): Promise<{ stamped: number; cleared: number }> {
  const rules = await getActiveSuppressions();
  const { rows } = await pool.query(
    `SELECT f.id, f.kind, f."srcIp", f."dstIp", f."deviceId", f.context, f."suppressedBy", d.tags AS device_tags
       FROM flow_security_findings f
       LEFT JOIN devices d ON d.id = f."deviceId"
      WHERE f.status = 'open'`,
  );
  const toStamp: { id: string; ruleId: string }[] = [];
  const toClear: string[] = [];
  for (const row of rows as Record<string, unknown>[]) {
    const finding: SuppressibleFinding = {
      kind: String(row.kind ?? ''),
      srcIp: typeof row.srcIp === 'string' ? row.srcIp : null,
      dstIp: typeof row.dstIp === 'string' ? row.dstIp : null,
      deviceId: typeof row.deviceId === 'string' ? row.deviceId : null,
      context: parseContextJson(row.context),
    };
    const match = findSuppression(finding, rules, parseTagsJson(row.device_tags));
    const want = match?.id ?? null;
    const have = typeof row.suppressedBy === 'string' && row.suppressedBy !== '' ? row.suppressedBy : null;
    if (want === have) continue;
    if (want !== null) toStamp.push({ id: String(row.id), ruleId: want });
    else toClear.push(String(row.id));
  }
  let stamped = 0;
  let cleared = 0;
  if (toStamp.length > 0) {
    const values = toStamp.map((_, i) => `($${i * 2 + 1}::text, $${i * 2 + 2}::text)`).join(', ');
    await pool.query(
      `UPDATE flow_security_findings f
          SET "suppressedBy" = v.rule_id
         FROM (VALUES ${values}) AS v(id, rule_id)
        WHERE f.id = v.id`,
      toStamp.flatMap((p) => [p.id, p.ruleId]),
    );
    stamped = toStamp.length;
  }
  if (toClear.length > 0) {
    await pool.query(`UPDATE flow_security_findings SET "suppressedBy" = NULL WHERE id = ANY($1::text[])`, [
      toClear,
    ]);
    cleared = toClear.length;
  }
  return { stamped, cleared };
}