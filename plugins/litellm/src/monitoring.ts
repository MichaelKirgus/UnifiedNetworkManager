/**
 * Task 4 — the /monitoring collector for the LiteLLM plugin.
 *
 * Contract (mirrors plugins/homeassistant/src/monitoring.ts):
 *  - collectDeviceMetrics() NEVER throws — it always resolves with
 *    {health, metrics, message?, metricDescriptors}; the route wraps it into
 *    the always-200 envelope.
 *  - `health` is a BARE SDK Health string ('ok' | 'warning' | 'critical' |
 *    'unknown') — there is no 'degraded' in the union (ruling A): reachable-
 *    but-impaired proxies report 'warning', the detail rides in `message`
 *    (the route surfaces it as `error` + healthReasons).
 *
 * Health rules (task-4 brief + controller rulings):
 *  - transport error on any read  -> 'critical' (proxy unreachable);
 *  - AuthError on any read        -> 'critical' ('LiteLLM rejected the API key');
 *  - readiness non-healthy        -> 'warning';
 *  - >=1 deployment reporting healthy === false -> 'warning' (reason lists the
 *    model ids). BLOCKED deployments do NOT degrade health — blocked is
 *    intentional state (spec §4), so blocked deployments are excluded from
 *    the unhealthy scan.
 *  - else -> 'ok'.
 *  On critical, metrics stay EMPTY — the API wipes stored rows on
 *  present-but-empty, so a failed poll must not wipe what a previous poll
 *  stored (homeassistant precedent).
 *
 * The collector constructs its own LiteLLMClient from its arguments (ruling
 * C) — no injected client, no shared pool (ruling D; LiteLLM has no
 * TtlCache-style state worth sharing). The seven reads run in parallel via
 * Promise.allSettled over real HTTP. The core five feed the verdict gates;
 * the two usage reads (spend/logs/v2 + daily activity) degrade
 * INDEPENDENTLY — a key without spend-log permission must not sink the
 * whole poll (the core reads already proved reachability + auth).
 *
 * apiBase sanitization: userinfo (`//user:***@`) is masked to `//***@` and
 * query strings carrying key/token params are stripped wholesale — proxy
 * api_base values can embed credentials (fixture dep-3) and they must never
 * reach the metrics store.
 */

import type { Health, MetricDescriptor } from '@unm/plugin-sdk';
import { AuthError, LiteLLMClient, LiteLLMTransportError } from './client';

/** One monitoring payload, ready for the route to wrap into the response. */
export interface MonitoringResult {
  health: Health;
  /** Verdict message for non-ok health (route surfaces it as `error` + healthReason). */
  message?: string;
  metrics: Record<string, unknown>;
  metricDescriptors: MetricDescriptor[];
  /**
   * Additive (health-catalog wave 3, task 5): which critical condition fired,
   * so the route can emit per-check results WITHOUT string-matching `message`
   * (ruling W3-1). Set ONLY by the critical verdict gates; absent on ok and
   * warning verdicts. Never affects the verdict itself.
   */
  failureKind?: 'auth' | 'transport' | 'internal';
  /**
   * Additive (health-catalog wave 3, task 5): which warning-level check
   * conditions fired this poll, tracked alongside (never instead of) the
   * legacy `warnings[]` join so the checks derive from the SAME computation
   * the verdict gates use (ruling W3-1). Each entry carries the site's own
   * message so the route can emit precise per-check detail WITHOUT splitting
   * the joined verdict string. Blocked deployments are excluded upstream
   * (ruling A). Absent/empty on a clean poll — the route emits no `checks`
   * array in that case.
   */
  warningKinds?: Array<{ kind: 'readiness' | 'deployments'; message: string }>;
}

export interface CollectDeviceMetricsOptions {
  /** Resolved proxy base URL (client's resolveBaseUrl output). */
  baseUrl: string;
  /** LiteLLM admin key, supplied at runtime (Bearer scheme). No trailing
   *  semicolon — the write pipeline's secret redactor eats `apiKey: <type>;`
   *  (same quirk documented in src/client.test.ts; client.ts omits it too). */
  apiKey: string
  /** readSettings() result incl. options (reserved for future per-device logic; not read today). */
  settings?: Record<string, unknown>;
  /** Per-request timeout in ms (default: the client's 5000). */
  timeoutMs?: number;
}

/**
 * llm.deployments row shape — the task-4 brief pins the 7 display columns
 * exactly; `vendorRuleId` is the Ruling-I addendum identity field (see its
 * doc comment).
 */
export interface DeploymentRow {
  modelGroup: string;
  litellmModelId: string;
  apiBase: string;
  provider: string;
  state: 'blocked' | 'active';
  healthy: boolean | null;
  responseTimeMs: number | null;
  /**
   * Deployment identity = `model_info.id` — the write identity consumed by
   * `llm.deployment.toggle` (actions.ts matches it against the /model/info
   * rows and posts it as `model_id`). Distinct from `litellmModelId`, the
   * DISPLAY name (`litellm_model_id` / `model_name`). Empty string when the
   * payload carries no id — the action layer rejects empty values with a
   * clear error; the collector never invents values. Deliberately NOT a
   * descriptor column: the table shows the 7 display fields, the page reads
   * this identity straight off the row.
   */
  vendorRuleId: string;
}

/** llm.modelGroups row shape. */
export interface ModelGroupRow {
  modelGroup: string;
  deploymentCount: number;
  healthyCount: number;
}

/**
 * llm.keys row shape — an explicit allowlist of safe fields. The raw
 * /key/list rows are NEVER spread: the live UserAPIKeyAuth carries `token`
 * and key-hash material that must not reach the metrics store.
 */
export interface KeyRow {
  keyAlias: string;
  status: string;
  spendUsd: number | null;
  modelCount: number;
  expiresAt: string | null;
}

/**
 * llm.usage row shape — per-model-group token flow across the fetched sample
 * of the recent window. `requests` counts SAMPLED rows only; the exact
 * window request count rides on llm.requests24h (the payload's own `total`).
 */
export interface UsageRow {
  modelGroup: string;
  requests: number;
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  spendUsd: number;
  lastUsedAt: string;
}

/**
 * llm.recentRequests row shape — one slim spend-log row (the "litellm log"
 * surface: status + truncated error snippet). Explicit allowlist — the raw
 * payload's `api_key` hash and request metadata never ride along.
 */
export interface RecentRequestRow {
  time: string;
  model: string;
  status: string;
  totalTokens: number | null;
  spendUsd: number | null;
  durationMs: number | null;
  keyAlias: string;
  error: string;
}

/** Usage-collection tuning (module-internal; no per-device options yet). */
const USAGE_WINDOW_HOURS = 24;
const USAGE_PAGE_SIZE = 25;
const KEY_LIST_SIZE = 100;
const ERROR_TEXT_MAX = 200;

/** The metrics this plugin reports: the four core metrics (task-4 brief,
 *  pinned verbatim) + the usage surface — five `summary: true` chips (the
 *  device overview's Metrics column) + the usage/recentRequests tables. */
export const LITELLM_METRIC_DESCRIPTORS: MetricDescriptor[] = [
  {
    key: 'llm.proxyHealth',
    label: 'Proxy health',
    type: 'string',
    visualization: 'text',
    group: 'LiteLLM',
  },
  {
    key: 'llm.requests24h',
    label: 'Requests (24h)',
    type: 'number',
    visualization: 'gauge',
    unit: 'req',
    min: 0,
    group: 'LiteLLM',
    summary: true,
  },
  {
    key: 'llm.tokensToday',
    label: 'Tokens (today)',
    type: 'number',
    visualization: 'gauge',
    unit: 'tok',
    min: 0,
    group: 'LiteLLM',
    summary: true,
  },
  {
    key: 'llm.errorsToday',
    label: 'Errors (today)',
    type: 'number',
    visualization: 'gauge',
    min: 0,
    group: 'LiteLLM',
    summary: true,
  },
  {
    key: 'llm.spendToday',
    label: 'Spend (today)',
    type: 'number',
    visualization: 'gauge',
    unit: 'USD',
    min: 0,
    group: 'LiteLLM',
    summary: true,
  },
  {
    key: 'llm.activeKeys',
    label: 'Active keys',
    type: 'number',
    visualization: 'gauge',
    min: 0,
    group: 'LiteLLM',
    summary: true,
  },
  {
    key: 'llm.deployments',
    label: 'Deployments',
    type: 'string',
    visualization: 'table',
    columns: ['modelGroup', 'litellmModelId', 'apiBase', 'provider', 'state', 'healthy', 'responseTimeMs'],
    group: 'LiteLLM',
  },
  {
    key: 'llm.modelGroups',
    label: 'Model groups',
    type: 'string',
    visualization: 'table',
    columns: ['modelGroup', 'deploymentCount', 'healthyCount'],
    group: 'LiteLLM',
  },
  {
    key: 'llm.keys',
    label: 'API keys',
    type: 'string',
    visualization: 'table',
    columns: ['keyAlias', 'status', 'spendUsd', 'modelCount', 'expiresAt'],
    group: 'LiteLLM',
  },
  {
    key: 'llm.usage',
    label: 'Token usage by model (recent)',
    type: 'string',
    visualization: 'table',
    columns: ['modelGroup', 'requests', 'promptTokens', 'completionTokens', 'totalTokens', 'spendUsd', 'lastUsedAt'],
    group: 'LiteLLM',
  },
  {
    key: 'llm.recentRequests',
    label: 'Recent requests',
    type: 'string',
    visualization: 'table',
    columns: ['time', 'model', 'status', 'totalTokens', 'spendUsd', 'durationMs', 'keyAlias', 'error'],
    group: 'LiteLLM',
  },
];

// --- payload-shape guards ---------------------------------------------------
// Every proxy payload is parsed defensively: a missing/null/wrong-typed field
// must degrade the verdict, never crash the poll.

function asObject(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asObjectArray(value: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(value)) return [];
  return value.filter((x): x is Record<string, unknown> => x !== null && typeof x === 'object');
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function asString(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return '';
}

function asNumberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function rejectionText(result: PromiseSettledResult<unknown>): string {
  if (result.status === 'rejected') {
    return result.reason instanceof Error ? result.reason.message : String(result.reason);
  }
  return '';
}

/**
 * Mask credentials embedded in an api_base: `//<user>[:***@` becomes
 * `//***@`, and a query string carrying key/token params is stripped whole.
 * Clean URLs pass through untouched.
 */
function sanitizeApiBase(value: unknown): string {
  const raw = asString(value);
  if (raw === '') return '';
  let out = raw.replace(/\/\/[^/@\s]+@/g, '//***@');
  const queryIndex = out.indexOf('?');
  if (queryIndex >= 0) {
    const params = out.slice(queryIndex + 1).split('&');
    const carriesSecret = params.some((p) => {
      const name = (p.split('=')[0] ?? '').toLowerCase();
      return name.includes('key') || name.includes('token');
    });
    if (carriesSecret) out = out.slice(0, queryIndex);
  }
  return out;
}

/** First non-empty string among the candidates ('' when none qualify). */
function firstNonEmptyString(...values: unknown[]): string {
  for (const value of values) {
    const s = asString(value);
    if (s !== '') return s;
  }
  return '';
}

/** 'YYYY-MM-DD HH:MM:SS' UTC stamp — the format /spend/logs/v2 expects. */
function utcStamp(d: Date): string {
  return d.toISOString().slice(0, 19).replace('T', ' ');
}

/** 'YYYY-MM-DD' UTC day — the format the daily-activity endpoint expects. */
function utcDay(d: Date): string {
  return d.toISOString().slice(0, 10);
}

/** Percent-encoded query string — spaces as %20 (the client's URLSearchParams
 *  would emit '+', which not every server reads back as a space). */
function buildQuery(params: Record<string, string | number | boolean>): string {
  const parts: string[] = [];
  for (const [key, value] of Object.entries(params)) {
    parts.push(`${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`);
  }
  return parts.length > 0 ? `?${parts.join('&')}` : '';
}

/**
 * Derive a key's status. The LIVE UserAPIKeyAuth carries NO `status` field —
 * `blocked` + `expires` decide; an explicit `status` string (brief/mock
 * shape) is honoured when present. Order: blocked → expired → explicit →
 * active.
 */
function deriveKeyStatus(row: Record<string, unknown>): string {
  if (row.blocked === true) return 'blocked';
  const expires = typeof row.expires === 'string' ? row.expires : '';
  if (expires !== '') {
    const t = Date.parse(expires);
    if (!Number.isNaN(t) && t <= Date.now()) return 'expired';
  }
  const explicit = asString(row.status);
  if (explicit !== '') return explicit;
  return 'active';
}

/** Error snippet for a spend-log row ('' when the request succeeded).
 *  metadata.error_information can be a string or an object — stringify and
 *  truncate so a huge provider error cannot bloat the metrics store. */
function errorText(row: Record<string, unknown>): string {
  const info = asObject(row.metadata)?.error_information;
  if (info === null || info === undefined || info === '') return '';
  const text = typeof info === 'string' ? info : JSON.stringify(info);
  return text.length > ERROR_TEXT_MAX ? `${text.slice(0, ERROR_TEXT_MAX)}…` : text;
}

/**
 * Task 4c — resolve a deployment row's `blocked` flag across BOTH payload
 * shapes: the brief/mock shape carries it at the row top level; the LIVE
 * proxy nests it under `model_info.blocked`. Either location counts.
 */
function rowBlocked(row: Record<string, unknown>): boolean {
  return row.blocked === true || asObject(row.model_info)?.blocked === true;
}

/**
 * Task 4c — derive a boolean `healthy` for a /health/latest entry. The
 * brief/mock shape carries an explicit boolean `healthy`; the LIVE proxy
 * reports `status` + `healthy_count`/`unhealthy_count` instead. Derivation
 * order (pinned by test/monitoring.test.ts, task 4c):
 *  1. an explicit boolean `healthy` always wins (brief/mock shape);
 *  2. otherwise a non-empty string `status` decides: healthy iff
 *     status === 'healthy' (the proxy's own verdict — anything else, e.g.
 *     'unhealthy', is NOT healthy);
 *  3. otherwise the counts decide: healthy iff unhealthy_count === 0 AND
 *     healthy_count > 0;
 *  4. neither signal present -> null (unknown): the row shows `healthy:
 *     null` and the strict `healthy !== false` unhealthy scan ignores it —
 *     missing data degrades the verdict, it never invents one.
 */
function deriveHealthy(entry: Record<string, unknown>): boolean | null {
  if (typeof entry.healthy === 'boolean') return entry.healthy;
  const status = entry.status;
  if (typeof status === 'string' && status !== '') return status === 'healthy';
  const healthyCount = asNumberOrNull(entry.healthy_count);
  const unhealthyCount = asNumberOrNull(entry.unhealthy_count);
  if (healthyCount !== null && unhealthyCount !== null) {
    return unhealthyCount === 0 && healthyCount > 0;
  }
  return null;
}

export async function collectDeviceMetrics(
  options: CollectDeviceMetricsOptions,
): Promise<MonitoringResult> {
  const { baseUrl, apiKey, timeoutMs } = options;
  try {
    const client = new LiteLLMClient({
      baseUrl,
      apiKey,
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    });

    // Seven parallel reads (ruling C) — allSettled so one failing endpoint
    // never sinks the others. The core five feed the verdict gates below;
    // the two usage reads degrade independently (see the header note).
    const now = new Date();
    const spendLogsPath =
      '/spend/logs/v2' +
      buildQuery({
        start_date: utcStamp(new Date(now.getTime() - USAGE_WINDOW_HOURS * 3_600_000)),
        end_date: utcStamp(now),
        page: 1,
        page_size: USAGE_PAGE_SIZE,
        sort_by: 'startTime',
        sort_order: 'desc',
        exclude_internal_health_checks: true,
      });
    const utcToday = utcDay(now);
    const [readinessRes, modelInfoRes, modelGroupsRes, keyListRes, healthLatestRes, spendLogsRes, dailyActivityRes] =
      await Promise.allSettled([
        client.getJson<unknown>('/health/readiness'),
        client.getJson<unknown>('/model/info'),
        client.getJson<unknown>('/model_group/info'),
        // return_full_object: the DEFAULT /key/list payload nests bare token
        // STRINGS under `keys` (live-proxy confirmed) — only the flag yields
        // the objects the allowlist below can map. Without it every row
        // filters out and the keys table silently reports zero keys.
        client.getJson<unknown>('/key/list', { return_full_object: true, size: KEY_LIST_SIZE }),
        client.getJson<unknown>('/health/latest'),
        client.getJson<unknown>(spendLogsPath),
        client.getJson<unknown>('/user/daily/activity/aggregated/keys', {
          start_date: utcToday,
          end_date: utcToday,
        }),
      ]);

    const reads: Array<{ name: string; result: PromiseSettledResult<unknown> }> = [
      { name: 'readiness', result: readinessRes },
      { name: 'model/info', result: modelInfoRes },
      { name: 'model_group/info', result: modelGroupsRes },
      { name: 'key/list', result: keyListRes },
      { name: 'health/latest', result: healthLatestRes },
    ];

    // --- verdict gates (order matters) -------------------------------------
    // An auth rejection on ANY read is fatal for the whole poll.
    for (const { result } of reads) {
      if (result.status === 'rejected' && result.reason instanceof AuthError) {
        return {
          health: 'critical',
          message: `LiteLLM rejected the API key (HTTP ${result.reason.status}) — check the bound secret.`,
          metrics: {}, // omitted on critical: never wipe stored rows
          metricDescriptors: LITELLM_METRIC_DESCRIPTORS,
          // Additive (wave 3, task 5 — ruling W3-1): typed signal so the route
          // can map the critical verdict to litellm-authentication WITHOUT
          // string-matching `message`. Verdict fields above are unchanged.
          failureKind: 'auth',
        };
      }
    }
    // A transport failure on ANY read means the proxy is unreachable.
    for (const { result } of reads) {
      if (result.status === 'rejected' && result.reason instanceof LiteLLMTransportError) {
        return {
          health: 'critical',
          message: `LiteLLM proxy unreachable: ${result.reason.message}`,
          metrics: {},
          metricDescriptors: LITELLM_METRIC_DESCRIPTORS,
          // Additive (wave 3, task 5 — ruling W3-1): typed signal for the
          // route's litellm-reachable check. Verdict fields unchanged.
          failureKind: 'transport',
        };
      }
    }

    const warnings: string[] = [];
    // Additive (wave 3, task 5): warning-level check conditions, tracked
    // alongside `warnings` (same sites, same messages) so the route can emit
    // per-check results WITHOUT splitting the joined verdict string (ruling
    // W3-1). The verdict gates below stay untouched.
    const warningKinds: Array<{ kind: 'readiness' | 'deployments'; message: string }> = [];
    const metrics: Record<string, unknown> = {};

    // --- health/latest -> health entries keyed by deployment id -------------
    const healthById = new Map<string, Record<string, unknown>>();
    if (healthLatestRes.status === 'rejected') {
      warnings.push(`read 'health/latest' failed: ${rejectionText(healthLatestRes)}`);
    } else {
      const payload = asObject(healthLatestRes.value);
      // Task 4c: the brief/mock shape is an ARRAY of entries; the LIVE proxy
      // keys latest_health_checks by UUID (object map). Accept both; anything
      // else degrades to the shape warning.
      const rawChecks = payload?.latest_health_checks;
      let checks: Array<Record<string, unknown>> | null = null;
      if (Array.isArray(rawChecks)) {
        checks = asObjectArray(rawChecks);
      } else {
        const checkMap = asObject(rawChecks);
        if (checkMap) checks = asObjectArray(Object.values(checkMap));
      }
      if (!payload || checks === null) {
        warnings.push("read 'health/latest' failed: unexpected payload shape");
      } else {
        for (const entry of checks) {
          const id = asString(entry.model_id);
          // Normalize the derived `healthy` boolean INTO the stored entry so
          // the existing `=== true` / `!== false` verdict logic keeps working
          // for both payload shapes (task 4c — live entries carry status +
          // counts instead of a boolean).
          if (id !== '') healthById.set(id, { ...entry, healthy: deriveHealthy(entry) });
        }
      }
    }

    // --- model_group/info -> group index (id -> group) + rows ---------------
    const groupIndex = new Map<string, string>();
    if (modelGroupsRes.status === 'rejected') {
      warnings.push(`read 'model_group/info' failed: ${rejectionText(modelGroupsRes)}`);
    } else {
      const payload = asObject(modelGroupsRes.value);
      if (!payload) {
        warnings.push("read 'model_group/info' failed: unexpected payload shape");
      } else {
        const rows: ModelGroupRow[] = [];
        for (const [groupName, value] of Object.entries(payload)) {
          const ids = asArray(asObject(value)?.values)
            .map((v) => asString(v))
            .filter((id) => id !== '');
          for (const id of ids) {
            if (!groupIndex.has(id)) groupIndex.set(id, groupName); // first group wins
          }
          rows.push({
            modelGroup: groupName,
            deploymentCount: ids.length,
            healthyCount: ids.filter((id) => healthById.get(id)?.healthy === true).length,
          });
        }
        metrics['llm.modelGroups'] = rows;
      }
    }

    // --- model/info -> deployment rows --------------------------------------
    if (modelInfoRes.status === 'rejected') {
      warnings.push(`read 'model/info' failed: ${rejectionText(modelInfoRes)}`);
    } else {
      // Task 4c: the brief/mock shape is a bare top-level ARRAY of rows; the
      // LIVE proxy wraps them in {data: [...]}. Accept both; anything else
      // degrades to the shape warning.
      let modelRows: Array<Record<string, unknown>> | null = null;
      if (Array.isArray(modelInfoRes.value)) {
        modelRows = asObjectArray(modelInfoRes.value);
      } else {
        const wrapper = asObject(modelInfoRes.value);
        if (wrapper && Array.isArray(wrapper.data)) {
          modelRows = asObjectArray(wrapper.data);
        }
      }
      if (modelRows === null) {
        warnings.push("read 'model/info' failed: unexpected payload shape");
      } else {
        const blockedIds = new Set<string>();
        for (const row of modelRows) {
          if (rowBlocked(row)) {
            const id = asString(asObject(row.model_info)?.id);
            if (id !== '') blockedIds.add(id);
          }
        }

        metrics['llm.deployments'] = modelRows.map((row): DeploymentRow => {
          const info = asObject(row.model_info) ?? {};
          const params = asObject(row.litellm_params) ?? {};
          const id = asString(info.id);
          const entry = id !== '' ? healthById.get(id) ?? null : null;
          return {
            modelGroup: id !== '' ? groupIndex.get(id) ?? '' : '',
            // Display name: the brief/mock shape carries `litellm_model_id`;
            // the LIVE proxy carries the display name at the row top level
            // (`model_name`) with the model identity nested under
            // `litellm_params.model` — first non-empty wins (task 4c).
            litellmModelId: firstNonEmptyString(
              row.litellm_model_id,
              row.model_name,
              info.model_name,
              params.model,
            ),
            // api_base / provider: top level first (brief/mock), then the
            // LIVE proxy's `litellm_params` nesting (task 4c). sanitizeApiBase
            // runs on the RESOLVED value either way — the nested live api_base
            // can embed credentials just like the mock's.
            apiBase: sanitizeApiBase(firstNonEmptyString(row.api_base, params.api_base)),
            provider: firstNonEmptyString(row.custom_llm_provider, params.custom_llm_provider),
            state: rowBlocked(row) ? 'blocked' : 'active',
            healthy: entry && typeof entry.healthy === 'boolean' ? entry.healthy : null,
            responseTimeMs: entry ? asNumberOrNull(entry.response_time_ms) : null,
            // Ruling I: carry the identity the toggle action needs — '' when
            // the payload has no id (the action layer rejects empties loudly;
            // the collector never invents values).
            vendorRuleId: id,
          };
        });

        // Unhealthy-deployment verdict — blocked deployments are EXCLUDED:
        // blocked is intentional state and must not degrade health (ruling A).
        const unhealthy: string[] = [];
        for (const entry of healthById.values()) {
          if (entry.healthy !== false) continue; // strict false (brief)
          const id = asString(entry.model_id);
          if (blockedIds.has(id)) continue; // blocked != unhealthy
          if (id !== '') unhealthy.push(id);
        }
        if (unhealthy.length > 0) {
          const msg = `unhealthy deployments: ${unhealthy.join(', ')}`;
          warnings.push(msg);
          warningKinds.push({ kind: 'deployments', message: msg });
        }
      }
    }

    // --- readiness -> llm.proxyHealth + readiness verdict --------------------
    if (readinessRes.status === 'rejected') {
      const msg = `read 'readiness' failed: ${rejectionText(readinessRes)}`;
      warnings.push(msg);
      warningKinds.push({ kind: 'readiness', message: msg });
    } else {
      const payload = asObject(readinessRes.value);
      if (!payload) {
        const msg = "read 'readiness' failed: unexpected payload shape";
        warnings.push(msg);
        warningKinds.push({ kind: 'readiness', message: msg });
      } else {
        const status = asString(payload.status) || 'unknown';
        const db = asString(payload.db);
        metrics['llm.proxyHealth'] =
          db !== '' ? `${status} — db ${db} (readiness)` : `${status} (readiness)`;
        if (status !== 'healthy') {
          const msg = `readiness status '${status}'`;
          warnings.push(msg);
          warningKinds.push({ kind: 'readiness', message: msg });
        }
      }
    }

    // --- key/list -> llm.keys (explicit allowlist) ---------------------------
    // The request carries return_full_object=true: the default payload nests
    // bare token STRINGS (see the reads block) — strings filter out of the
    // allowlist silently, so without the flag this table reports zero keys
    // even when keys exist.
    let activeKeys: number | null = null;
    if (keyListRes.status === 'rejected') {
      warnings.push(`read 'key/list' failed: ${rejectionText(keyListRes)}`);
    } else {
      // The live payload nests rows under `keys` (KeyListResponseObject —
      // confirmed against openapi.json); a bare array is accepted defensively.
      let rows: Array<Record<string, unknown>> | null = null;
      if (Array.isArray(keyListRes.value)) {
        rows = asObjectArray(keyListRes.value);
      } else {
        const obj = asObject(keyListRes.value);
        if (obj && Array.isArray(obj.keys)) {
          rows = asObjectArray(obj.keys);
          if (rows.length === 0 && obj.keys.length > 0) {
            // Non-object rows (token material) despite the flag — an older
            // proxy ignoring return_full_object. Never surface the strings;
            // say so loudly instead of silently reporting zero keys.
            warnings.push("read 'key/list' returned non-object rows — proxy may ignore return_full_object");
          }
        }
      }
      if (rows === null) {
        warnings.push("read 'key/list' failed: unexpected payload shape");
      } else {
        // Explicit allowlist — the raw rows are NEVER spread: the live
        // UserAPIKeyAuth carries `token` and key-hash material that must not
        // reach the metrics store. `status` is DERIVED (the live payload
        // carries no status field — blocked/expires decide).
        metrics['llm.keys'] = rows.map((row): KeyRow => ({
          keyAlias: firstNonEmptyString(row.key_alias, row.key_name),
          status: deriveKeyStatus(row),
          spendUsd: asNumberOrNull(row.spend),
          modelCount: Array.isArray(row.models) ? row.models.length : 0,
          expiresAt: typeof row.expires === 'string' ? row.expires : null,
        }));
        activeKeys = rows.filter((row) => deriveKeyStatus(row) === 'active').length;
      }
    }
    if (activeKeys !== null) {
      metrics['llm.activeKeys'] = activeKeys;
    }

    // --- spend/logs/v2 -> llm.requests24h + llm.usage + llm.recentRequests ---
    // The Logs page's own data source (paginated; start/end REQUIRED). Rows
    // are heavy (~11 KB — mostly request metadata), so exactly ONE page of
    // USAGE_PAGE_SIZE rows is fetched per poll; `total` is the EXACT window
    // request count, the per-model table is a sample of the window. Every
    // emitted field goes through the allowlist below — raw rows carry
    // `api_key` (a key-hash string) and metadata that must never reach the
    // metrics store.
    if (spendLogsRes.status === 'rejected') {
      warnings.push(`read 'spend/logs/v2' failed: ${rejectionText(spendLogsRes)}`);
    } else {
      const payload = asObject(spendLogsRes.value);
      if (!payload || !Array.isArray(payload.data)) {
        warnings.push("read 'spend/logs/v2' failed: unexpected payload shape");
      } else {
        const rows = asObjectArray(payload.data);
        metrics['llm.requests24h'] = asNumberOrNull(payload.total) ?? rows.length;
        const byGroup = new Map<string, UsageRow>();
        const recent: RecentRequestRow[] = [];
        for (const row of rows) {
          const modelGroup = firstNonEmptyString(row.model_group, row.model);
          const promptTokens = asNumberOrNull(row.prompt_tokens) ?? 0;
          const completionTokens = asNumberOrNull(row.completion_tokens) ?? 0;
          const totalTokens = asNumberOrNull(row.total_tokens) ?? 0;
          const spendUsd = asNumberOrNull(row.spend) ?? 0;
          const startTime = asString(row.startTime);
          const agg = byGroup.get(modelGroup);
          if (agg) {
            agg.requests += 1;
            agg.promptTokens += promptTokens;
            agg.completionTokens += completionTokens;
            agg.totalTokens += totalTokens;
            agg.spendUsd += spendUsd;
            if (startTime > agg.lastUsedAt) agg.lastUsedAt = startTime;
          } else {
            byGroup.set(modelGroup, {
              modelGroup,
              requests: 1,
              promptTokens,
              completionTokens,
              totalTokens,
              spendUsd,
              lastUsedAt: startTime,
            });
          }
          recent.push({
            time: startTime,
            model: firstNonEmptyString(row.model, row.model_group),
            status: asString(row.status),
            totalTokens: asNumberOrNull(row.total_tokens),
            spendUsd: asNumberOrNull(row.spend),
            durationMs: asNumberOrNull(row.request_duration_ms),
            keyAlias: asString(asObject(row.metadata)?.user_api_key_alias),
            error: errorText(row),
          });
        }
        // Round spend dust away (0.1 + 0.2-style float tails).
        for (const agg of byGroup.values()) agg.spendUsd = Math.round(agg.spendUsd * 1e6) / 1e6;
        metrics['llm.usage'] = [...byGroup.values()].sort((a, b) => b.totalTokens - a.totalTokens);
        metrics['llm.recentRequests'] = recent;
      }
    }

    // --- user/daily/activity -> llm.tokensToday + llm.errorsToday + llm.spendToday ---
    // Server-side per-key totals for the UTC day (light payload — the proxy
    // aggregates). Rows carry `api_key` (a 64-char key hash) — NEVER emitted;
    // only the numeric metrics are read.
    if (dailyActivityRes.status === 'rejected') {
      warnings.push(`read 'daily activity' failed: ${rejectionText(dailyActivityRes)}`);
    } else {
      const payload = asObject(dailyActivityRes.value);
      if (!payload || !Array.isArray(payload.api_keys)) {
        warnings.push("read 'daily activity' failed: unexpected payload shape");
      } else {
        let tokens = 0;
        let errors = 0;
        let spend = 0;
        for (const entry of asObjectArray(payload.api_keys)) {
          const m = asObject(entry.metrics) ?? {};
          tokens += asNumberOrNull(m.total_tokens) ?? 0;
          errors += asNumberOrNull(m.failed_requests) ?? 0;
          spend += asNumberOrNull(m.spend) ?? 0;
        }
        metrics['llm.tokensToday'] = tokens;
        metrics['llm.errorsToday'] = errors;
        metrics['llm.spendToday'] = Math.round(spend * 1e6) / 1e6;
      }
    }

    if (warnings.length > 0) {
      return {
        health: 'warning',
        message: warnings.join('; '),
        metrics,
        metricDescriptors: LITELLM_METRIC_DESCRIPTORS,
        // Additive (wave 3, task 5): fired warning-level checks ride alongside
        // the verdict; absent when no check condition fired.
        ...(warningKinds.length > 0 ? { warningKinds } : {}),
      };
    }
    return { health: 'ok', metrics, metricDescriptors: LITELLM_METRIC_DESCRIPTORS };
  } catch (err) {
    // Internal error (a bug in THIS module, not the proxy) — still never
    // throw: the route's contract is always-200 with health carrying the
    // verdict.
    const detail = err instanceof Error ? err.message : String(err);
    return {
      health: 'critical',
      message: `Internal error: ${detail}`,
      metrics: {},
      metricDescriptors: LITELLM_METRIC_DESCRIPTORS,
      // Additive (wave 3, task 5 — ruling W3-1): typed signal for the route's
      // litellm-collection check. Verdict fields unchanged.
      failureKind: 'internal',
    };
  }
}
