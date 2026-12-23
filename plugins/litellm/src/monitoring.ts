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
 * TtlCache-style state worth sharing). The five reads run in parallel via
 * Promise.allSettled over real HTTP.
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

/** The four metrics this plugin reports (task-4 brief, pinned verbatim). */
export const LITELLM_METRIC_DESCRIPTORS: MetricDescriptor[] = [
  {
    key: 'llm.proxyHealth',
    label: 'Proxy health',
    type: 'string',
    visualization: 'text',
    group: 'LiteLLM',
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

    // Five parallel reads (ruling C) — allSettled so one failing endpoint
    // never sinks the others.
    const [readinessRes, modelInfoRes, modelGroupsRes, keyListRes, healthLatestRes] =
      await Promise.allSettled([
        client.getJson<unknown>('/health/readiness'),
        client.getJson<unknown>('/model/info'),
        client.getJson<unknown>('/model_group/info'),
        client.getJson<unknown>('/key/list'),
        client.getJson<unknown>('/health/latest'),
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
        };
      }
    }

    const warnings: string[] = [];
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
          warnings.push(`unhealthy deployments: ${unhealthy.join(', ')}`);
        }
      }
    }

    // --- readiness -> llm.proxyHealth + readiness verdict --------------------
    if (readinessRes.status === 'rejected') {
      warnings.push(`read 'readiness' failed: ${rejectionText(readinessRes)}`);
    } else {
      const payload = asObject(readinessRes.value);
      if (!payload) {
        warnings.push("read 'readiness' failed: unexpected payload shape");
      } else {
        const status = asString(payload.status) || 'unknown';
        const db = asString(payload.db);
        metrics['llm.proxyHealth'] =
          db !== '' ? `${status} — db ${db} (readiness)` : `${status} (readiness)`;
        if (status !== 'healthy') warnings.push(`readiness status '${status}'`);
      }
    }

    // --- key/list -> llm.keys (explicit allowlist) ---------------------------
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
        if (obj && Array.isArray(obj.keys)) rows = asObjectArray(obj.keys);
      }
      if (rows === null) {
        warnings.push("read 'key/list' failed: unexpected payload shape");
      } else {
        // Explicit allowlist — the raw rows are NEVER spread: the live
        // UserAPIKeyAuth carries `token` and key-hash material that must not
        // reach the metrics store.
        metrics['llm.keys'] = rows.map((row): KeyRow => ({
          keyAlias: asString(row.key_alias) || asString(row.key_name),
          status: asString(row.status),
          spendUsd: asNumberOrNull(row.spend),
          modelCount: Array.isArray(row.models) ? row.models.length : 0,
          expiresAt: typeof row.expires === 'string' ? row.expires : null,
        }));
      }
    }

    if (warnings.length > 0) {
      return {
        health: 'warning',
        message: warnings.join('; '),
        metrics,
        metricDescriptors: LITELLM_METRIC_DESCRIPTORS,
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
    };
  }
}
