/**
 * App metric collector engine (Plan 3b Task 3).
 *
 * Pure collection core: takes pre-resolved candidates (applicationId + parsed
 * declarations), runs each declaration through an injectable http getter or
 * the workload-access exec gate, and returns one sample per application that
 * yielded at least one finite metric. Per-declaration failures are isolated —
 * one app's unreachable endpoint never stops the cycle (Review Focus #3);
 * an app whose declarations all fail produces no sample and one console.warn.
 *
 * The worker (Task 4) wires real transports: defaultMetricHttpGet for http,
 * fetchWorkloadExec behind appExecHealthEnabled for exec.
 */
import axios from 'axios';
import {
  DEFAULT_METRIC_TIMEOUT_MS,
  extractMetrics,
  type AppMetricDecl,
} from './metrics';

export interface MetricCandidate {
  applicationId: string;
  /** Already parsed via parseMetricDecls — guaranteed non-empty, well-formed. */
  decls: AppMetricDecl[];
  /**
   * Exec seam bound to THIS app's workload (locator captured at selection
   * time) — house pattern: HealthEvalCandidate.execGate. The worker builds
   * one per candidate; a candidate without a host gets a disabled gate.
   */
  execGate: MetricExecGate;
}

export interface MetricSample {
  applicationId: string;
  /** ISO-8601 UTC — one timestamp per cycle, from the caller's nowMs. */
  collectedAt: string;
  /** Metric name -> finite numeric value. Never empty (empty → dropped). */
  metrics: Record<string, number>;
}

/** Exec seam bound to one workload by the worker (appExecHealthEnabled gate). */
export interface MetricExecGate {
  enabled: boolean;
  run: (command: string[], timeoutMs: number) => Promise<{ stdout: string; exitCode: number }>;
}

export type MetricHttpGet = (url: string, timeoutMs: number) => Promise<string>;

/**
 * Default http transport — house pattern from health.ts:58 (axios, ES2020
 * lib has no fetch types): never throw on status, validate here instead.
 */
export const defaultMetricHttpGet: MetricHttpGet = async (url, timeoutMs) => {
  const res = await axios.get(url, {
    timeout: timeoutMs,
    responseType: 'text',
    validateStatus: () => true,
  });
  if (res.status < 200 || res.status >= 300) {
    throw new Error(`metric scrape ${url} returned HTTP ${res.status}`);
  }
  return typeof res.data === 'string' ? res.data : JSON.stringify(res.data);
};

/**
 * Collect metrics for all candidates. Sequential per app (scrapes are cheap
 * and ordered output keeps tests/logs deterministic); per-declaration errors
 * are caught and skipped — a failed decl contributes no fields, siblings
 * still run, and an app with zero extracted fields yields no sample.
 */
export async function collectAppMetrics(input: {
  candidates: MetricCandidate[];
  httpGet: MetricHttpGet;
  nowMs: number;
}): Promise<MetricSample[]> {
  const collectedAt = new Date(input.nowMs).toISOString();
  const samples: MetricSample[] = [];
  for (const candidate of input.candidates) {
    const metrics: Record<string, number> = {};
    for (const decl of candidate.decls) {
      const timeoutMs = decl.timeoutMs ?? DEFAULT_METRIC_TIMEOUT_MS;
      try {
        if (decl.type === 'http') {
          const body = await input.httpGet(decl.url, timeoutMs);
          Object.assign(metrics, extractMetrics(body, decl.fields));
        } else {
          if (!candidate.execGate.enabled) continue; // SD3: exec is opt-in
          const result = await candidate.execGate.run(decl.command, timeoutMs);
          if (result.exitCode !== 0) continue; // failed command → no fields
          Object.assign(metrics, extractMetrics(result.stdout, decl.fields));
        }
      } catch {
        // per-declaration failure — siblings continue; warn once per app below
      }
    }
    if (Object.keys(metrics).length === 0) {
      console.warn(
        `[app-metrics] no metrics collected for application ${candidate.applicationId}`,
      );
      continue;
    }
    samples.push({ applicationId: candidate.applicationId, collectedAt, metrics });
  }
  return samples;
}