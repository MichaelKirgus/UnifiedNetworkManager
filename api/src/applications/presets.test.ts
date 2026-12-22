/**
 * Task 2 (app-metrics-support) — builtin preset declarations.
 *
 * Pins the Tier-1 metric declarations (prometheus, grafana) with captured
 * body fixtures (the fixture IS the pin for the regexes), the Vaultwarden
 * health-only profile (no fabricated metrics — verified against upstream
 * main 2026-12), and the image matchers auto-seed relies on.
 */
import { BUILTIN_PROFILES } from './presets';
import { matchProfile, type AppProfile } from './catalog';
import { parseMetricDecls, extractMetrics, type AppMetricDecl, type MetricField } from './metrics';

const byId = (id: string): AppProfile | undefined => BUILTIN_PROFILES.find((p) => p.id === id);

/** First http decl's fields (decl shape pinned per-profile below). */
const fieldsOf = (id: string): MetricField[] => {
  const metrics = byId(id)!.metrics as AppMetricDecl[];
  const http = metrics.find((d) => d.type === 'http');
  return (http as Extract<AppMetricDecl, { type: 'http' }>).fields;
};

describe('tier-1 builtin profiles (app-metrics-support Task 2)', () => {
  it('ships prometheus, grafana and vaultwarden profiles', () => {
    expect(byId('prometheus')).toBeDefined();
    expect(byId('grafana')).toBeDefined();
    expect(byId('vaultwarden')).toBeDefined();
  });

  it('matches the official image refs (auto-seed path)', () => {
    expect(matchProfile('prom/prometheus:latest', BUILTIN_PROFILES)?.id).toBe('prometheus');
    expect(matchProfile('grafana/grafana:11.2.0', BUILTIN_PROFILES)?.id).toBe('grafana');
    expect(matchProfile('vaultwarden/server:1.32', BUILTIN_PROFILES)?.id).toBe('vaultwarden');
    // bare-name matchers too
    expect(matchProfile('vaultwarden', BUILTIN_PROFILES)?.id).toBe('vaultwarden');
  });

  it('prometheus + grafana declarations round-trip through parseMetricDecls without drops', () => {
    for (const id of ['prometheus', 'grafana']) {
      const p = byId(id)!;
      expect(p.metrics.length).toBeGreaterThan(0);
      const parsed = parseMetricDecls(JSON.stringify(p.metrics));
      expect(parsed).toEqual(p.metrics); // exactly the declared decls — no drops
    }
  });

  it('prometheus + grafana ship their native health endpoints (builtin invariant: ≥1 check)', () => {
    expect(byId('prometheus')!.healthChecks).toEqual([
      { type: 'http', url: 'http://{ip}:9090/-/healthy', expectStatus: 200 },
    ]);
    expect(byId('grafana')!.healthChecks).toEqual([
      { type: 'http', url: 'http://{ip}:3000/api/health', expectStatus: 200 },
    ]);
  });
});

describe('prometheus /metrics fixture extraction', () => {
  // Captured-shaped excerpt of a Prometheus 2.x self-scrape body: declared
  // series + label lines + a histogram (noise tolerance) + Go runtime lines.
  const body = [
    '# HELP prometheus_build_info A metric with a constant \'1\' value labeled by version, revision, branch, and goversion from which Prometheus was built.',
    '# TYPE prometheus_build_info gauge',
    'prometheus_build_info{branch="HEAD",goversion="go1.22.6",revision="d65d38b",version="2.54.1"} 1',
    '# HELP prometheus_engine_queries The current number of queries being executed by the query engine at this instant.',
    '# TYPE prometheus_engine_queries gauge',
    'prometheus_engine_queries 3',
    '# HELP prometheus_tsdb_head_series The current number of active time series.',
    '# TYPE prometheus_tsdb_head_series gauge',
    'prometheus_tsdb_head_series 15234',
    '# HELP prometheus_tsdb_head_chunks The current number of chunks in the head block.',
    '# TYPE prometheus_tsdb_head_chunks gauge',
    'prometheus_tsdb_head_chunks 48210',
    '# TYPE prometheus_http_request_duration_seconds histogram',
    'prometheus_http_request_duration_seconds_bucket{handler="/api/v1/query",le="0.001"} 12',
    'prometheus_http_request_duration_seconds_sum{handler="/api/v1/query"} 4.213',
    'prometheus_http_request_duration_seconds_count{handler="/api/v1/query"} 145',
    'go_goroutines 87',
    'process_open_fds 64',
  ].join('\n');

  it('extracts exactly the declared series from a realistic body', () => {
    expect(extractMetrics(body, fieldsOf('prometheus'))).toEqual({
      prometheus_tsdb_head_series: 15234,
      prometheus_tsdb_head_chunks: 48210,
      prometheus_engine_queries: 3,
    });
  });
});

describe('grafana /metrics fixture extraction', () => {
  // Captured-shaped Grafana 11.x excerpt: Go runtime series (runtime-stable
  // per the plan matrix) + churny grafana_* series that must NOT be extracted.
  const body = [
    '# TYPE go_goroutines gauge',
    'go_goroutines 102',
    '# TYPE process_open_fds gauge',
    'process_open_fds 57',
    '# HELP grafana_build_info Information metric about currently running Grafana.',
    '# TYPE grafana_build_info gauge',
    'grafana_build_info{buildCommit="1596a46",buildVersion="11.2.0"} 1',
    '# TYPE grafana_alerting_result_total counter',
    'grafana_alerting_result_total{level="alerting",eval_time="2026-12-22T19:00:00Z"} 0',
    'grafana_alerting_result_total{level="ok",eval_time="2026-12-22T19:00:00Z"} 148',
  ].join('\n');

  it('extracts the runtime-stable series only', () => {
    expect(extractMetrics(body, fieldsOf('grafana'))).toEqual({
      go_goroutines: 102,
      process_open_fds: 57,
    });
  });
});

describe('vaultwarden (Bitwarden) — health-only, no fabricated metrics', () => {
  it('carries exactly the /alive http health check (source: the image\'s own docker/healthcheck.sh)', () => {
    const p = byId('vaultwarden')!;
    expect(p.healthChecks).toEqual([
      { type: 'http', url: 'http://{ip}:{port}/alive', expectStatus: 200 },
    ]);
  });

  it('ships empty metrics — verified against upstream main 2026-12 (no native metrics surface)', () => {
    const p = byId('vaultwarden')!;
    expect(p.metrics).toEqual([]);
    expect(parseMetricDecls(JSON.stringify(p.metrics))).toEqual([]);
  });
});