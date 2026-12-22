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

describe('tier-1b profiles + declarations (app-metrics-support Task 3)', () => {
  it('ships caddy, rabbitmq and elasticsearch profiles and matches their images', () => {
    expect(byId('caddy')).toBeDefined();
    expect(byId('rabbitmq')).toBeDefined();
    expect(byId('elasticsearch')).toBeDefined();
    expect(matchProfile('caddy:2.8', BUILTIN_PROFILES)?.id).toBe('caddy');
    expect(matchProfile('rabbitmq:3.13-management', BUILTIN_PROFILES)?.id).toBe('rabbitmq');
    expect(matchProfile('elasticsearch:8.15.0', BUILTIN_PROFILES)?.id).toBe('elasticsearch');
    expect(matchProfile('opensearchproject/opensearch:2.15', BUILTIN_PROFILES)?.id).toBe('elasticsearch');
  });

  it('tier-1b declarations round-trip through parseMetricDecls without drops', () => {
    for (const id of ['traefik', 'nginx', 'apache', 'caddy', 'rabbitmq', 'elasticsearch']) {
      const p = byId(id)!;
      expect(p.metrics.length).toBeGreaterThan(0);
      expect(parseMetricDecls(JSON.stringify(p.metrics))).toEqual(p.metrics);
    }
  });

  it('existing profiles keep their original health checks (metrics added alongside)', () => {
    expect(byId('nginx')!.healthChecks).toEqual([{ type: 'tcp', port: 80 }]);
    expect(byId('apache')!.healthChecks).toEqual([{ type: 'tcp', port: 80 }]);
    expect(byId('traefik')!.healthChecks).toEqual([{ type: 'tcp', port: 80 }]);
  });

  it('new profiles satisfy the builtin invariant (>=1 health check)', () => {
    expect(byId('caddy')!.healthChecks.length).toBeGreaterThan(0);
    expect(byId('rabbitmq')!.healthChecks.length).toBeGreaterThan(0);
    expect(byId('elasticsearch')!.healthChecks.length).toBeGreaterThan(0);
  });
});

describe('nginx stub_status fixture (format verified against ngx_http_stub_status_module.c)', () => {
  const body = [
    'Active connections: 291 ',
    'server accepts handled requests',
    ' 7588258 7588258 12110796 ',
    'Reading: 0 Writing: 4 Waiting: 287 ',
  ].join('\n');

  it('extracts all seven stub_status numbers', () => {
    expect(extractMetrics(body, fieldsOf('nginx'))).toEqual({
      active_connections: 291,
      accepts: 7588258,
      handled: 7588258,
      requests: 12110796,
      reading: 0,
      writing: 4,
      waiting: 287,
    });
  });
});

describe('apache mod_status ?auto fixture (format verified against modules/generators/mod_status.c)', () => {
  const body = [
    'ServerVersion: Apache/2.4.62 (Debian)',
    'ServerMPM:     event',
    'ThreadsPerChild: 25',
    'BusyWorkers: 1',
    'GracefulWorkers: 0',
    'IdleWorkers: 24',
    'Total Accesses: 7588258',
    'Total kBytes: 789012',
    'CPULoad: .123456',
    'Uptime: 3600',
    'ReqPerSec: 3.21',
    'BytesPerSec: 45678.9',
    'BytesPerReq: 14231.1',
  ].join('\n');

  it('extracts busy/idle workers and request rate (ReqPerSec, not requests_per_sec)', () => {
    expect(extractMetrics(body, fieldsOf('apache'))).toEqual({
      busy_workers: 1,
      idle_workers: 24,
      req_per_sec: 3.21,
    });
  });
});

describe('traefik /metrics fixture (label-free series only — names verified against doc.traefik.io)', () => {
  const body = [
    '# HELP traefik_config_reloads_total Number of configuration reloads.',
    '# TYPE traefik_config_reloads_total counter',
    'traefik_config_reloads_total 7',
    '# TYPE traefik_open_connections gauge',
    'traefik_open_connections{entrypoint="web",protocol="http"} 3',
    'traefik_entrypoint_requests_total{code="200",entrypoint="web",method="GET",protocol="http"} 42',
  ].join('\n');

  it('extracts only the label-free counter (labelled series cannot be aggregated by the one-value model)', () => {
    expect(extractMetrics(body, fieldsOf('traefik'))).toEqual({
      traefik_config_reloads_total: 7,
    });
  });
});

describe('caddy /metrics fixture (metric verified against caddyserver.com/docs/metrics)', () => {
  const body = [
    '# TYPE caddy_http_requests_in_flight gauge',
    'caddy_http_requests_in_flight{server="srv0"} 2',
    'caddy_http_requests_total{handler="file_server",server="srv0"} 148',
  ].join('\n');

  it('extracts the in-flight gauge (first server series — single-server homelab = honest)', () => {
    expect(extractMetrics(body, fieldsOf('caddy'))).toEqual({
      caddy_http_requests_in_flight: 2,
    });
  });
});

describe('rabbitmq /metrics fixture (names verified against rabbitmq-server deps/rabbitmq_prometheus/metrics.md)', () => {
  const body = [
    '# TYPE rabbitmq_queue_messages gauge',
    'rabbitmq_queue_messages{queue="orders",vhost="/"} 12',
    'rabbitmq_queue_messages_ready{queue="orders",vhost="/"} 8',
    'rabbitmq_queue_messages_unacked{queue="orders",vhost="/"} 4',
    'rabbitmq_queue_messages{queue="invoices",vhost="/"} 3',
  ].join('\n');

  it('extracts the queue trio (first match per series — per-queue caveat documented)', () => {
    expect(extractMetrics(body, fieldsOf('rabbitmq'))).toEqual({
      rabbitmq_queue_messages: 12,
      rabbitmq_queue_messages_ready: 8,
      rabbitmq_queue_messages_unacked: 4,
    });
  });
});

describe('elasticsearch _nodes/stats fixture (field names verified against the official 8.x reference)', () => {
  const body = JSON.stringify({
    _nodes: { total: 1, successful: 1, failed: 0 },
    nodes: {
      abc123: {
        name: 'es01',
        os: { mem: { total_in_bytes: 1073741824, free_in_bytes: 536870912, used_percent: 50.0 } },
        jvm: { mem: { heap_used_in_bytes: 268435456, heap_used_percent: 45, heap_committed_in_bytes: 536870912 } },
      },
    },
  });

  it('extracts heap + os memory percentages (quote-anchored regexes never cross-match heap_used_percent)', () => {
    expect(extractMetrics(body, fieldsOf('elasticsearch'))).toEqual({
      heap_used_percent: 45,
      mem_used_percent: 50,
    });
  });
});