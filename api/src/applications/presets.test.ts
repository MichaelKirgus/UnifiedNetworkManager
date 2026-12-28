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
import { parseHealthChecks } from './health';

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

describe('tier-2 exec declarations (app-metrics-support Task 4)', () => {
  const TIER2 = ['redis', 'postgres', 'mysql', 'mariadb', 'mongo'];

  const execDeclOf = (id: string): Extract<AppMetricDecl, { type: 'exec' }> => {
    const decls = byId(id)!.metrics as AppMetricDecl[];
    expect(decls).toHaveLength(1);
    expect(decls[0]!.type).toBe('exec');
    return decls[0] as Extract<AppMetricDecl, { type: 'exec' }>;
  };

  const execFieldsOf = (id: string): MetricField[] => execDeclOf(id).fields;

  it('ships the mongo profile (matcher ^mongo$) with a health check', () => {
    expect(byId('mongo')).toBeDefined();
    expect(matchProfile('mongo:7', BUILTIN_PROFILES)?.id).toBe('mongo');
    expect(matchProfile('mongo', BUILTIN_PROFILES)?.id).toBe('mongo');
    expect(byId('mongo')!.healthChecks.length).toBeGreaterThan(0);
  });

  it('all five tier-2 profiles round-trip through parseMetricDecls without drops', () => {
    for (const id of TIER2) {
      const p = byId(id)!;
      expect(p.metrics.length).toBeGreaterThan(0);
      expect(parseMetricDecls(JSON.stringify(p.metrics))).toEqual(p.metrics);
    }
  });

  it('redis uses regex fields on INFO key:value text; the DBs use jsonPath fields on JSON output', () => {
    expect(execFieldsOf('redis').map((f) => f.name)).toEqual([
      'used_memory',
      'connected_clients',
      'instantaneous_ops_per_sec',
      'keyspace_hits',
      'keyspace_misses',
    ]);
    expect(execFieldsOf('redis').every((f) => f.regex && !f.jsonPath)).toBe(true);
    expect(execFieldsOf('postgres').map((f) => f.jsonPath)).toEqual([
      'xact_commit',
      'xact_rollback',
      'tuples_fetched',
      'blks_hit',
      'blks_read',
    ]);
    for (const id of ['mysql', 'mariadb']) {
      expect(execFieldsOf(id).map((f) => f.jsonPath)).toEqual([
        'threads_connected',
        'threads_running',
        'questions',
        'uptime',
      ]);
    }
    expect(execFieldsOf('mongo').map((f) => f.jsonPath)).toEqual([
      'current_connections',
      'resident_mb',
      'opcounters_insert',
      'opcounters_query',
      'opcounters_delete',
    ]);
  });

  it('commands are verbatim from the plan matrix (read-only by construction)', () => {
    expect(execDeclOf('redis').command).toEqual(['redis-cli', 'INFO']);
    expect(execDeclOf('postgres').command).toEqual([
      'psql',
      '-U',
      'postgres',
      '-Atc',
      "SELECT json_build_object('xact_commit', sum(xact_commit), 'xact_rollback', sum(xact_rollback), 'tuples_fetched', sum(tuples_fetched), 'blks_hit', sum(blks_hit), 'blks_read', sum(blks_read)) FROM pg_stat_database",
    ]);
    const mysqlCmd =
      'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -Nse "SELECT JSON_OBJECT(\'threads_connected\', MAX(CASE WHEN variable_name=\'Threads_connected\' THEN VARIABLE_VALUE END), \'threads_running\', MAX(CASE WHEN variable_name=\'Threads_running\' THEN VARIABLE_VALUE END), \'questions\', MAX(CASE WHEN variable_name=\'Questions\' THEN VARIABLE_VALUE END), \'uptime\', MAX(CASE WHEN variable_name=\'Uptime\' THEN VARIABLE_VALUE END)) FROM performance_schema.global_status"';
    expect(execDeclOf('mysql').command).toEqual(['sh', '-c', mysqlCmd]);
    // mariadb reuses the mysql command shape verbatim
    expect(execDeclOf('mariadb').command).toEqual(['sh', '-c', mysqlCmd]);
    expect(execDeclOf('mongo').command).toEqual([
      'mongosh',
      '--quiet',
      '--eval',
      'JSON.stringify({current_connections: db.serverStatus().connections.current, resident_mb: db.serverStatus().mem.resident, opcounters_insert: db.serverStatus().opcounters.insert, opcounters_query: db.serverStatus().opcounters.query, opcounters_delete: db.serverStatus().opcounters.delete})',
    ]);
  });
});

describe('redis INFO fixture (key:value text; used_memory must not leak from used_memory_rss/_peak)', () => {
  const body = [
    '# Server',
    'redis_version:7.2.4',
    '# Clients',
    'connected_clients:2',
    '# Stats',
    'instantaneous_ops_per_sec:15',
    'keyspace_hits:12345',
    'keyspace_misses:678',
    '# Memory',
    'used_memory:1234568',
    'used_memory_rss:2345678',
    'used_memory_peak:1200000',
  ].join('\n');

  it('extracts the five declared fields without neighbouring-series leakage', () => {
    const ex = (BUILTIN_PROFILES.find((p) => p.id === 'redis')!.metrics as AppMetricDecl[])[0] as Extract<AppMetricDecl, { type: 'exec' }>;
    expect(extractMetrics(body, ex.fields)).toEqual({
      used_memory: 1234568,
      connected_clients: 2,
      instantaneous_ops_per_sec: 15,
      keyspace_hits: 12345,
      keyspace_misses: 678,
    });
  });
});

describe('postgres json_build_object fixture (psql -Atc single-row JSON)', () => {
  const body = '{"xact_commit":123,"xact_rollback":2,"tuples_fetched":456,"blks_hit":789,"blks_read":10}';

  it('extracts all five jsonPath fields', () => {
    const ex = (BUILTIN_PROFILES.find((p) => p.id === 'postgres')!.metrics as AppMetricDecl[])[0] as Extract<AppMetricDecl, { type: 'exec' }>;
    expect(extractMetrics(body, ex.fields)).toEqual({
      xact_commit: 123,
      xact_rollback: 2,
      tuples_fetched: 456,
      blks_hit: 789,
      blks_read: 10,
    });
  });
});

describe('mysql JSON_OBJECT fixture (JSON_OBJECT values are strings — coerced to numbers)', () => {
  const body = '{"threads_connected":"5","threads_running":"1","questions":"999","uptime":"3600"}';

  it('coerces the string-valued JSON_OBJECT fields', () => {
    const ex = (BUILTIN_PROFILES.find((p) => p.id === 'mysql')!.metrics as AppMetricDecl[])[0] as Extract<AppMetricDecl, { type: 'exec' }>;
    expect(extractMetrics(body, ex.fields)).toEqual({
      threads_connected: 5,
      threads_running: 1,
      questions: 999,
      uptime: 3600,
    });
  });
});

describe('mongo JSON.stringify fixture (mongosh --eval)', () => {
  const body = '{"current_connections":3,"resident_mb":64.5,"opcounters_insert":10,"opcounters_query":200,"opcounters_delete":1}';

  it('extracts all five fields incl. the float resident_mb', () => {
    const ex = (BUILTIN_PROFILES.find((p) => p.id === 'mongo')!.metrics as AppMetricDecl[])[0] as Extract<AppMetricDecl, { type: 'exec' }>;
    expect(extractMetrics(body, ex.fields)).toEqual({
      current_connections: 3,
      resident_mb: 64.5,
      opcounters_insert: 10,
      opcounters_query: 200,
      opcounters_delete: 1,
    });
  });
});

describe('fork image matchers (2026-12 survey)', () => {
  // 2026-12 prod survey: valkey (redis fork) and timescaledb (postgres
  // extension image) were running unprofiled. Basename matchers —
  // the matcher regex sources are tested against the normalized ref AND its basename.
  it('matches fork images to their upstream profiles (2026-12 survey)', () => {
    expect(matchProfile('docker.io/valkey/valkey:9-alpine', BUILTIN_PROFILES)?.id).toBe('redis');
    expect(matchProfile('timescale/timescaledb:2.21.1-pg17', BUILTIN_PROFILES)?.id).toBe('postgres');
  });
});

describe('matches batch-1 prod image refs (2026-12 survey)', () => {
  // missing-app-profiles Task 2: ten health-only profiles. The refs are the
  // exact prod image refs from the 2026-12 survey; each must resolve to its
  // new profile and not to a pre-existing one.
  const batch1: [string, string][] = [
    ['docker.litellm.ai/berriai/litellm:latest', 'litellm'],
    ['matrixdotorg/synapse:latest', 'synapse'],
    ['ghcr.io/home-assistant/home-assistant:stable', 'homeassistant'],
    ['ghcr.io/paperless-ngx/paperless-ngx:3.6.0', 'paperlessngx'],
    ['lscr.io/linuxserver/plex:latest', 'plex'],
    ['ghcr.io/ggml-org/llama.cpp:server', 'llamacpp'],
    ['lscr.io/linuxserver/librespeed:latest', 'librespeed'],
    ['drakkan/sftpgo:latest', 'sftpgo'],
    ['zabbix/zabbix-server-pgsql:7.4.11-alpine', 'zabbixserver'],
    ['zabbix/zabbix-web-nginx-pgsql:7.4.11-alpine', 'zabbixweb'],
  ];
  it.each(batch1)('matches %s → %s', (ref, id) => {
    expect(matchProfile(ref, BUILTIN_PROFILES)?.id).toBe(id);
  });
});

describe('batch-1 health declarations round-trip through parseHealthChecks', () => {
  // The worker persists healthChecks as JSON and re-reads them with
  // parseHealthChecks (which silently drops malformed entries) — a
  // declaration that doesn't survive the round-trip would vanish in prod.
  const batch1Ids = [
    'litellm',
    'synapse',
    'homeassistant',
    'paperlessngx',
    'plex',
    'llamacpp',
    'librespeed',
    'sftpgo',
    'zabbixserver',
    'zabbixweb',
  ];
  it.each(batch1Ids)('%s healthChecks deep-equal their JSON round-trip', (id) => {
    const profile = byId(id);
    expect(profile).toBeDefined();
    const checks = profile!.healthChecks;
    expect(checks.length).toBeGreaterThan(0);
    expect(parseHealthChecks(JSON.stringify(checks))).toEqual(checks);
  });
});

// missing-app-profiles Task 3 (batch-2): the exact prod image refs from the
// 2026-12 survey → expected profile id. Module scope (not inside one
// describe) so the round-trip test below DERIVES its id list from this same
// table — Task 2's review flagged the batch-1 hardcoding drift risk.
const batch2: [string, string][] = [
  ['linuxserver/mastodon:latest', 'mastodon'],
  ['ghcr.io/open-webui/open-webui:main-slim', 'openwebui'],
  ['guacamole/guacamole:latest', 'guacamole'],
  ['guacamole/guacd:latest', 'guacd'],
  ['docker.io/apache/tika:3.3.1.0', 'tika'],
  ['docker.io/gotenberg/gotenberg:8.37', 'gotenberg'],
  ['iari/hibiscus-server:latest', 'hibiscus'],
  ['bbilly1/tubearchivist:latest', 'tubearchivist'],
  ['vectorim/element-web:latest', 'elementweb'],
  ['awesometechnologies/synapse-admin:latest', 'synapseadmin'],
  ['dock.mau.dev/maubot/maubot:latest', 'maubot'],
];

describe('matches batch-2 prod image refs (missing-app-profiles Task 3)', () => {
  // Each ref must resolve to its new batch-2 profile — matchProfile returns
  // the FIRST match, so an accidental collision with a pre-existing profile
  // would surface here as the wrong id.
  it.each(batch2)('matches %s → %s', (ref, id) => {
    expect(matchProfile(ref, BUILTIN_PROFILES)?.id).toBe(id);
  });
});

describe('batch-2 health declarations round-trip through parseHealthChecks', () => {
  // Same worker contract as batch-1: healthChecks are persisted as JSON and
  // re-parsed with parseHealthChecks, which silently drops malformed entries.
  const batch2Ids = batch2.map(([, id]) => id);
  it.each(batch2Ids)('%s healthChecks deep-equal their JSON round-trip', (id) => {
    const profile = byId(id);
    expect(profile).toBeDefined();
    const checks = profile!.healthChecks;
    expect(checks.length).toBeGreaterThan(0);
    expect(parseHealthChecks(JSON.stringify(checks))).toEqual(checks);
  });
});

// missing-app-profiles Task 4 (user-dependent profiles): the exact prod image
// refs from the 2026-12 survey → expected profile id. Module scope (not inside
// one describe) so the round-trip test below DERIVES its id list from this same
// table — batch-1's hardcoded second id list was a Task-2 review finding.
const task4: [string, string][] = [
  ['ghcr.io/michaelkirgus/easyreservation/backend:latest', 'easyreservation'],
  ['ghcr.io/michaelkirgus/easyreservation/frontend:latest', 'easyreservation'],
  ['nousresearch/hermes-agent:latest', 'hermesagent'],
  ['ghcr.io/bitwarden/lite:latest', 'bitwardenlite'],
];

describe('matches task-4 user-dependent prod image refs (missing-app-profiles Task 4)', () => {
  // Each ref must resolve to its new profile — matchProfile returns the FIRST
  // match, so an accidental collision with a pre-existing profile would surface
  // here as the wrong id. First-match-wins sanity, both directions: the
  // tier-1/batch-1/batch-2 blocks pin every pre-existing survey ref against
  // the same full table, so a new matcher shadowing an existing profile would
  // fail those tests too.
  it.each(task4)('matches %s → %s', (ref, id) => {
    expect(matchProfile(ref, BUILTIN_PROFILES)?.id).toBe(id);
  });

  it('vaultwarden refs still resolve to vaultwarden — bitwarden lite is a separate profile', () => {
    expect(matchProfile('vaultwarden/server:1.32', BUILTIN_PROFILES)?.id).toBe('vaultwarden');
    expect(matchProfile('vaultwarden', BUILTIN_PROFILES)?.id).toBe('vaultwarden');
  });
});

describe('task-4 health declarations round-trip through parseHealthChecks', () => {
  // Same worker contract as batch-1/batch-2: healthChecks are persisted as
  // JSON and re-parsed with parseHealthChecks, which silently drops malformed
  // entries. Id list DERIVED from the task4 ref/id table (deduped —
  // easyreservation has two refs), never a hardcoded second list.
  const task4Ids = task4.map(([, id]) => id).filter((id, i, all) => all.indexOf(id) === i);
  it.each(task4Ids)('%s healthChecks deep-equal their JSON round-trip', (id) => {
    const profile = byId(id);
    expect(profile).toBeDefined();
    const checks = profile!.healthChecks;
    expect(checks.length).toBeGreaterThan(0);
    expect(parseHealthChecks(JSON.stringify(checks))).toEqual(checks);
  });
});

describe('generic-basename + anchoring guards (missing-app-profiles Task 4)', () => {
  // The easyreservation/bitwardenlite matchers are unanchored ref fragments —
  // the registry path prefix IS the discriminator. Bare basenames that are too
  // generic must NOT match: matchProfile tests each matcher against the
  // normalized ref AND its basename, so a loose matcher like bare `backend`
  // would fire on any image whose basename is backend.
  it.each([
    ['backend', 'easyreservation'],
    ['frontend', 'easyreservation'],
    ['lite', 'bitwardenlite'],
  ])('basename %s does not resolve to %s', (basename, id) => {
    expect(matchProfile(basename, BUILTIN_PROFILES)?.id).not.toBe(id);
  });

  it('^hermes-agent$ does not resolve to hermesagent for hermes-agent-ui', () => {
    expect(matchProfile('hermes-agent-ui', BUILTIN_PROFILES)?.id).not.toBe('hermesagent');
  });
});

// Task 9 (D3): zabbix proxy/agent health profiles — tcp-only on the
// documented ports (registry ExposedPorts verified 2026-12-28: proxy
// 10051/tcp, agent2 10050/tcp + 31999 internal stats).
describe('zabbix proxy/agent profiles', () => {
  it('match production proxy/agent images by basename', () => {
    expect(matchProfile('zabbix/zabbix-proxy-mysql:alpine-7.4.11', BUILTIN_PROFILES)?.id).toBe('zabbixproxy');
    expect(matchProfile('zabbix/zabbix-agent2:alpine-7.4.1', BUILTIN_PROFILES)?.id).toBe('zabbixagent');
    expect(matchProfile('zabbix/zabbix-agent:alpine-7.4.11', BUILTIN_PROFILES)?.id).toBe('zabbixagent');
  });

  it('never shadow the mysql DB backends or the server/web profiles', () => {
    expect(matchProfile('mysql:9.3.0', BUILTIN_PROFILES)?.id).not.toBe('zabbixproxy');
    expect(matchProfile('zabbix/zabbix-server-pgsql:7.4.11-alpine', BUILTIN_PROFILES)?.id).toBe('zabbixserver');
    expect(matchProfile('zabbix/zabbix-web-nginx-pgsql:7.4.11-alpine', BUILTIN_PROFILES)?.id).toBe('zabbixweb');
  });

  it('ship tcp-only checks with literal documented ports', () => {
    expect(BUILTIN_PROFILES.find((p) => p.id === 'zabbixproxy')?.healthChecks)
      .toEqual([{ type: 'tcp', port: 10051 }]);
    expect(BUILTIN_PROFILES.find((p) => p.id === 'zabbixagent')?.healthChecks)
      .toEqual([{ type: 'tcp', port: 10050 }]);
  });
});
