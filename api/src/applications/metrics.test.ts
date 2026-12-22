/**
 * Plan 3b Task 2 — app metric declaration parsing + value extraction.
 * Pure functions; malformed input is dropped, never thrown (house pattern:
 * parseHealthChecks in health.ts).
 */
import {
  parseMetricDecls,
  extractMetrics,
  expandMetricDecls,
  DEFAULT_METRIC_TIMEOUT_MS,
  type AppMetricDecl,
  type MetricField,
} from './metrics';

describe('parseMetricDecls (Plan 3b Task 2)', () => {
  it('keeps valid http and exec declarations', () => {
    const raw = JSON.stringify([
      { type: 'http', url: 'http://host:8080/metrics', fields: [{ name: 'up', jsonPath: 'status' }], timeoutMs: 3000 },
      { type: 'exec', command: ['sh', '-c', 'echo 42'], fields: [{ name: 'n', regex: '(\\d+)' }] },
    ]);
    const decls = parseMetricDecls(raw);
    expect(decls).toHaveLength(2);
    expect(decls[0]).toMatchObject({ type: 'http', url: 'http://host:8080/metrics', timeoutMs: 3000 });
    expect(decls[1]).toMatchObject({ type: 'exec', command: ['sh', '-c', 'echo 42'] });
  });

  it('drops entries with unknown type, missing/empty fields, bad url/command', () => {
    const raw = JSON.stringify([
      { type: 'bogus', url: 'http://x', fields: [{ name: 'a', jsonPath: 'a' }] },
      { type: 'http', url: 'http://x' },
      { type: 'http', url: 'http://x', fields: [] },
      { type: 'http', url: '', fields: [{ name: 'a', jsonPath: 'a' }] },
      { type: 'exec', command: [], fields: [{ name: 'a', jsonPath: 'a' }] },
      { type: 'exec', command: ['ok'], fields: [{ name: 'a', jsonPath: 'a' }] },
    ]);
    expect(parseMetricDecls(raw)).toHaveLength(1);
  });

  it('drops malformed fields (no name, no extractor, invalid regex) but keeps the entry if any field survives', () => {
    const raw = JSON.stringify([
      {
        type: 'http',
        url: 'http://x',
        fields: [
          { jsonPath: 'a' }, // no name
          { name: 'b' }, // no jsonPath/regex
          { name: 'c', regex: '(unclosed' }, // invalid regex
          { name: 'd', jsonPath: 'd', unit: 'req/s' }, // good
        ],
      },
    ]);
    const decls = parseMetricDecls(raw);
    expect(decls).toHaveLength(1);
    expect(decls[0]!.fields).toEqual([{ name: 'd', jsonPath: 'd', unit: 'req/s' }]);
  });

  it('drops the entry when no field survives', () => {
    const raw = JSON.stringify([
      { type: 'http', url: 'http://x', fields: [{ jsonPath: 'a' }, { name: 'b' }] },
    ]);
    expect(parseMetricDecls(raw)).toEqual([]);
  });

  it('returns [] for non-array or non-JSON raw', () => {
    expect(parseMetricDecls('not json')).toEqual([]);
    expect(parseMetricDecls('{"type":"http"}')).toEqual([]);
    expect(parseMetricDecls('')).toEqual([]);
    expect(parseMetricDecls('null')).toEqual([]);
  });

  it('ignores a bad timeoutMs but keeps the entry (default applies downstream)', () => {
    const raw = JSON.stringify([
      { type: 'http', url: 'http://x', fields: [{ name: 'a', jsonPath: 'a' }], timeoutMs: 'fast' },
      { type: 'http', url: 'http://x', fields: [{ name: 'a', jsonPath: 'a' }], timeoutMs: -5 },
    ]);
    const decls = parseMetricDecls(raw);
    expect(decls).toHaveLength(2);
    expect(decls[0]!.timeoutMs).toBeUndefined();
    expect(decls[1]!.timeoutMs).toBeUndefined();
  });
});

describe('extractMetrics (Plan 3b Task 2)', () => {
  const f = (over: Partial<MetricField>): MetricField => ({ name: 'm', ...over });

  it('extracts jsonPath dot-walk values (simple and nested)', () => {
    const body = JSON.stringify({ status: 1, nginx: { connections_active: 42 } });
    expect(extractMetrics(body, [f({ name: 'status', jsonPath: 'status' }), f({ name: 'active', jsonPath: 'nginx.connections_active' })])).toEqual({
      status: 1,
      active: 42,
    });
  });

  it('skips jsonPath misses and non-finite/non-numeric JSON values', () => {
    const body = JSON.stringify({ a: 'NaNish', b: null, c: true, d: [1], e: 7 });
    const out = extractMetrics(body, [
      f({ name: 'miss', jsonPath: 'nope' }),
      f({ name: 'bool', jsonPath: 'c' }),
      f({ name: 'null', jsonPath: 'b' }),
      f({ name: 'arr', jsonPath: 'd' }),
      f({ name: 'nested-miss', jsonPath: 'e.deeper' }),
      f({ name: 'good', jsonPath: 'e' }),
    ]);
    expect(out).toEqual({ good: 7 });
  });

  it('coerces numeric strings from JSON', () => {
    const body = JSON.stringify({ n: '42', bad: 'abc', empty: '' });
    const out = extractMetrics(body, [
      f({ name: 'n', jsonPath: 'n' }),
      f({ name: 'bad', jsonPath: 'bad' }),
      f({ name: 'empty', jsonPath: 'empty' }),
    ]);
    expect(out).toEqual({ n: 42 });
  });

  it('extracts regex capture groups, falling back to the whole match', () => {
    const body = 'nginx_connections_active 42\nother 7';
    const out = extractMetrics(body, [
      f({ name: 'active', regex: 'nginx_connections_active (\\d+)' }),
      f({ name: 'other', regex: 'other (\\d+)' }),
      f({ name: 'miss', regex: 'nothing_matches' }),
    ]);
    expect(out).toEqual({ active: 42, other: 7 });
  });

  it('uses the whole match when the regex has no capture group', () => {
    const body = '42 units';
    const out = extractMetrics(body, [f({ name: 'whole', regex: '^\\d+' })]);
    expect(out).toEqual({ whole: 42 });
  });

  it('handles empty/malformed bodies without throwing', () => {
    expect(extractMetrics('', [f({ jsonPath: 'a' })])).toEqual({});
    expect(extractMetrics('not json', [f({ jsonPath: 'a.b' })])).toEqual({});
    expect(extractMetrics('', [f({ regex: '(\\d+)' })])).toEqual({});
    expect(extractMetrics('ok', [])).toEqual({});
  });

  it('keeps good fields when siblings fail (mixed payload)', () => {
    const body = JSON.stringify({ good: 3, bad: 'x' });
    const out = extractMetrics(body, [
      f({ name: 'g', jsonPath: 'good' }),
      f({ name: 'b', jsonPath: 'bad' }),
      f({ name: 'r', regex: 'good\\D*(\\d+)' }),
    ]);
    expect(out).toEqual({ g: 3, r: 3 });
  });
});

describe('DEFAULT_METRIC_TIMEOUT_MS', () => {
  it('mirrors the health-check default (5s)', () => {
    expect(DEFAULT_METRIC_TIMEOUT_MS).toBe(5_000);
  });
});

describe('expandMetricDecls (Task 1 — {ip}/{port} target substitution)', () => {
  const httpDecl = (url: string): AppMetricDecl => ({
    type: 'http',
    url,
    fields: [{ name: 'm', jsonPath: 'm' }],
  });
  const execDecl: AppMetricDecl = {
    type: 'exec',
    command: ['redis-cli', 'INFO'],
    fields: [{ name: 'n', regex: '(\\d+)' }],
  };

  it('substitutes {ip}/{port} in http urls from the target', () => {
    const out = expandMetricDecls([httpDecl('http://{ip}:{port}/metrics')], {
      ips: ['10.0.0.5'],
      ports: ['9090'],
    });
    expect(out).toEqual([
      { type: 'http', url: 'http://10.0.0.5:9090/metrics', fields: [{ name: 'm', jsonPath: 'm' }] },
    ]);
  });

  it('drops placeholder decls when the target is null, warning once per dropped decl', () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const out = expandMetricDecls([httpDecl('http://{ip}:{port}/metrics')], null);
      expect(out).toEqual([]);
      expect(warn).toHaveBeenCalledTimes(1);
    } finally {
      warn.mockRestore();
    }
  });

  it('keeps static-url http decls when the target is null (no substitution needed)', () => {
    const out = expandMetricDecls([httpDecl('http://static-host:8080/m')], null);
    expect(out).toHaveLength(1);
    expect((out[0] as Extract<AppMetricDecl, { type: 'http' }>).url).toBe('http://static-host:8080/m');
  });

  it('passes exec decls through untouched (target-agnostic)', () => {
    expect(expandMetricDecls([execDecl], null)).toEqual([execDecl]);
    expect(expandMetricDecls([execDecl], { ips: ['1.2.3.4'], ports: ['80'] })).toEqual([execDecl]);
  });

  it('drops only the placeholder decls — static and exec siblings survive (target null)', () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const out = expandMetricDecls(
        [httpDecl('http://{ip}/m'), httpDecl('http://static/m'), execDecl],
        null,
      );
      expect(out).toHaveLength(2);
      expect(warn).toHaveBeenCalledTimes(1);
    } finally {
      warn.mockRestore();
    }
  });
});

// Type-level pin: AppMetricDecl is a discriminated union.
const _decl: AppMetricDecl = { type: 'http', url: 'u', fields: [] };
void _decl;