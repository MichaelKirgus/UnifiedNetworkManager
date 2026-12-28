/**
 * securitySuppressions pure core — validation + matcher (plan Task 2).
 * The Review-Focus pins that live in the pure layer land here:
 *  #1 kinds-only rule rejected
 *  #2 IOC kinds exempt unless the rule opts in
 *  #4 dst-scoped rules never match port-scan rows (dstIp null)
 *  #5 non-canonical v6 input matches via CIDR containment
 * plus the SUPPRESSION_KINDS parity guard against FLOW_SECURITY_KINDS.
 * The db-mocked section below covers Task 4 (cache/CRUD/reconcile).
 */

import { readFileSync } from 'fs';
import { resolve } from 'path';
import {
  SUPPRESSION_KINDS,
  findSuppression,
  validateSuppressionInput,
  type SuppressionRule,
  type SuppressibleFinding,
} from './securitySuppressions';

// ── Task 4: db-backed surface (cache / CRUD / reconcile) ─────────────────
// The db module is mocked for the WHOLE file — the pure functions above never
// touch it, and the factory carries the one named export the module imports.
jest.mock('./db', () => ({ pool: { query: jest.fn() } }));
jest.mock('uuid', () => ({ v4: () => 'aaaa0000-0000-4000-8000-000000000001' }));

import { pool } from './db';
import {
  createSuppression,
  deleteSuppression,
  getActiveSuppressions,
  listSuppressions,
  mapSuppressionRow,
  reconcileSuppressions,
  reloadSuppressions,
  resolveDeviceTags,
  updateSuppression,
} from './securitySuppressions';

const mockQuery = pool.query as unknown as jest.Mock;

// The mock accumulates calls across tests — every test starts from a clean slate.
beforeEach(() => {
  mockQuery.mockClear();
});

const mkRule = (over: Partial<SuppressionRule> = {}): SuppressionRule => ({
  id: 'r1',
  name: 'rule',
  enabled: true,
  deviceId: null,
  deviceTag: null,
  srcIp: null,
  srcCidr: null,
  dstIp: null,
  dstCidr: null,
  hostname: null,
  kinds: [],
  includeIocHits: false,
  note: '',
  createdAt: '2026-12-28T00:00:00.000Z',
  updatedAt: '2026-12-28T00:00:00.000Z',
  ...over,
});

const mkFinding = (over: Partial<SuppressibleFinding> = {}): SuppressibleFinding => ({
  kind: 'beacon',
  srcIp: '10.116.2.3',
  dstIp: '10.20.30.40',
  deviceId: null,
  context: {},
  ...over,
});

describe('validateSuppressionInput', () => {
  it('accepts a minimal valid rule (one identity dimension; defaults filled)', () => {
    const r = validateSuppressionInput({ name: 'snowflake05', srcIp: '10.116.2.3' });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.rule.kinds).toEqual([]);
      expect(r.rule.enabled).toBe(true);
      expect(r.rule.includeIocHits).toBe(false);
      expect(r.rule.note).toBe('');
    }
  });

  it('trims name, dimensions and note', () => {
    const r = validateSuppressionInput({ name: '  tor relays  ', srcCidr: ' 10.100.2.0/24 ', note: '  known good  ' });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.rule.name).toBe('tor relays');
      expect(r.rule.srcCidr).toBe('10.100.2.0/24');
      expect(r.rule.note).toBe('known good');
    }
  });

  it('rejects empty/missing name', () => {
    expect(validateSuppressionInput({ name: '   ', srcIp: '10.0.0.1' }).ok).toBe(false);
    expect(validateSuppressionInput({} as never).ok).toBe(false);
  });

  it('rejects a name over 200 characters', () => {
    expect(validateSuppressionInput({ name: 'x'.repeat(201), srcIp: '10.0.0.1' }).ok).toBe(false);
  });

  it('REJECTS a kinds-only rule — no identity dimension (Review Focus #1)', () => {
    const r = validateSuppressionInput({ name: 'all beacons', kinds: ['beacon'] });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(/identity dimension/i);
  });

  it('rejects unknown kinds, naming the offender', () => {
    const r = validateSuppressionInput({ name: 'x', srcIp: '10.0.0.1', kinds: ['beacon', 'nope'] });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(/nope/);
  });

  it('rejects invalid srcIp / dstIp', () => {
    expect(validateSuppressionInput({ name: 'x', srcIp: 'not-an-ip' }).ok).toBe(false);
    expect(validateSuppressionInput({ name: 'x', dstIp: '10.0.0.999' }).ok).toBe(false);
  });

  it('rejects invalid CIDRs (v4 over-range, v6 over-range, missing prefix)', () => {
    expect(validateSuppressionInput({ name: 'x', srcCidr: '10.0.0.0/33' }).ok).toBe(false);
    expect(validateSuppressionInput({ name: 'x', dstCidr: '2001:db8::/129' }).ok).toBe(false);
    expect(validateSuppressionInput({ name: 'x', srcCidr: '10.0.0.0' }).ok).toBe(false);
  });

  it('accepts valid v4 and v6 CIDRs', () => {
    expect(validateSuppressionInput({ name: 'x', srcCidr: '10.0.0.0/8' }).ok).toBe(true);
    expect(validateSuppressionInput({ name: 'x', srcCidr: '2001:db8::/32' }).ok).toBe(true);
  });

  it('caps the note length', () => {
    expect(validateSuppressionInput({ name: 'x', srcIp: '10.0.0.1', note: 'n'.repeat(2001) }).ok).toBe(false);
  });

  it('normalizes empty-string dimensions to null', () => {
    const r = validateSuppressionInput({ name: 'x', srcIp: '10.0.0.1', hostname: '   ', deviceId: '' });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.rule.hostname).toBeNull();
      expect(r.rule.deviceId).toBeNull();
    }
  });

  it('honors explicit enabled/includeIocHits', () => {
    const r = validateSuppressionInput({ name: 'x', srcIp: '10.0.0.1', enabled: false, includeIocHits: true });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.rule.enabled).toBe(false);
      expect(r.rule.includeIocHits).toBe(true);
    }
  });
});

describe('findSuppression — matching semantics', () => {
  it('matches an empty-kinds rule against any kind', () => {
    expect(findSuppression(mkFinding({ kind: 'beacon' }), [mkRule({ srcIp: '10.116.2.3' })], null)?.id).toBe('r1');
  });

  it('respects the kinds filter', () => {
    const rules = [mkRule({ srcIp: '10.116.2.3', kinds: ['new-destination'] })];
    expect(findSuppression(mkFinding({ kind: 'beacon' }), rules, null)).toBeNull();
    expect(findSuppression(mkFinding({ kind: 'new-destination' }), rules, null)?.id).toBe('r1');
  });

  it('skips disabled rules', () => {
    expect(findSuppression(mkFinding(), [mkRule({ srcIp: '10.116.2.3', enabled: false })], null)).toBeNull();
  });

  it('EXEMPTS IOC kinds unless the rule opts in (Review Focus #2)', () => {
    const rules = [mkRule({ srcCidr: '10.0.0.0/8' })];
    expect(findSuppression(mkFinding({ kind: 'ioc-hit' }), rules, null)).toBeNull();
    expect(findSuppression(mkFinding({ kind: 'dns-ioc-hit' }), rules, null)).toBeNull();
    expect(
      findSuppression(mkFinding({ kind: 'ioc-hit' }), [mkRule({ srcCidr: '10.0.0.0/8', includeIocHits: true })], null)?.id,
    ).toBe('r1');
    // non-IOC kinds match the same rule without opt-in
    expect(findSuppression(mkFinding({ kind: 'beacon' }), rules, null)?.id).toBe('r1');
  });

  it('ANDs dimensions: deviceId + srcIp both required', () => {
    const rules = [mkRule({ deviceId: 'dev1', srcIp: '10.116.2.3' })];
    expect(findSuppression(mkFinding({ deviceId: 'dev1', srcIp: '10.116.2.3' }), rules, null)?.id).toBe('r1');
    expect(findSuppression(mkFinding({ deviceId: 'dev2', srcIp: '10.116.2.3' }), rules, null)).toBeNull();
    expect(findSuppression(mkFinding({ deviceId: 'dev1', srcIp: '10.9.9.9' }), rules, null)).toBeNull();
  });

  it('deviceTag matches against the resolved tag list; a null list never matches', () => {
    const rules = [mkRule({ deviceTag: 'tor-relay' })];
    expect(findSuppression(mkFinding(), rules, ['tor-relay', 'other'])?.id).toBe('r1');
    expect(findSuppression(mkFinding(), rules, ['other'])).toBeNull();
    expect(findSuppression(mkFinding(), rules, null)).toBeNull();
  });

  it('srcIp matches via CIDR containment — non-canonical v6 input (Review Focus #5)', () => {
    const rules = [mkRule({ srcIp: '2001:0DB8::1' })];
    expect(findSuppression(mkFinding({ srcIp: '2001:db8::1' }), rules, null)?.id).toBe('r1');
  });

  it('dst dimensions require a non-null dstIp — port-scan rows never match (Review Focus #4)', () => {
    const rules = [mkRule({ dstCidr: '10.20.0.0/16' })];
    expect(findSuppression(mkFinding({ dstIp: null }), rules, null)).toBeNull();
    expect(findSuppression(mkFinding({ dstIp: '10.20.30.40' }), rules, null)?.id).toBe('r1');
  });

  it('hostname matches context.hostname or context.srcHostname, case-insensitively', () => {
    const rules = [mkRule({ hostname: 'snowflake05' })];
    expect(findSuppression(mkFinding({ context: { hostname: 'Snowflake05' } }), rules, null)?.id).toBe('r1');
    expect(findSuppression(mkFinding({ context: { srcHostname: 'snowflake05' } }), rules, null)?.id).toBe('r1');
    expect(findSuppression(mkFinding({ context: {} }), rules, null)).toBeNull();
  });

  it('hostname also matches dnsSecurity context.client (dga / dns-tunnel rows)', () => {
    const rules = [mkRule({ hostname: 'laptop-13' })];
    expect(
      findSuppression(mkFinding({ kind: 'dga', srcIp: null, dstIp: null, context: { client: 'Laptop-13', domain: 'x' } }), rules, null)?.id,
    ).toBe('r1');
    expect(
      findSuppression(mkFinding({ kind: 'dns-tunnel', srcIp: null, dstIp: null, context: { client: '10.0.0.5' } }), rules, null),
    ).toBeNull();
  });

  it('first matching rule in array order wins', () => {
    const rules = [
      mkRule({ id: 'first', srcCidr: '10.0.0.0/8' }),
      mkRule({ id: 'second', srcCidr: '10.116.0.0/16' }),
    ];
    expect(findSuppression(mkFinding(), rules, null)?.id).toBe('first');
  });

  it('returns null with no rules', () => {
    expect(findSuppression(mkFinding(), [], null)).toBeNull();
  });
});

describe('SUPPRESSION_KINDS parity guard', () => {
  it('mirrors FLOW_SECURITY_KINDS element-for-element', () => {
    const src = readFileSync(resolve(__dirname, 'workers/flowSecurity.ts'), 'utf8');
    const m = src.match(/export const FLOW_SECURITY_KINDS = \[([^\]]+)\]/);
    expect(m).not.toBeNull();
    const apiKinds = (m as RegExpMatchArray)[1].split(',').map((s) => s.trim().replace(/^'|'$/g, ''));
    expect([...SUPPRESSION_KINDS]).toEqual(apiKinds);
  });
});

// ── Task 4: cache + CRUD + reconcile (db-mocked) ──────────────────────────

const ruleRow = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: 'r1',
  name: 'Tor relays',
  enabled: true,
  device_id: null,
  device_tag: null,
  src_ip: null,
  src_cidr: null,
  dst_ip: null,
  dst_cidr: null,
  hostname: null,
  kinds: '["beacon"]',
  include_ioc_hits: false,
  note: '',
  created_at: '2026-12-28T00:00:00.000Z',
  updated_at: '2026-12-28T00:00:00.000Z',
  ...over,
});

const findingRow = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: 'f1',
  kind: 'beacon',
  srcIp: '10.116.2.3',
  dstIp: null,
  deviceId: null,
  context: '{}',
  suppressedBy: null,
  device_tags: null,
  ...over,
});

interface SqlRoutes {
  rules?: Record<string, unknown>[];
  allRules?: Record<string, unknown>[];
  findings?: Record<string, unknown>[];
  counts?: Record<string, unknown>[];
  deviceTags?: string | null;
  insertRc?: number;
  updateRow?: Record<string, unknown>;
  deleteRc?: number;
}

/** SQL-keyed pool.query mock — routes on statement content, like flowSecurity.test.ts. */
function mockSqlRoutes(routes: SqlRoutes = {}): void {
  mockQuery.mockImplementation((sql: string) => {
    const s = sql.trimStart();
    if (s.startsWith('SELECT') && sql.includes('FROM security_suppressions') && sql.includes('enabled = TRUE')) {
      const rows = routes.rules ?? [];
      return { rows, rowCount: rows.length };
    }
    if (s.startsWith('SELECT') && sql.includes('FROM security_suppressions')) {
      return { rows: routes.allRules ?? routes.rules ?? [], rowCount: 0 };
    }
    if (sql.includes('LEFT JOIN devices')) {
      const rows = routes.findings ?? [];
      return { rows, rowCount: rows.length };
    }
    if (sql.includes('GROUP BY 1')) return { rows: routes.counts ?? [], rowCount: 0 };
    if (sql.includes('SELECT tags FROM devices')) {
      return { rows: routes.deviceTags !== undefined ? [{ tags: routes.deviceTags }] : [], rowCount: 0 };
    }
    if (sql.trimStart().startsWith('INSERT INTO security_suppressions')) {
      return { rows: [], rowCount: routes.insertRc ?? 1 };
    }
    if (sql.trimStart().startsWith('UPDATE security_suppressions')) {
      return { rows: routes.updateRow ? [routes.updateRow] : [], rowCount: 0 };
    }
    if (sql.trimStart().startsWith('DELETE FROM security_suppressions')) {
      return { rows: [], rowCount: routes.deleteRc ?? 1 };
    }
    return { rows: [], rowCount: 0 };
  });
}

describe('mapSuppressionRow', () => {
  it('maps a snake_case row to the camelCase rule and parses the kinds JSON', () => {
    const rule = mapSuppressionRow(ruleRow({ kinds: '["beacon","port-scan"]', src_cidr: '10.116.2.0/24', include_ioc_hits: true }));
    expect(rule).toEqual({
      id: 'r1',
      name: 'Tor relays',
      enabled: true,
      deviceId: null,
      deviceTag: null,
      srcIp: null,
      srcCidr: '10.116.2.0/24',
      dstIp: null,
      dstCidr: null,
      hostname: null,
      kinds: ['beacon', 'port-scan'],
      includeIocHits: true,
      note: '',
      createdAt: '2026-12-28T00:00:00.000Z',
      updatedAt: '2026-12-28T00:00:00.000Z',
    });
  });

  it('falls back to [] on malformed kinds JSON and nulls on missing dimensions', () => {
    const rule = mapSuppressionRow(ruleRow({ kinds: 'not-json', device_id: undefined }));
    expect(rule.kinds).toEqual([]);
    expect(rule.deviceId).toBeNull();
  });
});

describe('getActiveSuppressions cache', () => {
  beforeEach(() => {
    jest.useFakeTimers();
  });
  afterEach(() => {
    jest.useRealTimers();
  });

  it('caches for 60s, serves cache hits without a query, reloads after the TTL', async () => {
    mockSqlRoutes({ rules: [ruleRow()] });
    await reloadSuppressions(); // prime + reset the module cache deterministically
    expect(mockQuery).toHaveBeenCalledTimes(1);
    expect(mockQuery.mock.calls[0][0]).toContain('WHERE enabled = TRUE');
    expect(mockQuery.mock.calls[0][0]).toContain('ORDER BY created_at ASC, id');
    mockQuery.mockClear();

    const rules = await getActiveSuppressions();
    expect(rules).toHaveLength(1);
    expect(mockQuery).not.toHaveBeenCalled(); // cache hit

    jest.advanceTimersByTime(59_000);
    await getActiveSuppressions();
    expect(mockQuery).not.toHaveBeenCalled(); // still within the TTL

    jest.advanceTimersByTime(2_000); // 61s total
    await getActiveSuppressions();
    expect(mockQuery).toHaveBeenCalledTimes(1); // TTL expired → reload
  });
});

describe('createSuppression', () => {
  it('INSERTs every column with kinds JSON-stringified, defaults filled, uuid id and twin timestamps', async () => {
    mockSqlRoutes();
    const rule = await createSuppression({ name: 'Tor relays', srcCidr: '10.116.2.0/24', kinds: ['beacon', 'new-destination'] });
    expect(mockQuery).toHaveBeenCalledTimes(1);
    const [sql, params] = mockQuery.mock.calls[0];
    expect(sql).toContain('INSERT INTO security_suppressions');
    expect(params).toEqual([
      'aaaa0000-0000-4000-8000-000000000001',
      'Tor relays',
      true, // enabled default
      null, null, null, // deviceId, deviceTag, srcIp
      '10.116.2.0/24',
      null, null, null, // dstIp, dstCidr, hostname
      '["beacon","new-destination"]',
      false, // includeIocHits default
      '', // note default
      expect.any(String),
      expect.any(String),
    ]);
    expect(params[13]).toBe(params[14]); // created_at === updated_at
    expect(rule.id).toBe('aaaa0000-0000-4000-8000-000000000001');
    expect(rule.enabled).toBe(true);
    expect(rule.kinds).toEqual(['beacon', 'new-destination']);
    expect(rule.includeIocHits).toBe(false);
    expect(rule.createdAt).toBe(rule.updatedAt);
  });
});

describe('updateSuppression', () => {
  it('UPDATEs the full rule and returns the refreshed row (RETURNING)', async () => {
    mockSqlRoutes({ updateRow: ruleRow({ name: 'Tor relays (renamed)', updated_at: '2026-12-28T12:00:00.000Z' }) });
    const rule = await updateSuppression('r1', { name: 'Tor relays (renamed)', kinds: ['beacon'] });
    expect(mockQuery).toHaveBeenCalledTimes(1);
    const [sql, params] = mockQuery.mock.calls[0];
    expect(sql).toContain('UPDATE security_suppressions');
    expect(sql).toContain('WHERE id = $1');
    expect(params[0]).toBe('r1');
    expect(rule?.name).toBe('Tor relays (renamed)');
    expect(rule?.updatedAt).toBe('2026-12-28T12:00:00.000Z');
  });

  it('returns null when no row matches', async () => {
    mockSqlRoutes({ updateRow: undefined });
    await expect(updateSuppression('nope', { name: 'x' })).resolves.toBeNull();
  });
});

describe('deleteSuppression', () => {
  it('deletes the rule row and reports whether one existed (stamp clearing is reconcileSuppressions\' job)', async () => {
    mockSqlRoutes({ deleteRc: 1 });
    await expect(deleteSuppression('r1')).resolves.toBe(true);
    const [sql, params] = mockQuery.mock.calls[0];
    expect(sql).toContain('DELETE FROM security_suppressions');
    expect(params).toEqual(['r1']);
  });

  it('returns false for an unknown id', async () => {
    mockSqlRoutes({ deleteRc: 0 });
    await expect(deleteSuppression('nope')).resolves.toBe(false);
  });
});

describe('resolveDeviceTags', () => {
  it('parses the devices.tags JSON array of strings', async () => {
    mockSqlRoutes({ deviceTags: '["tor","edge"]' });
    await expect(resolveDeviceTags('d1')).resolves.toEqual(['tor', 'edge']);
    const [sql, params] = mockQuery.mock.calls[0];
    expect(sql).toContain('SELECT tags FROM devices');
    expect(params).toEqual(['d1']);
  });

  it('returns [] for a missing device, null, malformed, or non-array tags', async () => {
    for (const tags of [null, 'not-json', '{"a":1}', undefined] as (string | null | undefined)[]) {
      mockSqlRoutes({ deviceTags: tags });
      await expect(resolveDeviceTags('d1')).resolves.toEqual([]);
    }
  });
});

describe('listSuppressions', () => {
  it('merges per-rule counts; rules without stamped rows get 0 / null', async () => {
    mockSqlRoutes({
      allRules: [ruleRow({ id: 'r1' }), ruleRow({ id: 'r2', name: 'empty' })],
      counts: [{ rule_id: 'r1', suppressed_count: 7, last_suppressed_at: '2026-12-28T12:00:00.000Z' }],
    });
    const listings = await listSuppressions();
    expect(listings).toHaveLength(2);
    expect(listings[0].rule.id).toBe('r1');
    expect(listings[0].suppressedCount).toBe(7);
    expect(listings[0].lastSuppressedAt).toBe('2026-12-28T12:00:00.000Z');
    expect(listings[1].suppressedCount).toBe(0);
    expect(listings[1].lastSuppressedAt).toBeNull();
  });

  it('skips the counts query when there are no rules', async () => {
    mockSqlRoutes({ allRules: [] });
    await expect(listSuppressions()).resolves.toEqual([]);
    expect(mockQuery.mock.calls.some((c) => String(c[0]).includes('GROUP BY 1'))).toBe(false);
  });
});

describe('reconcileSuppressions', () => {
  it('stamps matching open rows, clears stale stamps, leaves the rest untouched, and reports counts', async () => {
    mockSqlRoutes({
      rules: [ruleRow({ id: 'r1', src_cidr: '10.116.2.0/24' })],
      findings: [
        findingRow({ id: 'f1', srcIp: '10.116.2.3', suppressedBy: null }), // matches → stamp r1
        findingRow({ id: 'f2', kind: 'port-scan', srcIp: '10.116.2.9', suppressedBy: 'r1' }), // kinds=['beacon'] → clear
        findingRow({ id: 'f3', srcIp: '10.9.9.9', suppressedBy: null }), // no match → untouched
        findingRow({ id: 'f4', srcIp: '10.116.2.4', suppressedBy: 'r1' }), // still matches → untouched
      ],
    });
    await reloadSuppressions(); // cache = r1 (beacon, 10.116.2.0/24)
    mockQuery.mockClear();
    const result = await reconcileSuppressions();
    expect(result).toEqual({ stamped: 1, cleared: 1 });
    const sweep = mockQuery.mock.calls.find((c) => String(c[0]).includes('LEFT JOIN devices'));
    expect(String(sweep?.[0])).toContain("status = 'open'");
    const stamp = mockQuery.mock.calls.find((c) => String(c[0]).includes('v.rule_id'));
    expect(stamp?.[1]).toEqual(['f1', 'r1']);
    const clear = mockQuery.mock.calls.find((c) => String(c[0]).includes('"suppressedBy" = NULL'));
    expect(clear?.[1]).toEqual([['f2']]);
  });

  it('clears every stamp when no enabled rule remains', async () => {
    mockSqlRoutes({
      rules: [],
      findings: [findingRow({ id: 'f1', srcIp: '10.116.2.3', suppressedBy: 'r1' })],
    });
    await reloadSuppressions();
    mockQuery.mockClear();
    await expect(reconcileSuppressions()).resolves.toEqual({ stamped: 0, cleared: 1 });
  });

  it('matches device_tag rules against the joined devices row', async () => {
    mockSqlRoutes({
      rules: [ruleRow({ id: 'r1', device_tag: 'tor' })],
      findings: [findingRow({ id: 'f1', srcIp: '10.1.1.1', deviceId: 'd1', device_tags: '["tor","edge"]' })],
    });
    await reloadSuppressions();
    mockQuery.mockClear();
    await expect(reconcileSuppressions()).resolves.toEqual({ stamped: 1, cleared: 0 });
  });

  it('survives malformed context / device_tags without throwing', async () => {
    mockSqlRoutes({
      rules: [],
      findings: [findingRow({ id: 'f1', context: 'not-json', device_tags: 'garbage', suppressedBy: null })],
    });
    await reloadSuppressions();
    await expect(reconcileSuppressions()).resolves.toEqual({ stamped: 0, cleared: 0 });
  });
});