/**
 * Unit tests for the notification dispatch pure functions (rule filter
 * matching + template variable building). No database access — these are the
 * decision core of rule evaluation; delivery/cooldown paths need a live stack
 * and are covered by scripts/e2e-notification-dispatch.ts.
 */

// uuid v13+ ships ESM-only dist — jest (CJS) can't require it; the functions
// under test never call it, so a static stub is enough.
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

import { audienceIncludesUser, buildNotificationVars, NotificationRuleFilter, parseAudience, ruleMatches } from './notificationDispatch';

const ROW = { severity: 'warning', source: 'device', title: 'WAN link down', message: 'wan0 lost carrier since 12:03' };

const DEVICE = {
  name: 'OPNSENSE01',
  address: '192.168.1.1',
  vendor: 'opnsense',
  tags: ['edge', 'wan'],
  deviceTypes: ['router', 'firewall'],
  siteName: 'HQ',
  status: 'down',
};

describe('ruleMatches', () => {
  it('matches everything with an empty filter (no device)', () => {
    expect(ruleMatches({}, ROW, null)).toBe(true);
  });

  it('applies the severity allow-list', () => {
    expect(ruleMatches({ severities: ['warning'] }, ROW, null)).toBe(true);
    expect(ruleMatches({ severities: ['critical'] }, ROW, null)).toBe(false);
    expect(ruleMatches({ severities: ['info', 'warning'] }, ROW, null)).toBe(true);
  });

  it('applies the source allow-list', () => {
    expect(ruleMatches({ sources: ['device'] }, ROW, null)).toBe(true);
    expect(ruleMatches({ sources: ['system'] }, ROW, null)).toBe(false);
  });

  it('treats empty/whitespace list entries as unconstrained', () => {
    const filter: NotificationRuleFilter = { severities: ['', '   '] };
    expect(ruleMatches(filter, ROW, null)).toBe(true);
  });

  it('deviceTags are any-match and require a device row', () => {
    expect(ruleMatches({ deviceTags: ['edge'] }, ROW, DEVICE)).toBe(true);
    expect(ruleMatches({ deviceTags: ['lab'] }, ROW, DEVICE)).toBe(false);
    expect(ruleMatches({ deviceTags: ['edge'] }, ROW, null)).toBe(false);
  });

  it('vendors match case-insensitively and exactly', () => {
    expect(ruleMatches({ vendors: ['OPNsense'] }, ROW, DEVICE)).toBe(true);
    expect(ruleMatches({ vendors: ['opnsense'] }, ROW, DEVICE)).toBe(true);
    expect(ruleMatches({ vendors: ['mikrotik'] }, ROW, DEVICE)).toBe(false);
  });

  it('deviceTypes are any-match and case-insensitive', () => {
    expect(ruleMatches({ deviceTypes: ['Router'] }, ROW, DEVICE)).toBe(true);
    expect(ruleMatches({ deviceTypes: ['switch'] }, ROW, DEVICE)).toBe(false);
  });

  it('title/message regexes are case-insensitive', () => {
    expect(ruleMatches({ titleRegex: 'LINK DOWN' }, ROW, null)).toBe(true);
    expect(ruleMatches({ messageRegex: 'carrier' }, ROW, null)).toBe(true);
    expect(ruleMatches({ messageRegex: 'CARRIER' }, ROW, null)).toBe(true);
    expect(ruleMatches({ messageRegex: 'never-mentioned' }, ROW, null)).toBe(false);
    expect(ruleMatches({ titleRegex: '^never-matches$' }, ROW, null)).toBe(false);
  });

  it('treats an invalid regex as unconstrained (warn + pass)', () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    expect(ruleMatches({ titleRegex: '[unclosed' }, ROW, null)).toBe(true);
    warn.mockRestore();
  });

  it('ANDs all dimensions together', () => {
    const ok: NotificationRuleFilter = { severities: ['warning'], sources: ['device'], vendors: ['opnsense'], deviceTags: ['wan'] };
    expect(ruleMatches(ok, ROW, DEVICE)).toBe(true);
    // Same filter, wrong vendor → no match.
    expect(ruleMatches(ok, ROW, { ...DEVICE, vendor: 'mikrotik' })).toBe(false);
  });

  it('kinds are any-match against the row kind', () => {
    const row = { ...ROW, kind: 'log-rule' };
    expect(ruleMatches({ kinds: ['log-rule'] }, row, null)).toBe(true);
    expect(ruleMatches({ kinds: ['ioc-hit', 'log-rule'] }, row, null)).toBe(true);
    expect(ruleMatches({ kinds: ['ioc-hit'] }, row, null)).toBe(false);
  });

  it('a row without a kind never matches a non-empty kinds list', () => {
    expect(ruleMatches({ kinds: ['log-rule'] }, ROW, null)).toBe(false);
    expect(ruleMatches({ kinds: ['log-rule'] }, { ...ROW, kind: null }, null)).toBe(false);
  });

  it('kinds absent or empty is unconstrained', () => {
    expect(ruleMatches({}, ROW, null)).toBe(true);
    expect(ruleMatches({ kinds: [] }, { ...ROW, kind: 'dga' }, null)).toBe(true);
    expect(ruleMatches({ kinds: ['', '  '] }, { ...ROW, kind: 'dga' }, null)).toBe(true);
  });

  it('kinds AND with other dimensions', () => {
    // Brief deviation: the brief's verbatim row ({ ...ROW, kind: 'port-scan' }) has
    // severity 'warning', which cannot satisfy its own severities:['critical'] → true
    // assertion. Adding severity:'critical' keeps both assertion lines verbatim.
    const row = { ...ROW, kind: 'port-scan', severity: 'critical' };
    expect(ruleMatches({ kinds: ['port-scan'], severities: ['critical'] }, row, null)).toBe(true);
    expect(ruleMatches({ kinds: ['port-scan'], severities: ['info'] }, row, null)).toBe(false);
  });
});

describe('buildNotificationVars', () => {
  const ROW_BASE = {
    title: 'WAN link down',
    message: 'wan0 lost carrier since 12:03',
    severity: 'critical',
    source: 'device',
    status: 'open',
    createdAt: '2026-01-01T12:04:00Z',
    lastSeenAt: '2026-01-01T12:30:00Z',
    occurrences: 5,
  };

  it('exposes all notification tokens (occurrences stringified)', () => {
    const vars = buildNotificationVars(ROW_BASE, null, null, null);
    expect(vars['notification.title']).toBe('WAN link down');
    expect(vars['notification.message']).toBe('wan0 lost carrier since 12:03');
    expect(vars['notification.severity']).toBe('critical');
    expect(vars['notification.source']).toBe('device');
    expect(vars['notification.status']).toBe('open');
    expect(vars['notification.createdAt']).toBe('2026-01-01T12:04:00Z');
    expect(vars['notification.lastSeenAt']).toBe('2026-01-01T12:30:00Z');
    expect(vars['notification.occurrences']).toBe('5');
  });

  it('adds device tokens only when a device is present', () => {
    const withDevice = buildNotificationVars(ROW_BASE, DEVICE, null, null);
    expect(withDevice['device.name']).toBe('OPNSENSE01');
    expect(withDevice['device.address']).toBe('192.168.1.1');
    expect(withDevice['device.vendor']).toBe('opnsense');
    expect(withDevice['device.tags']).toBe('edge, wan');
    expect(withDevice['device.types']).toBe('router, firewall');
    expect(withDevice['device.site']).toBe('HQ');
    expect(withDevice['device.status']).toBe('down');

    const without = buildNotificationVars(ROW_BASE, null, null, null);
    expect(without['device.name']).toBeUndefined();
  });

  it('omits empty device sub-fields (no address/tags/site)', () => {
    const sparse = buildNotificationVars(
      ROW_BASE,
      { name: 'X', address: null, vendor: 'generic', tags: [], deviceTypes: ['host'], siteName: null, status: 'ok' },
      null,
      null,
    );
    expect(sparse['device.address']).toBeUndefined();
    expect(sparse['device.tags']).toBeUndefined();
    expect(sparse['device.site']).toBeUndefined();
    expect(sparse['device.types']).toBe('host');
  });

  it('adds plugin.name only when known', () => {
    expect(buildNotificationVars(ROW_BASE, null, 'opnsense-plugin', null)['plugin.name']).toBe('opnsense-plugin');
    expect(buildNotificationVars(ROW_BASE, null, null, null)['plugin.name']).toBeUndefined();
  });

  it('flattens scalar context values under context.* and skips objects/nulls', () => {
    const vars = buildNotificationVars(ROW_BASE, null, null, { from: '10.0.0.1', to: '10.0.0.2', nested: { a: 1 }, nothing: null });
    expect(vars['context.from']).toBe('10.0.0.1');
    expect(vars['context.to']).toBe('10.0.0.2');
    expect(vars['context.nested']).toBeUndefined();
    expect(vars['context.nothing']).toBeUndefined();
  });

  it('exposes notification.kind (empty string when null)', () => {
    const vars = buildNotificationVars({ ...ROW_BASE, kind: 'ioc-hit' }, null, null, null);
    expect(vars['notification.kind']).toBe('ioc-hit');
    const none = buildNotificationVars({ ...ROW_BASE, kind: null }, null, null, null);
    expect(none['notification.kind']).toBe('');
  });
});

describe('parseAudience', () => {
  it('defaults to "all" for null/empty/malformed input', () => {
    expect(parseAudience(null)).toEqual({ type: 'all' });
    expect(parseAudience(undefined)).toEqual({ type: 'all' });
    expect(parseAudience('')).toEqual({ type: 'all' });
    expect(parseAudience('not-json{')).toEqual({ type: 'all' });
    expect(parseAudience('[1,2]')).toEqual({ type: 'all' }); // arrays are not audience documents
  });

  it('normalizes lists (trim, dedupe) and lowercases fanOutTypes', () => {
    const a = parseAudience(JSON.stringify({
      type: 'roles',
      roleNames: [' admin ', 'admin', 'noc'],
      fanOutTypes: ['Telegram', 'telegram', ' WEBHOOK '],
    }));
    expect(a.type).toBe('roles');
    expect(a.roleNames).toEqual(['admin', 'noc']);
    expect(a.fanOutTypes).toEqual(['telegram', 'webhook']);
  });

  it('treats an unknown type as "all" but keeps fanOutTypes', () => {
    const a = parseAudience(JSON.stringify({ type: 'bogus', fanOutTypes: ['smtp'] }));
    expect(a.type).toBe('all');
    expect(a.fanOutTypes).toEqual(['smtp']);
  });

  it('drops whitespace-only list entries', () => {
    const a = parseAudience(JSON.stringify({ type: 'users', userIds: ['  ', 'u1'] }));
    expect(a.userIds).toEqual(['u1']);
  });
});

describe('audienceIncludesUser', () => {
  const admin = { id: 'u-admin', roles: ['admin'], disabled: false };
  const wifiOps = { id: 'u-wifi', roles: ['wifi-ops', 'viewer'], disabled: false };
  const nobody = { id: 'u-off', roles: ['admin'], disabled: true };

  it('"all" matches every non-disabled user', () => {
    expect(audienceIncludesUser({ type: 'all' }, admin)).toBe(true);
    expect(audienceIncludesUser({ type: 'all' }, nobody)).toBe(false); // disabled never matches
  });

  it('roles match on ANY of the user\'s roles', () => {
    const a = { type: 'roles' as const, roleNames: ['wifi-ops'] };
    expect(audienceIncludesUser(a, wifiOps)).toBe(true);
    expect(audienceIncludesUser(a, admin)).toBe(false);
  });

  it('an empty role list matches nobody', () => {
    expect(audienceIncludesUser({ type: 'roles', roleNames: [] }, admin)).toBe(false);
    expect(audienceIncludesUser({ type: 'roles' }, wifiOps)).toBe(false); // missing list = unconstrained is NOT the semantics here
  });

  it('users match by exact id only', () => {
    const a = { type: 'users' as const, userIds: ['u-wifi'] };
    expect(audienceIncludesUser(a, wifiOps)).toBe(true);
    expect(audienceIncludesUser(a, admin)).toBe(false);
  });
});
