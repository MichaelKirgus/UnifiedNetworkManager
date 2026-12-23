/**
 * Parser registry — pure functions, no db/network imports. Fixtures pin the
 * combined-access, RFC5424/RFC3164 syslog, JSON-lines, and plain-stdout
 * shapes plus the normalization/cap rules (message 8 KB, extra 4 KB).
 */
import { parseLogLine, normalizeLevel, PARSER_IDS } from './parsers';

const NOW = Date.UTC(2026, 11, 21, 19, 0, 0); // 2026-12-21T19:00:00Z

describe('normalizeLevel', () => {
  it('maps the common aliases onto debug|info|warn|error', () => {
    expect(normalizeLevel('trace')).toBe('debug');
    expect(normalizeLevel('DEBUG')).toBe('debug');
    expect(normalizeLevel('information')).toBe('info');
    expect(normalizeLevel('notice')).toBe('info');
    expect(normalizeLevel('WARNING')).toBe('warn');
    expect(normalizeLevel('err')).toBe('error');
    expect(normalizeLevel('FATAL')).toBe('error');
    expect(normalizeLevel('crit')).toBe('error');
    expect(normalizeLevel('panic')).toBe('error');
  });
  it('falls back to info for unknown/missing levels', () => {
    expect(normalizeLevel('banana')).toBe('info');
    expect(normalizeLevel('')).toBe('info');
    expect(normalizeLevel(undefined)).toBe('info');
    expect(normalizeLevel(null)).toBe('info');
  });
});

describe('nginx-access parser', () => {
  const line =
    '116.202.82.204 - - [21/Dec/2026:19:41:39 +0100] "GET /api/items HTTP/1.1" 200 612 "-" "curl/8.5.0"';
  it('extracts the combined-format fields', () => {
    const row = parseLogLine(line, 'nginx-access', { nowMs: NOW });
    expect(row).not.toBeNull();
    expect(row!.srcIp).toBe('116.202.82.204');
    expect(row!.user).toBeUndefined(); // '-' → undefined
    expect(row!.method).toBe('GET');
    expect(row!.path).toBe('/api/items');
    expect(row!.status).toBe(200);
    expect(row!.bytes).toBe(612);
    expect(row!.level).toBe('info');
    expect(row!.message).toContain('GET /api/items');
  });
  it('converts the nginx timestamp (offset-aware) to epoch ms', () => {
    const row = parseLogLine(line, 'nginx-access', { nowMs: NOW });
    expect(row!.tsMs).toBe(Date.UTC(2026, 11, 21, 18, 41, 39)); // 19:41:39 +0100
  });
  it('keeps an authenticated remote user', () => {
    const authed = line.replace(' - - [', ' - jsmith [');
    const row = parseLogLine(authed, 'nginx-access', { nowMs: NOW });
    expect(row!.user).toBe('jsmith');
  });
  it('returns null for malformed lines (never throws)', () => {
    expect(parseLogLine('not an nginx line', 'nginx-access', { nowMs: NOW })).toBeNull();
    expect(parseLogLine('', 'nginx-access', { nowMs: NOW })).toBeNull();
  });
});

describe('syslog parser', () => {
  it('parses RFC5424 (severity → level, ISO timestamp)', () => {
    // PRI 34 = facility 4 * 8 + severity 2 (crit) → error
    const line = '<34>1 2026-12-21T19:41:39Z myhost nginx 1234 - - upstream timed out';
    const row = parseLogLine(line, 'syslog', { nowMs: NOW });
    expect(row).not.toBeNull();
    expect(row!.level).toBe('error');
    expect(row!.tsMs).toBe(Date.UTC(2026, 11, 21, 19, 41, 39));
    expect(row!.message).toBe('upstream timed out');
    expect(row!.extra?.appname).toBe('nginx');
  });
  it('parses RFC3164 (no year — uses nowMs year; severity 6 notice → info)', () => {
    // PRI 38 = facility 4 * 8 + severity 6 (notice) → info
    const line = '<38>Dec 21 19:41:39 myhost nginx[1234]: worker process exited';
    const row = parseLogLine(line, 'syslog', { nowMs: NOW });
    expect(row).not.toBeNull();
    expect(row!.level).toBe('info');
    expect(row!.tsMs).toBe(Date.UTC(2026, 11, 21, 19, 41, 39));
    expect(row!.message).toBe('worker process exited');
  });
  it('maps warning severity (4) to warn', () => {
    const line = '<4>1 2026-12-21T19:41:39Z myhost app 1 - - disk usage 91%';
    const row = parseLogLine(line, 'syslog', { nowMs: NOW });
    expect(row!.level).toBe('warn');
  });
  it('returns null for malformed PRI (never throws)', () => {
    expect(parseLogLine('<abc>hello', 'syslog', { nowMs: NOW })).toBeNull();
  });
});

describe('json parser', () => {
  it('reads ts/level/message with residual fields in extra', () => {
    const line = JSON.stringify({
      ts: '2026-12-21T19:41:39.000Z',
      level: 'warn',
      message: 'disk full',
      app: 'nextcloud',
    });
    const row = parseLogLine(line, 'json', { nowMs: NOW });
    expect(row).not.toBeNull();
    expect(row!.tsMs).toBe(Date.UTC(2026, 11, 21, 19, 41, 39));
    expect(row!.level).toBe('warn');
    expect(row!.message).toBe('disk full');
    expect(row!.extra?.app).toBe('nextcloud');
  });
  it('accepts epoch seconds and epoch ms for ts', () => {
    const secs = parseLogLine(JSON.stringify({ time: 1797880899, message: 'x' }), 'json', { nowMs: NOW });
    expect(secs!.tsMs).toBe(1797880899 * 1000);
    const ms = parseLogLine(JSON.stringify({ timestamp: 1797880899000, message: 'x' }), 'json', { nowMs: NOW });
    expect(ms!.tsMs).toBe(1797880899000);
  });
  it('falls back to nowMs when no timestamp field is present', () => {
    const row = parseLogLine(JSON.stringify({ message: 'no ts' }), 'json', { nowMs: NOW });
    expect(row!.tsMs).toBe(NOW);
  });
  it('returns null for non-JSON lines (never throws)', () => {
    expect(parseLogLine('{"broken": ', 'json', { nowMs: NOW })).toBeNull();
    expect(parseLogLine('plain text', 'json', { nowMs: NOW })).toBeNull();
  });
});

describe('plain parser (docker stdout)', () => {
  it('detects error/warn keywords, defaults to info', () => {
    expect(parseLogLine('2026-12-21 ERROR something broke', 'plain', { nowMs: NOW })!.level).toBe('error');
    expect(parseLogLine('WARN: cache full', 'plain', { nowMs: NOW })!.level).toBe('warn');
    expect(parseLogLine('debug: step 1', 'plain', { nowMs: NOW })!.level).toBe('debug');
    expect(parseLogLine('everything fine', 'plain', { nowMs: NOW })!.level).toBe('info');
  });
  it('stamps nowMs and keeps the whole line as message', () => {
    const row = parseLogLine('hello world', 'plain', { nowMs: NOW });
    expect(row!.tsMs).toBe(NOW);
    expect(row!.message).toBe('hello world');
  });
});

describe('caps and registry', () => {
  it('truncates messages at 8 KB', () => {
    const row = parseLogLine('x'.repeat(9000), 'plain', { nowMs: NOW });
    expect(row!.message.length).toBe(8192);
  });
  it('caps serialized extra at 4 KB (marks truncated)', () => {
    const big: Record<string, unknown> = { blob: 'y'.repeat(5000) };
    const row = parseLogLine(JSON.stringify({ message: 'x', ...big }), 'json', { nowMs: NOW });
    expect(JSON.stringify(row!.extra).length).toBeLessThanOrEqual(4096);
    expect(row!.extra?.truncated).toBe(true);
  });
  it('exposes the parser registry', () => {
    expect([...PARSER_IDS].sort()).toEqual(['json', 'nginx-access', 'plain', 'syslog']);
  });
  it('returns null for an unknown parser or empty line', () => {
    expect(parseLogLine('x', 'nope', { nowMs: NOW })).toBeNull();
    expect(parseLogLine('', 'plain', { nowMs: NOW })).toBeNull();
  });
});