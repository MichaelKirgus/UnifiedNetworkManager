/**
 * App-log parser registry (Plan 3 Task 2) — PURE functions, no db/network
 * imports. Profile-declared (D3): `app_profiles.logSources[].parser` selects
 * one of the registered parsers; core never hardcodes vendor formats.
 *
 * Every parser is total: a malformed line returns null (the collector logs and
 * moves on) — it never throws, because one bad line must not poison a batch.
 *
 * Caps (spec §12): message 8 KB, serialized extra 4 KB (marked
 * `{truncated: true}`), applied uniformly in `cap()`.
 */

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

/** One parsed log line, before application/device context is attached. */
export interface ParsedLogLine {
  tsMs: number;
  level: LogLevel;
  message: string;
  /** Access-log fields — present only for parsers that extract them. */
  srcIp?: string;
  user?: string;
  method?: string;
  path?: string;
  status?: number;
  bytes?: number;
  /** Residual parsed fields (syslog host/app/pid, json extras). */
  extra?: Record<string, unknown>;
}

export const PARSER_IDS = ['nginx-access', 'syslog', 'json', 'plain'] as const;
export type ParserId = (typeof PARSER_IDS)[number];

const MESSAGE_CAP = 8192;
const EXTRA_CAP = 4096;

const MONTHS: Record<string, number> = {
  Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
  Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
};

/** Normalize raw level strings (syslog severities, json fields, keywords). */
export function normalizeLevel(raw: string | number | null | undefined): LogLevel {
  const s = String(raw ?? '').trim().toLowerCase();
  if (s === 'trace' || s === 'debug') return 'debug';
  if (s === 'warning') return 'warn';
  if (s === 'warn') return 'warn';
  if (
    s === 'error' || s === 'err' || s === 'fatal' || s === 'crit' ||
    s === 'critical' || s === 'emerg' || s === 'alert' || s === 'panic'
  ) {
    return 'error';
  }
  // notice/information/info and everything unknown → info
  return 'info';
}

/** RFC5424 numeric severity (0-7) → UNM level. */
function severityToLevel(sev: number): LogLevel {
  if (sev <= 3) return 'error'; // emerg, alert, crit, err
  if (sev === 4) return 'warn'; // warning
  if (sev <= 6) return 'info'; // notice, info
  return 'debug'; // debug
}

// ---------------------------------------------------------------------------
// nginx-access — combined log format:
// $remote - $user [$time_local] "$method $path $proto" $status $bytes
// ---------------------------------------------------------------------------
const NGINX_RE =
  /^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+)(?: [^"]*)?" (\d{3}) (\d+|-)/;

function parseNginxTimeLocal(raw: string, nowMs: number): number {
  // "21/Dec/2026:19:41:39 +0100" → "21 Dec 2026 19:41:39 +0100" (Date.parse
  // handles the offset). Unparseable → nowMs (the line is still a valid hit).
  const converted = raw.replace(':', ' ').replace(/\//g, ' ');
  const t = Date.parse(converted);
  return Number.isNaN(t) ? nowMs : t;
}

function parseNginx(line: string, opts: { nowMs: number }): ParsedLogLine | null {
  const m = NGINX_RE.exec(line);
  if (!m) return null;
  const [, remote, user, timeLocal, method, path, status, bytes] = m;
  return {
    tsMs: parseNginxTimeLocal(timeLocal, opts.nowMs),
    level: 'info',
    message: line,
    srcIp: remote,
    user: user === '-' ? undefined : user,
    method,
    path,
    status: Number(status),
    bytes: bytes === '-' ? undefined : Number(bytes),
  };
}

// ---------------------------------------------------------------------------
// syslog — RFC5424 (`<PRI>VER TS HOST APP PROCID MSGID [SD] MSG`) with an
// RFC3164 fallback (`<PRI>Mon dd HH:mm:ss host app[pid]: MSG`, no year — the
// year of nowMs is used, timestamps treated as UTC; documented limitation).
// ---------------------------------------------------------------------------
// RFC3164 (with or without PRI): "Mon dd HH:mm:ss host app[pid]: MSG" or the
// BSD form "Mon dd HH:mm:ss host: MSG".
const RFC3164_APP_RE =
  /^(?:([A-Z][a-z]{2}) (\d{1,2}) (\d{2}):(\d{2}):(\d{2})) (\S+) (\S+?)(?:\[(\d+)\])?: (.*)$/;
const RFC3164_BSD_RE =
  /^(?:([A-Z][a-z]{2}) (\d{1,2}) (\d{2}):(\d{2}):(\d{2})) (\S+?): (.*)$/;

function parseSyslog(line: string, opts: { nowMs: number }): ParsedLogLine | null {
  const priMatch = /^<(\d{1,3})>(.*)$/.exec(line);
  let severity: number | undefined;
  let rest = line;
  if (priMatch) {
    const pri = Number(priMatch[1]);
    if (pri > 199) return null; // PRI is 0-199
    severity = pri % 8;
    rest = priMatch[2];
  }

  // RFC5424: version token + 6 fixed fields, then optional SD, then MSG.
  const tokens = rest.trim().split(/\s+/);
  if (tokens.length >= 7 && /^\d$/.test(tokens[0]) && /^\d{4}-\d{2}-\d{2}T/.test(tokens[1])) {
    const [, tsStr, hostname, appname, procid, msgid] = tokens;
    let i = 6;
    // Skip the structured-data region: nil SD ('-') or [SD id key="val" ...]
    // elements with balanced brackets.
    if (i < tokens.length && tokens[i] === '-') {
      i++;
    }
    while (i < tokens.length && tokens[i].startsWith('[')) {
      let depth = 0;
      do {
        for (const ch of tokens[i]) {
          if (ch === '[') depth++;
          else if (ch === ']') depth--;
        }
        i++;
      } while (i < tokens.length && depth > 0);
    }
    const message = tokens.slice(i).join(' ');
    const t = Date.parse(tsStr);
    const extra: Record<string, unknown> = {};
    if (hostname !== '-') extra.hostname = hostname;
    if (appname !== '-') extra.appname = appname;
    if (procid !== '-') extra.procid = procid;
    if (msgid !== '-') extra.msgid = msgid;
    if (severity !== undefined) extra.severity = severity;
    return {
      tsMs: Number.isNaN(t) ? opts.nowMs : t,
      level: severity !== undefined ? severityToLevel(severity) : 'info',
      message,
      extra: Object.keys(extra).length > 0 ? extra : undefined,
    };
  }

  // RFC3164: app[pid] form first, then the BSD host: MSG form.
  const trimmed = rest.trim();
  const year = new Date(opts.nowMs).getUTCFullYear();
  const appMatch = RFC3164_APP_RE.exec(trimmed);
  if (appMatch) {
    const [, mon, day, hh, mm, ss, hostname, appname, pid, message] = appMatch;
    const monthIdx = MONTHS[mon];
    if (monthIdx === undefined) return null;
    return {
      tsMs: Date.UTC(year, monthIdx, Number(day), Number(hh), Number(mm), Number(ss)),
      level: severity !== undefined ? severityToLevel(severity) : 'info',
      message,
      extra: {
        ...(hostname !== '-' ? { hostname } : {}),
        ...(appname ? { appname } : {}),
        ...(pid ? { pid } : {}),
        ...(severity !== undefined ? { severity } : {}),
      },
    };
  }
  const bsdMatch = RFC3164_BSD_RE.exec(trimmed);
  if (bsdMatch) {
    const [, mon, day, hh, mm, ss, hostname, message] = bsdMatch;
    const monthIdx = MONTHS[mon];
    if (monthIdx === undefined) return null;
    return {
      tsMs: Date.UTC(year, monthIdx, Number(day), Number(hh), Number(mm), Number(ss)),
      level: severity !== undefined ? severityToLevel(severity) : 'info',
      message,
      extra: {
        ...(hostname !== '-' ? { hostname } : {}),
        ...(severity !== undefined ? { severity } : {}),
      },
    };
  }
  return null;
}

// ---------------------------------------------------------------------------
// json — one JSON object per line. ts: ts|time|timestamp|@timestamp (ISO or
// epoch s/ms); level: level|severity|log.level; message: message|msg; the
// residual lands in extra.
// ---------------------------------------------------------------------------
const JSON_TS_KEYS = ['ts', 'time', 'timestamp', '@timestamp'];
const JSON_LEVEL_KEYS = ['level', 'severity'];
const JSON_MSG_KEYS = ['message', 'msg'];

function pickNumber(obj: Record<string, unknown>, keys: string[]): number | undefined {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === 'number' && Number.isFinite(v)) return v;
    if (typeof v === 'string' && v.trim() !== '') {
      if (/^\d+$/.test(v.trim())) return Number(v.trim());
      const t = Date.parse(v);
      if (!Number.isNaN(t)) return t;
    }
  }
  return undefined;
}

function parseJson(line: string, opts: { nowMs: number }): ParsedLogLine | null {
  let obj: unknown;
  try {
    obj = JSON.parse(line);
  } catch {
    return null;
  }
  if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) return null;
  const rec = obj as Record<string, unknown>;

  const tsRaw = pickNumber(rec, JSON_TS_KEYS);
  let tsMs = opts.nowMs;
  if (tsRaw !== undefined) tsMs = tsRaw < 1e12 ? tsRaw * 1000 : tsRaw;

  let levelRaw: string | number | undefined;
  for (const k of JSON_LEVEL_KEYS) {
    const v = rec[k];
    if (typeof v === 'string' || typeof v === 'number') { levelRaw = v; break; }
  }
  // Nested log.level (ECS-style).
  if (levelRaw === undefined && typeof rec.log === 'object' && rec.log !== null) {
    const v = (rec.log as Record<string, unknown>).level;
    if (typeof v === 'string' || typeof v === 'number') levelRaw = v;
  }

  let message = '';
  for (const k of JSON_MSG_KEYS) {
    const v = rec[k];
    if (typeof v === 'string') { message = v; break; }
    if (typeof v === 'number') { message = String(v); break; }
  }

  const consumed = new Set([...JSON_TS_KEYS, ...JSON_LEVEL_KEYS, ...JSON_MSG_KEYS, 'log']);
  const extra: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(rec)) {
    if (!consumed.has(k)) extra[k] = v;
  }

  return {
    tsMs,
    level: normalizeLevel(levelRaw),
    message,
    extra: Object.keys(extra).length > 0 ? extra : undefined,
  };
}

// ---------------------------------------------------------------------------
// plain — docker stdout: no structure to lean on. nowMs stamp + keyword level.
// ---------------------------------------------------------------------------
const PLAIN_ERROR_RE = /\b(fatal|crit|critical|error|err)\b/i;
const PLAIN_WARN_RE = /\b(warn|warning)\b/i;
const PLAIN_DEBUG_RE = /\b(debug|trace)\b/i;

function parsePlain(line: string, opts: { nowMs: number }): ParsedLogLine {
  let level: LogLevel = 'info';
  if (PLAIN_ERROR_RE.test(line)) level = 'error';
  else if (PLAIN_WARN_RE.test(line)) level = 'warn';
  else if (PLAIN_DEBUG_RE.test(line)) level = 'debug';
  return { tsMs: opts.nowMs, level, message: line };
}

// ---------------------------------------------------------------------------
// Public entry point.
// ---------------------------------------------------------------------------

/** Apply the message/extra caps uniformly. */
function cap(row: ParsedLogLine | null): ParsedLogLine | null {
  if (!row) return null;
  if (row.message.length > MESSAGE_CAP) row.message = row.message.slice(0, MESSAGE_CAP);
  if (row.extra && JSON.stringify(row.extra).length > EXTRA_CAP) {
    row.extra = { truncated: true };
  }
  return row;
}

/**
 * Parse one log line with the named parser. Returns null for an unknown
 * parser, an empty line, or a line the parser cannot make sense of — callers
 * skip nulls (and may count them for a parse-failure metric).
 */
export function parseLogLine(
  line: string,
  parser: string,
  opts: { nowMs: number }
): ParsedLogLine | null {
  if (typeof line !== 'string' || line.length === 0) return null;
  switch (parser) {
    case 'nginx-access':
      return cap(parseNginx(line, opts));
    case 'syslog':
      return cap(parseSyslog(line, opts));
    case 'json':
      return cap(parseJson(line, opts));
    case 'plain':
      return cap(parsePlain(line, opts));
    default:
      return null;
  }
}