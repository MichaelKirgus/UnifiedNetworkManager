// collect.ts wraps the pure cores (source parsing/selection, cursor advance)
// with the DB worker shell. Mock the DB module so the ESM `uuid` package
// inside db.ts is never required (Jest runs CommonJS) — house pattern per
// appObservability.test.ts. The broker + ingest queue are mocked so cycle
// tests assert WHAT was fetched/enqueued without real HTTP or Postgres.
jest.mock('../db', () => {
  const state: {
    apps: unknown[];
    profiles: unknown[];
    cursors: unknown[];
    upserts: Array<{ values: Record<string, unknown> }>;
  } = { apps: [], profiles: [], cursors: [], upserts: [] };
  const db = {
    query: {
      applications: { findMany: async () => state.apps },
      appProfiles: { findMany: async () => state.profiles },
      appLogCursors: { findMany: async () => state.cursors },
    },
    insert: (_table: unknown) => ({
      values: (values: Record<string, unknown>) => ({
        onConflictDoUpdate: async () => {
          state.upserts.push({ values });
        },
      }),
    }),
    __state: state,
  };
  return { db, pool: {}, poolTelemetry: {}, isTelemetrySplit: () => false };
});

jest.mock('../deviceWorkload', () => ({
  fetchWorkloadLogs: jest.fn(),
  fetchWorkloadFiles: jest.fn(),
}));

jest.mock('./ingest', () => ({
  enqueueAppLogRows: jest.fn(() => 0),
  mapParsedToRow: (parsed: Record<string, unknown>, ctx: Record<string, unknown>) => ({
    id: `row-${parsed.tsMs}-${parsed.message}`,
    tsMs: parsed.tsMs,
    applicationId: ctx.applicationId,
    deviceId: ctx.deviceId,
    pluginId: ctx.pluginId,
    level: parsed.level,
    srcIp: parsed.srcIp ?? null,
    user: parsed.user ?? null,
    method: parsed.method ?? null,
    path: parsed.path ?? null,
    status: parsed.status ?? null,
    bytes: parsed.bytes ?? null,
    message: parsed.message,
    extra: parsed.extra ? JSON.stringify(parsed.extra) : '{}',
  }),
}));

import { fetchWorkloadFiles, fetchWorkloadLogs } from '../deviceWorkload';
import { enqueueAppLogRows } from './ingest';
import {
  advanceDockerCursor,
  advanceFileCursor,
  parseLogSources,
  runAppLogCollectCycle,
  selectLogCandidates,
  sourceKeyOf,
  type LogCursorState,
} from './collect';
// eslint-disable-next-line @typescript-eslint/no-var-requires
const dbModule = require('../db') as {
  db: { __state: { apps: unknown[]; profiles: unknown[]; cursors: unknown[]; upserts: Array<{ values: Record<string, unknown> }> } };
};

const logsMock = fetchWorkloadLogs as jest.MockedFunction<typeof fetchWorkloadLogs>;
const filesMock = fetchWorkloadFiles as jest.MockedFunction<typeof fetchWorkloadFiles>;
const enqueueMock = enqueueAppLogRows as jest.MockedFunction<typeof enqueueAppLogRows>;

const app = (over: Record<string, unknown> = {}) => ({
  id: 'a1',
  status: 'HEALTHY',
  profileId: 'nginxproxymanager',
  sourceDeviceId: 'd1',
  sourcePluginId: 'ix-truenas',
  sourceLocator: 'npm',
  ...over,
});

const profile = (logSources: unknown[], over: Record<string, unknown> = {}) => ({
  id: 'nginxproxymanager',
  logSources: JSON.stringify(logSources),
  ...over,
});

const cursorRow = (over: Record<string, unknown> = {}) => ({
  id: 'a1\u0000docker',
  applicationId: 'a1',
  sourceKey: 'docker',
  inode: null,
  offset: null,
  lastTsMs: null,
  updatedAt: '2026-12-21T00:00:00.000Z',
  ...over,
});

beforeEach(() => {
  jest.clearAllMocks();
  const s = dbModule.db.__state;
  s.apps = [];
  s.profiles = [];
  s.cursors = [];
  s.upserts = [];
});

// --- parseLogSources -----------------------------------------------------------

describe('parseLogSources', () => {
  it('parses the three channels with defensive defaults', () => {
    const sources = parseLogSources(
      JSON.stringify([
        { channel: 'docker', parser: 'syslog' },
        { channel: 'file', path: '/var/log/app/access.log', parser: 'nginx-access', maxBytes: 65536 },
        { channel: 'push', parser: 'json' },
      ]),
    );
    expect(sources).toHaveLength(3);
    expect(sources[0]).toEqual({ channel: 'docker', parser: 'syslog' });
    expect(sources[1]).toMatchObject({ channel: 'file', path: '/var/log/app/access.log', parser: 'nginx-access', maxBytes: 65536 });
    expect(sources[2]).toEqual({ channel: 'push', parser: 'json' });
  });

  it('malformed JSON → empty list', () => {
    expect(parseLogSources('not json')).toEqual([]);
    expect(parseLogSources('{"channel":"docker"}')).toEqual([]);
  });

  it('drops entries with unknown channels or non-object shapes', () => {
    const sources = parseLogSources(
      JSON.stringify([{ channel: 'kafka' }, 'docker', null, { channel: 'docker' }]),
    );
    expect(sources).toHaveLength(1);
    expect(sources[0]).toEqual({ channel: 'docker', parser: 'plain' });
  });

  it('file sources without an absolute path are dropped', () => {
    expect(parseLogSources(JSON.stringify([{ channel: 'file', parser: 'plain' }]))).toEqual([]);
    expect(parseLogSources(JSON.stringify([{ channel: 'file', path: 'relative.log' }]))).toEqual([]);
  });

  it('unknown parser ids fall back to plain', () => {
    const sources = parseLogSources(JSON.stringify([{ channel: 'docker', parser: 'grok://nope' }]));
    expect(sources[0]?.parser).toBe('plain');
  });
});

describe('sourceKeyOf', () => {
  it('is stable per source identity', () => {
    expect(sourceKeyOf({ channel: 'docker', parser: 'plain' })).toBe('docker');
    expect(sourceKeyOf({ channel: 'push', parser: 'plain' })).toBe('push');
    expect(sourceKeyOf({ channel: 'file', parser: 'plain', path: '/var/log/x.log' })).toBe('file:/var/log/x.log');
  });
});

// --- selectLogCandidates --------------------------------------------------------

describe('selectLogCandidates', () => {
  it('selects apps with pullable sources and attaches cursors', () => {
    const candidates = selectLogCandidates({
      apps: [app()],
      profiles: [profile([{ channel: 'docker', parser: 'syslog' }, { channel: 'push', parser: 'json' }])],
      cursors: [cursorRow({ lastTsMs: 1797880899000 })],
    });
    expect(candidates).toHaveLength(1);
    const c = candidates[0]!;
    // push-only sources don't disqualify the app, but only pullable ones enter
    expect(c.sources.map((s) => s.channel)).toEqual(['docker']);
    expect(c.cursors.get('docker')?.lastTsMs).toBe(1797880899000);
  });

  it('skips STALE, hostless, profileless, and pull-source-less apps', () => {
    const candidates = selectLogCandidates({
      apps: [
        app({ id: 'stale', status: 'STALE' }),
        app({ id: 'hostless', sourceDeviceId: null }),
        app({ id: 'noprofile', profileId: null }),
      ],
      profiles: [profile([{ channel: 'push', parser: 'json' }])],
      cursors: [],
    });
    expect(candidates).toHaveLength(0);
  });

  it('skips apps whose profile has no pullable channel', () => {
    const candidates = selectLogCandidates({
      apps: [app()],
      profiles: [profile([{ channel: 'push', parser: 'json' }])],
      cursors: [],
    });
    expect(candidates).toHaveLength(0);
  });
});

// --- cursor advance -------------------------------------------------------------

describe('advanceFileCursor', () => {
  it('advances offset/inode and keeps the max timestamp', () => {
    const prev: LogCursorState = { inode: 111, offset: 100, lastTsMs: 500 };
    const next = advanceFileCursor(prev, { inode: 111, nextOffset: 250 }, 300);
    expect(next).toEqual({ inode: 111, offset: 250, lastTsMs: 500 });
    const next2 = advanceFileCursor(next, { inode: 111, nextOffset: 400 }, 900);
    expect(next2).toEqual({ inode: 111, offset: 400, lastTsMs: 900 });
  });

  it('records the new inode after rotation (offset comes from the plugin reset)', () => {
    const prev: LogCursorState = { inode: 111, offset: 5000, lastTsMs: 500 };
    const next = advanceFileCursor(prev, { inode: 222, nextOffset: 42 }, 600);
    expect(next).toEqual({ inode: 222, offset: 42, lastTsMs: 600 });
  });

  it('handles the first read (no previous cursor)', () => {
    expect(advanceFileCursor(null, { inode: 7, nextOffset: 0 }, null)).toEqual({ inode: 7, offset: 0, lastTsMs: null });
  });
});

describe('advanceDockerCursor', () => {
  it('advances lastTsMs monotonically', () => {
    expect(advanceDockerCursor(null, 100)).toEqual({ inode: null, offset: 0, lastTsMs: 100 });
    expect(advanceDockerCursor({ inode: null, offset: 0, lastTsMs: 100 }, 50)).toEqual({ inode: null, offset: 0, lastTsMs: 100 });
  });
});

// --- cycle ----------------------------------------------------------------------

describe('runAppLogCollectCycle', () => {
  it('docker channel: fetches with the cursor sinceMs, enqueues rows, upserts the cursor', async () => {
    dbModule.db.__state.apps = [app()];
    dbModule.db.__state.profiles = [profile([{ channel: 'docker', parser: 'syslog' }])];
    dbModule.db.__state.cursors = [cursorRow({ lastTsMs: 1797800000000 })];
    logsMock.mockResolvedValue({
      lines: ['<13>Dec 21 10:00:01 host app[1]: hello', '<13>Dec 21 10:00:02 host app[1]: world'],
      truncated: false,
    });

    await runAppLogCollectCycle();

    expect(logsMock).toHaveBeenCalledWith('d1', 'ix-truenas', 'npm', { tail: 500, sinceMs: 1797800000000 });
    expect(enqueueMock).toHaveBeenCalledTimes(1);
    const rows = enqueueMock.mock.calls[0]![0] as unknown as Array<Record<string, unknown>>;
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({ applicationId: 'a1', deviceId: 'd1', pluginId: 'ix-truenas' });
    const upsert = dbModule.db.__state.upserts[0];
    expect(upsert?.values).toMatchObject({ applicationId: 'a1', sourceKey: 'docker' });
    expect((upsert?.values.lastTsMs as number) > 1797800000000).toBe(true);
  });

  it('file channel: passes offset/inode, enqueues parsed content, advances with nextOffset', async () => {
    dbModule.db.__state.apps = [app()];
    dbModule.db.__state.profiles = [
      profile([{ channel: 'file', path: '/var/log/npm/access.log', parser: 'nginx-access' }]),
    ];
    dbModule.db.__state.cursors = [
      cursorRow({ id: 'a1\u0000file:/var/log/npm/access.log', sourceKey: 'file:/var/log/npm/access.log', inode: 111, offset: 4096 }),
    ];
    filesMock.mockResolvedValue({
      content: '10.0.0.1 - jsmith [21/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 612\n',
      truncated: false,
      inode: 111,
      size: 8192,
      nextOffset: 4096 + 82,
    });

    await runAppLogCollectCycle();

    expect(filesMock).toHaveBeenCalledWith('d1', 'ix-truenas', 'npm', '/var/log/npm/access.log', {
      offset: 4096,
      inode: 111,
    });
    const rows = enqueueMock.mock.calls[0]![0] as unknown as Array<Record<string, unknown>>;
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ srcIp: '10.0.0.1', user: 'jsmith', status: 200, bytes: 612 });
    const upsert = dbModule.db.__state.upserts[0];
    expect(upsert?.values).toMatchObject({
      inode: 111,
      offset: 4096 + 82,
    });
  });

  it('push channel: never pulled', async () => {
    dbModule.db.__state.apps = [app()];
    dbModule.db.__state.profiles = [profile([{ channel: 'push', parser: 'json' }])];
    await runAppLogCollectCycle();
    expect(logsMock).not.toHaveBeenCalled();
    expect(filesMock).not.toHaveBeenCalled();
    expect(enqueueMock).not.toHaveBeenCalled();
  });

  it('one failing source does not abort the app or the cycle', async () => {
    dbModule.db.__state.apps = [app()];
    dbModule.db.__state.profiles = [
      profile([
        { channel: 'docker', parser: 'plain' },
        { channel: 'file', path: '/var/log/x.log', parser: 'plain' },
      ]),
    ];
    logsMock.mockRejectedValue(new Error('transport blew up'));
    filesMock.mockResolvedValue({ content: 'plain line\n', truncated: false, inode: 5, size: 11, nextOffset: 11 });

    await runAppLogCollectCycle();

    expect(enqueueMock).toHaveBeenCalledTimes(1); // only the file source's rows
    const upserts = dbModule.db.__state.upserts;
    expect(upserts).toHaveLength(1); // only the file source advanced
    expect(upserts[0]?.values.sourceKey).toBe('file:/var/log/x.log');
  });

  it('caps ingested lines per app per cycle', async () => {
    dbModule.db.__state.apps = [app()];
    dbModule.db.__state.profiles = [profile([{ channel: 'docker', parser: 'plain' }])];
    // 6000 lines — the cap is 5000 per app per cycle
    logsMock.mockResolvedValue({ lines: Array.from({ length: 6000 }, (_, i) => `line ${i}`), truncated: false });

    await runAppLogCollectCycle();

    const rows = enqueueMock.mock.calls[0]![0] as unknown[];
    expect(rows).toHaveLength(5000);
  });

  it('no candidates → no broker calls, no enqueues', async () => {
    await runAppLogCollectCycle();
    expect(logsMock).not.toHaveBeenCalled();
    expect(filesMock).not.toHaveBeenCalled();
    expect(enqueueMock).not.toHaveBeenCalled();
  });
});