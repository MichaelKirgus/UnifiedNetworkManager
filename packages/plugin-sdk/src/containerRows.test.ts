/**
 * Unit tests for the shared container-row contract + compose-grouping helpers
 * (containerRows.ts) — the code extracted verbatim from plugins/docker/src/
 * inventory.ts and plugins/generic-ssh/src/containers.ts. Pure functions:
 * fixture rows in, expected groups/summary out. No docker, no SSH.
 *
 * Two raw shapes are covered deliberately:
 *   - Engine API /containers/json entries (the docker plugin's source),
 *   - `docker inspect` documents (generic-ssh's source, State object +
 *     Networks[].IPAddress), including the injectable netDetail resolver.
 */
import {
  COMPOSE_PROJECT_LABEL,
  containerName,
  stateOf,
  cleanStartedAt,
  startedAtOf,
  engineApiNetDetail,
  inspectNetDetail,
  volumeMounts,
  serviceDetail,
  aggregateState,
  dedupePortMappings,
  dedupeVolumes,
  buildContainerRows,
  summarizeComposeProjects,
} from './containerRows';
import type { DockerContainerRaw, ContainerRow, UnmContainerRow } from './containerRows';

// --- Fixtures -------------------------------------------------------------------

/** Engine API /containers/json shape (plugins/docker source). */
const ENGINE_WEB_NGINX: DockerContainerRaw = {
  Id: 'aaa111',
  Names: ['/web-nginx'],
  Image: 'nginx:1.27-alpine',
  State: 'running',
  Labels: { [COMPOSE_PROJECT_LABEL]: 'web', 'com.docker.compose.project.working_dir': '/opt/compose/web' },
  Ports: [
    { PrivatePort: 80, PublicPort: 8080, Type: 'tcp' },
    { PrivatePort: 443, PublicPort: 8443, Type: 'tcp' },
  ],
  NetworkSettings: {
    Networks: {
      bridge: { MacAddress: '02:42:ac:11:00:02', IPAMConfig: { IPv4Address: '172.17.0.2' } },
    },
  },
  Mounts: [
    { Type: 'bind', Source: '/opt/compose/web/nginx.conf', Destination: '/etc/nginx/nginx.conf', Mode: 'ro' },
    { Type: 'tmpfs', Source: '', Destination: '/cache' },
  ],
};

const ENGINE_WEB_REDIS: DockerContainerRaw = {
  Id: 'bbb222',
  Names: ['/web-redis'],
  Image: 'redis:7-alpine',
  State: 'exited',
  ExitCode: 0,
  Labels: { [COMPOSE_PROJECT_LABEL]: 'web' },
  NetworkSettings: {
    Networks: {
      bridge: { MacAddress: '02:42:ac:11:00:03', IPAMConfig: { IPv4Address: '172.17.0.3' } },
    },
  },
  Mounts: [{ Type: 'volume', Name: 'redis-data', Source: '/var/lib/docker/volumes/redis-data/_data', Destination: '/data', Mode: 'rw' }],
};

/** Standalone container — no compose label → its own single-container row. */
const ENGINE_STANDALONE: DockerContainerRaw = {
  Id: 'ccc333',
  Names: ['/portainer'],
  Image: 'portainer/portainer-ce:latest',
  State: 'running',
  StartedAt: '2026-12-01T10:00:00Z',
  Ports: [{ PrivatePort: 9000, PublicPort: 9000, Type: 'tcp' }],
};

/** `docker inspect` shape (plugins/generic-ssh source): State object,
 *  Networks[].IPAddress instead of IPAMConfig. */
const INSPECT_APP: DockerContainerRaw = {
  Id: 'ddd444',
  Name: '/app-server',
  Image: 'app:2.0',
  State: { Status: 'running', StartedAt: '2026-12-02T08:30:00Z' },
  Labels: { [COMPOSE_PROJECT_LABEL]: 'apps' },
  NetworkSettings: {
    Networks: {
      bridge: { MacAddress: '02:42:ac:12:00:05', IPAddress: '172.18.0.5' },
    },
  },
};

// --- Pure helpers -----------------------------------------------------------------

describe('containerName', () => {
  it('strips the leading slash from the first name', () => {
    expect(containerName({ Names: ['/web-nginx', '/alt'] })).toBe('web-nginx');
  });
  it('falls back to "unknown" for missing/empty names', () => {
    expect(containerName({})).toBe('unknown');
    expect(containerName({ Names: [] })).toBe('unknown');
    expect(containerName({ Names: [''] })).toBe('unknown');
  });
});

describe('stateOf', () => {
  it('lowercases the Engine API string state', () => {
    expect(stateOf({ State: 'Running' })).toBe('running');
    expect(stateOf({ State: 'exited' })).toBe('exited');
  });
  it('reads the inspect { Status } object', () => {
    expect(stateOf({ State: { Status: 'Running' } })).toBe('running');
  });
  it('returns "" for missing/unknown shapes', () => {
    expect(stateOf({})).toBe('');
    expect(stateOf({ State: {} })).toBe('');
  });
});

describe('cleanStartedAt', () => {
  it('passes valid ISO timestamps through', () => {
    expect(cleanStartedAt('2026-12-01T10:00:00Z')).toBe('2026-12-01T10:00:00Z');
  });
  it('maps Go zero time, empty and unparseable values to null', () => {
    expect(cleanStartedAt('0001-01-01T00:00:00Z')).toBeNull();
    expect(cleanStartedAt('')).toBeNull();
    expect(cleanStartedAt('not-a-date')).toBeNull();
    expect(cleanStartedAt(undefined)).toBeNull();
    expect(cleanStartedAt(123)).toBeNull();
  });
});

describe('startedAtOf', () => {
  it('reads top-level StartedAt (newer engines)', () => {
    expect(startedAtOf({ StartedAt: '2026-12-01T10:00:00Z' })).toBe('2026-12-01T10:00:00Z');
  });
  it('reads StartedAt nested under the inspect State object', () => {
    expect(startedAtOf({ State: { Status: 'running', StartedAt: '2026-12-02T08:30:00Z' } })).toBe('2026-12-02T08:30:00Z');
  });
  it('returns undefined when neither shape carries it', () => {
    expect(startedAtOf({ State: 'running' })).toBeUndefined();
  });
});

describe('aggregateState', () => {
  it('applies the running > restarting > paused > dead > stopped precedence', () => {
    expect(aggregateState(['exited', 'running'])).toBe('RUNNING');
    expect(aggregateState(['restarting', 'exited'])).toBe('RESTARTING');
    expect(aggregateState(['restarting', 'paused'])).toBe('RESTARTING');
    expect(aggregateState(['paused', 'exited'])).toBe('PAUSED');
    expect(aggregateState(['dead', 'exited'])).toBe('ERROR');
    expect(aggregateState(['exited', 'created'])).toBe('STOPPED');
    expect(aggregateState([])).toBe('STOPPED');
  });
});

describe('volumeMounts', () => {
  it('keeps bind + volume mounts, skips tmpfs and sourceless entries', () => {
    const vols = volumeMounts({
      Mounts: [
        { Type: 'bind', Source: '/host/a', Destination: '/a', Mode: 'ro' },
        { Type: 'tmpfs', Source: '/tmp-noise', Destination: '/cache' },
        { Type: 'volume', Source: '', Destination: '/skip' },
        { Type: 'volume', Name: 'v', Source: '/var/lib/docker/volumes/v/_data', Destination: '/data', Mode: 'rw' },
      ],
    });
    expect(vols).toEqual([
      { source: '/host/a', target: '/a', mode: 'ro' },
      { source: '/var/lib/docker/volumes/v/_data', target: '/data', mode: 'rw' },
    ]);
  });
  it('detects ro mode from the Mode string', () => {
    expect(volumeMounts({ Mounts: [{ Source: '/s', Mode: 'ro' }] })[0].mode).toBe('ro');
    expect(volumeMounts({ Mounts: [{ Source: '/s', Mode: 'rw' }] })[0].mode).toBe('rw');
  });
});

describe('dedupePortMappings', () => {
  it('keeps the first of each host→container/protocol triple, sorted by host port', () => {
    const out = dedupePortMappings([
      { hostPort: 8443, containerPort: 443, protocol: 'tcp' },
      { hostPort: 8080, containerPort: 80, protocol: 'tcp' },
      { hostPort: 8080, containerPort: 80, protocol: 'tcp' }, // duplicate
      { hostPort: 8080, containerPort: 80, protocol: 'udp' }, // same ports, other proto
    ]);
    expect(out).toEqual([
      { hostPort: 8080, containerPort: 80, protocol: 'tcp' },
      { hostPort: 8080, containerPort: 80, protocol: 'udp' },
      { hostPort: 8443, containerPort: 443, protocol: 'tcp' },
    ]);
  });
});

describe('dedupeVolumes', () => {
  it('keeps the first of each source+target pair, sorted by source', () => {
    const out = dedupeVolumes([
      { source: '/z', target: '/tz', mode: 'rw' },
      { source: '/a', target: '/ta', mode: 'ro' },
      { source: '/z', target: '/tz', mode: 'ro' }, // duplicate
    ]);
    expect(out).toEqual([
      { source: '/a', target: '/ta', mode: 'ro' },
      { source: '/z', target: '/tz', mode: 'rw' },
    ]);
  });
});

describe('net-detail resolvers (the one divergent helper)', () => {
  const c: DockerContainerRaw = {
    NetworkSettings: {
      Networks: {
        bridge: { MacAddress: '02:42:ac:11:00:02', IPAMConfig: { IPv4Address: '172.17.0.2' }, IPAddress: '172.17.0.2' },
      },
    },
  };
  it('engineApiNetDetail reads IPAMConfig statics (docker plugin behavior)', () => {
    expect(engineApiNetDetail(c)).toEqual({ ip: '172.17.0.2', mac: '02:42:ac:11:00:02' });
  });
  it('inspectNetDetail reads Networks[].IPAddress (generic-ssh plugin behavior)', () => {
    const inspectShaped: DockerContainerRaw = {
      NetworkSettings: { Networks: { bridge: { MacAddress: '02:42:ac:12:00:05', IPAddress: '172.18.0.5' } } },
    };
    expect(inspectNetDetail(inspectShaped)).toEqual({ ip: '172.18.0.5', mac: '02:42:ac:12:00:05' });
  });
  it('inspectNetDetail ignores IPAMConfig-only data (returns null ip + fallback mac)', () => {
    const ipamOnly: DockerContainerRaw = {
      NetworkSettings: { Networks: { bridge: { MacAddress: '02:42:ac:11:00:02', IPAMConfig: { IPv4Address: '172.17.0.2' } } } },
    };
    expect(inspectNetDetail(ipamOnly)).toEqual({ ip: null, mac: '02:42:ac:11:00:02' });
  });
  it('both fall back to the first MAC-carrying net when no IP is found', () => {
    const noIp: DockerContainerRaw = { NetworkSettings: { Networks: { bridge: { MacAddress: '02:42:ac:11:00:09' } } } };
    expect(engineApiNetDetail(noIp)).toEqual({ ip: null, mac: '02:42:ac:11:00:09' });
    expect(inspectNetDetail(noIp)).toEqual({ ip: null, mac: '02:42:ac:11:00:09' });
  });
});

describe('serviceDetail', () => {
  it('maps an Engine API container to the tree detail row', () => {
    expect(serviceDetail(ENGINE_WEB_NGINX)).toEqual({
      service: 'web-nginx',
      image: 'nginx:1.27-alpine',
      state: 'running',
      ip: '172.17.0.2',
      mac: '02:42:ac:11:00:02',
      startedAt: null,
      volumes: [{ source: '/opt/compose/web/nginx.conf', target: '/etc/nginx/nginx.conf', mode: 'ro' }],
      exposedPorts: [], // Engine API list shape carries no Config
    });
  });
  it('nulls out <none> images and lowercases the inspect State', () => {
    const d = serviceDetail({ Names: ['/x'], Image: '<none>', State: { Status: 'Running' } });
    expect(d.image).toBeNull();
    expect(d.state).toBe('running');
  });
  it('honors an injected netDetail resolver', () => {
    const d = serviceDetail(INSPECT_APP, inspectNetDetail);
    expect(d.ip).toBe('172.18.0.5');
    expect(d.state).toBe('running');
    expect(d.startedAt).toBe('2026-12-02T08:30:00Z');
  });
});

// --- buildContainerRows -------------------------------------------------------------

describe('buildContainerRows (Engine API fixtures — docker plugin behavior)', () => {
  const rows = buildContainerRows([ENGINE_WEB_REDIS, ENGINE_WEB_NGINX, ENGINE_STANDALONE]);

  it('groups compose members into one App row and sorts rows by name', () => {
    expect(rows.map((r) => r.name)).toEqual(['portainer', 'web']);
  });

  it('aggregates compose state from member states (RUNNING wins over exited)', () => {
    const web = rows.find((r) => r.name === 'web')!;
    expect(web.state).toBe('RUNNING');
    expect(web.extra?.containerCount).toBe(2);
    // members sorted by container name inside the row
    expect((web.extra?.containers as Array<{ service: string }>).map((c) => c.service)).toEqual(['web-nginx', 'web-redis']);
  });

  it('carries app-level image/startedAt only for single-container rows', () => {
    const web = rows.find((r) => r.name === 'web')!;
    const solo = rows.find((r) => r.name === 'portainer')!;
    expect(web.image).toBeNull();
    expect(web.startedAt).toBeNull();
    expect(solo.image).toBe('portainer/portainer-ce:latest');
    expect(solo.startedAt).toBe('2026-12-01T10:00:00Z');
    expect(solo.state).toBe('RUNNING');
  });

  it('builds the extra aggregates: networks, ips, ports, portMappings, volumeMounts', () => {
    const web = rows.find((r) => r.name === 'web')!;
    const extra = web.extra as Record<string, unknown>;
    expect(extra.networks).toEqual([{ name: 'bridge' }]);
    expect(extra.ips).toEqual(['172.17.0.2', '172.17.0.3']);
    expect(extra.ports).toEqual([8080, 8443]);
    expect(extra.portMappings).toEqual([
      { hostPort: 8080, containerPort: 80, protocol: 'tcp' },
      { hostPort: 8443, containerPort: 443, protocol: 'tcp' },
    ]);
    expect(extra.volumeMounts).toEqual([
      { source: '/opt/compose/web/nginx.conf', target: '/etc/nginx/nginx.conf', mode: 'ro' },
      { source: '/var/lib/docker/volumes/redis-data/_data', target: '/data', mode: 'rw' },
    ]);
  });

  it('skips null/non-object entries defensively', () => {
    const withJunk = buildContainerRows([null as unknown as DockerContainerRaw, ENGINE_STANDALONE]);
    expect(withJunk).toHaveLength(1);
    expect(withJunk[0].name).toBe('portainer');
  });

  it('treats an empty-label project as standalone (falsy label check)', () => {
    const emptyLabel: DockerContainerRaw = { Id: 'e', Names: ['/x'], State: 'running', Labels: { [COMPOSE_PROJECT_LABEL]: '' } };
    const out = buildContainerRows([emptyLabel]);
    expect(out).toHaveLength(1);
    expect(out[0].name).toBe('x');
  });
});

describe('buildContainerRows (inspect fixtures — generic-ssh plugin behavior)', () => {
  it('groups by compose label and reads the inspect State object', () => {
    const rows = buildContainerRows([INSPECT_APP], { netDetail: inspectNetDetail });
    expect(rows).toHaveLength(1);
    expect(rows[0].name).toBe('apps');
    expect(rows[0].state).toBe('RUNNING');
    expect(rows[0].image).toBe('app:2.0'); // single-container row
    expect(rows[0].startedAt).toBe('2026-12-02T08:30:00Z');
    const detail = (rows[0].extra?.containers as Array<Record<string, unknown>>)[0];
    expect(detail.ip).toBe('172.18.0.5'); // IPAddress via inspectNetDetail
  });

  it('default resolver is engineApiNetDetail — inspect-only IPAddress data yields null ip', () => {
    const rows = buildContainerRows([INSPECT_APP]); // no options → docker-plugin default
    const detail = (rows[0].extra?.containers as Array<Record<string, unknown>>)[0];
    expect(detail.ip).toBeNull();
    expect(detail.mac).toBe('02:42:ac:12:00:05');
  });
});

describe('buildContainerRows return typing', () => {
  it('rows are assignable to both ContainerRow and the historical UnmContainerRow alias', () => {
    const rows: ContainerRow[] = buildContainerRows([ENGINE_STANDALONE]);
    const legacy: UnmContainerRow[] = rows; // type alias — compile-time check
    expect(legacy).toHaveLength(1);
  });
});

// --- summarizeComposeProjects ---------------------------------------------------------

describe('summarizeComposeProjects', () => {
  it('groups by the compose label, excludes standalone containers, sorts entries', () => {
    const summary = summarizeComposeProjects([ENGINE_WEB_NGINX, ENGINE_WEB_REDIS, ENGINE_STANDALONE, INSPECT_APP]);
    expect(summary.total).toBe(2);
    expect(summary.running).toBe(2);
    expect(summary.entries).toEqual([
      { name: 'apps', state: 'RUNNING', containers: 1, runningContainers: 1 },
      { name: 'web', state: 'RUNNING', containers: 2, runningContainers: 1 },
    ]);
  });

  it('marks a project STOPPED when no member is running', () => {
    const stopped: DockerContainerRaw = { Id: 's1', Names: ['/s1'], State: 'exited', Labels: { [COMPOSE_PROJECT_LABEL]: 'halted' } };
    const summary = summarizeComposeProjects([stopped]);
    expect(summary).toEqual({ total: 1, running: 0, entries: [{ name: 'halted', state: 'STOPPED', containers: 1, runningContainers: 0 }] });
  });

  it('counts inspect State objects as running (stateOf unification)', () => {
    const summary = summarizeComposeProjects([INSPECT_APP]);
    expect(summary.entries[0]).toEqual({ name: 'apps', state: 'RUNNING', containers: 1, runningContainers: 1 });
  });

  it('returns an empty summary for empty/junk input', () => {
    expect(summarizeComposeProjects([])).toEqual({ total: 0, running: 0, entries: [] });
    expect(summarizeComposeProjects([null as unknown as DockerContainerRaw])).toEqual({ total: 0, running: 0, entries: [] });
  });
});

// --- exposedPorts (image EXPOSE) ---------------------------------------------------

describe('exposedPorts extraction', () => {
  const inspectRaw = (exposed: Record<string, unknown>) => ({
    Names: ['/web'],
    State: 'running',
    Config: { ExposedPorts: exposed },
  });

  it('extracts container ports from Config.ExposedPorts keys', () => {
    const rows = buildContainerRows([inspectRaw({ '80/tcp': {}, '443/tcp': {}, '53/udp': {} })]);
    expect(rows[0].extra).toMatchObject({ exposedPorts: [53, 80, 443] });
  });

  it('serviceDetail carries per-container exposedPorts', () => {
    expect(serviceDetail(inspectRaw({ '8080/tcp': {} })).exposedPorts).toEqual([8080]);
  });

  it('list data without Config yields empty exposedPorts', () => {
    const rows = buildContainerRows([{ Names: ['/x'], State: 'running' }]);
    expect(rows[0].extra).toMatchObject({ exposedPorts: [] });
  });

  it('skips range and malformed keys', () => {
    const rows = buildContainerRows([inspectRaw({ '8000-8010/tcp': {}, 'abc': {}, '80/tcp': {} })]);
    expect(rows[0].extra).toMatchObject({ exposedPorts: [80] });
  });
});
