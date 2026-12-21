/**
 * Unit tests for the workload-access helpers (App Observability Plan 2,
 * Task 3 — SDK half pulled forward per the sequencing ruling):
 * parseDockerInspect maps the docker-inspect document (the Engine API's
 * GET /containers/{name}/json and SSH `docker inspect` return the SAME
 * document) to the health engine's WorkloadResolveResult; capOutput
 * tail-preservingly caps command output before it crosses the plugin→API
 * wire. Pure functions — fixtures only, no HTTP, no SSH.
 */
import { parseDockerInspect, capOutput } from './workload';
import type {
  WorkloadLogsRequestBody,
  WorkloadLogsResult,
  WorkloadFilesRequestBody,
  WorkloadFilesResult,
} from './workload';

describe('workload logs/files wire-shape extensions (Plan 3 Task 4)', () => {
  it('logs request carries the stdout time cursor sinceMs', () => {
    const body: WorkloadLogsRequestBody = { container: 'nextcloud', tail: 500, sinceMs: 1797880899000 };
    expect(body.sinceMs).toBe(1797880899000);
  });
  it('logs result shape is unchanged (lines + truncated)', () => {
    const result: WorkloadLogsResult = { lines: ['a', 'b'], truncated: false };
    expect(result.lines).toHaveLength(2);
  });
  it('files request carries cursor continuation offset/inode', () => {
    const body: WorkloadFilesRequestBody = {
      container: 'nextcloud',
      path: '/var/log/nginx/access.log',
      maxBytes: 65536,
      offset: 4096,
      inode: 12345,
    };
    expect(body.offset).toBe(4096);
    expect(body.inode).toBe(12345);
  });
  it('files result carries inode/size/nextOffset for cursor continuation', () => {
    const result: WorkloadFilesResult = {
      content: 'x',
      truncated: true,
      inode: 12345,
      size: 8192,
      nextOffset: 4096,
    };
    expect(result.inode).toBe(12345);
    expect(result.size).toBe(8192);
    expect(result.nextOffset).toBe(4096);
  });
  it('all new fields are optional — old payloads still typecheck', () => {
    const logs: WorkloadLogsRequestBody = { container: 'c' };
    const files: WorkloadFilesRequestBody = { container: 'c', path: '/p' };
    const filesResult: WorkloadFilesResult = { content: '', truncated: false };
    expect(logs.sinceMs).toBeUndefined();
    expect(files.offset).toBeUndefined();
    expect(files.inode).toBeUndefined();
    expect(filesResult.inode).toBeUndefined();
  });
});

describe('parseDockerInspect', () => {
  const FULL_INSPECT = {
    Id: 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
    NetworkSettings: {
      IPAddress: '',
      Networks: {
        bridge: { IPAddress: '172.17.0.2' },
        proxy: { IPAddress: '172.18.0.3', IPAMConfig: { IPv4Address: '172.18.0.9' } },
      },
      Ports: {
        '80/tcp': [{ HostIp: '0.0.0.0', HostPort: '8080' }],
        '443/tcp': [{ HostIp: '', HostPort: '' }],
      },
    },
    Mounts: [
      { Type: 'bind', Name: '', Source: '/host/data', Destination: '/data', Mode: 'rw', RW: true },
      { Type: 'volume', Name: 'app-config', Source: '/var/lib/docker/volumes/app-config/_data', Destination: '/config', Mode: '', RW: true },
    ],
  };

  it('maps a full inspect document (networks + IPAM, published ports, mounts, id)', () => {
    expect(parseDockerInspect(FULL_INSPECT)).toEqual({
      // legacy IPAddress empty → skipped; IPAMConfig.IPv4Address included; first-seen order
      ips: ['172.17.0.2', '172.18.0.3', '172.18.0.9'],
      // published HostPort only (plain port string); empty HostPort (unpublished) skipped
      ports: ['8080'],
      volumeMounts: [
        { source: '/host/data', destination: '/data', mode: 'rw' },
        { source: '/var/lib/docker/volumes/app-config/_data', destination: '/config' },
      ],
      containerId: FULL_INSPECT.Id,
    });
  });

  it('includes the legacy default-network IPAddress and dedupes', () => {
    expect(parseDockerInspect({
      Id: 'legacy',
      NetworkSettings: { IPAddress: '172.17.0.5', Networks: { bridge: { IPAddress: '172.17.0.5' } } },
    }).ips).toEqual(['172.17.0.5']);
  });

  it('emits an empty result for a minimal document', () => {
    expect(parseDockerInspect({ Id: 'abc' })).toEqual({
      ips: [], ports: [], volumeMounts: [], containerId: 'abc',
    });
  });

  it('tolerates absent or wrongly-shaped Networks/Ports/Mounts (→ empty arrays, no throw)', () => {
    expect(parseDockerInspect({ Id: 'x', NetworkSettings: { Ports: null }, Mounts: 'oops' })).toEqual({
      ips: [], ports: [], volumeMounts: [], containerId: 'x',
    });
    expect(parseDockerInspect({ Id: 'x', NetworkSettings: { Networks: { bridge: 'not-an-object' } } }).ips).toEqual([]);
  });

  it('throws on malformed input (callers map the throw to 404/502)', () => {
    expect(() => parseDockerInspect(null)).toThrow();
    expect(() => parseDockerInspect('inspect-json')).toThrow();
    expect(() => parseDockerInspect(42)).toThrow();
    expect(() => parseDockerInspect([])).toThrow();
    expect(() => parseDockerInspect({})).toThrow(); // no Id
    expect(() => parseDockerInspect({ Id: 42 })).toThrow(); // Id not a string
  });
});

describe('capOutput', () => {
  it('passes output at or under the cap through untouched', () => {
    expect(capOutput('hello', 1024)).toEqual({ text: 'hello', truncated: false });
    expect(capOutput('abcde', 5)).toEqual({ text: 'abcde', truncated: false });
  });

  it('caps to the TAIL, byte-exact (most-recent output is the useful part)', () => {
    const text = 'A'.repeat(50) + 'BCDEFGHIJK'; // 60 bytes; last 10 = 'BCDEFGHIJK'
    expect(capOutput(text, 10)).toEqual({ text: 'BCDEFGHIJK', truncated: true });
  });

  it('is byte-exact with multibyte UTF-8 and strips a split leading char', () => {
    // 'aaaéé' = 7 UTF-8 bytes (é = C3 A9). Last 3 bytes = A9 C3 A9 →
    // A9 decodes to a leading U+FFFD (split char) → stripped → 'é'.
    expect(capOutput('aaaéé', 3)).toEqual({ text: 'é', truncated: true });
    // Whole chars: last 4 bytes = two complete é.
    expect(capOutput('aaaéé', 4)).toEqual({ text: 'éé', truncated: true });
  });

  it('clamps non-positive and non-finite caps to empty output', () => {
    expect(capOutput('abc', 0)).toEqual({ text: '', truncated: true });
    expect(capOutput('abc', -5)).toEqual({ text: '', truncated: true });
    expect(capOutput('abc', Number.NaN)).toEqual({ text: '', truncated: true });
  });

  it('empty input is never truncated', () => {
    expect(capOutput('', 0)).toEqual({ text: '', truncated: false });
    expect(capOutput('', 1024)).toEqual({ text: '', truncated: false });
  });
});