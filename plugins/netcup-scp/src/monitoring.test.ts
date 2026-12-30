/**
 * Unit tests for the generic vms[] mapping (buildVmRows) — the netcup SCP
 * plugin's rows feed UNM's normalized VMs page via the telemetry worker.
 *
 * The uptime pass-through is the point of these tests: SCP reports real
 * uptime (uptimeInSeconds in the server live info), and the row must carry
 * it first-class so the worker can derive the VMs-page `startedAt` boot
 * instant instead of stamping time-since-UNM-first-observed. Pure — no
 * client, no network (house pattern, cf. firewallCanonical.test.ts).
 */

import type { ScpServer, ScpServerMinimal } from './client/scpClient';
import { buildVmRows, buildUpdateRows } from './monitoring';

function makeServer(opts: {
  id?: number;
  name?: string;
  nickname?: string | null;
  live?: Record<string, unknown> | null;
}): ScpServer {
  const id = opts.id ?? 1;
  return {
    id,
    name: opts.name ?? `vm-${id}`,
    nickname: opts.nickname ?? null,
    serverLiveInfo: (opts.live ?? null) as ScpServer['serverLiveInfo'],
  };
}

function build(servers: ScpServer[]) {
  const minimal: ScpServerMinimal[] = servers.map(({ id, name, nickname }) => ({ id, name, nickname }));
  const byId = new Map(servers.map((s) => [s.id, s]));
  return buildVmRows(minimal, byId);
}

describe('buildVmRows — vendor uptime pass-through', () => {
  it('RUNNING server with SCP uptime → first-class uptimeSeconds (+ extra compat copy)', () => {
    const rows = build([
      makeServer({ id: 7, name: 'web01', live: { state: 'RUNNING', uptimeInSeconds: 7200, cpuCount: 4, currentServerMemoryInMiB: 8192 } }),
    ]);
    expect(rows).toHaveLength(1);
    expect(rows[0].state).toBe('RUNNING');
    expect(rows[0].uptimeSeconds).toBe(7200);
    expect(rows[0].vcpus).toBe(4);
    expect(rows[0].memoryMiB).toBe(8192);
    // Backward-compat copy inside extra stays.
    expect((rows[0].extra as Record<string, unknown>)['uptimeSeconds']).toBe(7200);
  });

  it('uptimeInSeconds null (stopped / unknown) → uptimeSeconds null', () => {
    const rows = build([makeServer({ live: { state: 'SHUTOFF', uptimeInSeconds: null } })]);
    expect(rows[0].state).toBe('STOPPED');
    expect(rows[0].uptimeSeconds).toBeNull();
  });

  it('uptimeInSeconds absent → uptimeSeconds null', () => {
    const rows = build([makeServer({ live: { state: 'RUNNING' } })]);
    expect(rows[0].state).toBe('RUNNING');
    expect(rows[0].uptimeSeconds).toBeNull();
  });

  it('server without live info → uptimeSeconds null, state UNKNOWN', () => {
    const rows = build([makeServer({ live: null })]);
    expect(rows[0].state).toBe('UNKNOWN');
    expect(rows[0].uptimeSeconds).toBeNull();
  });
});

describe('buildVmRows — existing contract unchanged', () => {
  it('state mapping + NIC child rows + description', () => {
    const rows = build([
      makeServer({
        id: 3,
        name: 'db01',
        nickname: 'Database',
        live: {
          state: 'RUNNING',
          uptimeInSeconds: 60,
          machineType: 'vps20',
          autostart: true,
          interfaces: [{ mac: 'AA:BB:CC:DD:EE:FF', driver: 'virtio', speedInMBits: 1000 }],
        },
      }),
    ]);
    const row = rows[0];
    expect(row.state).toBe('RUNNING');
    expect(row.archType).toBe('vps20');
    const extra = row.extra as Record<string, unknown>;
    expect(extra['description']).toBe('Database');
    expect(extra['autostart']).toBe(true);
    const devices = extra['devices'] as Array<{ dtype: string; label?: string; detail?: string }>;
    expect(devices).toHaveLength(1);
    expect(devices[0].dtype).toBe('NIC');
    expect(devices[0].label).toBe('aa:bb:cc:dd:ee:ff');
    expect(devices[0].detail).toContain('1000 MBit/s');
  });

  it('rows sorted by name', () => {
    const rows = build([
      makeServer({ id: 2, name: 'zeta', live: { state: 'RUNNING' } }),
      makeServer({ id: 1, name: 'alpha', live: { state: 'RUNNING' } }),
    ]);
    expect(rows.map((r) => r.name)).toEqual(['alpha', 'zeta']);
  });

  it('empty account → no rows (authoritative wipe)', () => {
    expect(build([])).toEqual([]);
  });
});

/**
 * buildUpdateRows — the QEMU power-cycle signal. netcup's latestQemu=false on
 * a RUNNING server means "vendor wants a hard power cycle" (cf. the
 * CVE-2026-137688 advisory); the row carries the server.reboot/POWERCYCLE
 * apply path so an updateAvailable automation fans the fix out per server.
 */
describe('buildUpdateRows — QEMU power-cycle signal', () => {
  function buildUpdates(servers: ScpServer[]) {
    const minimal: ScpServerMinimal[] = servers.map(({ id, name, nickname }) => ({ id, name, nickname }));
    const byId = new Map(servers.map((s) => [s.id, s]));
    return buildUpdateRows(minimal, byId);
  }

  it('flags a RUNNING server with latestQemu=false with the hard power-cycle apply path', () => {
    const rows = buildUpdates([makeServer({ id: 42, name: 'gwst01', live: { state: 'RUNNING', latestQemu: false } })]);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      available: true,
      kind: 'hypervisor',
      name: 'gwst01',
      rebootRequired: true,
      applyActionId: 'server.reboot',
      applyInput: { serverId: 42, stateOption: 'POWERCYCLE' },
      extra: { state: 'RUNNING' },
    });
    expect(rows[0].releaseNotes).toContain('power cycle');
  });

  it('does not flag latestQemu=true, null or absent (nothing to do)', () => {
    expect(buildUpdates([makeServer({ id: 1, live: { state: 'RUNNING', latestQemu: true } })])).toHaveLength(0);
    expect(buildUpdates([makeServer({ id: 2, live: { state: 'RUNNING', latestQemu: null } })])).toHaveLength(0);
    expect(buildUpdates([makeServer({ id: 3, live: { state: 'RUNNING' } })])).toHaveLength(0);
  });

  it('never flags non-RUNNING servers — an automation must not boot a stopped server', () => {
    expect(buildUpdates([makeServer({ id: 1, live: { state: 'STOPPED', latestQemu: false } })])).toHaveLength(0);
    expect(buildUpdates([makeServer({ id: 2, live: { state: 'CRASHED', latestQemu: false } })])).toHaveLength(0);
    expect(buildUpdates([makeServer({ id: 3, live: null })])).toHaveLength(0);
  });

  it('falls back to the nickname, then to server-<id>, when the name is empty', () => {
    const byNick = buildUpdates([makeServer({ id: 7, name: '', nickname: 'web01', live: { state: 'RUNNING', latestQemu: false } })]);
    expect(byNick[0].name).toBe('web01');
    const byId = buildUpdates([makeServer({ id: 8, name: '', nickname: null, live: { state: 'RUNNING', latestQemu: false } })]);
    expect(byId[0].name).toBe('server-8');
  });

  it('rows sorted by name; empty account → empty array (authoritative wipe)', () => {
    const rows = buildUpdates([
      makeServer({ id: 2, name: 'zeta', live: { state: 'RUNNING', latestQemu: false } }),
      makeServer({ id: 1, name: 'alpha', live: { state: 'RUNNING', latestQemu: false } }),
    ]);
    expect(rows.map((r) => r.name)).toEqual(['alpha', 'zeta']);
    expect(buildUpdates([])).toEqual([]);
  });
});