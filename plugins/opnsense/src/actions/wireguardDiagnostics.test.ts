/**
 * Unit tests for the WireGuard diagnostics mapper (pure join logic) and the
 * envelope extractors. Fixtures are transcribed from the firmware contract in
 * docs/superpowers/specs/2026-12-13-wireguard-diagnostics-design.md
 * (OPNsense core 26.7: ServiceController::showAction enrichment +
 * ApiMutableServiceControllerBase::statusAction + Client.xml fields).
 */
import {
  buildWgDiagnostics,
  extractKeyedPeers,
  extractServerNames,
  extractShowRows,
  WG_STALE_AFTER_S,
} from './wireguardDiagnostics';
import type { WgDiagnosticsInput, WgDiagnosticsResult } from './wireguardDiagnostics';

// --- fixtures (firmware shapes) ------------------------------------------------

const peerRow = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  type: 'peer',
  if: 'wg1',
  ifname: 'HQ',
  name: 'peer-a',
  'public-key': 'PUB_A',
  endpoint: '203.0.113.10:51820',
  'latest-handshake-age': 42,
  'latest-handshake-epoch': '2026-12-13 10:00:00',
  'transfer-rx': 1000,
  'transfer-tx': 2000,
  'peer-status': 'online',
  ...over,
});

const ifaceRow = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  type: 'interface',
  if: 'wg1',
  ifname: 'HQ',
  name: 'server-hq',
  'public-key': 'SRV_PUB_1',
  'listen-port': 51820,
  ...over,
});

const configuredPeer = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  enabled: '1',
  name: 'peer-a',
  pubkey: 'PUB_A',
  tunneladdress: ['10.255.0.2/32'],
  serveraddress: '203.0.113.10',
  server: 'srv-uuid-1',
  ...over,
});

const baseInput = (over: Partial<WgDiagnosticsInput> = {}): WgDiagnosticsInput => ({
  serviceStatus: { status: 'running' },
  runtimeRows: [ifaceRow()],
  configuredPeers: { 'peer-uuid-1': configuredPeer() },
  serverNames: { 'srv-uuid-1': 'HQ' },
  failures: [],
  ...over,
});

const findPeer = (r: WgDiagnosticsResult, key: string) =>
  r.peers.find((p) => p.pubkey === key || p.name === key);

// --- mapper: verdicts ----------------------------------------------------------

describe('buildWgDiagnostics — verdicts', () => {
  it('joins a healthy peer: configured state + online runtime row', () => {
    const r = buildWgDiagnostics(baseInput({ runtimeRows: [ifaceRow(), peerRow()] }));
    const p = findPeer(r, 'PUB_A')!;
    expect(p.verdict).toBe('healthy');
    expect(p.enabled).toBe(true);
    expect(p.name).toBe('peer-a');
    expect(p.servers).toEqual(['HQ']);
    expect(p.allowedIps).toEqual(['10.255.0.2/32']);
    expect(p.endpoint).toBe('203.0.113.10');
    expect(p.runtime).toHaveLength(1);
    expect(p.runtime[0]).toEqual({
      if: 'wg1',
      ifname: 'HQ',
      endpoint: '203.0.113.10:51820',
      latestHandshakeAge: 42,
      latestHandshakeEpoch: '2026-12-13 10:00:00',
      transferRx: 1000,
      transferTx: 2000,
      peerStatus: 'online',
    });
    expect(r.summary).toMatchObject({ configuredPeers: 1, enabledPeers: 1, healthy: 1 });
    expect(r.findings).toEqual([]);
  });

  it('stale verdict carries the age and the firmware threshold in the finding', () => {
    const r = buildWgDiagnostics(
      baseInput({
        runtimeRows: [ifaceRow(), peerRow({ 'latest-handshake-age': 412, 'peer-status': 'stale' })],
      }),
    );
    const p = findPeer(r, 'PUB_A')!;
    expect(p.verdict).toBe('stale');
    expect(r.summary.stale).toBe(1);
    const line = r.findings.find((f) => f.includes('stale handshake'));
    expect(line).toContain('412s');
    expect(line).toContain(`> ${WG_STALE_AFTER_S}s`);
    expect(line).toContain('(HQ)');
  });

  it('no-handshake verdict when the runtime row has no handshake at all', () => {
    const r = buildWgDiagnostics(
      baseInput({
        runtimeRows: [
          ifaceRow(),
          peerRow({ 'latest-handshake-age': null, 'peer-status': 'offline', 'transfer-rx': 0, 'transfer-tx': 0 }),
        ],
      }),
    );
    expect(findPeer(r, 'PUB_A')!.verdict).toBe('no-handshake');
    expect(r.findings.join('\n')).toContain('no handshake recorded');
  });

  it('not-running verdict for an enabled configured peer with no runtime row', () => {
    const r = buildWgDiagnostics(baseInput({ runtimeRows: [ifaceRow()] }));
    expect(findPeer(r, 'PUB_A')!.verdict).toBe('not-running');
    const line = r.findings.find((f) => f.includes('no runtime state'));
    expect(line).toContain("assigned to 'HQ'");
    expect(r.summary.notRunning).toBe(1);
  });

  it('disabled peers are listed but excluded from health expectations', () => {
    const r = buildWgDiagnostics(
      baseInput({ configuredPeers: { 'peer-uuid-1': configuredPeer({ enabled: '0' }) } }),
    );
    const p = findPeer(r, 'PUB_A')!;
    expect(p.verdict).toBe('disabled');
    expect(r.summary.disabled).toBe(1);
    expect(r.summary.enabledPeers).toBe(0);
    expect(r.findings).toEqual([]);
  });

  it('handshake-age boundary: 300 s healthy, 301 s stale (age-derived without peer-status)', () => {
    const okRow = peerRow({ name: 'p-ok', 'public-key': 'PUB_OK', 'latest-handshake-age': 300 });
    delete okRow['peer-status'];
    const oldRow = peerRow({ name: 'p-old', 'public-key': 'PUB_OLD', 'latest-handshake-age': 301 });
    delete oldRow['peer-status'];
    const r = buildWgDiagnostics(
      baseInput({
        runtimeRows: [ifaceRow(), okRow, oldRow],
        configuredPeers: {
          a: configuredPeer({ pubkey: 'PUB_OK', name: 'p-ok' }),
          b: configuredPeer({ pubkey: 'PUB_OLD', name: 'p-old' }),
        },
      }),
    );
    expect(findPeer(r, 'PUB_OK')!.verdict).toBe('healthy');
    expect(findPeer(r, 'PUB_OLD')!.verdict).toBe('stale');
  });

  it('multi-server peer: most recent handshake wins, all rows listed', () => {
    const r = buildWgDiagnostics(
      baseInput({
        runtimeRows: [
          ifaceRow(),
          peerRow({ if: 'wg1', ifname: 'HQ', 'latest-handshake-age': 500, 'peer-status': 'stale' }),
          peerRow({ if: 'wg2', ifname: 'Branch', 'latest-handshake-age': 10, 'peer-status': 'online' }),
        ],
      }),
    );
    const p = findPeer(r, 'PUB_A')!;
    expect(p.verdict).toBe('healthy');
    expect(p.runtime).toHaveLength(2);
  });

  it('unknown peer-status value falls back to age derivation with a note', () => {
    const r = buildWgDiagnostics(
      baseInput({ runtimeRows: [ifaceRow(), peerRow({ 'peer-status': 'weird', 'latest-handshake-age': 5 })] }),
    );
    const p = findPeer(r, 'PUB_A')!;
    expect(p.verdict).toBe('healthy');
    expect(p.notes.join(' ')).toContain('unrecognised peer-status');
  });
});

// --- mapper: drift + degradation -------------------------------------------------

describe('buildWgDiagnostics — drift and degradation', () => {
  it('runtime peer matching no configured peer is reported as drift', () => {
    const r = buildWgDiagnostics(
      baseInput({
        runtimeRows: [ifaceRow(), peerRow({ 'public-key': 'PUB_GHOST', name: '' })],
      }),
    );
    const ghost = r.peers.find((p) => p.pubkey === 'PUB_GHOST')!;
    expect(ghost.verdict).toBe('unconfigured');
    expect(ghost.enabled).toBeNull();
    expect(ghost.notes.join(' ')).toContain('service/reconfigure');
    expect(r.summary.unconfiguredRuntime).toBe(1);
    expect(r.findings.join('\n')).toContain('config/runtime drift');
  });

  it('disabled peer with runtime rows gets a drift note', () => {
    const r = buildWgDiagnostics(
      baseInput({
        configuredPeers: { 'peer-uuid-1': configuredPeer({ enabled: '0' }) },
        runtimeRows: [ifaceRow(), peerRow()],
      }),
    );
    const p = findPeer(r, 'PUB_A')!;
    expect(p.verdict).toBe('disabled');
    expect(p.notes.join(' ')).toContain('config/runtime drift');
  });

  it('configuredPeers null → runtime-only mode with verdicts from rows', () => {
    const r = buildWgDiagnostics(
      baseInput({
        configuredPeers: null,
        runtimeRows: [ifaceRow(), peerRow(), peerRow({ 'public-key': 'PUB_B', name: 'peer-b', 'peer-status': 'offline', 'latest-handshake-age': null })],
        failures: ['configured peer list read failed: HTTP 502 — reporting runtime state only'],
      }),
    );
    expect(r.peers).toHaveLength(2);
    expect(findPeer(r, 'PUB_A')!.verdict).toBe('healthy');
    expect(findPeer(r, 'PUB_A')!.enabled).toBeNull();
    expect(findPeer(r, 'PUB_B')!.verdict).toBe('no-handshake');
    expect(r.findings[0]).toContain('configured peer list read failed');
    expect(r.summary.configuredPeers).toBe(0);
  });

  it('serviceStatus null → status null plus an unavailable finding', () => {
    const r = buildWgDiagnostics(baseInput({ serviceStatus: null }));
    expect(r.service.status).toBeNull();
    expect(r.findings.join('\n')).toContain('service status unavailable');
  });

  it('stopped service + empty rows → stopped finding, peers not-running', () => {
    const r = buildWgDiagnostics(
      baseInput({ serviceStatus: { status: 'stopped' }, runtimeRows: [] }),
    );
    expect(r.findings.join('\n')).toContain('service is stopped');
    expect(findPeer(r, 'PUB_A')!.verdict).toBe('not-running');
  });

  it('running service with zero interface rows raises the not-applied finding', () => {
    const r = buildWgDiagnostics(baseInput({ runtimeRows: [] }));
    expect(r.findings.join('\n')).toContain('no WireGuard interfaces are up');
  });

  it('unattributable runtime rows (no public-key) are reported, never dropped', () => {
    const row: Record<string, unknown> = peerRow();
    delete row['public-key'];
    const r = buildWgDiagnostics(baseInput({ runtimeRows: [ifaceRow(), row] }));
    expect(r.findings.join('\n')).toContain('carry no public-key');
    // The configured peer still yields an entry — but with no runtime row attached.
    const p = findPeer(r, 'PUB_A')!;
    expect(p.runtime).toHaveLength(0);
    expect(p.verdict).toBe('not-running');
  });

  it('unknown row types are reported, not interpreted', () => {
    const r = buildWgDiagnostics(
      baseInput({ runtimeRows: [ifaceRow(), { type: 'mystery', foo: 1 }] }),
    );
    expect(r.findings.join('\n')).toContain('unrecognised type');
  });
});

// --- mapper: tolerant parsing ----------------------------------------------------

describe('buildWgDiagnostics — tolerant parsing', () => {
  it('underscore key variants and string numbers parse', () => {
    const row: Record<string, unknown> = {
      type: 'peer',
      if: 'wg1',
      ifname: 'HQ',
      'public-key': 'PUB_A',
      endpoint: '203.0.113.10:51820',
      latest_handshake_age: '55',
      latest_handshake_epoch: '2026-12-13 10:00:00',
      transfer_rx: '1234',
      // transfer_tx absent entirely
      // peer-status absent (older firmware)
    };
    const r = buildWgDiagnostics(baseInput({ runtimeRows: [ifaceRow(), row] }));
    const p = findPeer(r, 'PUB_A')!;
    expect(p.runtime[0].latestHandshakeAge).toBe(55);
    expect(p.runtime[0].transferRx).toBe(1234);
    expect(p.runtime[0].transferTx).toBeNull();
    expect(p.verdict).toBe('healthy'); // age-derived: 55 <= 300
  });

  it('healthy peer with zero traffic gets the no-traffic note', () => {
    const r = buildWgDiagnostics(
      baseInput({ runtimeRows: [ifaceRow(), peerRow({ 'transfer-rx': 0, 'transfer-tx': 0 })] }),
    );
    expect(findPeer(r, 'PUB_A')!.notes.join(' ')).toContain('no traffic since service start');
  });

  it('no-traffic note is not raised when transfer fields are unknown', () => {
    const row = { ...peerRow() };
    delete row['transfer-rx'];
    delete row['transfer-tx'];
    const r = buildWgDiagnostics(baseInput({ runtimeRows: [ifaceRow(), row] }));
    expect(findPeer(r, 'PUB_A')!.notes).toHaveLength(0);
  });

  it('name and endpoint fall back to runtime values when config lacks them', () => {
    const r = buildWgDiagnostics(
      baseInput({
        runtimeRows: [ifaceRow(), peerRow()],
        configuredPeers: { 'peer-uuid-1': configuredPeer({ name: '', serveraddress: '' }) },
      }),
    );
    const p = findPeer(r, 'PUB_A')!;
    expect(p.name).toBe('peer-a'); // runtime row name
    expect(p.endpoint).toBe('203.0.113.10:51820'); // runtime endpoint
  });

  it('servers relation shape (live 26.x): selected entries by name, unselected excluded', () => {
    const r = buildWgDiagnostics(
      baseInput({
        configuredPeers: {
          'peer-uuid-1': configuredPeer({
            server: undefined,
            servers: {
              'srv-1': { selected: 1, value: 'HQ' },
              'srv-2': { selected: 0, value: 'Branch' },
            },
          }),
        },
      }),
    );
    expect(findPeer(r, 'PUB_A')!.servers).toEqual(['HQ']);
  });

  it('servers relation without value falls back to the serverNames map, then uuid', () => {
    const r = buildWgDiagnostics(
      baseInput({
        configuredPeers: {
          'peer-uuid-1': configuredPeer({ server: undefined, servers: { 'srv-9': { selected: 1 } } }),
        },
      }),
    );
    expect(findPeer(r, 'PUB_A')!.servers).toEqual(['srv-9']);
  });

  it('comma-separated server field resolves through serverNames; unknown uuids stay raw', () => {
    const r = buildWgDiagnostics(
      baseInput({
        serverNames: { 'srv-uuid-1': 'HQ', 'srv-2': 'Branch' },
        configuredPeers: { 'peer-uuid-1': configuredPeer({ server: 'srv-uuid-1,srv-2,srv-3' }) },
      }),
    );
    expect(findPeer(r, 'PUB_A')!.servers).toEqual(['HQ', 'Branch', 'srv-3']);
  });
});

// --- extractors --------------------------------------------------------------------

describe('extractShowRows', () => {
  it('accepts the searchRecordsetBase envelope and bare arrays', () => {
    expect(extractShowRows({ rows: [{ type: 'peer' }], total: 1 })).toEqual([{ type: 'peer' }]);
    expect(extractShowRows([{ type: 'peer' }])).toEqual([{ type: 'peer' }]);
    expect(extractShowRows({ rows: [] })).toEqual([]);
  });

  it('rejects unrecognisable envelopes with null', () => {
    expect(extractShowRows({ total: 0 })).toBeNull();
    expect(extractShowRows('not an envelope')).toBeNull();
    expect(extractShowRows(null)).toBeNull();
    expect(extractShowRows({ rows: 'nope' })).toBeNull();
  });
});

describe('extractKeyedPeers', () => {
  it('keeps object values of a keyed record, skipping metadata', () => {
    const out = extractKeyedPeers({ 'peer-1': { pubkey: 'A' }, total: 1, current: 1 });
    expect(out).toEqual({ 'peer-1': { pubkey: 'A' } });
  });

  it('keys rows/envelope/array shapes by uuid, then name, then index', () => {
    expect(extractKeyedPeers({ rows: [{ uuid: 'u1', name: 'n' }] })).toEqual({ u1: { uuid: 'u1', name: 'n' } });
    expect(extractKeyedPeers([{ name: 'n' }])).toEqual({ n: { name: 'n' } });
    expect(extractKeyedPeers([{ pubkey: 'A' }, { pubkey: 'B' }])).toEqual({
      '0': { pubkey: 'A' },
      '1': { pubkey: 'B' },
    });
  });

  it('empty config is {} (valid), non-objects are null', () => {
    expect(extractKeyedPeers({ total: 0 })).toEqual({});
    expect(extractKeyedPeers('error string')).toBeNull();
    expect(extractKeyedPeers(null)).toBeNull();
  });
});

describe('extractServerNames', () => {
  it('maps {rows:[{uuid,name}]} entries', () => {
    expect(extractServerNames({ rows: [{ uuid: 'u1', name: 'HQ' }, { uuid: 'u2' }] })).toEqual({ u1: 'HQ' });
  });

  it('falls back to a keyed record of objects with names', () => {
    expect(extractServerNames({ u1: { name: 'HQ' }, total: 1 })).toEqual({ u1: 'HQ' });
  });

  it('valid-but-empty is {}, malformed is null', () => {
    expect(extractServerNames({ rows: [] })).toEqual({});
    expect(extractServerNames('oops')).toBeNull();
  });
});

describe('buildWgDiagnostics — review follow-ups', () => {
  it('bestRow skips null-age rows and a later aged row takes over', () => {
    const r = buildWgDiagnostics(
      baseInput({
        runtimeRows: [
          ifaceRow(),
          peerRow({ 'latest-handshake-age': null, 'peer-status': 'offline' }),
          peerRow({ 'latest-handshake-age': 10, 'peer-status': 'online' }),
        ],
      }),
    );
    expect(findPeer(r, 'PUB_A')!.verdict).toBe('healthy');
  });

  it('all-unselected servers relation falls through to the comma-separated field', () => {
    const r = buildWgDiagnostics(
      baseInput({
        serverNames: { 'srv-2': 'Branch' },
        configuredPeers: {
          'peer-uuid-1': configuredPeer({
            server: 'srv-2',
            servers: { 'srv-1': { selected: 0, value: 'HQ' } },
          }),
        },
      }),
    );
    expect(findPeer(r, 'PUB_A')!.servers).toEqual(['Branch']);
  });

  it('unrecognised service status is passed through with a finding', () => {
    const r = buildWgDiagnostics(baseInput({ serviceStatus: { status: 'weird' } }));
    expect(r.service.status).toBe('weird');
    expect(r.findings.join('\n')).toContain("unrecognised WireGuard service status 'weird'");
  });

  it('runtime-only mode still reports stale/no-handshake peers in findings', () => {
    const r = buildWgDiagnostics(
      baseInput({
        configuredPeers: null,
        runtimeRows: [
          ifaceRow(),
          peerRow({ 'latest-handshake-age': 412, 'peer-status': 'stale' }),
          peerRow({
            'public-key': 'PUB_B',
            name: 'peer-b',
            'peer-status': 'offline',
            'latest-handshake-age': null,
          }),
        ],
      }),
    );
    const text = r.findings.join('\n');
    expect(text).toContain('stale handshake');
    expect(text).toContain('no handshake recorded');
  });

  it('disabled peer with runtime state raises a drift finding', () => {
    const r = buildWgDiagnostics(
      baseInput({
        configuredPeers: { 'peer-uuid-1': configuredPeer({ enabled: '0' }) },
        runtimeRows: [ifaceRow(), peerRow()],
      }),
    );
    expect(r.findings.join('\n')).toContain('config/runtime drift');
  });

  it('join keys are trimmed on both sides (base64 whitespace drift)', () => {
    const r = buildWgDiagnostics(
      baseInput({
        configuredPeers: { 'peer-uuid-1': configuredPeer({ pubkey: '  PUB_A\n' }) },
        runtimeRows: [ifaceRow(), peerRow({ 'public-key': 'PUB_A ' })],
      }),
    );
    expect(findPeer(r, 'PUB_A')!.verdict).toBe('healthy');
  });

  it('summary counts sum to the peers list across a mixed-verdict input', () => {
    const r = buildWgDiagnostics(
      baseInput({
        configuredPeers: {
          a: configuredPeer({ pubkey: 'PUB_A', name: 'a' }),
          b: configuredPeer({ pubkey: 'PUB_B', name: 'b', enabled: '0' }),
          c: configuredPeer({ pubkey: 'PUB_C', name: 'c' }),
          d: configuredPeer({ pubkey: 'PUB_D', name: 'd' }),
        },
        runtimeRows: [
          ifaceRow(),
          peerRow({ 'public-key': 'PUB_A', 'peer-status': 'online', 'latest-handshake-age': 5 }),
          peerRow({ 'public-key': 'PUB_C', 'peer-status': 'stale', 'latest-handshake-age': 400 }),
          peerRow({ 'public-key': 'PUB_GHOST', name: 'ghost' }),
        ],
      }),
    );
    const s = r.summary;
    const total =
      s.healthy + s.stale + s.noHandshake + s.notRunning + s.disabled + s.unconfiguredRuntime;
    expect(total).toBe(r.peers.length);
    expect(s).toMatchObject({
      healthy: 1,
      stale: 1,
      notRunning: 1,
      disabled: 1,
      unconfiguredRuntime: 1,
    });
  });
});
