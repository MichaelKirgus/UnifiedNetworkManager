// @vitest-environment jsdom
/**
 * ZonesPanel render tests (DNS page Zones tab). Same pattern as
 * DeviceGroupsPanel.test.tsx: the api module is mocked (importActual keeps the
 * types), permissions go through the real `can()` via localStorage, and the
 * panel is rendered directly (no Layout / router needed).
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { ZonesPanel } from './ZonesPanel';
import type { DnsRow, DnsZoneRecordRow, DnsZoneRow } from '../api/client';

const PERMISSIONS_KEY = 'unm:permissions';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    dnsZones: vi.fn(),
    dnsZoneRecords: vi.fn(),
    listSettings: vi.fn(),
  };
  return {
    ...actual,
    api: apiMock,
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';
const apiMock = api as unknown as {
  [K in 'dnsZones' | 'dnsZoneRecords' | 'listSettings']: ReturnType<typeof vi.fn>;
};

// --- Test data ---------------------------------------------------------------

const LAST_SEEN = '2026-12-28T12:00:00.000Z';

const zone: DnsZoneRow = {
  deviceId: 'dev-1',
  pluginId: 'netcup-dns',
  domain: 'example.org',
  serial: '2026122801',
  ttl: 3600,
  refresh: 7200,
  retry: 3600,
  expire: 1209600,
  dnssec: 'signed',
  lastSeenAt: LAST_SEEN,
  stale: false,
  recordCounts: { A: 1, MX: 1 },
  recentEvents: [
    { detectedAt: LAST_SEEN, kind: 'serial-changed', serial: '2026122801', previousSerial: '2026122701' },
  ],
  deviceName: 'Edge GW',
  managementAddress: 'https://10.0.0.1',
  siteName: 'HQ',
  pluginName: 'netcup-dns',
};

const staleZone: DnsZoneRow = {
  ...zone,
  domain: 'stale.example.org',
  dnssec: null,
  recordCounts: {},
  recentEvents: [],
  stale: true,
};

const record = (hostname: string, type: string, destination: string): DnsZoneRecordRow => ({
  deviceId: 'dev-1',
  pluginId: 'netcup-dns',
  domain: 'example.org',
  hostname,
  type,
  priority: null,
  destination,
  ttl: null,
  state: 'active',
  collectedAt: LAST_SEEN,
  deviceName: 'Edge GW',
  siteName: 'HQ',
  pluginName: 'netcup-dns',
});

const internalRows: DnsRow[] = [
  { name: 'www', domains: ['example.org'], ips: ['203.0.113.10'], devices: [] },
  { name: 'nas', domains: ['example.org'], ips: ['192.168.1.50'], devices: [] },
];

function defaultApiMocks(correlationEnabled = true) {
  apiMock.dnsZones.mockResolvedValue([zone, staleZone]);
  apiMock.dnsZoneRecords.mockImplementation((domain: string) => {
    if (domain === 'example.org') {
      return Promise.resolve([record('www', 'A', '203.0.113.10'), record('nas', 'A', '203.0.113.50')]);
    }
    return Promise.resolve([]);
  });
  apiMock.listSettings.mockResolvedValue({
    settings: [{ key: 'dnsCorrelationEnabled', value: correlationEnabled, type: 'boolean', category: 'DNS' }],
  });
}

function renderPanel(rows: DnsRow[] = internalRows) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <ZonesPanel internalRows={rows} />
    </QueryClientProvider>,
  );
}

describe('ZonesPanel', () => {
  beforeAll(() => {
    if (!('ResizeObserver' in window)) {
      (window as any).ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
    }
  });

  beforeEach(() => {
    localStorage.clear();
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['dns:read', 'system:read']));
    defaultApiMocks();
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
    vi.clearAllMocks();
  });

  it('renders zone rows with serial, DNSSEC badge, record counts and stale flag', async () => {
    renderPanel();

    expect(await screen.findByText('example.org')).toBeInTheDocument();
    expect(screen.getByText('stale.example.org')).toBeInTheDocument();
    // DNSSEC badge (decision 4).
    expect(screen.getByText('signed')).toBeInTheDocument();
    expect(screen.getByText('unknown')).toBeInTheDocument(); // stale zone: dnssec null
    // Record count chips.
    expect(screen.getByText('A 1')).toBeInTheDocument();
    expect(screen.getByText('MX 1')).toBeInTheDocument();
    // Stale flag.
    expect(screen.getByText('stale')).toBeInTheDocument();
    // Serial-changed badge (▲) — the newest event is a serial move.
    expect(screen.getByText('▲ changed')).toBeInTheDocument();
    // Provider chip carries device + plugin (two zones → two chips).
    expect(screen.getAllByText('Edge GW').length).toBeGreaterThanOrEqual(1);
  });

  it('correlates internal entries against public records (match + informational mismatch)', async () => {
    renderPanel();

    // Internal-only rows render immediately; the `match` state appears once
    // the per-zone record queries resolve (settings → records chain).
    expect(await screen.findByText('match', undefined, { timeout: 3000 })).toBeInTheDocument();
    // nas: internal 192.168.1.50 vs public 203.0.113.50 → mismatch, clearly
    // labelled informational (split-horizon, decision 3).
    expect(screen.getByText('nas.example.org')).toBeInTheDocument();
    expect(screen.getByText('mismatch (info)')).toBeInTheDocument();
    expect(screen.getByText('192.168.1.50')).toBeInTheDocument();
    expect(screen.getByText('203.0.113.50')).toBeInTheDocument();
  });

  it('hides the correlation table when dnsCorrelationEnabled is false', async () => {
    defaultApiMocks(false);
    renderPanel();

    expect(await screen.findByText('example.org')).toBeInTheDocument();
    expect(screen.queryByText('Split-horizon correlation')).not.toBeInTheDocument();
    expect(screen.queryByText('www.example.org')).not.toBeInTheDocument();
  });

  it('row click opens the drill-down dialog with SOA summary, records and recent changes', async () => {
    const user = userEvent.setup();
    renderPanel();

    await screen.findByText('example.org');
    await user.click(screen.getByText('example.org'));

    // Dialog: SOA summary + DNSSEC + records + recent changes.
    expect(await screen.findByText('Recent changes')).toBeInTheDocument();
    expect(screen.getByText('serial-changed')).toBeInTheDocument();
    // The serial-move line renders as two text nodes + a nested span — assert
    // on the list item's text content instead of an exact node match.
    const changeLi = screen.getByText('serial-changed').closest('li');
    expect(changeLi?.textContent).toContain('2026122701');
    expect(changeLi?.textContent).toContain('2026122801');
    // Records table inside the dialog (www A record destination).
    expect(screen.getAllByText('203.0.113.10').length).toBeGreaterThan(0);
  });

  it('empty state when no zones are ingested', async () => {
    apiMock.dnsZones.mockResolvedValue([]);
    renderPanel([]);

    expect(
      await screen.findByText(/No DNS zones ingested yet/),
    ).toBeInTheDocument();
  });
});
