// @vitest-environment jsdom
/**
 * Page-level test for the WiFi page — the SSIDs / Spectrum / Neighbors /
 * Managed WLAN tab bar, the managed SSID table rendered from the mocked wlan
 * overview, the wifi:write gate on the import button, and the "nothing
 * imported yet" empty state. App shell mocked away, same as Routes.test.tsx.
 */
import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import Wifi from './Wifi';
import type { Device, WlanImportRow, WlanOverview, WifiOverview } from '../api/client';

// --- Mock the app shell (Sidebar/TopBar/...) — those are tested elsewhere ---
vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <>{children}</>,
}));

// --- Partial mock of the api client (type imports are erased at compile) ---
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    wifi: vi.fn(),
    devices: vi.fn(),
    wlanOverview: vi.fn(),
    wlanImports: vi.fn(),
    wlanDrift: vi.fn(),
    wlanImport: vi.fn(),
  };
  return {
    ...actual,
    api: apiMock,
    ApiError: actual.ApiError,
  };
});

// Controllable permission set — the import button is gated by wifi:write
// (same pattern as RadiusWifiCertsPanel.test.tsx).
const permState = vi.hoisted(() => ({ perms: new Set<string>() }));
vi.mock('../auth/permissions', () => ({ can: (p: string) => permState.perms.has(p) }));

import { api } from '../api/client';
const apiMock = api as unknown as {
  wifi: ReturnType<typeof vi.fn>;
  devices: ReturnType<typeof vi.fn>;
  wlanOverview: ReturnType<typeof vi.fn>;
  wlanImports: ReturnType<typeof vi.fn>;
  wlanDrift: ReturnType<typeof vi.fn>;
  wlanImport: ReturnType<typeof vi.fn>;
};

// --- Test data --------------------------------------------------------------

const DEVICE: Device = {
  id: 'dev-lc1',
  name: 'lc-core',
  vendor: 'LANCOM',
  deviceTypes: ['router'],
  tags: [],
  managementAddress: '10.0.0.1',
  status: 'ok',
};

const SCANNER_OVERVIEW: WifiOverview = {
  ssids: [
    {
      name: 'ScannerNet',
      channels: [{ band: '2.4', channel: 1 }],
      security: ['WPA2'],
      vlanId: null,
      clientCount: 3,
      airtimeMeanPct: 5.2,
      airtimeMaxPct: 12.5,
      devices: [],
    },
    {
      // Second SSID so legend hover-dimming is observable (only the NON-
      // hovered swatch dims); present in the SSIDs table, absent from the
      // band markers.
      name: 'LabNet',
      channels: [{ band: '5', channel: 36 }],
      security: ['WPA2'],
      vlanId: null,
      clientCount: 1,
      airtimeMeanPct: 0.8,
      airtimeMaxPct: 2.1,
      devices: [],
    },
  ],
  bands: [
    {
      band: '2.4',
      minChannel: 1,
      maxChannel: 13,
      noiseFloorDbm: -95,
      channels: [{ channel: 1, utilizationPct: 10 }],
      markers: [{ name: 'ScannerNet', channel: 1 }],
    },
  ],
  neighbors: [
    {
      deviceId: 'dev-lc1',
      deviceName: 'lc-core',
      bssid: 'AA:BB:CC:DD:EE:01',
      ssid: 'BakeryWifi',
      band: '5',
      channel: 44,
      signalDbm: -62,
    },
    {
      // Second neighbor so quick-search and header sorting are observable
      // (weaker signal + different band/channel than the first).
      deviceId: 'dev-lc2',
      deviceName: 'lc-ap2',
      managementAddress: '10.0.0.2',
      bssid: 'AA:BB:CC:DD:EE:02',
      ssid: 'CafeGuest',
      band: '2.4',
      channel: 6,
      signalDbm: -80,
      siteName: 'Branch',
    },
  ],
};

const MANAGED_IMPORT: WlanImportRow = {
  id: 'imp-1',
  importedAt: Date.UTC(2026, 11, 17, 10, 0, 0),
  importedBy: 'admin',
  status: 'ok',
  counts: { ssids: 1, radioProfiles: 1, assignments: 1 },
  driftTotal: 2,
  error: null,
};

const MANAGED_OVERVIEW: WlanOverview = {
  ssids: [
    {
      id: 'ssid-1',
      deviceId: 'dev-lc1',
      vendorSsidId: 'wlan:lancom:ssid:Guest',
      name: 'GuestNet',
      enabled: true,
      bands: ['2.4', '5'],
      security: 'WPA2',
      vlanId: 20,
      radiusProfile: null,
      maxClients: 64,
      vendorExt: { 'WLAN-Guest-Note': 'mirrored from controller' },
    },
  ],
  radioProfiles: [
    { id: 'rp-1', deviceId: 'dev-lc1', name: 'default', country: 'DE', bandsEnabled: ['2.4', '5'] },
  ],
  assignments: [
    {
      id: 'as-1',
      deviceId: 'dev-lc1',
      targetType: 'ap',
      targetRef: 'AA:BB:CC:DD:EE:FF',
      targetLabel: 'LX-200',
      profileName: 'default',
      ssidRefs: ['wlan:lancom:ssid:Guest'],
      radioProfileName: 'default',
      apActive: true,
    },
  ],
  lastImport: MANAGED_IMPORT,
  driftSummary: { added: 1, removed: 0, changed: 1, total: 2 },
};

const EMPTY_OVERVIEW: WlanOverview = {
  ssids: [],
  radioProfiles: [],
  assignments: [],
  lastImport: null,
  driftSummary: null,
};

function renderPage() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <Wifi />
    </QueryClientProvider>,
  );
}

describe('WiFi page — SSIDs / Spectrum / Neighbors / Managed WLAN tabs', () => {
  beforeAll(() => {
    if (!('ResizeObserver' in window)) {
      (window as any).ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
    }
    if (!('MutationObserver' in window)) {
      (window as any).MutationObserver = class {
        observe() {}
        disconnect() {}
        takeRecords() { return []; }
      };
    }
  });

  beforeEach(() => {
    permState.perms.clear();
    apiMock.wifi.mockResolvedValue(SCANNER_OVERVIEW);
    apiMock.devices.mockResolvedValue([DEVICE]);
    apiMock.wlanOverview.mockResolvedValue(MANAGED_OVERVIEW);
    apiMock.wlanImports.mockResolvedValue([MANAGED_IMPORT]);
    apiMock.wlanDrift.mockResolvedValue([]);
    apiMock.wlanImport.mockResolvedValue({
      importId: 'imp-2',
      status: 'ok',
      counts: { ssids: 1, radioProfiles: 1, assignments: 1 },
      drift: { added: [], removed: [], changed: [], total: 0 },
      capturedAt: null,
      error: null,
    });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  /** Wait for the scanner tab to come up, then switch via the tab bar. */
  async function switchToManaged() {
    await screen.findByPlaceholderText('Search SSIDs…');
    const user = userEvent.setup();
    await user.click(screen.getByRole('tab', { name: /Managed WLAN/ }));
  }

  it('renders the SSID table on the default SSIDs tab', async () => {
    renderPage();

    // First await targets data-dependent content (house rule): the SSID row.
    expect(await screen.findByText('ScannerNet')).toBeInTheDocument();
    // The SSIDs tab owns the inventory table…
    expect(screen.getByPlaceholderText('Search SSIDs…')).toBeInTheDocument();
    // …while the neighbor table and the managed tab's content are NOT rendered.
    expect(screen.queryByText('BakeryWifi')).toBeNull();
    expect(screen.queryByText('Radio profiles')).toBeNull();
  });

  it('renders the spectrum view on the Spectrum tab', async () => {
    renderPage();
    const user = userEvent.setup();
    await user.click(screen.getByRole('tab', { name: /Spectrum/ }));

    // Band panel label rendered from the fixture 2.4 band…
    expect(await screen.findByText('2.4 GHz')).toBeInTheDocument();
    // …and the SSID legend entry (the SSIDs table is unmounted on this tab).
    expect(screen.getByText('ScannerNet')).toBeInTheDocument();
    expect(screen.queryByPlaceholderText('Search SSIDs…')).toBeNull();
  });

  it('renders the neighbor table on the Neighbors tab', async () => {
    renderPage();
    const user = userEvent.setup();
    await user.click(screen.getByRole('tab', { name: /Neighbors/ }));

    // The fixture neighbor's SSID renders in the table…
    expect(await screen.findByText('BakeryWifi')).toBeInTheDocument();
    // …the DataTable chrome (quick search) is present, the empty state is not,
    // and the tab badge carries the count.
    expect(screen.getByPlaceholderText('Search neighbors…')).toBeInTheDocument();
    expect(screen.queryByText(/No neighbor scan data yet/)).toBeNull();
    expect(screen.getByRole('tab', { name: /Neighbors/ }).textContent).toContain('2');
  });

  it('quick-search filters the neighbor table', async () => {
    renderPage();
    const user = userEvent.setup();
    await user.click(screen.getByRole('tab', { name: /Neighbors/ }));
    expect(await screen.findByText('BakeryWifi')).toBeInTheDocument();

    await user.type(screen.getByPlaceholderText('Search neighbors…'), 'Cafe');
    expect(screen.getByText('CafeGuest')).toBeInTheDocument();
    expect(screen.queryByText('BakeryWifi')).toBeNull();

    // Searching by BSSID also matches the hidden-SSID fallback text.
    await user.clear(screen.getByPlaceholderText('Search neighbors…'));
    await user.type(screen.getByPlaceholderText('Search neighbors…'), 'DD:EE:01');
    expect(screen.getByText('BakeryWifi')).toBeInTheDocument();
    expect(screen.queryByText('CafeGuest')).toBeNull();
  });

  it('sorts the neighbor table by signal when the header is clicked', async () => {
    renderPage();
    const user = userEvent.setup();
    await user.click(screen.getByRole('tab', { name: /Neighbors/ }));
    expect(await screen.findByText('BakeryWifi')).toBeInTheDocument();

    const signalRows = () =>
      screen.getAllByRole('row').slice(1).map((r) => r.textContent ?? '');
    // Fixture order: BakeryWifi (-62) before CafeGuest (-80). Ascending signal
    // (first click) puts the weaker CafeGuest (-80 dBm) first. The sort control
    // is the button INSIDE the header cell (the th itself has no handler); its
    // accessible name is exactly "Signal" — the drag handle's name is
    // "Reorder column Signal", so the exact match is unambiguous.
    await user.click(screen.getByRole('button', { name: 'Signal' }));
    await waitFor(() => {
      const rows = signalRows();
      expect(rows[0]).toContain('CafeGuest');
      expect(rows[1]).toContain('BakeryWifi');
    });
  });

  it('clears spectrum hover dimming when switching tabs away and back', async () => {
    renderPage();
    const user = userEvent.setup();
    await user.click(screen.getByRole('tab', { name: /Spectrum/ }));
    expect(await screen.findByText('2.4 GHz')).toBeInTheDocument();

    // Hover a legend entry with fireEvent (not userEvent — this deliberately
    // bypasses userEvent's pointer state so the later tab clicks do NOT
    // synthesize a mouseleave off the legend; that reproduces the real stale
    // path: the Spectrum tab unmounting mid-hover, e.g. a keyboard tab
    // switch, where mouseleave never fires).
    fireEvent.mouseOver(screen.getByText('LabNet'));
    const scannerLegend = () => screen.getByText('ScannerNet');
    // The non-hovered SSID's swatch dims…
    expect(scannerLegend().querySelector('.opacity-30')).not.toBeNull();

    // …switch away and back. hoveredSsid is page-level state that survives
    // the unmount, so without a reset the legend re-renders still dimmed.
    await user.click(screen.getByRole('tab', { name: /SSIDs/ }));
    await user.click(screen.getByRole('tab', { name: /Spectrum/ }));

    // Back on Spectrum with nothing hovered: no dimmed swatches.
    expect(await screen.findByText('2.4 GHz')).toBeInTheDocument();
    expect(scannerLegend().querySelector('.opacity-30')).toBeNull();
  });

  it('switching to Managed renders the SSID table from wlanOverview', async () => {
    renderPage();
    await switchToManaged();

    expect(await screen.findByPlaceholderText('Search managed SSIDs…')).toBeInTheDocument();
    // The managed SSID row (named in the table and the assignment SSID refs).
    expect((await screen.findAllByText('GuestNet')).length).toBeGreaterThan(0);
    // Managed SSID table columns...
    expect(screen.getByText('RADIUS profile')).toBeInTheDocument();
    // ...and the collapsible sections.
    expect(screen.getByText('Radio profiles')).toBeInTheDocument();
    expect(screen.getByText('AP assignments')).toBeInTheDocument();
    expect(screen.getByText('Recent imports')).toBeInTheDocument();
    // Drift badge in the header — from the last import's drift total.
    expect(screen.getByText('2 changes since previous import')).toBeInTheDocument();
  });

  it('hides the import button without wifi:write', async () => {
    permState.perms.clear(); // no permissions at all
    renderPage();
    await switchToManaged();

    await screen.findByPlaceholderText('Search managed SSIDs…');
    expect(screen.queryByRole('button', { name: /Import from controller/ })).toBeNull();
  });

  it('shows and runs the import button with wifi:write', async () => {
    permState.perms.add('wifi:write');
    renderPage();
    await switchToManaged();

    const button = await screen.findByRole('button', { name: /Import from controller/ });
    const user = userEvent.setup();
    await user.click(button);
    await waitFor(() => expect(apiMock.wlanImport).toHaveBeenCalledWith({ deviceId: 'dev-lc1' }));
  });

  it('renders the import mutation error (route 409 text) when wlanImport rejects', async () => {
    permState.perms.add('wifi:write');
    // The exact rejection the POST /wlan/import route produces for a concurrent
    // import (api/src/routes/wlan.ts 409); apiFetch rejects with an ApiError
    // whose .message carries the route's sanitized body.error text.
    apiMock.wlanImport.mockRejectedValue(
      new Error('A WLAN import for this device is already in flight'),
    );
    renderPage();
    await switchToManaged();

    const button = await screen.findByRole('button', { name: /Import from controller/ });
    const user = userEvent.setup();
    await user.click(button);

    // The error banner renders the ApiError message...
    expect(
      await screen.findByText('Import failed — A WLAN import for this device is already in flight'),
    ).toBeInTheDocument();
    // ...and the button re-enables (mutation no longer pending) so the user can retry.
    await waitFor(() => expect(button).toBeEnabled());
  });

  it('renders the empty state when nothing has been imported', async () => {
    apiMock.wlanOverview.mockResolvedValue(EMPTY_OVERVIEW);
    apiMock.wlanImports.mockResolvedValue([]);
    renderPage();
    await switchToManaged();

    expect(await screen.findByText(/No WLAN config imported yet/)).toBeInTheDocument();
  });
});