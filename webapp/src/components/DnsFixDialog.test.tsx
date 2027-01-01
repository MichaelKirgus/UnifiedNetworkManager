// @vitest-environment jsdom
/**
 * DnsFixDialog + OrphanRecordsPanel tests (Task 11).
 *
 * Mirrors the ProxyHostFormDialog.test.tsx house pattern: `../api/client` is a
 * vi.fn() partial mock, the dialog/panel run inside ExecutionModeProvider +
 * QueryClientProvider + MemoryRouter, and jsdom gets the ResizeObserver /
 * MutationObserver stubs DialogShell needs. The ReverseProxy page wiring test
 * re-uses the same partial mock (incl. Layout mocked away).
 *
 * Pins (Step 11.1):
 *  1. the fix step targets entry.targetDeviceId (the ZONE-SERVING DNS device),
 *     NOT row.deviceId (the proxy device), and pluginId = entry.targetPluginId
 *     — asserted at the api.createPlan single-object body boundary;
 *  2. the confirm view renders the exact record line (domain / hostname / type /
 *     destination) and updates LIVE as the destination is edited;
 *  3. repoint (points-elsewhere + vendorRecordId) carries vendorRecordId +
 *     oldDestination + the NEW destination under dnszone.record.update;
 *  4. the add input pins domain/hostname from the entry, defaults type to
 *     suggestedType ?? 'A' and destination to row.managementAddress, and is
 *     present-only (an empty ttl is omitted);
 *  5. readonly mode shows READONLY_MESSAGE and disables submit;
 *  6. the orphan panel excludes FQDNs matched by ANY row's domains (case +
 *     trailing-dot normalized), includes true orphans and '@' apex records, and
 *     lists every record type;
 *  7. page-level: a wildcard dns entry renders NO fix button in its dns cell,
 *     while a no-record entry renders one once the catalog advertises
 *     dnszone.record.add for entry.targetPluginId — clicking it opens the dialog.
 */
import type { ReactNode } from 'react';
import { ExecutionModeProvider } from '../executionMode';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { DnsFixDialog, OrphanRecordsPanel, INTENT_DNS_ADD, INTENT_DNS_EDIT } from './DnsFixDialog';
import ReverseProxy from '../pages/ReverseProxy';
import type {
  CatalogEntry,
  Device,
  DnsCheckEntry,
  DnsZoneRecordRow,
  DnsZoneRow,
  ReverseProxyHostRow,
} from '../api/client';

const PERMISSIONS_KEY = 'unm:permissions';
const FRESH = new Date(Date.now() - 60_000).toISOString();

// --- Mock the app shell (used by the ReverseProxy page wiring test) ----------
vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <>{children}</>,
}));

// --- Partial mock of the api client (type imports are erased at compile) -----
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    pluginActions: vi.fn(),
    reverseProxyHosts: vi.fn(),
    devices: vi.fn(),
    dnsZones: vi.fn(),
    dnsZoneRecords: vi.fn(),
    createPlan: vi.fn(),
    addPlanStepsBulk: vi.fn(),
    executePlan: vi.fn(),
    getPlan: vi.fn(),
    refreshDevices: vi.fn(),
  };
  return {
    ...actual,
    api: apiMock,
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';
const apiMock = api as unknown as {
  [K in
    | 'pluginActions'
    | 'reverseProxyHosts'
    | 'devices'
    | 'dnsZones'
    | 'dnsZoneRecords'
    | 'createPlan'
    | 'addPlanStepsBulk'
    | 'executePlan'
    | 'getPlan'
    | 'refreshDevices']: ReturnType<typeof vi.fn>
};

// --- Fixtures ----------------------------------------------------------------

function makeDevice(id: string, name: string, pluginIds: string[] = []): Device {
  return {
    id,
    name,
    vendor: 'truenas',
    deviceTypes: ['nas'],
    tags: [],
    managementAddress: '10.0.0.1',
    status: 'active',
    plugins: pluginIds.map((pid, i) => ({
      id: `asg-${id}-${i}`,
      deviceId: id,
      pluginId: pid,
      isPrimary: i === 0,
      createdAt: new Date().toISOString(),
    })),
  };
}

function makeRow(over: Partial<ReverseProxyHostRow> = {}): ReverseProxyHostRow {
  return {
    deviceId: 'dev-proxy',
    pluginId: 'npm-1',
    vendorHostId: '42',
    domains: ['app.example.com'],
    forwardScheme: 'https',
    forwardHost: '10.0.20.5',
    forwardPort: 8443,
    enabled: true,
    certificateName: '',
    collectedAt: FRESH,
    deviceName: 'npm-box',
    managementAddress: '10.0.0.10',
    siteName: 'HQ',
    pluginName: 'NPM',
    ...over,
  };
}

function makeEntry(over: Partial<DnsCheckEntry> = {}): DnsCheckEntry {
  return {
    domain: 'app.example.com',
    status: 'no-record',
    hostname: 'app',
    zoneDomain: 'example.com',
    suggestedType: 'A',
    targetDeviceId: 'dev-dns',
    targetPluginId: 'netcup-dns',
    ...over,
  };
}

function makeZone(domain: string, over: Partial<DnsZoneRow> = {}): DnsZoneRow {
  return {
    deviceId: 'dev-dns',
    pluginId: 'netcup-dns',
    domain,
    serial: '1',
    ttl: 300,
    refresh: 3600,
    retry: 600,
    expire: 86400,
    dnssec: null,
    lastSeenAt: FRESH,
    stale: false,
    recordCounts: {},
    recentEvents: [],
    deviceName: 'dns-1',
    managementAddress: '10.0.0.9',
    siteName: null,
    pluginName: 'netcup',
    ...over,
  };
}

function makeRec(over: Partial<DnsZoneRecordRow>): DnsZoneRecordRow {
  return {
    deviceId: 'dev-dns',
    pluginId: 'netcup-dns',
    domain: 'example.com',
    hostname: 'x',
    type: 'A',
    priority: null,
    destination: '10.0.0.1',
    ttl: null,
    state: null,
    vendorRecordId: 'r1',
    collectedAt: FRESH,
    deviceName: 'dns-1',
    siteName: null,
    pluginName: 'netcup',
    ...over,
  };
}

/** The netcup-dns plugin catalog as /plugin actions advertises it — the ONLY
 * ids the webapp may reference for DNS-record writes (canonical intent ids). */
const dnsCatalog: CatalogEntry[] = [
  { id: 'dnszone.record.add', label: 'Add DNS record', riskLevel: 'write' },
  { id: 'dnszone.record.update', label: 'Update DNS record', riskLevel: 'write' },
] as CatalogEntry[];

function defaultApiMocks() {
  apiMock.pluginActions.mockResolvedValue({ actions: [] });
  apiMock.reverseProxyHosts.mockResolvedValue([]);
  apiMock.devices.mockResolvedValue([]);
  apiMock.dnsZones.mockResolvedValue([]);
  apiMock.dnsZoneRecords.mockResolvedValue([]);
  apiMock.createPlan.mockResolvedValue({ id: 100 });
  apiMock.addPlanStepsBulk.mockResolvedValue(undefined);
  apiMock.executePlan.mockResolvedValue({ id: 100, status: 'completed' });
  apiMock.getPlan.mockResolvedValue({ id: 1, steps: [], status: 'ready' });
  apiMock.refreshDevices.mockResolvedValue(undefined);
}

function renderDialog(props: {
  entry: DnsCheckEntry;
  row?: ReverseProxyHostRow;
  devices?: Device[];
  onClose?: () => void;
}) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  const onClose = props.onClose ?? vi.fn();
  return render(
    <MemoryRouter>
      <ExecutionModeProvider>
        <QueryClientProvider client={queryClient}>
          <DnsFixDialog
            entry={props.entry}
            row={props.row ?? makeRow()}
            devices={props.devices ?? [makeDevice('dev-dns', 'dns-1', ['netcup-dns'])]}
            onClose={onClose}
          />
        </QueryClientProvider>
      </ExecutionModeProvider>
    </MemoryRouter>,
  );
}

function renderPanel(rows: ReverseProxyHostRow[]) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  return render(
    <MemoryRouter>
      <ExecutionModeProvider>
        <QueryClientProvider client={queryClient}>
          <OrphanRecordsPanel rows={rows} />
        </QueryClientProvider>
      </ExecutionModeProvider>
    </MemoryRouter>,
  );
}

function renderPage() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  return render(
    <MemoryRouter>
      <ExecutionModeProvider>
        <QueryClientProvider client={queryClient}>
          <ReverseProxy />
        </QueryClientProvider>
      </ExecutionModeProvider>
    </MemoryRouter>,
  );
}

/** Destructure the single-object createPlan body (client.ts createPlan). */
function createPlanBody(): {
  pluginId: string;
  intentActionId: string;
  inputs: Record<string, unknown>;
  devices: Array<{ deviceId: string }>;
} {
  return apiMock.createPlan.mock.calls[0][0];
}

describe('DnsFixDialog', () => {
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
    localStorage.clear();
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['reverseproxy:read', 'dns:read']));
    defaultApiMocks();
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
    vi.clearAllMocks();
    vi.restoreAllMocks();
  });

  // --- Pin 1 + 4: add step targets the DNS device; input is entry-pinned ----
  it('add submit targets entry.targetDeviceId (NOT the proxy device) with domain/hostname/type/destination pinned', async () => {
    const user = userEvent.setup();
    const entry = makeEntry({ status: 'no-record', hostname: 'app', zoneDomain: 'example.com', suggestedType: 'A' });
    const row = makeRow({ deviceId: 'dev-proxy', managementAddress: '10.0.0.10' });
    renderDialog({ entry, row });

    // destination defaults to the row's management address (ruling A).
    expect((await screen.findByLabelText(/destination/i) as HTMLInputElement).value).toBe('10.0.0.10');
    await user.click(screen.getByRole('button', { name: 'Create record' }));

    await waitFor(() => expect(apiMock.createPlan).toHaveBeenCalledTimes(1));
    const body = createPlanBody();
    // The fix ALWAYS targets the zone-serving DNS device — never the proxy.
    expect(body.pluginId).toBe('netcup-dns');
    expect(body.intentActionId).toBe('dnszone.record.add');
    expect(body.intentActionId).toBe(INTENT_DNS_ADD);
    expect(body.devices).toEqual([{ deviceId: 'dev-dns' }]);
    expect(body.devices[0].deviceId).not.toBe('dev-proxy');
    // Present-only add input: empty ttl omitted, type defaulted to suggestedType.
    expect(body.inputs).toEqual({
      domain: 'example.com',
      hostname: 'app',
      type: 'A',
      destination: '10.0.0.10',
    });
    expect(body.inputs).not.toHaveProperty('ttl');
    await waitFor(() => expect(apiMock.executePlan).toHaveBeenCalledTimes(1));
  });

  it('add input reflects type-select and ttl edits', async () => {
    const user = userEvent.setup();
    renderDialog({ entry: makeEntry({ status: 'no-record' }) });
    await screen.findByLabelText(/destination/i);
    await user.selectOptions(screen.getByLabelText(/record type/i), 'AAAA');
    await user.type(screen.getByLabelText(/ttl/i), '300');
    await user.click(screen.getByRole('button', { name: 'Create record' }));

    await waitFor(() => expect(apiMock.createPlan).toHaveBeenCalledTimes(1));
    const body = createPlanBody();
    expect(body.inputs.type).toBe('AAAA');
    expect(body.inputs.ttl).toBe(300);
  });

  // --- Pin 3: repoint carries vendorRecordId + oldDestination + new dest ----
  it('repoint submit carries vendorRecordId + oldDestination + the new destination', async () => {
    const user = userEvent.setup();
    const entry = makeEntry({
      status: 'points-elsewhere',
      hostname: 'app',
      zoneDomain: 'example.com',
      vendorRecordId: 'vrec-1',
      destination: '10.9.9.9',
      suggestedType: 'A',
    });
    renderDialog({ entry, row: makeRow({ managementAddress: '10.0.0.10' }) });

    const dest = await screen.findByLabelText(/destination/i);
    await user.clear(dest);
    await user.type(dest, '10.0.0.50');
    await user.click(screen.getByRole('button', { name: 'Repoint record' }));

    await waitFor(() => expect(apiMock.createPlan).toHaveBeenCalledTimes(1));
    const body = createPlanBody();
    expect(body.pluginId).toBe('netcup-dns');
    expect(body.intentActionId).toBe('dnszone.record.update');
    expect(body.intentActionId).toBe(INTENT_DNS_EDIT);
    expect(body.devices).toEqual([{ deviceId: 'dev-dns' }]);
    expect(body.inputs).toEqual({
      domain: 'example.com',
      hostname: 'app',
      type: 'A',
      vendorRecordId: 'vrec-1',
      oldDestination: '10.9.9.9',
      destination: '10.0.0.50',
    });
  });

  // --- Pin 2: confirm view renders the record line, live -------------------
  it('confirm view renders the exact record line and updates live as destination is edited', async () => {
    const user = userEvent.setup();
    renderDialog({ entry: makeEntry({ status: 'no-record', hostname: 'app', zoneDomain: 'example.com' }) });
    const group = await screen.findByRole('group', { name: /dns record preview/i });
    expect(within(group).getByText('example.com')).toBeInTheDocument();
    expect(within(group).getByText('app')).toBeInTheDocument();
    expect(within(group).getByText('A')).toBeInTheDocument();
    expect(within(group).getByText('10.0.0.10')).toBeInTheDocument();

    await user.clear(screen.getByLabelText(/destination/i));
    await user.type(screen.getByLabelText(/destination/i), '10.0.0.99');
    expect(within(group).getByText('10.0.0.99')).toBeInTheDocument();
  });

  it('confirm view shows current → new for a repoint and resolves the target device chip', async () => {
    renderDialog({
      entry: makeEntry({ status: 'points-elsewhere', vendorRecordId: 'vrec-1', destination: '10.9.9.9' }),
      devices: [makeDevice('dev-dns', 'dns-1', ['netcup-dns'])],
    });
    const group = await screen.findByRole('group', { name: /dns record preview/i });
    // current → new line
    expect(within(group).getByText(/10\.9\.9\.9/)).toBeInTheDocument();
    // target device resolved to a chip (device name from the devices prop)
    expect(within(group).getByText('dns-1')).toBeInTheDocument();
  });

  it('confirm view falls back to the muted target-device id when devices is empty', async () => {
    renderDialog({ entry: makeEntry({ status: 'no-record' }), devices: [] });
    const group = await screen.findByRole('group', { name: /dns record preview/i });
    expect(within(group).getByText(/zone-serving dns device/i)).toBeInTheDocument();
    expect(within(group).getByText('dev-dns')).toBeInTheDocument();
  });

  // --- Pin 5: readonly ------------------------------------------------------
  it('readonly mode shows READONLY_MESSAGE and disables submit', async () => {
    localStorage.setItem('unm-execution-mode', 'readonly');
    renderDialog({ entry: makeEntry({ status: 'no-record' }) });
    expect(await screen.findByText(/Read-only mode is active/i)).toBeInTheDocument();
    const submit = screen.getByRole('button', { name: 'Create record' });
    expect(submit).toBeDisabled();
    expect(apiMock.createPlan).not.toHaveBeenCalled();
  });

  // --- Plan mode (natural coverage) ----------------------------------------
  it('plan mode saves without executing and shows the saved-as-plan notice', async () => {
    localStorage.setItem('unm-execution-mode', 'plan');
    const user = userEvent.setup();
    renderDialog({ entry: makeEntry({ status: 'no-record' }) });
    await screen.findByLabelText(/destination/i);
    await user.click(screen.getByRole('button', { name: 'Save as plan' }));

    await waitFor(() => expect(apiMock.createPlan).toHaveBeenCalledTimes(1));
    expect(apiMock.executePlan).not.toHaveBeenCalled();
    expect(await screen.findByText(/saved as a plan — not executed/i)).toBeInTheDocument();
  });

  // --- Submit guard (natural coverage) -------------------------------------
  it('disables submit while the destination is empty', async () => {
    renderDialog({ entry: makeEntry({ status: 'no-record' }), row: makeRow({ managementAddress: '' }) });
    const submit = await screen.findByRole('button', { name: 'Create record' });
    expect(submit).toBeDisabled();
  });
});

describe('OrphanRecordsPanel', () => {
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
    localStorage.clear();
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['reverseproxy:read', 'dns:read']));
    defaultApiMocks();
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
    vi.clearAllMocks();
    vi.restoreAllMocks();
  });

  // --- Pin 6: exclusion / inclusion / normalization ------------------------
  it('excludes FQDNs matched by any row domain (case + trailing-dot) and lists true orphans of every type', async () => {
    const rows = [
      makeRow({ domains: ['app.example.com'] }),
      makeRow({ domains: ['MAIL.example.com'] }),
      makeRow({ domains: ['ftp.example.com.'] }),
    ];
    apiMock.dnsZones.mockResolvedValue([makeZone('example.com')]);
    apiMock.dnsZoneRecords.mockImplementation((domain: string) =>
      Promise.resolve(
        domain === 'example.com'
          ? [
              makeRec({ hostname: 'app', type: 'A', destination: '10.0.0.11' }), // matched → excluded
              makeRec({ hostname: 'mail', type: 'A', destination: '10.0.0.12' }), // matched (case) → excluded
              makeRec({ hostname: 'ftp', type: 'CNAME', destination: 'www.example.com' }), // matched (trailing dot) → excluded
              makeRec({ hostname: '@', type: 'A', destination: '10.0.0.13' }), // apex orphan → included
              makeRec({ hostname: 'old', type: 'AAAA', destination: '2001:db8::1' }), // true orphan → included
              makeRec({ hostname: '@', type: 'TXT', destination: 'v=spf1 -all' }), // non-A orphan → included
            ]
          : [],
      ),
    );

    renderPanel(rows);

    // Three orphans remain (apex A, old AAAA, apex TXT); matched records gone.
    await waitFor(() => expect(document.querySelectorAll('tbody tr')).toHaveLength(3));
    expect(screen.getByText('10.0.0.13')).toBeInTheDocument();
    expect(screen.getByText('2001:db8::1')).toBeInTheDocument();
    expect(screen.getByText('v=spf1 -all')).toBeInTheDocument();
    expect(screen.getByText('old')).toBeInTheDocument();
    expect(screen.queryByText('10.0.0.11')).not.toBeInTheDocument();
    expect(screen.queryByText('10.0.0.12')).not.toBeInTheDocument();
    expect(screen.queryByText('www.example.com')).not.toBeInTheDocument();
    // every record type is listed (A / AAAA / TXT all present)
    expect(screen.getByText('TXT')).toBeInTheDocument();
    expect(screen.getByText('AAAA')).toBeInTheDocument();
    // device chip renders the record's device name
    expect(screen.getAllByText('dns-1').length).toBeGreaterThanOrEqual(1);
  });

  it('shows the empty state when every zone record maps to a proxied domain', async () => {
    apiMock.dnsZones.mockResolvedValue([makeZone('example.com')]);
    apiMock.dnsZoneRecords.mockImplementation((domain: string) =>
      Promise.resolve(
        domain === 'example.com' ? [makeRec({ hostname: 'app', type: 'A', destination: '10.0.0.11' })] : [],
      ),
    );
    renderPanel([makeRow({ domains: ['app.example.com'] })]);
    expect(await screen.findByText(/No orphan DNS records/i)).toBeInTheDocument();
    expect(document.querySelectorAll('tbody tr')).toHaveLength(0);
  });
});

describe('ReverseProxy dns-chip wiring', () => {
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
    localStorage.clear();
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['reverseproxy:read', 'dns:read']));
    defaultApiMocks();
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
    vi.clearAllMocks();
    vi.restoreAllMocks();
  });

  // --- Pin 7: wildcard = no fix button; no-record = fix button → dialog ----
  it('renders NO fix button for a wildcard dns entry and ONE for a no-record entry, opening the dialog', async () => {
    const user = userEvent.setup();
    const wildcardRow = makeRow({
      deviceId: 'dev-wc',
      domains: ['wc.example.net'],
      dnsCheck: [{ domain: 'wc.example.net', status: 'wildcard', hostname: '*', zoneDomain: 'example.net' }],
    });
    const noRecordRow = makeRow({
      deviceId: 'dev-nr',
      domains: ['app.example.com'],
      dnsCheck: [
        {
          domain: 'app.example.com',
          status: 'no-record',
          hostname: 'app',
          zoneDomain: 'example.com',
          suggestedType: 'A',
          targetDeviceId: 'dev-dns',
          targetPluginId: 'netcup-dns',
        },
      ],
    });
    apiMock.reverseProxyHosts.mockResolvedValue([wildcardRow, noRecordRow]);
    apiMock.devices.mockResolvedValue([
      makeDevice('dev-dns', 'dns-1', ['netcup-dns']),
      makeDevice('dev-proxy', 'npm-box', ['npm-1']),
    ]);
    apiMock.pluginActions.mockImplementation((pid: string) =>
      Promise.resolve({ actions: pid === 'netcup-dns' ? dnsCatalog : [] }),
    );

    renderPage();

    // The no-record chip becomes a button once the catalog advertises add.
    const nrChip = await screen.findByText('app.example.com · no-record');
    const nrCell = nrChip.closest('td') as HTMLElement;
    await waitFor(() => expect(within(nrCell).queryAllByRole('button')).toHaveLength(1));

    // The wildcard chip stays a span — NO fix affordance in its dns cell.
    const wcChip = screen.getByText('wc.example.net · wildcard');
    const wcCell = wcChip.closest('td') as HTMLElement;
    expect(within(wcCell).queryAllByRole('button')).toHaveLength(0);
    expect(within(wcCell).queryAllByRole('link')).toHaveLength(0);

    // Clicking the no-record fix button opens the dialog.
    await user.click(within(nrCell).getByRole('button'));
    expect(await screen.findByRole('button', { name: 'Create record' })).toBeInTheDocument();
  });
});
