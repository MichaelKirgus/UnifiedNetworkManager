// @vitest-environment jsdom
/**
 * Reverse Proxy page tests (Task 9).
 *
 * Mirrors the Firewall.test.tsx pattern: the app shell (Layout) is mocked
 * away, `../api/client` is a vi.fn() partial mock, permissions come from the
 * real `can()` reading localStorage['unm:permissions'], and the page runs
 * inside ExecutionModeProvider + QueryClientProvider + MemoryRouter (the
 * upstream 'application' badge renders a react-router <Link>, and plan
 * tracking/mutations need the query client).
 *
 * Pins (Step 9.1):
 *  1. renders domains/forward/enabled/upstream/dns columns from mocked rows
 *     with exact values at the API boundary;
 *  2. toggle button hidden when hasAction is false for the row's pluginId;
 *  3. delete gated behind the dangerous window.confirm;
 *  4. Review Focus 1 — a row whose collectedAt is 2h old renders a stale
 *     note and still renders its entries (never 'no entries');
 *  5. Review Focus 2 — resolvedUpstream.kind 'ambiguous' renders candidates,
 *     not an app link;
 *  6. Review Focus 3 — a dnsCheck 'wildcard' entry renders no fix affordance.
 * Plus natural coverage: dns chip statuses, device/site filters, readonly
 * mode READONLY_MESSAGE, toggle → plan step shape.
 */
import type { ReactNode } from 'react';
import { ExecutionModeProvider } from '../executionMode';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import ReverseProxy from './ReverseProxy';
import type { CatalogEntry, ReverseProxyHostRow } from '../api/client';

const PERMISSIONS_KEY = 'unm:permissions';

// --- Mock the app shell (Sidebar/TopBar/...) — tested elsewhere ---
vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <>{children}</>,
}));

// --- Partial mock of the api client (type imports are erased at compile) ---
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    reverseProxyHosts: vi.fn(),
    pluginActions: vi.fn(),
    getPlan: vi.fn(),
    refreshDevices: vi.fn(),
    createPlan: vi.fn(),
    addPlanStepsBulk: vi.fn(),
    executePlan: vi.fn(),
  };
  return {
    ...actual,
    api: apiMock,
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';
const apiMock = api as unknown as {
  [K in 'reverseProxyHosts' | 'pluginActions' | 'getPlan' | 'refreshDevices' | 'createPlan' | 'addPlanStepsBulk' | 'executePlan']: ReturnType<typeof vi.fn>
};

// --- Test data --------------------------------------------------------------
// Fixtures mirror the REAL GET /reverse-proxy-hosts response shape: the
// reverse_proxy_hosts table columns + the four RowDecoration display fields
// (all string-or-null — deviceViews.ts:53-57) + resolvedUpstream/dnsCheck
// enrichment (both may be absent when nothing resolved).

const FRESH = new Date(Date.now() - 60_000).toISOString(); // 1 min old
const STALE_2H = new Date(Date.now() - 2 * 3_600_000).toISOString(); // 2h old

/** Row 1 — fully enriched: application upstream + one ok dns entry. */
const rowApp: ReverseProxyHostRow = {
  deviceId: 'dev-npm-1',
  pluginId: 'nginxproxymanager',
  vendorHostId: '42',
  domains: ['app.example.com', 'www.app.example.com'],
  forwardScheme: 'https',
  forwardHost: '10.0.20.5',
  forwardPort: 8443,
  enabled: true,
  certificateName: 'app-wildcard',
  collectedAt: FRESH,
  deviceName: 'npm-edge',
  managementAddress: '10.0.0.10',
  siteName: 'HQ',
  pluginName: 'Nginx Proxy Manager',
  resolvedUpstream: {
    kind: 'application',
    applicationId: 'app-77',
    appName: 'Grafana',
    appStatus: 'running',
    basis: 'published-port',
  },
  dnsCheck: [
    {
      domain: 'app.example.com',
      status: 'ok',
      hostname: 'app',
      zoneDomain: 'example.com',
      destination: '10.0.0.10',
    },
  ],
};

/** Row 2 — no enrichment at all (resolvedUpstream/dnsCheck absent), null
 * decoration fields except deviceName, disabled host, empty forward/cert. */
const rowBare: ReverseProxyHostRow = {
  deviceId: 'dev-npm-2',
  pluginId: 'nginxproxymanager',
  vendorHostId: '7',
  domains: ['bare.example.org'],
  forwardScheme: 'http',
  forwardHost: '',
  forwardPort: 0,
  enabled: false,
  certificateName: '',
  collectedAt: FRESH,
  deviceName: 'npm-backup',
  managementAddress: null,
  siteName: null,
  pluginName: null,
};

/** Row 3 — stale (2h old) AND ambiguous upstream AND wildcard dns entry. */
const rowStale: ReverseProxyHostRow = {
  ...rowApp,
  deviceId: 'dev-npm-3',
  pluginId: 'nginxproxymanager',
  vendorHostId: '99',
  domains: ['stale.example.net'],
  // Its own forward target — inheriting rowApp's would render the SAME
  // 'https://10.0.20.5:8443' text twice and break pin 1's exact-value lookup.
  forwardHost: '10.0.30.7',
  certificateName: '',
  collectedAt: STALE_2H,
  resolvedUpstream: {
    kind: 'ambiguous',
    candidates: [
      { deviceName: 'node-a', appName: 'Grafana' },
      { deviceName: 'node-b' },
    ],
    basis: 'container-ip',
  },
  dnsCheck: [
    { domain: 'stale.example.net', status: 'wildcard', hostname: '*', zoneDomain: 'example.net' },
  ],
};

/** The NPM plugin catalog as /plugin actions advertises it — canonical
 * reverseproxy.host.* ids only (Task 3 of the plugin work). */
const npmCatalog: CatalogEntry[] = [
  { id: 'reverseproxy.host.add', label: 'Add host', riskLevel: 'write' },
  { id: 'reverseproxy.host.update', label: 'Update host', riskLevel: 'write' },
  { id: 'reverseproxy.host.toggle', label: 'Toggle host', riskLevel: 'write' },
  { id: 'reverseproxy.host.delete', label: 'Delete host', riskLevel: 'dangerous' },
] as CatalogEntry[];

/** A plugin that does NOT advertise the reverse-proxy actions. */
const otherCatalog: CatalogEntry[] = [
  { id: 'some.other.action', label: 'Other', riskLevel: 'read' },
] as CatalogEntry[];

function defaultApiMocks(rows: ReverseProxyHostRow[] = [rowApp, rowBare, rowStale]) {
  apiMock.reverseProxyHosts.mockResolvedValue(rows);
  apiMock.pluginActions.mockImplementation((pid: string) =>
    Promise.resolve({ actions: pid === 'nginxproxymanager' ? npmCatalog : otherCatalog }),
  );
  apiMock.getPlan.mockResolvedValue({ id: 1, steps: [], status: 'ready' });
  apiMock.refreshDevices.mockResolvedValue(undefined);
  apiMock.createPlan.mockResolvedValue({ id: 100 });
  apiMock.addPlanStepsBulk.mockResolvedValue(undefined);
  apiMock.executePlan.mockResolvedValue({ id: 100, status: 'completed' });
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

/** Locate a body row by a distinctive cell text (domains column). */
function rowFor(domain: string): HTMLElement {
  const tr = Array.from(document.querySelectorAll('tbody tr')).find((r) =>
    r.textContent?.includes(domain),
  ) as HTMLElement | undefined;
  if (!tr) throw new Error(`row not found for domain: ${domain}`);
  return tr;
}

describe('ReverseProxy page', () => {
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
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['reverseproxy:read']));
    defaultApiMocks();
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
    vi.clearAllMocks();
    vi.restoreAllMocks();
  });

  // --- Pin 1: column rendering with exact values ---------------------------
  it('renders domains/forward/enabled/upstream/dns columns with exact values', async () => {
    renderPage();

    // The API boundary is called with no filters by default — zero arguments
    // (the Firewall precedent: api.firewallRules()), not an explicit undefined.
    await waitFor(() => expect(apiMock.reverseProxyHosts).toHaveBeenCalled());
    expect(apiMock.reverseProxyHosts).toHaveBeenCalledWith();

    // Domains render as chips — both domains of row 1.
    expect(await screen.findByText('app.example.com')).toBeInTheDocument();
    expect(screen.getByText('www.app.example.com')).toBeInTheDocument();

    // Forward column: scheme://host:port.
    expect(screen.getByText('https://10.0.20.5:8443')).toBeInTheDocument();
    // Empty forward renders the dash idiom (orDash).
    const bareRow = rowFor('bare.example.org');
    expect(within(bareRow).getByText('—')).toBeInTheDocument();

    // Upstream badge: application kind renders the appName as a link to
    // /applications (the route exists — App.tsx).
    const appLink = screen.getByRole('link', { name: 'Grafana' });
    expect(appLink).toHaveAttribute('href', '/applications');

    // DNS chip: ok status for the checked domain.
    expect(screen.getByText('app.example.com · ok')).toBeInTheDocument();

    // Certificate name column.
    expect(screen.getByText('app-wildcard')).toBeInTheDocument();

    // DeviceChip renders the decorated device name.
    expect(screen.getAllByText('npm-edge').length).toBeGreaterThanOrEqual(1);

    // Enabled toggle affordance per row (catalog loaded).
    await waitFor(() => {
      expect(screen.getAllByTitle(/Disable host|Enable host/).length).toBe(3);
    });
  });

  it('renders the dns chip statuses ok / points-elsewhere / no-record / not-in-zones', async () => {
    defaultApiMocks([
      {
        ...rowApp,
        vendorHostId: '1',
        domains: ['a.test', 'b.test', 'c.test', 'd.test'],
        dnsCheck: [
          { domain: 'a.test', status: 'ok', destination: '10.0.0.1' },
          { domain: 'b.test', status: 'points-elsewhere', hostname: 'b', zoneDomain: 'test', destination: '10.9.9.9' },
          { domain: 'c.test', status: 'no-record', zoneDomain: 'test' },
          { domain: 'd.test', status: 'not-in-zones' },
        ],
      },
    ]);
    renderPage();

    expect(await screen.findByText('a.test · ok')).toBeInTheDocument();
    expect(screen.getByText('b.test · points-elsewhere')).toBeInTheDocument();
    expect(screen.getByText('c.test · no-record')).toBeInTheDocument();
    expect(screen.getByText('d.test · not-in-zones')).toBeInTheDocument();
  });

  it('renders device and documented-host upstream badges as labels (no link)', async () => {
    defaultApiMocks([
      { ...rowApp, vendorHostId: '1', domains: ['dev.test'], resolvedUpstream: { kind: 'device', deviceName: 'node-a', basis: 'device-ip' } },
      { ...rowApp, vendorHostId: '2', domains: ['doc.test'], resolvedUpstream: { kind: 'documented-host', deviceName: undefined, basis: 'documented-host' } },
      { ...rowApp, vendorHostId: '3', domains: ['unk.test'], resolvedUpstream: { kind: 'unknown' } },
    ]);
    renderPage();

    expect(await screen.findByText('device')).toBeInTheDocument();
    expect(screen.getByText('documented-host')).toBeInTheDocument();
    expect(screen.getByText('unknown')).toBeInTheDocument();
    // No application link anywhere in these rows.
    expect(screen.queryByRole('link', { name: /Grafana/ })).not.toBeInTheDocument();
  });

  // --- Pin 2: hasAction gating ---------------------------------------------
  it('hides the toggle/delete buttons when the row plugin does not advertise the actions', async () => {
    // Row from a plugin whose catalog lacks reverseproxy.host.* ids.
    defaultApiMocks([
      { ...rowApp, pluginId: 'other-plugin', deviceId: 'dev-other' },
    ]);
    renderPage();

    // The row itself renders (read view works for any plugin).
    expect(await screen.findByText('app.example.com')).toBeInTheDocument();
    // But NO write affordances at all.
    expect(screen.queryAllByTitle(/Disable host|Enable host/)).toHaveLength(0);
    expect(screen.queryAllByTitle('Delete host')).toHaveLength(0);
  });

  it('shows toggle/delete only for rows whose plugin advertises them', async () => {
    defaultApiMocks([
      { ...rowApp, pluginId: 'nginxproxymanager' },
      { ...rowBare, pluginId: 'other-plugin', deviceId: 'dev-other' },
    ]);
    renderPage();

    expect(await screen.findByText('app.example.com')).toBeInTheDocument();
    await waitFor(() => {
      // Only the NPM row carries affordances.
      expect(screen.getAllByTitle(/Disable host|Enable host/)).toHaveLength(1);
      expect(screen.getAllByTitle('Delete host')).toHaveLength(1);
    });
    expect(screen.queryAllByTitle(/Disable host|Enable host/)).toHaveLength(1);
  });

  // --- Pin 3: delete gated behind the dangerous confirm ---------------------
  it('gates delete behind window.confirm and builds the delete plan step', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const user = userEvent.setup();
    renderPage();

    await waitFor(() => expect(screen.getAllByTitle('Delete host').length).toBeGreaterThanOrEqual(1), { timeout: 5000 });
    const deleteButtons = screen.getAllByTitle('Delete host');
    await user.click(deleteButtons[0]);

    // Confirm declined → no plan created.
    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(confirmSpy.mock.calls[0][0]).toMatch(/cannot be undone/i);
    expect(apiMock.createPlan).not.toHaveBeenCalled();

    // Confirm accepted → plan step with the canonical delete action id and
    // the row's vendorHostId as a STRING (TEXT end-to-end, never coerced).
    confirmSpy.mockReturnValue(true);
    await user.click(screen.getAllByTitle('Delete host')[0]);
    await waitFor(() => expect(apiMock.createPlan).toHaveBeenCalledTimes(1));
    // createPlan takes a SINGLE-OBJECT body (client.ts createPlan) — the
    // positional destructure this test inherited asserted against arguments
    // that never existed.
    const [body] = apiMock.createPlan.mock.calls[0] as [{ pluginId: string; intentActionId: string; inputs: Record<string, unknown>; devices: Array<{ deviceId: string }> }];
    expect(body.pluginId).toBe('nginxproxymanager');
    expect(body.intentActionId).toBe('reverseproxy.host.delete');
    expect(body.devices).toEqual([{ deviceId: 'dev-npm-1' }]);
    expect(body.inputs).toEqual({ vendorHostId: '42' });
    expect(typeof body.inputs.vendorHostId).toBe('string');
  });

  // --- Toggle → plan step shape ---------------------------------------------
  it('toggle creates a plan step with the negated enabled state and string vendorHostId', async () => {
    const user = userEvent.setup();
    renderPage();

    // Row 1 is enabled → its button offers Disable.
    await waitFor(() => expect(screen.getAllByTitle('Disable host').length).toBeGreaterThanOrEqual(1), { timeout: 5000 });
    await user.click(screen.getAllByTitle('Disable host')[0]);

    await waitFor(() => expect(apiMock.createPlan).toHaveBeenCalledTimes(1));
    // Single-object body (see the delete test) — and 'execute' mode is not a
    // createPlan argument: execute mode is proven by executePlan having run.
    const [body] = apiMock.createPlan.mock.calls[0] as [{ pluginId: string; intentActionId: string; inputs: Record<string, unknown>; devices: Array<{ deviceId: string }> }];
    expect(body.pluginId).toBe('nginxproxymanager');
    expect(body.intentActionId).toBe('reverseproxy.host.toggle');
    expect(body.inputs).toEqual({ vendorHostId: '42', enabled: false });
    expect(typeof body.inputs.vendorHostId).toBe('string');
    await waitFor(() => expect(apiMock.executePlan).toHaveBeenCalledTimes(1));
  });

  it('toggle on a disabled row offers Enable and sends enabled: true', async () => {
    const user = userEvent.setup();
    renderPage();

    await waitFor(() => expect(screen.getAllByTitle('Enable host').length).toBeGreaterThanOrEqual(1), { timeout: 5000 });
    // Row 2 (bare.example.org) is the disabled one.
    await user.click(screen.getAllByTitle('Enable host')[0]);

    await waitFor(() => expect(apiMock.createPlan).toHaveBeenCalledTimes(1));
    const [body] = apiMock.createPlan.mock.calls[0] as [{ inputs: Record<string, unknown> }];
    expect(body.inputs).toEqual({ vendorHostId: '7', enabled: true });
  });

  // --- Pin 4 (Review Focus 1): staleness ------------------------------------
  it('RF1: a row collected 2h ago renders a stale note and still renders its entries', async () => {
    renderPage();

    const staleRow = await screen.findByText('stale.example.net');
    expect(staleRow).toBeInTheDocument();

    // The stale note renders (muted), and the row STILL shows its dns entry —
    // never 'no entries'. Anchored: the unanchored /stale/i also matched the
    // 'stale.example.net' domain + dns chips (getByText would find several).
    const tr = rowFor('stale.example.net');
    expect(within(tr).getByText(/^stale$/i)).toBeInTheDocument();
    expect(within(tr).getByText('stale.example.net · wildcard')).toBeInTheDocument();
    // The ambiguous upstream candidates still render too.
    expect(within(tr).getByText('node-a')).toBeInTheDocument();
  });

  it('RF1: a fresh row does NOT render the stale note', async () => {
    renderPage();
    expect(await screen.findByText('app.example.com')).toBeInTheDocument();
    const tr = rowFor('app.example.com');
    expect(within(tr).queryByText(/^stale$/i)).not.toBeInTheDocument();
  });

  // --- Pin 5 (Review Focus 2): ambiguous upstream ----------------------------
  it('RF2: ambiguous upstream renders candidates and NO application link', async () => {
    renderPage();

    const tr = await screen.findByText('stale.example.net').then((el) => rowFor('stale.example.net'));
    // The ambiguous badge renders...
    expect(within(tr).getByText('ambiguous')).toBeInTheDocument();
    // ...with the candidates listed (device names, app name where present)...
    expect(within(tr).getByText('node-a')).toBeInTheDocument();
    expect(within(tr).getByText('node-b')).toBeInTheDocument();
    expect(within(tr).getByText('Grafana')).toBeInTheDocument();
    // ...but NO link to /applications for an ambiguous resolution.
    expect(within(tr).queryByRole('link')).not.toBeInTheDocument();
  });

  // --- Pin 6 (Review Focus 3): wildcard dns entry ----------------------------
  it('RF3: a wildcard dns entry renders no fix affordance', async () => {
    renderPage();

    const tr = await screen.findByText('stale.example.net').then((el) => rowFor('stale.example.net'));
    expect(within(tr).getByText('stale.example.net · wildcard')).toBeInTheDocument();
    // No fix/repair button or link inside the dns cell for a wildcard match.
    // Scoped to the dns cell on purpose: the row itself legitimately carries
    // the toggle + delete buttons (catalog-advertised affordances).
    const dnsChip = within(tr).getByText('stale.example.net · wildcard');
    const dnsCell = dnsChip.closest('td');
    expect(dnsCell).not.toBeNull();
    expect(within(dnsCell as HTMLElement).queryAllByRole('button')).toHaveLength(0);
    expect(within(dnsCell as HTMLElement).queryAllByRole('link')).toHaveLength(0);
  });

  // --- Filters ----------------------------------------------------------------
  it('filters rows client-side by device and by site', async () => {
    const user = userEvent.setup();
    defaultApiMocks([
      { ...rowApp, deviceId: 'dev-a', siteName: 'HQ', domains: ['hq.example.com'] },
      { ...rowApp, deviceId: 'dev-b', siteName: 'Branch', domains: ['branch.example.com'] },
    ]);
    renderPage();

    expect(await screen.findByText('hq.example.com')).toBeInTheDocument();
    expect(screen.getByText('branch.example.com')).toBeInTheDocument();

    // Device filter → only dev-a's row remains.
    const deviceSelect = screen.getByLabelText(/^Device/i);
    await user.selectOptions(deviceSelect, 'dev-a');
    await waitFor(() => {
      expect(screen.queryByText('branch.example.com')).not.toBeInTheDocument();
    });
    expect(screen.getByText('hq.example.com')).toBeInTheDocument();

    // Site filter on top → still dev-a's row (HQ).
    const siteSelect = screen.getByLabelText(/^Site/i);
    await user.selectOptions(siteSelect, 'Branch');
    await waitFor(() => {
      expect(screen.queryByText('hq.example.com')).not.toBeInTheDocument();
      expect(screen.queryByText('branch.example.com')).not.toBeInTheDocument();
    });

    // Reset both → all rows back.
    await user.selectOptions(deviceSelect, '');
    await user.selectOptions(siteSelect, '');
    await waitFor(() => {
      expect(screen.getByText('hq.example.com')).toBeInTheDocument();
      expect(screen.getByText('branch.example.com')).toBeInTheDocument();
    });
  });

  // --- Readonly mode ----------------------------------------------------------
  it('readonly mode hides action affordances and shows READONLY_MESSAGE', async () => {
    localStorage.setItem('unm-execution-mode', 'readonly');
    renderPage();

    expect(await screen.findByText('app.example.com')).toBeInTheDocument();
    // The shared read-only message replaces the action affordances.
    expect(
      screen.getByText(/Read-only mode is active/i),
    ).toBeInTheDocument();
    expect(screen.queryAllByTitle(/Disable host|Enable host/)).toHaveLength(0);
    expect(screen.queryAllByTitle('Delete host')).toHaveLength(0);
  });

  // --- Empty state -------------------------------------------------------------
  it('renders the empty state when no hosts are collected', async () => {
    defaultApiMocks([]);
    renderPage();
    expect(await screen.findByText(/No reverse proxy hosts/i)).toBeInTheDocument();
  });
});