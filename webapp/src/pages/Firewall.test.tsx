// @vitest-environment jsdom
/**
 * Page-level test for the Firewall page — rows from the two Phase 2 vendors
 * (OpenWrt + netcup-scp) through the real page tree (app shell mocked away):
 * renders rows, write affordances, read-only gate, and the empty state.
 *
 * Permission gating uses the real `can()` — localStorage is set the same way
 * the login flow does — not a mocked permission store.
 */
import { useEffect, type ReactNode } from 'react';
import { ExecutionModeProvider } from '../executionMode';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import Firewall from './Firewall';
import type { CatalogEntry, FirewallRuleRow } from '../api/client';

const PERMISSIONS_KEY = 'unm:permissions';

// --- Mock the app shell (Sidebar/TopBar/...) — those are tested elsewhere ---
vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <>{children}</>,
}));

// --- Partial mock of the api client (type imports are erased at compile) ---
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    firewallRules: vi.fn(),
    devices: vi.fn(),
    pluginActions: vi.fn(),
    firewallSessionsPaged: vi.fn(),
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
  [K in 'firewallRules' | 'devices' | 'pluginActions' | 'firewallSessionsPaged' | 'getPlan' | 'refreshDevices' | 'createPlan' | 'addPlanStepsBulk' | 'executePlan']: ReturnType<typeof vi.fn>
};

// --- Test data --------------------------------------------------------------

const openwrtRow: FirewallRuleRow = {
  deviceId: 'dev-ow',
  pluginId: 'openwrt',
  deviceName: 'fw-openwrt',
  pluginName: 'OpenWrt',
  ruleType: 'filter',
  vendorRuleId: 'fw4:@rule[3]',
  position: 3,
  protocol: 'tcp',
  sourceIp: '10.0.0.0/8',
  destIp: '',
  sourcePort: '',
  destPort: '22',
  action: 'allow',
  enabled: true,
  description: 'allow-ssh',
  scope: 'lan → wan',
  ipVersion: 'v4',
  collectedAt: '2026-12-04T00:00:00Z',
};

const scpRow: FirewallRuleRow = {
  deviceId: 'dev-scp',
  pluginId: 'netcup-scp',
  deviceName: 'account-1',
  pluginName: 'netcup SCP',
  ruleType: 'filter',
  vendorRuleId: 'scp:42:AA:BB:CC:DD:EE:FF',
  position: 0,
  protocol: 'tcp',
  sourceIp: '10.0.0.0/8',
  destIp: '',
  sourcePort: '',
  destPort: '',
  action: 'allow',
  enabled: true,
  description: 'edge-policy',
  scope: '',
  collectedAt: '2026-12-04T00:00:00Z',
};

const catalogs: Record<string, CatalogEntry[]> = {
  openwrt: [
    { id: 'firewall.rule.add', label: 'Add rule', riskLevel: 'write' },
    { id: 'firewall.rule.toggle', label: 'Toggle rule', riskLevel: 'write' },
    { id: 'firewall.rule.update', label: 'Update rule', riskLevel: 'write' },
    { id: 'firewall.rule.delete', label: 'Delete rule', riskLevel: 'write' },
  ] as CatalogEntry[],
  'netcup-scp': [
    { id: 'firewall.rule.add', label: 'Add rule', riskLevel: 'write' },
    { id: 'firewall.rule.toggle', label: 'Toggle rule', riskLevel: 'write' },
    { id: 'firewall.rule.update', label: 'Update rule', riskLevel: 'write' },
    { id: 'firewall.rule.delete', label: 'Delete rule', riskLevel: 'write' },
  ] as CatalogEntry[],
};

const devices = [
  {
    id: 'dev-ow', name: 'fw-openwrt', vendor: 'generic', deviceTypes: ['router'], tags: [],
    managementAddress: '10.0.0.1', status: 'ok', enabled: true,
    plugins: [{ id: 'asrt-ow', deviceId: 'dev-ow', pluginId: 'openwrt', isPrimary: true, order: 0, createdAt: '2026-12-04T00:00:00Z', pluginName: 'OpenWrt' }],
  },
  {
    id: 'dev-scp', name: 'account-1', vendor: 'netcup', deviceTypes: ['firewall'], tags: [],
    managementAddress: '10.0.0.2', status: 'ok', enabled: true,
    plugins: [{ id: 'asrt-scp', deviceId: 'dev-scp', pluginId: 'netcup-scp', isPrimary: true, order: 0, createdAt: '2026-12-04T00:00:00Z', pluginName: 'netcup SCP' }],
  },
];

function defaultApiMocks(rows: FirewallRuleRow[] = [openwrtRow, scpRow]) {
  apiMock.firewallRules.mockResolvedValue(rows);
  apiMock.devices.mockResolvedValue(devices);
  apiMock.pluginActions.mockImplementation((pid: string) => Promise.resolve({ actions: catalogs[pid] ?? [] }));
  apiMock.firewallSessionsPaged.mockResolvedValue({ rows: [], total: 0, page: 1, pageSize: 20, cursor: null });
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
    <ExecutionModeProvider>
      <QueryClientProvider client={queryClient}>
        <Firewall />
      </QueryClientProvider>
    </ExecutionModeProvider>,
  );
}

describe('Firewall page — OpenWrt + netcup-scp rows', () => {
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
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['firewall:write']));
    defaultApiMocks();
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
    vi.clearAllMocks();
  });

  it('renders OpenWrt and netcup-scp rows with device identity and write affordances', async () => {
    renderPage();

    expect(await screen.findByText('allow-ssh')).toBeInTheDocument();
    expect(screen.getByText('edge-policy')).toBeInTheDocument();
    expect(screen.getAllByText('fw-openwrt').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('account-1').length).toBeGreaterThanOrEqual(1);

    // Catalogs load → the write affordances appear per row.
    await waitFor(() => {
      expect(screen.getAllByTitle('Edit rule').length).toBeGreaterThanOrEqual(2);
    }, { timeout: 5000 });
    expect(screen.getAllByTitle('Delete rule').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByTitle('Disable rule').length).toBeGreaterThanOrEqual(2);

    // Write chrome: New rule button enabled once both targets advertise the action.
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /New rule/i })).toBeEnabled();
    }, { timeout: 5000 });
    expect(screen.getByText('Execute mode')).toBeInTheDocument();

    // Device filter lists both devices (reads from the catalogs, not hardcoded).
    expect(screen.getByLabelText(/^Firewall/i)).toBeInTheDocument();
  });

  it('hides every write affordance when firewall:write is missing', async () => {
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify([]));
    renderPage();

    // Rows still render read-only.
    expect(await screen.findByText('allow-ssh')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /New rule/i })).not.toBeInTheDocument();
    expect(screen.queryAllByTitle('Edit rule')).toHaveLength(0);
    expect(screen.queryAllByTitle('Delete rule')).toHaveLength(0);
  });

  it('shows the empty state when no rules are collected', async () => {
    defaultApiMocks([]);
    renderPage();

    expect(await screen.findByText(/No firewall rules collected yet/i)).toBeInTheDocument();
  });

  it('opens the edit dialog from a row — identity context for the vendor-specific identity', async () => {
    const user = userEvent.setup();
    renderPage();

    await waitFor(() => expect(screen.getAllByTitle('Edit rule').length).toBeGreaterThanOrEqual(1), { timeout: 5000 });
    const editButtons = screen.getAllByTitle('Edit rule');
    await user.click(editButtons[0]);

    // The dialog opens with the row's vendor rule identity as context.
    const identity = await screen.findByText(/fw4:@rule\[3\]/, undefined, { timeout: 5000 });
    expect(identity).toBeInTheDocument();
  });

  it('renders Gateway and Reply-to columns and values, with a dash when unset', async () => {
    defaultApiMocks([
      { ...openwrtRow, gateway: 'V6_GROUP', replyTo: '' },
      { ...scpRow, gateway: '', replyTo: 'GW_BACKUP' },
    ]);
    renderPage();

    // Column headers render...
    expect(await screen.findByText('Gateway')).toBeInTheDocument();
    expect(screen.getByText('Reply-to')).toBeInTheDocument();
    // ...and carry the row values; unset cells fall back to the dash idiom.
    expect(screen.getByText('V6_GROUP')).toBeInTheDocument();
    expect(screen.getByText('GW_BACKUP')).toBeInTheDocument();
    const v6Row = screen.getByText('V6_GROUP').closest('tr') as HTMLElement;
    expect(within(v6Row).getAllByText('—').length).toBeGreaterThan(0);
  });

  it('renders Gateway health and Reply-to health columns with verdict states', async () => {
    const okVerdict = {
      state: 'ok' as const,
      kind: 'group' as const,
      note: '1/1 members online',
      members: [{ name: 'GW_A', tier: 0, status: 'online', loss: 0, delay: 9.2, statusTranslated: 'Online', label: 'success' }],
    };
    const unresolvedVerdict = {
      state: 'unresolved' as const,
      kind: 'gateway' as const,
      note: 'No gateway group or gateway named "GHOST" on this device',
      members: [],
    };
    defaultApiMocks([
      { ...openwrtRow, description: 'gw-ok', gateway: 'V6_GROUP', replyTo: '', gatewayVerdict: okVerdict, replyToVerdict: null },
      { ...scpRow, description: 'gw-ghost', gateway: '', replyTo: 'GHOST', gatewayVerdict: null, replyToVerdict: unresolvedVerdict },
      { ...openwrtRow, description: 'gw-none', gateway: '', replyTo: '', gatewayVerdict: null, replyToVerdict: null },
    ]);
    renderPage();

    // Rows render...
    expect(await screen.findByText('gw-ok')).toBeInTheDocument();

    // Column-scoped helpers: locate the header, then the matching cell per body row.
    const colIndex = (headerText: string): number => {
      const th = Array.from(document.querySelectorAll('thead th')).find((h) => h.textContent?.includes(headerText));
      if (!th) throw new Error(`header not found: ${headerText}`);
      return Array.from(th.parentElement!.children).indexOf(th);
    };
    const rowFor = (desc: string): HTMLElement => {
      const tr = Array.from(document.querySelectorAll('tbody tr')).find((r) => r.textContent?.includes(desc)) as HTMLElement | undefined;
      if (!tr) throw new Error(`row not found: ${desc}`);
      return tr;
    };

    // 'Gateway health' / 'Reply-to health' headers render...
    expect(screen.getByText('Gateway health')).toBeInTheDocument();
    expect(screen.getByText('Reply-to health')).toBeInTheDocument();

    const gwIdx = colIndex('Gateway health');
    const rtIdx = colIndex('Reply-to health');

    // ...ok badge with tooltip note + member breakdown...
    const okBadge = within(rowFor('gw-ok').querySelectorAll('td')[gwIdx]).getByText('ok');
    expect(okBadge).toHaveAttribute('title', expect.stringContaining('1/1 members online'));
    expect(okBadge.getAttribute('title')).toContain('GW_A');
    expect(okBadge.getAttribute('title')).toContain('Online');

    // ...unresolved badge with tooltip naming the dangling reference...
    const unresBadge = within(rowFor('gw-ghost').querySelectorAll('td')[rtIdx]).getByText('unresolved');
    expect(unresBadge).toHaveAttribute('title', expect.stringContaining('GHOST'));

    // ...null verdicts render '—' in both health columns.
    expect(rowFor('gw-ok').querySelectorAll('td')[rtIdx].textContent).toBe('—');
    expect(rowFor('gw-ghost').querySelectorAll('td')[gwIdx].textContent).toBe('—');
    expect(rowFor('gw-none').querySelectorAll('td')[gwIdx].textContent).toBe('—');
    expect(rowFor('gw-none').querySelectorAll('td')[rtIdx].textContent).toBe('—');
  });
});
