// @vitest-environment jsdom
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { SecuritySuppressionsTab, suppressionInputFromRule } from './SecuritySuppressionsTab';
import type { SecuritySuppression, SecuritySuppressionListing } from '../api/client';

// The tab is the rule-LIST surface (DataTable + bulk actions); the create/edit
// form lives in SecuritySuppressionsDialog (its own test file). The api object
// is mocked partially — the suppression endpoints + the page-size prefs `me`
// query (DataTable reads it) get stubs, everything else stays real.
const apiMock = vi.hoisted(() => ({
  flowsSecuritySuppressions: vi.fn(),
  createFlowSecuritySuppression: vi.fn(),
  updateFlowSecuritySuppression: vi.fn(),
  deleteFlowSecuritySuppression: vi.fn(),
  me: vi.fn(),
}));

vi.mock('../api/client', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../api/client')>();
  return { ...orig, api: { ...orig.api, ...apiMock } };
});

vi.mock('../utils/time', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../utils/time')>();
  return {
    ...orig,
    useTimeFormat: () => ({
      formatDateTime: (v: unknown) => String(v ?? ''),
      formatTime: (v: unknown) => String(v ?? ''),
      formatDate: (v: unknown) => String(v ?? ''),
    }),
  };
});

// DialogShell (opened by the per-row Edit) measures its body with
// ResizeObserver/MutationObserver — jsdom does neither; stub them.
beforeAll(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('MutationObserver', class { observe() {} unobserve() {} disconnect() {} });
});

const RULE: SecuritySuppression = {
  id: 'r1',
  name: 'Tor relays',
  enabled: true,
  deviceId: null,
  deviceTag: 'tor',
  srcIp: '10.116.2.3',
  srcCidr: '10.116.2.0/24',
  dstIp: null,
  dstCidr: null,
  hostname: 'relay-01',
  kinds: ['beacon', 'new-destination'],
  includeIocHits: false,
  note: 'Known-good Tor egress',
  createdAt: '2026-12-28T00:00:00.000Z',
  updatedAt: '2026-12-29T00:00:00.000Z',
};

const RULE_IOC: SecuritySuppression = {
  ...RULE,
  id: 'r2',
  name: 'Snowflake proxies',
  enabled: false,
  deviceTag: null,
  srcIp: null,
  srcCidr: '10.118.2.0/24',
  hostname: null,
  kinds: ['ioc-hit'],
  includeIocHits: true,
};

const listing = (rule: SecuritySuppression, count: number): SecuritySuppressionListing => ({
  rule,
  suppressedCount: count,
  lastSuppressedAt: '2026-12-28T12:00:00.000Z',
});

function renderTab(props: Partial<React.ComponentProps<typeof SecuritySuppressionsTab>> = {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const onChanged = vi.fn();
  const utils = render(
    <QueryClientProvider client={qc}>
      <SecuritySuppressionsTab canWrite onChanged={onChanged} {...props} />
    </QueryClientProvider>,
  );
  return { ...utils, onChanged };
}

beforeEach(() => {
  vi.clearAllMocks();
  apiMock.me.mockResolvedValue({});
  apiMock.flowsSecuritySuppressions.mockResolvedValue({ suppressions: [listing(RULE, 12), listing(RULE_IOC, 3)] });
  apiMock.updateFlowSecuritySuppression.mockImplementation(async (id, body) => ({ suppression: { ...RULE, id, ...body } }));
  apiMock.deleteFlowSecuritySuppression.mockResolvedValue({ deleted: true });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('SecuritySuppressionsTab — listing', () => {
  it('renders every rule field as a column value (counts under 1000 to avoid locale grouping)', async () => {
    renderTab();
    // First await targets data-dependent content (a row value), never chrome.
    expect(await screen.findByText('Tor relays')).toBeInTheDocument();
    expect(screen.getByText('Snowflake proxies')).toBeInTheDocument();
    // Kind chips use the human labels.
    expect(screen.getByText('Beaconing')).toBeInTheDocument();
    expect(screen.getByText('New destination')).toBeInTheDocument();
    expect(screen.getByText('Threat intel hit')).toBeInTheDocument();
    // Suppressed counts + the IOC opt-in badge.
    expect(screen.getByText('12')).toBeInTheDocument();
    expect(screen.getByText('3')).toBeInTheDocument();
    expect(screen.getByText('opt-in')).toBeInTheDocument();
    // Enabled state renders as chips; the disabled rule is struck through.
    expect(screen.getByText('active')).toBeInTheDocument();
    expect(screen.getByText('disabled')).toBeInTheDocument();
    // Identity dimensions.
    expect(screen.getByText('10.116.2.3')).toBeInTheDocument();
    expect(screen.getByText('10.116.2.0/24')).toBeInTheDocument();
    expect(screen.getByText('relay-01')).toBeInTheDocument();
    // Visible-by-default column headers (strip sort indicators before compare).
    const headers = screen.getAllByRole('columnheader').map((h) => h.textContent?.replace(/[↕↑↓]/g, '').trim());
    for (const want of ['Name', 'Enabled', 'Device', 'Src IP', 'Src CIDR', 'Hostname', 'Kinds', 'IOC', 'Suppressed', 'Last suppressed', 'Actions']) {
      expect(headers).toContain(want);
    }
    // hiddenByDefault columns ship hidden until the user touches the picker.
    for (const hidden of ['Tag', 'Dst IP', 'Dst CIDR', 'Note', 'Created', 'Updated']) {
      expect(headers).not.toContain(hidden);
    }
  });

  it('shows the empty-state message when there are no rules', async () => {
    apiMock.flowsSecuritySuppressions.mockResolvedValue({ suppressions: [] });
    renderTab();
    expect(await screen.findByText(/No suppression rules yet/)).toBeInTheDocument();
  });

  it('suppressionInputFromRule carries every field and patches only the override', () => {
    const input = suppressionInputFromRule(RULE, { enabled: false });
    expect(input.name).toBe('Tor relays');
    expect(input.enabled).toBe(false);
    expect(input.deviceTag).toBe('tor');
    expect(input.srcCidr).toBe('10.116.2.0/24');
    expect(input.kinds).toEqual(['beacon', 'new-destination']);
    expect(input.note).toBe('Known-good Tor egress');
  });
});

describe('SecuritySuppressionsTab — bulk actions', () => {
  it('selects all rows and deletes them after the confirm step', async () => {
    const user = userEvent.setup();
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    const { onChanged } = renderTab();

    // Wait for the listing to land — the selection column only exists with rows.
    await screen.findByText('Tor relays');
    // Select-all lives in the header checkbox — the FIRST checkbox in the DOM.
    await user.click(screen.getAllByRole('checkbox')[0]);
    // Bulk buttons render as "label (count)" — anchor on the label prefix.
    await user.click(await screen.findByRole('button', { name: /^Delete selected/ }));

    expect(confirmSpy).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(apiMock.deleteFlowSecuritySuppression).toHaveBeenCalledTimes(2));
    expect(apiMock.deleteFlowSecuritySuppression).toHaveBeenCalledWith('r1');
    expect(apiMock.deleteFlowSecuritySuppression).toHaveBeenCalledWith('r2');
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
  });

  it('cancels the delete when the confirm is dismissed', async () => {
    const user = userEvent.setup();
    vi.spyOn(window, 'confirm').mockReturnValue(false);
    renderTab();

    await screen.findByText('Tor relays');
    await user.click(screen.getAllByRole('checkbox')[0]);
    await user.click(await screen.findByRole('button', { name: /^Delete selected/ }));

    expect(apiMock.deleteFlowSecuritySuppression).not.toHaveBeenCalled();
  });

  it('bulk-enables a single disabled rule with the full replacement body', async () => {
    const user = userEvent.setup();
    renderTab();

    await screen.findByText('Tor relays');
    // Row checkboxes follow the header one; the disabled rule is the second row.
    const rowCheckboxes = screen.getAllByRole('checkbox');
    await user.click(rowCheckboxes[2]);
    await user.click(await screen.findByRole('button', { name: /^Enable selected/ }));

    await waitFor(() => expect(apiMock.updateFlowSecuritySuppression).toHaveBeenCalledTimes(1));
    const [id, body] = apiMock.updateFlowSecuritySuppression.mock.calls[0];
    expect(id).toBe('r2');
    expect(body.enabled).toBe(true);
    // The PUT replaces the whole rule — every field must ride along.
    expect(body.name).toBe('Snowflake proxies');
    expect(body.srcCidr).toBe('10.118.2.0/24');
    expect(body.includeIocHits).toBe(true);
    expect(body.kinds).toEqual(['ioc-hit']);
  });

  it('gates the toggle actions on the selection state (only-disabled selection disables "Disable selected")', async () => {
    const user = userEvent.setup();
    renderTab();

    await screen.findByText('Tor relays');
    const rowCheckboxes = screen.getAllByRole('checkbox');
    await user.click(rowCheckboxes[2]); // only the disabled rule
    const disableBtn = await screen.findByRole('button', { name: /^Disable selected/ });
    expect(disableBtn).toBeDisabled();
    const enableBtn = screen.getByRole('button', { name: /^Enable selected/ });
    expect(enableBtn).not.toBeDisabled();
  });
});

describe('SecuritySuppressionsTab — per-row edit + read-only mode', () => {
  it('opens the seeded edit dialog from a row action', async () => {
    const user = userEvent.setup();
    renderTab();

    await screen.findByText('Tor relays');
    const row = screen.getByText('Tor relays').closest('tr') as HTMLTableRowElement;
    await user.click(within(row).getByRole('button', { name: 'Edit' }));

    expect(await screen.findByText('Edit suppression rule')).toBeInTheDocument();
    expect(screen.getByLabelText('Name')).toHaveValue('Tor relays');
    expect(screen.getByLabelText('Src CIDR')).toHaveValue('10.116.2.0/24');
  });

  it('hides every mutation control when canWrite is false', async () => {
    renderTab({ canWrite: false });
    expect(await screen.findByText('Tor relays')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New rule' })).toBeNull();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    expect(screen.queryAllByRole('button', { name: 'Edit' })).toHaveLength(0);
    // The Actions column itself is gone too.
    const headers = screen.getAllByRole('columnheader').map((h) => h.textContent?.replace(/[↕↑↓]/g, '').trim());
    expect(headers).not.toContain('Actions');
  });
});