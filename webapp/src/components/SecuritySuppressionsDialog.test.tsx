// @vitest-environment jsdom
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { SecuritySuppressionsDialog, suppressionPrefillFromFinding } from './SecuritySuppressionsDialog';
import type { FlowSecurityFinding, SecuritySuppression, SecuritySuppressionListing } from '../api/client';

// The dialog is the whole Flows → Security suppression surface: list mode
// (rules + counts + enabled toggle + edit/delete) and form mode (create/edit).
// The api object is mocked partially — the four suppression endpoints get
// stubs, everything else (types, ApiError, remaining endpoints) stays real.
const apiMock = vi.hoisted(() => ({
  flowsSecuritySuppressions: vi.fn(),
  createFlowSecuritySuppression: vi.fn(),
  updateFlowSecuritySuppression: vi.fn(),
  deleteFlowSecuritySuppression: vi.fn(),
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

// DialogShell measures its body with ResizeObserver/MutationObserver — jsdom
// does neither; stub them so the dialog mounts (same as RadiusCaSection.test).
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
  srcIp: null,
  srcCidr: '10.116.2.0/24',
  dstIp: null,
  dstCidr: null,
  hostname: null,
  kinds: ['beacon', 'new-destination'],
  includeIocHits: false,
  note: 'Known-good Tor egress',
  createdAt: '2026-12-28T00:00:00.000Z',
  updatedAt: '2026-12-28T00:00:00.000Z',
};

const RULE_IOC: SecuritySuppression = {
  ...RULE,
  id: 'r2',
  name: 'Snowflake proxies',
  deviceTag: null,
  srcCidr: '10.118.2.0/24',
  includeIocHits: true,
  kinds: ['ioc-hit'],
};

const listing = (rule: SecuritySuppression, count: number): SecuritySuppressionListing => ({
  rule,
  suppressedCount: count,
  lastSuppressedAt: '2026-12-28T12:00:00.000Z',
});

function renderDialog(props: Partial<React.ComponentProps<typeof SecuritySuppressionsDialog>> = {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const onChanged = vi.fn();
  const onClose = vi.fn();
  const utils = render(
    <QueryClientProvider client={qc}>
      <SecuritySuppressionsDialog open onClose={onClose} onChanged={onChanged} canWrite {...props} />
    </QueryClientProvider>,
  );
  return { ...utils, onChanged, onClose };
}

beforeEach(() => {
  vi.clearAllMocks();
  apiMock.flowsSecuritySuppressions.mockResolvedValue({ suppressions: [listing(RULE, 12), listing(RULE_IOC, 3)] });
  apiMock.createFlowSecuritySuppression.mockImplementation(async (body) => ({ suppression: { ...RULE, id: 'r-new', ...body } }));
  apiMock.updateFlowSecuritySuppression.mockImplementation(async (_id, body) => ({ suppression: { ...RULE, ...body } }));
  apiMock.deleteFlowSecuritySuppression.mockResolvedValue({ deleted: true });
});

afterEach(cleanup);

describe('SecuritySuppressionsDialog — list mode', () => {
  it('renders rules with match summary, kinds, counts and the IOC opt-in badge', async () => {
    renderDialog();
    // First await targets data-dependent content (the listing), never chrome.
    expect(await screen.findByText('Tor relays')).toBeInTheDocument();
    expect(screen.getByText('Snowflake proxies')).toBeInTheDocument();
    expect(screen.getByText(/12 suppressed/)).toBeInTheDocument();
    expect(screen.getByText(/3 suppressed/)).toBeInTheDocument();
    // Match dimensions render as a k=v summary line.
    expect(screen.getByText(/srcCidr=10\.116\.2\.0\/24/)).toBeInTheDocument();
    expect(screen.getByText(/deviceTag=tor/)).toBeInTheDocument();
    // Kind chips use the human labels.
    expect(screen.getByText('Beaconing')).toBeInTheDocument();
    // The IOC opt-in rule carries its badge.
    expect(screen.getByText('IOC opt-in')).toBeInTheDocument();
    // The enabled switch track uses a defined design token (fix pass: the
    // original bg-accent was a dead class — the track rendered transparent).
    expect(screen.getByRole('switch', { name: 'Enable Tor relays' })).toHaveClass('bg-success');
    // Per-rule counts are retention-window-bounded — the label must say so
    // (design doc: the label must say "within retention"). Both rules' count
    // lines carry the qualifier.
    expect(screen.getAllByText(/within retention/)).toHaveLength(2);
  });

  it('shows an empty-state prompt when there are no rules', async () => {
    apiMock.flowsSecuritySuppressions.mockResolvedValue({ suppressions: [] });
    renderDialog();
    expect(await screen.findByText(/No suppression rules yet/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New rule' })).toBeInTheDocument();
  });
});

describe('SecuritySuppressionsDialog — form mode', () => {
  it('creates a rule with the validated form values (asserted at the api boundary)', async () => {
    const user = userEvent.setup();
    renderDialog();
    await screen.findByText('Tor relays');

    await user.click(screen.getByRole('button', { name: 'New rule' }));
    await user.type(screen.getByLabelText('Name'), 'Snowflake egress');
    await user.type(screen.getByLabelText('Src CIDR'), '10.118.2.0/24');
    await user.click(screen.getByRole('checkbox', { name: 'Beaconing' }));
    await user.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(apiMock.createFlowSecuritySuppression).toHaveBeenCalledTimes(1));
    const body = apiMock.createFlowSecuritySuppression.mock.calls[0][0];
    expect(body.name).toBe('Snowflake egress');
    expect(body.srcCidr).toBe('10.118.2.0/24');
    expect(body.kinds).toEqual(['beacon']);
    expect(body.includeIocHits).toBe(false);
  });

  it('rejects a kinds-only rule client-side (no dimension → no submit)', async () => {
    const user = userEvent.setup();
    renderDialog();
    await screen.findByText('Tor relays');

    await user.click(screen.getByRole('button', { name: 'New rule' }));
    await user.type(screen.getByLabelText('Name'), 'Oops');
    await user.click(screen.getByRole('checkbox', { name: 'Beaconing' }));
    await user.click(screen.getByRole('button', { name: 'Save' }));

    expect(await screen.findByText(/at least one match dimension/i)).toBeInTheDocument();
    expect(apiMock.createFlowSecuritySuppression).not.toHaveBeenCalled();
  });

  it('loads the rule into the form for editing and submits the update', async () => {
    const user = userEvent.setup();
    renderDialog();
    await screen.findByText('Tor relays');

    await user.click(screen.getAllByRole('button', { name: 'Edit' })[0]);
    expect(screen.getByLabelText('Name')).toHaveValue('Tor relays');
    expect(screen.getByLabelText('Src CIDR')).toHaveValue('10.116.2.0/24');

    await user.clear(screen.getByLabelText('Name'));
    await user.type(screen.getByLabelText('Name'), 'Tor relays v2');
    await user.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(apiMock.updateFlowSecuritySuppression).toHaveBeenCalledTimes(1));
    expect(apiMock.updateFlowSecuritySuppression.mock.calls[0][0]).toBe('r1');
    expect(apiMock.updateFlowSecuritySuppression.mock.calls[0][1].name).toBe('Tor relays v2');
  });

  it('deletes after an explicit confirm step', async () => {
    const user = userEvent.setup();
    renderDialog();
    await screen.findByText('Tor relays');

    await user.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
    // First click only arms the confirm — nothing hits the api yet.
    expect(apiMock.deleteFlowSecuritySuppression).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Confirm delete' }));

    await waitFor(() => expect(apiMock.deleteFlowSecuritySuppression).toHaveBeenCalledWith('r1'));
  });

  it('opens pre-filled in create mode when prefill is given (Suppress… bridge)', async () => {
    renderDialog({
      prefill: { name: 'Laptop-13 beacon', kinds: ['beacon'], srcIp: '10.0.0.5', deviceId: null },
    });
    // The form is the first data-dependent surface here.
    expect(await screen.findByLabelText('Name')).toHaveValue('Laptop-13 beacon');
    expect(screen.getByLabelText('Src IP')).toHaveValue('10.0.0.5');
    expect(screen.getByRole('checkbox', { name: 'Beaconing' })).toBeChecked();
  });
});

describe('suppressionPrefillFromFinding (Suppress… bridge)', () => {
  const finding = (over: Partial<FlowSecurityFinding> = {}): FlowSecurityFinding =>
    ({
      id: 'f1',
      kind: 'beacon',
      severity: 'warning',
      srcIp: '10.116.2.3',
      dstIp: null,
      detail: 'regular intervals',
      context: {},
      deviceId: null,
      deviceName: null,
      firstSeenAt: '2026-12-28T00:00:00.000Z',
      lastSeenAt: '2026-12-28T01:00:00.000Z',
      occurrences: 5,
      status: 'open',
      suppressedBy: null,
      ...over,
    }) as FlowSecurityFinding;

  it('prefills an editable rule draft from the finding identity', () => {
    const p = suppressionPrefillFromFinding(
      finding({ context: { hostname: 'laptop-13' }, dstIp: '1.2.3.4', deviceId: 'd1' }),
    );
    expect(p.name).toBe('laptop-13 Beaconing');
    expect(p.kinds).toEqual(['beacon']);
    expect(p.srcIp).toBe('10.116.2.3');
    expect(p.dstIp).toBe('1.2.3.4');
    expect(p.deviceId).toBe('d1');
    expect(p.hostname).toBe('laptop-13');
    expect(p.includeIocHits).toBe(false);
  });

  it('opts into IOC hits when the finding IS an IOC kind (the exemption would otherwise make the rule useless)', () => {
    expect(suppressionPrefillFromFinding(finding({ kind: 'ioc-hit' })).includeIocHits).toBe(true);
    expect(suppressionPrefillFromFinding(finding({ kind: 'dns-ioc-hit' })).includeIocHits).toBe(true);
    expect(suppressionPrefillFromFinding(finding({ kind: 'port-scan' })).includeIocHits).toBe(false);
  });

  it('walks the hostname chain context.hostname → srcHostname → client', () => {
    expect(suppressionPrefillFromFinding(finding({ context: { srcHostname: 'h1' } })).hostname).toBe('h1');
    expect(suppressionPrefillFromFinding(finding({ context: { client: 'c1' } })).hostname).toBe('c1');
    const noHost = suppressionPrefillFromFinding(finding({ context: {} }));
    expect(noHost.hostname).toBeNull();
    expect(noHost.name).toBe('10.116.2.3 Beaconing'); // falls back to srcIp for the name
  });
});

describe('SecuritySuppressionsDialog — read-only mode', () => {
  it('hides every mutation control when canWrite is false', async () => {
    renderDialog({ canWrite: false });
    expect(await screen.findByText('Tor relays')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New rule' })).toBeNull();
    expect(screen.queryAllByRole('button', { name: 'Edit' })).toHaveLength(0);
    expect(screen.queryAllByRole('button', { name: 'Delete' })).toHaveLength(0);
  });
});