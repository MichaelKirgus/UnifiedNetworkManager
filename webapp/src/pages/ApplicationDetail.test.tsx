// @vitest-environment jsdom
/**
 * Detail-page test (Plan 2 Task 9): header + status badge + health-reasons
 * list + back link + error state. Conventions follow DiagnosticRunDetail.test.tsx
 * (Layout + api/client mocks, real MemoryRouter for useParams/Link).
 */
import { type ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import ApplicationDetail from './ApplicationDetail';
import { api } from '../api/client';
import type {
  SerializedApplication,
  AppLogRow,
  AppMetricRow,
  SerializedApplicationPluginBinding,
  Plugin,
  Secret,
} from '../api/client';

vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));

// Permission gate for the Logs section (Plan 3 Task 11): tests opt in via
// permState, so the default (empty) set keeps the section hidden — which is
// also what the pre-Plan-3 tests expect.
const permState = { perms: new Set<string>() };
vi.mock('../auth/permissions', () => ({ can: (p: string) => permState.perms.has(p) }));

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return {
    ...actual,
    api: {
      application: vi.fn(),
      appLogs: vi.fn(),
      appMetrics: vi.fn(),
      // Per-app bindings Task 6 — every fetcher the page calls must be declared
      // here; an undeclared method is undefined at call time (vitest doesn't
      // typecheck).
      applicationBindings: vi.fn(),
      addApplicationBinding: vi.fn(),
      removeApplicationBinding: vi.fn(),
      plugins: vi.fn(),
      secrets: vi.fn(),
    },
    ApiError: actual.ApiError,
  };
});

const apiMock = api as unknown as {
  application: ReturnType<typeof vi.fn>;
  appLogs: ReturnType<typeof vi.fn>;
  appMetrics: ReturnType<typeof vi.fn>;
  applicationBindings: ReturnType<typeof vi.fn>;
  addApplicationBinding: ReturnType<typeof vi.fn>;
  removeApplicationBinding: ReturnType<typeof vi.fn>;
  plugins: ReturnType<typeof vi.fn>;
  secrets: ReturnType<typeof vi.fn>;
};

const UNHEALTHY: SerializedApplication = {
  id: 'app-1',
  name: 'nextcloud-main',
  profileId: 'nextcloud',
  profileName: 'Nextcloud',
  deviceName: 'KIRGUSBANDE',
  sourceKind: 'container',
  status: 'UNHEALTHY',
  healthReasons: [
    { severity: 'critical', message: 'tcp check failed: 10.0.0.5:8081 — refused' },
    { severity: 'warning', message: 'exec check skipped: exec health disabled' },
  ],
  image: 'nextcloud:28',
  lastSeenAt: '2026-12-21T00:00:00.000Z',
  staleSince: null,
  ips: ['10.0.0.5'],
  ports: ['8081'],
  exposedPorts: [],
  containerState: 'RUNNING',
};

function renderPage(initialPath = '/applications/app-1') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialPath]}>
        <Routes>
          <Route path="/applications/:id" element={<ApplicationDetail />} />
          <Route path="/applications" element={<div>Applications list</div>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('ApplicationDetail page', () => {
  beforeEach(() => {
    apiMock.application.mockReset();
    apiMock.appLogs.mockReset();
    apiMock.appMetrics.mockReset();
    permState.perms.clear();
  });

  afterEach(() => cleanup());

  it('renders the name, status badge and health reasons', async () => {
    apiMock.application.mockResolvedValue(UNHEALTHY);
    renderPage();

    expect(await screen.findByText('nextcloud-main')).toBeInTheDocument();
    expect(screen.getByText('UNHEALTHY')).toBeInTheDocument();
    expect(screen.getByText('tcp check failed: 10.0.0.5:8081 — refused')).toBeInTheDocument();
    expect(screen.getByText('exec check skipped: exec health disabled')).toBeInTheDocument();
    expect(screen.getByText('Nextcloud')).toBeInTheDocument();
    expect(screen.getByText('KIRGUSBANDE')).toBeInTheDocument();
    expect(apiMock.application).toHaveBeenCalledWith('app-1');
  });

  it('shows the no-findings state for a healthy application', async () => {
    apiMock.application.mockResolvedValue({
      ...UNHEALTHY,
      status: 'HEALTHY',
      healthReasons: [],
    });
    renderPage();

    expect(await screen.findByText('HEALTHY')).toBeInTheDocument();
    expect(screen.getByText('No health findings.')).toBeInTheDocument();
  });

  it('links back to the applications list', async () => {
    apiMock.application.mockResolvedValue(UNHEALTHY);
    renderPage();

    const link = await screen.findByText('← Back to applications');
    expect(link.closest('a')).toHaveAttribute('href', '/applications');
  });

  it('renders the error state when the fetch fails', async () => {
    apiMock.application.mockRejectedValue(new Error('application not found'));
    renderPage();

    expect(await screen.findByText(/Failed to load application/)).toBeInTheDocument();
  });
});

// --- Plan 3 Task 11: Logs section (gated applogs:read) --------------------------

const LOG_ROW: AppLogRow = {
  id: 'row1',
  tsMs: 1797880899000,
  applicationId: 'app-1',
  deviceId: null,
  pluginId: null,
  level: 'error',
  srcIp: '10.0.0.1',
  user: null,
  method: 'GET',
  path: '/nextcloud',
  status: 500,
  bytes: 612,
  message: 'upstream connect failed',
  extra: '{}',
};

const LOG_ROW_2: AppLogRow = { ...LOG_ROW, id: 'row2', message: 'older line', level: 'warn' };

describe('ApplicationDetail logs section (Plan 3 Task 11)', () => {
  beforeEach(() => {
    apiMock.application.mockReset();
    apiMock.appLogs.mockReset();
    permState.perms.clear();
    apiMock.application.mockResolvedValue(UNHEALTHY);
  });

  afterEach(() => cleanup());

  it('is hidden without the applogs:read permission (and never calls appLogs)', async () => {
    renderPage();
    expect(await screen.findByText('nextcloud-main')).toBeInTheDocument();
    expect(screen.queryByTestId('app-logs-section')).not.toBeInTheDocument();
    expect(apiMock.appLogs).not.toHaveBeenCalled();
  });

  it('renders rows with level badge + message and queries with from/limit', async () => {
    permState.perms.add('applogs:read');
    apiMock.appLogs.mockResolvedValue({ rows: [LOG_ROW], nextBefore: LOG_ROW.tsMs, hasMore: false });
    renderPage();

    expect(await screen.findByText('upstream connect failed')).toBeInTheDocument();
    expect(screen.getByText('error')).toBeInTheDocument();
    expect(screen.getByRole('group', { name: 'Log time range' })).toBeInTheDocument();
    for (const label of ['15m', '1h', '6h', '24h']) {
      expect(screen.getByRole('button', { name: label })).toBeInTheDocument();
    }
    expect(apiMock.appLogs).toHaveBeenCalledWith('app-1', {
      from: expect.any(Number),
      limit: 100,
    });
  });

  it('shows the empty state when no logs exist in range', async () => {
    permState.perms.add('applogs:read');
    apiMock.appLogs.mockResolvedValue({ rows: [], nextBefore: null, hasMore: false });
    renderPage();

    expect(
      await screen.findByText('No logs collected for this application in the selected range.'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
  });

  it('load-more walks the before keyset cursor and appends rows', async () => {
    permState.perms.add('applogs:read');
    apiMock.appLogs
      .mockResolvedValueOnce({ rows: [LOG_ROW], nextBefore: 1797880899000, hasMore: true })
      .mockResolvedValueOnce({ rows: [LOG_ROW_2], nextBefore: null, hasMore: false });
    renderPage();

    const more = await screen.findByRole('button', { name: 'Load more' });
    more.click();

    expect(await screen.findByText('older line')).toBeInTheDocument();
    expect(apiMock.appLogs).toHaveBeenCalledTimes(2);
    const secondCall = apiMock.appLogs.mock.calls[1]![1] as Record<string, unknown>;
    expect(secondCall.before).toBe(1797880899000);
    // Cursor exhausted → no Load more button anymore.
    expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
  });

  it('switching the range reloads the first page', async () => {
    permState.perms.add('applogs:read');
    apiMock.appLogs.mockResolvedValue({ rows: [LOG_ROW], nextBefore: null, hasMore: false });
    renderPage();

    await screen.findByText('upstream connect failed');
    expect(apiMock.appLogs).toHaveBeenCalledTimes(1);

    screen.getByRole('button', { name: '24h' }).click();
    await vi.waitFor(() => expect(apiMock.appLogs).toHaveBeenCalledTimes(2));
    const secondCall = apiMock.appLogs.mock.calls[1]![1] as Record<string, unknown>;
    expect(secondCall.limit).toBe(100);
    expect(secondCall.before).toBeUndefined(); // first page, not a cursor page
  });

  it('shows the error state when the log fetch fails', async () => {
    permState.perms.add('applogs:read');
    apiMock.appLogs.mockRejectedValue(new Error('boom'));
    renderPage();

    expect(await screen.findByText('Failed to load logs.')).toBeInTheDocument();
  });
});

// --- Plan 3b Task 6: Metrics section (gated appmetrics:read) -------------------

const METRIC_ROW: AppMetricRow = {
  collectedAt: '2026-12-21T12:00:00.000Z',
  metrics: { up: 1, load: 0.52 },
};

const METRIC_ROW_2: AppMetricRow = {
  collectedAt: '2026-12-21T11:59:00.000Z',
  metrics: { up: 1, load: 0.61 },
};

describe('ApplicationDetail metrics section (Plan 3b Task 6)', () => {
  beforeEach(() => {
    apiMock.application.mockReset();
    apiMock.appLogs.mockReset();
    apiMock.appMetrics.mockReset();
    permState.perms.clear();
    apiMock.application.mockResolvedValue(UNHEALTHY);
  });

  afterEach(() => cleanup());

  it('is hidden without the appmetrics:read permission (and never calls appMetrics)', async () => {
    renderPage();
    expect(await screen.findByText('nextcloud-main')).toBeInTheDocument();
    expect(screen.queryByTestId('app-metrics-section')).not.toBeInTheDocument();
    expect(apiMock.appMetrics).not.toHaveBeenCalled();
  });

  it('renders samples with time + name/value pairs and queries with from/limit', async () => {
    permState.perms.add('appmetrics:read');
    apiMock.appMetrics.mockResolvedValue({ rows: [METRIC_ROW, METRIC_ROW_2], hasMore: false });
    renderPage();

    expect(await screen.findByTestId('app-metrics-section')).toBeInTheDocument();
    expect(screen.getAllByText('up')).toHaveLength(2);
    expect(screen.getAllByText('1')).toHaveLength(2);
    expect(screen.getAllByText('load')).toHaveLength(2);
    expect(screen.getByText('0.52')).toBeInTheDocument();
    expect(screen.getByText('0.61')).toBeInTheDocument();
    expect(apiMock.appMetrics).toHaveBeenCalledWith('app-1', {
      from: expect.any(Number),
      limit: 120,
    });
  });

  it('shows the empty state when no samples exist', async () => {
    permState.perms.add('appmetrics:read');
    apiMock.appMetrics.mockResolvedValue({ rows: [], hasMore: false });
    renderPage();

    expect(
      await screen.findByText('No metrics collected yet — declare metric endpoints or commands on the application profile.'),
    ).toBeInTheDocument();
  });

  it('shows the error state when the metric fetch fails', async () => {
    permState.perms.add('appmetrics:read');
    apiMock.appMetrics.mockRejectedValue(new Error('boom'));
    renderPage();

    expect(await screen.findByText('Failed to load metrics.')).toBeInTheDocument();
  });

  it('logs and metrics sections are independent (one permission does not unlock the other)', async () => {
    permState.perms.add('applogs:read');
    apiMock.appLogs.mockResolvedValue({ rows: [], nextBefore: null, hasMore: false });
    apiMock.appMetrics.mockResolvedValue({ rows: [], hasMore: false });
    renderPage();

    expect(await screen.findByTestId('app-logs-section')).toBeInTheDocument();
    expect(screen.queryByTestId('app-metrics-section')).not.toBeInTheDocument();
    expect(apiMock.appMetrics).not.toHaveBeenCalled();
  });
});

// --- Per-app bindings Task 6: Plugin bindings section (gated apps:read) --------
//
// The section consumes Task 2's REST binding routes. The fixtures below mirror
// the broker's SerializedApplicationPluginBinding serializer field-for-field.
// Slot labels come from plugin descriptors (ruling F4) — never a hardcoded
// vendor list. `bound` is the source of truth for "this slot has credentials";
// `secretLabel` may be null even when bound. Secret VALUES are never rendered.

const BINDING_ROW: SerializedApplicationPluginBinding = {
  id: 'bind-1',
  applicationId: 'app-1',
  pluginId: 'plugin-syslog',
  secretId: 'sec-primary',
  extraCredentials: { webhook_url: 'sec-hook', tls_ca: 'sec-ca' },
  createdAt: '2026-12-20T08:00:00.000Z',
  pluginName: 'Syslog Relay',
  secretLabel: 'Syslog primary secret',
  slots: [
    { name: 'webhook_url', secretLabel: 'Hook URL secret', bound: true },
    // Bound, but the label is not visible (the binding references a secret this
    // view does not resolve) — `bound` stays the source of truth, label null.
    { name: 'tls_ca', secretLabel: null, bound: true },
    { name: 'retry_key', secretLabel: null, bound: false },
  ],
};

const BINDING_NO_CREDS: SerializedApplicationPluginBinding = {
  ...BINDING_ROW,
  id: 'bind-2',
  pluginId: 'plugin-legacy',
  secretId: null,
  extraCredentials: {},
  pluginName: 'Legacy Agent',
  secretLabel: null,
  slots: [],
};

const PLUGIN_SYSLOG: Plugin = {
  id: 'plugin-syslog',
  name: 'Syslog Relay',
  version: '1.0.0',
  vendors: ['test'],
  capabilities: ['syslog'],
  endpoint: '/plugins/plugin-syslog',
  authType: 'token',
  credentialSlots: [
    { name: 'webhook_url', secretTypes: ['url'], required: true, description: 'Webhook endpoint URL' },
    { name: 'tls_ca', secretTypes: ['ca'], required: false, description: 'TLS CA bundle' },
  ],
};

const PLUGIN_METRICS: Plugin = {
  id: 'plugin-metrics',
  name: 'Metrics Push',
  version: '1.0.0',
  vendors: ['test'],
  capabilities: ['metrics'],
  endpoint: '/plugins/plugin-metrics',
  authType: 'token',
  credentialSlots: [
    { name: 'push_url', secretTypes: ['url'], required: true, description: 'Push endpoint URL' },
  ],
};

const SECRET_HOOK: Secret = {
  id: 'sec-hook',
  label: 'Hook URL secret',
  type: 'url',
  createdAt: '2026-12-01T00:00:00.000Z',
  username: '',
};

const SECRET_PUSH: Secret = {
  id: 'sec-push',
  label: 'Push URL secret',
  type: 'url',
  createdAt: '2026-12-01T00:00:00.000Z',
  username: '',
};

describe('ApplicationDetail plugin bindings section (per-app-bindings Task 6)', () => {
  // DialogShell's drag-resize hook constructs a ResizeObserver, which jsdom
  // lacks (same polyfill as Firewall.test.tsx). Needed by the add-modal tests.
  beforeAll(() => {
    if (!('ResizeObserver' in window)) {
      (window as unknown as { ResizeObserver: unknown }).ResizeObserver = class {
        observe() {}
        unobserve() {}
        disconnect() {}
      };
    }
  });

  beforeEach(() => {
    apiMock.application.mockReset();
    apiMock.applicationBindings.mockReset();
    apiMock.addApplicationBinding.mockReset();
    apiMock.removeApplicationBinding.mockReset();
    apiMock.plugins.mockReset();
    apiMock.secrets.mockReset();
    permState.perms.clear();
    apiMock.application.mockResolvedValue(UNHEALTHY);
  });

  afterEach(() => cleanup());

  it('is hidden without the apps:read permission (and never calls applicationBindings)', async () => {
    renderPage();
    expect(await screen.findByText('nextcloud-main')).toBeInTheDocument();
    expect(screen.queryByTestId('app-bindings-section')).not.toBeInTheDocument();
    expect(apiMock.applicationBindings).not.toHaveBeenCalled();
  });

  it('renders binding rows with plugin name, credential label and slot chips', async () => {
    permState.perms.add('apps:read');
    apiMock.applicationBindings.mockResolvedValue([BINDING_ROW, BINDING_NO_CREDS]);
    renderPage();

    // First findBy targets a row value (data-dependent), not section chrome.
    expect(await screen.findByText('Syslog Relay')).toBeInTheDocument();
    expect(screen.getByText('Syslog primary secret')).toBeInTheDocument();
    // Slot chips: bound+label, bound without a visible label, and unbound.
    expect(screen.getByText('webhook_url: Hook URL secret')).toBeInTheDocument();
    expect(screen.getByText('tls_ca: bound')).toBeInTheDocument();
    expect(screen.getByText('retry_key: not set')).toBeInTheDocument();
    // A binding with no credential source shows the unbound marker.
    expect(screen.getByText('Legacy Agent')).toBeInTheDocument();
    expect(screen.getByText('No credentials')).toBeInTheDocument();
    expect(apiMock.applicationBindings).toHaveBeenCalledWith('app-1');
  });

  it('shows the empty state when no plugins are bound', async () => {
    permState.perms.add('apps:read');
    apiMock.applicationBindings.mockResolvedValue([]);
    renderPage();
    expect(await screen.findByText('No plugins bound to this application.')).toBeInTheDocument();
  });

  it('shows the error state when the binding fetch fails', async () => {
    permState.perms.add('apps:read');
    apiMock.applicationBindings.mockRejectedValue(new Error('boom'));
    renderPage();
    expect(await screen.findByText('Failed to load plugin bindings.')).toBeInTheDocument();
  });

  it('is read-only for apps:read without apps:write (no mutation controls)', async () => {
    permState.perms.add('apps:read');
    apiMock.applicationBindings.mockResolvedValue([BINDING_ROW]);
    renderPage();

    expect(await screen.findByText('Syslog Relay')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add binding' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Remove / })).not.toBeInTheDocument();
    // Catalog + secrets fetchers stay untouched without their permissions.
    expect(apiMock.plugins).not.toHaveBeenCalled();
    expect(apiMock.secrets).not.toHaveBeenCalled();
  });

  it('add-binding flow submits the picked plugin, secret and slot secrets', async () => {
    permState.perms.add('apps:read');
    permState.perms.add('apps:write');
    permState.perms.add('plugins:read');
    permState.perms.add('secrets:read');
    apiMock.applicationBindings.mockResolvedValue([]);
    apiMock.plugins.mockResolvedValue([PLUGIN_METRICS]);
    apiMock.secrets.mockResolvedValue([SECRET_PUSH]);
    apiMock.addApplicationBinding.mockResolvedValue(BINDING_ROW);
    renderPage();

    expect(await screen.findByText('No plugins bound to this application.')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Add binding' }));

    await userEvent.selectOptions(await screen.findByLabelText('Plugin'), 'plugin-metrics');
    await userEvent.selectOptions(screen.getByLabelText('Credentials'), 'sec-push');
    await userEvent.selectOptions(await screen.findByLabelText(/Push endpoint URL/), 'sec-push');

    await userEvent.click(screen.getByRole('button', { name: 'Bind plugin' }));

    await vi.waitFor(() => {
      expect(apiMock.addApplicationBinding).toHaveBeenCalledWith('app-1', {
        pluginId: 'plugin-metrics',
        secretId: 'sec-push',
        extraCredentials: { push_url: 'sec-push' },
      });
    });
  });

  it('remove-binding flow confirms before calling the API', async () => {
    permState.perms.add('apps:read');
    permState.perms.add('apps:write');
    apiMock.applicationBindings.mockResolvedValue([BINDING_ROW]);
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(false);
    renderPage();

    expect(await screen.findByText('Syslog Relay')).toBeInTheDocument();
    const removeBtn = screen.getByRole('button', { name: 'Remove Syslog Relay' });

    // Cancelled confirm → no API call.
    await userEvent.click(removeBtn);
    expect(apiMock.removeApplicationBinding).not.toHaveBeenCalled();

    // Confirmed → the binding is removed.
    confirmSpy.mockReturnValue(true);
    await userEvent.click(removeBtn);
    await vi.waitFor(() => {
      expect(apiMock.removeApplicationBinding).toHaveBeenCalledWith('app-1', 'plugin-syslog');
    });
    confirmSpy.mockRestore();
  });

  it('does not fetch the secrets catalog without secrets:read', async () => {
    permState.perms.add('apps:read');
    permState.perms.add('apps:write');
    permState.perms.add('plugins:read');
    // Deliberately no secrets:read.
    apiMock.applicationBindings.mockResolvedValue([]);
    apiMock.plugins.mockResolvedValue([PLUGIN_METRICS]);
    renderPage();

    expect(await screen.findByText('No plugins bound to this application.')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Add binding' }));
    await screen.findByLabelText('Plugin');

    expect(apiMock.secrets).not.toHaveBeenCalled();
  });

  it('surfaces the API error text verbatim when binding fails', async () => {
    permState.perms.add('apps:read');
    permState.perms.add('apps:write');
    permState.perms.add('plugins:read');
    apiMock.applicationBindings.mockResolvedValue([]);
    apiMock.plugins.mockResolvedValue([PLUGIN_METRICS]);
    apiMock.addApplicationBinding.mockRejectedValue(
      new Error('Plugin is already bound to this application'),
    );
    renderPage();

    expect(await screen.findByText('No plugins bound to this application.')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Add binding' }));
    await userEvent.selectOptions(await screen.findByLabelText('Plugin'), 'plugin-metrics');
    await userEvent.click(screen.getByRole('button', { name: 'Bind plugin' }));

    expect(
      await screen.findByText('Plugin is already bound to this application'),
    ).toBeInTheDocument();
  });
});

// Task 5 (A): the Probe target block — what the health worker actually probes,
// folded the same way the worker folds it (ips[0] + ports[0] ?? exposedPorts[0]).
describe('ApplicationDetail probe target', () => {
  beforeEach(() => {
    apiMock.application.mockReset();
    apiMock.appLogs.mockReset();
    apiMock.appMetrics.mockReset();
    permState.perms.clear();
  });

  afterEach(() => cleanup());

  it('renders the resolved endpoint, state chip and the three lists', async () => {
    apiMock.application.mockResolvedValue({
      ...UNHEALTHY,
      ips: ['10.0.0.5'],
      ports: ['8081'],
      exposedPorts: ['443'],
      containerState: 'RUNNING',
    });
    renderPage();
    const section = await screen.findByTestId('app-target-section');
    expect(within(section).getByText('10.0.0.5:8081')).toBeInTheDocument();
    expect(within(section).getByText('RUNNING')).toBeInTheDocument();
    expect(within(section).getByText(/IPs:/)).toBeInTheDocument();
    expect(within(section).getByText(/published:/)).toBeInTheDocument();
    expect(within(section).getByText(/exposed:/)).toBeInTheDocument();
  });

  it('notes the EXPOSE fallback when nothing is published', async () => {
    apiMock.application.mockResolvedValue({
      ...UNHEALTHY,
      ips: ['10.0.0.5'],
      ports: [],
      exposedPorts: ['5432'],
      containerState: 'RUNNING',
    });
    renderPage();
    const section = await screen.findByTestId('app-target-section');
    expect(
      within(section).getByText('no host publishing — probing the container port'),
    ).toBeInTheDocument();
    expect(within(section).getByText('10.0.0.5:5432')).toBeInTheDocument();
  });

  it('renders the container state chip when stopped', async () => {
    apiMock.application.mockResolvedValue({ ...UNHEALTHY, containerState: 'STOPPED' });
    renderPage();
    const section = await screen.findByTestId('app-target-section');
    expect(within(section).getByText('STOPPED')).toBeInTheDocument();
  });

  it('hints when the app has no inventory match', async () => {
    apiMock.application.mockResolvedValue({
      ...UNHEALTHY,
      ips: [],
      ports: [],
      exposedPorts: [],
      containerState: null,
    });
    renderPage();
    const section = await screen.findByTestId('app-target-section');
    expect(within(section).getByText(/No inventory match/)).toBeInTheDocument();
  });
});