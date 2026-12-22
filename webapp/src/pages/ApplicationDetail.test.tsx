// @vitest-environment jsdom
/**
 * Detail-page test (Plan 2 Task 9): header + status badge + health-reasons
 * list + back link + error state. Conventions follow DiagnosticRunDetail.test.tsx
 * (Layout + api/client mocks, real MemoryRouter for useParams/Link).
 */
import { type ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ApplicationDetail from './ApplicationDetail';
import { api } from '../api/client';
import type { SerializedApplication, AppLogRow, AppMetricRow } from '../api/client';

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
  return { ...actual, api: { application: vi.fn(), appLogs: vi.fn(), appMetrics: vi.fn() }, ApiError: actual.ApiError };
});

const apiMock = api as unknown as {
  application: ReturnType<typeof vi.fn>;
  appLogs: ReturnType<typeof vi.fn>;
  appMetrics: ReturnType<typeof vi.fn>;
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