// @vitest-environment jsdom
// Diagnostics history page — the server-paginated audit trail over all runs.
// Page-test conventions follow Groups.test.tsx (Layout + api/client mocks,
// real can() via localStorage). Routing uses a real MemoryRouter: the page
// renders <Link> cells, and row-click navigation is asserted through probe
// routes rather than a mocked useNavigate (no repo test mocks react-router).
import { type ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import Diagnostics from './Diagnostics';
import type { DiagnosticRunSummary } from '../api/client';

const PERMISSIONS_KEY = 'unm:permissions';

vi.mock('../components/Layout', () => ({
  Layout: ({ children, actions }: { children: ReactNode; actions?: ReactNode }) => (
    <div>
      {actions}
      {children}
    </div>
  ),
}));

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    listDiagnosticRuns: vi.fn(),
    devices: vi.fn(),
    me: vi.fn(),
  };
  return { ...actual, api: apiMock, ApiError: actual.ApiError };
});

import { api } from '../api/client';

const apiMock = api as unknown as {
  listDiagnosticRuns: ReturnType<typeof vi.fn>;
  devices: ReturnType<typeof vi.fn>;
  me: ReturnType<typeof vi.fn>;
};

const DEV_A = { id: 'dev-1', name: 'router-a' };
const DEV_B = { id: 'dev-2', name: 'switch-b' };

function runRow(overrides: Partial<DiagnosticRunSummary> = {}): DiagnosticRunSummary {
  return {
    id: 'run-1',
    deviceId: 'dev-1',
    deviceName: 'router-a',
    pluginId: 'plugin-1',
    testType: 'ping',
    status: 'ok',
    startedAt: '2026-12-12T10:00:00.000Z',
    finishedAt: '2026-12-12T10:00:01.000Z',
    durationMs: 1000,
    executedBy: 'admin',
    ...overrides,
  };
}

function paged(rows: DiagnosticRunSummary[]) {
  return { rows, total: rows.length, page: 1, pageSize: 50 };
}

function renderPage(initialEntries: string[] = ['/diagnostics']) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={initialEntries}>
        <Routes>
          <Route path="/diagnostics" element={<Diagnostics />} />
          {/* Row-click probe: the run-detail page lives at this route; the
              device-link target stands in for /devices/:deviceId. */}
          <Route path="/diagnostics/runs/:runId" element={<div data-testid="run-detail" />} />
          <Route path="/devices/:deviceId" element={<div data-testid="device-detail" />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['diagnostics:execute']));
  // Pin the page size so fetch assertions are deterministic — without a
  // persisted preference the hook adopts tablePageSizeOptions[0] (25) once
  // /auth/me settles.
  localStorage.setItem('unm-server-table:diagnostics', JSON.stringify({ pageSize: 50 }));
  apiMock.devices.mockResolvedValue([DEV_A, DEV_B]);
  apiMock.me.mockResolvedValue({});
});

afterEach(() => {
  cleanup();
  localStorage.clear();
  vi.clearAllMocks();
});

describe('Diagnostics history page', () => {
  it('wires device, status and time-range filters into the list query', async () => {
    const user = userEvent.setup();
    apiMock.listDiagnosticRuns.mockResolvedValue(paged([runRow()]));
    renderPage();

    // The device options arrive async — wait for them before driving the select.
    await screen.findByRole('option', { name: 'router-a' });
    await user.selectOptions(screen.getByLabelText('Device'), 'dev-1');
    await user.selectOptions(screen.getByLabelText('Status'), 'error');
    await user.selectOptions(screen.getByLabelText('Time range'), '7d');

    // The last fetch carries every filter: the 7-day window is exact
    // (resolveTimeRange: to - from = 7 * DAY) and the empty testType is
    // omitted from the query params.
    await waitFor(() => {
      const calls = apiMock.listDiagnosticRuns.mock.calls;
      const last = calls[calls.length - 1]?.[0] as Record<string, unknown>;
      expect(last).toMatchObject({ deviceId: 'dev-1', status: 'error', page: 1, pageSize: 50 });
      expect(last.testType).toBeUndefined();
      expect(new Date(last.to as string).getTime() - new Date(last.from as string).getTime()).toBe(7 * 86_400_000);
    });
  });

  it('renders a deleted-device row with its raw id — no "undefined" anywhere', async () => {
    apiMock.listDiagnosticRuns.mockResolvedValue(paged([runRow({ deviceId: 'dev-gone', deviceName: null })]));
    renderPage();

    expect(await screen.findByText('dev-gone')).toBeInTheDocument();
    expect(screen.queryByText(/undefined/)).not.toBeInTheDocument();
    // No device page to link to once the device is gone.
    expect(screen.queryByRole('link', { name: 'dev-gone' })).not.toBeInTheDocument();
  });

  it('row click navigates to the run detail', async () => {
    const user = userEvent.setup();
    apiMock.listDiagnosticRuns.mockResolvedValue(paged([runRow({ id: 'run-42' })]));
    renderPage();

    // Click a neutral cell (the Type column) — the row handler owns navigation.
    await screen.findByRole('link', { name: 'router-a' }); // row rendered
    await user.click(within(screen.getByRole('table')).getByText('Ping'));
    expect(await screen.findByTestId('run-detail')).toBeInTheDocument();
  });

  it('the device cell link goes to the device page, not the run detail', async () => {
    const user = userEvent.setup();
    apiMock.listDiagnosticRuns.mockResolvedValue(paged([runRow()]));
    renderPage();

    await user.click(await screen.findByRole('link', { name: 'router-a' }));
    expect(await screen.findByTestId('device-detail')).toBeInTheDocument();
    expect(screen.queryByTestId('run-detail')).not.toBeInTheDocument();
  });

  it('pre-fills the device filter from the ?deviceId= search param', async () => {
    apiMock.listDiagnosticRuns.mockResolvedValue(paged([]));
    // The DeviceDetail "Recent runs" link lands here with ?deviceId=…
    renderPage(['/diagnostics?deviceId=dev-2']);

    await screen.findByRole('option', { name: 'switch-b' });
    expect((screen.getByLabelText('Device') as HTMLSelectElement).value).toBe('dev-2');
    // The first fetch already carries the pre-filled device.
    await waitFor(() => {
      expect(apiMock.listDiagnosticRuns).toHaveBeenCalledWith(expect.objectContaining({ deviceId: 'dev-2' }));
    });
  });

  it('renders STATUS_LABELS text in the status column', async () => {
    const statuses = ['ok', 'error', 'timeout', 'rejected'] as const;
    apiMock.listDiagnosticRuns.mockResolvedValue(
      paged(statuses.map((status, i) => runRow({ id: `run-${i}`, status }))),
    );
    renderPage();

    const table = await screen.findByRole('table');
    await waitFor(() => {
      for (const label of ['OK', 'Error', 'Timeout', 'Rejected']) {
        expect(within(table).getByText(label)).toBeInTheDocument();
      }
    });
  });
});