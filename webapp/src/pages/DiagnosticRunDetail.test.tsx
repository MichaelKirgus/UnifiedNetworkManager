// @vitest-environment jsdom
// Run-detail page — the audit view of one run: header + params block + the
// shared DiagnosticResult panel (with the capture pcap download). Conventions
// follow DeviceDiagnosticsSection.test.tsx (api/client mock, URL stubs, real
// can() via localStorage) with a real MemoryRouter for useParams/Link.
import { type ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import DiagnosticRunDetail from './DiagnosticRunDetail';
import { api, ApiError } from '../api/client';
import type { DiagnosticCaptureSummary, DiagnosticRunDetail as RunDetail } from '../api/client';
import { formatByteCount } from '../components/diagnostics/format';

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
    getDiagnosticRun: vi.fn(),
    downloadDiagnosticArtifact: vi.fn(),
  };
  return { ...actual, api: apiMock, ApiError: actual.ApiError };
});

const apiMock = api as unknown as {
  getDiagnosticRun: ReturnType<typeof vi.fn>;
  downloadDiagnosticArtifact: ReturnType<typeof vi.fn>;
};

const CAPTURE_SUMMARY: DiagnosticCaptureSummary = {
  packetCount: 42,
  byteCount: 3456,
  durationMs: 5000,
  filter: 'tcp port 80',
  truncated: false,
  topTalkers: [],
  protocols: [],
};

const CAPTURE_DETAIL: RunDetail = {
  id: 'run-1',
  deviceId: 'dev-1',
  deviceName: 'router-a',
  pluginId: 'plugin-1',
  testType: 'capture',
  status: 'ok',
  startedAt: '2026-12-12T10:00:00.000Z',
  finishedAt: '2026-12-12T10:00:05.000Z',
  durationMs: 5000,
  executedBy: 'admin',
  artifactAvailable: true,
  params: { filter: 'tcp port 80' },
  result: CAPTURE_SUMMARY,
};

// Captured saveBlob filename — recorded by the stubbed anchor click below.
let downloadedName: string | undefined;

beforeAll(() => {
  // jsdom lacks Blob-URL management; the artifact download only needs the
  // hooks to exist (same spirit as the section test in Task 4).
  URL.createObjectURL = vi.fn(() => 'blob:mock');
  URL.revokeObjectURL = vi.fn();
  // The programmatic <a>.click() of the blob download would trip jsdom's
  // "not implemented: navigation" error — stub it and record the filename
  // instead (user-event dispatches real events, never .click()).
  vi.spyOn(HTMLElement.prototype, 'click').mockImplementation(function (this: HTMLElement) {
    downloadedName = (this as HTMLAnchorElement).download;
  });
});

function setPermissions(perms: string[]) {
  localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(perms));
}

function renderDetail(runId = 'run-1') {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[`/diagnostics/runs/${runId}`]}>
        <Routes>
          <Route path="/diagnostics/runs/:runId" element={<DiagnosticRunDetail />} />
          {/* The back link's target — proves the href resolves. */}
          <Route path="/diagnostics" element={<div data-testid="back-to-list" />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  downloadedName = undefined;
  apiMock.getDiagnosticRun.mockReset();
  apiMock.downloadDiagnosticArtifact.mockReset();
});

afterEach(() => {
  cleanup();
  localStorage.clear();
  vi.clearAllMocks();
});

describe('DiagnosticRunDetail', () => {
  it('renders a capture run with summary counts, params and a working download', async () => {
    const user = userEvent.setup();
    setPermissions(['diagnostics:execute', 'diagnostics:capture']);
    apiMock.getDiagnosticRun.mockResolvedValue(CAPTURE_DETAIL);
    apiMock.downloadDiagnosticArtifact.mockResolvedValue(new Blob(['pcap-bytes']));
    renderDetail();

    // Header: device link, status badge, executor.
    expect(await screen.findByRole('link', { name: 'router-a' })).toHaveAttribute('href', '/devices/dev-1');
    expect(screen.getByText('OK')).toBeInTheDocument();
    expect(screen.getByText('admin')).toBeInTheDocument();

    // Capture summary counts via the shared DiagnosticResult panel.
    expect(screen.getByText('42')).toBeInTheDocument();
    expect(screen.getByText(formatByteCount(3456))).toBeInTheDocument(); // '3.4 KB'

    // Persisted params rendered verbatim — this is the audit view.
    const paramsBlock = screen.getByText(/"filter"/);
    expect(paramsBlock.textContent).toContain('tcp port 80');

    // Download → artifact endpoint + saveBlob under the house filename pattern.
    await user.click(screen.getByRole('button', { name: 'Download pcap' }));
    await waitFor(() => expect(downloadedName).toBe('diagnostic-run-1.pcap'));
    expect(apiMock.downloadDiagnosticArtifact).toHaveBeenCalledWith('run-1');
  });

  it('hides the download button without diagnostics:capture', async () => {
    setPermissions(['diagnostics:execute']);
    apiMock.getDiagnosticRun.mockResolvedValue(CAPTURE_DETAIL);
    renderDetail();

    expect(await screen.findByText('42')).toBeInTheDocument(); // summary still renders
    expect(screen.queryByRole('button', { name: 'Download pcap' })).not.toBeInTheDocument();
  });

  it('hides the download button when the run has no artifact', async () => {
    setPermissions(['diagnostics:execute', 'diagnostics:capture']);
    apiMock.getDiagnosticRun.mockResolvedValue({ ...CAPTURE_DETAIL, artifactAvailable: false });
    renderDetail();

    expect(await screen.findByText('42')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Download pcap' })).not.toBeInTheDocument();
  });

  it('surfaces a 404 as error text with a way back to the list', async () => {
    setPermissions(['diagnostics:execute']);
    apiMock.getDiagnosticRun.mockRejectedValue(new ApiError('Run not found', 404));
    renderDetail('missing-run');

    expect(await screen.findByText(/Run not found/)).toBeInTheDocument();
    const back = screen.getByRole('link', { name: /back to diagnostics/i });
    expect(back).toHaveAttribute('href', '/diagnostics');
  });
});