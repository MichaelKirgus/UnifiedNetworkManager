// @vitest-environment jsdom
/**
 * DeviceDetail network-diagnostics section tests (Task 4).
 *
 * The section renders bare — no Layout/Page mocks. `../api/client`'s run
 * helpers are vi.fn() mocks (the Groups.test.tsx convention); permissions
 * come from the real `can()` reading localStorage['unm:permissions']; the
 * Recent-runs <Link> needs a router, hence MemoryRouter + QueryClientProvider
 * (the section uses useMutation).
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    runProbe: vi.fn(),
    runCapture: vi.fn(),
    listDiagnosticRuns: vi.fn(),
    downloadDiagnosticArtifact: vi.fn(),
    // Kept only so the download test can assert the repo-file route is
    // NEVER used for capture artifacts (amendment R-T3).
    downloadRepoFile: vi.fn(),
  };
  return { ...actual, api: apiMock, ApiError: actual.ApiError };
});

import DeviceDiagnosticsSection from './DeviceDiagnosticsSection';
import { ApiError, api } from '../api/client';
import type {
  DiagnosticCaptureSummary,
  DiagnosticPingResult,
  DiagnosticRunSummary,
  PluginDiagnosticsDescriptor,
} from '../api/client';

const apiMock = api as unknown as {
  runProbe: ReturnType<typeof vi.fn>;
  runCapture: ReturnType<typeof vi.fn>;
  listDiagnosticRuns: ReturnType<typeof vi.fn>;
  downloadDiagnosticArtifact: ReturnType<typeof vi.fn>;
  downloadRepoFile: ReturnType<typeof vi.fn>;
};

const ALL_SIX: PluginDiagnosticsDescriptor['types'] = [
  'ping',
  'port-check',
  'traceroute',
  'dns-check',
  'route-lookup',
  'capture',
];

const PING_RESULT: DiagnosticPingResult = {
  reachable: true,
  avgMs: 12.3,
  jitterMs: 1.2,
  lossPercent: 0,
  sent: 4,
  received: 4,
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

/** The newest capture run as GET /diagnostics/runs returns it (newest
 *  first). The download path re-fetches the run to resolve the run id the
 *  artifact endpoint is scoped to (amendment R-T3). */
const CAPTURE_RUN: DiagnosticRunSummary = {
  id: 'run-9',
  deviceId: 'dev-1',
  deviceName: null,
  pluginId: 'plugin-1',
  testType: 'capture',
  status: 'ok',
  startedAt: '2026-12-12T13:00:00.000Z',
  finishedAt: '2026-12-12T13:00:05.000Z',
  durationMs: 5000,
  artifactAvailable: true,
};

beforeAll(() => {
  // jsdom lacks Blob-URL management; the artifact download only needs the
  // hooks to exist (same spirit as the ResizeObserver polyfill in
  // Groups.test.tsx). Which helper gets called is what the tests assert.
  URL.createObjectURL = vi.fn(() => 'blob:mock');
  URL.revokeObjectURL = vi.fn();
  // The programmatic <a>.click() of the blob download would trip jsdom's
  // "not implemented: navigation" error; user-event dispatches real events
  // (never .click()), so stubbing the inherited method only silences the
  // download anchor — the API-call assertions are the contract under test.
  vi.spyOn(HTMLElement.prototype, 'click').mockImplementation(() => {});
});

function setPermissions(perms: string[]) {
  localStorage.setItem('unm:permissions', JSON.stringify(perms));
}

function renderSection(
  props: { deviceId?: string; pluginId?: string; descriptor?: PluginDiagnosticsDescriptor | null } = {},
) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <MemoryRouter>
      <QueryClientProvider client={queryClient}>
        <DeviceDiagnosticsSection
          deviceId={props.deviceId ?? 'dev-1'}
          pluginId={props.pluginId ?? 'plugin-1'}
          descriptor={props.descriptor ?? null}
        />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

/** Option labels currently in the test-type picker. */
function pickerOptions(): string[] {
  return within(screen.getByLabelText('Test type'))
    .getAllByRole('option')
    .map((o) => o.textContent ?? '');
}

beforeEach(() => {
  localStorage.clear();
  setPermissions(['diagnostics:execute', 'diagnostics:capture']);
});

afterEach(() => {
  cleanup();
  localStorage.clear();
  vi.clearAllMocks();
});

describe('DeviceDiagnosticsSection', () => {
  it('1. renders null without diagnostics:execute', () => {
    setPermissions(['devices:read']);
    const { container } = renderSection();
    expect(container).toBeEmptyDOMElement();
    // Capture-only without execute still renders nothing.
    cleanup();
    setPermissions(['diagnostics:capture']);
    const second = renderSection();
    expect(second.container).toBeEmptyDOMElement();
  });

  it('2. offers exactly the descriptor types (no capture unless listed)', async () => {
    renderSection({ descriptor: { types: ['ping', 'port-check'] } });
    expect(pickerOptions()).toEqual(['Ping', 'Port check']);
  });

  it('3. hides the capture option without diagnostics:capture', () => {
    setPermissions(['diagnostics:execute']);
    renderSection({ descriptor: { types: ALL_SIX } });
    expect(pickerOptions()).toEqual(['Ping', 'Port check', 'Traceroute', 'DNS check', 'Route lookup']);
  });

  it('4. runs a probe with only the filled fields and renders the result', async () => {
    const user = userEvent.setup();
    apiMock.runProbe.mockResolvedValue(PING_RESULT);
    renderSection();
    await user.type(screen.getByLabelText('Host'), 'example.com');
    await user.click(screen.getByRole('button', { name: 'Run test' }));
    await waitFor(() =>
      expect(apiMock.runProbe).toHaveBeenCalledWith('dev-1', 'ping', { host: 'example.com' }, 'plugin-1'),
    );
    expect(screen.getByText('Reachable')).toBeInTheDocument();
    expect(screen.getByText('4/4')).toBeInTheDocument();
  });

  it('5. shows the API error text and re-enables the form', async () => {
    const user = userEvent.setup();
    apiMock.runProbe.mockRejectedValue(
      new ApiError('a diagnostics run is already in flight for this device', 409),
    );
    renderSection();
    await user.type(screen.getByLabelText('Host'), 'example.com');
    await user.click(screen.getByRole('button', { name: 'Run test' }));
    expect(
      await screen.findByText('a diagnostics run is already in flight for this device'),
    ).toBeInTheDocument();
    // No stuck spinner: the button is back to its idle label and enabled,
    // and the form fields are editable again.
    const button = screen.getByRole('button', { name: 'Run test' });
    expect(button).toBeEnabled();
    expect(screen.queryByText('Run in progress…')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Host')).toBeEnabled();
  });

  it('6. runs a capture and offers the artifact download when an artifact exists', async () => {
    const user = userEvent.setup();
    apiMock.runCapture.mockResolvedValue({ summary: CAPTURE_SUMMARY, artifactId: 'f-1' });
    // R-T3: the artifact download resolves via the run history — newest
    // capture run for this device, then its run-scoped artifact endpoint.
    apiMock.listDiagnosticRuns.mockResolvedValue({
      rows: [CAPTURE_RUN],
      total: 1,
      page: 1,
      pageSize: 1,
    });
    apiMock.downloadDiagnosticArtifact.mockResolvedValue(new Blob(['pcap-bytes']));
    renderSection();
    await user.selectOptions(screen.getByLabelText('Test type'), 'capture');
    await user.type(screen.getByLabelText('Filter (BPF)'), 'tcp port 80');
    await user.click(screen.getByRole('button', { name: 'Run test' }));
    await waitFor(() =>
      expect(apiMock.runCapture).toHaveBeenCalledWith('dev-1', { filter: 'tcp port 80' }, 'plugin-1'),
    );
    // Summary panel + download button.
    expect(await screen.findByText('Download pcap')).toBeInTheDocument();
    expect(screen.getByText('42')).toBeInTheDocument();
    // The download must resolve the run id via the run-history endpoint and
    // download THAT run's artifact (gated diagnostics:capture) — never the
    // files:read-gated repo-file route.
    await user.click(screen.getByRole('button', { name: 'Download pcap' }));
    await waitFor(() =>
      expect(apiMock.listDiagnosticRuns).toHaveBeenCalledWith({
        deviceId: 'dev-1',
        testType: 'capture',
        pageSize: 1,
      }),
    );
    await waitFor(() => expect(apiMock.downloadDiagnosticArtifact).toHaveBeenCalledWith('run-9'));
    expect(apiMock.downloadRepoFile).not.toHaveBeenCalled();
  });

  it('6c. surfaces an error when the run lookup finds no capture run', async () => {
    const user = userEvent.setup();
    apiMock.runCapture.mockResolvedValue({ summary: CAPTURE_SUMMARY, artifactId: 'f-1' });
    apiMock.listDiagnosticRuns.mockResolvedValue({ rows: [], total: 0, page: 1, pageSize: 1 });
    renderSection();
    await user.selectOptions(screen.getByLabelText('Test type'), 'capture');
    await user.type(screen.getByLabelText('Filter (BPF)'), 'tcp port 80');
    await user.click(screen.getByRole('button', { name: 'Run test' }));
    await user.click(await screen.findByRole('button', { name: 'Download pcap' }));
    expect(
      await screen.findByText(
        'No capture run found for this device — the artifact may no longer be available.',
      ),
    ).toBeInTheDocument();
    expect(apiMock.downloadDiagnosticArtifact).not.toHaveBeenCalled();
  });

  it('6b. omits the download button when the capture has no artifact', async () => {
    const user = userEvent.setup();
    apiMock.runCapture.mockResolvedValue({ summary: CAPTURE_SUMMARY, artifactId: null });
    renderSection();
    await user.selectOptions(screen.getByLabelText('Test type'), 'capture');
    await user.type(screen.getByLabelText('Filter (BPF)'), 'tcp port 80');
    await user.click(screen.getByRole('button', { name: 'Run test' }));
    expect(await screen.findByText('42')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Download pcap' })).not.toBeInTheDocument();
  });

  it('7. offers all six types when the plugin advertises no descriptor', () => {
    renderSection({ descriptor: null });
    expect(pickerOptions()).toEqual([
      'Ping',
      'Port check',
      'Traceroute',
      'DNS check',
      'Route lookup',
      'Capture',
    ]);
  });

  it('8. links to the run history for this device', () => {
    renderSection();
    const link = screen.getByRole('link', { name: 'Recent runs' });
    expect(link).toHaveAttribute('href', '/diagnostics?deviceId=dev-1');
  });

  it('9. disables the form and shows the busy label while a run is in flight', async () => {
    const user = userEvent.setup();
    let resolveProbe: (value: DiagnosticPingResult) => void = () => {};
    apiMock.runProbe.mockReturnValue(
      new Promise<DiagnosticPingResult>((resolve) => {
        resolveProbe = resolve;
      }),
    );
    renderSection();
    await user.type(screen.getByLabelText('Host'), 'example.com');
    await user.click(screen.getByRole('button', { name: 'Run test' }));
    expect(await screen.findByText('Run in progress…')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Run in progress…' })).toBeDisabled();
    expect(screen.getByLabelText('Host')).toBeDisabled();
    expect(screen.getByLabelText('Test type')).toBeDisabled();
    await act(async () => {
      resolveProbe(PING_RESULT);
    });
    expect(screen.getByText('Reachable')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Run test' })).toBeEnabled();
  });
});
