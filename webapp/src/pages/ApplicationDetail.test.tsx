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
import type { SerializedApplication } from '../api/client';

vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return { ...actual, api: { application: vi.fn() }, ApiError: actual.ApiError };
});

const apiMock = api as unknown as { application: ReturnType<typeof vi.fn> };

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