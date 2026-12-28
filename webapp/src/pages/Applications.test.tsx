// @vitest-environment jsdom
/**
 * Page-level test for the Applications page (Plan 1 Task 6): a list-only view
 * over the durable app identities from GET /applications. Layout is mocked to a
 * bare div (the app chrome needs router/auth context a page test doesn't), and
 * the api client is mocked the way Groups.test.tsx does — importActual spread so
 * the page's type-only imports keep resolving.
 */
import { type ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import Applications from './Applications';
import type { SerializedApplication } from '../api/client';

vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return {
    ...actual,
    api: {
      applications: vi.fn(),
      // DataTable reads the global page-size options via useQuery(['me']).
      me: vi.fn().mockResolvedValue({}),
    },
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';

const applicationsMock = api.applications as unknown as ReturnType<typeof vi.fn>;

const nextcloud: SerializedApplication = {
  id: 'app-1',
  name: 'nextcloud-main',
  profileId: 'nextcloud',
  profileName: 'Nextcloud',
  deviceName: 'KIRGUSBANDE',
  sourceKind: 'container',
  status: 'UNKNOWN',
  healthReasons: [],
  image: 'nextcloud:28',
  lastSeenAt: '2026-12-21T00:00:00.000Z',
  staleSince: null,
  ips: ['10.0.0.5'],
  ports: ['8081'],
  exposedPorts: [],
  containerState: 'RUNNING',
};

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      {/* The name cell links to the detail view (Plan 2 Task 9) — Link needs
          router context. */}
      <MemoryRouter>
        <Applications />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => cleanup());

describe('Applications page', () => {
  it('lists applications with profile, device and status from GET /applications', async () => {
    applicationsMock.mockResolvedValue([nextcloud]);
    renderPage();
    expect(await screen.findByText('nextcloud-main')).toBeInTheDocument();
    expect(screen.getByText('Nextcloud')).toBeInTheDocument();
    expect(screen.getByText('KIRGUSBANDE')).toBeInTheDocument();
    expect(screen.getByText('UNKNOWN')).toBeInTheDocument();
  });

  // Plan 2 Task 9: the name cell links to the detail view.
  it('links each application name to its detail view', async () => {
    applicationsMock.mockResolvedValue([nextcloud]);
    renderPage();
    const name = await screen.findByText('nextcloud-main');
    const link = name.closest('a');
    expect(link).not.toBeNull();
    expect(link).toHaveAttribute('href', '/applications/app-1');
  });

  // Task 5 (A): Endpoint column + reason tooltip on the Status cell.
  it('renders the endpoint from ips + the EXPOSE fallback port', async () => {
    applicationsMock.mockResolvedValue([
      { ...nextcloud, ips: ['10.0.0.5'], ports: [], exposedPorts: ['8080'] },
    ]);
    renderPage();
    expect(await screen.findByText('nextcloud-main')).toBeInTheDocument();
    expect(screen.getByText('10.0.0.5:8080')).toBeInTheDocument();
  });

  it('renders an em dash when the app has no inventory match', async () => {
    applicationsMock.mockResolvedValue([
      { ...nextcloud, ips: [], ports: [], exposedPorts: [] },
    ]);
    renderPage();
    expect(await screen.findByText('nextcloud-main')).toBeInTheDocument();
    expect(screen.getByText('—')).toBeInTheDocument();
  });

  it('carries the health-reason messages as the Status cell tooltip', async () => {
    applicationsMock.mockResolvedValue([
      { ...nextcloud, healthReasons: [{ severity: 'critical', message: 'tcp check failed: refused' }] },
    ]);
    renderPage();
    const status = await screen.findByText('UNKNOWN');
    expect(status).toHaveAttribute('title', 'tcp check failed: refused');
  });
});