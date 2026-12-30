// @vitest-environment jsdom
/**
 * Certificates page — Details column tests:
 * - `certDetailsLines` / `certDetailsExport` pure helpers (NPM fixture with
 *   provider/nice_name meta, SSH fixture without, empty row).
 * - Component render: the 'Details' column is hidden by default (DataTable
 *   `hiddenByDefault` + untouched column prefs) while the rest of the table
 *   renders normally.
 *
 * Harness mirrors Devices.test.tsx: Layout + api/client mocked, real
 * react-query + testing-library render.
 */
import { type ReactNode } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import Certificates, { certDetailsLines, certDetailsExport } from './Certificates';
import type { CertificateRow } from '../api/client';

const PERMISSIONS_KEY = 'unm:permissions';

vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const fn = () => vi.fn();
  const apiMock: Record<string, ReturnType<typeof vi.fn>> = {
    certificates: fn(),
  };
  return {
    ...actual,
    api: apiMock,
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';
const apiMock = api as unknown as { certificates: ReturnType<typeof vi.fn> };

// --- Test data -------------------------------------------------------------

/** NPM-style row: serial, 4 SANs, provider/nice_name meta. */
const npmRow: CertificateRow = {
  deviceId: 'dev-1',
  pluginId: 'npm-1',
  deviceName: 'proxy-01',
  managementAddress: '10.0.0.5',
  name: 'https:443',
  type: 'https',
  serialNumber: 'AB:CD',
  sanNames: ['a.example.com', 'b.example.com', 'c.example.com', 'd.example.com'],
  subject: 'CN=a.example.com',
  notBefore: '2026-01-01T00:00:00Z',
  notAfter: '2027-01-01T00:00:00Z',
  signatureAlgorithm: 'sha256WithRSAEncryption',
  meta: { provider: 'letsencrypt', nice_name: 'app' },
  collectedAt: '2026-12-27T00:00:00Z',
};

/** SSH host-key row: no meta, no serial — Provider/Serial must not appear. */
const sshRow: CertificateRow = {
  deviceId: 'dev-2',
  pluginId: 'opn-1',
  name: 'ssh:22',
  type: 'ssh',
  subject: 'CN=router.example.com',
  notBefore: '2025-01-01T00:00:00Z',
  signatureAlgorithm: 'ssh-ed25519',
  collectedAt: '2026-12-27T00:00:00Z',
};

/** Bare row: nothing to report. */
const emptyRow: CertificateRow = {
  deviceId: 'dev-3',
  pluginId: 'p-3',
  name: 'https:8443',
  type: 'https',
  collectedAt: '2026-12-27T00:00:00Z',
};

function renderPage() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  return render(
    <MemoryRouter>
      <QueryClientProvider client={queryClient}>
        <Certificates />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

// --- Pure helpers ----------------------------------------------------------

describe('certDetailsLines', () => {
  it('NPM row → Serial, SANs truncated with "+N more", Provider, Nice name, Subject/Not before/Signature', () => {
    const lines = certDetailsLines(npmRow);
    expect(lines).toContainEqual(['Serial', 'AB:CD']);
    expect(lines).toContainEqual(['SANs', 'a.example.com, b.example.com, c.example.com +1 more']);
    expect(lines).toContainEqual(['Provider', 'letsencrypt']);
    expect(lines).toContainEqual(['Nice name', 'app']);
    expect(lines).toContainEqual(['Subject', 'CN=a.example.com']);
    expect(lines).toContainEqual(['Not before', '2026-01-01T00:00:00Z']);
    expect(lines).toContainEqual(['Signature', 'sha256WithRSAEncryption']);
  });

  it('SANs with ≤3 entries render verbatim without a "+N more" suffix', () => {
    const row: CertificateRow = { ...emptyRow, sanNames: ['a.example.com', 'b.example.com'] };
    expect(certDetailsLines(row)).toContainEqual(['SANs', 'a.example.com, b.example.com']);
  });

  it('SSH row (no meta, no serial) → no Provider/Serial lines', () => {
    const lines = certDetailsLines(sshRow);
    const keys = lines.map(([k]) => k);
    expect(keys).not.toContain('Provider');
    expect(keys).not.toContain('Serial');
    // The rest of the row still reports.
    expect(lines).toContainEqual(['Subject', 'CN=router.example.com']);
  });

  it('malformed meta (null / array) is treated as absent, not crashed on', () => {
    expect(certDetailsLines({ ...emptyRow, meta: null })).toEqual([]);
    // Arrays are rejected by the CertificateRow type but the helper must
    // still guard against them at runtime (vendor JSON can be anything).
    expect(certDetailsLines({ ...emptyRow, meta: ['provider'] as unknown as Record<string, unknown> })).toEqual([]);
  });

  it('empty row → []', () => {
    expect(certDetailsLines(emptyRow)).toEqual([]);
  });
});

describe('certDetailsExport', () => {
  it('joins the detail lines as "; "-separated k=v pairs', () => {
    const row: CertificateRow = { ...emptyRow, serialNumber: 'AB:CD', meta: { provider: 'letsencrypt' } };
    expect(certDetailsExport(row)).toBe('Serial=AB:CD; Provider=letsencrypt');
  });

  it('empty row exports as an empty string', () => {
    expect(certDetailsExport(emptyRow)).toBe('');
  });
});

// --- Component render ------------------------------------------------------

describe('Certificates page — Details column', () => {
  beforeAll(() => {
    if (!('ResizeObserver' in window)) {
      (window as any).ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
    }
  });

  beforeEach(() => {
    localStorage.clear();
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['certificates:read']));
    apiMock.certificates.mockResolvedValue([npmRow]);
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
    vi.clearAllMocks();
  });

  it('renders the table but keeps the Details column hidden by default', async () => {
    renderPage();

    // Row rendered (endpoint name from the fixture).
    await screen.findByText('https:443');
    // Table rendered — a neighbouring visible column is present.
    expect(screen.getByRole('columnheader', { name: /Fingerprint/ })).toBeInTheDocument();

    // 'Details' is absent: no column header, and the string appears nowhere
    // (the column picker menu is closed by default).
    expect(screen.queryByRole('columnheader', { name: /Details/ })).not.toBeInTheDocument();
    expect(screen.queryByText('Details')).not.toBeInTheDocument();
  });

  it('intro text mentions observe-mode ingestion of application-managed certificates', async () => {
    renderPage();
    const intro = await screen.findByText(/collected per inventory poll/);
    expect(intro.textContent).toContain(
      'Application-managed certificates (e.g. Nginx Proxy Manager) ingest in observe mode'
    );
  });
});