// @vitest-environment jsdom
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { WifiCertsPanel } from './Radius';
import type { WifiClientCert } from '../api/client';

// WifiCertsPanel = the Radius page's EAP-TLS client-cert table (enroll form +
// enrolled-certs DataTable). Exported for this test only — same pattern as
// CaSection / RadiusNasClientDialog.

// Partial api mock: only the functions the panel's queries/actions hit are
// stubbed; everything else in the module stays real.
const apiMock = vi.hoisted(() => ({
  caStatus: vi.fn(),
  caWifiCerts: vi.fn(),
  caClientCertTemplates: vi.fn(),
  devices: vi.fn(),
  documentedHosts: vi.fn(),
}));

vi.mock('../api/client', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../api/client')>();
  return { ...orig, api: { ...orig.api, ...apiMock } };
});

// Controllable permission set — the delete button is gated by ca:certs:delete
// (and the rest of the Actions column by ca:manage), so tests flip membership.
const permState = vi.hoisted(() => ({ perms: new Set<string>() }));
vi.mock('../auth/permissions', () => ({ can: (p: string) => permState.perms.has(p) }));

const execMock = vi.hoisted(() => ({
  createAndExecuteSystemPlan: vi.fn(),
  waitForPlan: vi.fn(),
}));
vi.mock('../executionMode', () => ({
  createAndExecuteSystemPlan: execMock.createAndExecuteSystemPlan,
  waitForPlan: execMock.waitForPlan,
  stepResultOf: vi.fn(() => ({})),
  useExecutionMode: () => ({ mode: 'execute' }),
}));

vi.mock('../utils/time', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../utils/time')>();
  return { ...orig, useTimeFormat: () => ({ formatDateTime: (v: unknown) => String(v ?? '') }) };
});

// DialogShell/DataTable measurement stubs — jsdom has neither observer.
beforeAll(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('MutationObserver', class { observe() {} unobserve() {} disconnect() {} });
});

const ISSUED_ROW: WifiClientCert = {
  name: 'bob-laptop', cn: 'bob', organization: '', organizationalUnit: '', sans: [],
  keyType: 'ec-p256', serial: 'CD34', issuer: 'UNM',
  notBefore: '2026-01-01T00:00:00Z', notAfter: '2029-01-01T00:00:00Z',
  status: 'issued', createdAt: '2026-01-01T00:00:00Z',
};
const REVOKED_ROW: WifiClientCert = {
  ...ISSUED_ROW, name: 'alice-phone', serial: 'AB12',
  status: 'revoked', revokedAt: '2026-12-01T00:00:00Z',
};

function renderPanel() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <WifiCertsPanel radiusLoaded onHide={() => {}} />
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  permState.perms.clear();
  permState.perms.add('ca:manage');
  permState.perms.add('ca:certs:delete');
  apiMock.caStatus.mockResolvedValue({ status: undefined });
  apiMock.caWifiCerts.mockResolvedValue({ certificates: [ISSUED_ROW, REVOKED_ROW] });
  apiMock.caClientCertTemplates.mockResolvedValue({ templates: [] });
  apiMock.devices.mockResolvedValue([]);
  apiMock.documentedHosts.mockResolvedValue([]);
  execMock.createAndExecuteSystemPlan.mockResolvedValue('plan-1');
  execMock.waitForPlan.mockResolvedValue(undefined);
});

afterEach(cleanup);

describe('WifiCertsPanel — delete action for revoked certificates', () => {
  it('shows Delete only on revoked rows', async () => {
    renderPanel();
    await waitFor(() => expect(screen.getByText('alice-phone')).toBeTruthy());
    // The revoked row gets a Delete button …
    expect(screen.getByLabelText(/delete certificate alice-phone/i)).toBeTruthy();
    // … the issued row does NOT (it keeps download + revoke instead).
    expect(screen.queryByLabelText(/delete certificate bob-laptop/i)).toBeNull();
    expect(screen.getByLabelText(/revoke certificate bob-laptop/i)).toBeTruthy();
    expect(document.querySelectorAll('[aria-label^="Delete certificate"]').length).toBe(1);
  });

  it('hides Delete when ca:certs:delete is not granted (even on revoked rows)', async () => {
    permState.perms.delete('ca:certs:delete');
    renderPanel();
    await waitFor(() => expect(screen.getByText('alice-phone')).toBeTruthy());
    expect(screen.queryByLabelText(/delete certificate alice-phone/i)).toBeNull();
    // The rest of the table is unaffected.
    expect(screen.getByLabelText(/revoke certificate bob-laptop/i)).toBeTruthy();
  });

  it('confirm → runs the ca.client-cert.delete plan with the row serial', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    const user = userEvent.setup();
    renderPanel();
    await waitFor(() => expect(screen.getByText('alice-phone')).toBeTruthy());

    await user.click(screen.getByLabelText(/delete certificate alice-phone/i));

    await waitFor(() =>
      expect(execMock.createAndExecuteSystemPlan).toHaveBeenCalledWith(
        'ca.client-cert.delete',
        { serial: 'AB12' },
        'execute',
      ),
    );
    confirmSpy.mockRestore();
  });

  it('cancelling the confirm does not create a plan', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const user = userEvent.setup();
    renderPanel();
    await waitFor(() => expect(screen.getByText('alice-phone')).toBeTruthy());

    await user.click(screen.getByLabelText(/delete certificate alice-phone/i));
    // Let any stray microtasks flush before asserting nothing happened.
    await new Promise((r) => setTimeout(r, 20));
    expect(execMock.createAndExecuteSystemPlan).not.toHaveBeenCalled();
    confirmSpy.mockRestore();
  });
});