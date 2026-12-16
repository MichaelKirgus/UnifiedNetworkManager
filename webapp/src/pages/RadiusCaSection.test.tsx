// @vitest-environment jsdom
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { CaSection } from './Radius';

// CaSection = the Radius page's CA tab (name + subject-DN inputs,
// re-bootstrap, chain import). Exported for this test only — same pattern as
// RadiusNasClientDialog / RadiusUserProfileDialog.

// The api object is mocked partially: the six functions CaSection's queries
// and actions hit get stubs; everything else in the module (types, ApiError,
// the remaining endpoints) stays real.
const apiMock = vi.hoisted(() => ({
  caIdentity: vi.fn(),
  caRebootstrap: vi.fn(),
  caImportStatus: vi.fn(),
  caImport: vi.fn(),
  caImportRemove: vi.fn(),
  secrets: vi.fn(),
}));

vi.mock('../api/client', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../api/client')>();
  return { ...orig, api: { ...orig.api, ...apiMock } };
});

vi.mock('../auth/permissions', () => ({ can: () => true }));

vi.mock('../executionMode', () => ({
  createAndExecuteSystemPlan: vi.fn(),
  waitForPlan: vi.fn(),
  stepResultOf: vi.fn(() => ({})),
  useExecutionMode: () => ({ mode: 'execute' }),
}));

vi.mock('../utils/time', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../utils/time')>();
  return { ...orig, useTimeFormat: () => ({ formatDateTime: (v: unknown) => String(v ?? '') }) };
});

// DialogShell measures its body with ResizeObserver/MutationObserver — jsdom
// does neither; stub them so the confirm dialog mounts (same as
// RadiusDialogs.test).
beforeAll(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('MutationObserver', class { observe() {} unobserve() {} disconnect() {} });
});

const CONFIGURED = {
  caName: 'Old Name CA',
  caOrganization: 'Kirgus Bande',
  caOrganizationalUnit: 'IT',
  caCountry: 'DE',
  caProvince: 'Bayern',
  caLocality: 'Kaiserslautern',
};

beforeEach(() => {
  vi.clearAllMocks();
  apiMock.caIdentity.mockResolvedValue({
    identity: { root: null, intermediate: null },
    configured: CONFIGURED,
    source: 'generated',
    importedAt: null,
    rootFingerprint: null,
    rootNotAfter: null,
    hasRootKey: true,
  });
  apiMock.caRebootstrap.mockResolvedValue({
    ok: true,
    identity: { root: { fingerprint256: 'NEW:FP' }, intermediate: null },
    reissue: null,
    restartRequested: true,
  });
  apiMock.caImportStatus.mockResolvedValue({ status: { state: 'idle', detail: '' }, marker: null });
  apiMock.secrets.mockResolvedValue([]);
  apiMock.caImport.mockResolvedValue({ ok: true });
  apiMock.caImportRemove.mockResolvedValue({ ok: true });
});

afterEach(cleanup);

function renderSection() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <CaSection />
    </QueryClientProvider>,
  );
}

describe('CaSection — subject-DN inputs + re-bootstrap payload', () => {
  it('seeds the five DN inputs and the name from GET /ca/identity configured', async () => {
    renderSection();
    // Wait for the identity query to land, then the seeded values appear.
    await waitFor(() =>
      expect((screen.getByLabelText(/organization \(O\)/i) as HTMLInputElement).value).toBe('Kirgus Bande'),
    );
    expect((screen.getByLabelText(/organizational unit \(OU\)/i) as HTMLInputElement).value).toBe('IT');
    expect((screen.getByLabelText(/country \(C\)/i) as HTMLInputElement).value).toBe('DE');
    expect((screen.getByLabelText(/state \/ province \(ST\)/i) as HTMLInputElement).value).toBe('Bayern');
    expect((screen.getByLabelText(/locality \(L\)/i) as HTMLInputElement).value).toBe('Kaiserslautern');
    expect((screen.getByLabelText(/^name$/i) as HTMLInputElement).value).toBe('Old Name CA');
  }, 15000);

  it('confirm → "Re-bootstrap now" sends name + all five fields (emptied = explicit clear)', async () => {
    const user = userEvent.setup();
    renderSection();
    await waitFor(() =>
      expect((screen.getByLabelText(/organization \(O\)/i) as HTMLInputElement).value).toBe('Kirgus Bande'),
    );

    await user.clear(screen.getByLabelText(/^name$/i));
    await user.type(screen.getByLabelText(/^name$/i), 'New Name CA');
    await user.clear(screen.getByLabelText(/organization \(O\)/i));
    await user.type(screen.getByLabelText(/organization \(O\)/i), 'New Org');
    // Emptying Country must send country: '' (explicit clear), not inherit.
    await user.clear(screen.getByLabelText(/country \(C\)/i));

    await user.click(screen.getByRole('button', { name: /re-bootstrap ca…/i }));
    // The confirm dialog summarises only the NON-empty attributes.
    await waitFor(() =>
      expect(screen.getByText(/subject attributes:/i).textContent).toContain(
        'O=New Org, OU=IT, ST=Bayern, L=Kaiserslautern',
      ),
    );
    expect(screen.getByText(/subject attributes:/i).textContent).not.toContain('C=');

    await user.click(screen.getByRole('button', { name: /re-bootstrap now/i }));
    await waitFor(() =>
      expect(apiMock.caRebootstrap).toHaveBeenCalledWith('New Name CA', {
        organization: 'New Org',
        organizationalUnit: 'IT',
        country: '',
        province: 'Bayern',
        locality: 'Kaiserslautern',
      }),
    );
    // The result card renders after success (fingerprint from the response).
    await waitFor(() => expect(screen.getByText('NEW:FP')).toBeTruthy());
  }, 15000);

  it('Cancel in the confirm dialog does not call the API', async () => {
    const user = userEvent.setup();
    renderSection();
    await waitFor(() =>
      expect((screen.getByLabelText(/organization \(O\)/i) as HTMLInputElement).value).toBe('Kirgus Bande'),
    );
    await user.click(screen.getByRole('button', { name: /re-bootstrap ca…/i }));
    await user.click(await screen.findByRole('button', { name: /^cancel$/i }));
    expect(apiMock.caRebootstrap).not.toHaveBeenCalled();
  }, 15000);
});