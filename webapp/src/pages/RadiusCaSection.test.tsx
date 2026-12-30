// @vitest-environment jsdom
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { CaSection } from './Radius';

// CaSection = the Radius page's CA tab (name + subject-DN inputs,
// re-bootstrap, chain import, RADIUS server TLS identity). Exported for this
// test only — same pattern as RadiusNasClientDialog / RadiusUserProfileDialog.

// The api object is mocked partially: the eight functions CaSection's queries
// and actions hit get stubs; everything else in the module (types, ApiError,
// the remaining endpoints) stays real.
const apiMock = vi.hoisted(() => ({
  caIdentity: vi.fn(),
  caRebootstrap: vi.fn(),
  caImportStatus: vi.fn(),
  caImport: vi.fn(),
  caImportRemove: vi.fn(),
  caRadiusServerCertStatus: vi.fn(),
  caRadiusServerCertIssue: vi.fn(),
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
  // Default: the container is on its self-signed fallback (subject === issuer).
  apiMock.caRadiusServerCertStatus.mockResolvedValue({
    present: true,
    certPath: '/data/radius/server.crt',
    keyPath: '/data/radius/server.key',
    serial: 'SELF123',
    subject: 'CN=unm-radius,O=UnifiedNetworkManager',
    issuer: 'CN=unm-radius,O=UnifiedNetworkManager',
    notBefore: '2026-12-16T16:00:00.000Z',
    notAfter: '2027-12-16T16:00:00.000Z',
    sanDns: ['unm-radius', 'localhost'],
    selfSigned: true,
  });
  apiMock.caRadiusServerCertIssue.mockResolvedValue({
    ok: true,
    serial: 'NEW456',
    subject: 'CN=unm-radius,O=UnifiedNetworkManager',
    notBefore: '2026-12-16T19:00:00.000Z',
    notAfter: '2029-12-15T19:00:00.000Z',
    issuer: 'O=Kirgus IT, CN=Kirgus IT Intermediate CA',
    certPath: '/data/radius/server.crt',
    keyPath: '/data/radius/server.key',
  });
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

describe('CaSection — RADIUS server TLS identity card', () => {
  it('flags the self-signed fallback that clients will not trust', async () => {
    renderSection();
    await waitFor(() => expect(screen.getByText(/will not trust/i)).toBeTruthy());
  }, 15000);

  it('shows the CA-issued identity (issuer + serial) when the rendered cert chains', async () => {
    apiMock.caRadiusServerCertStatus.mockResolvedValue({
      present: true,
      certPath: '/data/radius/server.crt',
      keyPath: '/data/radius/server.key',
      serial: 'CA789',
      subject: 'CN=unm-radius,O=UnifiedNetworkManager',
      issuer: 'O=Kirgus IT, CN=Kirgus IT Intermediate CA',
      notBefore: '2026-12-16T18:00:00.000Z',
      notAfter: '2029-12-15T18:00:00.000Z',
      sanDns: ['unm-radius', 'localhost'],
      selfSigned: false,
    });
    renderSection();
    await waitFor(() => expect(screen.getByText(/CA-issued/i)).toBeTruthy());
    expect(screen.getByText(/CA789/)).toBeTruthy();
    expect(screen.getByText(/Kirgus IT Intermediate CA/)).toBeTruthy();
  }, 15000);

  it('issues from the UNM CA on click, shows the new serial, and refetches status', async () => {
    const user = userEvent.setup();
    renderSection();
    await user.click(await screen.findByRole('button', { name: /issue from unm ca/i }));
    await waitFor(() => expect(apiMock.caRadiusServerCertIssue).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getByText(/NEW456/)).toBeTruthy());
    // The status query refetches so the card flips to the CA-issued state.
    await waitFor(() =>
      expect(apiMock.caRadiusServerCertStatus.mock.calls.length).toBeGreaterThanOrEqual(2),
    );
  }, 15000);

  it('surfaces the API error when issuance fails', async () => {
    apiMock.caRadiusServerCertIssue.mockRejectedValue(new Error('CA unreachable'));
    const user = userEvent.setup();
    renderSection();
    await user.click(await screen.findByRole('button', { name: /issue from unm ca/i }));
    await waitFor(() => expect(screen.getByText(/CA unreachable/)).toBeTruthy());
  }, 15000);
});

describe('CaSection — server identity customization (CN + extra SANs)', () => {
  it('prefills the identity fields from the rendered cert (CN + extra SANs beyond CN/localhost)', async () => {
    apiMock.caRadiusServerCertStatus.mockResolvedValue({
      present: true,
      certPath: '/data/radius/server.crt',
      keyPath: '/data/radius/server.key',
      serial: 'CUST1',
      subject: 'CN=radius-01,O=UnifiedNetworkManager',
      issuer: 'O=Kirgus IT, CN=Kirgus IT Intermediate CA',
      notBefore: '2026-12-16T18:00:00.000Z',
      notAfter: '2029-12-15T18:00:00.000Z',
      sanDns: ['radius-01', 'radius.lan', 'localhost'],
      selfSigned: false,
    });
    renderSection();
    // Wait for the status query to land, then the prefilled values appear.
    await waitFor(() =>
      expect((screen.getByLabelText(/display name \(CN\)/i) as HTMLInputElement).value).toBe('radius-01'),
    );
    expect((screen.getByLabelText(/extra SANs/i) as HTMLInputElement).value).toBe('radius.lan');
  }, 15000);

  it('sends the edited CN + comma-separated extra SANs in the POST body', async () => {
    const user = userEvent.setup();
    renderSection();
    // Default mock: self-signed fallback → CN prefills to unm-radius.
    await waitFor(() =>
      expect((screen.getByLabelText(/display name \(CN\)/i) as HTMLInputElement).value).toBe('unm-radius'),
    );
    await user.clear(screen.getByLabelText(/display name \(CN\)/i));
    await user.type(screen.getByLabelText(/display name \(CN\)/i), 'radius-01');
    await user.type(screen.getByLabelText(/extra SANs/i), 'radius.lan, radius-02.lan');
    await user.click(screen.getByRole('button', { name: /issue from unm ca/i }));
    await waitFor(() =>
      expect(apiMock.caRadiusServerCertIssue).toHaveBeenCalledWith({
        cn: 'radius-01',
        sans: ['radius.lan', 'radius-02.lan'],
      }),
    );
  }, 15000);

  it('sends no body when both identity fields are empty (library defaults apply)', async () => {
    const user = userEvent.setup();
    renderSection();
    await waitFor(() =>
      expect((screen.getByLabelText(/display name \(CN\)/i) as HTMLInputElement).value).toBe('unm-radius'),
    );
    await user.clear(screen.getByLabelText(/display name \(CN\)/i));
    await user.click(screen.getByRole('button', { name: /issue from unm ca/i }));
    await waitFor(() => expect(apiMock.caRadiusServerCertIssue).toHaveBeenCalledWith(undefined));
  }, 15000);
});