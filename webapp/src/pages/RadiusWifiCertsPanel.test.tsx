// @vitest-environment jsdom
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { WifiCertsPanel } from './Radius';
import { ApiError, type Device, type WlanMobileconfigOptions, type WifiClientCert } from '../api/client';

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
  wlanMobileconfigOptions: vi.fn(),
  caWifiMobileconfig: vi.fn(),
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
  // saveBlob() needs object URLs; jsdom implements neither static.
  (URL as unknown as { createObjectURL: unknown }).createObjectURL = vi.fn(() => 'blob:mock');
  (URL as unknown as { revokeObjectURL: unknown }).revokeObjectURL = vi.fn();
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

// --- Mobileconfig enrollment dialog (Task 7) ---------------------------------
//
// SSID hygiene: every SSID below is SYNTHETIC (ExampleSSID / ExampleGuest / …) —
// never a real prod SSID name. credentialType is deliberately OMITTED on the
// eap-tls/open/unbound rows: that is the real wire shape (the API handler sets
// undefined and res.json drops the key — Task 6 Minor #2), and the credential
// indicator must read 'absent' as 'no credential'.

const MC_DEVICE: Device = {
  id: 'dev-1', name: 'ExampleAP', vendor: 'Mikrotik',
  deviceTypes: ['router'], tags: [], managementAddress: '192.0.2.10', status: 'online',
};

const MC_OPTIONS: WlanMobileconfigOptions = {
  ssids: [
    // eap-tls — no credentialType key on the wire (Minor #2).
    { rawName: 'ExampleSSID', type: 'eap-tls', encryptionType: 'WPA2', hidden: false, radiusProfile: 'unm-radius', memberLogicalNetworks: ['ExampleCorp'], credentialConfigured: false },
    // open — also no credentialType key.
    { rawName: 'ExampleGuest', type: 'open', encryptionType: 'None', hidden: false, radiusProfile: null, memberLogicalNetworks: ['ExampleGuestNet'], credentialConfigured: false },
    // psk with NO binding — needs a credential; credentialType absent.
    { rawName: 'ExamplePSK', type: 'psk', encryptionType: 'WPA2', hidden: false, radiusProfile: null, memberLogicalNetworks: ['ExamplePSKNet'], credentialConfigured: false },
    // psk WITH a binding — credentialType present.
    { rawName: 'ExampleBound', type: 'psk', encryptionType: 'WPA3', hidden: false, radiusProfile: null, memberLogicalNetworks: ['ExampleBoundNet'], credentialConfigured: true, credentialType: 'psk' },
  ],
  trustedServerNames: [],
};

/** Render the panel, open the enrollment dialog for an issued row, wait for SSIDs. */
async function openMobileconfigDialog(name = 'bob-laptop') {
  const user = userEvent.setup();
  renderPanel();
  await waitFor(() => expect(screen.getByText(name)).toBeTruthy());
  await user.click(screen.getByLabelText(`Enrollment profile for ${name}`));
  // The options query fires for the first device; wait until SSIDs render.
  await waitFor(() => expect(screen.getByText('ExampleSSID')).toBeTruthy());
  return user;
}

describe('WifiCertsPanel — mobileconfig enrollment dialog', () => {
  beforeEach(() => {
    apiMock.devices.mockResolvedValue([MC_DEVICE]);
    apiMock.wlanMobileconfigOptions.mockResolvedValue(MC_OPTIONS);
    apiMock.caWifiMobileconfig.mockResolvedValue(new Blob(['<?xml version="1.0"?>'], { type: 'application/x-apple-asax-mobileconfig' }));
  });

  it('(a) lists the discovered SSIDs with type + credential indicator', async () => {
    await openMobileconfigDialog();
    // Every group the options route returned is rendered (no disabled filtering).
    expect(screen.getByText('ExampleSSID')).toBeTruthy();
    expect(screen.getByText('ExampleGuest')).toBeTruthy();
    expect(screen.getByText('ExamplePSK')).toBeTruthy();
    expect(screen.getByText('ExampleBound')).toBeTruthy();
    // Detected type is shown per group.
    expect(screen.getByText('eap-tls')).toBeTruthy();
    expect(screen.getByText('open')).toBeTruthy();
    // Credential indicators — metadata only, never secret values.
    expect(screen.getAllByText('No credential needed.')).toHaveLength(2); // eap-tls + open
    expect(screen.getByText('Credential needed')).toBeTruthy();           // unbound psk
    expect(screen.getAllByText(/credential bound/i)).toHaveLength(1);     // bound psk
  });

  it('(b) Confirm POSTs the selected rawNames and downloads the profile', async () => {
    const user = await openMobileconfigDialog();
    // Capture the download filename instead of letting jsdom navigate.
    let downloadedName = '';
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      downloadedName = this.download;
    });
    const blob = new Blob(['<?xml version="1.0"?>'], { type: 'application/x-apple-asax-mobileconfig' });
    apiMock.caWifiMobileconfig.mockResolvedValue(blob);

    await user.click(screen.getByRole('checkbox', { name: 'Include SSID ExampleSSID' }));
    await user.click(screen.getByRole('checkbox', { name: 'Include SSID ExampleBound' }));
    await user.click(screen.getByRole('button', { name: /^confirm/i }));

    // POST carries the cert serial + exactly the selected rawNames.
    await waitFor(() =>
      expect(apiMock.caWifiMobileconfig).toHaveBeenCalledWith('CD34', ['ExampleSSID', 'ExampleBound']),
    );
    // The returned Blob is saved as <cn>-wifi.mobileconfig.
    await waitFor(() => expect(downloadedName).toBe('bob-wifi.mobileconfig'));
    expect(URL.createObjectURL).toHaveBeenCalledWith(blob);
    clickSpy.mockRestore();
  });

  it('(c) treats an ABSENT credentialType as no-credential (Task 6 Minor #2)', async () => {
    await openMobileconfigDialog();
    // eap-tls/open rows carry NO credentialType key on the wire →
    // they must read "No credential needed.", never "Credential needed".
    expect(screen.getAllByText('No credential needed.')).toHaveLength(2);
    // A psk row with credentialConfigured:false and no credentialType →
    // "Credential needed" (plus a configure-via-API note; no binding editor
    // exists in the webapp).
    expect(screen.getByText('Credential needed')).toBeTruthy();
    expect(screen.getByText(/configure .* via the API/i)).toBeTruthy();
  });

  it('(d) surfaces a typed 409 error as a visible message', async () => {
    apiMock.caWifiMobileconfig.mockRejectedValue(
      new ApiError('This certificate has been revoked — profile generation is disabled', 409),
    );
    const user = await openMobileconfigDialog();
    await user.click(screen.getByRole('checkbox', { name: 'Include SSID ExampleSSID' }));
    await user.click(screen.getByRole('button', { name: /^confirm/i }));

    await waitFor(() =>
      expect(
        screen.getByText('This certificate has been revoked — profile generation is disabled'),
      ).toBeTruthy(),
    );
  });
});