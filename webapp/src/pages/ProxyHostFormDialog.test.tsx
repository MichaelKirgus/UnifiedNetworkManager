// @vitest-environment jsdom
/**
 * ProxyHostFormDialog tests (Task 10).
 *
 * Mirrors the ReverseProxy.test.tsx house pattern: `../api/client` is a
 * vi.fn() partial mock (incl. pluginActions for the catalog entries), the
 * dialog runs inside ExecutionModeProvider + QueryClientProvider +
 * MemoryRouter, and jsdom gets the ResizeObserver/MutationObserver stubs
 * DialogShell needs.
 *
 * Pins (Step 10.1):
 *  1. the 11 extras fields (certificateId, sslForced, …) render from the
 *     catalog schema WITHOUT any per-vendor webapp code;
 *  2. create submit builds the add step {actionId: 'reverseproxy.host.add',
 *     input: {domains, forwardHost, forwardPort, …}} through the mocked
 *     plan path — the real createAndExecutePlan/createPlan call shape,
 *     single-object body, NOT positional;
 *  3. edit prefills every core field from the row and pins vendorHostId
 *     (not editable, injected as a STRING — TEXT end-to-end, never coerced);
 *  4. the upstream picker fills forwardHost from the selected container IP
 *     (containers → extra['ips'][0]; applications → ips[0]; entries with
 *     empty ips are skipped; forwardPort stays manual);
 *  5. readonly mode shows READONLY_MESSAGE and disables submit.
 * Plus natural coverage: schema-default enabled seed, zone-apex domain
 * suggestions, validateSchema blocking, plan mode (saved, not executed),
 * device-selector eligibility, and the missing-update-action error.
 */
import type { ReactNode } from 'react';
import { ExecutionModeProvider } from '../executionMode';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { ProxyHostFormDialog, INTENT_ADD, INTENT_EDIT } from './ProxyHostFormDialog';
import type {
  CatalogEntry,
  ContainerRow,
  Device,
  DnsZoneRow,
  InputSchema,
  ReverseProxyHostRow,
  SerializedApplication,
} from '../api/client';

const PERMISSIONS_KEY = 'unm:permissions';

// --- Partial mock of the api client (type imports are erased at compile) ---
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    pluginActions: vi.fn(),
    containers: vi.fn(),
    applications: vi.fn(),
    dnsZones: vi.fn(),
    createPlan: vi.fn(),
    addPlanStepsBulk: vi.fn(),
    executePlan: vi.fn(),
    getPlan: vi.fn(),
    refreshDevices: vi.fn(),
  };
  return {
    ...actual,
    api: apiMock,
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';
const apiMock = api as unknown as {
  [K in 'pluginActions' | 'containers' | 'applications' | 'dnsZones' | 'createPlan' | 'addPlanStepsBulk' | 'executePlan' | 'getPlan' | 'refreshDevices']: ReturnType<typeof vi.fn>
};

// --- Catalog schema fixtures ------------------------------------------------
// Mirror the REAL composed catalog schemas: SDK canonical core
// (REVERSEPROXY_HOST_ADD/UPDATE_SCHEMA) + the plugin's 11 HOST_EXTRA_FIELDS.
// The webapp type omits minLength/maxLength (not part of its
// InputSchemaProperty contract), so the fixture leaves them off — the
// runtime catalog may carry them; the webapp ignores them.

const EXTRA_FIELDS: InputSchema = {
  certificateId: { type: 'number', label: 'Certificate ID' },
  accessListId: { type: 'number', label: 'Access list ID' },
  sslForced: { type: 'boolean', label: 'Force SSL' },
  cachingEnabled: { type: 'boolean', label: 'Caching' },
  blockExploits: { type: 'boolean', label: 'Block exploits' },
  allowWebsocketUpgrade: { type: 'boolean', label: 'Websocket upgrade' },
  http2Support: { type: 'boolean', label: 'HTTP/2' },
  hstsEnabled: { type: 'boolean', label: 'HSTS' },
  hstsSubdomains: { type: 'boolean', label: 'HSTS subdomains' },
  trustForwardedProto: { type: 'boolean', label: 'Trust forwarded proto' },
  advancedConfig: { type: 'string', label: 'Advanced config' },
};

const ADD_SCHEMA: InputSchema = {
  domains: { type: 'array', required: true, items: { type: 'string' }, description: 'Domains/FQDNs the proxy entry answers for (at least one).' },
  forwardScheme: { type: 'string', required: true, enum: ['http', 'https'], description: 'Upstream scheme — http | https' },
  forwardHost: { type: 'string', required: true, description: 'Upstream host name or address' },
  forwardPort: { type: 'number', required: true, min: 1, max: 65535, description: 'Upstream port (1–65535)' },
  enabled: { type: 'boolean', required: false, default: true, description: 'Optional at create.' },
  ...EXTRA_FIELDS,
};

const UPDATE_SCHEMA: InputSchema = {
  vendorHostId: { type: 'string', required: true, description: 'Proxy-host identity from the read model (vendor host id, as text)' },
  domains: { type: 'array', required: false, items: { type: 'string' }, description: 'New domains/FQDNs list. Omit to leave it unchanged.' },
  forwardScheme: { type: 'string', required: false, enum: ['http', 'https'], description: 'New upstream scheme. Omit to leave it unchanged.' },
  forwardHost: { type: 'string', required: false, description: 'New upstream host. Omit to leave it unchanged.' },
  forwardPort: { type: 'number', required: false, min: 1, max: 65535, description: 'New upstream port. Omit to leave it unchanged.' },
  enabled: { type: 'boolean', required: false, description: 'New enabled state. Omit to leave it unchanged.' },
  ...EXTRA_FIELDS,
};

/** The NPM plugin catalog as /plugin actions advertises it — canonical
 * reverseproxy.host.* ids only, with the composed input schemas. */
const npmCatalog: CatalogEntry[] = [
  { id: 'reverseproxy.host.add', label: 'Add reverse proxy host', riskLevel: 'write', inputSchema: ADD_SCHEMA },
  { id: 'reverseproxy.host.update', label: 'Update reverse proxy host', riskLevel: 'write', inputSchema: UPDATE_SCHEMA },
  { id: 'reverseproxy.host.toggle', label: 'Toggle host', riskLevel: 'write' },
  { id: 'reverseproxy.host.delete', label: 'Delete host', riskLevel: 'dangerous' },
] as CatalogEntry[];

// --- Data fixtures ------------------------------------------------------------

function makeDevice(id: string, name: string, pluginIds: string[] = ['npm-1']): Device {
  return {
    id,
    name,
    vendor: 'truenas',
    deviceTypes: ['nas'],
    tags: [],
    managementAddress: '10.0.0.1',
    status: 'active',
    plugins: pluginIds.map((pid, i) => ({
      id: `asg-${id}-${i}`,
      deviceId: id,
      pluginId: pid,
      isPrimary: i === 0,
      createdAt: new Date().toISOString(),
    })),
  };
}

const rowFixture: ReverseProxyHostRow = {
  deviceId: 'dev-1',
  pluginId: 'npm-1',
  vendorHostId: '42',
  domains: ['app.example.com', 'www.app.example.com'],
  forwardScheme: 'https',
  forwardHost: '10.0.20.5',
  forwardPort: 8443,
  enabled: true,
  certificateName: 'app-wildcard',
  collectedAt: new Date(Date.now() - 60_000).toISOString(),
  deviceName: 'npm-box',
  managementAddress: '10.0.0.1',
  siteName: 'HQ',
  pluginName: 'Nginx Proxy Manager',
};

function makeContainer(over: Partial<ContainerRow> = {}): ContainerRow {
  return {
    deviceId: 'dev-2',
    pluginId: 'docker',
    name: 'grafana',
    state: 'RUNNING',
    collectedAt: new Date().toISOString(),
    extra: { ips: ['10.0.20.5', '10.0.20.6'], ports: [3000] },
    deviceName: 'docker-host',
    ...over,
  };
}

function makeApp(over: Partial<SerializedApplication> = {}): SerializedApplication {
  return {
    id: 'app-1',
    name: 'Grafana',
    profileId: null,
    profileName: null,
    deviceName: 'docker-host',
    sourceKind: 'container',
    status: 'running',
    healthReasons: [],
    image: 'grafana/grafana:10.0.0',
    lastSeenAt: null,
    staleSince: null,
    ips: ['10.0.30.9'],
    ports: ['3000'],
    exposedPorts: [],
    containerState: 'RUNNING',
    ...over,
  };
}

function makeZone(domain: string): DnsZoneRow {
  return {
    deviceId: 'dev-dns',
    pluginId: 'bind',
    domain,
    serial: '1',
    ttl: 300,
    refresh: 3600,
    retry: 600,
    expire: 86400,
    dnssec: null,
    lastSeenAt: new Date().toISOString(),
    stale: false,
    recordCounts: {},
    recentEvents: [],
    deviceName: 'dns-1',
    managementAddress: '10.0.0.9',
    siteName: null,
    pluginName: 'BIND',
  };
}

function defaultApiMocks() {
  apiMock.pluginActions.mockImplementation((pid: string) =>
    Promise.resolve({ actions: pid === 'npm-1' ? npmCatalog : [] }),
  );
  apiMock.containers.mockResolvedValue({ containers: [], images: [] });
  apiMock.applications.mockResolvedValue([]);
  apiMock.dnsZones.mockResolvedValue([]);
  apiMock.createPlan.mockResolvedValue({ id: 100 });
  apiMock.addPlanStepsBulk.mockResolvedValue(undefined);
  apiMock.executePlan.mockResolvedValue({ id: 100, status: 'completed' });
  apiMock.getPlan.mockResolvedValue({ id: 1, steps: [], status: 'ready' });
  apiMock.refreshDevices.mockResolvedValue(undefined);
}

function renderDialog(props: {
  mode?: 'create' | 'edit';
  row?: ReverseProxyHostRow;
  devices?: Device[];
  onClose?: () => void;
} = {}) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  const onClose = props.onClose ?? vi.fn();
  return render(
    <MemoryRouter>
      <ExecutionModeProvider>
        <QueryClientProvider client={queryClient}>
          <ProxyHostFormDialog
            open
            mode={props.mode ?? 'create'}
            row={props.row}
            devices={props.devices ?? [makeDevice('dev-1', 'npm-box')]}
            onClose={onClose}
          />
        </QueryClientProvider>
      </ExecutionModeProvider>
    </MemoryRouter>,
  );
}

/** The domains ArrayField's container (the SchemaForm Field wrapper div). */
function domainsField(): HTMLElement {
  return screen.getByText('domains').closest('div') as HTMLElement;
}

/** Fill a valid create form (domains via the native ArrayField free text). */
async function fillCreateForm(user: ReturnType<typeof userEvent.setup>) {
  const field = domainsField();
  await user.click(within(field).getByRole('button', { name: /\+ Add item/ }));
  const [domainInput] = within(field).getAllByRole('textbox');
  await user.type(domainInput, 'app.example.com');
  await user.selectOptions(screen.getByLabelText(/forwardScheme/), 'https');
  await user.type(screen.getByLabelText(/forwardHost/), '10.0.20.5');
  await user.type(screen.getByLabelText(/forwardPort/), '8443');
}

describe('ProxyHostFormDialog', () => {
  beforeAll(() => {
    if (!('ResizeObserver' in window)) {
      (window as any).ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
    }
    if (!('MutationObserver' in window)) {
      (window as any).MutationObserver = class {
        observe() {}
        disconnect() {}
        takeRecords() { return []; }
      };
    }
  });

  beforeEach(() => {
    localStorage.clear();
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['reverseproxy:read']));
    defaultApiMocks();
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
    vi.clearAllMocks();
    vi.restoreAllMocks();
  });

  // --- Pin 1: schema-driven extras -------------------------------------------
  it('renders the core fields AND all 11 extras from the catalog schema (no per-vendor code)', async () => {
    renderDialog();
    // Core fields render from the composed catalog schema.
    expect(await screen.findByLabelText(/forwardHost/)).toBeInTheDocument();
    expect(screen.getByLabelText(/forwardScheme/)).toBeInTheDocument();
    expect(screen.getByLabelText(/forwardPort/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^enabled/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /\+ Add item/ })).toBeInTheDocument();

    // All 11 extras render from the schema alone — nothing per-vendor.
    for (const label of [
      'Certificate ID',
      'Access list ID',
      'Force SSL',
      'Caching',
      'Block exploits',
      'Websocket upgrade',
      'HTTP/2',
      'HSTS',
      'HSTS subdomains',
      'Trust forwarded proto',
      'Advanced config',
    ]) {
      expect(screen.getByLabelText(label)).toBeInTheDocument();
    }
  });

  it('seeds enabled=true from the schema default on create', async () => {
    renderDialog();
    expect(await screen.findByLabelText(/^enabled/)).toBeChecked();
  });

  // --- Pin 2: create submit → add step ---------------------------------------
  it('create submit builds a single-step add plan with the canonical action id', async () => {
    const user = userEvent.setup();
    renderDialog();
    expect(await screen.findByLabelText(/forwardHost/)).toBeInTheDocument();
    await fillCreateForm(user);

    await user.click(screen.getByRole('button', { name: 'Add host' }));

    await waitFor(() => expect(apiMock.createPlan).toHaveBeenCalledTimes(1));
    // createAndExecutePlan → api.createPlan takes a SINGLE-OBJECT body
    // (client.ts) — the positional destructure would assert arguments that
    // never existed.
    const [body] = apiMock.createPlan.mock.calls[0] as [{
      pluginId: string;
      intentActionId: string;
      inputs: Record<string, unknown>;
      devices: Array<{ deviceId: string }>;
    }];
    expect(body.pluginId).toBe('npm-1');
    expect(body.intentActionId).toBe('reverseproxy.host.add');
    expect(body.intentActionId).toBe(INTENT_ADD);
    expect(body.devices).toEqual([{ deviceId: 'dev-1' }]);
    // Present-only: the untouched extras are absent; enabled rides the
    // schema default.
    expect(body.inputs).toEqual({
      domains: ['app.example.com'],
      forwardScheme: 'https',
      forwardHost: '10.0.20.5',
      forwardPort: 8443,
      enabled: true,
    });
    // Execute mode (default) also executes the plan.
    await waitFor(() => expect(apiMock.executePlan).toHaveBeenCalledTimes(1));
  });

  // --- Pin 3: edit prefill + pinned vendorHostId -------------------------------
  it('edit prefills every core field from the row (no device selector — deviceId pinned)', async () => {
    renderDialog({ mode: 'edit', row: rowFixture });
    expect(await screen.findByLabelText(/forwardHost/)).toBeInTheDocument();
    expect((screen.getByLabelText(/forwardHost/) as HTMLInputElement).value).toBe('10.0.20.5');
    expect(screen.getByLabelText(/forwardScheme/)).toHaveValue('https');
    expect((screen.getByLabelText(/forwardPort/) as HTMLInputElement).value).toBe('8443');
    expect(screen.getByLabelText(/^enabled/)).toBeChecked();
    const field = domainsField();
    expect(within(field).getByDisplayValue('app.example.com')).toBeInTheDocument();
    expect(within(field).getByDisplayValue('www.app.example.com')).toBeInTheDocument();
    // Edit mode pins row.deviceId — no target-device selector.
    expect(screen.queryByLabelText('Device')).not.toBeInTheDocument();
  });

  it('edit pins vendorHostId (not editable) and injects it as a string into the update input', async () => {
    const user = userEvent.setup();
    renderDialog({ mode: 'edit', row: rowFixture });
    expect(await screen.findByLabelText(/forwardHost/)).toBeInTheDocument();

    // Pinned read-only text — NOT a form field.
    expect(screen.getByText(/Vendor host ID: 42/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/vendor host id/i)).not.toBeInTheDocument();

    // Clear the port → the partial-update input omits it (omit = unchanged).
    await user.clear(screen.getByLabelText(/forwardPort/));
    await user.click(screen.getByRole('button', { name: 'Update host' }));

    await waitFor(() => expect(apiMock.createPlan).toHaveBeenCalledTimes(1));
    const [body] = apiMock.createPlan.mock.calls[0] as [{
      pluginId: string;
      intentActionId: string;
      inputs: Record<string, unknown>;
      devices: Array<{ deviceId: string }>;
    }];
    expect(body.pluginId).toBe('npm-1');
    expect(body.intentActionId).toBe('reverseproxy.host.update');
    expect(body.intentActionId).toBe(INTENT_EDIT);
    expect(body.devices).toEqual([{ deviceId: 'dev-1' }]);
    // vendorHostId: TEXT end-to-end — injected verbatim, never coerced.
    expect(body.inputs.vendorHostId).toBe('42');
    expect(typeof body.inputs.vendorHostId).toBe('string');
    // Present-only: the cleared forwardPort is omitted; the rest carried.
    expect(body.inputs).not.toHaveProperty('forwardPort');
    expect(body.inputs).toEqual({
      domains: ['app.example.com', 'www.app.example.com'],
      forwardScheme: 'https',
      forwardHost: '10.0.20.5',
      enabled: true,
      vendorHostId: '42',
    });
  });

  // --- Pin 4: upstream picker ---------------------------------------------------
  it('upstream picker fills forwardHost from the selected container IP (empty-ips entries skipped)', async () => {
    apiMock.containers.mockResolvedValue({
      containers: [
        makeContainer(),
        // No ips → not selectable (Ruling E: skip entries with empty ips).
        makeContainer({ name: 'no-ip-app', extra: {} }),
      ],
      images: [],
    });
    const user = userEvent.setup();
    renderDialog();
    expect(await screen.findByLabelText(/forwardHost/)).toBeInTheDocument();

    expect(screen.getByRole('button', { name: /grafana/ })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /no-ip-app/ })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /grafana/ }));
    // First non-empty extra['ips'] entry fills forwardHost...
    expect((screen.getByLabelText(/forwardHost/) as HTMLInputElement).value).toBe('10.0.20.5');
    // ...and forwardPort stays MANUAL (published ports ~1% filled in fleet).
    expect((screen.getByLabelText(/forwardPort/) as HTMLInputElement).value).toBe('');
  });

  it('upstream picker fills forwardHost from an application IP (ips[0])', async () => {
    apiMock.applications.mockResolvedValue([makeApp()]);
    const user = userEvent.setup();
    renderDialog();
    expect(await screen.findByLabelText(/forwardHost/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Grafana/ }));
    expect((screen.getByLabelText(/forwardHost/) as HTMLInputElement).value).toBe('10.0.30.9');
  });

  it('upstream picker search filters the entries', async () => {
    apiMock.containers.mockResolvedValue({
      containers: [
        makeContainer(),
        makeContainer({ name: 'nextcloud', extra: { ips: ['10.0.20.9'], ports: [] } }),
      ],
      images: [],
    });
    const user = userEvent.setup();
    renderDialog();
    expect(await screen.findByLabelText(/forwardHost/)).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: /grafana/ })).toBeInTheDocument();

    await user.type(screen.getByLabelText('Search upstreams'), 'next');
    expect(screen.queryByRole('button', { name: /grafana/ })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /nextcloud/ })).toBeInTheDocument();
  });

  // --- Ruling F: domain suggestions --------------------------------------------
  it('domain suggestions add zone apexes to the domains list (deduped, free text still editable)', async () => {
    apiMock.dnsZones.mockResolvedValue([makeZone('example.com'), makeZone('test.org')]);
    const user = userEvent.setup();
    renderDialog();
    expect(await screen.findByLabelText(/forwardHost/)).toBeInTheDocument();

    expect(await screen.findByRole('button', { name: 'example.com' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'example.com' }));
    const field = domainsField();
    expect(within(field).getByDisplayValue('example.com')).toBeInTheDocument();

    // Clicking twice does not duplicate.
    await user.click(screen.getByRole('button', { name: 'example.com' }));
    expect(within(field).getAllByDisplayValue('example.com')).toHaveLength(1);
  });

  // --- Pin 5: readonly -----------------------------------------------------------
  it('readonly mode shows READONLY_MESSAGE and disables submit', async () => {
    localStorage.setItem('unm-execution-mode', 'readonly');
    renderDialog();
    expect(await screen.findByText(/Read-only mode is active/i)).toBeInTheDocument();
    const submit = screen.getByRole('button', { name: 'Add host' });
    expect(submit).toBeDisabled();
    expect(apiMock.createPlan).not.toHaveBeenCalled();
  });

  // --- Validation ----------------------------------------------------------------
  it('blocks submit with field errors when required fields are missing', async () => {
    const user = userEvent.setup();
    renderDialog();
    expect(await screen.findByLabelText(/forwardHost/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Add host' }));

    // The add schema has exactly 4 required fields (domains, scheme, host,
    // port) → 4 'Required' errors; nothing reaches the API.
    expect(screen.getAllByText('Required')).toHaveLength(4);
    expect(apiMock.createPlan).not.toHaveBeenCalled();
  });

  // --- Plan mode -------------------------------------------------------------------
  it('plan mode saves without executing and shows the saved-as-plan notice', async () => {
    localStorage.setItem('unm-execution-mode', 'plan');
    const user = userEvent.setup();
    renderDialog();
    expect(await screen.findByLabelText(/forwardHost/)).toBeInTheDocument();
    await fillCreateForm(user);

    await user.click(screen.getByRole('button', { name: 'Save as plan' }));

    await waitFor(() => expect(apiMock.createPlan).toHaveBeenCalledTimes(1));
    expect(apiMock.executePlan).not.toHaveBeenCalled();
    expect(await screen.findByText(/saved as a plan — not executed/i)).toBeInTheDocument();
  });

  // --- Create-mode device selector ---------------------------------------------------
  it('create mode lists only devices whose plugin advertises the add action', async () => {
    renderDialog({
      devices: [
        makeDevice('dev-1', 'npm-box', ['npm-1']),
        makeDevice('dev-2', 'plain-nas', ['some-other-plugin']),
        makeDevice('dev-3', 'npm-box-2', ['npm-1']),
      ],
    });
    const deviceSelect = await screen.findByLabelText('Device');
    const optionNames = within(deviceSelect as HTMLElement)
      .getAllByRole('option')
      .map((o) => o.textContent);
    expect(optionNames).toContain('npm-box');
    expect(optionNames).toContain('npm-box-2');
    expect(optionNames).not.toContain('plain-nas');
  });

  it('create mode with no reverse-proxy device shows a message and no form', async () => {
    renderDialog({ devices: [makeDevice('dev-2', 'plain-nas', ['some-other-plugin'])] });
    expect(
      await screen.findByText(/No device has a reverse-proxy plugin/i),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText(/forwardHost/)).not.toBeInTheDocument();
  });

  it('edit mode reports when the plugin does not advertise the update action', async () => {
    renderDialog({ mode: 'edit', row: { ...rowFixture, pluginId: 'other-plugin' } });
    expect(
      await screen.findByText(/does not advertise the update action/i),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText(/forwardHost/)).not.toBeInTheDocument();
  });
});
