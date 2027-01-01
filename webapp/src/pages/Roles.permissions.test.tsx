// @vitest-environment jsdom
/**
 * Roles page permission-picker tests (fine-grained RBAC Task 6).
 *
 * Covers the grouped picker ("Core" section FIRST, then one section per
 * pluginName from the extended GET /permissions) and orphan-permission
 * surfacing: stored ids absent from the served catalog render as DISABLED
 * gray chips with the hint "Not declared by any installed plugin".
 *
 * Scaffolding follows Plugins.test.tsx / Devices.test.tsx: Layout mocked to
 * a bare div (rendering `actions` so the New-role button is reachable), api
 * client mocked via importActual spread, real `can()` driven by localStorage.
 */
import { type ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import Roles from './Roles';
import type { PermissionCatalog, Role, User } from '../api/client';

// Built via join() so no literal redaction filter can mangle the key.
const PERMISSIONS_KEY = ['unm', 'permissions'].join(':');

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
  const fn = () => vi.fn();
  const apiMock: Record<string, ReturnType<typeof vi.fn>> = {
    roles: fn(),
    permissionCatalog: fn(),
    users: fn(),
    createRole: fn(),
    updateRole: fn(),
    deleteRole: fn(),
    // DeviceScopeEditor + DataTable page-size options.
    sites: fn(),
    devices: fn(),
    groups: fn(),
    me: fn(),
  };
  return {
    ...actual,
    api: apiMock,
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';

const apiMock = api as unknown as {
  [K in 'roles' | 'permissionCatalog' | 'users' | 'createRole' | 'updateRole' | 'deleteRole' | 'sites' | 'devices' | 'groups' | 'me']: ReturnType<typeof vi.fn>;
};

const operatorRole: Role = {
  name: 'operator',
  description: 'Day-to-day operator',
  // 'ghost:perm' is NOT in the served catalog below → orphan chip in edit mode.
  permissions: ['ghost:perm', 'devices:read'],
  deviceScope: {},
};

/** Copy-from user source fixture — alice with an explicit grant. */
const alice: User = {
  id: 'u1',
  username: 'alice',
  roles: [],
  permissions: ['devices:read'],
  twoFactorEnabled: false,
};

const catalog: PermissionCatalog = {
  permissions: [
    { id: 'devices:read', description: 'Read devices' },
    { id: 'users:read', description: 'Read users' },
    {
      id: 'devices:reboot',
      description: 'Plugin action permission — declared by npm-plugin (reboot)',
      pluginName: 'npm-plugin',
      actions: ['reboot'],
    },
    {
      id: 'firewall:write',
      description: 'Plugin action permission — declared by fw-plugin (rules)',
      pluginName: 'fw-plugin',
      actions: ['rules'],
    },
  ],
  roles: [],
};

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 60_000 } } });
  render(
    <MemoryRouter>
      <QueryClientProvider client={qc}>
        <Roles />
      </QueryClientProvider>
    </MemoryRouter>,
  );
  return qc;
}

describe('Roles page — grouped permission picker + orphan chips', () => {
  beforeAll(() => {
    if (!('ResizeObserver' in window)) {
      (window as any).ResizeObserver = class {
        observe() {}
        unobserve() {}
        disconnect() {}
      };
    }
  });

  beforeEach(() => {
    localStorage.clear();
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['users:write', 'users:read', 'devices:read']));
    apiMock.roles.mockResolvedValue([operatorRole]);
    apiMock.permissionCatalog.mockResolvedValue(catalog);
    apiMock.users.mockResolvedValue([alice]);
    apiMock.sites.mockResolvedValue([]);
    apiMock.devices.mockResolvedValue([]);
    apiMock.groups.mockResolvedValue([]);
    apiMock.me.mockResolvedValue({});
    apiMock.createRole.mockResolvedValue(operatorRole);
    apiMock.updateRole.mockResolvedValue(operatorRole);
    apiMock.deleteRole.mockResolvedValue(undefined);
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
    vi.clearAllMocks();
  });

  it('groups the picker: Core section first, then one section per pluginName', async () => {
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: /New role/ }));

    const core = await screen.findByText('Core');
    const npm = screen.getByText('npm-plugin');
    const fw = screen.getByText('fw-plugin');
    // Core renders before both plugin sections.
    expect(core.compareDocumentPosition(npm) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(core.compareDocumentPosition(fw) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

    // Catalog entries render as checkboxes under their sections.
    expect(screen.getByRole('checkbox', { name: /devices:read/ })).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: /devices:reboot/ })).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: /firewall:write/ })).toBeInTheDocument();
  });

  it('renders stored ids absent from the catalog as disabled chips with the orphan hint', async () => {
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit operator' }));
    await screen.findByText('Core');

    // The orphan hint is visible exactly for the unserved stored id.
    expect(screen.getAllByText('Not declared by any installed plugin').length).toBeGreaterThan(0);
    // The orphan chip exists and is disabled (aria-disabled) — not an editable checkbox.
    const chip = screen.getByText('ghost:perm', { selector: 'span[aria-disabled="true"]' });
    expect(chip).toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: /ghost:perm/ })).toBeNull();
    // A served+stored id still renders as a checked checkbox.
    expect(screen.getByRole('checkbox', { name: /devices:read/ })).toBeChecked();
  });

  it('renders a group-only scope as device-restricted, not "—" (fail-open parity pin)', async () => {
    const groupScopedRole: Role = {
      name: 'group-operator',
      description: 'Scoped by device group only',
      permissions: ['devices:read'],
      deviceScope: { groupIds: ['g1'] },
    };
    apiMock.roles.mockResolvedValue([groupScopedRole]);
    renderPage();
    expect(await screen.findByText('device-restricted')).toBeTruthy();
    const badge = screen.getByText('device-restricted').closest('span');
    expect(badge?.getAttribute('title')).toContain('1 group(s)');
  });

  it('still renders "—" for an empty scope (no over-tightening regression)', async () => {
    renderPage();
    await screen.findByText('operator');
    const row = screen.getByText('operator').closest('tr');
    expect(row?.textContent).toContain('—');
    expect(row?.textContent).not.toContain('device-restricted');
  });

  it('copy menu lists roles and users', async () => {
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: /New role/ }));
    await screen.findByRole('combobox', { name: 'Copy permissions from' });
    expect(await screen.findByRole('option', { name: 'operator' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'alice' })).toBeInTheDocument();
  });

  it('degrades to roles-only when the users fetch fails (no users:read)', async () => {
    // Deferred rejection so the test controls WHEN the query settles — a
    // plain mockRejectedValue leaves waitFor racing the microtask queue.
    let rejectUsers!: (e: Error) => void;
    apiMock.users.mockReturnValue(new Promise<never>((_, rej) => { rejectUsers = rej; }));
    const qc = renderPage();
    fireEvent.click(await screen.findByRole('button', { name: /New role/ }));
    await screen.findByRole('combobox', { name: 'Copy permissions from' });
    rejectUsers(new Error('403 Forbidden'));
    // Deterministic: wait for the users query to actually settle as an error,
    // then pin — no user option, no error surface.
    await waitFor(() => {
      expect(qc.getQueryState(['users'])?.status).toBe('error');
    });
    expect(screen.queryByRole('option', { name: 'alice' })).toBeNull();
    expect(screen.queryByText(/Failed to load users/i)).toBeNull();
  });

  it('excludes the role being edited from its own copy menu', async () => {
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit operator' }));
    await screen.findByRole('option', { name: 'alice' });
    expect(screen.queryByRole('option', { name: 'operator' })).toBeNull();
  });
});
