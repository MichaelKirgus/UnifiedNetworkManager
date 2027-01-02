// @vitest-environment jsdom
/**
 * Users page device-scope summary tests (device-group-scope Task 4).
 *
 * Pins that a group-only device scope renders the "device-restricted" badge
 * (isDeviceRestricted must count groupIds) and that the devices:all bypass
 * still wins. Scaffolding follows Roles.permissions.test.tsx: Layout mocked
 * to a bare div, api client mocked via importActual spread, real `can()`
 * driven by localStorage.
 */
import { type ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import Users from './Users';
import type { PermissionCatalog, User } from '../api/client';

// Built via join() so no literal redaction filter can mangle the key.
const PERMISSIONS_KEY = ['unm', 'permissions'].join(':');

vi.mock('../components/Layout', () => ({
  Layout: ({ children, actions }: { children?: ReactNode; actions?: ReactNode }) => (
    <div>
      {actions}
      {children}
    </div>
  ),
}));

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const fn = () => vi.fn();
  // Every api.* method Users.tsx calls (grep-verified 2026-12-29).
  const apiMock: Record<string, ReturnType<typeof vi.fn>> = {
    users: fn(),
    permissionCatalog: fn(),
    createUser: fn(),
    updateUser: fn(),
    deleteUser: fn(),
    setUserStatus: fn(),
    resetUserPassword: fn(),
    enrollTotp: fn(),
    disableTotp: fn(),
    userCredentialPolicy: fn(),
    setUserCredentialPolicy: fn(),
    clearUserCredentialPolicy: fn(),
  };
  return {
    ...actual,
    api: apiMock,
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';

const apiMock = api as unknown as {
  [K in
    | 'users'
    | 'permissionCatalog'
    | 'createUser'
    | 'updateUser'
    | 'deleteUser'
    | 'setUserStatus'
    | 'resetUserPassword'
    | 'enrollTotp'
    | 'disableTotp'
    | 'userCredentialPolicy'
    | 'setUserCredentialPolicy'
    | 'clearUserCredentialPolicy']: ReturnType<typeof vi.fn>;
};

const catalog: PermissionCatalog = {
  permissions: [
    { id: 'devices:read', description: 'Read devices' },
    { id: 'devices:all', description: 'Unrestricted device access' },
    { id: 'users:read', description: 'Read users' },
    { id: 'users:write', description: 'Write users' },
  ],
  roles: [
    { name: 'viewer', permissions: ['devices:read', 'users:read'] },
    { name: 'admin', permissions: ['devices:read', 'devices:all', 'users:read', 'users:write'] },
  ],
};

/** Group-only scope, no devices:all → must render the restricted badge. */
const groupScopedUser: User = {
  id: 'ua',
  username: 'alice',
  roles: ['viewer'],
  permissions: [],
  deviceScope: { groupIds: ['g1'] },
  twoFactorEnabled: false,
};

/** Same group scope BUT devices:all via the admin role → bypass wins, no badge. */
const bypassUser: User = {
  id: 'ub',
  username: 'bob',
  roles: ['admin'],
  permissions: [],
  deviceScope: { groupIds: ['g1'] },
  twoFactorEnabled: false,
};

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 60_000 } } });
  return render(
    <MemoryRouter>
      <QueryClientProvider client={qc}>
        <Users />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

// File-level scaffolding — applies to every describe in this file.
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
  localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['users:read', 'users:write']));
  apiMock.users.mockResolvedValue([groupScopedUser, bypassUser]);
  apiMock.permissionCatalog.mockResolvedValue(catalog);
});

afterEach(() => {
  cleanup();
  localStorage.clear();
  vi.clearAllMocks();
});

describe('Users page — device-scope summary', () => {
  it('renders a group-only scope as device-restricted (fail-open parity pin)', async () => {
    renderPage();
    expect(await screen.findByText('alice')).toBeTruthy();
    const badge = screen.getByText('device-restricted');
    expect(badge.closest('span')?.getAttribute('title')).toContain('1 group(s)');
  });

  it('devices:all wins over a group scope — no badge on that row (bypass pin)', async () => {
    renderPage();
    await screen.findByText('bob');
    // Only alice's row (group scope, no bypass) may carry the badge.
    expect(screen.getAllByText('device-restricted')).toHaveLength(1);
    const bobRow = screen.getByText('bob').closest('tr');
    expect(bobRow?.textContent).not.toContain('device-restricted');
  });
});

describe('Users page — permission picker integration', () => {
  it('edit form: picker renders and the copy menu excludes the edited user', async () => {
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit alice' }));
    await screen.findByRole('combobox', { name: 'Copy permissions from' });
    // Role options + every OTHER user; never the edited user.
    expect(screen.getByRole('option', { name: 'viewer' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'admin' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'bob' })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: 'alice' })).toBeNull();
    // The picker itself renders (catalog ids as checkboxes).
    expect(screen.getByRole('checkbox', { name: /devices:read/ })).toBeInTheDocument();
  });

  it('create form lists every user as a copy source (nothing is being edited)', async () => {
    // needs users:create for the New-user button
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['users:read', 'users:write', 'users:create']));
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: /New user/ }));
    await screen.findByRole('combobox', { name: 'Copy permissions from' });
    expect(screen.getByRole('option', { name: 'alice' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'bob' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'viewer' })).toBeInTheDocument();
  });

  it('copying a user copies their EFFECTIVE set (explicit ∪ role-derived)', async () => {
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Edit alice' }));
    const pick = await screen.findByRole('combobox', { name: 'Copy permissions from' });
    // bob (id 'ub'): explicit [] ∪ admin role grants = the four catalog ids.
    fireEvent.change(pick, { target: { value: 'user:ub' } });
    expect(screen.getByRole('checkbox', { name: /devices:read/ })).toBeChecked();
    expect(screen.getByRole('checkbox', { name: /devices:all/ })).toBeChecked();
    expect(screen.getByRole('checkbox', { name: /users:read/ })).toBeChecked();
    expect(screen.getByRole('checkbox', { name: /users:write/ })).toBeChecked();
  });
});