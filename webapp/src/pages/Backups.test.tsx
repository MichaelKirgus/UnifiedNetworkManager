// @vitest-environment jsdom
/**
 * Page-level test for the Backups page create form (Task 11): retention-policy
 * select + backup-passphrase secret picker. App shell + api client mocked,
 * same pattern as Workers.test.tsx; `useTimeFormat()` degrades safely without
 * a TimeProvider, so it is left real. MemoryRouter is MANDATORY — the page
 * calls useNavigate at the top level.
 */
import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import Backups from './Backups';
import type { BackupEntry, BackupMeta, RetentionPolicy, Secret } from '../api/client';

// --- Mock the app shell (Sidebar/TopBar/...) — tested elsewhere ---
vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <>{children}</>,
}));

// --- Partial mock of the api client — EVERY method the page calls must be
// declared (an undeclared method is undefined at runtime with no typecheck to
// catch it). Enumerated from `grep -oE 'api\.[a-zA-Z]+' src/pages/Backups.tsx`.
const apiFns = vi.hoisted(() => ({
  backupMeta: vi.fn(),
  createBackup: vi.fn(),
  listBackups: vi.fn(),
  deleteBackup: vi.fn(),
  downloadBackup: vi.fn(),
  repoFileProviders: vi.fn(),
  listReplicationTargets: vi.fn(),
  createReplicationTarget: vi.fn(),
  deleteReplicationTarget: vi.fn(),
  updateReplicationTarget: vi.fn(),
  replicationSyncNow: vi.fn(),
  secrets: vi.fn(),
  listRetentionPolicies: vi.fn(),
}));

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return {
    ...actual,
    api: apiFns,
    ApiError: actual.ApiError,
  };
});

// --- Fixtures ---------------------------------------------------------------

const metaFixture: BackupMeta = {
  sections: [
    { key: 'config', tables: ['settings', 'identity'] },
    { key: 'secrets', tables: [] },
  ],
  presets: { config: ['config'] },
  excludedTables: [],
};

const backupFixture: BackupEntry = {
  id: 'b1',
  name: 'stored-backup-01',
  scope: 'manual',
  sections: ['config'],
  sizeBytes: 1024,
  sha256: 'a'.repeat(64),
  source: 'local',
  providerId: null,
  createdAt: '2026-12-01T00:00:00Z',
  retentionPolicyId: null,
  automationId: null,
  secretsPassphraseSecretId: null,
};

const retentionFixture = {
  policies: [
    {
      id: 'pol-1',
      name: 'Weekly',
      maxAgeDays: 30,
      keepLatestPerDevice: 5,
      enabled: true,
      createdAt: '2026-12-01T00:00:00Z',
      updatedAt: '2026-12-01T00:00:00Z',
    } satisfies RetentionPolicy,
    {
      id: 'pol-off',
      name: 'Off',
      maxAgeDays: null,
      keepLatestPerDevice: null,
      enabled: false,
      createdAt: '2026-12-01T00:00:00Z',
      updatedAt: '2026-12-01T00:00:00Z',
    } satisfies RetentionPolicy,
  ],
};

const secret = (id: string, label: string, type: string): Secret => ({
  id,
  label,
  type,
  username: '',
  createdAt: '2026-12-01T00:00:00Z',
});

const secretsFixture = [
  secret('sec-1', 'Restore passphrase', 'backupPassphrase'),
  secret('sec-auto', 'Auto backup key', 'automation_backup_passphrase'),
  secret('sec-internal', 'Not a backup secret', 'internal'),
];

// --- Render helper ----------------------------------------------------------

async function renderPageAndWait() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  render(
    <MemoryRouter>
      <QueryClientProvider client={queryClient}>
        <Backups />
      </QueryClientProvider>
    </MemoryRouter>,
  );
  // First await targets DATA-DEPENDENT content (a backup name from the
  // listBackups fixture), never unconditional chrome.
  await screen.findByText('stored-backup-01');
}

async function enableSecretsSection() {
  fireEvent.click(screen.getByLabelText(/secrets \(credentials\)/));
}

function createButton(): HTMLButtonElement {
  return screen.getByRole('button', { name: /Create backup/i });
}

async function clickCreateAndBody(): Promise<Record<string, unknown>> {
  fireEvent.click(createButton());
  await waitFor(() => expect(apiFns.createBackup).toHaveBeenCalled());
  return apiFns.createBackup.mock.calls[0][0] as Record<string, unknown>;
}

beforeEach(() => {
  apiFns.backupMeta.mockResolvedValue(metaFixture);
  apiFns.listBackups.mockResolvedValue({ backups: [backupFixture] });
  apiFns.repoFileProviders.mockResolvedValue({ providers: [] });
  apiFns.listReplicationTargets.mockResolvedValue({ targets: [] });
  apiFns.listRetentionPolicies.mockResolvedValue(retentionFixture);
  apiFns.secrets.mockResolvedValue(secretsFixture);
  apiFns.createBackup.mockResolvedValue({ backup: { ...backupFixture, id: 'b2' } });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('Backups page — create form retention select + passphrase-secret picker', () => {
  it('sends secretsPassphraseSecretId — and no plaintext — when an existing secret is picked', async () => {
    await renderPageAndWait();
    await enableSecretsSection();
    const picker = await screen.findByLabelText('Passphrase secret');
    // Type a draft first (via "＋ Create new…"), then pick a stored secret —
    // the typed transient must be cleared and never ride along.
    fireEvent.change(picker, { target: { value: (screen.getByRole('option', { name: /Create new/ }) as HTMLOptionElement).value } });
    fireEvent.change(screen.getByLabelText(/Credentials passphrase/), { target: { value: 'draft-typed-pass' } });
    fireEvent.change(picker, { target: { value: 'sec-1' } });
    const body = await clickCreateAndBody();
    expect(body.secretsPassphraseSecretId).toBe('sec-1');
    expect(body.secretsPassphrase).toBeUndefined();
    expect(body).not.toHaveProperty('passphrase');
    expect(JSON.stringify(body)).not.toContain('draft-typed-pass');
  });

  it('sends secretsPassphrase (no legacy passphrase, no secret id) for a create-new typed passphrase', async () => {
    await renderPageAndWait();
    await enableSecretsSection();
    const picker = await screen.findByLabelText('Passphrase secret');
    fireEvent.change(picker, { target: { value: (screen.getByRole('option', { name: /Create new/ }) as HTMLOptionElement).value } });
    fireEvent.change(screen.getByLabelText(/Credentials passphrase/), { target: { value: 'typed-pass-123' } });
    const body = await clickCreateAndBody();
    expect(body.secretsPassphrase).toBe('typed-pass-123');
    expect(body.secretsPassphraseSecretId).toBeUndefined();
    expect(body).not.toHaveProperty('passphrase');
  });

  it('lists only backup-passphrase secret types in the picker', async () => {
    await renderPageAndWait();
    await enableSecretsSection();
    await screen.findByLabelText('Passphrase secret');
    expect(screen.getByRole('option', { name: /Restore passphrase \(backupPassphrase\)/ })).toBeTruthy();
    expect(screen.getByRole('option', { name: /Auto backup key \(automation_backup_passphrase\)/ })).toBeTruthy();
    expect(screen.queryByRole('option', { name: /Not a backup secret/ })).toBeNull();
  });

  it('carries retentionPolicyId when an enabled policy is picked; disabled policies are not offered', async () => {
    await renderPageAndWait();
    const sel = await screen.findByLabelText('Retention policy');
    // Enabled policies only, in the pinned label format (name, age, keep count).
    expect(screen.getByRole('option', { name: /Weekly \(30d/ })).toBeTruthy();
    expect(screen.queryByRole('option', { name: /^Off/ })).toBeNull();
    fireEvent.change(sel, { target: { value: 'pol-1' } });
    const body = await clickCreateAndBody();
    expect(body.retentionPolicyId).toBe('pol-1');
  });

  it('omits retentionPolicyId when "No policy (keep forever)" is selected', async () => {
    await renderPageAndWait();
    await screen.findByLabelText('Retention policy');
    const body = await clickCreateAndBody();
    expect(body.retentionPolicyId).toBeUndefined();
  });

  it('Create stays disabled until a secret is picked or a passphrase is typed', async () => {
    await renderPageAndWait();
    await enableSecretsSection();
    const btn = createButton();
    expect(btn).toBeDisabled();
    const picker = await screen.findByLabelText('Passphrase secret');
    fireEvent.change(picker, { target: { value: 'sec-1' } });
    expect(btn).toBeEnabled();
    // Switching back to create-new with an empty input disables again…
    fireEvent.change(picker, { target: { value: (screen.getByRole('option', { name: /Create new/ }) as HTMLOptionElement).value } });
    expect(btn).toBeDisabled();
    // …until a passphrase is typed.
    fireEvent.change(screen.getByLabelText(/Credentials passphrase/), { target: { value: 'x' } });
    expect(btn).toBeEnabled();
  });

  it('degrades to input-only when /secrets fails — no picker, create still possible', async () => {
    apiFns.secrets.mockRejectedValue(new Error('403 forbidden'));
    await renderPageAndWait();
    await enableSecretsSection();
    await waitFor(() => expect(apiFns.secrets).toHaveBeenCalled());
    await waitFor(() => expect(screen.queryByLabelText('Passphrase secret')).toBeNull());
    fireEvent.change(screen.getByLabelText(/Credentials passphrase/), { target: { value: 'fallback-pass' } });
    expect(createButton()).toBeEnabled();
    const body = await clickCreateAndBody();
    expect(body.secretsPassphrase).toBe('fallback-pass');
    expect(body.secretsPassphraseSecretId).toBeUndefined();
    expect(body).not.toHaveProperty('passphrase');
  });

  it('shows the UNM-secret help text whenever the secrets section is included (ruling #26)', async () => {
    await renderPageAndWait();
    await enableSecretsSection();
    expect(await screen.findByText(/Stored as a UNM secret \(find it on the Secrets page\)/)).toBeTruthy();
    expect(screen.queryByText(/NOT stored anywhere/)).toBeNull();
    // Also true in degraded (input-only) mode.
    cleanup();
    apiFns.secrets.mockRejectedValue(new Error('403 forbidden'));
    await renderPageAndWait();
    await enableSecretsSection();
    expect(await screen.findByText(/Stored as a UNM secret \(find it on the Secrets page\)/)).toBeTruthy();
    expect(screen.queryByText(/NOT stored anywhere/)).toBeNull();
  });
});