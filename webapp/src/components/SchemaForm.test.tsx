// @vitest-environment jsdom
/**
 * SchemaForm dynamic-options test — the `dynamicOptions` markers that render
 * live-fed pickers instead of static inputs:
 *
 *   - 'fileRepoProviders': provider select fed from GET /files/providers
 *     (react-query key ['repoFileProviders']), offline providers disabled,
 *     a stale-id option, an empty/error hint, ''→undefined normalization.
 *   - 'retentionPolicies': policy select fed from GET /files/retention-
 *     policies (shared react-query key ['retentionPolicies']), disabled
 *     policies marked `(disabled)` but STILL selectable (the API accepts
 *     them — explicit beats default), a stale-id `(not found)` option, an
 *     empty/error hint, ''→undefined normalization.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { SchemaForm } from './SchemaForm';
import type { InputSchema } from '../api/client';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    repoFileProviders: vi.fn(),
    listRetentionPolicies: vi.fn(),
  };
  return { ...actual, api: apiMock };
});

import { api } from '../api/client';
const apiMock = api as unknown as {
  repoFileProviders: ReturnType<typeof vi.fn>;
  listRetentionPolicies: ReturnType<typeof vi.fn>;
};

const providerSchema: InputSchema = {
  providerId: { type: 'string', dynamicOptions: 'fileRepoProviders', label: 'File-repo instance' },
};

const providersFixture = {
  providers: [
    { id: 'p1', name: 'Site A', endpoint: 'nfs://placeholder-a', online: true },
    { id: 'p2', name: 'Site B', endpoint: 'nfs://placeholder-b', online: false },
  ],
  defaultProviderId: 'p1',
};

const retentionSchema: InputSchema = {
  retentionPolicyId: { type: 'string', dynamicOptions: 'retentionPolicies', label: 'Retention policy' },
};

const policiesFixture = {
  policies: [
    { id: 'pol1', name: 'Keep 30 days', maxAgeDays: 30, keepLatestPerDevice: null, enabled: true },
    { id: 'pol2', name: 'Keep 5 per device', maxAgeDays: null, keepLatestPerDevice: 5, enabled: false },
  ],
};

function renderForm(schema: InputSchema, initial: Record<string, unknown> = {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const onChange = vi.fn();
  const result = render(
    <QueryClientProvider client={qc}>
      <SchemaForm schema={schema} values={initial} onChange={onChange} />
    </QueryClientProvider>,
  );
  return { ...result, onChange };
}

describe('SchemaForm — dynamicOptions: fileRepoProviders', () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('renders a provider select with the system-default entry, offline providers disabled', async () => {
    apiMock.repoFileProviders.mockResolvedValue(providersFixture);
    renderForm(providerSchema);
    await waitFor(() => expect(screen.getByText('Site A — default')).toBeInTheDocument());

    const select = screen.getByRole('combobox') as HTMLSelectElement;
    const byId = (id: string) => Array.from(select.options).find((o) => o.value === id);
    // the '' option is the plain system-default entry (no conditional suffix)
    expect(select.options[0].value).toBe('');
    expect(select.options[0].textContent).toBe('System default');
    // the default provider's OWN option carries the "— default" marker
    expect(byId('p1')?.textContent).toBe('Site A — default');
    expect(byId('p1')?.disabled).toBe(false);
    // offline provider is rendered but DISABLED (no default marker — not the default)
    const p2 = byId('p2');
    expect(p2?.textContent).toBe('Site B (offline)');
    expect(p2?.disabled).toBe(true);
  });

  it('normalizes the empty selection to undefined via onChange', async () => {
    apiMock.repoFileProviders.mockResolvedValue(providersFixture);
    const { onChange } = renderForm(providerSchema, { providerId: 'p1' });
    // wait on data-dependent content first — the Loading… select is also a
    // combobox and would resolve the waitFor before the query lands
    await waitFor(() => expect(screen.getByText('Site A — default')).toBeInTheDocument());
    const select = screen.getByRole('combobox') as HTMLSelectElement;
    expect(select.value).toBe('p1');

    await userEvent.selectOptions(select, '');
    expect(onChange).toHaveBeenCalledWith({ providerId: undefined });
  });

  it('pre-selects a stale (unregistered) value and shows it as an extra option', async () => {
    apiMock.repoFileProviders.mockResolvedValue(providersFixture);
    renderForm(providerSchema, { providerId: 'gone-99' });
    await waitFor(() => expect(screen.getByText('Site A — default')).toBeInTheDocument());
    const select = screen.getByRole('combobox') as HTMLSelectElement;
    expect(select.value).toBe('gone-99');
    const stale = Array.from(select.options).find((o) => o.value === 'gone-99');
    expect(stale?.textContent).toContain('gone-99');
    expect(stale?.textContent).toContain('not registered');
  });

  it('renders the disabled hint and no select when the provider list is empty', async () => {
    apiMock.repoFileProviders.mockResolvedValue({ providers: [], defaultProviderId: null });
    const { onChange } = renderForm(providerSchema);
    await waitFor(() =>
      expect(screen.getByText('No file-repo instances registered — the system default is used.')).toBeInTheDocument(),
    );
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
    expect(onChange).not.toHaveBeenCalled();
  });

  it('renders the disabled hint when the provider fetch rejects', async () => {
    apiMock.repoFileProviders.mockRejectedValue(new Error('network down'));
    renderForm(providerSchema);
    await waitFor(() =>
      expect(screen.getByText('No file-repo instances registered — the system default is used.')).toBeInTheDocument(),
    );
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
  });

  it('still renders a text input for a plain string property (regression guard)', () => {
    renderForm({ hostname: { type: 'string', label: 'Hostname' } });
    const input = screen.getByLabelText('Hostname') as HTMLInputElement;
    expect(input).toBeInTheDocument();
    expect(input.type).toBe('text');
  });
});

describe('SchemaForm — dynamicOptions: retentionPolicies', () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('renders a policy select with the system-default entry; disabled policies marked but still selectable', async () => {
    apiMock.listRetentionPolicies.mockResolvedValue(policiesFixture);
    renderForm(retentionSchema);
    await waitFor(() => expect(screen.getByText('Keep 30 days — 30d max age')).toBeInTheDocument());

    const select = screen.getByRole('combobox') as HTMLSelectElement;
    const byId = (id: string) => Array.from(select.options).find((o) => o.value === id);
    // the '' option is the plain system-default entry
    expect(select.options[0].value).toBe('');
    expect(select.options[0].textContent).toBe('System default');
    // enabled policy: name + compact enforcement summary
    expect(byId('pol1')?.textContent).toBe('Keep 30 days — 30d max age');
    // disabled policy: rendered WITH the marker but STILL selectable — the
    // API accepts disabled policies (explicit beats default); enforcement
    // simply won't run until it's re-enabled.
    const pol2 = byId('pol2');
    expect(pol2?.textContent).toBe('Keep 5 per device (disabled) — keep 5 per device');
    expect(pol2?.disabled).toBe(false);
  });

  it('normalizes the empty selection to undefined via onChange', async () => {
    apiMock.listRetentionPolicies.mockResolvedValue(policiesFixture);
    const { onChange } = renderForm(retentionSchema, { retentionPolicyId: 'pol1' });
    await waitFor(() => expect(screen.getByText('Keep 30 days — 30d max age')).toBeInTheDocument());
    const select = screen.getByRole('combobox') as HTMLSelectElement;
    expect(select.value).toBe('pol1');

    await userEvent.selectOptions(select, '');
    expect(onChange).toHaveBeenCalledWith({ retentionPolicyId: undefined });
  });

  it('pre-selects a stale (not-found) value and shows it as an extra option', async () => {
    apiMock.listRetentionPolicies.mockResolvedValue(policiesFixture);
    renderForm(retentionSchema, { retentionPolicyId: 'pol-gone' });
    await waitFor(() => expect(screen.getByText('Keep 30 days — 30d max age')).toBeInTheDocument());
    const select = screen.getByRole('combobox') as HTMLSelectElement;
    expect(select.value).toBe('pol-gone');
    const stale = Array.from(select.options).find((o) => o.value === 'pol-gone');
    expect(stale?.textContent).toContain('pol-gone');
    expect(stale?.textContent).toContain('not found');
  });

  it('renders the disabled hint and no select when the policy list is empty', async () => {
    apiMock.listRetentionPolicies.mockResolvedValue({ policies: [] });
    const { onChange } = renderForm(retentionSchema);
    await waitFor(() =>
      expect(screen.getByText('No retention policies defined — the system default is used.')).toBeInTheDocument(),
    );
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
    expect(onChange).not.toHaveBeenCalled();
  });

  it('renders the disabled hint when the policy fetch rejects', async () => {
    apiMock.listRetentionPolicies.mockRejectedValue(new Error('network down'));
    renderForm(retentionSchema);
    await waitFor(() =>
      expect(screen.getByText('No retention policies defined — the system default is used.')).toBeInTheDocument(),
    );
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
  });
});
