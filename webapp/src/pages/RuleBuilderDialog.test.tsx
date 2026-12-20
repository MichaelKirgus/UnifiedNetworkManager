// @vitest-environment jsdom
/**
 * Task 6 — RuleBuilderDialog InternalActionEditor backup destination:
 * a destination select (Local volume / File-repo instance), the provider
 * select fed from GET /files/providers (shared react-query key
 * ['repoFileProviders'], offline instances disabled), and block hygiene:
 * saving keeps destination + providerId in the action block; switching back
 * to local drops providerId.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import RuleBuilderDialog from './RuleBuilderDialog';
import type { AutomationDraft, AutomationInternalAction } from '../api/client';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return {
    ...actual,
    api: {
      plugins: vi.fn().mockResolvedValue([]),
      listReplicationTargets: vi.fn().mockResolvedValue({ targets: [] }),
      previewSchedule: vi.fn().mockResolvedValue({ runs: [] }),
      repoFileProviders: vi.fn(),
      createAutomation: vi.fn().mockResolvedValue({ id: 'auto-1' }),
      updateAutomation: vi.fn().mockResolvedValue({}),
    },
  };
});

import { api } from '../api/client';
const apiMock = api as unknown as {
  repoFileProviders: ReturnType<typeof vi.fn>;
  createAutomation: ReturnType<typeof vi.fn>;
};

// DialogShell measures its body with ResizeObserver/MutationObserver — jsdom
// does neither; stub them so the component mounts (house pattern from
// RuleFormDialog.test.tsx).
beforeAll(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('MutationObserver', class { observe() {} unobserve() {} disconnect() {} });
});

afterEach(cleanup);

/** Benign placeholder fixtures — same shape as SchemaForm.test.tsx. */
const providersFixture = {
  providers: [
    { id: 'p-1', name: 'Site A', endpoint: 'nfs://placeholder-a', online: true },
    { id: 'p-2', name: 'Site B', endpoint: 'nfs://placeholder-b', online: false },
  ],
  defaultProviderId: 'p-1',
};

function renderBuilder() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const actions: AutomationDraft['actions'] = [{ id: 'a-bak', type: 'internal', kind: 'backup', preset: 'config' }];
  return render(
    <QueryClientProvider client={qc}>
      <RuleBuilderDialog
        existing={null}
        initialDraft={{
          name: 'Nightly backup',
          description: null,
          enabled: true,
          triggers: [{ id: 't1', type: 'schedule', schedule: { kind: 'interval', everyMinutes: 1440 } }],
          actions,
          cooldownSec: 0,
        }}
        onClose={() => {}}
        onSaved={() => {}}
      />
    </QueryClientProvider>,
  );
}

const destinationSelect = () => screen.getByLabelText(/^destination/i) as HTMLSelectElement;
const providerSelect = () => screen.getByLabelText(/file-repo instance/i) as HTMLSelectElement;

describe('RuleBuilderDialog — internal backup destination', () => {
  it('defaults to the local volume: no provider select, local hint shown', () => {
    apiMock.repoFileProviders.mockResolvedValue(providersFixture);
    renderBuilder();

    expect(destinationSelect().value).toBe('local');
    expect(screen.queryByLabelText(/file-repo instance/i)).not.toBeInTheDocument();
    expect(screen.getByText(/Stored on the local volume/i)).toBeInTheDocument();
  });

  it('choosing repo reveals the provider select with offline instances disabled', async () => {
    const user = userEvent.setup();
    apiMock.repoFileProviders.mockResolvedValue(providersFixture);
    renderBuilder();

    await user.selectOptions(destinationSelect(), 'repo');
    await waitFor(() => expect(screen.getByText('Site A')).toBeInTheDocument());

    const select = providerSelect();
    const byId = (id: string) => Array.from(select.options).find((o) => o.value === id);
    expect(byId('p-1')?.disabled).toBe(false);
    expect(byId('p-2')?.textContent).toBe('Site B (offline)');
    expect(byId('p-2')?.disabled).toBe(true);
    // destination-aware hint replaces the static local-volume text
    expect(screen.getByText(/Stored on the selected file-repo instance/i)).toBeInTheDocument();
    expect(screen.queryByText(/Stored on the local volume/i)).not.toBeInTheDocument();
  });

  it('saving keeps destination + providerId in the action block', async () => {
    const user = userEvent.setup();
    apiMock.repoFileProviders.mockResolvedValue(providersFixture);
    renderBuilder();

    await user.selectOptions(destinationSelect(), 'repo');
    await waitFor(() => expect(screen.getByText('Site A')).toBeInTheDocument());
    await user.selectOptions(providerSelect(), 'p-1');
    await user.click(screen.getByRole('button', { name: 'Create rule' }));

    await waitFor(() => expect(apiMock.createAutomation).toHaveBeenCalledTimes(1));
    const draft = apiMock.createAutomation.mock.calls[0][0] as AutomationDraft;
    expect(draft.actions[0]).toEqual(expect.objectContaining({
      type: 'internal',
      kind: 'backup',
      preset: 'config',
      destination: 'repo',
      providerId: 'p-1',
    }));
  });

  it('switching back to local drops providerId from the block', async () => {
    const user = userEvent.setup();
    apiMock.repoFileProviders.mockResolvedValue(providersFixture);
    renderBuilder();

    await user.selectOptions(destinationSelect(), 'repo');
    await waitFor(() => expect(screen.getByText('Site A')).toBeInTheDocument());
    await user.selectOptions(providerSelect(), 'p-1');
    await user.selectOptions(destinationSelect(), 'local');
    expect(screen.queryByLabelText(/file-repo instance/i)).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Create rule' }));

    await waitFor(() => expect(apiMock.createAutomation).toHaveBeenCalledTimes(1));
    const draft = apiMock.createAutomation.mock.calls[0][0] as AutomationDraft;
    const action = draft.actions[0] as AutomationInternalAction;
    expect(action.destination).toBe('local');
    expect(action.providerId).toBeUndefined();
  });
});