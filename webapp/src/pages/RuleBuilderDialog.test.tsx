// @vitest-environment jsdom
/**
 * Page-level tests for RuleBuilderDialog editors (merged add/add — both suites
 * landed on this file independently):
 * - Plan 4a Task 6: the log trigger source select — selecting "Application log"
 *   sets source 'app' and drops the host-plugin filter.
 * - Plan 4b Task 4: the metric trigger editor — the Application select scopes a
 *   trigger to one application (plugin/scope fields unmount) and degrades to the
 *   default option when the applications query fails (users without apps:read).
 * - Task 6 (backups): InternalActionEditor backup destination — a destination
 *   select (Local volume / File-repo instance), the provider select fed from
 *   GET /files/providers (shared react-query key ['repoFileProviders'], offline
 *   instances disabled), and block hygiene: saving keeps destination +
 *   providerId in the action block; switching back to local drops providerId.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import RuleBuilderDialog from './RuleBuilderDialog';
import { api } from '../api/client';
import type { AutomationDraft, AutomationInternalAction } from '../api/client';

type Draft = Pick<AutomationDraft, 'name' | 'description' | 'enabled' | 'triggers' | 'actions' | 'cooldownSec'>;

// Union of both suites' api surfaces — the dialog under test now hosts the
// app-trigger selects (4a/4b) AND the internal-backup destination editor.
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return {
    ...actual,
    api: {
      plugins: vi.fn().mockResolvedValue([]),
      me: vi.fn().mockResolvedValue({}),
      applications: vi.fn().mockResolvedValue([{ id: 'app-1', name: 'Nextcloud' }]),
      listReplicationTargets: vi.fn().mockResolvedValue({ targets: [] }),
      previewSchedule: vi.fn().mockResolvedValue({ runs: [] }),
      repoFileProviders: vi.fn(),
      createAutomation: vi.fn().mockResolvedValue({ id: 'auto-1' }),
      updateAutomation: vi.fn().mockResolvedValue({}),
    },
  };
});

const apiMock = api as unknown as {
  repoFileProviders: ReturnType<typeof vi.fn>;
  createAutomation: ReturnType<typeof vi.fn>;
};

// DialogShell measures its body with ResizeObserver/MutationObserver — jsdom
// does neither; stub them so the component mounts (RuleFormDialog.test.tsx).
beforeAll(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('MutationObserver', class { observe() {} unobserve() {} disconnect() {} });
});

afterEach(() => cleanup());

const draft: Draft = {
  name: 'app-log alert',
  description: '',
  enabled: true,
  triggers: [{ id: 't-log-1', type: 'log', source: 'plugin', pluginId: 'p-1', pattern: 'failed' }],
  actions: [{ id: 'a-1', type: 'notification', severity: 'warning', titleTemplate: 'x', messageTemplate: 'y' }],
  cooldownSec: 0,
};

const metricDraft: Draft = {
  name: 'app cpu',
  description: '',
  enabled: true,
  triggers: [{ id: 't-m1', type: 'metric', metricKey: 'cpu.usage', mode: 'compare', comparator: '>=', value: 90 }],
  actions: [{ id: 'a-1', type: 'notification', severity: 'warning', titleTemplate: 'x', messageTemplate: 'y' }],
  cooldownSec: 0,
};

function renderDialog(d: Draft = draft) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <RuleBuilderDialog existing={null} initialDraft={d} onClose={() => {}} onSaved={() => {}} />
    </QueryClientProvider>,
  );
}

describe('RuleBuilderDialog — log trigger source select', () => {
  it('offers the "Application log" (app) source option', () => {
    renderDialog();
    const select = screen.getByDisplayValue('Plugin logs') as HTMLSelectElement;
    const values = Array.from(select.options).map((o) => o.value);
    expect(values).toContain('app');
  });

  it('selecting "app" sets source app and drops the host-plugin filter', async () => {
    const user = userEvent.setup();
    renderDialog();
    const select = screen.getByDisplayValue('Plugin logs') as HTMLSelectElement;
    await user.selectOptions(select, 'app');
    expect(select).toHaveValue('app');
    // The plugin selector only exists for the plugin source — it must unmount
    // (i.e. pluginId was cleared) once the app source is chosen.
    expect(screen.queryByText('Plugin (optional)')).not.toBeInTheDocument();
  });
});

describe('RuleBuilderDialog — metric trigger application select', () => {
  it('selecting an application scopes the trigger and hides plugin/scope fields', async () => {
    const user = userEvent.setup();
    renderDialog(metricDraft);
    const select = await screen.findByDisplayValue('Device telemetry (no application)');
    // Options are query-driven — the fetched application shows up.
    expect(await screen.findByRole('option', { name: 'Nextcloud' })).toBeInTheDocument();
    await user.selectOptions(select, 'app-1');
    expect(select).toHaveValue('app-1');
    // App-scoped triggers ignore plugin/scope — both fields must unmount.
    expect(screen.queryByText('Plugin (optional)')).not.toBeInTheDocument();
  });

  it('degrades to the default option when the applications query fails (no apps:read)', async () => {
    vi.mocked(api.applications).mockRejectedValueOnce(new Error('403'));
    renderDialog(metricDraft);
    const select = await screen.findByDisplayValue('Device telemetry (no application)');
    await waitFor(() => expect(api.applications).toHaveBeenCalled());
    // Only the default option remains, and the editor is still usable.
    const values = Array.from((select as HTMLSelectElement).options).map((o) => o.value);
    expect(values).toEqual(['']);
    expect(screen.getByText('Metric key')).toBeInTheDocument();
  });
});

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