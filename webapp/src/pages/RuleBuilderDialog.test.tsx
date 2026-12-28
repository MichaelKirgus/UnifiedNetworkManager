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
 * - Task 5 (automation-backup migration): section checkboxes from GET
 *   /backups/meta (shared key ['backupMeta']), preset→bundle loading, the
 *   secrets checkbox + write-only passphrase input, the archive-name template
 *   input, client-side pre-validation gating Save with visible reasons, and
 *   the transient passphrase lifecycle (sent once, cleared after save).
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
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
      backupMeta: vi.fn(),
      createAutomation: vi.fn().mockResolvedValue({ id: 'auto-1' }),
      updateAutomation: vi.fn().mockResolvedValue({}),
    },
  };
});

const apiMock = api as unknown as {
  repoFileProviders: ReturnType<typeof vi.fn>;
  backupMeta: ReturnType<typeof vi.fn>;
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

function renderBuilder(actions?: AutomationDraft['actions']) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const acts: AutomationDraft['actions'] = actions ?? [{ id: 'a-bak', type: 'internal', kind: 'backup', preset: 'config' }];
  return render(
    <QueryClientProvider client={qc}>
      <RuleBuilderDialog
        existing={null}
        initialDraft={{
          name: 'Nightly backup',
          description: null,
          enabled: true,
          triggers: [{ id: 't1', type: 'schedule', schedule: { kind: 'interval', everyMinutes: 1440 } }],
          actions: acts,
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

/** GET /backups/meta fixture — small but structurally real (secrets in no preset). */
const backupMetaFixture = {
  sections: [
    { key: 'identity', tables: ['users', 'roles'] },
    { key: 'settings', tables: ['system_settings'] },
    { key: 'plans', tables: ['plans', 'plan_steps'] },
    { key: 'secrets', tables: [] },
  ],
  presets: {
    config: ['identity', 'settings'],
    planned: ['plans'],
    all: ['identity', 'settings', 'plans'],
  },
  excludedTables: [],
};

const presetSelect = () => screen.getByLabelText(/^preset$/i) as HTMLSelectElement;
const saveButton = () => screen.getByRole('button', { name: 'Create rule' });

describe('RuleBuilderDialog — backup sections, passphrase, name template', () => {
  beforeEach(() => {
    apiMock.backupMeta.mockResolvedValue(backupMetaFixture);
    apiMock.repoFileProviders.mockResolvedValue(providersFixture);
  });

  it('renders section checkboxes from backupMeta with the preset bundle checked + override hint', async () => {
    renderBuilder();
    // First await targets data-dependent content (checkboxes only exist once
    // /backups/meta lands) — house rule for multi-query page tests.
    expect(await screen.findByRole('checkbox', { name: /^identity/ })).toBeChecked();
    expect(screen.getByRole('checkbox', { name: /^settings/ })).toBeChecked();
    expect(screen.getByRole('checkbox', { name: /^plans/ })).not.toBeChecked();
    expect(screen.getByRole('checkbox', { name: /^secrets/ })).not.toBeChecked();
    expect(screen.getByText(/explicit sections override the preset/i)).toBeInTheDocument();
  });

  it('choosing a preset loads its bundle into the section checkboxes', async () => {
    const user = userEvent.setup();
    renderBuilder();
    expect(await screen.findByRole('checkbox', { name: /^plans/ })).not.toBeChecked();
    await user.selectOptions(presetSelect(), 'planned');
    expect(screen.getByRole('checkbox', { name: /^plans/ })).toBeChecked();
    expect(screen.getByRole('checkbox', { name: /^identity/ })).not.toBeChecked();
  });

  it('toggling a checkbox edits sections explicitly (materializes the effective set)', async () => {
    const user = userEvent.setup();
    renderBuilder();
    await screen.findByRole('checkbox', { name: /^identity/ });
    await user.click(screen.getByRole('checkbox', { name: /^plans/ }));
    // identity+settings (the config bundle) stay checked; plans joins explicitly.
    expect(screen.getByRole('checkbox', { name: /^identity/ })).toBeChecked();
    expect(screen.getByRole('checkbox', { name: /^plans/ })).toBeChecked();
    await user.click(screen.getByRole('button', { name: 'Create rule' }));
    await waitFor(() => expect(apiMock.createAutomation).toHaveBeenCalledTimes(1));
    const draft = apiMock.createAutomation.mock.calls[0][0] as AutomationDraft;
    const action = draft.actions[0] as AutomationInternalAction;
    expect(action.sections).toEqual(expect.arrayContaining(['identity', 'settings', 'plans']));
  });

  it('checking secrets reveals the write-only passphrase input and gates Save until set', async () => {
    const user = userEvent.setup();
    renderBuilder();
    await screen.findByRole('checkbox', { name: /^secrets/ });
    expect(saveButton()).not.toBeDisabled();

    await user.click(screen.getByRole('checkbox', { name: /^secrets/ }));
    const pw = screen.getByPlaceholderText('Required') as HTMLInputElement;
    expect(pw.type).toBe('password');
    // Save disabled with a VISIBLE reason (no dead-end disabled button).
    expect(saveButton()).toBeDisabled();
    expect(screen.getByText(/secrets section needs a passphrase/i)).toBeInTheDocument();

    await user.type(pw, 'hunter2');
    expect(saveButton()).not.toBeDisabled();
    expect(screen.queryByText(/secrets section needs a passphrase/i)).not.toBeInTheDocument();
  });

  it('a typed passphrase is sent as the transient secretsPassphrase, then cleared after save', async () => {
    const user = userEvent.setup();
    renderBuilder();
    await screen.findByRole('checkbox', { name: /^secrets/ });
    await user.click(screen.getByRole('checkbox', { name: /^secrets/ }));
    await user.type(screen.getByPlaceholderText('Required'), 'hunter2');
    await user.click(saveButton());

    await waitFor(() => expect(apiMock.createAutomation).toHaveBeenCalledTimes(1));
    const draft = apiMock.createAutomation.mock.calls[0][0] as AutomationDraft;
    const action = draft.actions[0] as AutomationInternalAction;
    expect(action.secretsPassphrase).toBe('hunter2');
    expect(action.sections).toContain('secrets');
    // Cleared from editor state after a successful send — the plaintext never lingers.
    await waitFor(() => expect(screen.getByPlaceholderText('Required')).toHaveValue(''));
  });

  it('a bound passphrase secret shows "Set — leave blank to keep" and keeps Save enabled', async () => {
    renderBuilder([{
      id: 'a-bak', type: 'internal', kind: 'backup', preset: 'config',
      sections: ['identity', 'secrets'], secretsPassphraseSecretId: 'sec-1',
    }]);
    const pw = await screen.findByPlaceholderText('Set — leave blank to keep');
    expect((pw as HTMLInputElement).type).toBe('password');
    expect(saveButton()).not.toBeDisabled();
  });

  it('repo destination without a file-repo instance disables Save with a visible reason', async () => {
    const user = userEvent.setup();
    renderBuilder();
    await screen.findByRole('checkbox', { name: /^identity/ });
    await user.selectOptions(destinationSelect(), 'repo');
    await waitFor(() => expect(screen.getByText('Site A')).toBeInTheDocument());
    expect(saveButton()).toBeDisabled();
    expect(screen.getByText(/pick a file-repo instance/i)).toBeInTheDocument();
    await user.selectOptions(providerSelect(), 'p-1');
    expect(saveButton()).not.toBeDisabled();
  });

  it('name template input sends the value and shows the token hint', async () => {
    const user = userEvent.setup();
    renderBuilder();
    await screen.findByRole('checkbox', { name: /^identity/ });
    const input = screen.getByLabelText(/archive name template/i) as HTMLInputElement;
    expect(screen.getByText(/\{\{run\.at\}\}/)).toBeInTheDocument();
    // fireEvent.change — userEvent.type() would interpret `{{` as key syntax,
    // not literal text (and v14 paste() relies on execCommand, which jsdom lacks).
    fireEvent.change(input, { target: { value: 'unm-{{run.at}}' } });
    await user.click(saveButton());
    await waitFor(() => expect(apiMock.createAutomation).toHaveBeenCalledTimes(1));
    const draft = apiMock.createAutomation.mock.calls[0][0] as AutomationDraft;
    expect((draft.actions[0] as AutomationInternalAction).nameTemplate).toBe('unm-{{run.at}}');
  });
});