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
 * - Task 10 (backup retention + passphrase picker): the retention-policy
 *   select (enabled policies only, pinned "name (Xd · keep N/producer)" label
 *   format, '' clears the binding), and the backup-passphrase secret picker
 *   (lists backupPassphrase + legacy automation_backup_passphrase secrets and
 *   excludes other types; selecting one binds secretsPassphraseSecretId and
 *   clears the transient; "＋ Create new…" reveals the transient input; an
 *   api.secrets failure degrades to the bare transient input alone).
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
      // Task 10: defaults mirror the degraded states — an empty policy list and
      // a 403 on /secrets (users without secrets:read) keep the pre-Task-10
      // suites on the bare-passphrase-input path; each suite overrides below.
      listRetentionPolicies: vi.fn().mockResolvedValue({ policies: [] }),
      secrets: vi.fn().mockRejectedValue(new Error('403')),
      createAutomation: vi.fn().mockResolvedValue({ id: 'auto-1' }),
      updateAutomation: vi.fn().mockResolvedValue({}),
    },
  };
});

const apiMock = api as unknown as {
  repoFileProviders: ReturnType<typeof vi.fn>;
  backupMeta: ReturnType<typeof vi.fn>;
  listRetentionPolicies: ReturnType<typeof vi.fn>;
  secrets: ReturnType<typeof vi.fn>;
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

/** Task 10 fixtures — retention policies (one DISABLED: must not be offered)
 * and the secret list carrying both backup-passphrase types plus a foreign
 * type that the picker must exclude. */
const retentionFixture = {
  policies: [
    { id: 'rp-1', name: '90-day standard', maxAgeDays: 90, keepLatestPerDevice: 3, enabled: true, createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z' },
    { id: 'rp-2', name: 'Ageless keep-latest', maxAgeDays: null, keepLatestPerDevice: null, enabled: true, createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z' },
    { id: 'rp-off', name: 'Retired policy', maxAgeDays: 30, keepLatestPerDevice: 1, enabled: false, createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z' },
  ],
};

const secretsFixture = [
  { id: 'sec-bp', label: 'Nightly backup passphrase', type: 'backupPassphrase', username: '', createdAt: '2026-01-01T00:00:00Z' },
  { id: 'sec-legacy', label: 'Legacy automation passphrase', type: 'automation_backup_passphrase', username: '', createdAt: '2026-01-01T00:00:00Z' },
  { id: 'sec-other', label: 'Router SSH credential', type: 'sshPassword', username: 'admin', createdAt: '2026-01-01T00:00:00Z' },
];

const secretsBlock = (): AutomationDraft['actions'] => [{
  id: 'a-bak', type: 'internal', kind: 'backup', preset: 'config',
  sections: ['identity', 'secrets'],
}];

describe('RuleBuilderDialog — Task 10: retention select + passphrase secret picker', () => {
  beforeEach(() => {
    apiMock.backupMeta.mockResolvedValue(backupMetaFixture);
    apiMock.repoFileProviders.mockResolvedValue(providersFixture);
    apiMock.listRetentionPolicies.mockResolvedValue(retentionFixture);
    apiMock.secrets.mockRejectedValue(new Error('403'));
  });

  it('retention select offers enabled policies only, in the pinned "name (Xd · keep N/producer)" format', async () => {
    renderBuilder();
    // First await targets data-dependent content — the pinned policy label only
    // exists once GET /files/retention-policies lands (house rule).
    expect(await screen.findByRole('option', { name: '90-day standard (90d · keep 3/producer)' })).toBeInTheDocument();
    expect(screen.getByLabelText(/^retention policy/i)).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'Ageless keep-latest (no age · keep ∞/producer)' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'No policy (keep forever)' })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /Retired policy/ })).not.toBeInTheDocument();
  });

  it('selecting a policy writes retentionPolicyId into the saved action block', async () => {
    const user = userEvent.setup();
    renderBuilder();
    await screen.findByRole('option', { name: '90-day standard (90d · keep 3/producer)' });
    await user.selectOptions(screen.getByLabelText(/^retention policy/i), 'rp-1');
    await user.click(saveButton());
    await waitFor(() => expect(apiMock.createAutomation).toHaveBeenCalledTimes(1));
    const draft = apiMock.createAutomation.mock.calls[0][0] as AutomationDraft;
    expect((draft.actions[0] as AutomationInternalAction).retentionPolicyId).toBe('rp-1');
  });

  it('selecting "No policy (keep forever)" clears the retentionPolicyId', async () => {
    const user = userEvent.setup();
    renderBuilder([{ id: 'a-bak', type: 'internal', kind: 'backup', preset: 'config', retentionPolicyId: 'rp-1' }]);
    await screen.findByRole('option', { name: '90-day standard (90d · keep 3/producer)' });
    const select = screen.getByLabelText(/^retention policy/i) as HTMLSelectElement;
    expect(select.value).toBe('rp-1');
    await user.selectOptions(select, '');
    await user.click(saveButton());
    await waitFor(() => expect(apiMock.createAutomation).toHaveBeenCalledTimes(1));
    const draft = apiMock.createAutomation.mock.calls[0][0] as AutomationDraft;
    expect((draft.actions[0] as AutomationInternalAction).retentionPolicyId).toBeUndefined();
  });

  it('renders a stale-marker option when the bound policy is no longer enabled (I1)', async () => {
    // A backup bound to the DISABLED 'rp-off' policy: the enabled-only map
    // would leave a blank select (the binding invisible, silently clearable).
    // House rule (same component's staleProviderId, SchemaForm.test.tsx):
    // render a stale extra option with the bound id + " (not enabled)".
    renderBuilder([{ id: 'a-bak', type: 'internal', kind: 'backup', preset: 'config', retentionPolicyId: 'rp-off' }]);
    // First await targets data-dependent content — the stale marker only
    // exists once GET /files/retention-policies lands (house rule).
    await screen.findByRole('option', { name: '90-day standard (90d · keep 3/producer)' });
    const select = screen.getByLabelText(/^retention policy/i) as HTMLSelectElement;
    expect(select.value).toBe('rp-off');
    const stale = Array.from(select.options).find((o) => o.value === 'rp-off');
    expect(stale).toBeDefined();
    expect(stale?.textContent).toContain('rp-off');
    expect(stale?.textContent).toContain('(not enabled)');
  });

  it('passphrase picker lists backup-passphrase secrets (current + legacy) and excludes other types', async () => {
    apiMock.secrets.mockResolvedValue(secretsFixture);
    renderBuilder(secretsBlock());
    // First await targets data-dependent content — the picker options only exist
    // once GET /secrets lands (house rule).
    expect(await screen.findByRole('option', { name: /Nightly backup passphrase/ })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: /Legacy automation passphrase/ })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /Router SSH credential/ })).not.toBeInTheDocument();
    expect(screen.getByRole('option', { name: /Select an existing secret/ })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: /Create new/ })).toBeInTheDocument();
  });

  it('selecting an existing secret binds secretsPassphraseSecretId and clears the transient', async () => {
    const user = userEvent.setup();
    apiMock.secrets.mockResolvedValue(secretsFixture);
    renderBuilder(secretsBlock());
    await screen.findByRole('option', { name: /Nightly backup passphrase/ });
    const picker = screen.getByLabelText(/^passphrase secret/i) as HTMLSelectElement;
    // Route through "Create new…" so a transient exists, then rebind to the
    // stored secret — the typed passphrase must not ride along into the draft.
    // ('__new__' mirrors CREATE_NEW_SECRET_OPTION in RuleBuilderDialog.tsx.)
    await user.selectOptions(picker, '__new__');
    await user.type(screen.getByPlaceholderText('Required'), 'hunter2');
    await user.selectOptions(picker, 'sec-bp');
    const bound = await screen.findByPlaceholderText(/leave blank to keep/);
    expect(bound).toHaveValue('');
    await user.click(saveButton());
    await waitFor(() => expect(apiMock.createAutomation).toHaveBeenCalledTimes(1));
    const draft = apiMock.createAutomation.mock.calls[0][0] as AutomationDraft;
    const action = draft.actions[0] as AutomationInternalAction;
    expect(action.secretsPassphraseSecretId).toBe('sec-bp');
    expect(action.secretsPassphrase).toBeUndefined();
  });

  it('"＋ Create new…" reveals the transient password input in picker mode', async () => {
    const user = userEvent.setup();
    apiMock.secrets.mockResolvedValue(secretsFixture);
    renderBuilder(secretsBlock());
    await screen.findByRole('option', { name: /Nightly backup passphrase/ });
    // Picker mode with nothing chosen yet — no transient input on screen.
    expect(screen.queryByPlaceholderText('Required')).not.toBeInTheDocument();
    expect(screen.getByLabelText(/^passphrase secret/i)).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText(/^passphrase secret/i), '__new__');
    const pw = screen.getByPlaceholderText('Required') as HTMLInputElement;
    expect(pw.type).toBe('password');
    expect(pw).toHaveAttribute('autocomplete', 'new-password');
  });

  it('api.secrets failure degrades to the bare transient input alone — no picker, no crash', async () => {
    const user = userEvent.setup();
    apiMock.secrets.mockRejectedValue(new Error('403'));
    renderBuilder(secretsBlock());
    // Settle point: the secrets query must have run (and failed) before the
    // degraded shape is asserted — input-only, picker gone, editor usable.
    await waitFor(() => expect(api.secrets).toHaveBeenCalled());
    expect(screen.queryByLabelText(/^passphrase secret/i)).not.toBeInTheDocument();
    const pw = screen.getByPlaceholderText('Required') as HTMLInputElement;
    expect(pw.type).toBe('password');
    await user.type(pw, 'hunter2');
    expect(saveButton()).not.toBeDisabled();
  });
});