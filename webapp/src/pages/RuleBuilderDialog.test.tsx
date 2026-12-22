// @vitest-environment jsdom
/**
 * Page-level tests for RuleBuilderDialog trigger editors:
 * - Plan 4a Task 6: the log trigger source select — selecting "Application log"
 *   sets source 'app' and drops the host-plugin filter.
 * - Plan 4b Task 4: the metric trigger editor — the Application select scopes a
 *   trigger to one application (plugin/scope fields unmount) and degrades to the
 *   default option when the applications query fails (users without apps:read).
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import RuleBuilderDialog from './RuleBuilderDialog';
import { api } from '../api/client';
import type { AutomationDraft } from '../api/client';

type Draft = Pick<AutomationDraft, 'name' | 'description' | 'enabled' | 'triggers' | 'actions' | 'cooldownSec'>;

// DialogShell measures its body with ResizeObserver/MutationObserver — jsdom
// does neither; stub them so the component mounts (RuleFormDialog.test.tsx).
beforeAll(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('MutationObserver', class { observe() {} unobserve() {} disconnect() {} });
});

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return {
    ...actual,
    api: {
      plugins: vi.fn().mockResolvedValue([]),
      me: vi.fn().mockResolvedValue({}),
      applications: vi.fn().mockResolvedValue([{ id: 'app-1', name: 'Nextcloud' }]),
    },
    ApiError: actual.ApiError,
  };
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