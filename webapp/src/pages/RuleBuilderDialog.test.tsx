// @vitest-environment jsdom
/**
 * Page-level test for the RuleBuilderDialog log trigger source select
 * (Plan 4a Task 6): the 'app' source option round-trips — selecting
 * "Application log" sets source 'app' and drops the host-plugin filter
 * (pluginId only exists for plugin sources; the existing handler already
 * clears it for non-plugin sources).
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import RuleBuilderDialog from './RuleBuilderDialog';
import type { AutomationDraft } from '../api/client';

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
    },
    ApiError: actual.ApiError,
  };
});

afterEach(() => cleanup());

const draft: Pick<AutomationDraft, 'name' | 'description' | 'enabled' | 'triggers' | 'actions' | 'cooldownSec'> = {
  name: 'app-log alert',
  description: '',
  enabled: true,
  triggers: [{ id: 't-log-1', type: 'log', source: 'plugin', pluginId: 'p-1', pattern: 'failed' }],
  actions: [{ id: 'a-1', type: 'notification', severity: 'warning', titleTemplate: 'x', messageTemplate: 'y' }],
  cooldownSec: 0,
};

function renderDialog() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <RuleBuilderDialog existing={null} initialDraft={draft} onClose={() => {}} onSaved={() => {}} />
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