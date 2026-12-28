// @vitest-environment jsdom
/**
 * OptionForm string-widget tests — the `multiline` descriptor hint renders a
 * <textarea>, so "one per line" option values (e.g. logSources) can actually
 * contain newlines. Plain string options keep the single-line <input>; closed
 * enum sets keep the combobox even when the hint is present.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { OptionForm } from './OptionForm';
import type { PluginOptionDescriptor, PluginOptionsResponse } from '../api/client';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    devicePluginOptions: vi.fn(),
    pluginOptions: vi.fn(),
    saveDevicePluginSettings: vi.fn(),
    savePluginSettings: vi.fn(),
    resetDevicePluginSettings: vi.fn(),
    resetPluginSettings: vi.fn(),
  };
  return { ...actual, api: apiMock };
});

import { api } from '../api/client';

function mockOptions(options: PluginOptionDescriptor[], effectiveValues: Record<string, unknown> = {}) {
  const resp: PluginOptionsResponse = {
    pluginId: 'test-plugin',
    options,
    values: effectiveValues,
    effectiveValues,
  };
  vi.mocked(api.pluginOptions).mockResolvedValue(resp);
}

function renderForm() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <OptionForm pluginId="test-plugin" />
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('OptionForm string widget selection', () => {
  it('renders a single-line input for a plain string option', async () => {
    mockOptions([{ key: 'name', label: 'Name', type: 'string', default: 'x' }]);
    const { container } = renderForm();
    await waitFor(() => expect(container.querySelector('input[type="text"]')).not.toBeNull());
    expect(container.querySelector('textarea')).toBeNull();
  });

  it('renders a textarea for a multiline string option', async () => {
    mockOptions([
      { key: 'logSources', label: 'Log file sources (one per line)', type: 'string', default: '', multiline: true },
    ]);
    const { container } = renderForm();
    await waitFor(() => expect(container.querySelector('textarea')).not.toBeNull());
    expect(container.querySelector('input[type="text"]')).toBeNull();
  });

  it('preserves newlines typed into the multiline textarea', async () => {
    mockOptions([
      { key: 'logSources', label: 'Log file sources (one per line)', type: 'string', default: '', multiline: true },
    ]);
    const { container } = renderForm();
    await waitFor(() => expect(container.querySelector('textarea')).not.toBeNull());
    const ta = container.querySelector('textarea') as HTMLTextAreaElement;
    await userEvent.type(ta, '/var/log/**/*.log system{Enter}/mnt/npm/**/*.log npm');
    expect(ta.value).toBe('/var/log/**/*.log system\n/mnt/npm/**/*.log npm');
  });

  it('saves the multiline value with newlines intact', async () => {
    mockOptions([
      { key: 'logSources', label: 'Log file sources (one per line)', type: 'string', default: '', multiline: true },
    ]);
    vi.mocked(api.savePluginSettings).mockResolvedValue({} as never);
    const { container } = renderForm();
    await waitFor(() => expect(container.querySelector('textarea')).not.toBeNull());
    const ta = container.querySelector('textarea') as HTMLTextAreaElement;
    await userEvent.type(ta, '/var/log/**/*.log{Enter}/mnt/npm/**/*.log');
    await userEvent.click(screen.getByRole('button', { name: /save/i }));
    await waitFor(() =>
      expect(api.savePluginSettings).toHaveBeenCalledWith(
        'test-plugin',
        expect.objectContaining({ logSources: '/var/log/**/*.log\n/mnt/npm/**/*.log' }),
      ),
    );
  });

  it('keeps the enum combobox for enum options even when multiline is set', async () => {
    mockOptions([
      { key: 'mode', label: 'Mode', type: 'string', default: 'a', enumOptions: ['a', 'b'], multiline: true },
    ]);
    const { container } = renderForm();
    await waitFor(() => expect(container.querySelector('select')).not.toBeNull());
    expect(container.querySelector('textarea')).toBeNull();
  });
});