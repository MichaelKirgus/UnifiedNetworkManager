// @vitest-environment jsdom
import { describe, it, expect, vi, beforeAll, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { RuleFormDialog } from './RuleFormDialog';
import type { CatalogEntry, FirewallRuleRow } from '../api/client';

// DialogShell measures its body with ResizeObserver/MutationObserver — jsdom
// does neither; stub them so the component mounts.
beforeAll(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('MutationObserver', class { observe() {} unobserve() {} disconnect() {} });
});

afterEach(cleanup);

const devices = [
  { id: 'dev-1', name: 'fw-a', pluginId: 'opnsense', pluginName: 'OPNsense' },
  { id: 'dev-2', name: 'fw-b', pluginId: 'opnsense', pluginName: 'OPNsense' },
];

const addEntry: CatalogEntry = {
  id: 'firewall.rule.add',
  label: 'Add firewall rule',
  riskLevel: 'write',
  inputSchema: {
    description: { type: 'string', required: true, label: 'description' },
    enabled: { type: 'boolean', label: 'enabled', default: true },
    action: { type: 'string', enum: ['allow', 'deny'], label: 'action' },
    scope: { type: 'string', required: true, enum: ['main'] },
  },
};

const updateEntry: CatalogEntry = {
  id: 'firewall.rule.update',
  label: 'Update firewall rule',
  riskLevel: 'write',
  inputSchema: {
    vendorRuleId: { type: 'string', required: true, label: 'vendorRuleId' },
    description: { type: 'string', label: 'description' },
    enabled: { type: 'boolean', label: 'enabled', default: true },
  },
};

const row: FirewallRuleRow = {
  deviceId: 'dev-1',
  pluginId: 'opnsense',
  pluginName: 'OPNsense',
  ruleType: 'filter',
  vendorRuleId: 'uuid-123',
  position: 0,
  protocol: 'tcp',
  sourceIp: '10.0.0.0/8',
  destIp: '',
  action: 'allow',
  enabled: true,
  description: 'existing rule',
  scope: 'main',
  collectedAt: '2026-12-04T00:00:00Z',
};

describe('RuleFormDialog — add mode', () => {
  it('shows validation errors and does not call onSubmit when the required fields are missing', async () => {
    const onSubmit = vi.fn();
    render(
      <RuleFormDialog
        devices={devices}
        entriesByPlugin={{ opnsense: addEntry }}
        defaultDeviceId="dev-1"
        submitLabel="Add"
        onSubmit={onSubmit}
        onClose={() => {}}
      />,
    );

    await userEvent.setup().click(screen.getByRole('button', { name: 'Add' }));

    expect((await screen.findAllByText('Required')).length).toBeGreaterThanOrEqual(1);
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('submits validated values for the chosen device', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(
      <RuleFormDialog
        devices={devices}
        entriesByPlugin={{ opnsense: addEntry }}
        defaultDeviceId="dev-2"
        submitLabel="Add"
        onSubmit={onSubmit}
        onClose={() => {}}
      />,
    );

    expect(screen.getByLabelText(/^firewall/i)).toHaveValue('dev-2');

    await user.type(screen.getByLabelText(/^description/i), 'my-rule');
    await user.selectOptions(screen.getByLabelText(/^scope/i), 'main');
    await user.click(screen.getByRole('button', { name: 'Add' }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    const [values, deviceId] = onSubmit.mock.calls[0];
    expect(deviceId).toBe('dev-2');
    expect(values).toEqual(
      expect.objectContaining({ description: 'my-rule', scope: 'main', enabled: true, action: 'allow' }),
    );
    // Optional field left empty → stripped from the payload.
    expect(values).not.toHaveProperty('vendorRuleId');
  });
});

describe('RuleFormDialog — edit mode', () => {
  it('renders the identity as read-only context and never exposes it as a form field', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(
      <RuleFormDialog
        editRow={row}
        updateEntry={updateEntry}
        submitLabel="Save changes"
        onSubmit={onSubmit}
        onClose={() => {}}
      />,
    );

    // The identity field is NOT rendered as an input.
    expect(screen.queryByLabelText(/vendor rule id/i)).not.toBeInTheDocument();
    expect(screen.getByText(/uuid-123/)).toBeInTheDocument();
    // Prefilled from the row.
    expect(screen.getByLabelText(/^description/i)).toHaveValue('existing rule');

    await userEvent.setup().click(screen.getByRole('button', { name: 'Save changes' }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    const [values, deviceId] = onSubmit.mock.calls[0];
    // Hidden identity rides along in the payload, not in the form.
    expect(values).toEqual(expect.objectContaining({ vendorRuleId: 'uuid-123', description: 'existing rule', enabled: true }));
    expect(deviceId).toBe('dev-1');
  });

  it('keeps the edit payload minimal — empty optional fields are stripped', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(
      <RuleFormDialog
        editRow={row}
        updateEntry={updateEntry}
        submitLabel="Save changes"
        onSubmit={onSubmit}
        onClose={() => {}}
      />,
    );

    await user.clear(screen.getByLabelText(/^description/i));
    await user.click(screen.getByRole('button', { name: 'Save changes' }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    const [values] = onSubmit.mock.calls[0];
    expect(values).not.toHaveProperty('description'); // stripped, not sent as ''
    expect(values).toEqual(expect.objectContaining({ vendorRuleId: 'uuid-123' }));
  });
});
