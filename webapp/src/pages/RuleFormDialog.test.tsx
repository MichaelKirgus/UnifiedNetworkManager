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

// --- Phase 2: OpenWrt + netcup-scp through the same (vendor-agnostic) dialog --

const openwrtDevices = [
  { id: 'dev-ow', name: 'fw-openwrt', pluginId: 'openwrt', pluginName: 'OpenWrt' },
];

const openwrtAddEntry: CatalogEntry = {
  id: 'firewall.rule.add',
  label: 'Add firewall rule',
  riskLevel: 'write',
  inputSchema: {
    description: { type: 'string', required: true, label: 'description' },
    enabled: { type: 'boolean', label: 'enabled', default: true },
    action: { type: 'string', enum: ['allow', 'deny', 'other'], label: 'action', default: 'allow' },
    protocol: { type: 'string', label: 'protocol' },
    scope: { type: 'string', label: 'scope' },
    ipVersion: { type: 'string', enum: ['v4', 'v6', 'both'], label: 'ipVersion' },
  },
};

const openwrtUpdateEntry: CatalogEntry = {
  id: 'firewall.rule.update',
  label: 'Update firewall rule',
  riskLevel: 'write',
  inputSchema: {
    vendorRuleId: { type: 'string', required: true, label: 'vendorRuleId' },
    description: { type: 'string', label: 'description' },
    enabled: { type: 'boolean', label: 'enabled' },
    action: { type: 'string', enum: ['allow', 'deny', 'other'], label: 'action' },
    protocol: { type: 'string', label: 'protocol' },
    sourceIp: { type: 'string', label: 'sourceIp' },
    destIp: { type: 'string', label: 'destIp' },
    sourcePort: { type: 'string', label: 'sourcePort' },
    destPort: { type: 'string', label: 'destPort' },
    scope: { type: 'string', label: 'scope' },
    ipVersion: { type: 'string', enum: ['v4', 'v6', 'both'], label: 'ipVersion' },
  },
};

const openwrtRow: FirewallRuleRow = {
  deviceId: 'dev-ow',
  pluginId: 'openwrt',
  pluginName: 'OpenWrt',
  ruleType: 'filter',
  vendorRuleId: 'fw4:@rule[3]',
  position: 3,
  protocol: 'tcp',
  sourceIp: '10.0.0.0/8',
  destIp: '',
  sourcePort: '',
  destPort: '22',
  action: 'allow',
  enabled: true,
  description: 'allow-ssh',
  scope: 'lan',
  ipVersion: 'v4',
  collectedAt: '2026-12-04T00:00:00Z',
};

describe('RuleFormDialog — OpenWrt (Phase 2)', () => {
  it('add mode: submits validated values for the chosen OpenWrt firewall', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(
      <RuleFormDialog
        devices={openwrtDevices}
        entriesByPlugin={{ openwrt: openwrtAddEntry }}
        defaultDeviceId="dev-ow"
        submitLabel="Add"
        onSubmit={onSubmit}
        onClose={() => {}}
      />,
    );

    expect(screen.getByLabelText(/^firewall/i)).toHaveValue('dev-ow');

    await user.type(screen.getByLabelText(/^description/i), 'allow-ssh');
    await user.type(screen.getByLabelText(/^scope/i), 'lan → wan');
    await user.selectOptions(screen.getByLabelText(/^ipVersion/i), 'v4');
    await user.click(screen.getByRole('button', { name: 'Add' }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    const [values, deviceId] = onSubmit.mock.calls[0];
    expect(deviceId).toBe('dev-ow');
    expect(values).toEqual(expect.objectContaining({
      description: 'allow-ssh',
      scope: 'lan → wan',
      ipVersion: 'v4',
      enabled: true,
      action: 'allow',
    }));
    expect(values).not.toHaveProperty('vendorRuleId');
  });

  it('add mode: requires the description (idempotency key)', async () => {
    const onSubmit = vi.fn();
    render(
      <RuleFormDialog
        devices={openwrtDevices}
        entriesByPlugin={{ openwrt: openwrtAddEntry }}
        defaultDeviceId="dev-ow"
        submitLabel="Add"
        onSubmit={onSubmit}
        onClose={() => {}}
      />,
    );

    await userEvent.setup().click(screen.getByRole('button', { name: 'Add' }));

    expect((await screen.findAllByText('Required')).length).toBeGreaterThanOrEqual(1);
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('edit mode: renders identity as context, prefills the row, and hides vendorRuleId', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(
      <RuleFormDialog
        editRow={openwrtRow}
        updateEntry={openwrtUpdateEntry}
        submitLabel="Save changes"
        onSubmit={onSubmit}
        onClose={() => {}}
      />,
    );

    expect(screen.getByText(/fw4:@rule\[3\]/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^description/i)).toHaveValue('allow-ssh');
    expect(screen.getByLabelText(/^scope/i)).toHaveValue('lan');
    expect(screen.getByLabelText(/^ipVersion/i)).toHaveValue('v4');
    // vendorRuleId is NOT a rendered field.
    expect(screen.queryByLabelText(/vendor rule id/i)).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Save changes' }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    const [values, deviceId] = onSubmit.mock.calls[0];
    expect(deviceId).toBe('dev-ow');
    expect(values).toEqual(expect.objectContaining({
      vendorRuleId: 'fw4:@rule[3]',
      description: 'allow-ssh',
      scope: 'lan',
      ipVersion: 'v4',
      enabled: true,
      action: 'allow',
      protocol: 'tcp',
      sourceIp: '10.0.0.0/8',
      destPort: '22',
    }));
    expect(values).not.toHaveProperty('destIp'); // empty fields stripped
    expect(values).not.toHaveProperty('sourcePort');
  });
});

const scpDevices = [
  { id: 'dev-scp', name: 'account-1', pluginId: 'netcup-scp', pluginName: 'netcup SCP' },
];

const scpAddEntry: CatalogEntry = {
  id: 'firewall.rule.add',
  label: 'Add firewall rule',
  riskLevel: 'write',
  inputSchema: {
    description: { type: 'string', required: true, label: 'description' },
    interfaceMac: { type: 'string', required: true, minLength: 8, maxLength: 23, pattern: '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$', label: 'interfaceMac' },
    enabled: { type: 'boolean', label: 'enabled', default: true },
    action: { type: 'string', enum: ['allow', 'deny'], label: 'action', default: 'allow' },
    protocol: { type: 'string', enum: ['tcp', 'udp', 'icmp', 'icmpv6'], label: 'protocol' },
    sourceIp: { type: 'string', label: 'sourceIp' },
    destIp: { type: 'string', label: 'destIp' },
    sourcePort: { type: 'string', label: 'sourcePort' },
    destPort: { type: 'string', label: 'destPort' },
  },
};

const scpUpdateEntry: CatalogEntry = {
  id: 'firewall.rule.update',
  label: 'Update firewall rule',
  riskLevel: 'write',
  inputSchema: {
    vendorRuleId: { type: 'string', required: true, label: 'vendorRuleId' },
    description: { type: 'string', label: 'description' },
    action: { type: 'string', enum: ['allow', 'deny'], label: 'action' },
    protocol: { type: 'string', enum: ['tcp', 'udp', 'icmp', 'icmpv6'], label: 'protocol' },
    sourceIp: { type: 'string', label: 'sourceIp' },
    destIp: { type: 'string', label: 'destIp' },
    sourcePort: { type: 'string', label: 'sourcePort' },
    destPort: { type: 'string', label: 'destPort' },
  },
};

const scpRow: FirewallRuleRow = {
  deviceId: 'dev-scp',
  pluginId: 'netcup-scp',
  pluginName: 'netcup SCP',
  ruleType: 'filter',
  vendorRuleId: 'scp:42:AA:BB:CC:DD:EE:FF',
  position: 0,
  protocol: 'tcp',
  sourceIp: '10.0.0.0/8',
  destIp: '',
  sourcePort: '',
  destPort: '',
  action: 'allow',
  enabled: true,
  description: 'edge-policy',
  scope: '',
  collectedAt: '2026-12-04T00:00:00Z',
};

describe('RuleFormDialog — netcup-scp (Phase 2)', () => {
  it('add mode: submits validated values with the MAC and description', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(
      <RuleFormDialog
        devices={scpDevices}
        entriesByPlugin={{ 'netcup-scp': scpAddEntry }}
        defaultDeviceId="dev-scp"
        submitLabel="Add"
        onSubmit={onSubmit}
        onClose={() => {}}
      />,
    );

    expect(screen.getByLabelText(/^firewall/i)).toHaveValue('dev-scp');

    await user.type(screen.getByLabelText(/^description/i), 'edge-policy');
    await user.type(screen.getByLabelText(/^interfaceMac/i), 'aa:bb:cc:dd:ee:ff');
    await user.selectOptions(screen.getByLabelText(/^protocol/i), 'udp');
    await user.type(screen.getByLabelText(/^sourceIp/i), '10.0.0.0/8');
    await user.click(screen.getByRole('button', { name: 'Add' }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    const [values, deviceId] = onSubmit.mock.calls[0];
    expect(deviceId).toBe('dev-scp');
    expect(values).toEqual(expect.objectContaining({
      description: 'edge-policy',
      interfaceMac: 'aa:bb:cc:dd:ee:ff',
      protocol: 'udp',
      sourceIp: '10.0.0.0/8',
      enabled: true,
      action: 'allow',
    }));
  });

  it('add mode: rejects a malformed MAC before submit', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn();
    render(
      <RuleFormDialog
        devices={scpDevices}
        entriesByPlugin={{ 'netcup-scp': scpAddEntry }}
        defaultDeviceId="dev-scp"
        submitLabel="Add"
        onSubmit={onSubmit}
        onClose={() => {}}
      />,
    );

    await user.type(screen.getByLabelText(/^description/i), 'edge-policy');
    await user.type(screen.getByLabelText(/^interfaceMac/i), 'not-a-mac');
    await user.click(screen.getByRole('button', { name: 'Add' }));

    expect(await screen.findByText(/Does not match pattern/i)).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('edit mode: identity context, prefill, hidden vendorRuleId rides the payload', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(
      <RuleFormDialog
        editRow={scpRow}
        updateEntry={scpUpdateEntry}
        submitLabel="Save changes"
        onSubmit={onSubmit}
        onClose={() => {}}
      />,
    );

    expect(screen.getByText(/scp:42:AA:BB:CC:DD:EE:FF/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^description/i)).toHaveValue('edge-policy');
    expect(screen.queryByLabelText(/vendor rule id/i)).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Save changes' }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    const [values, deviceId] = onSubmit.mock.calls[0];
    expect(deviceId).toBe('dev-scp');
    expect(values).toEqual(expect.objectContaining({
      vendorRuleId: 'scp:42:AA:BB:CC:DD:EE:FF',
      description: 'edge-policy',
      action: 'allow',
      protocol: 'tcp',
      sourceIp: '10.0.0.0/8',
    }));
  });
});
