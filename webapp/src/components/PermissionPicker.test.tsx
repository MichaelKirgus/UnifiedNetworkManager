// @vitest-environment jsdom
/**
 * PermissionPicker component tests — tri-state section checkboxes,
 * select-all/clear semantics, filter behavior, orphan chips.
 * Design: docs/superpowers/specs/2027-01-01-rbac-picker-bulk-select-design.md
 */
import { useState } from 'react';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { PermissionPicker } from './PermissionPicker';
import type { PermissionCatalogItem } from '../auth/permissions';

const catalog: PermissionCatalogItem[] = [
  { id: 'devices:read', description: 'Read devices' },
  { id: 'users:read', description: 'Read users' },
  {
    id: 'devices:reboot',
    description: 'Plugin action permission — declared by npm-plugin (reboot)',
    pluginName: 'npm-plugin',
    actions: ['reboot'],
  },
  {
    id: 'npm:write',
    description: 'Plugin action permission — declared by npm-plugin (write)',
    pluginName: 'npm-plugin',
  },
  {
    id: 'firewall:write',
    description: 'Plugin action permission — declared by fw-plugin (rules)',
    pluginName: 'fw-plugin',
    actions: ['rules'],
  },
];

function renderPicker(
  value: string[],
  onChange = vi.fn(),
  copySources?: Array<{ key: string; label: string; permissions: string[] }>,
) {
  render(<PermissionPicker value={value} onChange={onChange} catalog={catalog} copySources={copySources} />);
  return onChange;
}

/** Stateful harness — the tri-state cycle needs value updates between clicks. */
function Harness({ initial }: { initial: string[] }) {
  const [value, setValue] = useState(initial);
  return <PermissionPicker value={value} onChange={setValue} catalog={catalog} />;
}

afterEach(cleanup);

describe('PermissionPicker', () => {
  it('renders sections Core-first with per-section counts', () => {
    renderPicker([]);
    const core = screen.getByText('Core');
    const npm = screen.getByText('npm-plugin');
    const fw = screen.getByText('fw-plugin');
    expect(core.compareDocumentPosition(npm) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(core.compareDocumentPosition(fw) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // Core 0/2 and npm-plugin 0/2; fw-plugin 0/1.
    expect(screen.getAllByText('0/2')).toHaveLength(2);
    expect(screen.getByText('0/1')).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: /devices:read/ })).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: /npm:write/ })).toBeInTheDocument();
  });

  it('tri-state cycle: partial → indeterminate → select-all → clear', () => {
    render(<Harness initial={['devices:read']} />);
    const coreBox = screen.getByRole('checkbox', { name: /^Core/ }) as HTMLInputElement;
    // Partial section: indeterminate (native property), not checked.
    expect(coreBox.indeterminate).toBe(true);
    expect(coreBox.checked).toBe(false);

    // Click on a partial section SELECTS ALL of it (whole section, not toggle-off).
    fireEvent.click(coreBox);
    expect((screen.getByRole('checkbox', { name: /users:read/ }) as HTMLInputElement).checked).toBe(true);
    expect(coreBox.checked).toBe(true);
    expect(coreBox.indeterminate).toBe(false);

    // Click on a fully selected section clears the section.
    fireEvent.click(coreBox);
    expect((screen.getByRole('checkbox', { name: /devices:read/ }) as HTMLInputElement).checked).toBe(false);
    expect(coreBox.checked).toBe(false);

    // Empty section click selects everything in it.
    cleanup();
    render(<Harness initial={[]} />);
    const coreBox2 = screen.getByRole('checkbox', { name: /^Core/ }) as HTMLInputElement;
    expect(coreBox2.indeterminate).toBe(false);
    fireEvent.click(coreBox2);
    expect((screen.getByRole('checkbox', { name: /devices:read/ }) as HTMLInputElement).checked).toBe(true);
    expect((screen.getByRole('checkbox', { name: /users:read/ }) as HTMLInputElement).checked).toBe(true);
  });

  it('Select all is additive — keeps existing value, appends every catalog id', () => {
    const onChange = renderPicker(['ghost:perm']);
    fireEvent.click(screen.getByRole('button', { name: 'Select all' }));
    expect(onChange).toHaveBeenCalledWith([
      'ghost:perm', 'devices:read', 'users:read', 'devices:reboot', 'npm:write', 'firewall:write',
    ]);
  });

  it('Clear empties the draft including orphan ids', () => {
    const onChange = renderPicker(['ghost:perm', 'devices:read']);
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
    expect(onChange).toHaveBeenCalledWith([]);
  });

  it('section toggle ignores the filter — selects the whole section', () => {
    const onChange = renderPicker(['firewall:write']);
    fireEvent.change(screen.getByPlaceholderText('Filter permissions…'), { target: { value: 'reboot' } });
    // Only the reboot row is visible; the hidden npm:write row must still be selected.
    expect(screen.getByRole('checkbox', { name: /devices:reboot/ })).toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: /npm:write/ })).toBeNull();
    fireEvent.click(screen.getByRole('checkbox', { name: /^npm-plugin/ }));
    expect(onChange).toHaveBeenCalledWith(['firewall:write', 'devices:reboot', 'npm:write']);
  });

  it('filter empty state renders the pinned message', () => {
    renderPicker([]);
    fireEvent.change(screen.getByPlaceholderText('Filter permissions…'), { target: { value: 'zzz' } });
    expect(screen.getByText('No permissions match "zzz".')).toBeInTheDocument();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
  });

  it('renders orphan chips for stored ids absent from the catalog', () => {
    renderPicker(['ghost:perm', 'devices:read']);
    const chip = screen.getByText('ghost:perm', { selector: 'span[aria-disabled="true"]' });
    expect(chip).toBeInTheDocument();
    expect(screen.getAllByText('Not declared by any installed plugin').length).toBeGreaterThan(0);
    // A served+stored id still renders as a checked checkbox.
    expect(screen.getByRole('checkbox', { name: /devices:read/ })).toBeChecked();
  });
});

describe('PermissionPicker — copy-from sources', () => {
  const sources = [{ key: 'role:admin', label: 'admin', permissions: ['users:write'] }];

  it('copy REPLACES the draft (not a merge) and shows the hint; select resets', () => {
    // Fixture disjoint from `value` on purpose: replace → ['users:write'],
    // a merge would yield ['devices:read', 'users:write'].
    const onChange = renderPicker(['devices:read'], undefined, sources);
    const pick = screen.getByRole('combobox', { name: 'Copy permissions from' }) as HTMLSelectElement;
    fireEvent.change(pick, { target: { value: 'role:admin' } });
    expect(onChange).toHaveBeenCalledWith(['users:write']);
    expect(screen.getByText('Copied 1 permissions from admin — review and save')).toBeInTheDocument();
    expect(pick.value).toBe('');
  });

  it('manual edit clears the copy hint', () => {
    renderPicker(['devices:read'], undefined, sources);
    const pick = screen.getByRole('combobox', { name: 'Copy permissions from' }) as HTMLSelectElement;
    fireEvent.change(pick, { target: { value: 'role:admin' } });
    expect(screen.getByText(/Copied 1 permissions from admin/)).toBeInTheDocument();
    // Any manual mutation funnels through apply → hint must disappear.
    fireEvent.click(screen.getByRole('checkbox', { name: /devices:read/ }));
    expect(screen.queryByText(/Copied 1 permissions from admin/)).toBeNull();
  });

  it('no sources → no copy control', () => {
    renderPicker([]);
    expect(screen.queryByRole('combobox')).toBeNull();
    renderPicker([], undefined, []);
    expect(screen.queryByRole('combobox')).toBeNull();
  });
});