/**
 * Unit tests for the pure diagnostics helpers (Task 4).
 *
 * `initialParamsFor` builds the per-type form state for the DeviceDetail
 * diagnostics section; `findDiagnosticsPlugin` resolves which assigned plugin
 * serves diagnostics (the consoleAssignment pattern, as a pure function).
 * Both are pure and dependency-free, so this file runs in the default node
 * environment — no jsdom needed.
 */
import { describe, expect, it } from 'vitest';
import type { DiagnosticsTestType, Plugin, PluginDiagnosticsDescriptor } from '../../api/client';
import { findDiagnosticsPlugin, initialParamsFor } from './params';

/** Minimal Plugin fixture — only the fields findDiagnosticsPlugin reads. */
function plugin(id: string, overrides: Partial<Plugin> = {}): Plugin {
  return {
    id,
    name: id,
    version: '1.0.0',
    vendors: [],
    capabilities: [],
    endpoint: '',
    authType: 'none',
    ...overrides,
  };
}

describe('initialParamsFor', () => {
  it('ping → host, count, timeoutMs (all empty strings)', () => {
    expect(initialParamsFor('ping', undefined)).toEqual({ host: '', count: '', timeoutMs: '' });
  });

  it('port-check → host, port, protocol, timeoutMs with protocol defaulting to tcp', () => {
    expect(initialParamsFor('port-check', undefined)).toEqual({
      host: '',
      port: '',
      protocol: 'tcp',
      timeoutMs: '',
    });
  });

  it('traceroute → target, maxHops, timeoutMs', () => {
    expect(initialParamsFor('traceroute', undefined)).toEqual({
      target: '',
      maxHops: '',
      timeoutMs: '',
    });
  });

  it('dns-check → name, server, timeoutMs', () => {
    expect(initialParamsFor('dns-check', undefined)).toEqual({
      name: '',
      server: '',
      timeoutMs: '',
    });
  });

  it('route-lookup → target + arp defaulting to false', () => {
    expect(initialParamsFor('route-lookup', undefined)).toEqual({ target: '', arp: false });
  });

  it('capture → filter, interface, durationMs, maxPackets, maxBytes', () => {
    expect(initialParamsFor('capture', undefined)).toEqual({
      filter: '',
      interface: '',
      durationMs: '',
      maxPackets: '',
      maxBytes: '',
    });
  });

  it('limits never mutate the returned values (they only feed UI placeholders)', () => {
    const noLimits = initialParamsFor('ping', undefined);
    const withLimits = initialParamsFor('ping', { maxCount: 5, defaultTimeoutMs: 30000 });
    expect(withLimits).toEqual(noLimits);
  });
});

describe('findDiagnosticsPlugin', () => {
  const descriptor: PluginDiagnosticsDescriptor = { types: ['ping', 'port-check'] };

  it('(a) assignment with pluginCapabilities [diagnostics] + matching plugin → { pluginId, descriptor }', () => {
    const assignments = [{ pluginId: 'p1', pluginCapabilities: ['diagnostics'] }];
    const plugins = [plugin('p1', { capabilities: ['diagnostics'], diagnosticsDescriptor: descriptor })];
    expect(findDiagnosticsPlugin(assignments, plugins)).toEqual({ pluginId: 'p1', descriptor });
  });

  it('(b) no assignment advertises diagnostics → null', () => {
    // Neither the assignment nor the plugin row advertises the capability —
    // the Plugin.capabilities fallback must not find it either.
    const assignments = [{ pluginId: 'p1', pluginCapabilities: ['filesystem'] }];
    const plugins = [plugin('p1', { capabilities: ['filesystem'] })];
    expect(findDiagnosticsPlugin(assignments, plugins)).toBeNull();
  });

  it('(b) empty assignments, or an assignment without the capability and no plugins list → null', () => {
    expect(findDiagnosticsPlugin([], undefined)).toBeNull();
    expect(
      findDiagnosticsPlugin([{ pluginId: 'p1', pluginCapabilities: ['filesystem'] }], undefined),
    ).toBeNull();
  });

  it('(c) capability only via the Plugin.capabilities fallback (assignment pluginCapabilities: null)', () => {
    const assignments = [{ pluginId: 'p1', pluginCapabilities: null }];
    const plugins = [plugin('p1', { capabilities: ['diagnostics'], diagnosticsDescriptor: descriptor })];
    expect(findDiagnosticsPlugin(assignments, plugins)).toEqual({ pluginId: 'p1', descriptor });
  });

  it('(c) missing pluginCapabilities entirely still falls back to Plugin.capabilities', () => {
    const assignments = [{ pluginId: 'p1' }];
    const plugins = [plugin('p1', { capabilities: ['diagnostics'] })];
    expect(findDiagnosticsPlugin(assignments, plugins)).toEqual({ pluginId: 'p1', descriptor: null });
  });

  it('(d) plugin found but diagnosticsDescriptor null → descriptor: null', () => {
    const assignments = [{ pluginId: 'p1', pluginCapabilities: ['diagnostics'] }];
    const plugins = [plugin('p1', { capabilities: ['diagnostics'] })];
    expect(findDiagnosticsPlugin(assignments, plugins)).toEqual({ pluginId: 'p1', descriptor: null });
  });

  it('picks the FIRST assignment whose plugin advertises diagnostics', () => {
    const assignments = [
      { pluginId: 'p1', pluginCapabilities: ['filesystem'] },
      { pluginId: 'p2', pluginCapabilities: ['diagnostics'] },
    ];
    const plugins = [
      plugin('p1', { capabilities: ['filesystem'] }),
      plugin('p2', { capabilities: ['diagnostics'], diagnosticsDescriptor: descriptor }),
    ];
    expect(findDiagnosticsPlugin(assignments, plugins)).toEqual({ pluginId: 'p2', descriptor });
  });

  it('descriptor comes from the matching plugin, not another assignment', () => {
    const assignments = [{ pluginId: 'p1', pluginCapabilities: ['diagnostics'] }];
    const plugins = [
      plugin('p0', { capabilities: ['diagnostics'], diagnosticsDescriptor: descriptor }),
      plugin('p1', { capabilities: ['diagnostics'] }),
    ];
    expect(findDiagnosticsPlugin(assignments, plugins)).toEqual({ pluginId: 'p1', descriptor: null });
  });
});
