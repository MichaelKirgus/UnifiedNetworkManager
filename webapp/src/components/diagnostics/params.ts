/**
 * Pure helpers for the DeviceDetail network-diagnostics section (Task 4).
 *
 * `initialParamsFor` builds the blank form state for a diagnostics test type;
 * `findDiagnosticsPlugin` resolves which assigned plugin serves diagnostics
 * (the consoleAssignment pattern, as a pure function). Both are pure and
 * dependency-free — they only use `import type`, so a node-environment test
 * importing this module never executes the API client's module scope.
 */
import type {
  DEFAULT_DIAGNOSTIC_LIMITS,
  DiagnosticsTestType,
  Plugin,
  PluginDiagnosticsDescriptor,
} from '../../api/client';

/**
 * Blank form state for `testType`. ALL fields are empty strings except
 * `protocol` (port-check → 'tcp') and `arp` (route-lookup → false).
 *
 * `limits` is accepted for call-site symmetry (the section merges the
 * descriptor's limits over DEFAULT_DIAGNOSTIC_LIMITS before calling) but it
 * NEVER mutates the returned values — advertised caps only affect the
 * placeholders shown in the UI.
 */
export function initialParamsFor(
  testType: DiagnosticsTestType,
  limits: Partial<typeof DEFAULT_DIAGNOSTIC_LIMITS[DiagnosticsTestType]> | undefined,
): Record<string, string | boolean> {
  switch (testType) {
    case 'ping':
      return { host: '', count: '', timeoutMs: '' };
    case 'port-check':
      return { host: '', port: '', protocol: 'tcp', timeoutMs: '' };
    case 'traceroute':
      return { target: '', maxHops: '', timeoutMs: '' };
    case 'dns-check':
      return { name: '', server: '', timeoutMs: '' };
    case 'route-lookup':
      return { target: '', arp: false };
    case 'capture':
      return { filter: '', interface: '', durationMs: '', maxPackets: '', maxBytes: '' };
  }
}

/**
 * The first assignment whose plugin advertises the `diagnostics` capability.
 *
 * Checks `pluginCapabilities` (the assignment's cached capability list)
 * first, then falls back to the matching `Plugin.capabilities` row — the same
 * resolution order as DeviceDetail's consoleAssignment/filesystemAssignment
 * lookups. The descriptor comes from the matching plugin's
 * `diagnosticsDescriptor ?? null`; null means the plugin advertises no
 * descriptor, and the UI falls back to all six types + default limits
 * (ruling R2 — the server validates params anyway).
 */
export function findDiagnosticsPlugin(
  assignments: Array<{ pluginId: string; pluginCapabilities?: string[] | null }>,
  plugins: Plugin[] | undefined,
): { pluginId: string; descriptor: PluginDiagnosticsDescriptor | null } | null {
  const list = plugins ?? [];
  const match = assignments.find((a) => {
    if (a.pluginCapabilities?.includes('diagnostics')) return true;
    const p = list.find((x) => x.id === a.pluginId);
    return p?.capabilities?.includes('diagnostics') ?? false;
  });
  if (!match) return null;
  const plugin = list.find((x) => x.id === match.pluginId);
  return { pluginId: match.pluginId, descriptor: plugin?.diagnosticsDescriptor ?? null };
}
