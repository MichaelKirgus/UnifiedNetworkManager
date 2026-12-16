/**
 * Home Assistant plugin — declared constants (identity, options, quick actions,
 * web-UI URL building).
 *
 * Split from index.ts so tests/smoke-test can import the declarations WITHOUT
 * booting the express server (index.ts calls server.listen() at import).
 */

import { PluginOptionDescriptor, QuickAction } from '@unm/plugin-sdk';
import { resolveBaseUrl } from './client';

// --- Identity -----------------------------------------------------------------
// The UUID is the plugin's primary key in the API — generated ONCE via
// crypto.randomUUID() and NEVER changed (changing it orphans every device,
// secret and stored setting bound to this plugin).
export const PLUGIN_UUID = 'bb4e5408-8cf0-4fa1-9700-5889562132c1';
export const PLUGIN_NAME = 'Home Assistant Plugin';
export const PLUGIN_VERSION = '0.1.0';
export const PLUGIN_VENDORS = ['Home Assistant'];
// Advertise ONLY capabilities that are actually implemented (task 6.1):
//   monitoring    — POST /monitoring (task 3.1)
//   updates       — metrics['updates'] rows + applyActionId (tasks 4.2/5.1)
//   configuration — POST /config action dispatch (task 5.1). NOTE: the plan
//     brief listed 'actions', but that string is in NEITHER the SDK's
//     CAPABILITIES vocabulary (packages/plugin-sdk/src/types.ts) NOR the
//     plugin-test-kit's discover validator — 'configuration' is the SDK's
//     exact entry for a plugin that serves a config/action endpoint, and it
//     is the capability that gates the kit's T6 (unknown action → 4xx) check.
//   planning    — POST /plan endpoint (task 7.1); gates the kit's T7 check.
//     Position matches the wled/shelly precedent: after 'configuration',
//     before 'quickActions'.
//   quickActions  — POST /quick-action + quickActions in /discover (task 6.1)
// 'probe' stays deliberately unadvertised: the plugin needs no device probe
// (actions validate against the live HA instance at execution time), so the
// kit's T8 remains skipped.
export const PLUGIN_CAPABILITIES = [
  'monitoring',
  'updates',
  'configuration',
  'planning',
  'quickActions',
] as const;

// --- Options --------------------------------------------------------------------
// Declared in /discover so the API persists user-set values and injects them
// back via the `x-unm-settings` header on every call — the plugin never stores
// settings itself (see readSettings()).
export const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'haUrl',
    label: 'Home Assistant base URL',
    type: 'string',
    default: '',
    description:
      'Full base URL of the HA instance (e.g. http://homeassistant.local:8123). Empty → derived from the device management address + transport + webUiPort.',
  },
  {
    key: 'transport',
    label: 'Transport scheme',
    type: 'string',
    default: 'http',
    enumOptions: ['http', 'https'],
    description: 'Scheme used when deriving the HA URL from the management address.',
  },
  {
    key: 'webUiPort',
    label: 'HA web UI port',
    type: 'integer',
    default: 8123,
    min: 1,
    max: 65535,
    description:
      'Port used when deriving the HA URL (also the target of the "Open in Home Assistant" quick action).',
  },
  {
    key: 'basePath',
    label: 'Base path (reverse proxy)',
    type: 'string',
    default: '',
    description: 'Reverse-proxy subpath prefix, e.g. /homeassistant — appended before /api when building URLs.',
  },
  {
    key: 'snapshotTtlMs',
    label: 'State snapshot TTL (ms)',
    type: 'integer',
    default: 10000,
    min: 1000,
    max: 60000,
    description: 'How long a cached HA state snapshot is reused before re-fetching (clamped 1000–60000).',
  },
];

// --- Quick actions (plan §7.2 table) --------------------------------------------
// Static per plugin: the webapp shows the SAME list for every device of this
// plugin, so an action that hits an unbound/wrong-slot entity fails with the
// catalog action's own clear error message (accepted in the plan — do NOT
// filter by device role here). The kind:'action' entries reference single-
// device catalog entries (deviceCount === 1, riskLevel 'write' → the webapp's
// confirm dialog); the dangerous ha.update.install is NEVER a quick action
// (docs/PLUGIN-DEVELOPMENT.md §4a). kind:'url' entries are resolved by
// POST /quick-action via buildHaWebUiUrl() below — never a hard-coded port.
export const QUICK_ACTIONS: QuickAction[] = [
  {
    id: 'ha-webui',
    label: 'Open in Home Assistant',
    description:
      'Open this device\'s Home Assistant web UI in a new tab (URL derived from the haUrl / transport / webUiPort / basePath options and the device address).',
    iconPath: '/icons/homeassistant.svg',
    kind: 'url',
    url: {},
  },
  {
    id: 'ha-turn-on',
    label: 'Turn ON',
    description: 'Turn the bound Home Assistant entity ON (write — asks for confirmation).',
    iconPath: '/icons/homeassistant.svg',
    kind: 'action',
    actionId: 'ha.entity.turnOn',
    prefill: {},
  },
  {
    id: 'ha-turn-off',
    label: 'Turn OFF',
    description: 'Turn the bound Home Assistant entity OFF (write — asks for confirmation).',
    iconPath: '/icons/homeassistant.svg',
    kind: 'action',
    actionId: 'ha.entity.turnOff',
    prefill: {},
  },
  {
    id: 'ha-toggle',
    label: 'Toggle',
    description: 'Toggle the bound Home Assistant entity (write — asks for confirmation).',
    iconPath: '/icons/homeassistant.svg',
    kind: 'action',
    actionId: 'ha.entity.toggle',
    prefill: {},
  },
];

// --- Web-UI URL building (quick action 'ha-webui') --------------------------------
// The plugin's single home for web-UI URL knowledge (docs SDK table): the base
// comes from client.ts resolveBaseUrl(), which already folds in haUrl /
// transport / webUiPort (default 8123) / basePath and honours an explicit port
// or scheme in the management address. The quick action opens the ROOT ('/' or
// basePath) of that base, so only a trailing slash is added here — never a
// hard-coded port (docs/PLUGIN-DEVELOPMENT.md §4a).
//
// Lives in constants.ts (not index.ts) because index.ts calls server.listen()
// at module scope and is not importable in jest — the same reason the rest of
// these declarations live here.
export function buildHaWebUiUrl(
  settings: Record<string, unknown> | undefined,
  managementAddress: string | undefined,
): string {
  const base = resolveBaseUrl(settings, managementAddress);
  return base.endsWith('/') ? base : `${base}/`;
}

// --- Metric descriptors -----------------------------------------------------------
// The real descriptors live in monitoring.ts (HA_METRIC_DESCRIPTORS:
// ha.state / ha.friendlyName / ha.lastChanged + system.swVersion) and are the
// SINGLE source of truth served via /discover. The skeleton stub that used to
// sit here was removed in task 6.1 (metric-descriptor alignment) so the smoke
// tests assert the real thing — they import HA_METRIC_DESCRIPTORS now.