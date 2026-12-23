/**
 * LiteLLM plugin — declared constants (identity, options).
 *
 * Split from index.ts so tests/smoke-test can import the declarations WITHOUT
 * booting the express server (index.ts calls server.listen() at import).
 */

import { PluginOptionDescriptor } from '@unm/plugin-sdk';

// --- Identity -----------------------------------------------------------------
// The UUID is the plugin's primary key in the API — generated ONCE via
// crypto.randomUUID() and NEVER changed (changing it orphans every device,
// secret and stored setting bound to this plugin).
export const PLUGIN_UUID = '2ea45a04-e6be-44ef-99b0-0a5efa19c043';
export const PLUGIN_NAME = 'LiteLLM Plugin';
export const PLUGIN_VERSION = '0.1.0';
export const PLUGIN_VENDORS = ['LiteLLM'];
// Advertise ONLY capabilities that are actually implemented. Phase 1
// (spec §5): monitoring (POST /monitoring, task 4) + planning (POST /plan,
// task 5). NO 'inventory' (deferred to phase 2 with cross-device ingestion),
// NO 'quickActions' (the LLM page provides per-row buttons), NO 'updates'
// (the proxy exposes no version endpoint), NO 'configuration'.
export const PLUGIN_CAPABILITIES = ['monitoring', 'planning'] as const;

// --- Options --------------------------------------------------------------------
// Declared in /discover so the API persists user-set values and injects them
// back via the `x-unm-settings` header on every call — the plugin never stores
// settings itself (see readSettings()). No haUrl-style override option: the
// proxy always lives on the device's management address (phase 2 may add one
// if a second consumer needs it).
export const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'transport',
    label: 'Transport scheme',
    type: 'string',
    default: 'http',
    enumOptions: ['http', 'https'],
    description: 'Scheme used when deriving the proxy URL from the device management address.',
  },
  {
    key: 'apiPort',
    label: 'LiteLLM API port',
    type: 'integer',
    default: 4000,
    min: 1,
    max: 65535,
    description: 'Port of the LiteLLM proxy management API on the device.',
  },
];
