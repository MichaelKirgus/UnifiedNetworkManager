/**
 * Device support metadata for the Home Assistant plugin — advertised in
 * /discover as `deviceSupport` (see @unm/plugin-sdk deviceSupport.ts). Carries
 * the license info, help URL and built-in documentation path that UNM's Plugins
 * page renders; the full EUPL-1.2 text lives in LICENSE.md at the plugin root
 * (served via the API's asset proxy) and the docs in docs/README.md.
 */

import type { DeviceSupport } from '@unm/plugin-sdk';

export const HA_DEVICE_SUPPORT: DeviceSupport = {
  license: {
    name: 'EUPL-1.2',
    url: 'https://eupl.eu/1.2/en/',
    file: 'LICENSE.md',
  },
  // Home Assistant documentation (REST API + long-lived access tokens — the
  // plugin's data path).
  helpUrl: 'https://www.home-assistant.io/docs/',
  docPath: 'docs/README.md',
  // HA entities are user-created (not a hardware model list), so there is no
  // per-model support matrix — the five capabilities are effective on every
  // device this plugin serves (they mirror PLUGIN_CAPABILITIES in constants.ts).
  defaultCapabilities: [
    { name: 'monitoring', label: 'Monitoring (entity states, firmware versions)' },
    { name: 'updates', label: 'HA update.* entities surfaced as UNM update rows' },
    { name: 'configuration', label: 'Actions (bind/list entities, on/off/toggle, generic service, update install)' },
    { name: 'planning', label: 'Plan execution (install → settle-wait → inventory refresh)' },
    { name: 'quickActions', label: 'Quick actions (open HA web UI, on/off/toggle)' },
  ],
};
