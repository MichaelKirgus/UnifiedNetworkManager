/**
 * Device support metadata for the LiteLLM plugin — advertised in
 * /discover as `deviceSupport` (see @unm/plugin-sdk deviceSupport.ts). Carries
 * the license info, help URL and built-in documentation path that UNM's Plugins
 * page renders; the full EUPL-1.2 text lives in LICENSE.md at the plugin root
 * (served via the API's asset proxy) and the docs in docs/README.md.
 */

import type { DeviceSupport } from '@unm/plugin-sdk';

export const LITELLM_DEVICE_SUPPORT: DeviceSupport = {
  license: {
    name: 'EUPL-1.2',
    url: 'https://eupl.eu/1.2/en/',
    file: 'LICENSE.md',
  },
  // LiteLLM documentation (management API — the plugin's data path).
  helpUrl: 'https://docs.litellm.ai/',
  docPath: 'docs/README.md',
  // One device per LiteLLM proxy instance; the two phase-1 capabilities are
  // effective on every device this plugin serves (they mirror
  // PLUGIN_CAPABILITIES in constants.ts).
  defaultCapabilities: [
    { name: 'monitoring', label: 'Monitoring (proxy health, deployments, keys, model groups)' },
    { name: 'planning', label: 'Plan execution (deployment block/unblock, connection test)' },
  ],
};
