/**
 * Device support metadata for the nginxproxymanager plugin — advertised in
 * /discover as `deviceSupport` (see @unm/plugin-sdk). Carries the license
 * info, help URL and built-in documentation path that UNM's Plugins page
 * renders; the full EUPL-1.2 text lives in LICENSE.md at the plugin root
 * (served via the API's asset proxy) and the docs in docs/README.md.
 */

import type { DeviceSupport } from '@unm/plugin-sdk';

export const NGINXPROXYMANAGER_DEVICE_SUPPORT: DeviceSupport = {
  license: {
    name: 'EUPL-1.2',
    url: 'https://eupl.eu/1.2/en/',
    file: 'LICENSE.md',
  },
  helpUrl: 'https://nginxproxymanager.com/guide/',
  docPath: 'docs/README.md',
  defaultCapabilities: [
    { name: 'monitoring', label: 'API reachability + auth health' },
    { name: 'configuration', label: 'Proxy-host list/enable/disable/create/update/delete actions' },
    { name: 'planning', label: 'Planning / rollouts' },
  ],
};