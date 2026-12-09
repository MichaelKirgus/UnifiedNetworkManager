/**
 * Device support metadata for the generic-ssh plugin — advertised in /discover as
 * `deviceSupport` (see @unm/plugin-sdk deviceSupport.ts). Carries the license
 * info, help URL and built-in documentation path that UNM's Plugins page renders;
 * the full EUPL-1.2 text lives in LICENSE.md at the plugin root (served via the
 * API's asset proxy) and the docs in docs/README.md.
 */

import type { DeviceSupport } from '@unm/plugin-sdk';

export const GENERIC_SSH_DEVICE_SUPPORT: DeviceSupport = {
  license: {
    name: 'EUPL-1.2',
    url: 'https://eupl.eu/1.2/en/',
    file: 'LICENSE.md',
  },
  docPath: 'docs/README.md',
  defaultCapabilities: [
    { name: 'monitoring', label: '/proc + POSIX monitoring' },
    { name: 'inventory', label: 'Interfaces, ARP/NDP, routes, filesystems, disks' },
    { name: 'configuration', label: 'Configuration actions (routes, services, packages, …)' },
    { name: 'planning', label: 'Planning / rollouts' },
    { name: 'updates', label: 'Package updates (apt/dnf/pacman)' },
    { name: 'securityChecks', label: 'Security checks over SSH' },
    { name: 'sshConsole', label: 'Interactive SSH console' },
    { name: 'filesystem', label: 'SFTP file manager' },
    { name: 'diagnostics', label: 'Diagnostics — run ping / port-check / traceroute / DNS check / route lookup / packet capture from the host (v0.6.0)' },
  ],
};
