/**
 * Device support metadata for the generic-windows plugin — advertised in
 * /discover as `deviceSupport` (see @unm/plugin-sdk deviceSupport.ts). Phase-1
 * capability vocabulary per docs/superpowers/specs/2026-12-18-generic-windows-plugin-design.md §6.
 */

import type { DeviceSupport } from '@unm/plugin-sdk';

export const GENERIC_WINDOWS_DEVICE_SUPPORT: DeviceSupport = {
  license: {
    name: 'EUPL-1.2',
    url: 'https://eupl.eu/1.2/en/',
    file: 'LICENSE.md',
  },
  docPath: 'docs/README.md',
  defaultCapabilities: [
    { name: 'monitoring', label: 'CPU / memory / swap / uptime over WinRM' },
    { name: 'inventory', label: 'OS, interfaces, disks, services (CIM)' },
    { name: 'configuration', label: 'Configuration actions (updates, reboot)' },
    { name: 'planning', label: 'Planning / rollouts' },
    { name: 'updates', label: 'Windows Update detection + install (os-package rows)' },
  ],
};