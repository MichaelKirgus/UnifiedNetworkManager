/**
 * Scaffold smoke test (Plan 4c Task 1) — pins the plugin identity contract.
 * RED until the scaffold exists: ./pluginMeta is missing, so this suite fails
 * to compile; package.json read fails until the package manifest exists.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { NGINXPROXYMANAGER_DEVICE_SUPPORT } from './deviceSupport';
import {
  NGINXPROXYMANAGER_PLUGIN_NAME,
  NGINXPROXYMANAGER_PLUGIN_UUID,
  NGINXPROXYMANAGER_PLUGIN_VERSION,
} from './pluginMeta';

describe('nginxproxymanager plugin scaffold (Plan 4c Task 1)', () => {
  test('pins the plugin identity constants', () => {
    expect(NGINXPROXYMANAGER_PLUGIN_UUID).toBe('00000000-0000-4000-8000-000000000019');
    expect(NGINXPROXYMANAGER_PLUGIN_NAME).toBe('Nginx Proxy Manager Plugin');
    expect(NGINXPROXYMANAGER_PLUGIN_VERSION).toBe('0.1.0');
  });

  test('device support points at the docs + license', () => {
    expect(NGINXPROXYMANAGER_DEVICE_SUPPORT.docPath).toBe('docs/README.md');
    expect(NGINXPROXYMANAGER_DEVICE_SUPPORT.license?.name).toBe('EUPL-1.2');
  });

  test('package.json declares the plugin package + SDK dep', () => {
    const pkg = JSON.parse(readFileSync(path.join(__dirname, '../package.json'), 'utf8'));
    expect(pkg.name).toBe('unm-plugin-nginxproxymanager');
    expect(pkg.dependencies['@unm/plugin-sdk']).toBe('file:../../packages/plugin-sdk');
  });
});