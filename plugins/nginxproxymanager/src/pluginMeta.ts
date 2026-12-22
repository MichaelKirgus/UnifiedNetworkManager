/**
 * Pinned plugin identity constants — single source of truth for index.ts and
 * the scaffold smoke test. The UUID is the plugin's primary key in the API:
 * generate ONE (0x19 — next free slot in the 00000000-0000-4000-8000-… family,
 * verified unused across every plugin source on 2026-12-22) and NEVER change it.
 */
export const NGINXPROXYMANAGER_PLUGIN_UUID = '00000000-0000-4000-8000-000000000019';
export const NGINXPROXYMANAGER_PLUGIN_NAME = 'Nginx Proxy Manager Plugin';
export const NGINXPROXYMANAGER_PLUGIN_VERSION = '0.1.0';