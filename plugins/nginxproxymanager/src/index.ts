/**
 * UnifiedNetworkManager plugin for Nginx Proxy Manager — manages proxy hosts
 * through the NPM REST API (the same endpoints the web UI uses). Capabilities:
 * configuration (proxy-host list/enable/disable/create/update/delete actions
 * served to the plans system) + planning.
 *
 * Everything boring — identity/multi-instance resolution, the express app with
 * /healthz + /discover, mDNS advertising, settings-header parsing, input
 * validation and plan finalization — comes from @unm/plugin-sdk. This file only
 * declares WHAT the plugin is and registers its own routes:
 *   - POST /monitoring  → health (stub in the scaffold; real token-auth
 *                         reachability check lands in Plan 4c Task 5)
 *   - POST /config      → run one catalog action step (Plan 4c Task 5)
 *   - POST /plan        → fan a single-device intent out to per-device steps
 *                         (Plan 4c Task 4/5)
 *
 * Credentials (Plan 4c ruling C1): device-scoped — the NPM login (email
 * identity + password) is the device's bound primary secret
 * (requiredSecretType 'usernamePassword'); the plugin never sees host creds.
 */

import path from 'node:path';
import { createPluginServer, resolvePluginIdentity } from '@unm/plugin-sdk';
import { NGINXPROXYMANAGER_DEVICE_SUPPORT } from './deviceSupport';
import {
  NGINXPROXYMANAGER_PLUGIN_NAME,
  NGINXPROXYMANAGER_PLUGIN_UUID,
  NGINXPROXYMANAGER_PLUGIN_VERSION,
} from './pluginMeta';

// --- Identity -----------------------------------------------------------------
const identity = resolvePluginIdentity({
  uuid: NGINXPROXYMANAGER_PLUGIN_UUID, // stable primary key in the API (see ./pluginMeta)
  name: NGINXPROXYMANAGER_PLUGIN_NAME,
  description:
    'Nginx Proxy Manager management — proxy-host list/enable/disable/create/update/delete via the NPM REST API, plan/2FA gated (npm:write).',
  version: NGINXPROXYMANAGER_PLUGIN_VERSION,
  vendors: ['nginxproxymanager'],
  capabilities: ['monitoring', 'configuration', 'planning'],
});

// --- Pre-wired server ---------------------------------------------------------------
// cors + json + /healthz + /discover (+ static icons at /icons) come from the
// SDK; mDNS advertising starts on listen().
const server = createPluginServer({
  identity,
  logTag: 'nginxproxymanager-plugin', // console prefix
  jsonLimit: '100kb',
  iconsDir: path.join(__dirname, '../../icons'),
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset) — referenced from discovery.deviceSupport.
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    // NPM login = email identity + password (POST /api/tokens) — the device's
    // bound primary secret. No extra credential slots (Plan 4c Task 1).
    requiredSecretType: 'usernamePassword',
    metrics: [],
    options: [],
    // actions: wired in Plan 4c Task 3/5 (registry + /config dispatch).
    iconUrl: '/icons/nginxproxymanager.svg',
    // License/help/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: NGINXPROXYMANAGER_DEVICE_SUPPORT,
  },
});
const app = server.app;

// --- POST /monitoring (scaffold stub) -----------------------------------------------
// Real health (token-auth reachability, 2FA-challenge reporting per ruling C4)
// lands in Plan 4c Task 5. Respond 200 ALWAYS — health problems are reported
// via `health`, not HTTP errors.
app.post('/monitoring', (req, res) => {
  const body = (req.body ?? {}) as { deviceId?: unknown };
  res.status(200).json({
    deviceId: typeof body.deviceId === 'string' ? body.deviceId : null,
    collectedAt: new Date().toISOString(),
    health: 'ok',
    metrics: {},
    metricDescriptors: [],
  });
});

server.listen().catch((err) => {
  console.error('[nginxproxymanager-plugin] fatal startup error:', err);
  process.exit(1);
});