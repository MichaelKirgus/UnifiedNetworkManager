/**
 * UnifiedNetworkManager plugin: LiteLLM.
 *
 * Task 2 scaffold: identity, option declarations and discovery wiring. The
 * REAL /monitoring route (collector in ./monitoring.ts, task 4) and the
 * /plan route (task 5) register below — until then this file only declares
 * WHAT the plugin is.
 *
 * Everything boring — identity/multi-instance resolution, the express app with
 * /healthz + /discover, mDNS advertising, settings-header parsing — comes from
 * @unm/plugin-sdk. Constants live in ./constants.ts (importable without
 * booting the server).
 */

import { createPluginServer, resolvePluginIdentity } from '@unm/plugin-sdk';
import {
  PLUGIN_CAPABILITIES,
  PLUGIN_NAME,
  PLUGIN_OPTIONS,
  PLUGIN_UUID,
  PLUGIN_VERSION,
  PLUGIN_VENDORS,
} from './constants';
import { LITELLM_DEVICE_SUPPORT } from './deviceSupport';
// Task 4 — stub with [] until then.
import { LITELLM_METRIC_DESCRIPTORS } from './monitoring';
import path from 'node:path';

// --- Identity -----------------------------------------------------------------
// Multi-instance support (PLUGIN_INSTANCE_ID / PLUGIN_DISPLAY_NAME) and env
// resolution are handled by resolvePluginIdentity.
const identity = resolvePluginIdentity({
  uuid: PLUGIN_UUID,
  name: PLUGIN_NAME,
  version: PLUGIN_VERSION,
  vendors: PLUGIN_VENDORS,
  capabilities: [...PLUGIN_CAPABILITIES],
});

// --- Pre-wired server ---------------------------------------------------------------
// cors + json + /healthz + /discover come from the SDK; mDNS advertising starts
// on listen(). The API discovers this plugin via mDNS or by polling its endpoint.
const server = createPluginServer({
  identity,
  logTag: 'litellm-plugin',
  jsonLimit: '100kb',
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset).
  assetsDir: path.join(__dirname, '../..'),
  // Plugin icon served at /icons/litellm.svg (wled/shelly convention:
  // <plugin root>/icons, resolved relative to dist/src/).
  iconsDir: path.join(__dirname, '../../icons'),
  discovery: {
    // LiteLLM admin key = the primary secret (API decrypts it into the
    // /monitoring request body — same pattern as homeassistant/shelly/zabbix).
    requiredSecretType: 'apiKeyNoSecret',
    metrics: LITELLM_METRIC_DESCRIPTORS,
    options: PLUGIN_OPTIONS,
    iconUrl: '/icons/litellm.svg',
    // License/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: LITELLM_DEVICE_SUPPORT,
    // Phase 1 (spec §5): deliberately NO actions/modules/quickActions in
    // discovery — the LLM page supplies per-row context, and the action
    // catalog lands with the plan-task registration in task 5.
  },
});
const app = server.app;
// POST /monitoring (task 4) and POST /plan (task 5) register below.

// listen() binds the conventional plugin port (4080 by default; override with
// the PORT env var) and starts mDNS advertising — both handled by the SDK.
server.listen().catch((err) => {
  console.error('[litellm-plugin] fatal startup error:', err);
  process.exit(1);
});
