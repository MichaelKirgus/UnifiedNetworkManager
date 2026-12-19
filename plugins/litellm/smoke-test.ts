/**
 * LiteLLM plugin — end-to-end smoke test (LOCAL ONLY).
 *
 * SCAFFOLD SCOPE (task 2): static shape checks only — identity, options,
 * capabilities and device-support metadata, i.e. exactly what this task
 * delivers. The live flow (stub LiteLLM proxy + /monitoring + /plan, the
 * homeassistant/shelly smoke-test.ts pattern) lands with tasks 4–5, which
 * extend this file the way homeassistant's did.
 *
 * Usage: npm run smoke-test   (from plugins/litellm)
 */
import { resolvePluginIdentity } from '@unm/plugin-sdk';
import {
  PLUGIN_CAPABILITIES,
  PLUGIN_NAME,
  PLUGIN_OPTIONS,
  PLUGIN_UUID,
  PLUGIN_VERSION,
  PLUGIN_VENDORS,
} from './src/constants';
import { LITELLM_DEVICE_SUPPORT } from './src/deviceSupport';
import { LITELLM_METRIC_DESCRIPTORS } from './src/monitoring';

// --- Identity -----------------------------------------------------------------
const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
if (!uuidRe.test(PLUGIN_UUID)) throw new Error(`PLUGIN_UUID is not a UUID v4: ${PLUGIN_UUID}`);
const identity = resolvePluginIdentity({
  uuid: PLUGIN_UUID,
  name: PLUGIN_NAME,
  version: PLUGIN_VERSION,
  vendors: PLUGIN_VENDORS,
  capabilities: [...PLUGIN_CAPABILITIES],
});
if (identity.effectiveUuid !== PLUGIN_UUID) throw new Error('identity.effectiveUuid mismatch');
if (identity.displayName !== PLUGIN_NAME) throw new Error('identity.displayName mismatch');

// --- Options --------------------------------------------------------------------
const optionKeys = PLUGIN_OPTIONS.map((o) => o.key);
for (const k of ['transport', 'apiPort']) {
  if (!optionKeys.includes(k)) throw new Error(`PLUGIN_OPTIONS missing ${k}`);
}

// --- Capabilities (phase-1 set — compared as a SET) -------------------------------
const expectedCaps = ['monitoring', 'planning'];
if ([...PLUGIN_CAPABILITIES].sort().join(',') !== [...expectedCaps].sort().join(',')) {
  throw new Error(`PLUGIN_CAPABILITIES mismatch: ${PLUGIN_CAPABILITIES.join(',')}`);
}

// --- Device support metadata (what UNM's Plugins page renders) ---------------------
if (LITELLM_DEVICE_SUPPORT.license?.name !== 'EUPL-1.2') throw new Error('deviceSupport license');
if (LITELLM_DEVICE_SUPPORT.docPath !== 'docs/README.md') throw new Error('deviceSupport docPath');
const dsCapNames = (LITELLM_DEVICE_SUPPORT.defaultCapabilities ?? []).map((c) => c.name).sort();
if (dsCapNames.join(',') !== [...expectedCaps].sort().join(',')) {
  throw new Error(`deviceSupport.defaultCapabilities ${JSON.stringify(dsCapNames)}`);
}

// --- Metrics: scaffold stub must at least be a well-typed array ----------------------
// (Task 4 fills it with llm.deployments / llm.proxyHealth / llm.keys / llm.modelGroups.)
if (!Array.isArray(LITELLM_METRIC_DESCRIPTORS)) throw new Error('metric descriptors not an array');

console.log(
  '[smoke-test] PASS —',
  identity.displayName,
  identity.effectiveUuid,
  `${optionKeys.length} options`,
  `${LITELLM_METRIC_DESCRIPTORS.length} metric descriptors (scaffold stub)`,
);
