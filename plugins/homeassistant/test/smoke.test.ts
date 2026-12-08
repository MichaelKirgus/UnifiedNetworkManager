/**
 * Task 0.1 skeleton test — proves the SDK copy resolves through the plugin's
 * node_modules and the declared identity/options shape is valid.
 */

import { resolvePluginIdentity } from '@unm/plugin-sdk';
import {
  PLUGIN_CAPABILITIES,
  PLUGIN_NAME,
  PLUGIN_OPTIONS,
  PLUGIN_UUID,
  PLUGIN_VERSION,
  PLUGIN_VENDORS,
} from '../src/constants';
// The REAL descriptors (task 6.1 removed the skeleton stub from constants.ts):
// ha.state / ha.friendlyName / ha.lastChanged + system.swVersion, served via
// /discover from monitoring.ts.
import { HA_METRIC_DESCRIPTORS } from '../src/monitoring';

const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

describe('plugin identity', () => {
  it('declares a fresh UUID v4', () => {
    expect(PLUGIN_UUID).toMatch(UUID_V4_RE);
  });

  it('resolves through the SDK', () => {
    const identity = resolvePluginIdentity({
      uuid: PLUGIN_UUID,
      name: PLUGIN_NAME,
      version: PLUGIN_VERSION,
      vendors: PLUGIN_VENDORS,
      capabilities: [...PLUGIN_CAPABILITIES],
    });
    expect(identity.effectiveUuid).toBe(PLUGIN_UUID);
    expect(identity.displayName).toBe(PLUGIN_NAME);
    expect(identity.version).toBe('0.1.0');
    expect(identity.vendors).toEqual(['Home Assistant']);
    // Task 6.1: monitoring + updates + configuration (the /config action
    // dispatch — the SDK's vocabulary entry for 'actions') + quickActions.
    // Task 7.1 adds 'planning' (POST /plan route, wled/shelly position).
    expect(identity.capabilities).toEqual(['monitoring', 'updates', 'configuration', 'planning', 'quickActions']);
  });
});

describe('plugin options', () => {
  it('declares the five planned options with defaults', () => {
    const byKey = Object.fromEntries(PLUGIN_OPTIONS.map((o) => [o.key, o]));
    expect(Object.keys(byKey).sort()).toEqual(
      ['basePath', 'haUrl', 'snapshotTtlMs', 'transport', 'webUiPort'].sort(),
    );
    expect(byKey.haUrl).toMatchObject({ type: 'string', default: '' });
    expect(byKey.transport).toMatchObject({ type: 'string', default: 'http', enumOptions: ['http', 'https'] });
    expect(byKey.webUiPort).toMatchObject({ type: 'integer', default: 8123 });
    expect(byKey.basePath).toMatchObject({ type: 'string', default: '' });
    expect(byKey.snapshotTtlMs).toMatchObject({ type: 'integer', default: 10000, min: 1000, max: 60000 });
  });

  it('has non-empty metric descriptors (the real ha.* set served via /discover)', () => {
    expect(HA_METRIC_DESCRIPTORS.length).toBeGreaterThan(0);
    for (const d of HA_METRIC_DESCRIPTORS) expect(d.key).toBeTruthy();
  });
});