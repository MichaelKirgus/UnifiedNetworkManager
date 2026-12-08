/**
 * Task 6.1 — quick actions + discovery/catalog wiring (pure logic, no server).
 *
 * src/index.ts calls server.listen() at module scope and is NOT importable in
 * jest, so the declarations + the pure buildHaWebUiUrl helper live in
 * src/constants.ts (the plugin's sanctioned importable-declarations module).
 *
 * Covers:
 *  - QUICK_ACTIONS catalog shape (4 entries, kinds, ids, prefill {}, action ids
 *    that actually exist in the haActions registry with deviceCount === 1)
 *  - buildHaWebUiUrl (haUrl override, basePath, https transport, default 8123,
 *    explicit-port management addresses, scheme-prefixed addresses, no-input)
 *  - PLUGIN_OPTIONS defaults + the snapshotTtlMs 1000–60000 clamp contract
 *  - PLUGIN_CAPABILITIES ⊆ the SDK's CAPABILITIES vocabulary (no invented
 *    capability strings — the kit validator rejects unknown ones with T2)
 */
import { CAPABILITIES } from '@unm/plugin-sdk';
import type { PluginCapability } from '@unm/plugin-sdk';
import {
  PLUGIN_CAPABILITIES,
  PLUGIN_OPTIONS,
  QUICK_ACTIONS,
  buildHaWebUiUrl,
} from '../src/constants';
import { haActions } from '../src/actions';

const byId = new Map(QUICK_ACTIONS.map((q) => [q.id, q]));

describe('QUICK_ACTIONS catalog (plan §7.2 table)', () => {
  it('declares exactly the four planned entries, in order', () => {
    expect(QUICK_ACTIONS.map((q) => q.id)).toEqual([
      'ha-webui',
      'ha-turn-on',
      'ha-turn-off',
      'ha-toggle',
    ]);
  });

  it('declares the planned kinds: one url, three action', () => {
    expect(QUICK_ACTIONS.map((q) => q.kind)).toEqual([
      'url',
      'action',
      'action',
      'action',
    ]);
  });

  it('gives every entry a label, description and iconPath', () => {
    for (const qa of QUICK_ACTIONS) {
      expect(qa.label?.trim()).toBeTruthy();
      expect(qa.description?.trim()).toBeTruthy();
      expect(qa.iconPath).toBe('/icons/homeassistant.svg');
    }
  });

  it('maps the three write entries onto single-device catalog actions', () => {
    const expected: Array<[string, string]> = [
      ['ha-turn-on', 'ha.entity.turnOn'],
      ['ha-turn-off', 'ha.entity.turnOff'],
      ['ha-toggle', 'ha.entity.toggle'],
    ];
    for (const [qaId, actionId] of expected) {
      const qa = byId.get(qaId);
      expect(qa?.kind).toBe('action');
      expect(qa?.actionId).toBe(actionId);
      // Prefill is empty: the action's own inputSchema supplies defaults.
      expect(qa?.prefill).toEqual({});
      // The referenced entry must exist in the action registry, be single-
      // device (quick actions are one-click per device) and be a write.
      const catalogEntry = haActions.listCatalog().find((a) => a.id === actionId);
      expect(catalogEntry).toBeDefined();
      expect(catalogEntry?.deviceCount).toBe(1);
      expect(catalogEntry?.riskLevel).toBe('write');
    }
    // The url entry must not reference an action.
    expect(byId.get('ha-webui')?.actionId).toBeUndefined();
  });
});

describe('buildHaWebUiUrl', () => {
  it('returns the haUrl override verbatim when set', () => {
    expect(buildHaWebUiUrl({ haUrl: 'http://ha.local:9999/' }, '192.168.1.50')).toBe(
      'http://ha.local:9999/',
    );
  });

  it('derives from the management address with the default port 8123', () => {
    expect(buildHaWebUiUrl({}, '192.168.1.50')).toBe('http://192.168.1.50:8123/');
  });

  it('honours the webUiPort option when deriving', () => {
    expect(buildHaWebUiUrl({ webUiPort: 9123 }, '192.168.1.50')).toBe(
      'http://192.168.1.50:9123/',
    );
  });

  it('appends the basePath before the trailing slash', () => {
    expect(buildHaWebUiUrl({ basePath: '/homeassistant' }, '192.168.1.50')).toBe(
      'http://192.168.1.50:8123/homeassistant/',
    );
  });

  it('uses https when the transport option says so', () => {
    expect(buildHaWebUiUrl({ transport: 'https' }, 'ha.example.com')).toBe(
      'https://ha.example.com:8123/',
    );
  });

  it('lets an explicit port in the management address win over webUiPort', () => {
    expect(buildHaWebUiUrl({ webUiPort: 9123 }, '192.168.1.50:9123')).toBe(
      'http://192.168.1.50:9123/',
    );
  });

  it('passes a scheme-prefixed management address through', () => {
    expect(buildHaWebUiUrl({}, 'http://ha.local')).toBe('http://ha.local/');
  });

  it('throws when neither haUrl nor a management address is given', () => {
    expect(() => buildHaWebUiUrl({}, '')).toThrow(/managementAddress/);
  });
});

describe('PLUGIN_OPTIONS reconciliation (plan §3 table)', () => {
  const option = (key: string) => PLUGIN_OPTIONS.find((o) => o.key === key);

  it('declares exactly the five planned option keys', () => {
    expect(PLUGIN_OPTIONS.map((o) => o.key).sort()).toEqual([
      'basePath',
      'haUrl',
      'snapshotTtlMs',
      'transport',
      'webUiPort',
    ]);
  });

  it('defaults haUrl/basePath to empty and transport to http', () => {
    expect(option('haUrl')).toMatchObject({ type: 'string', default: '' });
    expect(option('basePath')).toMatchObject({ type: 'string', default: '' });
    // enumOptions exists only on the StringOption arm of the descriptor union
    // — toMatchObject accepts the partial on the union (smoke.test.ts precedent).
    expect(option('transport')).toMatchObject({ type: 'string', default: 'http' });
    expect(option('transport')).toMatchObject({ enumOptions: ['http', 'https'] });
  });

  it('declares the snapshotTtlMs clamp contract 1000–60000, default 10000', () => {
    expect(option('snapshotTtlMs')).toMatchObject({
      type: 'integer',
      default: 10000,
      min: 1000,
      max: 60000,
    });
  });
});

describe('PLUGIN_CAPABILITIES vocabulary', () => {
  it('advertises the five real capabilities (task 7.1 adds planning)', () => {
    expect([...PLUGIN_CAPABILITIES]).toEqual([
      'monitoring',
      'updates',
      'configuration',
      'planning',
      'quickActions',
    ]);
  });

  it('uses only strings from the SDK CAPABILITIES vocabulary', () => {
    const known = new Set<string>(CAPABILITIES);
    for (const cap of PLUGIN_CAPABILITIES) {
      expect(known.has(cap as PluginCapability)).toBe(true);
    }
  });
});