import { buildDescriptors, DISCOVER_METRICS } from '../src/metrics';

const KEYS = ['00:11:22:33:44:55'];

describe('buildDescriptors', () => {
  test('emits the DECT base-station table with all 18 columns', () => {
    const d = buildDescriptors(KEYS);
    const table = d.find((x) => x.key === 'dect.baseStations')!;
    expect(table.visualization).toBe('table');
    expect(table.type).toBe('string');
    expect(table.rows).toEqual(KEYS);
    expect(table.columns).toEqual([
      'mac', 'name', 'rpn', 'cluster', 'syncLevel', 'since', 'until',
      'conn', 'hoIn', 'hoOut', 'callDrop', 'syncLoss', 'busy', 'dpcOff',
      'callSetupRate', 'callDropRate', 'lanDropRate', 'syncLossRate',
    ]);
  });

  test('emits system-group descriptors', () => {
    const d = buildDescriptors(KEYS);
    for (const key of ['system.description', 'system.objectId', 'system.name', 'system.uptime']) {
      expect(d.find((x) => x.key === key)).toBeDefined();
    }
  });

  test('emits the base-count summary metric', () => {
    const d = buildDescriptors(KEYS);
    const c = d.find((x) => x.key === 'dect.baseCount')!;
    expect(c.summary).toBe(true);
    expect(c.type).toBe('number');
  });

  test('DISCOVER_METRICS is the empty-row baseline and non-empty', () => {
    expect(DISCOVER_METRICS.length).toBeGreaterThan(0);
    const table = DISCOVER_METRICS.find((x) => x.key === 'dect.baseStations')!;
    expect(table.rows).toEqual([]);
  });

  test('every descriptor has key/label/type/visualization', () => {
    for (const d of buildDescriptors(KEYS)) {
      expect(typeof d.key).toBe('string');
      expect(typeof d.label).toBe('string');
      expect(d.type).toBeDefined();
      expect(d.visualization).toBeDefined();
    }
  });
});