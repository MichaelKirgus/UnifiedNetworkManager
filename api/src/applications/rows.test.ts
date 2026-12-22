import { buildApplicationRow, serializeApplication } from './rows';
import { BUILTIN_PROFILES } from './presets';

const nextcloud = BUILTIN_PROFILES.find((p) => p.id === 'nextcloud')!;
const workload = { sourceKind: 'container', sourceDeviceId: 'dev1', sourcePluginId: 'ix-truenas', sourceLocator: 'nextcloud-main', image: 'nextcloud:28' };

describe('buildApplicationRow', () => {
  it('builds a new row with generated id, UNKNOWN status, no staleSince', () => {
    const row = buildApplicationRow({ workload, profile: nextcloud, now: '2026-12-21T00:00:00.000Z' });
    expect(row.id).toMatch(/[0-9a-f-]{36}/);
    expect(row.status).toBe('UNKNOWN');
    expect(row.staleSince).toBeNull();
    expect(row.lastSeenAt).toBe('2026-12-21T00:00:00.000Z');
    expect(row.profileId).toBe('nextcloud');
    expect(row.image).toBe('nextcloud:28');
    expect(row.sourceLocator).toBe('nextcloud-main');
  });

  it('clears staleSince and revives status when a stale app reappears', () => {
    const row = buildApplicationRow({
      workload, profile: nextcloud, now: '2026-12-21T00:00:00.000Z',
      existing: { id: 'existing-id', status: 'STALE', staleSince: '2026-12-20T00:00:00.000Z' },
    });
    expect(row.id).toBe('existing-id');
    expect(row.staleSince).toBeNull();
    expect(row.status).toBe('UNKNOWN');
  });
});

describe('serializeApplication', () => {
  it('joins device + profile names for the API', () => {
    const row = buildApplicationRow({ workload, profile: nextcloud, now: '2026-12-21T00:00:00.000Z' });
    const s = serializeApplication(row, { deviceName: 'KIRGUSBANDE', profileName: 'Nextcloud' });
    expect(s.deviceName).toBe('KIRGUSBANDE');
    expect(s.profileName).toBe('Nextcloud');
    expect(s.status).toBe('UNKNOWN');
  });
});