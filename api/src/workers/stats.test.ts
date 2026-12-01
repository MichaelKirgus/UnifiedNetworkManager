jest.mock('../db', () => ({ pool: { connect: jest.fn(), query: jest.fn() } }));

import { getWorkerRuntimes, initWorker, setWorkerSchedule, trackBeat } from './stats';

const NAME = 'scheduleTrackingTest';

const rtOf = () => getWorkerRuntimes().find((w) => w.name === NAME)!;

describe('next-run tracking (Workers page "Next planned execution")', () => {
  it('initWorker starts with no schedule', () => {
    initWorker(NAME, 1);
    expect(rtOf().periodMs).toBeNull();
    expect(rtOf().nextBeatAt).toBeNull();
  });

  it('setWorkerSchedule records the period and an upcoming next run', () => {
    setWorkerSchedule(NAME, 60_000);
    const rt = rtOf();
    expect(rt.periodMs).toBe(60_000);
    const next = new Date(rt.nextBeatAt!).getTime() - Date.now();
    expect(next).toBeGreaterThan(59_000);
    expect(next).toBeLessThan(61_000);
  });

  it('setWorkerSchedule(null) clears the schedule', () => {
    setWorkerSchedule(NAME, null);
    const rt = rtOf();
    expect(rt.periodMs).toBeNull();
    expect(rt.nextBeatAt).toBeNull();
  });

  it('a completed beat re-estimates the next run from its period', async () => {
    setWorkerSchedule(NAME, 30_000);
    await trackBeat(NAME, async () => {});
    const next = new Date(rtOf().nextBeatAt!).getTime() - Date.now();
    expect(next).toBeGreaterThan(29_000);
    expect(next).toBeLessThan(31_000);
  });

  it('a failed beat still re-estimates the next run', async () => {
    setWorkerSchedule(NAME, 30_000);
    await expect(trackBeat(NAME, async () => {
      throw new Error('boom');
    })).rejects.toThrow('boom');
    const next = new Date(rtOf().nextBeatAt!).getTime() - Date.now();
    expect(next).toBeGreaterThan(29_000);
  });

  it('a beat without a known period leaves nextBeatAt untouched', async () => {
    setWorkerSchedule(NAME, null);
    await trackBeat(NAME, async () => {});
    expect(rtOf().nextBeatAt).toBeNull();
  });

  it('setWorkerSchedule for an unknown worker is a no-op', () => {
    expect(() => setWorkerSchedule('never-registered', 1000)).not.toThrow();
  });
});
