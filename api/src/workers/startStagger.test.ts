import { initialStartDelay, DEFAULT_START_STAGGER_MS } from './startStagger';
import { runAsLeader, LEADER_KEYS } from './leader';

jest.mock('../systemSettings', () => ({ getEffectiveValues: jest.fn() }));
jest.mock('../db', () => ({ pool: { connect: jest.fn() } }));

import { getEffectiveValues } from '../systemSettings';
import { pool } from '../db';

const getValues = getEffectiveValues as jest.Mock;

describe('initialStartDelay (v0.19.5 rolling start)', () => {
  let randSpy: jest.SpyInstance;

  beforeEach(() => {
    jest.useFakeTimers();
    // Deterministic midpoint so expected delays are exact.
    randSpy = jest.spyOn(Math, 'random').mockReturnValue(0.5);
  });

  afterEach(() => {
    jest.useRealTimers();
    randSpy.mockRestore();
    getValues.mockReset();
  });

  it('resolves immediately when the window is 0 (stagger disabled)', async () => {
    getValues.mockResolvedValue({ workerStartStaggerMs: 0 });
    await initialStartDelay();
    expect(randSpy).not.toHaveBeenCalled();
  });

  it('waits a random fraction of the configured window', async () => {
    getValues.mockResolvedValue({ workerStartStaggerMs: 100 }); // 0.5 → exactly 50 ms
    let done = false;
    const p = initialStartDelay().then(() => {
      done = true;
    });
    await jest.advanceTimersByTimeAsync(49);
    expect(done).toBe(false);
    await jest.advanceTimersByTimeAsync(1);
    expect(done).toBe(true);
    await p;
  });

  it('falls back to the built-in default for missing or invalid values', async () => {
    const badValues: Array<Record<string, unknown>> = [
      {}, // key absent
      { workerStartStaggerMs: 'garbage' },
      { workerStartStaggerMs: -5 },
      { workerStartStaggerMs: null },
    ];
    for (const values of badValues) {
      getValues.mockResolvedValue(values);
      let done = false;
      const p = initialStartDelay().then(() => {
        done = true;
      });
      await jest.advanceTimersByTimeAsync(Math.floor(DEFAULT_START_STAGGER_MS * 0.5) - 1);
      expect(done).toBe(false);
      await jest.advanceTimersByTimeAsync(1);
      expect(done).toBe(true);
      await p;
    }
  });

  it('keeps the built-in default when the settings read fails', async () => {
    getValues.mockRejectedValue(new Error('db down at boot'));
    let done = false;
    const p = initialStartDelay().then(() => {
      done = true;
    });
    await jest.advanceTimersByTimeAsync(Math.floor(DEFAULT_START_STAGGER_MS * 0.5));
    expect(done).toBe(true);
    await p;
  });
});

describe('runAsLeader rolling start wiring (v0.19.5)', () => {
  it('delays the first beat after acquiring leadership by the stagger amount', async () => {
    // Real timers, small window: 100 ms * 0.5 = 50 ms before startWork runs.
    getValues.mockResolvedValue({ workerStartStaggerMs: 100 });
    const randSpy = jest.spyOn(Math, 'random').mockReturnValue(0.5);
    const fakeClient = {
      query: jest.fn(async () => ({ rows: [{ acquired: true }] })),
      release: jest.fn(),
    };
    (pool.connect as jest.Mock).mockResolvedValue(fakeClient);

    const startWork = jest.fn(async () => () => {});
    const stop = await runAsLeader(LEADER_KEYS.telemetry, 'stagger-test', startWork);

    // Leadership is acquired immediately; the first beat must NOT be yet.
    await new Promise((r) => setTimeout(r, 30));
    expect(startWork).not.toHaveBeenCalled();
    // …and it runs after the stagger delay.
    await new Promise((r) => setTimeout(r, 150));
    expect(startWork).toHaveBeenCalledTimes(1);

    await stop();
    randSpy.mockRestore();
    getValues.mockReset();
  });
});
