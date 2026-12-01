import {
  WorkerTriggerError,
  getWorkerTriggerState,
  registerWorkerTrigger,
  triggerWorker,
  unregisterWorkerTrigger,
} from './trigger';

jest.mock('./stats', () => ({ recordEvent: jest.fn(), setWorkerSchedule: jest.fn() }));

import { recordEvent, setWorkerSchedule } from './stats';

const events = recordEvent as jest.Mock;
const schedule = setWorkerSchedule as jest.Mock;

describe('worker manual-trigger registry (Workers & HA "Run now")', () => {
  afterEach(() => {
    events.mockReset();
    schedule.mockReset();
    // The registry is module-global — drop every hook the tests installed.
    for (const name of ['w1', 'w2', 'slow', 'boom']) unregisterWorkerTrigger(name);
  });

  it('reports unregistered state for unknown workers', () => {
    expect(getWorkerTriggerState('nope')).toEqual({ registered: false, inFlight: false });
  });

  it('tracks registration and unregistration', () => {
    registerWorkerTrigger('w1', async () => {});
    expect(getWorkerTriggerState('w1').registered).toBe(true);
    unregisterWorkerTrigger('w1');
    expect(getWorkerTriggerState('w1')).toEqual({ registered: false, inFlight: false });
  });

  it('seeds the next-run estimate from the registered period', () => {
    registerWorkerTrigger('w1', async () => {}, 30_000);
    expect(schedule).toHaveBeenCalledWith('w1', 30_000);
  });

  it('clears the schedule when no period is given and on unregister', () => {
    registerWorkerTrigger('w2', async () => {});
    expect(schedule).toHaveBeenLastCalledWith('w2', null);
    unregisterWorkerTrigger('w2');
    expect(schedule).toHaveBeenLastCalledWith('w2', null);
  });

  it('rejects with 409 for a worker that is not running here', async () => {
    await expect(triggerWorker('standby-only')).rejects.toMatchObject({
      status: 409,
      message: expect.stringContaining('not running on this instance'),
    });
    expect(events).not.toHaveBeenCalled();
  });

  it('fires the beat and records start/finish events', async () => {
    const beat = jest.fn(async () => 'ok');
    registerWorkerTrigger('w1', beat);
    await triggerWorker('w1');
    expect(beat).toHaveBeenCalledTimes(1);
    expect(events).toHaveBeenCalledWith('manual-trigger', 'w1: manual beat started', 'w1');
    expect(events).toHaveBeenCalledWith('manual-trigger', 'w1: manual beat finished', 'w1');
  });

  it('rejects a second manual trigger while one is in flight, then allows again', async () => {
    let release!: (v?: unknown) => void;
    registerWorkerTrigger('slow', () => new Promise((r) => (release = r)));

    const first = triggerWorker('slow');
    expect(getWorkerTriggerState('slow').inFlight).toBe(true);
    await expect(triggerWorker('slow')).rejects.toMatchObject({
      status: 409,
      message: expect.stringContaining('already running'),
    });

    release();
    await first;
    expect(getWorkerTriggerState('slow').inFlight).toBe(false);

    // After completion the worker is triggerable again.
    const again = jest.fn(async () => {});
    registerWorkerTrigger('slow', again);
    await triggerWorker('slow');
    expect(again).toHaveBeenCalledTimes(1);
  });

  it('re-throws a failed beat, records the failure, and clears in-flight state', async () => {
    registerWorkerTrigger('boom', async () => {
      throw new Error('db down');
    });
    await expect(triggerWorker('boom')).rejects.toThrow('db down');
    expect(events).toHaveBeenCalledWith(
      'manual-trigger',
      'boom: manual beat failed — db down',
      'boom',
    );
    // finally-block cleanup: the worker must be triggerable again afterwards.
    const recovered = jest.fn(async () => {});
    registerWorkerTrigger('boom', recovered);
    await triggerWorker('boom');
    expect(recovered).toHaveBeenCalledTimes(1);
  });

  it('unregister clears a stale in-flight marker', async () => {
    let release!: (v?: unknown) => void;
    registerWorkerTrigger('w2', () => new Promise((r) => (release = r)));
    const first = triggerWorker('w2');
    expect(getWorkerTriggerState('w2').inFlight).toBe(true);

    // Worker stopped mid-beat (leadership lost): the stop closure unregisters.
    unregisterWorkerTrigger('w2');
    release();
    await first;
    expect(getWorkerTriggerState('w2')).toEqual({ registered: false, inFlight: false });
  });
});

describe('WorkerTriggerError', () => {
  it('carries the HTTP status and is an Error instance', () => {
    const err = new WorkerTriggerError(409, 'nope');
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('WorkerTriggerError');
    expect(err.status).toBe(409);
  });
});
