// @vitest-environment jsdom
/**
 * Unit tests for the shared usePlanTracking hook — the plan-polling block the
 * plan-running pages used to carry verbatim. Pins the behaviour the extraction
 * must preserve exactly:
 *
 *  - polling lifecycle: an interval starts once a plan is tracked, polls
 *    api.getPlan every 3 s, and stops (interval cleared) when the plan list
 *    empties or the hook unmounts;
 *  - the terminal-status set is EXACTLY ['succeeded', 'failed', 'cancelled'] —
 *    anything else (e.g. 'unverified', 'executing') keeps polling;
 *  - on settle: the plan is dropped from pendingPlans, api.refreshDevices is
 *    called with entry.deviceIds, and the page query key is invalidated;
 *  - the error-notice path: failed/cancelled settle through onNotice with the
 *    default "A plan for <what> finished with errors — …" text (or the page's
 *    custom errorMessage), succeeded never notifies;
 *  - the pendingPlans / isTracking surface and the onSettled callback.
 *
 * The api client is fully mocked (house pattern from executionMode.test.ts);
 * timers are faked so the 3 s cadence is asserted, not waited on.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook, act, cleanup } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { ReactNode } from 'react';

vi.mock('../api/client', () => ({
  api: {
    getPlan: vi.fn(),
    refreshDevices: vi.fn(),
  },
}));

import { api } from '../api/client';
import { usePlanTracking, type UsePlanTrackingOptions } from './usePlanTracking';

const apiMock = api as unknown as {
  getPlan: ReturnType<typeof vi.fn>;
  refreshDevices: ReturnType<typeof vi.fn>;
};

/** Renders the hook inside a fresh QueryClientProvider; returns the hook utils
 * plus a spy on the client's invalidateQueries so the key can be asserted. */
function setup(options: Partial<UsePlanTrackingOptions> = {}) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  );
  const utils = renderHook(
    (props: { opts: UsePlanTrackingOptions }) => usePlanTracking(props.opts),
    {
      wrapper,
      initialProps: {
        opts: { invalidateKey: ['containers'], onNotice: vi.fn(), ...options },
      },
    },
  );
  const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');
  return { ...utils, queryClient, invalidateSpy };
}

/** Advances the fake clock by one polling tick and flushes the async callback. */
async function tick(ms = 3000) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.useFakeTimers();
  apiMock.getPlan.mockResolvedValue({ id: 'plan-1', status: 'executing', steps: [] });
  apiMock.refreshDevices.mockResolvedValue(undefined);
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe('usePlanTracking', () => {
  it('trackPlan registers the plan; pendingPlans/isTracking reflect it', () => {
    const { result } = setup();
    expect(result.current.isTracking).toBe(false);
    expect(result.current.pendingPlans).toEqual({});

    act(() => {
      result.current.trackPlan('plan-1', ['d1', 'd2'], ['App']);
    });

    expect(result.current.isTracking).toBe(true);
    expect(result.current.pendingPlans).toEqual({
      'plan-1': { deviceIds: ['d1', 'd2'], names: ['App'] },
    });
  });

  it('does not poll before any plan is tracked', async () => {
    setup();
    await tick(6000);
    expect(apiMock.getPlan).not.toHaveBeenCalled();
  });

  it('polls api.getPlan once per 3 s tick while the plan is non-terminal', async () => {
    const { result } = setup();
    act(() => {
      result.current.trackPlan('plan-1', ['d1'], ['App']);
    });

    await tick();
    expect(apiMock.getPlan).toHaveBeenCalledTimes(1);
    expect(apiMock.getPlan).toHaveBeenCalledWith('plan-1');
    // Still executing → keeps polling, nothing settles.
    await tick();
    expect(apiMock.getPlan).toHaveBeenCalledTimes(2);
    expect(result.current.isTracking).toBe(true);
    expect(apiMock.refreshDevices).not.toHaveBeenCalled();
  });

  it("the terminal-status set is EXACTLY succeeded/failed/cancelled — 'unverified' keeps polling", async () => {
    const { result } = setup();
    act(() => {
      result.current.trackPlan('plan-1', ['d1']);
    });

    apiMock.getPlan.mockResolvedValue({ id: 'plan-1', status: 'unverified', steps: [] });
    await tick();
    expect(result.current.isTracking).toBe(true);
    expect(apiMock.refreshDevices).not.toHaveBeenCalled();

    // …but 'succeeded' IS terminal and stops the polling.
    apiMock.getPlan.mockResolvedValue({ id: 'plan-1', status: 'succeeded', steps: [] });
    await tick();
    expect(result.current.isTracking).toBe(false);
    expect(apiMock.getPlan).toHaveBeenCalledTimes(2);
    await tick();
    expect(apiMock.getPlan).toHaveBeenCalledTimes(2); // interval cleared — no more polls
  });

  it('on settle: drops the plan, refreshes entry.deviceIds, invalidates the key', async () => {
    const { result, invalidateSpy } = setup({ invalidateKey: ['dns'] });
    act(() => {
      result.current.trackPlan('plan-1', ['d1', 'd2'], ['Entry']);
    });

    apiMock.getPlan.mockResolvedValue({ id: 'plan-1', status: 'succeeded', steps: [] });
    await tick();

    expect(apiMock.refreshDevices).toHaveBeenCalledTimes(1);
    expect(apiMock.refreshDevices).toHaveBeenCalledWith(['d1', 'd2']);
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ['dns'] });
    expect(result.current.pendingPlans).toEqual({});
    expect(result.current.isTracking).toBe(false);
  });

  it('failed/cancelled settle through onNotice with the default text; succeeded never notifies', async () => {
    const onNotice = vi.fn();
    const { result } = setup({ onNotice });

    // failed → default interpolated text using the first name.
    act(() => {
      result.current.trackPlan('plan-1', ['d1'], ['My App']);
    });
    apiMock.getPlan.mockResolvedValue({ id: 'plan-1', status: 'failed', steps: [] });
    await tick();
    expect(onNotice).toHaveBeenCalledWith({
      kind: 'error',
      text: 'A plan for My App finished with errors — check the Plans page.',
    });

    // cancelled → same default text path.
    act(() => {
      result.current.trackPlan('plan-2', ['d9'], ['Other']);
    });
    apiMock.getPlan.mockResolvedValue({ id: 'plan-2', status: 'cancelled', steps: [] });
    await tick();
    expect(onNotice).toHaveBeenCalledTimes(2);
    expect(onNotice).toHaveBeenLastCalledWith({
      kind: 'error',
      text: 'A plan for Other finished with errors — check the Plans page.',
    });

    // succeeded → no notice at all.
    onNotice.mockClear();
    act(() => {
      result.current.trackPlan('plan-3', ['d3'], ['Fine']);
    });
    apiMock.getPlan.mockResolvedValue({ id: 'plan-3', status: 'succeeded', steps: [] });
    await tick();
    expect(onNotice).not.toHaveBeenCalled();
  });

  it('the default notice falls back to the device ids when the entry carries no names', async () => {
    const onNotice = vi.fn();
    const { result } = setup({ onNotice });
    act(() => {
      result.current.trackPlan('plan-1', ['d1', 'd2']);
    });
    apiMock.getPlan.mockResolvedValue({ id: 'plan-1', status: 'failed', steps: [] });
    await tick();
    expect(onNotice).toHaveBeenCalledWith({
      kind: 'error',
      text: 'A plan for d1, d2 finished with errors — check the Plans page.',
    });
  });

  it('a custom errorMessage replaces the default notice text', async () => {
    const onNotice = vi.fn();
    const { result } = setup({ onNotice, errorMessage: 'A mail plan finished with errors — check the Plans page.' });
    act(() => {
      result.current.trackPlan('plan-1', ['d1']);
    });
    apiMock.getPlan.mockResolvedValue({ id: 'plan-1', status: 'failed', steps: [] });
    await tick();
    expect(onNotice).toHaveBeenCalledWith({
      kind: 'error',
      text: 'A mail plan finished with errors — check the Plans page.',
    });
  });

  it('a transient getPlan error keeps the plan pending (no settle, no refresh)', async () => {
    const { result } = setup();
    act(() => {
      result.current.trackPlan('plan-1', ['d1']);
    });

    apiMock.getPlan.mockRejectedValueOnce(new Error('boom'));
    await tick();
    expect(result.current.isTracking).toBe(true);
    expect(apiMock.refreshDevices).not.toHaveBeenCalled();

    // Next tick recovers and settles normally.
    apiMock.getPlan.mockResolvedValue({ id: 'plan-1', status: 'succeeded', steps: [] });
    await tick();
    expect(result.current.isTracking).toBe(false);
  });

  it('a refreshDevices error is swallowed — the plan still settles and the key still invalidates', async () => {
    const { result, invalidateSpy } = setup();
    act(() => {
      result.current.trackPlan('plan-1', ['d1']);
    });
    apiMock.getPlan.mockResolvedValue({ id: 'plan-1', status: 'failed', steps: [] });
    apiMock.refreshDevices.mockRejectedValueOnce(new Error('refresh boom'));
    await tick();

    expect(result.current.isTracking).toBe(false);
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ['containers'] });
  });

  it('onSettled fires with the settled plan and its entry', async () => {
    const onSettled = vi.fn();
    const { result } = setup({ onSettled });
    act(() => {
      result.current.trackPlan('plan-1', ['d1', 'd2'], ['App']);
    });
    const plan = { id: 'plan-1', status: 'succeeded', steps: [] };
    apiMock.getPlan.mockResolvedValue(plan);
    await tick();

    expect(onSettled).toHaveBeenCalledTimes(1);
    expect(onSettled).toHaveBeenCalledWith(plan, { deviceIds: ['d1', 'd2'], names: ['App'] });
  });

  it('unmount clears the interval — no further polls', async () => {
    const { result, unmount } = setup();
    act(() => {
      result.current.trackPlan('plan-1', ['d1']);
    });
    await tick();
    expect(apiMock.getPlan).toHaveBeenCalledTimes(1);

    unmount();
    await tick(9000);
    expect(apiMock.getPlan).toHaveBeenCalledTimes(1);
  });
});
