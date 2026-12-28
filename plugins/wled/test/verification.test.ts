/**
 * Unit tests for wled.state.set's verification read-back.
 *
 * state.set POSTs /json {state}, then re-reads GET /json/state and reports
 * verified:true only when the controller confirms the on/bri that was set.
 * The read-back is SOFT — mirroring wled.rename, the plugin's existing
 * verified-write convention: a device that is slow to answer, mid
 * crossfade-transition, or clamping brightness (WLED never reports bri 0; it
 * keeps the last non-zero value) yields success:true with `verified` ABSENT —
 * never a fabricated verified:true, and never a hard failure of a change the
 * device already accepted. A rejected POST still hard-fails before any re-read.
 *
 * The device side is the stubbed client module (postJson + get); the action is
 * driven through the real registry seam, and both the confirm and the soft-miss
 * branches are asserted.
 */
import { wledActions } from '../src/actions';
import type { WledActionContext } from '../src/actions';
import { get, postJson } from '../src/client';

jest.mock('../src/client', () => ({
  getCfg: jest.fn(),
  get: jest.fn(),
  getInfo: jest.fn(),
  postJson: jest.fn(),
  postMultipart: jest.fn(),
}));

const mockGet = get as unknown as jest.Mock;
const mockPostJson = postJson as unknown as jest.Mock;

function ctxFor(): WledActionContext {
  return {
    client: { address: 'http://wled-test.local', timeoutMs: 5_000 },
    deviceId: 'dev-wled-1',
    pin: '',
  };
}

const stateAction = wledActions.getAction('wled.state.set')!;

beforeEach(() => {
  jest.clearAllMocks();
});

describe('wled.state.set — verification read-back (soft, mirrors wled.rename)', () => {
  it('reports verified:true when the /json/state re-read confirms on and bri', async () => {
    const ctx = ctxFor();
    mockPostJson.mockResolvedValue({ ok: true, status: 200 });
    mockGet.mockResolvedValue({ ok: true, status: 200, data: { on: true, bri: 128 } });
    const r = await stateAction.execute(ctx, { on: true, bri: 128 });
    expect(r.success).toBe(true);
    expect(r.applied).toBe(true);
    expect(r.verified).toBe(true);
    // The POST carried the (clamped) state; the re-read hit the state endpoint.
    expect(mockPostJson).toHaveBeenCalledWith(ctx.client, '/json', { state: { on: true, bri: 128 } });
    expect(mockGet).toHaveBeenCalledWith(ctx.client, '/json/state');
  });

  it('omits verified (soft) when the re-read mismatches — never a fabricated true', async () => {
    const ctx = ctxFor();
    mockPostJson.mockResolvedValue({ ok: true, status: 200 });
    // Mid crossfade-transition: the device reports 180 instead of the 128 set.
    mockGet.mockResolvedValue({ ok: true, status: 200, data: { on: true, bri: 180 } });
    const r = await stateAction.execute(ctx, { on: true, bri: 128 });
    expect(r.success).toBe(true);
    expect(r.applied).toBe(true);
    expect(r.verified).toBeUndefined();
    expect(String((r.details as Record<string, unknown>).note)).toMatch(/could not confirm/i);
  });

  it('omits verified (soft) when the re-read is unreadable — failure is not read as a hard miss', async () => {
    const ctx = ctxFor();
    mockPostJson.mockResolvedValue({ ok: true, status: 200 });
    mockGet.mockResolvedValue({ ok: false, status: 500, error: 'timeout' });
    const r = await stateAction.execute(ctx, { on: true });
    expect(r.success).toBe(true);
    expect(r.applied).toBe(true);
    expect(r.verified).toBeUndefined();
  });

  it('compares only the fields that were set — an on-only change ignores brightness', async () => {
    const ctx = ctxFor();
    mockPostJson.mockResolvedValue({ ok: true, status: 200 });
    // bri is present but stale (200); only `on` was requested, so only `on` is compared.
    mockGet.mockResolvedValue({ ok: true, status: 200, data: { on: false, bri: 200 } });
    const r = await stateAction.execute(ctx, { on: false });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('hard-fails when the device rejects the POST — no read-back is attempted', async () => {
    const ctx = ctxFor();
    mockPostJson.mockResolvedValue({ ok: false, status: 400, error: 'bad request' });
    const r = await stateAction.execute(ctx, { on: true, bri: 128 });
    expect(r.success).toBe(false);
    expect(r.verified).toBeUndefined();
    expect(mockGet).not.toHaveBeenCalled();
  });
});