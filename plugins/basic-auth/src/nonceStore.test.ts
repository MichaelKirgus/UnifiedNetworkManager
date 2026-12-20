/**
 * Tests for the usernameless-login nonce store (burn-on-attempt, design
 * security invariant #3):
 * - consume twice → second false (replay pin — a burned nonce can never
 *   validate a second assertion),
 * - expiry past the 5-min TTL → false,
 * - purgeExpiredNonces drops expired and keeps fresh nonces,
 * - re-binding the same nonce extends its expiry (single entry per nonce).
 *
 * Nonce strings are unique per test: the store is a module-level Map with no
 * reset API (YAGNI — Task 7 consumes only bind/consume/purge), so tests must
 * not share nonces.
 */
import { bindNonce, consumeNonce, purgeExpiredNonces } from './nonceStore';

/** Same window as the store's NONCE_TTL_MS (5 min). */
const TTL_MS = 5 * 60 * 1000;

describe('nonceStore', () => {
  afterEach(() => {
    jest.useRealTimers();
  });

  it('binds then consumes → true', () => {
    bindNonce('bind-then-consume');
    expect(consumeNonce('bind-then-consume')).toBe(true);
  });

  it('consume twice → second is false (replay pin)', () => {
    bindNonce('replay-pin');
    expect(consumeNonce('replay-pin')).toBe(true);
    expect(consumeNonce('replay-pin')).toBe(false);
  });

  it('consume unknown nonce → false', () => {
    expect(consumeNonce('never-bound')).toBe(false);
  });

  it('expired nonce (past TTL + 1ms) → false', () => {
    jest.useFakeTimers();
    bindNonce('expired');
    jest.advanceTimersByTime(TTL_MS + 1);
    expect(consumeNonce('expired')).toBe(false);
  });

  it('purgeExpiredNonces drops expired and keeps fresh', () => {
    jest.useFakeTimers();
    bindNonce('purge-expired'); // expires T0+5min
    jest.advanceTimersByTime(4 * 60 * 1000); // T0+4min — still fresh
    bindNonce('purge-fresh'); // expires T0+9min; lazy purge inside bindNonce keeps both
    jest.advanceTimersByTime(2 * 60 * 1000); // T0+6min — 'purge-expired' expired, 'purge-fresh' fresh
    purgeExpiredNonces();
    // Observable pin: the fresh nonce survives the sweep. ('purge-expired'
    // consumes false whether purged or expired — the drop itself is
    // unobservable through the public API.)
    expect(consumeNonce('purge-fresh')).toBe(true);
    expect(consumeNonce('purge-expired')).toBe(false);
  });

  it('re-binding the same nonce extends its expiry (single entry per nonce)', () => {
    jest.useFakeTimers();
    bindNonce('rebind'); // expires T0+5min
    jest.advanceTimersByTime(4 * 60 * 1000); // T0+4min
    bindNonce('rebind'); // re-bound → single entry, expiry now T0+9min
    jest.advanceTimersByTime(4 * 60 * 1000); // T0+8min — past the ORIGINAL
    // expiry (T0+5min) but before the re-bound one (T0+9min)
    expect(consumeNonce('rebind')).toBe(true); // true only if re-binding extended it
  });
});