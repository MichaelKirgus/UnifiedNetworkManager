/**
 * Unit tests for isOnCooldown (workers/automations.ts).
 *
 * The cooldown check was inlined as seven identical 4-line blocks across the
 * trigger evaluators (metric, app-metric, log, flow, security-finding,
 * container-log, deviceStatus) plus the pending-update path; it is now the
 * single exported isOnCooldown(rule, nowMs) helper. These tests pin its
 * exact semantics: no cooldown configured / never fired → not throttled;
 * a firing strictly younger than cooldownSec*1000 → throttled; an unparseable
 * lastFiredAt (NaN) → NOT throttled (Number.isFinite guard).
 *
 * House pattern (cf. automations.metricTrigger.test.ts): mock the module
 * graph seams (uuid/db/systemSettings/notifications) before importing the
 * worker module.
 */

jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));
jest.mock('../db', () => {
  const pool = { query: jest.fn() };
  return { pool, poolTelemetry: pool, db: { query: {} } };
});
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));
jest.mock('../notifications', () => ({ emitNotification: jest.fn() }));

import { isOnCooldown } from './automations';
import type { Automation } from '../automations/types';

const NOW = Date.parse('2026-12-25T12:00:00.000Z');

function rule(overrides: Partial<Automation>): Automation {
  return {
    id: 'rule-1',
    name: 'test rule',
    enabled: true,
    triggers: [],
    actions: [],
    cooldownSec: 0,
    lastFiredAt: null,
    createdAt: '2026-12-01T00:00:00.000Z',
    updatedAt: '',
    ...overrides,
  };
}

describe('isOnCooldown', () => {
  it('is never throttled when no cooldown is configured (cooldownSec <= 0)', () => {
    expect(isOnCooldown(rule({ cooldownSec: 0, lastFiredAt: new Date(NOW).toISOString() }), NOW)).toBe(false);
    expect(isOnCooldown(rule({ cooldownSec: -5, lastFiredAt: new Date(NOW).toISOString() }), NOW)).toBe(false);
  });

  it('is never throttled when the rule never fired (lastFiredAt null)', () => {
    expect(isOnCooldown(rule({ cooldownSec: 300, lastFiredAt: null }), NOW)).toBe(false);
  });

  it('throttles a firing strictly inside the cooldown window', () => {
    // fired 60 s ago, cooldown 300 s → inside the window
    expect(isOnCooldown(rule({ cooldownSec: 300, lastFiredAt: new Date(NOW - 60_000).toISOString() }), NOW)).toBe(true);
    // boundary: fired exactly cooldownSec*1000 ms ago → NOT inside (strict <)
    expect(isOnCooldown(rule({ cooldownSec: 300, lastFiredAt: new Date(NOW - 300_000).toISOString() }), NOW)).toBe(false);
    // 1 ms past the boundary → inside again
    expect(isOnCooldown(rule({ cooldownSec: 300, lastFiredAt: new Date(NOW - 299_999).toISOString() }), NOW)).toBe(true);
  });

  it('does not throttle when lastFiredAt is unparseable (NaN guard)', () => {
    expect(isOnCooldown(rule({ cooldownSec: 300, lastFiredAt: 'not-a-date' }), NOW)).toBe(false);
  });

  it('throttles regardless of how old nowMs is relative to createdAt', () => {
    // sanity: the check depends only on cooldownSec/lastFiredAt/nowMs
    const r = rule({ cooldownSec: 30, lastFiredAt: new Date(NOW - 10_000).toISOString() });
    expect(isOnCooldown(r, NOW)).toBe(true);
    expect(isOnCooldown(r, NOW + 20_001)).toBe(false);
  });
});
