/**
 * Unit tests for ha.entity.service's verification read-back.
 *
 * ha.entity.service is the generic escape hatch: it calls an arbitrary Home
 * Assistant service. HA answers the call with the states it changed, so —
 * exactly like the turn/install actions — verification reads those changed
 * states rather than a fresh GET (which would race the snapshot TTL cache).
 * With an entityId target, `verified` means "that entity is among the changed
 * states"; without one, "the call changed something". An empty change set
 * leaves verified false (an unverified success plus a note), never a
 * fabricated confirmation; a thrown service call still hard-fails.
 *
 * The client is a minimal stub — ha.entity.service only calls callService —
 * returning a controlled changed-state set per test. The action is driven
 * through the real `execute` dispatch.
 */
import { execute } from '../src/actions';
import type { HaActionClient, HaActionContext } from '../src/actions';
import type { HaStateObject } from '../src/client';

function haState(
  entityId: string,
  state: string,
  attributes: Record<string, unknown> = {},
): HaStateObject {
  return {
    entity_id: entityId,
    state,
    attributes,
    last_changed: '2026-12-28T10:00:00.000Z',
    last_updated: '2026-12-28T10:00:00.000Z',
  };
}

/** Minimal client: ha.entity.service only ever calls callService. */
function clientReturning(changed: HaStateObject[]): HaActionClient {
  return {
    async callService(): Promise<HaStateObject[]> {
      return changed;
    },
  } as unknown as HaActionClient;
}

function clientThrowing(err: Error): HaActionClient {
  return {
    async callService(): Promise<HaStateObject[]> {
      throw err;
    },
  } as unknown as HaActionClient;
}

function ctxFor(client: HaActionClient): HaActionContext {
  return {
    client,
    deviceId: null,
    managementAddress: 'ha.test',
    settings: {},
  } as HaActionContext;
}

describe('ha.entity.service — verification read-back', () => {
  it('reports verified:true when the target entity is among the changed states', async () => {
    const r = await execute(
      'ha.entity.service',
      { service: 'light.turn_on', entityId: 'light.kueche' },
      ctxFor(clientReturning([haState('light.kueche', 'on')])),
    );
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('reports verified:false (soft) when the target entity is NOT among the changed states', async () => {
    const r = await execute(
      'ha.entity.service',
      { service: 'light.turn_on', entityId: 'light.kueche' },
      // The call changed a DIFFERENT entity — our target is unconfirmed.
      ctxFor(clientReturning([haState('light.wohnzimmer', 'on')])),
    );
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
    expect(String((r.details as Record<string, unknown>).note)).toMatch(/not among the states/);
  });

  it('reports verified:true when no entityId is given but the call changed states', async () => {
    const r = await execute(
      'ha.entity.service',
      { service: 'light.turn_on', data: { entity_id: 'light.kueche' } },
      ctxFor(clientReturning([haState('light.kueche', 'on')])),
    );
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('reports verified:false (soft) when no entityId and the call changed nothing', async () => {
    const r = await execute(
      'ha.entity.service',
      { service: 'homeassistant.restart' },
      ctxFor(clientReturning([])),
    );
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
    expect(String((r.details as Record<string, unknown>).note)).toMatch(/no changed states/);
  });

  it('still hard-fails when the service call throws (no verified)', async () => {
    const r = await execute(
      'ha.entity.service',
      { service: 'light.turn_on', entityId: 'light.kueche' },
      ctxFor(clientThrowing(new Error('HA unreachable'))),
    );
    expect(r.success).toBe(false);
    expect(r.verified).toBeUndefined();
  });
});