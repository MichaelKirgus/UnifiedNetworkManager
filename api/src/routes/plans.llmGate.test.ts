/**
 * Gate test for the llm:write domain gate (LiteLLM plugin phase-1, Task 6).
 *
 * The repo has no plans-route HTTP test harness (api/src/routes carries only
 * *.permissions.test.ts router-map pins + feature tests), so per the task
 * ruling the gate is pinned through its exported helper seam: requireLlmWrite
 * is called directly with a fake req (user permissions array) and a fake res
 * (status/json spies). The call-site wiring (authoring + execution re-check,
 * each behind intentActionId.startsWith('llm.')) is verified by review, not
 * here — same division as the DIAGNOSTIC_ROUTE_PERMISSIONS map pins.
 */

// uuid v14 ships an ESM node entry that jest cannot require — plans.ts's
// module graph reaches it via db and createPlanCore (house pattern:
// routes/diagnostics.permissions.test.ts).
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

import type { Request, Response } from 'express';
import { PERMISSION_DESCRIPTIONS } from '../auth/permissions';
import { requireLlmWrite } from './plans';

/** res double whose status()/json() calls are spy-able. */
function fakeRes() {
  const json = jest.fn();
  const status = jest.fn(() => ({ json }));
  const res = { status, json } as unknown as Response;
  return { res, status, json };
}

function reqWith(permissions: string[] | undefined) {
  return { user: permissions === undefined ? undefined : { permissions } } as unknown as Request;
}

describe('requireLlmWrite', () => {
  it('returns false and 403s when llm:write is missing', () => {
    const { res, status, json } = fakeRes();
    expect(requireLlmWrite(reqWith(['configs:apply']), res)).toBe(false);
    expect(status).toHaveBeenCalledWith(403);
    expect(json).toHaveBeenCalledWith({ error: 'Missing required permission: llm:write' });
  });

  it('returns false and 403s when the user carries no permissions claim', () => {
    const { res, status, json } = fakeRes();
    expect(requireLlmWrite(reqWith(undefined), res)).toBe(false);
    expect(status).toHaveBeenCalledWith(403);
    expect(json).toHaveBeenCalledWith({ error: 'Missing required permission: llm:write' });
  });

  it('returns true and leaves res untouched when llm:write is present', () => {
    const { res, status, json } = fakeRes();
    expect(requireLlmWrite(reqWith(['configs:apply', 'llm:write']), res)).toBe(true);
    expect(status).not.toHaveBeenCalled();
    expect(json).not.toHaveBeenCalled();
  });
});

describe('llm:write permission catalog entry', () => {
  it('is registered in PERMISSION_DESCRIPTIONS (drives GET /v1/permissions + the admin backfill)', () => {
    expect(PERMISSION_DESCRIPTIONS['llm:write']).toBeDefined();
  });
});