/**
 * Unit tests for the SSID→secret credential binding routes (Task 4, plan
 * 2026-12-18-wifi-mobileconfig): GET/PUT/DELETE /wlan/ssid-credentials.
 *
 * House pattern (radius.authEnrich.test.ts / wlan.permissions.test.ts): no
 * supertest — the exported handler seams are driven with fake req/res
 * objects and every collaborator is mocked at a module boundary (db, secrets
 * broker, device scope, wlan import). The secrets lookup is stubbed per the
 * Task 4 brief: listSecrets returns metadata rows only — these routes never
 * decrypt and never type-check a secret (existence only; the
 * psk↔apiKeyNoSecret / peap↔usernamePassword mapping is Task 5).
 *
 * Synthetic ssidKeys only ('TestNet-A' / 'TEST-NET-B') — never real SSID
 * names (redaction directive).
 */

// uuid v14 ESM stub (house pattern: wlan.permissions.test.ts) — the v5 part
// only needs to survive module load: wlan.ts imports wlan/mobileconfig.ts
// (Task 6), which computes its payload-UUID namespace at import time.
jest.mock('uuid', () => ({
  v4: () => '00000000-0000-4000-8000-000000000000',
  v5: Object.assign((value: string) => `5-${value}`, {
    DNS: '6ba7b810-9dad-11d1-80b4-00c04fd430c8',
    URL: '6ba7b811-9dad-11d1-80b4-00c04fd430c8',
  }),
}));

jest.mock('../db', () => ({
  pool: { query: jest.fn() },
  db: {
    query: {
      wlanSsidCredentials: {
        findMany: jest.fn(),
        findFirst: jest.fn(),
      },
    },
    insert: jest.fn(),
    delete: jest.fn(),
  },
}));

// The secrets broker: listSecrets is the ONLY surface the binding routes may
// touch (secretId existence validation + label metadata). Stubbed per brief.
jest.mock('../secretsProvider', () => ({
  listSecrets: jest.fn(),
}));

// Device-scope gate for GET (allowedDeviceIds: null = unrestricted caller).
jest.mock('../deviceAccess', () => ({
  allowedDeviceIds: jest.fn(),
}));

// The import trigger is unrelated to these routes; stub it so this suite does
// not load the plugin-dispatch graph.
jest.mock('../wlan/import', () => ({
  runWlanImport: jest.fn(),
}));

import { Request, Response } from 'express';
import { db } from '../db';
import { listSecrets } from '../secretsProvider';
import { allowedDeviceIds } from '../deviceAccess';
import * as schema from '../db/schema';
import {
  WLAN_CREDENTIAL_ROUTE_PERMISSIONS,
  ssidCredentialListHandler,
  ssidCredentialUpsertHandler,
  ssidCredentialDeleteHandler,
} from './wlan';

const findManyBindings = db.query.wlanSsidCredentials.findMany as jest.Mock;
const findFirstBinding = db.query.wlanSsidCredentials.findFirst as jest.Mock;
const mockInsert = db.insert as jest.Mock;
const mockDelete = db.delete as jest.Mock;
const mockListSecrets = listSecrets as jest.Mock;
const mockAllowedDeviceIds = allowedDeviceIds as jest.Mock;

function makeReq(
  overrides: { query?: Record<string, unknown>; body?: unknown } = {},
): Request {
  return {
    query: overrides.query ?? {},
    body: overrides.body ?? {},
    user: { sub: 'user-1', username: 'tester' },
  } as unknown as Request;
}

function makeRes(): Response & { statusCode: number; body: unknown } {
  const res = {
    statusCode: 0,
    body: undefined as unknown,
    status(code: number) {
      res.statusCode = code;
      return res;
    },
    json(body: unknown) {
      res.body = body;
      return res;
    },
    send() {
      res.body = undefined;
      return res;
    },
  };
  return res as unknown as Response & { statusCode: number; body: unknown };
}

/** Wire db.insert() into the values() → onConflictDoUpdate() chain the
 *  upsert handler uses; returns the spies for assertions. */
function mockUpsertChain() {
  const onConflictDoUpdate = jest.fn().mockResolvedValue(undefined);
  const values = jest.fn().mockReturnValue({ onConflictDoUpdate });
  mockInsert.mockReturnValue({ values });
  return { values, onConflictDoUpdate };
}

/** Wire db.delete() into the where() chain; returns the spy for assertions. */
function mockDeleteChain() {
  const where = jest.fn().mockResolvedValue(undefined);
  mockDelete.mockReturnValue({ where });
  return { where };
}

beforeEach(() => {
  // clearAllMocks (NOT resetAllMocks — reset would wipe the mock
  // implementations set below). Defaults keep every test deterministic.
  jest.clearAllMocks();
  mockAllowedDeviceIds.mockResolvedValue(null); // unrestricted caller
  mockListSecrets.mockResolvedValue([]);
  findManyBindings.mockResolvedValue([]);
  findFirstBinding.mockResolvedValue(undefined);
});

describe('WLAN_CREDENTIAL_ROUTE_PERMISSIONS', () => {
  it('gates the listing on wifi:read and the mutations on wifi:write', () => {
    expect(WLAN_CREDENTIAL_ROUTE_PERMISSIONS).toEqual({
      list: 'wifi:read',
      upsert: 'wifi:write',
      remove: 'wifi:write',
    });
  });
});

describe('PUT /wlan/ssid-credentials — ssidCredentialUpsertHandler', () => {
  it('stores the binding with an upsert on ssidKey and answers 200', async () => {
    mockListSecrets.mockResolvedValue([{ id: 'secret-1', label: 'Test PSK' }]);
    const chain = mockUpsertChain();

    const res = makeRes();
    await ssidCredentialUpsertHandler(
      makeReq({ body: { ssidKey: 'TestNet-A', secretId: 'secret-1', credentialType: 'psk' } }),
      res,
    );

    expect(res.statusCode).toBe(200);
    expect(chain.values).toHaveBeenCalledTimes(1);
    const row = chain.values.mock.calls[0][0] as Record<string, unknown>;
    expect(row).toMatchObject({
      ssidKey: 'TestNet-A',
      secretId: 'secret-1',
      credentialType: 'psk',
    });
    expect(row.id).toBe('00000000-0000-4000-8000-000000000000'); // uuid stub
    expect(typeof row.createdAt).toBe('string');
    expect(row.createdAt).toBe(row.updatedAt);
    // Upsert semantics: the conflict target is the unique ssidKey index, so a
    // repeat PUT UPDATES the row (secret + type + timestamp), never stacks.
    expect(chain.onConflictDoUpdate).toHaveBeenCalledTimes(1);
    const conflict = chain.onConflictDoUpdate.mock.calls[0][0] as {
      target: unknown;
      set: Record<string, unknown>;
    };
    expect(conflict.target).toBe(schema.wlanSsidCredentials.ssidKey);
    expect(conflict.set).toMatchObject({ secretId: 'secret-1', credentialType: 'psk' });
    // Wire shape mirrors the GET listing (metadata only).
    expect(res.body).toMatchObject({
      ssidKey: 'TestNet-A',
      credentialType: 'psk',
      secretId: 'secret-1',
      secretLabel: 'Test PSK',
    });
  });

  it('answers 404 when the referenced secret does not exist', async () => {
    mockListSecrets.mockResolvedValue([{ id: 'other-secret', label: null }]);
    const chain = mockUpsertChain();

    const res = makeRes();
    await ssidCredentialUpsertHandler(
      makeReq({ body: { ssidKey: 'TestNet-A', secretId: 'missing-secret', credentialType: 'psk' } }),
      res,
    );

    expect(res.statusCode).toBe(404);
    expect(res.body).toEqual({ error: 'Secret not found' });
    expect(chain.values).not.toHaveBeenCalled();
  });

  it('updates in place when the same ssidKey is bound twice', async () => {
    mockListSecrets.mockResolvedValue([
      { id: 'secret-1', label: 'Test PSK' },
      { id: 'secret-2', label: 'Test PSK 2' },
    ]);
    const chain = mockUpsertChain();

    await ssidCredentialUpsertHandler(
      makeReq({ body: { ssidKey: 'TestNet-A', secretId: 'secret-1', credentialType: 'psk' } }),
      makeRes(),
    );
    await ssidCredentialUpsertHandler(
      makeReq({ body: { ssidKey: 'TestNet-A', secretId: 'secret-2', credentialType: 'psk' } }),
      makeRes(),
    );

    expect(chain.values).toHaveBeenCalledTimes(2);
    // Both writes go through the SAME conflict target — the unique index on
    // ssidKey keeps exactly one row per SSID; the second PUT updates it.
    expect(chain.onConflictDoUpdate).toHaveBeenCalledTimes(2);
    for (const [conflict] of chain.onConflictDoUpdate.mock.calls) {
      expect((conflict as { target: unknown }).target).toBe(schema.wlanSsidCredentials.ssidKey);
    }
    expect(
      (chain.onConflictDoUpdate.mock.calls[1][0] as { set: Record<string, unknown> }).set.secretId,
    ).toBe('secret-2');
  });

  it('rejects malformed payloads with 400 before touching the broker or the DB', async () => {
    const badBodies: unknown[] = [
      { ssidKey: '', secretId: 'secret-1', credentialType: 'psk' },
      { secretId: 'secret-1', credentialType: 'psk' },
      { ssidKey: 'TestNet-A', credentialType: 'psk' },
      { ssidKey: 'TestNet-A', secretId: 'secret-1' },
      { ssidKey: 'TestNet-A', secretId: 'secret-1', credentialType: 'wep' },
      { ssidKey: 'TestNet-A', secretId: 42, credentialType: 'psk' },
    ];
    for (const body of badBodies) {
      const res = makeRes();
      await ssidCredentialUpsertHandler(makeReq({ body }), res);
      expect(res.statusCode).toBe(400);
    }
    expect(mockListSecrets).not.toHaveBeenCalled();
    expect(mockInsert).not.toHaveBeenCalled();
  });

  it('answers 500 (class-only body) when the secret lookup itself fails', async () => {
    mockListSecrets.mockRejectedValue(new Error('provider down'));
    const res = makeRes();
    await ssidCredentialUpsertHandler(
      makeReq({ body: { ssidKey: 'TestNet-A', secretId: 'secret-1', credentialType: 'psk' } }),
      res,
    );
    expect(res.statusCode).toBe(500);
    expect(res.body).toEqual({ error: 'Internal server error' });
  });
});

describe('GET /wlan/ssid-credentials — ssidCredentialListHandler', () => {
  it('lists bindings as metadata (ssidKey/credentialType/secretId/label) — never decrypted values', async () => {
    findManyBindings.mockResolvedValue([
      {
        id: 'row-1',
        ssidKey: 'TestNet-A',
        secretId: 'secret-1',
        credentialType: 'psk',
        createdAt: '2026-01-01T00:00:00.000Z',
        updatedAt: '2026-01-02T00:00:00.000Z',
      },
      {
        id: 'row-2',
        ssidKey: 'TEST-NET-B',
        secretId: 'secret-gone',
        credentialType: 'peap',
        createdAt: '2026-01-01T00:00:00.000Z',
        updatedAt: '2026-01-01T00:00:00.000Z',
      },
    ]);
    // Only secret-1 still exists in the broker; secret-gone was deleted —
    // its binding degrades to a null label instead of failing the listing.
    mockListSecrets.mockResolvedValue([{ id: 'secret-1', label: 'Test PSK' }]);

    const res = makeRes();
    await ssidCredentialListHandler(makeReq({ query: { deviceId: 'device-1' } }), res);

    expect(res.statusCode).toBe(200);
    // toEqual is EXACT — any extra field (row id, timestamps, broker fields,
    // decrypted material) would fail this assertion.
    expect(res.body).toEqual([
      {
        ssidKey: 'TestNet-A',
        credentialType: 'psk',
        secretId: 'secret-1',
        secretLabel: 'Test PSK',
      },
      {
        ssidKey: 'TEST-NET-B',
        credentialType: 'peap',
        secretId: 'secret-gone',
        secretLabel: null,
      },
    ]);
  });

  it('requires deviceId and enforces the device access scope', async () => {
    const noDevice = makeRes();
    await ssidCredentialListHandler(makeReq({ query: {} }), noDevice);
    expect(noDevice.statusCode).toBe(400);
    expect(noDevice.body).toEqual({ error: 'deviceId query parameter is required' });
    expect(findManyBindings).not.toHaveBeenCalled();

    mockAllowedDeviceIds.mockResolvedValue(new Set(['some-other-device']));
    const denied = makeRes();
    await ssidCredentialListHandler(makeReq({ query: { deviceId: 'device-1' } }), denied);
    expect(denied.statusCode).toBe(403);
    expect(denied.body).toEqual({ error: 'Device is outside your access scope' });
    expect(findManyBindings).not.toHaveBeenCalled();
  });
});

describe('DELETE /wlan/ssid-credentials — ssidCredentialDeleteHandler', () => {
  it('removes the binding and answers 204', async () => {
    findFirstBinding.mockResolvedValue({
      id: 'row-1',
      ssidKey: 'TestNet-A',
      secretId: 'secret-1',
      credentialType: 'psk',
      createdAt: '2026-01-01T00:00:00.000Z',
      updatedAt: '2026-01-01T00:00:00.000Z',
    });
    const chain = mockDeleteChain();

    const res = makeRes();
    await ssidCredentialDeleteHandler(makeReq({ query: { ssidKey: 'TestNet-A' } }), res);

    expect(res.statusCode).toBe(204);
    expect(mockDelete).toHaveBeenCalledTimes(1);
    expect(chain.where).toHaveBeenCalledTimes(1);
  });

  it('answers 404 when no binding exists for the ssidKey', async () => {
    const chain = mockDeleteChain();

    const res = makeRes();
    await ssidCredentialDeleteHandler(makeReq({ query: { ssidKey: 'TEST-NET-B' } }), res);

    expect(res.statusCode).toBe(404);
    expect(res.body).toEqual({ error: 'SSID credential binding not found' });
    expect(chain.where).not.toHaveBeenCalled();
  });

  it('requires ssidKey', async () => {
    const res = makeRes();
    await ssidCredentialDeleteHandler(makeReq({ query: {} }), res);
    expect(res.statusCode).toBe(400);
    expect(res.body).toEqual({ error: 'ssidKey query parameter is required' });
    expect(mockDelete).not.toHaveBeenCalled();
  });
});