/**
 * Unit tests for the canonical reverseproxy.host.* contract (intents.ts).
 * Pure — no network, no filesystem. Keeps the registry and the schemas in sync
 * so a plugin advertising a canonical subset is always validated against the
 * superset contract.
 */

import {
  INTENT_REVERSEPROXY_HOST_ADD,
  INTENT_REVERSEPROXY_HOST_UPDATE,
  INTENT_REVERSEPROXY_HOST_TOGGLE,
  INTENT_REVERSEPROXY_HOST_DELETE,
  REVERSEPROXY_HOST_ADD_SCHEMA,
  REVERSEPROXY_HOST_UPDATE_SCHEMA,
  REVERSEPROXY_HOST_TOGGLE_SCHEMA,
  REVERSEPROXY_HOST_DELETE_SCHEMA,
  CANONICAL_INTENTS,
  CANONICAL_INTENT_SCHEMAS,
  isCanonicalIntent,
} from './intents';

describe('canonical reverseproxy.host intents', () => {
  it('registers all four ids in CANONICAL_INTENTS', () => {
    expect(CANONICAL_INTENTS).toEqual(expect.arrayContaining([
      'reverseproxy.host.add', 'reverseproxy.host.update', 'reverseproxy.host.toggle', 'reverseproxy.host.delete',
    ]));
    for (const id of [INTENT_REVERSEPROXY_HOST_ADD, INTENT_REVERSEPROXY_HOST_UPDATE, INTENT_REVERSEPROXY_HOST_TOGGLE, INTENT_REVERSEPROXY_HOST_DELETE]) {
      expect(CANONICAL_INTENTS).toContain(id);
      expect(isCanonicalIntent(id)).toBe(true);
    }
  });

  it('pins the literal id strings (contractual — downstream tasks import them)', () => {
    expect(INTENT_REVERSEPROXY_HOST_ADD).toBe('reverseproxy.host.add');
    expect(INTENT_REVERSEPROXY_HOST_UPDATE).toBe('reverseproxy.host.update');
    expect(INTENT_REVERSEPROXY_HOST_TOGGLE).toBe('reverseproxy.host.toggle');
    expect(INTENT_REVERSEPROXY_HOST_DELETE).toBe('reverseproxy.host.delete');
    expect(isCanonicalIntent('reverseproxy.host.toggle')).toBe(true);
  });

  it('registers every id with a superset schema', () => {
    expect(CANONICAL_INTENT_SCHEMAS['reverseproxy.host.add']).toBeDefined();
    expect(CANONICAL_INTENT_SCHEMAS['reverseproxy.host.update']).toBeDefined();
    expect(CANONICAL_INTENT_SCHEMAS['reverseproxy.host.toggle']).toBeDefined();
    expect(CANONICAL_INTENT_SCHEMAS['reverseproxy.host.delete']).toBeDefined();
    expect(CANONICAL_INTENT_SCHEMAS[INTENT_REVERSEPROXY_HOST_ADD]).toBe(REVERSEPROXY_HOST_ADD_SCHEMA);
    expect(CANONICAL_INTENT_SCHEMAS[INTENT_REVERSEPROXY_HOST_UPDATE]).toBe(REVERSEPROXY_HOST_UPDATE_SCHEMA);
    expect(CANONICAL_INTENT_SCHEMAS[INTENT_REVERSEPROXY_HOST_TOGGLE]).toBe(REVERSEPROXY_HOST_TOGGLE_SCHEMA);
    expect(CANONICAL_INTENT_SCHEMAS[INTENT_REVERSEPROXY_HOST_DELETE]).toBe(REVERSEPROXY_HOST_DELETE_SCHEMA);
  });

  it('add schema: core fields required, enabled optional with default true, no vendorHostId', () => {
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.domains?.required).toBe(true);
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.domains?.type).toBe('array');
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.domains?.items?.type).toBe('string');
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.domains?.items?.minLength).toBe(1);
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.domains?.items?.maxLength).toBe(255);
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.forwardScheme?.required).toBe(true);
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.forwardScheme?.enum).toEqual(['http', 'https']);
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.forwardHost?.required).toBe(true);
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.forwardHost?.minLength).toBe(1);
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.forwardHost?.maxLength).toBe(255);
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.forwardPort?.required).toBe(true);
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.forwardPort?.type).toBe('number');
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.forwardPort?.min).toBe(1);
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.forwardPort?.max).toBe(65535);
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.enabled?.required).toBe(false);
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.enabled?.default).toBe(true);
    // Identity belongs to update/toggle/delete, never to add.
    expect(REVERSEPROXY_HOST_ADD_SCHEMA.vendorHostId).toBeUndefined();
  });

  it('update schema requires vendorHostId; every core field optional (partial update)', () => {
    expect((REVERSEPROXY_HOST_UPDATE_SCHEMA.vendorHostId as { required?: boolean }).required).toBe(true);
    expect(REVERSEPROXY_HOST_UPDATE_SCHEMA.vendorHostId?.maxLength).toBe(64);
    // Absent-fields-not-written: every mutable field is optional.
    for (const key of ['domains', 'forwardScheme', 'forwardHost', 'forwardPort', 'enabled']) {
      const field = REVERSEPROXY_HOST_UPDATE_SCHEMA[key] as { required?: boolean } | undefined;
      expect(field).toBeDefined();
      expect(field!.required).not.toBe(true);
    }
  });

  it('toggle schema requires vendorHostId + enabled and nothing else', () => {
    expect((REVERSEPROXY_HOST_TOGGLE_SCHEMA.vendorHostId as { required?: boolean }).required).toBe(true);
    expect(REVERSEPROXY_HOST_TOGGLE_SCHEMA.vendorHostId?.maxLength).toBe(64);
    expect((REVERSEPROXY_HOST_TOGGLE_SCHEMA.enabled as { required?: boolean }).required).toBe(true);
    expect(REVERSEPROXY_HOST_TOGGLE_SCHEMA.enabled?.type).toBe('boolean');
    expect(Object.keys(REVERSEPROXY_HOST_TOGGLE_SCHEMA).sort()).toEqual(['enabled', 'vendorHostId']);
  });

  it('delete schema is vendorHostId-only (required, maxLength 64)', () => {
    expect(Object.keys(REVERSEPROXY_HOST_DELETE_SCHEMA)).toEqual(['vendorHostId']);
    expect((REVERSEPROXY_HOST_DELETE_SCHEMA.vendorHostId as { required?: boolean }).required).toBe(true);
    expect(REVERSEPROXY_HOST_DELETE_SCHEMA.vendorHostId?.maxLength).toBe(64);
  });

  it('every canonical reverseproxy id is load-bearing in CANONICAL_INTENTS (no duplicates)', () => {
    const rpIds = CANONICAL_INTENTS.filter((id) => id.startsWith('reverseproxy.'));
    expect(new Set(rpIds).size).toBe(rpIds.length);
    expect(rpIds).toHaveLength(4);
  });
});