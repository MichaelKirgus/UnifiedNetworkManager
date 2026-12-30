/**
 * Unit tests for the canonical dnszone.record.* contract (intents.ts).
 * Pure — no network, no filesystem. Keeps the registry and the schemas in sync
 * so a plugin advertising a canonical subset is always validated against the
 * superset contract, and so the zone family never collides with the internal
 * dns.set/delete/rename model.
 */

import {
  INTENT_DNSZONE_RECORD_ADD,
  INTENT_DNSZONE_RECORD_UPDATE,
  INTENT_DNSZONE_RECORD_DELETE,
  DNSZONE_RECORD_ADD_SCHEMA,
  DNSZONE_RECORD_UPDATE_SCHEMA,
  DNSZONE_RECORD_DELETE_SCHEMA,
  CANONICAL_INTENTS,
  CANONICAL_INTENT_SCHEMAS,
  isCanonicalIntent,
} from './intents';

describe('canonical dnszone.record intents', () => {
  it('registers all three ids in CANONICAL_INTENTS', () => {
    for (const id of [INTENT_DNSZONE_RECORD_ADD, INTENT_DNSZONE_RECORD_UPDATE, INTENT_DNSZONE_RECORD_DELETE]) {
      expect(CANONICAL_INTENTS).toContain(id);
      expect(isCanonicalIntent(id)).toBe(true);
    }
  });

  it('registers every id with a superset schema', () => {
    expect(CANONICAL_INTENT_SCHEMAS[INTENT_DNSZONE_RECORD_ADD]).toBe(DNSZONE_RECORD_ADD_SCHEMA);
    expect(CANONICAL_INTENT_SCHEMAS[INTENT_DNSZONE_RECORD_UPDATE]).toBe(DNSZONE_RECORD_UPDATE_SCHEMA);
    expect(CANONICAL_INTENT_SCHEMAS[INTENT_DNSZONE_RECORD_DELETE]).toBe(DNSZONE_RECORD_DELETE_SCHEMA);
  });

  it('add schema is the full content address (no identity field, value required)', () => {
    expect(DNSZONE_RECORD_ADD_SCHEMA['domain']?.required).toBe(true);
    expect(DNSZONE_RECORD_ADD_SCHEMA['hostname']?.required).toBe(true);
    expect(DNSZONE_RECORD_ADD_SCHEMA['type']?.required).toBe(true);
    expect(DNSZONE_RECORD_ADD_SCHEMA['destination']?.required).toBe(true);
    expect(DNSZONE_RECORD_ADD_SCHEMA['priority']?.required).toBe(false);
    expect(DNSZONE_RECORD_ADD_SCHEMA['ttl']?.required).toBe(false);
    // Identity fields belong to update/delete, never to add.
    expect(DNSZONE_RECORD_ADD_SCHEMA['vendorRecordId']).toBeUndefined();
  });

  it('update schema is a partial update — value fields optional, identity optional', () => {
    expect(DNSZONE_RECORD_UPDATE_SCHEMA['domain']?.required).toBe(true);
    expect(DNSZONE_RECORD_UPDATE_SCHEMA['hostname']?.required).toBe(true);
    expect(DNSZONE_RECORD_UPDATE_SCHEMA['type']?.required).toBe(true);
    // Absent-fields-not-written: every mutable field is optional.
    expect(DNSZONE_RECORD_UPDATE_SCHEMA['destination']?.required).toBe(false);
    expect(DNSZONE_RECORD_UPDATE_SCHEMA['priority']?.required).toBe(false);
    expect(DNSZONE_RECORD_UPDATE_SCHEMA['ttl']?.required).toBe(false);
    expect(DNSZONE_RECORD_UPDATE_SCHEMA['oldDestination']?.required).toBe(false);
    expect(DNSZONE_RECORD_UPDATE_SCHEMA['vendorRecordId']?.required).toBe(false);
  });

  it('delete schema requires the content address, disambiguator optional', () => {
    expect(DNSZONE_RECORD_DELETE_SCHEMA['domain']?.required).toBe(true);
    expect(DNSZONE_RECORD_DELETE_SCHEMA['hostname']?.required).toBe(true);
    expect(DNSZONE_RECORD_DELETE_SCHEMA['type']?.required).toBe(true);
    expect(DNSZONE_RECORD_DELETE_SCHEMA['destination']?.required).toBe(false);
    expect(DNSZONE_RECORD_DELETE_SCHEMA['vendorRecordId']?.required).toBe(false);
  });

  it('the zone family does not collide with the internal dns.* model', () => {
    for (const id of [INTENT_DNSZONE_RECORD_ADD, INTENT_DNSZONE_RECORD_UPDATE, INTENT_DNSZONE_RECORD_DELETE]) {
      expect(['dns.set', 'dns.delete', 'dns.rename']).not.toContain(id);
    }
  });
});
