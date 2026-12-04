/**
 * Unit tests for the canonical firewall-rule contract (intents.ts).
 * Pure — no network, no filesystem. Keeps the registry and the schemas in sync
 * so a plugin advertising a canonical subset is always validated against the
 * superset contract.
 */

import {
  INTENT_FIREWALL_RULE_ADD,
  INTENT_FIREWALL_RULE_UPDATE,
  INTENT_FIREWALL_RULE_TOGGLE,
  INTENT_FIREWALL_RULE_DELETE,
  INTENT_FIREWALL_APPLY,
  FIREWALL_RULE_ADD_SCHEMA,
  FIREWALL_RULE_UPDATE_SCHEMA,
  FIREWALL_RULE_TOGGLE_SCHEMA,
  FIREWALL_RULE_DELETE_SCHEMA,
  FIREWALL_APPLY_SCHEMA,
  CANONICAL_INTENTS,
  CANONICAL_INTENT_SCHEMAS,
  isCanonicalIntent,
} from './intents';

describe('canonical firewall-rule intents', () => {
  it('registers all five ids in CANONICAL_INTENTS', () => {
    for (const id of [INTENT_FIREWALL_RULE_ADD, INTENT_FIREWALL_RULE_UPDATE, INTENT_FIREWALL_RULE_TOGGLE, INTENT_FIREWALL_RULE_DELETE, INTENT_FIREWALL_APPLY]) {
      expect(CANONICAL_INTENTS).toContain(id);
      expect(isCanonicalIntent(id)).toBe(true);
    }
  });

  it('registers every id with a superset schema', () => {
    expect(Object.keys(CANONICAL_INTENT_SCHEMAS)).toContain(INTENT_FIREWALL_RULE_ADD);
    expect(Object.keys(CANONICAL_INTENT_SCHEMAS)).toContain(INTENT_FIREWALL_RULE_UPDATE);
    expect(Object.keys(CANONICAL_INTENT_SCHEMAS)).toContain(INTENT_FIREWALL_RULE_TOGGLE);
    expect(Object.keys(CANONICAL_INTENT_SCHEMAS)).toContain(INTENT_FIREWALL_RULE_DELETE);
    expect(Object.keys(CANONICAL_INTENT_SCHEMAS)).toContain(INTENT_FIREWALL_APPLY);
  });

  it('add schema is the flat superset contract (no identity field required)', () => {
    expect(FIREWALL_RULE_ADD_SCHEMA.vendorRuleId).toBeUndefined();
    expect(FIREWALL_RULE_ADD_SCHEMA.action).toBeDefined();
    expect(FIREWALL_RULE_ADD_SCHEMA.description).toBeDefined();
    expect(FIREWALL_RULE_ADD_SCHEMA.enabled).toBeDefined();
  });

  it('update schema requires vendorRuleId and patches only provided fields', () => {
    expect((FIREWALL_RULE_UPDATE_SCHEMA.vendorRuleId as { required?: boolean }).required).toBe(true);
    // optional fields must not be required — a partial patch is valid
    for (const key of ['description', 'enabled', 'action', 'protocol', 'sourceIp', 'destIp', 'sourcePort', 'destPort', 'scope', 'ipVersion']) {
      const field = FIREWALL_RULE_UPDATE_SCHEMA[key] as { required?: boolean } | undefined;
      expect(field).toBeDefined();
      expect(field!.required).not.toBe(true);
    }
  });

  it('toggle schema requires both identity and the new state', () => {
    expect((FIREWALL_RULE_TOGGLE_SCHEMA.vendorRuleId as { required?: boolean }).required).toBe(true);
    expect((FIREWALL_RULE_TOGGLE_SCHEMA.enabled as { required?: boolean }).required).toBe(true);
  });

  it('delete and apply schemas are identity-only / empty', () => {
    expect((FIREWALL_RULE_DELETE_SCHEMA.vendorRuleId as { required?: boolean }).required).toBe(true);
    expect(FIREWALL_RULE_DELETE_SCHEMA.enabled).toBeUndefined();
    expect(Object.keys(FIREWALL_APPLY_SCHEMA)).toHaveLength(0);
  });

  it('every canonical firewall id is load-bearing in CANONICAL_INTENTS (no duplicates)', () => {
    const fwIds = CANONICAL_INTENTS.filter((id) => id.startsWith('firewall.'));
    expect(new Set(fwIds).size).toBe(fwIds.length);
    expect(fwIds).toHaveLength(5);
  });
});
