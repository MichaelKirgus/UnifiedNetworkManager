/**
 * Unit tests for the canonical llm.* intents (intents.ts).
 * Pure — no network, no filesystem. Keeps the registry and the schemas in sync
 * so a plugin advertising a canonical subset is always validated against the
 * superset contract.
 */

import {
  INTENT_LLM_DEPLOYMENT_TOGGLE,
  INTENT_LLM_TEST_CONNECTION,
  LLM_DEPLOYMENT_TOGGLE_SCHEMA,
  LLM_TEST_CONNECTION_SCHEMA,
  CANONICAL_INTENTS,
  CANONICAL_INTENT_SCHEMAS,
} from './intents';

describe('llm.* canonical intents', () => {
  it('registers both ids in CANONICAL_INTENTS', () => {
    expect(CANONICAL_INTENTS).toContain(INTENT_LLM_DEPLOYMENT_TOGGLE);
    expect(CANONICAL_INTENTS).toContain(INTENT_LLM_TEST_CONNECTION);
    expect(INTENT_LLM_DEPLOYMENT_TOGGLE).toBe('llm.deployment.toggle');
    expect(INTENT_LLM_TEST_CONNECTION).toBe('llm.test_connection');
  });

  it('exposes superset schemas for both ids', () => {
    expect(CANONICAL_INTENT_SCHEMAS[INTENT_LLM_DEPLOYMENT_TOGGLE]).toBe(LLM_DEPLOYMENT_TOGGLE_SCHEMA);
    expect(CANONICAL_INTENT_SCHEMAS[INTENT_LLM_TEST_CONNECTION]).toBe(LLM_TEST_CONNECTION_SCHEMA);
  });

  it('toggle schema: vendorRuleId (string 1..256, required) + enabled (boolean, required)', () => {
    expect(LLM_DEPLOYMENT_TOGGLE_SCHEMA.vendorRuleId).toMatchObject({ type: 'string', required: true, minLength: 1, maxLength: 256 });
    expect(LLM_DEPLOYMENT_TOGGLE_SCHEMA.enabled).toMatchObject({ type: 'boolean', required: true });
  });

  it('test-connection schema: model (string 1..256, required)', () => {
    expect(LLM_TEST_CONNECTION_SCHEMA.model).toMatchObject({ type: 'string', required: true, minLength: 1, maxLength: 256 });
  });
});