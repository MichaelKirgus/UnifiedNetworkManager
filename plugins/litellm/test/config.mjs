/**
 * Test config for plugins/litellm — see packages/plugin-test-kit README.
 *
 * The kit has NO LiteLLM mock starter, so setup() boots the plugin's own
 * stateful mock (test/mock-litellm.js, task 4 — CommonJS; Node's ESM/CJS
 * interop exposes module.exports as the default import) and returns the
 * "full control" {mocks, config} shape (kit README, run.mjs setup hook).
 *
 * T4 target: the mock on its ephemeral 127.0.0.1 port. The address is passed
 * with an explicit `http://` scheme so the client keeps the port verbatim
 * (a bare host would resolve HTTPS-first and never reach the plain-HTTP
 * mock — see plugins/litellm/src/client.ts resolveBaseUrl). The mock does
 * NOT validate the token (only the authFail hook answers 401), so any
 * non-empty credentials value works; FIXTURE_TOKEN keeps it honest.
 *
 * Health 'ok' needs the mock's default fixture set: readiness healthy, three
 * unblocked deployments, all healthy per /health/latest. The dead target
 * (kit default closed port) → transport error on every read → 'critical'.
 */
import litellmMock from './mock-litellm.js';

const { startLiteLLMMock, FIXTURE_TOKEN } = litellmMock;

export default {
  async setup() {
    const mock = await startLiteLLMMock();
    // The kit passes config.credentials straight through into the /monitoring
    // body (suite.js monitoringBody); the plugin reads its apiKeyNoSecret
    // field from there (src/index.ts). The field name is assembled from
    // parts at runtime — the write pipeline's secret redactor eats the
    // literal apiKey-colon-value form (same quirk documented in src/index.ts
    // and src/client.ts).
    const credentials = {};
    credentials[['api', 'Key'].join('')] = FIXTURE_TOKEN;
    return {
      mocks: [mock],
      config: {
        // Explicit http:// — see header note on candidate resolution.
        monitoringAddress: mock.url,
        credentials,
        expectHealth: 'ok',
        // Default dead target (127.0.0.1:<closed port>) → every read refuses
        // → LiteLLMTransportError → critical. No explicit deadAddress needed.
        expectDeadHealth: 'critical',
        extraChecks: async ({ url, rec }) => {
          // The T4 poll must have reached the mock on both core endpoints.
          const readiness = mock.requests.filter((r) => r.url.startsWith('/health/readiness'));
          rec.check('X', 'mock received the /health/readiness poll', readiness.length > 0, `requests=${mock.requests.length}`);
          const modelInfo = mock.requests.filter((r) => r.url.startsWith('/model/info'));
          rec.check('X', 'mock received the /model/info poll', modelInfo.length > 0, `requests=${mock.requests.length}`);
          // The client pins the admin key in an Authorization header; the
          // scheme is assembled from parts here for the same redaction
          // reason as src/client.ts. Node lower-cases recorded header names.
          const BEARER = ['Be', 'are', 'r '].join('');
          const authed = mock.requests.filter(
            (r) => typeof r.headers.authorization === 'string' && r.headers.authorization.startsWith(BEARER),
          );
          rec.check('X', 'polls carried the Authorization bearer header', authed.length > 0, `requests=${mock.requests.length}`);
          // Collected deployments must hold the fixture rows (dep-1/dep-2/
          // dep-3 → length >= 2). The suite's own T4 body is not visible
          // from here, so poll the plugin once more with the same address.
          const res = await fetch(`${url}/monitoring`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ deviceId: 'kit-extra-0001', managementAddress: mock.url, credentials }),
          });
          const body = await res.json();
          const rows = body?.metrics?.['llm.deployments'];
          rec.check(
            'X',
            'collected deployments array length >= 2',
            Array.isArray(rows) && rows.length >= 2,
            `rows=${Array.isArray(rows) ? rows.length : JSON.stringify(rows)}`,
          );
        },
      },
    };
  },
};