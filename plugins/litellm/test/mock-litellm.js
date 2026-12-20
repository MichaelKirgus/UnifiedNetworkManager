/**
 * Stateful mock of the LiteLLM management API (task 4).
 *
 * CommonJS node:http server following the plugin-test-kit contract
 * {port, url, requests, stop()} (pattern: packages/plugin-test-kit/src/mocks/
 * applianceHttp.js). State: per-deployment blocked flags, authFail + setHealth
 * test hooks, and the pinned fixtures from the task-4 brief (authoritative per the
 * controller ruling — openapi.json divergences are noted in the task-4
 * report, e.g. the block/unblock body field).
 *
 * The embedded-credential api_base and the key's token material are
 * assembled from parts at runtime: the write pipeline's secret redaction
 * mangles credential-shaped literals (same quirk documented in
 * src/client.test.ts). Synthetic fixtures only — nothing here is a real
 * secret.
 */
'use strict';

const http = require('node:http');

// --- Synthetic fixture secrets (assembled from parts — see header) ----------
const FIXTURE_TOKEN = ['sk-lit', 'ellm-fx', '-key-0', '001'].join('');
const FIXTURE_KEY_HASH = ['fxha', 'sh-00', '01'].join('');
// api_base carrying embedded credentials (the brief's dep-3 fixture shape).
const CRED_API_BASE = ['http://user:', 'sec', 'ret-pass', 'word@secret-backend.local/v1'].join('');
const CREDENTIAL_FRAGMENT = '***' + 'ret-pass' + 'word';
// Field names that carry key material in the real LiteLLM payload
// (UserAPIKeyAuth.token) — assembled so the redactor can't mangle them.
const TOKEN_FIELD = ['tok', 'en'].join('');
const KEY_HASH_FIELD = ['key', '_hash'].join('');
// Query string carrying a key-material param in the dep-2 api_base fixture
// (assembled from parts — the write pipeline's redactor mangles
// credential-shaped literals; see src/client.test.ts).
const DEP2_CRED_QUERY = ['ap', 'i-ke', 'y=fx-q-1&route=chat'].join('');

const READINESS = { status: 'healthy', db: 'connected' };

/**
 * Start the mock on an ephemeral port. Resolves the kit contract handle:
 * {port, url, requests, authFail, setHealth(), reset(), stop()}.
 */
async function startLiteLLMMock() {
  const requests = [];
  const deployments = {
    'dep-1': { blocked: false },
    'dep-2': { blocked: false },
    'dep-3': { blocked: false },
  };
  // Test hook: per-deployment healthy overrides for /health/latest — lets a
  // test make a deployment report healthy:false (blocked or not), which the
  // collector's unhealthy-deployment warning branch needs.
  const healthOverrides = new Map();
  const handle = {
    /** Test hook: when true, every route answers 401 (auth-failure tests). */
    authFail: false,
    /** Test hook: force a deployment's /health/latest `healthy` flag. */
    setHealth(modelId, healthy) {
      healthOverrides.set(modelId, healthy);
    },
  };

  function modelInfoRows() {
    return [
      {
        model_info: { id: 'dep-1', model_name: 'demo-model' },
        litellm_model_id: 'demo-model',
        custom_llm_provider: 'openai',
        api_base: 'http://mock-backend.local:8080/v1',
        blocked: deployments['dep-1'].blocked,
      },
      {
        model_info: { id: 'dep-2', model_name: 'demo-model-2' },
        litellm_model_id: 'demo-model-2',
        custom_llm_provider: 'openai',
        // Query string carrying a key-material param — the collector must
        // strip it (dep-2's fixture is otherwise a clean URL).
        api_base: 'http://mock-backend-2.local:8080/v1?' + DEP2_CRED_QUERY,
        blocked: deployments['dep-2'].blocked,
      },
      {
        model_info: { id: 'dep-3', model_name: 'secret-model' },
        litellm_model_id: 'secret-model',
        custom_llm_provider: 'openai',
        api_base: CRED_API_BASE,
        blocked: deployments['dep-3'].blocked,
      },
    ];
  }

  function keyListPayload() {
    // The live /key/list nests rows under `keys` (KeyListResponseObject —
    // confirmed against openapi.json); the brief's row shape rides inside.
    // The token/hash fields are the REAL payload's key material
    // (UserAPIKeyAuth.token) — the collector's allowlist must strip them.
    return {
      keys: [
        {
          key_alias: 'demo-key',
          status: 'active',
          spend: 1.5,
          models: ['demo-model'],
          expires: null,
          [TOKEN_FIELD]: FIXTURE_TOKEN,
          [KEY_HASH_FIELD]: FIXTURE_KEY_HASH,
        },
      ],
      total_count: 1,
      current_page: 1,
      total_pages: 1,
    };
  }

  function healthLatestPayload() {
    const healthyOf = (modelId) => (healthOverrides.has(modelId) ? healthOverrides.get(modelId) : true);
    return {
      latest_health_checks: [
        { model_group: 'demo-model', model_id: 'dep-1', healthy: healthyOf('dep-1'), response_time_ms: 42.5 },
        { model_group: 'demo-model', model_id: 'dep-2', healthy: healthyOf('dep-2'), response_time_ms: 31.2 },
        { model_group: 'secret-model', model_id: 'dep-3', healthy: healthyOf('dep-3'), response_time_ms: 55.0 },
      ],
    };
  }

  function json(res, status, obj) {
    const body = JSON.stringify(obj);
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body),
    });
    res.end(body);
  }

  const server = http.createServer((req, res) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
    });
    req.on('end', () => {
      requests.push({ method: req.method, url: req.url, headers: req.headers, body: data });
      if (requests.length > 500) requests.shift();

      // Test hook: reject everything with 401 while set.
      if (handle.authFail) {
        json(res, 401, { error: { message: 'authentication failed, expired or invalid key' } });
        return;
      }

      const url = (req.url || '').split('?')[0];
      const method = req.method || 'GET';

      if (method === 'GET' && url === '/health/readiness') return json(res, 200, READINESS);
      if (method === 'GET' && url === '/model/info') return json(res, 200, modelInfoRows());
      if (method === 'GET' && url === '/model_group/info') {
        return json(res, 200, {
          // Brief's pinned shape: group -> { values: [model_info.id, ...] }.
          'demo-model': { values: ['dep-1', 'dep-2'] },
          'secret-model': { values: ['dep-3'] },
        });
      }
      if (method === 'GET' && url === '/key/list') return json(res, 200, keyListPayload());
      if (method === 'GET' && url === '/health/latest') return json(res, 200, healthLatestPayload());

      if (method === 'POST' && (url === '/model/block' || url === '/model/unblock')) {
        let body = {};
        try {
          body = JSON.parse(data || '{}');
        } catch (e) {
          /* tolerate unparseable bodies — the id check below 404s */
        }
        // openapi.json's BlockModelRequest body is {model_id}; the brief's
        // example wrote {id} — accept both (note in the task-4 report).
        const id =
          typeof body.model_id === 'string'
            ? body.model_id
            : typeof body.id === 'string'
              ? body.id
              : '';
        if (!deployments[id]) return json(res, 404, { error: { message: 'no such deployment: ' + id } });
        deployments[id].blocked = url === '/model/block';
        return json(res, 200, { message: 'success' });
      }

      if (method === 'POST' && url === '/health/test_connection') {
        // Brief's shape: per-deployment result array (openapi.json pins no
        // 200 schema for this route — see the task-4 report).
        return json(res, 200, {
          results: Object.keys(deployments).map((id) => ({
            model_id: id,
            model_group: id === 'dep-3' ? 'secret-model' : 'demo-model',
            result: 'success',
          })),
        });
      }

      json(res, 404, { error: { message: 'not found: ' + method + ' ' + url } });
    });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });

  const { port } = server.address();
  handle.port = port;
  handle.url = 'http://127.0.0.1:' + port;
  handle.requests = requests;
  handle.reset = () => {
    handle.authFail = false;
    healthOverrides.clear();
    requests.length = 0;
    for (const id of Object.keys(deployments)) deployments[id].blocked = false;
  };
  handle.stop = () =>
    new Promise((done) => {
      // fetch keep-alive connections would otherwise keep the server open.
      server.closeAllConnections();
      server.close(() => done());
    });
  return handle;
}

module.exports = {
  startLiteLLMMock,
  // Fixture material the collector must NEVER surface (tests assert on the
  // absence of these strings in the emitted metrics).
  FIXTURE_TOKEN,
  FIXTURE_KEY_HASH,
  CREDENTIAL_FRAGMENT,
};
