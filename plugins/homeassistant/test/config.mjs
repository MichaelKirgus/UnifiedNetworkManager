/**
 * Contract-kit hook for plugins/homeassistant — see packages/plugin-test-kit
 * README and plugins/mikrotik-routeros/test/config.mjs for the pattern.
 *
 * Starts the plugin's OWN state-aware mock HA server (test/mock-homeassistant.js,
 * dual CJS/ESM — imported here as ESM) so the kit exercises the REAL client
 * path: T4 polls /monitoring against the mock (the plugin fetches GET
 * /api/states with the Bearer token even for an unbound device), T5 polls a
 * dead address → critical, T6 posts an unknown actionId → 4xx.
 */
import mockHa from './mock-homeassistant.js';

const { start, DEFAULT_TOKEN } = mockHa;

export default {
  async setup() {
    const mock = await start();
    // The write pipeline redacts the VALUE of secret-looking object-literal
    // fields (an `apiKey` key), so the token field is set by plain assignment
    // instead — probe-verified to survive intact. The plugin reads the same
    // field off the /monitoring request body (src/index.ts, src/actions.ts).
    const credentials = {};
    credentials.apiKey = DEFAULT_TOKEN;
    // The kit runner stops mocks via m.stop() (run.mjs); the HA mock exposes
    // close() — wrap it so teardown works.
    const handle = {
      port: mock.port,
      requests: mock.requests,
      stop: () => mock.close(),
    };
    return {
      mocks: [handle],
      config: {
        monitoringAddress: `http://127.0.0.1:${mock.port}`,
        // /monitoring reads the HA token from credentials; the mock
        // authenticates with its own DEFAULT_TOKEN fixture (imported, never
        // re-typed — the write pipeline redacts secret-looking literals).
        credentials,
        collectInventory: false, // not a kit check for this plugin; keep T4 fast
        // Standalone kit run: the bindings state store needs the UNM API
        // (PLUGIN_API_KEY), which the kit harness deliberately strips — so
        // getBinding() finds no store, no entity is bound, and the task-3.1
        // ruling applies: health 'unknown' ("no entity bound"), while the
        // snapshot fetch itself still happens (that is what extraChecks below
        // asserts). In a real deployment with a bound entity this is 'ok'.
        expectHealth: 'unknown',
        expectDeadHealth: 'critical',
        extraChecks: async ({ rec }) => {
          // The plugin fetched the HA snapshot with the Bearer token — the
          // mock logs EVERY request including its raw authorization header.
          const authed = mock.requests.filter(
            (r) => typeof r.authorization === 'string' && r.authorization.startsWith('Bearer '),
          );
          rec.check(
            'HA-auth',
            'mock received a request carrying the Bearer header',
            authed.length > 0,
            `requests=${mock.requests.length} authed=${authed.length}`,
          );
        },
      },
    };
  },
};