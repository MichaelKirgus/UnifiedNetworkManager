/**
 * Unit tests for configActionHandler — the POST /config route factory shared by
 * the ~20 device plugins (src/server.ts). The SDK has no supertest/express-mock
 * infrastructure, so these spin up a REAL express app (express is already a
 * runtime dependency) on 127.0.0.1:0 and drive it with the global fetch — the
 * same idiom src/fileTail.ts uses — adding no test dependencies. They pin the
 * guard order, exact status codes and response envelopes the plugin routes
 * produce today (400 guards, 200 validation/soft failures, 200 + retryable on
 * transient transport errors) plus every options hook.
 */
import express from 'express';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { configActionHandler, ConfigActionSoftError } from './server';
import type { ConfigActionHandlerOptions, ConfigActionRequestInfo } from './server';
import { createRegistry } from './actions';
import type { ActionDescriptor, ActionRegistry } from './actions';
import type { LogCallOptions, PluginLogger } from './logging';

interface TestContext {
  tag: string;
}

interface LoggedError {
  message: string;
  opts?: LogCallOptions;
}

function makeLogger(): { logger: PluginLogger; errors: LoggedError[] } {
  const errors: LoggedError[] = [];
  const logger: PluginLogger = {
    log: () => undefined,
    debug: () => undefined,
    info: () => undefined,
    warn: () => undefined,
    error: (message, opts) => {
      errors.push({ message, opts });
    },
    setEnabled(enabled: boolean) {
      logger.enabled = enabled;
    },
    enabled: false,
    logQueueDepth: 0,
  };
  return { logger, errors };
}

const OK_ACTION: ActionDescriptor<TestContext> = {
  id: 'ok',
  label: 'OK action',
  module: 'test',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: { name: { type: 'string', required: true, minLength: 2 } },
  execute: async () => ({ success: true, details: { ok: 1 } }),
};

const TRANSIENT_ACTION: ActionDescriptor<TestContext> = {
  id: 'transient',
  label: 'Transient failure',
  module: 'test',
  riskLevel: 'dangerous',
  deviceCount: 1,
  inputSchema: {},
  execute: async () => {
    throw new Error('connect ECONNREFUSED 10.0.0.1:443');
  },
};

const PERMANENT_ACTION: ActionDescriptor<TestContext> = {
  id: 'permanent',
  label: 'Permanent failure',
  module: 'test',
  riskLevel: 'dangerous',
  deviceCount: 1,
  inputSchema: {},
  execute: async () => {
    throw new Error('auth failed');
  },
};

const NESTED_FAIL_ACTION: ActionDescriptor<TestContext> = {
  id: 'nested-fail',
  label: 'Nested details failure',
  module: 'test',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: {},
  execute: async () => ({ success: false, details: { error: 'nested failure', retryable: true } }),
};

const SOFT_ACTION: ActionDescriptor<TestContext> = {
  id: 'soft',
  label: 'Soft failure from execute',
  module: 'test',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: {},
  execute: async () => {
    throw new ConfigActionSoftError('No SSH credential bound — configuration actions unavailable.');
  },
};

const registry: ActionRegistry<TestContext> = createRegistry<TestContext>([
  OK_ACTION,
  TRANSIENT_ACTION,
  PERMANENT_ACTION,
  NESTED_FAIL_ACTION,
  SOFT_ACTION,
]);

interface TestServer {
  port: number;
  close: () => Promise<void>;
}

function startServer(handler: express.RequestHandler): Promise<TestServer> {
  const app = express();
  app.use(express.json());
  app.post('/config', handler);
  return new Promise((resolve) => {
    const server: Server = app.listen(0, '127.0.0.1', () => {
      const address = server.address() as AddressInfo;
      resolve({
        port: address.port,
        close: () =>
          new Promise<void>((done) => {
            server.close(() => done());
          }),
      });
    });
  });
}

async function postConfig(
  port: number,
  body: unknown,
  headers: Record<string, string> = {}
): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(`http://127.0.0.1:${port}/config`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  const json = (await res.json()) as Record<string, unknown>;
  return { status: res.status, json };
}

function handlerFor(
  overrides: Partial<ConfigActionHandlerOptions<TestContext>> = {}
): { handler: express.RequestHandler; errors: LoggedError[]; logger: PluginLogger } {
  const { logger, errors } = makeLogger();
  const options: ConfigActionHandlerOptions<TestContext> = {
    registry,
    buildContext: () => ({ tag: 'test' }),
    logger,
    ...overrides,
  };
  return { handler: configActionHandler(options), errors, logger };
}

describe('configActionHandler — guards', () => {
  let srv: TestServer | undefined;

  afterEach(async () => {
    if (srv) await srv.close();
    srv = undefined;
  });

  it('rejects a missing actionId with 400 + the canonical message', async () => {
    srv = await startServer(handlerFor().handler);
    const r = await postConfig(srv.port, { managementAddress: '10.0.0.5' });
    expect(r.status).toBe(400);
    expect(r.json).toEqual({ success: false, result: { error: 'Missing actionId (or legacy "action")' } });
  });

  it('accepts the legacy `action` field when actionId is absent', async () => {
    srv = await startServer(handlerFor().handler);
    const r = await postConfig(srv.port, { managementAddress: '10.0.0.5', action: 'ok', input: { name: 'ab' } });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ success: true, result: { success: true, details: { ok: 1 } } });
  });

  it('ignores the legacy `action` field when legacyActionField is false', async () => {
    srv = await startServer(handlerFor({ legacyActionField: false }).handler);
    const r = await postConfig(srv.port, { managementAddress: '10.0.0.5', action: 'ok', input: { name: 'ab' } });
    expect(r.status).toBe(400);
    expect(r.json).toEqual({ success: false, result: { error: 'Missing actionId (or legacy "action")' } });
  });

  it('supports the short missing-actionId message (generic-ipmi/windows/netcup style)', async () => {
    srv = await startServer(handlerFor({ missingActionIdMessage: 'Missing actionId' }).handler);
    const r = await postConfig(srv.port, { managementAddress: '10.0.0.5' });
    expect(r.status).toBe(400);
    expect(r.json).toEqual({ success: false, result: { error: 'Missing actionId' } });
  });

  it('rejects a missing managementAddress with 400 + the canonical message', async () => {
    srv = await startServer(handlerFor().handler);
    const r = await postConfig(srv.port, { actionId: 'ok', input: { name: 'ab' } });
    expect(r.status).toBe(400);
    expect(r.json).toEqual({ success: false, result: { error: 'Missing managementAddress' } });
  });

  it('treats a whitespace-only address as missing (default trim form)', async () => {
    srv = await startServer(handlerFor().handler);
    const r = await postConfig(srv.port, { actionId: 'ok', managementAddress: '   ', input: { name: 'ab' } });
    expect(r.status).toBe(400);
    expect(r.json).toEqual({ success: false, result: { error: 'Missing managementAddress' } });
  });

  it('lets a whitespace-only address through with addressGuard.trim=false', async () => {
    srv = await startServer(handlerFor({ addressGuard: { trim: false } }).handler);
    const r = await postConfig(srv.port, { actionId: 'ok', managementAddress: '  ', input: { name: 'ab' } });
    expect(r.status).toBe(200);
    expect(r.json.success).toBe(true);
  });

  it('skips the address guard entirely with requireAddress=false', async () => {
    srv = await startServer(handlerFor({ requireAddress: false }).handler);
    const r = await postConfig(srv.port, { actionId: 'ok', input: { name: 'ab' } });
    expect(r.status).toBe(200);
    expect(r.json.success).toBe(true);
  });

  it('supports a 200-status custom address guard (generic-ipmi/netcup-scp style)', async () => {
    srv = await startServer(
      handlerFor({
        addressGuard: {
          status: 200,
          message: 'Missing managementAddress (set the BMC IP on the device)',
          present: (_settings, body) =>
            typeof body['managementAddress'] === 'string' &&
            (body['managementAddress'] as string).trim() !== '',
        },
      }).handler
    );
    const r = await postConfig(srv.port, { actionId: 'ok', input: { name: 'ab' } });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({
      success: false,
      result: { error: 'Missing managementAddress (set the BMC IP on the device)' },
    });
  });

  it('rejects an unknown action with 400', async () => {
    srv = await startServer(handlerFor().handler);
    const r = await postConfig(srv.port, { actionId: 'nope', managementAddress: '10.0.0.5' });
    expect(r.status).toBe(400);
    expect(r.json).toEqual({ success: false, result: { error: 'Unknown action "nope"' } });
  });
});

describe('configActionHandler — input validation', () => {
  let srv: TestServer | undefined;

  afterEach(async () => {
    if (srv) await srv.close();
    srv = undefined;
  });

  it('answers invalid input with 200 + the canonical validation message', async () => {
    srv = await startServer(handlerFor().handler);
    const r = await postConfig(srv.port, { actionId: 'ok', managementAddress: '10.0.0.5', input: {} });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ success: false, result: { error: 'Invalid input for ok: name: name is required' } });
  });

  it('formats minLength violations with the SDK message', async () => {
    srv = await startServer(handlerFor().handler);
    const r = await postConfig(srv.port, { actionId: 'ok', managementAddress: '10.0.0.5', input: { name: 'a' } });
    expect(r.json).toEqual({
      success: false,
      result: { error: 'Invalid input for ok: name: name must be at least 2 characters' },
    });
  });

  it('supports the short validation message (generic-windows style)', async () => {
    srv = await startServer(
      handlerFor({
        formatValidationIssues: (_actionId, issues) =>
          `Invalid input: ${issues.map((i) => i.message).join('; ')}`,
      }).handler
    );
    const r = await postConfig(srv.port, { actionId: 'ok', managementAddress: '10.0.0.5', input: {} });
    expect(r.json).toEqual({ success: false, result: { error: 'Invalid input: name is required' } });
  });

  it('accepts the legacy `payload` field by default', async () => {
    srv = await startServer(handlerFor().handler);
    const r = await postConfig(srv.port, { actionId: 'ok', managementAddress: '10.0.0.5', payload: { name: 'ab' } });
    expect(r.status).toBe(200);
    expect(r.json.success).toBe(true);
  });

  it('ignores the legacy `payload` field when legacyPayloadField is false', async () => {
    srv = await startServer(handlerFor({ legacyPayloadField: false }).handler);
    const r = await postConfig(srv.port, { actionId: 'ok', managementAddress: '10.0.0.5', payload: { name: 'ab' } });
    expect(r.json).toEqual({ success: false, result: { error: 'Invalid input for ok: name: name is required' } });
  });

  it('builds context before validating by default', async () => {
    let built = false;
    srv = await startServer(
      handlerFor({
        buildContext: () => {
          built = true;
          return { tag: 'test' };
        },
      }).handler
    );
    await postConfig(srv.port, { actionId: 'ok', managementAddress: '10.0.0.5', input: {} });
    expect(built).toBe(true);
  });

  it('validates before buildContext when validateBeforeContext is true', async () => {
    let built = false;
    srv = await startServer(
      handlerFor({
        validateBeforeContext: true,
        buildContext: () => {
          built = true;
          return { tag: 'test' };
        },
      }).handler
    );
    const r = await postConfig(srv.port, { actionId: 'ok', managementAddress: '10.0.0.5', input: {} });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ success: false, result: { error: 'Invalid input for ok: name: name is required' } });
    expect(built).toBe(false);
  });
});

describe('configActionHandler — success envelope', () => {
  let srv: TestServer | undefined;

  afterEach(async () => {
    if (srv) await srv.close();
    srv = undefined;
  });

  it('answers success with 200 + { success, result: {...result} }', async () => {
    srv = await startServer(handlerFor().handler);
    const r = await postConfig(srv.port, { actionId: 'ok', managementAddress: '10.0.0.5', input: { name: 'ab' } });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ success: true, result: { success: true, details: { ok: 1 } } });
  });

  it('hands buildContext the parsed request info', async () => {
    let seen: ConfigActionRequestInfo<TestContext> | null = null;
    srv = await startServer(
      handlerFor({
        buildContext: (info) => {
          seen = info;
          return { tag: 'test' };
        },
      }).handler
    );
    await postConfig(
      srv.port,
      { deviceId: 'dev-1', managementAddress: '10.0.0.5', actionId: 'ok', input: { name: 'ab' } },
      { 'x-unm-settings': JSON.stringify({ logToApi: true, timeoutMs: 5000 }) }
    );
    expect(seen).not.toBeNull();
    const info = seen as unknown as ConfigActionRequestInfo<TestContext>;
    expect(info.deviceId).toBe('dev-1');
    expect(info.managementAddress).toBe('10.0.0.5');
    expect(info.actionId).toBe('ok');
    expect(info.input).toEqual({ name: 'ab' });
    expect(info.action.id).toBe('ok');
    expect(info.settings['logToApi']).toBe(true);
    expect(info.settings['timeoutMs']).toBe(5000);
    expect(info.req.method).toBe('POST');
  });

  it('toggles the logger from settings.logToApi', async () => {
    const { handler, logger } = handlerFor();
    srv = await startServer(handler);
    expect(logger.enabled).toBe(false);
    await postConfig(
      srv.port,
      { actionId: 'ok', managementAddress: '10.0.0.5', input: { name: 'ab' } },
      { 'x-unm-settings': JSON.stringify({ logToApi: true }) }
    );
    expect(logger.enabled).toBe(true);
  });

  it('applies transformResult mutations (mikrotik-routeros verified-flag style)', async () => {
    srv = await startServer(
      handlerFor({
        transformResult: (result, info) => {
          if (result.success && info.action.riskLevel !== 'read') result.verified = true;
          return result;
        },
      }).handler
    );
    const r = await postConfig(srv.port, { actionId: 'ok', managementAddress: '10.0.0.5', input: { name: 'ab' } });
    expect(r.json).toEqual({ success: true, result: { success: true, details: { ok: 1 }, verified: true } });
  });

  it('lets transformResult replace the result (ix-truenas normalization style)', async () => {
    srv = await startServer(
      handlerFor({
        transformResult: (result) => {
          if (result.success === false) {
            const d = (result.details ?? {}) as Record<string, unknown>;
            if (typeof d.error === 'string') result.error = d.error;
            if (typeof result.retryable !== 'boolean' && typeof d.retryable === 'boolean') {
              result.retryable = d.retryable;
            }
          }
          return result;
        },
      }).handler
    );
    const r = await postConfig(srv.port, { actionId: 'nested-fail', managementAddress: '10.0.0.5' });
    expect(r.json).toEqual({
      success: false,
      result: {
        success: false,
        details: { error: 'nested failure', retryable: true },
        error: 'nested failure',
        retryable: true,
      },
    });
  });
});

describe('configActionHandler — failure paths', () => {
  let srv: TestServer | undefined;

  afterEach(async () => {
    if (srv) await srv.close();
    srv = undefined;
  });

  it('marks transient transport errors retryable + logs the canonical line', async () => {
    const { handler, errors } = handlerFor();
    srv = await startServer(handler);
    const r = await postConfig(srv.port, { actionId: 'transient', managementAddress: '10.0.0.5', deviceId: 'dev-1' });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({
      success: false,
      result: { error: 'connect ECONNREFUSED 10.0.0.1:443', retryable: true },
    });
    expect(errors).toHaveLength(1);
    expect(errors[0].message).toBe('Config action transient failed for 10.0.0.5: connect ECONNREFUSED 10.0.0.1:443');
    expect(errors[0].opts).toEqual({ deviceId: 'dev-1', context: { host: '10.0.0.5', actionId: 'transient' } });
  });

  it('omits retryable for non-transient errors', async () => {
    const { handler, errors } = handlerFor();
    srv = await startServer(handler);
    const r = await postConfig(srv.port, { actionId: 'permanent', managementAddress: '10.0.0.5' });
    expect(r.json).toEqual({ success: false, result: { error: 'auth failed' } });
    expect('retryable' in (r.json.result as object)).toBe(false);
    expect(errors).toHaveLength(1);
  });

  it('honours a custom isRetryable classifier', async () => {
    srv = await startServer(handlerFor({ isRetryable: () => true }).handler);
    const r = await postConfig(srv.port, { actionId: 'permanent', managementAddress: '10.0.0.5' });
    expect(r.json).toEqual({ success: false, result: { error: 'auth failed', retryable: true } });
  });

  it('routes buildContext throws through the catch path', async () => {
    const { handler, errors } = handlerFor({
      buildContext: () => {
        throw new Error('Unparseable management address "???"');
      },
    });
    srv = await startServer(handler);
    const r = await postConfig(srv.port, { actionId: 'ok', managementAddress: '???', input: { name: 'ab' } });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ success: false, result: { error: 'Unparseable management address "???"' } });
    expect(errors[0].message).toBe('Config action ok failed for ???: Unparseable management address "???"');
  });

  it('answers ConfigActionSoftError with its message, status 200 and no logging', async () => {
    const { handler, errors } = handlerFor({
      buildContext: () => {
        throw new ConfigActionSoftError('Missing credentials');
      },
    });
    srv = await startServer(handler);
    const r = await postConfig(srv.port, { actionId: 'ok', managementAddress: '10.0.0.5', input: { name: 'ab' } });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ success: false, result: { error: 'Missing credentials' } });
    expect(errors).toHaveLength(0);
  });

  it('supports a custom status on ConfigActionSoftError (generic-windows address guard)', async () => {
    srv = await startServer(
      handlerFor({
        requireAddress: false,
        buildContext: () => {
          throw new ConfigActionSoftError('Missing managementAddress', { status: 400 });
        },
      }).handler
    );
    const r = await postConfig(srv.port, { actionId: 'ok', input: { name: 'ab' } });
    expect(r.status).toBe(400);
    expect(r.json).toEqual({ success: false, result: { error: 'Missing managementAddress' } });
  });

  it('logs the logMessage of a ConfigActionSoftError (shelly detect-failure style)', async () => {
    const { handler, errors } = handlerFor({
      buildContext: () => {
        throw new ConfigActionSoftError('Could not detect Shelly generation — down', {
          logMessage: 'Config action ok failed for 10.0.0.5: detection failed: down',
        });
      },
    });
    srv = await startServer(handler);
    const r = await postConfig(srv.port, { actionId: 'ok', managementAddress: '10.0.0.5', input: { name: 'ab' } });
    expect(r.json).toEqual({ success: false, result: { error: 'Could not detect Shelly generation — down' } });
    expect(errors).toHaveLength(1);
    expect(errors[0].message).toBe('Config action ok failed for 10.0.0.5: detection failed: down');
    expect(errors[0].opts).toEqual({ deviceId: null, context: { host: '10.0.0.5', actionId: 'ok' } });
  });

  it('answers a soft error thrown from execute without logging', async () => {
    const { handler, errors } = handlerFor();
    srv = await startServer(handler);
    const r = await postConfig(srv.port, { actionId: 'soft', managementAddress: '10.0.0.5' });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({
      success: false,
      result: { error: 'No SSH credential bound — configuration actions unavailable.' },
    });
    expect(errors).toHaveLength(0);
  });

  it('honours formatErrorLog for message + context overrides (docker style)', async () => {
    const { handler, errors } = handlerFor({
      formatErrorLog: (info) => ({
        message: `Config action ${info.actionId} failed: ${info.message}`,
        context: { actionId: info.actionId },
      }),
    });
    srv = await startServer(handler);
    await postConfig(srv.port, { actionId: 'transient', managementAddress: '10.0.0.5', deviceId: 'dev-1' });
    expect(errors[0].message).toBe('Config action transient failed: connect ECONNREFUSED 10.0.0.1:443');
    expect(errors[0].opts).toEqual({ deviceId: 'dev-1', context: { actionId: 'transient' } });
  });

  it('works without a logger (no setEnabled, no error logging)', async () => {
    srv = await startServer(handlerFor({ logger: undefined }).handler);
    const r = await postConfig(srv.port, { actionId: 'transient', managementAddress: '10.0.0.5' });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ success: false, result: { error: 'connect ECONNREFUSED 10.0.0.1:443', retryable: true } });
  });
});

describe('configActionHandler — type contract', () => {
  it('is a generic express RequestHandler factory', () => {
    const handler: express.RequestHandler = configActionHandler<TestContext>({
      registry,
      buildContext: () => ({ tag: 'typed' }),
    });
    expect(typeof handler).toBe('function');
  });

  it('infers the context type from the registry', () => {
    const handler = configActionHandler({
      registry,
      buildContext: (info) => ({ tag: info.action.id }),
    });
    expect(typeof handler).toBe('function');
  });

  it('exposes the options/info/soft-error types', () => {
    const options: ConfigActionHandlerOptions<TestContext> = {
      registry,
      buildContext: (info: ConfigActionRequestInfo<TestContext>): TestContext => ({ tag: info.actionId }),
    };
    const soft = new ConfigActionSoftError('x', { status: 401, logMessage: 'logged' });
    expect(soft.status).toBe(401);
    expect(soft.logMessage).toBe('logged');
    expect(soft.message).toBe('x');
    expect(soft instanceof Error).toBe(true);
    expect(new ConfigActionSoftError('y').status).toBe(200);
    expect(typeof configActionHandler(options)).toBe('function');
  });
});
