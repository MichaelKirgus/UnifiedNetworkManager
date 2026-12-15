/**
 * Regression guard: the runtime request validator (express-openapi-validator ->
 * ajv) must be able to compile the OpenAPI spec's schemas. A schema ajv cannot
 * compile — e.g. `nullable: true` without a sibling `type`, which is not valid
 * OpenAPI 3.1 — makes EVERY request fail with a 500 before any route handler
 * runs, because the throw happens in the shared request-validation path.
 *
 * Observed in v0.26.0: CaIdentity.root/intermediate carried `nullable: true`
 * with a oneOf branch and no `type`; the whole API 500ed (webui login
 * impossible). The structural gate (validate-openapi.cjs check #3) missed it
 * through its oneOf/anyOf exemption — this test exercises the REAL validator
 * instead of a structural approximation, so any future un-compilable schema
 * fails CI here rather than in production.
 */
import http from 'http';
import express from 'express';
import * as OpenApiValidator from 'express-openapi-validator';
import { loadOpenApiSpec } from './openapi';

describe('OpenAPI spec compiles under the runtime request validator', () => {
  let server: http.Server;
  let baseUrl = '';

  beforeAll(async () => {
    const spec = loadOpenApiSpec();
    const app = express();
    app.use(express.json());
    app.use(
      OpenApiValidator.middleware({
        apiSpec: spec as never,
        validateRequests: true,
        validateResponses: false,
      }),
    );
    // Dummy handlers for documented paths — the validator runs before them.
    const ok = (_req: express.Request, res: express.Response) => res.json({ ok: true });
    app.get('/v1/auth/flow', ok); // public, no params
    app.get('/v1/ca/identity', ok); // response schema refs CaIdentity
    app.get('/v1/devices', ok); // security-gated (401 without auth is fine)
    await new Promise<void>((resolve) => {
      server = app.listen(0, () => resolve());
    });
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  });

  it('requests reach validation/routing instead of 500ing on schema compile', async () => {
    const failures: string[] = [];
    for (const p of ['/v1/auth/flow', '/v1/ca/identity', '/v1/devices']) {
      const res = await fetch(baseUrl + p);
      const body = await res.text();
      if (res.status === 500) failures.push(`${p} -> HTTP 500: ${body.slice(0, 200)}`);
    }
    expect(failures).toEqual([]);
  });
});