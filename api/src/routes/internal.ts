import { Request, Response } from 'express';
import bcrypt from 'bcryptjs';
import {db, dbTelemetry} from '../db';
import { and, desc, eq, inArray, or, sql } from 'drizzle-orm';
import { v4 as uuidv4 } from 'uuid';
import * as schema from '../db/schema';
import { resolveDeviceByAddress, resolveDeviceByName } from '../deviceIndex';
import { getEffectiveSettingValue } from '../systemSettings';
import { normalizeLevel } from '../appLogs/parsers';
import type { AppLogRow } from '../appLogs/ingest';

/**
 * Internal, plugin-facing routes.
 *
 * These are NOT part of the public OpenAPI surface. They let identity provider
 * plugins (and other plugins) read/write platform data through the API instead
 * of each plugin owning its own database connection. All routes are gated by
 * the shared `x-plugin-api-key` header (see `pluginAuth`).
 *
 * IMPORTANT: every path is namespaced under /plugin/* — user data included.
 * This router mounts BEFORE the OpenAPI validator, so any path that overlaps a
 * public route (e.g. POST /users) would shadow it and 403 webapp requests with
 * "Invalid plugin API key". The /plugin prefix keeps internal paths disjoint
 * from the public surface (same convention as /plugin/secrets).
 *
 * The user-data endpoints are the "flexible" data access layer for identity
 * providers: the basic-auth plugin uses them to look up users for credential
 * verification, and future plugins (or admin tooling) can create/update users
 * the same way.
 */

// --- App-log push ingest (Plan 3 Task 9) ----------------------------------------
// POST /plugin/app-logs — the network push channel (spec §11.2). Apps/plugins
// push already-structured entries; this handler does no DB work beyond the
// application lookup and enqueues into the ingest worker's bounded in-memory
// queue (same off-band pattern as /plugin/flows). Push rows carry NULL
// deviceId/pluginId — attribution is by applicationId alone. At-least-once,
// no dedupe key (SD8).

const APP_LOG_MAX_ENTRIES_PER_REQUEST = 500;
const APP_LOG_MAX_MESSAGE_BYTES = 8192;
const APP_LOG_MAX_EXTRA_BYTES = 4096;

/**
 * Pure request → outcome pipeline for POST /plugin/app-logs; the route below
 * is thin glue. Unknown applicationId → 400; batch capped at 500 entries;
 * message capped at 8 KB; extra serialized and capped at 4 KB (non-
 * serializable → '{}'); tsMs defaults to now; level via normalizeLevel;
 * entries without a usable message are skipped.
 */
export async function ingestAppLogPush(
  body: unknown,
): Promise<{ status: number; body: { error?: string; accepted?: number } }> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { status: 400, body: { error: 'request body must be a JSON object' } };
  }
  const { applicationId, entries } = body as Record<string, unknown>;
  if (typeof applicationId !== 'string' || !applicationId) {
    return { status: 400, body: { error: 'applicationId is required' } };
  }
  if (!Array.isArray(entries)) {
    return { status: 400, body: { error: 'entries must be an array' } };
  }

  const app = await db.query.applications.findFirst({
    where: (applications, { eq }) => eq(applications.id, applicationId),
  });
  if (!app) {
    return { status: 400, body: { error: `Unknown application id: ${applicationId}` } };
  }

  const batch = entries.slice(0, APP_LOG_MAX_ENTRIES_PER_REQUEST);
  if (entries.length > APP_LOG_MAX_ENTRIES_PER_REQUEST) {
    // eslint-disable-next-line no-console
    console.warn(
      `[app-logs] application ${applicationId} sent ${entries.length} entries in one request; ` +
        `dropping the last ${entries.length - APP_LOG_MAX_ENTRIES_PER_REQUEST}`,
    );
  }

  const nowMs = Date.now();
  const rows: AppLogRow[] = [];
  for (const raw of batch) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
    const e = raw as Record<string, unknown>;
    const message = typeof e.message === 'string' ? e.message : '';
    if (!message) continue; // entries without a usable message carry no signal
    let extra = '{}';
    if (e.extra !== undefined && e.extra !== null) {
      try {
        const serialized = JSON.stringify(e.extra);
        extra = serialized !== undefined ? serialized.slice(0, APP_LOG_MAX_EXTRA_BYTES) : '{}';
      } catch {
        extra = '{}'; // non-serializable extra: drop it rather than fail the batch
      }
    }
    rows.push({
      id: uuidv4(),
      tsMs: typeof e.tsMs === 'number' && Number.isFinite(e.tsMs) ? Math.floor(e.tsMs) : nowMs,
      applicationId,
      deviceId: null, // push rows are attributed by applicationId alone
      pluginId: null,
      level: normalizeLevel(e.level as string | number | null | undefined),
      srcIp: typeof e.srcIp === 'string' ? e.srcIp : null,
      user: typeof e.user === 'string' ? e.user : null,
      method: typeof e.method === 'string' ? e.method : null,
      path: typeof e.path === 'string' ? e.path : null,
      status: typeof e.status === 'number' && Number.isFinite(e.status) ? Math.floor(e.status) : null,
      bytes: typeof e.bytes === 'number' && Number.isFinite(e.bytes) ? Math.floor(e.bytes) : null,
      message: message.slice(0, APP_LOG_MAX_MESSAGE_BYTES),
      extra,
    });
  }

  if (rows.length > 0) {
    const { enqueueAppLogRows } = await import('../appLogs/ingest');
    enqueueAppLogRows(rows);
  }
  return { status: 201, body: { accepted: rows.length } };
}

export function internalRouter() {
  const router = require('express').Router();

  // True when the shared x-plugin-api-key matches (plugins + secrets provider).
  const pluginAuthSync = (req: Request, res: Response): boolean => {
    const apiKey = req.headers['x-plugin-api-key'];
    if (apiKey !== process.env.PLUGIN_API_KEY) {
      res.status(403).json({ error: 'Forbidden: Invalid plugin API key' });
      return false;
    }
    return true;
  };

  // Middleware to authenticate plugins
  const pluginAuth = (req: Request, res: Response, next: (err?: any) => void) => {
    if (!pluginAuthSync(req, res)) return;
    next();
  };

  // --- CA trust bundle (mTLS enrollment, Stage 1) ---------------------------

  // GET /plugin/ca/bundle - the CA root + intermediate PEMs. Plugins never mount
  // the PKI volume; they fetch this at boot (and on renewal) to build their
  // https.Agent trust anchor for ACME calls and mTLS client connections.
  router.get('/plugin/ca/bundle', pluginAuth, async (_req: Request, res: Response) => {
    try {
      const pem = await require('../ca/stepCaAdmin').getCaBundlePem();
      res.status(200).json({ pem });
    } catch (error) {
      console.error('Error fetching CA bundle:', error);
      res.status(503).json({ error: 'CA trust bundle unavailable' });
    }
  });

  // POST /plugin/ca/register - mirror ONE of UNM's own CA-issued leaves into the
  // ca_certificates registry (Certificates page, "mtls" rows). Plugins report
  // their leaf via GET /metrics instead; this route exists for client-only
  // services like the MCP server that have no plugin-metrics poll. Body:
  // { subject, source?, serial, sans[], issuer, notBefore, notAfter }.
  // Auth: EITHER the shared x-plugin-api-key (plugins) OR a valid bearer token
  // (the MCP uses its UNM_API_TOKEN). Registering your OWN leaf is idempotent +
  // low-risk, so any authenticated caller may do it.
  const registerAuth = async (req: Request, res: Response, next: (err?: unknown) => void): Promise<void> => {
    // Plugin key path — only when the header is actually present (the MCP has
    // no plugin key and must fall through to bearer-token auth).
    if (req.headers['x-plugin-api-key'] !== undefined) {
      if (!pluginAuthSync(req, res)) return;
      next();
      return;
    }
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) {
      res.status(403).json({ error: 'Forbidden: plugin key or bearer token required' });
      return;
    }
    const token = header.slice('Bearer '.length).trim();
    let ok = false;
    try {
      // Short-lived JWT first, then long-lived API tokens.
      require('../auth/jwt').verifyToken(token);
      ok = true;
    } catch {
      const payload = await require('../auth/apiTokens').resolveApiTokenPayload(token).catch(() => null);
      ok = !!payload;
    }
    if (!ok) {
      res.status(403).json({ error: 'Forbidden: invalid token' });
      return;
    }
    next();
  };

  router.post('/plugin/ca/register', registerAuth, async (req: Request, res: Response) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const serial = typeof body.serial === 'string' ? body.serial.trim() : '';
      const subject = typeof body.subject === 'string' ? body.subject.trim() : '';
      const notBefore = typeof body.notBefore === 'string' ? body.notBefore : '';
      const notAfter = typeof body.notAfter === 'string' ? body.notAfter : '';
      if (!serial || !subject || !notBefore || !notAfter) {
        res.status(400).json({ error: '"serial", "subject", "notBefore" and "notAfter" are required' });
        return;
      }
      const source = body.source === 'api' ? 'api' : body.source === 'mcp' ? 'mcp' : 'plugin';
      await require('../ca/registry').registerLeaf({
        serial,
        subject,
        source,
        sans: Array.isArray(body.sans) ? (body.sans as unknown[]).filter((s): s is string => typeof s === 'string') : [],
        issuer: typeof body.issuer === 'string' ? body.issuer : '',
        notBefore,
        notAfter,
      });
      res.status(200).json({ ok: true, serial, subject });
    } catch (error) {
      console.error('Error registering CA leaf:', error);
      res.status(500).json({ error: 'Failed to register CA leaf' });
    }
  });

  // --- Plugin self-registration (push-based discovery) ----------------------
  //
  // POST /plugin/register — the primary plugin discovery mechanism. Every SDK
  // plugin POSTs its own /discover payload here on boot (and re-registers on a
  // slow heartbeat), so UNM needs NO pre-configured endpoint catalog: ship one
  // container with ADVERTISED_ENDPOINT + UNM_API_URL + PLUGIN_API_KEY and the
  // plugin appears in the webapp. The body is normalized through the SAME code
  // path as HTTP-poll discovery (normalizeDiscoverPayload) and persisted via
  // upsertPluginIdentity — one persistence path, no drift between the two ways
  // a plugin can be discovered. The endpoint lands in the plugins table, which
  // the discovery worker re-reads every cycle (registeredEndpoints), so it is
  // polled for liveness/updates without any UNM-side config naming it.
  router.post('/plugin/register', pluginAuth, async (req: Request, res: Response) => {
    try {
      const raw = (req.body ?? {}) as Record<string, unknown>;
      if (!raw || typeof raw.uuid !== 'string' || raw.uuid.trim() === '') {
        return res.status(400).json({ error: '"uuid" is required in the registration payload' });
      }
      const endpoint = typeof raw.endpoint === 'string' && raw.endpoint.trim() !== '' ? raw.endpoint.trim() : '';
      if (!endpoint) {
        return res.status(400).json({ error: '"endpoint" is required — set ADVERTISED_ENDPOINT on the plugin' });
      }
      const identity = require('../plugins/discovery').normalizeDiscoverPayload(raw, endpoint);
      if (!identity) {
        return res.status(400).json({ error: 'registration payload did not contain a usable uuid' });
      }
      await require('../plugins/discovery').upsertPluginIdentity(identity);
      // eslint-disable-next-line no-console
      console.log(`[register] plugin "${identity.name}" (${identity.uuid}) self-registered at ${endpoint}`);
      res.status(200).json({ ok: true, uuid: identity.uuid });
    } catch (error) {
      console.error('Error registering plugin:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // --- User data under /plugin/users (identity provider access) ------------

  // Serialize a user row for PLUGIN consumption (identity-provider login flow).
  // Distinct from routes/users.ts's webapp-facing `serializeUser`: this one is
  // credential-bearing — it exposes passwordHash + totpSecret so the plugin can
  // verify logins. `roles`/`permissions` are returned as stored (JSON strings)
  // to match the column shape; the plugin parses them.
  function serializeUserForPlugin(row: typeof schema.users.$inferSelect) {
    return {
      id: row.id,
      username: row.username,
      passwordHash: row.passwordHash,
      totpSecret: row.totpSecret,
      roles: row.roles,
      permissions: row.permissions,
      createdAt: row.createdAt,
    };
  }

  // GET /plugin/users/username/:username - look up a user by username (login step 1).
  router.get('/plugin/users/username/:username', pluginAuth, async (req: Request, res: Response) => {
    const username = String(req.params.username ?? '');
    try {
      const row = await db.query.users.findFirst({
        where: (users, { eq }) => eq(users.username, username),
      });
      if (!row) {
        return res.status(404).json({ error: 'User not found' });
      }
      res.json(serializeUserForPlugin(row));
    } catch (error) {
      console.error('Error looking up user by username:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // GET /plugin/users/:id - look up a user by id (login step 2 / TOTP verify).
  router.get('/plugin/users/:id', pluginAuth, async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    try {
      const row = await db.query.users.findFirst({
        where: (users, { eq }) => eq(users.id, id),
      });
      if (!row) {
        return res.status(404).json({ error: 'User not found' });
      }
      res.json(serializeUserForPlugin(row));
    } catch (error) {
      console.error('Error looking up user by id:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // POST /plugin/users - create a user. `password` is hashed server-side; the
  // plugin never stores or transmits a raw password hash it computed itself.
  router.post('/plugin/users', pluginAuth, async (req: Request, res: Response) => {
    const { username, password, totpSecret, roles, permissions } = req.body ?? {};
    if (!username || !password) {
      return res.status(400).json({ error: 'username and password are required' });
    }
    try {
      const existing = await db.query.users.findFirst({
        where: (users, { eq }) => eq(users.username, username),
      });
      if (existing) {
        return res.status(409).json({ error: 'Username already exists' });
      }

      const passwordHash = bcrypt.hashSync(String(password), 10);

      const id = uuidv4();
      await db.insert(schema.users).values({
        id,
        username: String(username),
        passwordHash,
        totpSecret: totpSecret ?? null,
        roles: JSON.stringify(Array.isArray(roles) ? roles : []),
        permissions: JSON.stringify(Array.isArray(permissions) ? permissions : []),
        createdAt: new Date().toISOString(),
      });

      const row = await db.query.users.findFirst({
        where: (users, { eq }) => eq(users.id, id),
      });
      res.status(201).json(serializeUserForPlugin(row!));
    } catch (error) {
      console.error('Error creating user:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // PATCH /plugin/users/:id - update a user (password, totpSecret, roles, permissions).
  router.patch('/plugin/users/:id', pluginAuth, async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    const { password, totpSecret, roles, permissions } = req.body ?? {};
    try {
      const existing = await db.query.users.findFirst({
        where: (users, { eq }) => eq(users.id, id),
      });
      if (!existing) {
        return res.status(404).json({ error: 'User not found' });
      }

      const updates: Record<string, unknown> = {};
      if (password !== undefined) {
        updates.passwordHash = bcrypt.hashSync(String(password), 10);
      }
      if (totpSecret !== undefined) {
        updates.totpSecret = totpSecret;
      }
      if (roles !== undefined) {
        updates.roles = JSON.stringify(Array.isArray(roles) ? roles : []);
      }
      if (permissions !== undefined) {
        updates.permissions = JSON.stringify(Array.isArray(permissions) ? permissions : []);
      }

      if (Object.keys(updates).length > 0) {
        await db.update(schema.users).set(updates).where(eq(schema.users.id, id));
      }

      const row = await db.query.users.findFirst({
        where: (users, { eq }) => eq(users.id, id),
      });
      res.json(serializeUserForPlugin(row!));
    } catch (error) {
      console.error('Error updating user:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // DELETE /plugin/users/:id - remove a user.
  router.delete('/plugin/users/:id', pluginAuth, async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    try {
      const existing = await db.query.users.findFirst({
        where: (users, { eq }) => eq(users.id, id),
      });
      if (!existing) {
        return res.status(404).json({ error: 'User not found' });
      }
      await db.delete(schema.users).where(eq(schema.users.id, id));
      res.status(204).send();
    } catch (error) {
      console.error('Error deleting user:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // --- Secrets data (secrets provider access) ------------------------------
  //
  // The API owns the `secrets` table. The secrets provider plugin stores
  // ciphertext here and reads it back; the plugin does the encrypt/decrypt
  // (it owns the MASTER_KEY). These endpoints are namespaced under
  // `/plugin/secrets` so they do not collide with the public `/secrets` routes.

  // GET /plugin/secrets - list secret metadata (no ciphertext).
  router.get('/plugin/secrets', pluginAuth, async (_req: Request, res: Response) => {
    try {
      const rows = await db.query.secrets.findMany({
        orderBy: (secrets, { desc }) => [desc(secrets.createdAt)],
      });
      res.json(
        rows.map((s) => ({
          id: s.id,
          label: s.label,
          type: s.type,
          providerId: s.providerId,
          userId: s.userId,
          expiresAt: s.expiresAt,
          interactiveLoginAllowed: s.interactiveLoginAllowed,
          fileAccessAllowed: s.fileAccessAllowed,
          createdAt: s.createdAt,
        }))
      );
    } catch (error) {
      console.error('Error listing secrets:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // POST /plugin/secrets - store a secret (ciphertext).
  router.post('/plugin/secrets', pluginAuth, async (req: Request, res: Response) => {
    const { type, providerId, label, encryptedValue, userId, expiresAt, interactiveLoginAllowed, fileAccessAllowed, id } = req.body ?? {};
    if (!encryptedValue || !userId) {
      return res.status(400).json({ error: 'encryptedValue and userId are required' });
    }
    try {
      // Optional explicit id (cross-instance secret import — preserves
      // device/plan/session references to the id). Must be a well-formed UUID.
      const finalId = typeof id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id) ? id : uuidv4();
      const createdAt = new Date().toISOString();
      await db.insert(schema.secrets).values({
        id: finalId,
        type: type ?? 'apiKey',
        providerId: providerId ?? null,
        label: label ?? null,
        encryptedValue: String(encryptedValue),
        userId: String(userId),
        expiresAt: expiresAt ?? null,
        interactiveLoginAllowed: typeof interactiveLoginAllowed === 'boolean' ? interactiveLoginAllowed : false,
        fileAccessAllowed: typeof fileAccessAllowed === 'boolean' ? fileAccessAllowed : false,
        createdAt,
      });
      res.status(201).json({ id: finalId, createdAt });
    } catch (error) {
      console.error('Error storing secret:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // GET /plugin/secrets/:id - fetch a secret (ciphertext).
  router.get('/plugin/secrets/:id', pluginAuth, async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    try {
      const row = await db.query.secrets.findFirst({
        where: (secrets, { eq }) => eq(secrets.id, id),
      });
      if (!row) {
        return res.status(404).json({ error: 'Secret not found' });
      }
      res.json({
        id: row.id,
        label: row.label,
        type: row.type,
        providerId: row.providerId,
        encryptedValue: row.encryptedValue,
        userId: row.userId,
        expiresAt: row.expiresAt,
        interactiveLoginAllowed: row.interactiveLoginAllowed,
        fileAccessAllowed: row.fileAccessAllowed,
        createdAt: row.createdAt,
      });
    } catch (error) {
      console.error('Error retrieving secret:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // PATCH /plugin/secrets/:id - update a secret IN PLACE (same id). Used for key
  // rotation/regeneration and field edits so assignments + plans referencing the
  // id keep working. The provider re-encrypts and sends the new ciphertext; only
  // encryptedValue, label, expiresAt and the two usage flags are updatable —
  // type/providerId/userId are immutable. `expiresAt: null` clears the expiry
  // (absence leaves it); flag absence also leaves them untouched.
  router.patch('/plugin/secrets/:id', pluginAuth, async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    const body = req.body ?? {};
    const { encryptedValue, label, interactiveLoginAllowed, fileAccessAllowed } = body;
    if (!encryptedValue || typeof encryptedValue !== 'string') {
      return res.status(400).json({ error: 'encryptedValue (string) is required' });
    }
    try {
      const existing = await db.query.secrets.findFirst({
        where: (secrets, { eq }) => eq(secrets.id, id),
      });
      if (!existing) {
        return res.status(404).json({ error: 'Secret not found' });
      }

      const patch: Record<string, unknown> = { encryptedValue };
      if (typeof label === 'string') patch.label = label;
      if ('expiresAt' in body) {
        patch.expiresAt = typeof body.expiresAt === 'string' ? body.expiresAt : null;
      }
      if (typeof interactiveLoginAllowed === 'boolean') patch.interactiveLoginAllowed = interactiveLoginAllowed;
      if (typeof fileAccessAllowed === 'boolean') patch.fileAccessAllowed = fileAccessAllowed;
      await db.update(schema.secrets).set(patch).where(eq(schema.secrets.id, id));
      res.status(200).json({ id });
    } catch (error) {
      console.error('Error updating secret:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // DELETE /plugin/secrets/:id - remove a secret.
  router.delete('/plugin/secrets/:id', pluginAuth, async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    try {
      await db.delete(schema.secrets).where(eq(schema.secrets.id, id));
      res.status(204).send();
    } catch (error) {
      console.error('Error deleting secret:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // --- WebAuthn credential data (identity provider access) ------------------
  //
  // The API owns the webauthn_credentials table; the basic-auth plugin reads a
  // user's enrolled credentials to verify login assertions and bumps the
  // signature counter after success. Same shared-key convention as /plugin/users.

  // GET /plugin/webauthn/user/:userId - all passkeys of one user (login step 2).
  router.get('/plugin/webauthn/user/:userId', pluginAuth, async (req: Request, res: Response) => {
    const userId = String(req.params.userId ?? '');
    try {
      const rows = await db.query.webauthnCredentials.findMany({
        where: eq(schema.webauthnCredentials.userId, userId),
      });
      res.json(
        rows.map((c) => ({
          id: c.id,
          userId: c.userId,
          credentialId: c.credentialId,
          publicKey: c.publicKey,
          counter: Number(c.counter ?? 0),
          transports: c.transports ? JSON.parse(c.transports) : null,
        }))
      );
    } catch (error) {
      console.error('Error listing webauthn credentials:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // GET /plugin/webauthn/credential/:credentialId - resolve ONE passkey by its
  // credentialId (usernameless login: the browser assertion carries only the
  // credentialId, so the plugin must find the owning user BEFORE it knows who
  // is logging in). credentialId is UNIQUE (schema.ts), so this is a
  // single-row findFirst. 404 when unknown — callers must treat that as a
  // normal outcome (generic 401, no user enumeration).
  router.get('/plugin/webauthn/credential/:credentialId', pluginAuth, async (req: Request, res: Response) => {
    const credentialId = String(req.params.credentialId ?? '');
    try {
      const row = await db.query.webauthnCredentials.findFirst({
        where: eq(schema.webauthnCredentials.credentialId, credentialId),
      });
      if (!row) {
        return res.status(404).json({ error: 'Credential not found' });
      }
      res.json({
        id: row.id,
        userId: row.userId,
        credentialId: row.credentialId,
        publicKey: row.publicKey,
        counter: Number(row.counter ?? 0),
        transports: row.transports ? JSON.parse(row.transports) : null,
      });
    } catch (error) {
      console.error('Error looking up webauthn credential:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // PATCH /plugin/webauthn/credentials/:id - bump the signature counter after a
  // successful assertion (replay protection; SimpleWebAuthn requires the stored
  // counter to be <= the reported one).
  router.patch('/plugin/webauthn/credentials/:id', pluginAuth, async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    const { counter } = req.body ?? {};
    if (!Number.isInteger(counter) || counter < 0) {
      return res.status(400).json({ error: 'counter must be a non-negative integer' });
    }
    try {
      await db.update(schema.webauthnCredentials)
        .set({ counter })
        .where(eq(schema.webauthnCredentials.id, id));
      res.json({ id });
    } catch (error) {
      console.error('Error updating webauthn credential counter:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // --- Plugin log ingestion -------------------------------------------------
  //
  // Plugins push structured log entries in batches (see the SDK's
  // createPluginLogger). The sender self-reports its pluginId (its effective
  // UUID); there is no per-plugin identity on this shared-key channel, so the
  // id is validated against the plugins table. Entries are capped to keep a
  // chatty or buggy plugin from flooding the database: max 100 entries per
  // request (excess dropped), message truncated at ~2KB, context JSON at ~8KB.

  const LOG_LEVELS = new Set(['debug', 'info', 'warn', 'error']);
  const MAX_LOG_ENTRIES_PER_REQUEST = 100;
  const MAX_MESSAGE_LENGTH = 2048;
  const MAX_CONTEXT_BYTES = 8192;

  // POST /plugin/logs - accept a batch of log entries from one plugin.
  router.post('/plugin/logs', pluginAuth, async (req: Request, res: Response) => {
    const { pluginId, entries } = req.body ?? {};
    if (!pluginId || typeof pluginId !== 'string') {
      return res.status(400).json({ error: 'pluginId is required' });
    }
    if (!Array.isArray(entries)) {
      return res.status(400).json({ error: 'entries must be an array' });
    }

    try {
      const plugin = await db.query.plugins.findFirst({
        where: (plugins, { eq }) => eq(plugins.id, pluginId),
      });
      if (!plugin) {
        return res.status(400).json({ error: `Unknown plugin id: ${pluginId}` });
      }

      let accepted = 0;
      const batch = entries.slice(0, MAX_LOG_ENTRIES_PER_REQUEST);
      if (entries.length > MAX_LOG_ENTRIES_PER_REQUEST) {
        // eslint-disable-next-line no-console
        console.warn(
          `[logs] plugin ${pluginId} sent ${entries.length} entries in one request; ` +
            `dropping the last ${entries.length - MAX_LOG_ENTRIES_PER_REQUEST}`
        );
      }

      const now = new Date().toISOString();
      const rows = batch.map((e: Record<string, unknown>) => {
        let context: string | null = null;
        if (e.context !== undefined && e.context !== null) {
          try {
            const serialized = JSON.stringify(e.context);
            context = serialized.length > MAX_CONTEXT_BYTES ? serialized.slice(0, MAX_CONTEXT_BYTES) : serialized;
          } catch {
            context = null; // non-serializable context: drop it rather than fail the batch
          }
        }
        return {
          id: uuidv4(),
          pluginId,
          deviceId: typeof e.deviceId === 'string' && e.deviceId ? e.deviceId : null,
          level: LOG_LEVELS.has(String(e.level)) ? String(e.level) : 'info',
          message: String(e.message ?? '').slice(0, MAX_MESSAGE_LENGTH),
          context,
          // Wire field stays `timestamp` (plugin SDK contract); column is emittedAt.
          emittedAt: typeof e.timestamp === 'string' && e.timestamp ? e.timestamp : now,
        };
      });

      if (rows.length > 0) {
        await dbTelemetry.insert(schema.pluginLogs).values(rows);
        accepted = rows.length;
      }
      res.status(201).json({ accepted });
    } catch (error) {
      console.error('Error ingesting plugin logs:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // POST /plugin/app-logs — app-log push channel (Plan 3 Task 9). The pipeline
  // lives in ingestAppLogPush above (module level, seam-tested); this is the
  // thin route glue behind pluginAuth.
  router.post('/plugin/app-logs', pluginAuth, async (req: Request, res: Response) => {
    try {
      const outcome = await ingestAppLogPush(req.body);
      res.status(outcome.status).json(outcome.body);
    } catch (error) {
      console.error('Error ingesting app logs:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // POST /plugin/flows - accept a batch of pre-aggregated flow tuples from the
  // flow-collector plugin (sFlow/NetFlow feature). The collector receives UDP
  // samples, aggregates them per ~5s window into (srcIp,dstIp,proto) tuples and
  // pushes batches here. This handler does NO database work — it validates and
  // enqueues into the flows worker's bounded in-memory queue (see
  // workers/flows.ts), which batch-inserts into flow_micro off-band. That is
  // what keeps high-volume flow traffic from ever stalling the main API.
  const MAX_FLOW_SAMPLES_PER_REQUEST = 20_000;
  router.post('/plugin/flows', pluginAuth, async (req: Request, res: Response) => {
    const { enqueueFlowRows } = await import('../workers/flows');
    const body = req.body ?? {};
    const pluginId = typeof body.pluginId === 'string' ? body.pluginId : '';
    if (!pluginId) {
      return res.status(400).json({ error: 'pluginId is required' });
    }
    const samples = Array.isArray(body.samples) ? body.samples : null;
    if (!samples || samples.length === 0) {
      return res.status(400).json({ error: '"samples" array with at least one entry is required' });
    }

    try {
      const plugin = await db.query.plugins.findFirst({ where: eq(schema.plugins.id, pluginId) });
      if (!plugin) {
        return res.status(400).json({ error: `Unknown plugin id: ${pluginId}` });
      }

      // Compact wire shape per sample: { s: srcIp, d: dstIp, p: proto,
      // sp: srcPort, dp: dstPort, b: bytes, k: packets, n: sampleCount,
      // r: sampleRate, a: agentIp (best-observation exporter), ac: distinct
      // exporter count } — small keys keep the payloads compact at high tuple
      // counts. Ports + agent fields are optional (older collectors don't
      // send them → 0/NULL).
      const rows = [];
      for (const e of samples.slice(0, MAX_FLOW_SAMPLES_PER_REQUEST)) {
        if (!e || typeof e !== 'object') continue;
        const srcIp = String(e.s ?? '').trim();
        const dstIp = String(e.d ?? '').trim();
        if (!srcIp || !dstIp) continue; // unparseable endpoint — drop the tuple
        rows.push({
          ts: typeof e.ts === 'string' && e.ts ? e.ts : new Date().toISOString(),
          collectorId: pluginId,
          srcIp,
          dstIp,
          proto: Number.isFinite(Number(e.p)) ? Math.max(0, Math.min(255, Number(e.p))) : 0,
          srcPort: Number.isFinite(Number(e.sp)) ? Math.max(0, Math.min(65_535, Number(e.sp))) : 0,
          dstPort: Number.isFinite(Number(e.dp)) ? Math.max(0, Math.min(65_535, Number(e.dp))) : 0,
          bytes: Number.isFinite(Number(e.b)) ? Math.max(0, Number(e.b)) : 0,
          packets: Number.isFinite(Number(e.k)) ? Math.max(0, Number(e.k)) : 0,
          sampleCount: Number.isFinite(Number(e.n)) ? Math.max(1, Number(e.n)) : 1,
          sampleRate: Number.isFinite(Number(e.r)) ? Math.max(1, Number(e.r)) : 1,
          agentIp: typeof e.a === 'string' && e.a.trim() !== '' ? String(e.a).trim() : null,
          agentCount: Number.isFinite(Number(e.ac)) ? Math.max(0, Math.min(65_535, Number(e.ac))) : 0,
        });
      }

      enqueueFlowRows(rows);
      res.status(202).json({ accepted: rows.length });
    } catch (error) {
      console.error('Error ingesting flow samples:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // POST /plugin/firewall-events - accept a batch of firewall event-log rows
  // from one plugin (e.g. OPNsense's /api/diagnostics/firewall/log stream).
  // Append-only log: rows are inserted with on-conflict-ignore keyed on the
  // appliance's per-row unique id (vendorEventId), so a re-sent batch after a
  // lost ack is harmless. Growth is bounded by the retention worker
  // (firewallEventRetentionDays). Direct insert — at firewall-log volume this
  // stays well within request budgets, no off-band queue needed.
  const MAX_FIREWALL_EVENTS_PER_REQUEST = 5_000;
  router.post('/plugin/firewall-events', pluginAuth, async (req: Request, res: Response) => {
    const body = req.body ?? {};
    const pluginId = typeof body.pluginId === 'string' ? body.pluginId : '';
    if (!pluginId) {
      return res.status(400).json({ error: 'pluginId is required' });
    }
    const events = Array.isArray(body.events) ? body.events : null;
    if (!events || events.length === 0) {
      return res.status(400).json({ error: '"events" array with at least one entry is required' });
    }

    try {
      const plugin = await db.query.plugins.findFirst({ where: eq(schema.plugins.id, pluginId) });
      if (!plugin) {
        return res.status(400).json({ error: `Unknown plugin id: ${pluginId}` });
      }

      let accepted = 0;
      const batch = events.slice(0, MAX_FIREWALL_EVENTS_PER_REQUEST);
      if (events.length > MAX_FIREWALL_EVENTS_PER_REQUEST) {
        // eslint-disable-next-line no-console
        console.warn(
          `[firewall-events] plugin ${pluginId} sent ${events.length} rows in one request; ` +
            `dropping the last ${events.length - MAX_FIREWALL_EVENTS_PER_REQUEST}`
        );
      }

      const str = (v: unknown, maxLen = 512): string | null => {
        if (typeof v !== 'string') return null;
        const t = v.trim();
        return t === '' ? null : t.slice(0, maxLen);
      };
      const intOrNull = (v: unknown): number | null => {
        const n = typeof v === 'number' ? v : Number(v);
        return Number.isFinite(n) && n >= 0 && n <= 65_535 ? Math.trunc(n) : null;
      };
      // The appliance's `__timestamp__` is a LOCAL wall clock without offset
      // ("2026-10-06T19:20:22"). To build the queryable tsMs axis we subtract
      // the device's known UTC offset — taken from its latest device_times row
      // (the plugin reports system.deviceTime with a resolved offset on every
      // poll). No clock reading yet → fall back to treating it as UTC.
      // The batch carries ONE device (body.deviceId); rows may also carry their
      // own deviceId (per-row wins). Without the fallback every row would be
      // skipped as "unusable" and the push would 201 with accepted=0 while the
      // plugin's cursor still advanced — silent data loss.
      const topDeviceId = typeof body.deviceId === 'string' ? body.deviceId.trim() : '';

      const deviceIdsInBatch = new Set<string>();
      for (const e of batch) {
        if (!e || typeof e !== 'object') continue;
        const d = str(e.deviceId, 128) ?? (topDeviceId || null);
        if (d) deviceIdsInBatch.add(d);
      }
      const offsetMinutesByDevice = new Map<string, number>();
      if (deviceIdsInBatch.size > 0) {
        const clockRows = await dbTelemetry.query.deviceTimes.findMany({
          where: inArray(schema.deviceTimes.deviceId, [...deviceIdsInBatch]),
        });
        for (const c of clockRows) {
          if (typeof c.utcOffsetMinutes === 'number' && Number.isFinite(c.utcOffsetMinutes)) {
            offsetMinutesByDevice.set(c.deviceId, c.utcOffsetMinutes);
          }
        }
      }
      const tsToMs = (v: string, deviceId: string): number | null => {
        let iso = v.trim();
        if (!/([zZ]|[+-]\d{2}:?\d{2})$/.test(iso)) iso += 'Z'; // appliance-local → assume UTC base
        const ms = Date.parse(iso);
        if (!Number.isFinite(ms)) return null;
        const offsetMin = offsetMinutesByDevice.get(deviceId) ?? 0;
        return ms - offsetMin * 60_000;
      };

      const rows = [];
      for (const e of batch) {
        if (!e || typeof e !== 'object') continue;
        const vendorEventId = str(e.vendorEventId, 128);
        const ts = str(e.ts, 64);
        const deviceId = str(e.deviceId, 128) ?? (topDeviceId || null);
        if (!vendorEventId || !ts || !deviceId) continue; // unusable row — skip

        rows.push({
          id: uuidv4(),
          pluginId,
          deviceId,
          ts,
          tsMs: tsToMs(ts, deviceId),
          action: str(e.action, 32)?.toLowerCase() ?? 'unknown',
          reason: str(e.reason, 128),
          interfaceName: (str(e.interfaceName, 128) ?? '').slice(0, 128),
          srcIp: str(e.srcIp, 64) ?? '',
          dstIp: str(e.dstIp, 64) ?? '',
          proto: str(e.proto, 32)?.toLowerCase() ?? null,
          srcPort: intOrNull(e.srcPort),
          dstPort: intOrNull(e.dstPort),
          ruleId: str(e.ruleId, 128),
          ruleName: str(e.ruleName, 512),
          vendorEventId,
        });
      }

      if (rows.length > 0) {
        // One batched insert; on-conflict-ignore makes re-sent batches harmless.
        await dbTelemetry.insert(schema.firewallEvents).values(rows).onConflictDoNothing({
          target: [schema.firewallEvents.deviceId, schema.firewallEvents.pluginId, schema.firewallEvents.vendorEventId],
        });
      }
      accepted = rows.length;

      res.status(201).json({ accepted });
    } catch (error) {
      console.error('Error ingesting firewall events:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // POST /plugin/dns-queries - accept a batch of per-query rows from one plugin's
  // resolver (OPNsense unbound qstats via GET /api/unbound/overview/search_queries).
  // Append-only log, same contract as firewall-events: on-conflict-ignore keyed on
  // the appliance's per-query uuid (vendorEventId), so re-sent batches after a lost
  // ack are harmless. Growth is bounded by the dnsQueryRetentionDays sweep.
  // Compact wire keys (DNS volume can be high): u=uuid, t=epoch seconds, c=client
  // (IP or appliance-resolved hostname — verbatim), d=domain, q=qtype, a=action
  // (Pass/Block/Drop), s=source, r=rcode, b=blocklist name, x=dnssec status,
  // m=resolveTimeMs, l=ttl. The appliance's `time` is unix epoch SECONDS (UTC —
  // no local-clock offset correction needed, unlike firewall events).
  const MAX_DNS_QUERIES_PER_REQUEST = 5_000;
  router.post('/plugin/dns-queries', pluginAuth, async (req: Request, res: Response) => {
    const body = req.body ?? {};
    const pluginId = typeof body.pluginId === 'string' ? body.pluginId : '';
    if (!pluginId) {
      return res.status(400).json({ error: 'pluginId is required' });
    }
    const events = Array.isArray(body.events) ? body.events : null;
    if (!events || events.length === 0) {
      return res.status(400).json({ error: '"events" array with at least one entry is required' });
    }

    try {
      const plugin = await db.query.plugins.findFirst({ where: eq(schema.plugins.id, pluginId) });
      if (!plugin) {
        return res.status(400).json({ error: `Unknown plugin id: ${pluginId}` });
      }

      let accepted = 0;
      const batch = events.slice(0, MAX_DNS_QUERIES_PER_REQUEST);
      if (events.length > MAX_DNS_QUERIES_PER_REQUEST) {
        // eslint-disable-next-line no-console
        console.warn(
          `[dns-queries] plugin ${pluginId} sent ${events.length} rows in one request; ` +
            `dropping the last ${events.length - MAX_DNS_QUERIES_PER_REQUEST}`
        );
      }

      const str = (v: unknown, maxLen = 253): string | null => {
        if (typeof v !== 'string') return null;
        const t = v.trim();
        return t === '' ? null : t.slice(0, maxLen);
      };
      const intOrNull = (v: unknown, min: number, max: number): number | null => {
        const n = typeof v === 'number' ? v : Number(v);
        return Number.isFinite(n) && n >= min && n <= max ? Math.trunc(n) : null;
      };

      // One batch always carries ONE device (body.deviceId) — the plugin's push
      // is per-appliance, so there is no per-row override to resolve.
      const deviceId = typeof body.deviceId === 'string' ? body.deviceId.trim() : '';
      if (!deviceId) {
        return res.status(400).json({ error: 'deviceId is required' });
      }

      const rows = [];
      for (const e of batch) {
        if (!e || typeof e !== 'object') continue;
        const vendorEventId = str(e.u, 128);
        const tsSec = intOrNull(e.t, 0, 4_102_444_800); // sane epoch-seconds bound (year 2100)
        if (!vendorEventId || tsSec === null) continue; // unusable row — skip

        const client = str(e.c, 253);
        let domain = str(e.d, 253);
        if (!client || !domain) continue;
        domain = domain.toLowerCase().replace(/\.$/, ''); // matchable form (trailing dot stripped)

        rows.push({
          id: uuidv4(),
          pluginId,
          deviceId,
          tsMs: tsSec * 1000,
          client,
          domain,
          qtype: str(e.q, 32)?.toUpperCase() ?? null,
          action: (str(e.a, 16) ?? 'pass').toLowerCase(),
          source: str(e.s, 32),
          rcode: str(e.r, 32),
          blocklist: str(e.b, 128),
          dnssecStatus: str(e.x, 32),
          resolveTimeMs: intOrNull(e.m, 0, 600_000),
          ttl: intOrNull(e.l, 0, 65_535),
          vendorEventId,
        });
      }

      if (rows.length > 0) {
        // One batched insert; on-conflict-ignore makes re-sent batches harmless.
        await dbTelemetry.insert(schema.dnsQueryEvents).values(rows).onConflictDoNothing({
          target: [schema.dnsQueryEvents.deviceId, schema.dnsQueryEvents.pluginId, schema.dnsQueryEvents.vendorEventId],
        });
      }
      accepted = rows.length;

      res.status(201).json({ accepted });
    } catch (error) {
      console.error('Error ingesting dns queries:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // POST /plugin/security-events - accept a batch of syslog security-event rows
  // from the syslog-collector plugin (UDP/TCP 514, RFC5424 + BSD parsing done in
  // the plugin). Append-only log: rows are inserted with on-conflict-ignore
  // keyed on vendorEventId (the plugin's stable hash of host+ts+message), so a
  // re-sent batch after a lost ack is harmless. Growth is bounded by the
  // security-event retention worker (securityEventRetentionDays).
  //
  // Device attribution — per row, in precedence order:
  //   1. per-row `deviceId` (the plugin knows its own device scope),
  //   2. top-level `body.deviceId` (the sender's explicit scope),
  //   3. the packet's SENDER ADDRESS (`senderIp`) via the in-memory device
  //      index — registered devices first (primary managementAddress +
  //      secondary IPs), then discovered hosts,
  //   4. the syslog hostname via the same index.
  // Steps 3+4 are governed by the `syslogSenderIpAttribution` system setting
  // (auto | hostname | off). Every lookup hits an in-memory map refreshed on a
  // 60s timer (deviceIndex.ts) — NO database queries on this path, so ingest
  // throughput is independent of how huge the known-hosts table gets.
  router.post('/plugin/security-events', pluginAuth, async (req: Request, res: Response) => {
    const body = req.body ?? {};
    const pluginId = typeof body.pluginId === 'string' ? body.pluginId : '';
    if (!pluginId) {
      return res.status(400).json({ error: 'pluginId is required' });
    }
    const events = Array.isArray(body.events) ? body.events : null;
    if (!events || events.length === 0) {
      return res.status(400).json({ error: '"events" array with at least one entry is required' });
    }

    try {
      const plugin = await db.query.plugins.findFirst({ where: eq(schema.plugins.id, pluginId) });
      if (!plugin) {
        return res.status(400).json({ error: `Unknown plugin id: ${pluginId}` });
      }

      // Optional top-level device scope (mirrors /plugin/firewall-events): the
      // sender already knows which device the rows belong to, so address/
      // hostname resolution is only a fallback for rows it cannot attribute.
      const topDeviceId = typeof body.deviceId === 'string' ? body.deviceId.trim() : '';

      // Attribution mode for this batch (short-TTL cached read — no DB round trip).
      const attributionRaw = await getEffectiveSettingValue('syslogSenderIpAttribution');
      const attribution =
        attributionRaw === 'hostname' || attributionRaw === 'off' ? attributionRaw : 'auto';

      let accepted = 0;
      const maxRows = Number(await getEffectiveSettingValue('securityEventsMaxRowsPerRequest')) || 5_000;
      const batch = events.slice(0, maxRows);
      if (events.length > maxRows) {
        // eslint-disable-next-line no-console
        console.warn(
          `[security-events] plugin ${pluginId} sent ${events.length} rows in one request; ` +
            `dropping the last ${events.length - maxRows}`
        );
      }

      const str = (v: unknown, maxLen = 512): string | null => {
        if (typeof v !== 'string') return null;
        const t = v.trim();
        return t === '' ? null : t.slice(0, maxLen);
      };
      const LEVELS = ['debug', 'info', 'warn', 'error'];
      const levelOf = (v: unknown): string => {
        const l = typeof v === 'string' ? v.toLowerCase() : '';
        return LEVELS.includes(l) ? l : 'info';
      };

      const rows = [];
      for (const e of batch) {
        if (!e || typeof e !== 'object') continue;
        const vendorEventId = str(e.vendorEventId, 128);
        const message = str(e.message, 4_096);
        const tsMsRaw = typeof e.tsMs === 'number' ? e.tsMs : Number(e.tsMs);
        if (!vendorEventId || !message || !Number.isFinite(tsMsRaw)) continue; // unusable row — skip

        const hostname = str(e.hostname, 255) ?? '';
        const senderIp = str(e.senderIp, 64);
        // Precedence: per-row deviceId > sender's top-level scope (explicit —
        // the plugin was handed this device id by the API at poll time) >
        // packet sender address (auto mode) > hostname inference. Legacy
        // senders omit body.deviceId/senderIp → behavior unchanged.
        let rowDeviceId = str(e.deviceId, 128) ?? (topDeviceId || undefined);
        if (!rowDeviceId && attribution !== 'hostname' && senderIp) {
          rowDeviceId = resolveDeviceByAddress(senderIp) ?? undefined;
        }
        if (!rowDeviceId && attribution !== 'off') {
          rowDeviceId = hostname ? (resolveDeviceByName(hostname) ?? undefined) : undefined;
        }
        rows.push({
          id: uuidv4(),
          pluginId,
          deviceId: rowDeviceId ?? null,
          tsMs: Math.trunc(tsMsRaw),
          level: levelOf(e.level),
          severity: str(e.severity, 32)?.toLowerCase() ?? null,
          facility: str(e.facility, 64)?.toLowerCase() ?? null,
          hostname: hostname || null,
          appname: str(e.appname, 128) ?? null,
          senderIp,
          srcIp: str(e.srcIp, 64) ?? null,
          dstIp: str(e.dstIp, 64) ?? null,
          message,
          vendorEventId,
        });
      }

      if (rows.length > 0) {
        // One batched insert; on-conflict-ignore makes re-sent batches harmless.
        // The conflict target includes tsMs because the table is RANGE(tsMs)-
        // partitioned and its unique index must carry the partition key —
        // dedupe semantics are unchanged (vendorEventId hashes host+ts+message,
        // so a re-sent batch collides on all three columns).
        await dbTelemetry.insert(schema.securityEvents).values(rows).onConflictDoNothing({
          target: [schema.securityEvents.pluginId, schema.securityEvents.vendorEventId, schema.securityEvents.tsMs],
        });
      }
      accepted = rows.length;

      res.status(201).json({ accepted });
    } catch (error) {
      console.error('Error ingesting security events:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // POST /plugin/host-states - accept one state-table walk's per-host snapshot
  // from a plugin (OPNsense query_states full walk, RouterOS connection table).
  // Body: { pluginId, deviceId, rows: [ { ip, openStates, created?, destroyed? } ] }.
  // Append-only snapshots — the API stamps walkedAtMs itself (the plugin clock
  // is not trusted) and stores one row per endpoint address. `created`/
  // `destroyed` are the deltas vs the walk's PREVIOUS snapshot; they may be
  // absent/null when the plugin had no baseline (first walk, restart). Growth
  // is bounded by the retention worker (hostStateRetentionDays). Direct insert
  // — a full walk of a busy firewall yields at most a few thousand distinct
  // endpoint addresses, well within request budgets.
  const MAX_HOST_STATE_ROWS_PER_REQUEST = 50_000;
  router.post('/plugin/host-states', pluginAuth, async (req: Request, res: Response) => {
    const body = req.body ?? {};
    const pluginId = typeof body.pluginId === 'string' ? body.pluginId : '';
    if (!pluginId) {
      return res.status(400).json({ error: 'pluginId is required' });
    }
    const deviceId = typeof body.deviceId === 'string' ? body.deviceId.trim() : '';
    if (!deviceId) {
      return res.status(400).json({ error: 'deviceId is required' });
    }
    const rowsIn = Array.isArray(body.rows) ? body.rows : null;
    if (!rowsIn || rowsIn.length === 0) {
      return res.status(400).json({ error: '"rows" array with at least one entry is required' });
    }

    try {
      const plugin = await db.query.plugins.findFirst({ where: eq(schema.plugins.id, pluginId) });
      if (!plugin) {
        return res.status(400).json({ error: `Unknown plugin id: ${pluginId}` });
      }

      let accepted = 0;
      const batch = rowsIn.slice(0, MAX_HOST_STATE_ROWS_PER_REQUEST);
      if (rowsIn.length > MAX_HOST_STATE_ROWS_PER_REQUEST) {
        // eslint-disable-next-line no-console
        console.warn(
          `[host-states] plugin ${pluginId} sent ${rowsIn.length} rows in one request; ` +
            `dropping the last ${rowsIn.length - MAX_HOST_STATE_ROWS_PER_REQUEST}`
        );
      }

      const nonNegInt = (v: unknown): number | null => {
        if (typeof v === 'boolean' || v === null) return null;
        const n = typeof v === 'number' ? v : Number(v);
        return Number.isFinite(n) && n >= 0 ? Math.trunc(n) : null;
      };

      // One timestamp for the WHOLE walk — rows from a single push share it, so
      // window sums + "latest snapshot" queries stay consistent even if the
      // insert takes a moment.
      const walkedAtMs = Date.now();
      const rows = [];
      for (const r of batch) {
        if (!r || typeof r !== 'object') continue;
        const ip = typeof r.ip === 'string' ? r.ip.trim() : '';
        if (ip === '' || ip.length > 64) continue; // unusable endpoint — skip
        rows.push({
          id: uuidv4(),
          pluginId,
          deviceId,
          hostIp: ip,
          walkedAtMs,
          openStates: nonNegInt(r.openStates) ?? 0,
          createdSinceLastWalk: nonNegInt(r.created),
          destroyedSinceLastWalk: nonNegInt(r.destroyed),
        });
      }

      if (rows.length > 0) {
        await dbTelemetry.insert(schema.hostStates).values(rows);
      }
      accepted = rows.length;

      res.status(201).json({ accepted, walkedAtMs });
    } catch (error) {
      console.error('Error ingesting host states:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // POST /plugin/firewall-sessions - accept one state-table walk's LIVE session
  // rows from a plugin (OPNsense query_states full walk, RouterOS connection
  // table). Body: { pluginId, deviceId, rows: [ { id, srcIp, dstIp, srcPort?,
  // dstPort?, proto?, state?, timeoutSec?, iface?, queue? } ], snapshot?: { id,
  // chunk, totalChunks } }.
  // REPLACE-on-push per device: the batch is the device's current snapshot, so
  // the API deletes the device's previous rows and inserts the new ones in one
  // transaction. That keeps growth bounded (sum of the plugins' replication
  // caps) with no retention worker, and a failed push simply leaves the last
  // good snapshot in place. The API stamps collectedAtMs itself — it is the
  // freshness signal the UI shows ("collected 42s ago").
  //
  // CHUNKED SNAPSHOTS: large tables are pushed as several requests sharing one
  // `snapshot.id` (the plugin splits its walk into bounded chunks). The first
  // request for a NEW id replaces the device's previous snapshot (delete+insert
  // in one transaction); later chunks of the same id only append. Readers may
  // therefore see a partially-replaced table while a multi-chunk push is in
  // flight (a few seconds) — acceptable: the alternative (double-buffering)
  // would double storage for the whole table, and the "Collected" freshness
  // stamp already signals staleness. A legacy body without `snapshot` behaves
  // exactly as before: this batch alone is the full snapshot.
  const MAX_FIREWALL_SESSION_ROWS_PER_REQUEST = 50_000;
  // Rows per single INSERT statement inside the chunk transaction. Postgres caps
  // bind parameters at 65,535 per statement and firewallSessions has 12 columns,
  // so 5k rows × 12 = 60k stays safely under (mirrors workers/flows.ts). A 25k
  // chunk in ONE statement would hard-fail above ~5.4k rows and spike parse cost.
  const SESSION_INSERT_BATCH_SIZE = 5_000;
  // In-flight chunked snapshot per device (deviceId -> snapshotId): lets the
  // handler tell "first chunk of a new snapshot" (replace) from "continuation
  // chunk" (append). Lost on an API restart — harmless, because every walk
  // pushes under a FRESH snapshot id, so the worst case is a partial table
  // until the next walk replaces it.
  const inFlightSessionSnapshots = new Map<string, string>();
  router.post('/plugin/firewall-sessions', pluginAuth, async (req: Request, res: Response) => {
    const body = req.body ?? {};
    const pluginId = typeof body.pluginId === 'string' ? body.pluginId : '';
    if (!pluginId) {
      return res.status(400).json({ error: 'pluginId is required' });
    }
    const deviceId = typeof body.deviceId === 'string' ? body.deviceId.trim() : '';
    if (!deviceId) {
      return res.status(400).json({ error: 'deviceId is required' });
    }
    const rowsIn = Array.isArray(body.rows) ? body.rows : null;
    if (!rowsIn) {
      return res.status(400).json({ error: '"rows" array is required' });
    }
    // Optional chunked-snapshot descriptor (see route comment above). `chunk` /
    // `totalChunks` are informational only — the handler keys off the id.
    const snapIn = body.snapshot && typeof body.snapshot === 'object' ? (body.snapshot as Record<string, unknown>) : null;
    const snapshotId = snapIn !== null && typeof snapIn.id === 'string' && snapIn.id.trim() !== '' ? snapIn.id.trim().slice(0, 128) : null;
    if (snapIn !== null && snapshotId === null) {
      return res.status(400).json({ error: 'snapshot.id is required when snapshot is present' });
    }
    if (rowsIn.length === 0 && snapshotId === null) {
      return res.status(400).json({ error: '"rows" array with at least one entry is required' });
    }

    try {
      const plugin = await db.query.plugins.findFirst({ where: eq(schema.plugins.id, pluginId) });
      if (!plugin) {
        return res.status(400).json({ error: `Unknown plugin id: ${pluginId}` });
      }

      let accepted = 0;
      const batch = rowsIn.slice(0, MAX_FIREWALL_SESSION_ROWS_PER_REQUEST);
      if (rowsIn.length > MAX_FIREWALL_SESSION_ROWS_PER_REQUEST) {
        // eslint-disable-next-line no-console
        console.warn(
          `[firewall-sessions] plugin ${pluginId} sent ${rowsIn.length} rows in one request; ` +
            `dropping the last ${rowsIn.length - MAX_FIREWALL_SESSION_ROWS_PER_REQUEST}`
        );
      }

      const str = (v: unknown, maxLen: number): string | null => {
        if (typeof v !== 'string') return null;
        const s = v.trim();
        return s === '' || s.length > maxLen ? null : s;
      };
      const portInt = (v: unknown): number | null => {
        if (typeof v === 'boolean' || v === null) return null;
        const n = typeof v === 'number' ? v : Number(v);
        return Number.isFinite(n) && n >= 0 && n <= 65535 ? Math.trunc(n) : null;
      };

      // One timestamp for the WHOLE snapshot — every row of a push shares it,
      // so "rows of device X" always read as one consistent moment.
      const collectedAtMs = Date.now();
      const rows: typeof schema.firewallSessions.$inferInsert[] = [];
      for (const r of batch) {
        if (!r || typeof r !== 'object') continue;
        const srcIp = str(r.srcIp, 64) ?? '';
        const dstIp = str(r.dstIp, 64) ?? '';
        if (srcIp === '' && dstIp === '') continue; // unusable row — skip
        rows.push({
          id: typeof r.id === 'string' && r.id.trim() !== '' ? r.id.trim().slice(0, 128) : uuidv4(),
          pluginId,
          deviceId,
          collectedAtMs,
          srcIp,
          dstIp,
          srcPort: portInt(r.srcPort),
          dstPort: portInt(r.dstPort),
          proto: str(r.proto, 16) ?? null,
          state: str(r.state, 32) ?? '',
          timeoutSec: portInt(r.timeoutSec),
          iface: str(r.iface, 64) ?? null,
          queue: str(r.queue, 64) ?? null,
        });
      }

      // A NEW snapshot (first chunk of an id not currently in flight for this
      // device, or a legacy push without `snapshot`) replaces the device's
      // previous rows; continuation chunks only append. One transaction either
      // way, so a reader never sees delete-without-insert.
      const isSnapshotStart = snapshotId === null || inFlightSessionSnapshots.get(deviceId) !== snapshotId;
      if (rows.length > 0 || isSnapshotStart) {
        await dbTelemetry.transaction(async (tx) => {
          if (isSnapshotStart) {
            await tx.delete(schema.firewallSessions).where(eq(schema.firewallSessions.deviceId, deviceId));
          }
          // Sub-batched inserts: one multi-row INSERT per SESSION_INSERT_BATCH_SIZE
          // rows. A 25k chunk in a single statement would exceed Postgres's
          // 65,535 bind-parameter limit (12 columns × rows) and spike parse cost —
          // same pattern as workers/flows.ts.
          for (let i = 0; i < rows.length; i += SESSION_INSERT_BATCH_SIZE) {
            await tx.insert(schema.firewallSessions).values(rows.slice(i, i + SESSION_INSERT_BATCH_SIZE));
          }
        });
      }
      // Track the in-flight chunked snapshot; a legacy push is authoritative and
      // resets the device's entry.
      if (snapshotId !== null) inFlightSessionSnapshots.set(deviceId, snapshotId);
      else inFlightSessionSnapshots.delete(deviceId);
      accepted = rows.length;

      res.status(201).json({ accepted, collectedAtMs });
    } catch (error) {
      console.error('Error ingesting firewall sessions:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // POST /plugin/notifications - accept notification pushes from one plugin.
  // Body: { pluginId, notifications?: [ {severity?, title, message?, dedupeKey?, deviceId?, context?} ],
  //         resolve?: string[] } — `resolve` lists (plugin-prefixed) dedupe keys
  // whose conditions have cleared on the appliance; those rows auto-resolve.
  // Plugins use this to surface appliance-level events (e.g. TrueNAS alerts);
  // device-state mirroring happens API-side from telemetry instead.
  router.post('/plugin/notifications', pluginAuth, async (req: Request, res: Response) => {
    const { emitNotification, resolveNotificationsByDedupeKeys } = await import('../notifications');
    const body = req.body ?? {};
    const pluginId = typeof body.pluginId === 'string' ? body.pluginId : '';
    if (!pluginId) {
      return res.status(400).json({ error: 'pluginId is required' });
    }

    // Either a notifications batch OR resolve keys (or both) — plugins that
    // only clear conditions send an empty/absent list.
    let items: unknown[] = [];
    if (Array.isArray(body.notifications)) items = body.notifications.slice(0, 100);
    else if (body.notification && typeof body.notification === 'object') items = [body.notification];
    const hasResolve = Array.isArray(body.resolve) && body.resolve.length > 0;
    if (items.length === 0 && !hasResolve) {
      return res.status(400).json({ error: '"notifications" array or "resolve" keys are required' });
    }

    try {
      const plugin = await db.query.plugins.findFirst({ where: eq(schema.plugins.id, pluginId) });
      if (!plugin) {
        return res.status(400).json({ error: `Unknown plugin id: ${pluginId}` });
      }

      let accepted = 0;
      for (const item of items) {
        const n = item as Record<string, unknown>;
        if (!n || typeof n.title !== 'string' || !n.title.trim()) continue;
        const id = await emitNotification({
          severity: (['info', 'warning', 'critical'].includes(String(n.severity)) ? String(n.severity) : 'info') as never,
          source: 'plugin',
          title: n.title,
          message: typeof n.message === 'string' ? n.message : '',
          dedupeKey: typeof n.dedupeKey === 'string' && n.dedupeKey ? `plugin:${pluginId}:${n.dedupeKey}` : null,
          pluginId,
          deviceId: typeof n.deviceId === 'string' && n.deviceId ? n.deviceId : null,
          context: n.context && typeof n.context === 'object' ? (n.context as Record<string, unknown>) : null,
        });
        if (id) accepted++;
      }

      // Conditions that cleared on the appliance → resolve their live rows.
      let resolved = 0;
      const resolveKeys: string[] = Array.isArray(body.resolve)
        ? (body.resolve as unknown[]).filter((k): k is string => typeof k === 'string' && k.length > 0).slice(0, 200)
        : [];
      if (resolveKeys.length > 0) {
        resolved = await resolveNotificationsByDedupeKeys(resolveKeys.map((k) => `plugin:${pluginId}:${k}`));
      }

      res.status(201).json({ accepted, resolved });
    } catch (error) {
      console.error('Error ingesting plugin notifications:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // --- Inventory snapshot (capability 'inventorySync') -----------------------
  //
  // Serves UNM's host inventory to plugins that keep an EXTERNAL monitoring
  // subsystem in step with it (Zabbix first — see the zabbix plugin). The API
  // is a pure broker: it assembles the authoritative snapshot from the
  // user-maintained `documented_hosts` (+ their IPs) merged with recent live
  // observations from the `hosts` table, and hands it over verbatim. How the
  // snapshot maps onto the external system (host names, groups, templates,
  // status semantics) is entirely plugin-owned — this endpoint never
  // interprets monitoring-system concepts.
  //
  // GET /plugin/inventory/hosts[?documentedOnly=1&activeOnly=1&search=<text>]

  /** Strips MAC separators — the canonical comparison key (mirrors documentedHosts.ts). */
  function macKey(value: string): string {
    return value.toLowerCase().replace(/[^0-9a-f]/g, '');
  }

  /** Parses a stored JSON string array defensively (bad data → []). */
  function readJsonStringArray(raw: unknown): string[] {
    let arr: unknown = raw;
    if (typeof raw === 'string') {
      try { arr = JSON.parse(raw); } catch { return []; }
    }
    if (!Array.isArray(arr)) return [];
    const out: string[] = [];
    for (const v of arr) {
      if (typeof v !== 'string' && typeof v !== 'number') continue;
      const t = String(v).trim();
      if (t !== '' && !out.includes(t)) out.push(t);
    }
    return out;
  }

  router.get('/plugin/inventory/hosts', pluginAuth, async (req: Request, res: Response) => {
    try {
      const q = req.query ?? {};
      const documentedOnly = q['documentedOnly'] === '1' || q['documentedOnly'] === 'true';
      const activeOnly = q['activeOnly'] === '1' || q['activeOnly'] === 'true';
      const search = typeof q['search'] === 'string' ? q['search'].trim().toLowerCase() : '';

      // --- Load the two sources ---------------------------------------------
      const docRows = await db.query.documentedHosts.findMany();
      const docIpRows = await db.query.documentedHostIps.findMany();
      // The live table is swept after 24h by the telemetry worker, so every row
      // present counts as a recent observation.
      const liveRows = documentedOnly ? [] : await db.query.hosts.findMany();

      // --- Merge live observations per MAC ----------------------------------
      interface LiveObs {
        mac: string;            // compact hex key
        hostname: string | null;
        ips: Map<string, { mac: string | null }>; // ip -> first-seen mac (colon form)
        lastSeenAt: string;
      }
      const liveByMac = new Map<string, LiveObs>();
      for (const r of liveRows) {
        const key = macKey(r.mac);
        let obs = liveByMac.get(key);
        if (!obs) {
          obs = { mac: key, hostname: null, ips: new Map(), lastSeenAt: r.lastSeenAt };
          liveByMac.set(key, obs);
        }
        if (r.hostname && !obs.hostname) obs.hostname = r.hostname;
        if (r.ip !== '') {
          const existing = obs.ips.get(r.ip);
          // Prefer a non-empty MAC for the address row.
          if (!existing || (existing.mac === null && r.mac)) obs.ips.set(r.ip, { mac: r.mac });
        }
        if (r.lastSeenAt > obs.lastSeenAt) obs.lastSeenAt = r.lastSeenAt;
      }

      // --- Assemble documented hosts -----------------------------------------
      const ipsByHost = new Map<string, typeof docIpRows>();
      for (const ip of docIpRows) {
        const list = ipsByHost.get(ip.hostId) ?? [];
        list.push(ip);
        ipsByHost.set(ip.hostId, list);
      }

      // MACs referenced by documented addresses — live observations matching one
      // are MERGED into the documented host instead of becoming a new entry.
      const claimedMacs = new Set<string>();
      const hosts: Record<string, unknown>[] = [];

      for (const d of docRows) {
        if (activeOnly && !d.isActive) continue;
        const dnsNames = readJsonStringArray(d.dnsNames);
        const name = dnsNames[0] || d.friendlyName || `host-${d.id.slice(0, 8)}`;

        // Merge live observations whose MAC matches a documented address MAC.
        let lastSeenAt: string | null = null;
        const extraIps: { address: string; mac: string | null }[] = [];
        for (const ipRow of ipsByHost.get(d.id) ?? []) {
          if (!ipRow.mac) continue;
          const key = macKey(ipRow.mac);
          claimedMacs.add(key);
          const obs = liveByMac.get(key);
          if (!obs) continue;
          if (obs.lastSeenAt > (lastSeenAt ?? '')) lastSeenAt = obs.lastSeenAt;
          for (const [addr, info] of obs.ips) {
            // Skip the documented address itself — it is already in the list below.
            if (addr === ipRow.address) continue;
            extraIps.push({ address: addr, mac: info.mac });
          }
        }

        const addresses = [
          ...(ipsByHost.get(d.id) ?? []).map((ipRow) => ({
            address: ipRow.address,
            mac: ipRow.mac ?? null,
            networkLabel: ipRow.networkLabel ?? null,
            vlanId: ipRow.vlanId ?? null,
          })),
          ...extraIps.map((e) => ({ address: e.address, mac: e.mac, networkLabel: null, vlanId: null })),
        ];

        if (search && !hostMatchesSearch({ name, dnsNames, addresses }, search)) continue;

        hosts.push({
          id: d.id,
          name,
          dnsNames,
          friendlyName: d.friendlyName ?? null,
          description: d.description ?? null,
          tags: readJsonStringArray(d.tags),
          siteId: d.siteId ?? null,
          layerId: d.layerId ?? null,
          isActive: d.isActive,
          documented: true,
          addresses,
          lastSeenAt,
        });
      }

      // --- Live-only hosts (MAC not claimed by any documented address) --------
      if (!documentedOnly) {
        for (const obs of liveByMac.values()) {
          if (claimedMacs.has(obs.mac)) continue;
          const ips = [...obs.ips.entries()].map(([address, info]) => ({
            address,
            mac: info.mac ?? null,
            networkLabel: null,
            vlanId: null,
          }));
          if (ips.length === 0) continue; // MAC-only observation without any IP — nothing to monitor
          const name = obs.hostname || ips[0].address;
          if (search && !hostMatchesSearch({ name, dnsNames: [], addresses: ips }, search)) continue;
          hosts.push({
            id: `live:${obs.mac}`,
            name,
            dnsNames: [],
            friendlyName: null,
            description: null,
            tags: [],
            siteId: null,
            layerId: null,
            isActive: true,
            documented: false,
            addresses: ips,
            lastSeenAt: obs.lastSeenAt,
          });
        }
      }

      // Deterministic order for stable diffs on the plugin side.
      hosts.sort((a, b) => String(a['name']).localeCompare(String(b['name'])));

      res.status(200).json({
        snapshot: {
          collectedAt: new Date().toISOString(),
          hosts,
        },
      });
    } catch (error) {
      console.error('Error building inventory snapshot:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // --- Generic plugin state store -------------------------------------------
  //
  // A small, generic key/value store so plugins can persist opaque JSON blobs
  // ACROSS polls and container restarts without owning a database connection or
  // a local volume. The natural key is (pluginId, namespace, key): `namespace`
  // groups one feature's state ("file-integrity"), `key` is the plugin-chosen
  // stable identity within it ("<host>|/etc/passwd"). `value` is an opaque JSON
  // blob owned entirely by the plugin — the API never interprets it. This is the
  // foundation for any future "remember this between polls" need (baselines,
  // counters, TOFU fingerprints, …). All routes are gated by x-plugin-api-key and
  // validate the self-reported pluginId against the plugins table (same as logs).

  const MAX_STATE_VALUE_BYTES = 65_536; // one blob — baselines/counters are tiny
  const MAX_STATE_ENTRIES_PER_REQUEST = 200;

  /** Validate a self-reported plugin id, returning the row or null. */
  async function knownPlugin(pluginId: string) {
    if (!pluginId || typeof pluginId !== 'string') return null;
    return db.query.plugins.findFirst({ where: (plugins, { eq }) => eq(plugins.id, pluginId) });
  }

  /** Parse a stored JSON blob back to an object for the response. */
  function parseStateValue(raw: string): unknown {
    try {
      return JSON.parse(raw);
    } catch {
      return raw; // non-JSON (shouldn't happen — we only store serialized JSON)
    }
  }

  /** GET /plugin/state/:pluginId?namespace=&deviceId= - list a plugin's state rows. */
  router.get('/plugin/state/:pluginId', pluginAuth, async (req: Request, res: Response) => {
    const pluginId = String(req.params.pluginId ?? '');
    try {
      if (!(await knownPlugin(pluginId))) return res.status(400).json({ error: `Unknown plugin id: ${pluginId}` });
      const namespace = typeof req.query.namespace === 'string' ? (req.query.namespace as string) : null;
      const deviceId = typeof req.query.deviceId === 'string' ? (req.query.deviceId as string) : null;

      let rows = await db.query.pluginState.findMany({ where: eq(schema.pluginState.pluginId, pluginId) });
      if (namespace) rows = rows.filter((r) => r.namespace === namespace);
      if (deviceId) rows = rows.filter((r) => r.deviceId === deviceId);

      res.status(200).json({
        rows: rows.map((r) => ({
          namespace: r.namespace,
          key: r.key,
          value: parseStateValue(r.value),
          deviceId: r.deviceId,
          updatedAt: r.updatedAt,
        })),
      });
    } catch (error) {
      console.error('Error listing plugin state:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  /** PUT /plugin/state - upsert a batch of state rows for one plugin.
   *  Body: { pluginId, entries: [{ namespace, key, value, deviceId? }] }. */
  router.put('/plugin/state', pluginAuth, async (req: Request, res: Response) => {
    const { pluginId, entries } = req.body ?? {};
    if (!(await knownPlugin(pluginId))) return res.status(400).json({ error: `Unknown plugin id: ${pluginId}` });
    if (!Array.isArray(entries)) return res.status(400).json({ error: 'entries must be an array' });

    try {
      const now = new Date().toISOString();
      let upserted = 0;
      for (const e of entries.slice(0, MAX_STATE_ENTRIES_PER_REQUEST)) {
        if (!e || typeof e !== 'object') continue;
        const namespace = typeof e.namespace === 'string' ? (e.namespace as string).trim() : '';
        const key = typeof e.key === 'string' ? (e.key as string).trim() : '';
        if (!namespace || !key) continue; // both are part of the PK
        let value: string;
        try {
          value = JSON.stringify(e.value ?? {});
        } catch {
          continue; // non-serializable blob — skip rather than fail the batch
        }
        if (value.length > MAX_STATE_VALUE_BYTES) continue; // oversized blob — skip
        const deviceId = typeof e.deviceId === 'string' && e.deviceId ? (e.deviceId as string) : null;

        await db.insert(schema.pluginState).values({ pluginId, namespace, key, value, deviceId, updatedAt: now }).onConflictDoUpdate({
          target: [schema.pluginState.pluginId, schema.pluginState.namespace, schema.pluginState.key],
          set: { value: sql`excluded."value"`, deviceId: sql`excluded."deviceId"`, updatedAt: sql`excluded."updatedAt"` },
        });
        upserted++;
      }
      res.status(200).json({ upserted });
    } catch (error) {
      console.error('Error upserting plugin state:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  /** DELETE /plugin/state/:pluginId?namespace=&deviceId= - delete a plugin's rows.
   *  With `keys` (array) in the body, deletes exactly those keys within the
   *  namespace; otherwise deletes every row matching namespace/deviceId filters. */
  router.delete('/plugin/state/:pluginId', pluginAuth, async (req: Request, res: Response) => {
    const pluginId = String(req.params.pluginId ?? '');
    try {
      if (!(await knownPlugin(pluginId))) return res.status(400).json({ error: `Unknown plugin id: ${pluginId}` });
      const namespace = typeof req.query.namespace === 'string' ? (req.query.namespace as string) : null;
      const deviceId = typeof req.query.deviceId === 'string' ? (req.query.deviceId as string) : null;
      const keys = Array.isArray((req.body ?? {}).keys) ? ((req.body ?? {}).keys as unknown[]).filter((k): k is string => typeof k === 'string') : null;

      let rows = await db.query.pluginState.findMany({ where: eq(schema.pluginState.pluginId, pluginId) });
      if (namespace) rows = rows.filter((r) => r.namespace === namespace);
      if (deviceId) rows = rows.filter((r) => r.deviceId === deviceId);
      if (keys) {
        const keySet = new Set(keys);
        rows = rows.filter((r) => keySet.has(r.key));
      }

      let deleted = 0;
      for (const r of rows) {
        await db.delete(schema.pluginState).where(and(
          eq(schema.pluginState.pluginId, pluginId),
          eq(schema.pluginState.namespace, r.namespace),
          eq(schema.pluginState.key, r.key),
        ));
        deleted++;
      }
      res.status(200).json({ deleted });
    } catch (error) {
      console.error('Error deleting plugin state:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // POST /plugin/webfetch — brokered outbound web fetch for plugins.
  //
  // UNM's egress invariant: neither the API container nor any plugin opens
  // outbound internet connections directly (enterprise deployments route all
  // egress through a proxy, or the API segment has no internet at all). This
  // route lets device plugins download what they need — firmware images,
  // release feeds — by asking the web-fetch plugin (capability `webFetch`) to
  // do the hop. Provider resolution + proxy/timeout settings are identical to
  // the GeoIP/OSV workers (see ../webFetchBroker.ts). The response mirrors the
  // web-fetch plugin's own /fetch contract: raw octet-stream body with metadata
  // in x-webfetch-* headers, so SDK clients can treat both paths uniformly.
  router.post('/plugin/webfetch', pluginAuth, async (req: Request, res: Response) => {
    const { fetchViaWebFetch, resolveWebFetchProvider } = await import('../webFetchBroker');
    const { getEffectiveValues } = await import('../systemSettings');

    const body = req.body ?? {};
    const url = typeof body.url === 'string' ? body.url.trim() : '';
    if (!/^https?:\/\//i.test(url)) {
      return res.status(400).json({ error: 'url must be an absolute http(s) URL' });
    }

    try {
      const provider = await resolveWebFetchProvider();
      if (!provider) {
        return res.status(503).json({ error: 'No web-fetch plugin is registered/online — start the web-fetch-plugin service (or another plugin with capability `webFetch`)' });
      }

      const values = await getEffectiveValues();
      const proxyUrl = String(body.proxyUrl ?? '').trim() || String(values.webFetchProxyUrl ?? '').trim() || undefined;
      const timeoutMs = Number(body.timeoutMs) > 0 ? Math.min(Number(body.timeoutMs), 3_600_000) : (Number(values.webFetchTimeoutMs) || 120_000);
      const maxBytes = Number(body.maxBytes) > 0 ? Math.min(Number(body.maxBytes), 2_147_483_648) : undefined;

      const { bytes, result } = await fetchViaWebFetch(provider, { url, proxyUrl, timeoutMs, maxBytes, headers: body.headers });
      res.status(200);
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('x-webfetch-status', String(result.status));
      res.setHeader('x-webfetch-content-type', result.contentType);
      res.setHeader('x-webfetch-size-bytes', String(result.sizeBytes));
      return res.send(bytes);
    } catch (error) {
      // eslint-disable-next-line no-console
      console.error(`[webfetch] brokered fetch for ${url} failed:`, (error as Error).message);
      return res.status(502).json({ error: `Web fetch failed: ${(error as Error).message}` });
    }
  });

  return router;
}

/** Case-insensitive substring match on a host's name, DNS names and addresses. */
function hostMatchesSearch(host: { name: string; dnsNames: string[]; addresses: Array<{ address: string }> }, search: string): boolean {
  if (host.name.toLowerCase().includes(search)) return true;
  for (const n of host.dnsNames) if (n.toLowerCase().includes(search)) return true;
  for (const a of host.addresses) if (a.address.toLowerCase().includes(search)) return true;
  return false;
}