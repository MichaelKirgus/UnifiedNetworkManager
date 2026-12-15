import * as crypto from 'crypto';
import { Pool } from 'pg';
import { drizzle } from 'drizzle-orm/node-postgres';
import bcrypt from 'bcryptjs';
import { v4 as uuidv4 } from 'uuid';
import { eq, isNull } from 'drizzle-orm';
import { ADMIN_PERMISSIONS } from './auth/permissions';
import * as schema from './db/schema';
import { DAY_MS, dailyPartitionDDL, utcDayStartMs } from './db/partitioning';

const DEFAULT_DATABASE_URL = 'postgresql://' + 'unm' + ':' + 'unm' + '@localhost:5432/unm';
const DATABASE_URL = process.env.DATABASE_URL ?? DEFAULT_DATABASE_URL;

/** Deployment-level defaults for the pool knobs (env-overridable, see below). */
export const DEFAULT_POOL_MAX = 20;
export const DEFAULT_CONNECTION_TIMEOUT_MS = 5_000;

// Pool size scales with the deployment (see README "Scaling & HA"): the default
// of 20 is fine for a few dozen devices, but at 100+ devices the telemetry
// worker's write wave can queue behind it. Raise via DATABASE_POOL_MAX.
const POOL_MAX = Math.max(1, Number(process.env.DATABASE_POOL_MAX ?? DEFAULT_POOL_MAX));

/**
 * How long a query may wait for a free pool connection before failing (v0.19.3).
 * Deliberately FINITE: when postgres is stalled — every backend pinned by long
 * queries — callers now get a fast, logged error instead of hanging forever and
 * dragging the whole API down with them. Deployment-level override via
 * PG_CONNECTION_TIMEOUT_MS; settings-level override `dbPoolConnectionTimeoutMs`
 * (v0.19.4) is applied to the live pool at boot and on change.
 */
export const CONNECTION_TIMEOUT_MS = Number(process.env.PG_CONNECTION_TIMEOUT_MS ?? DEFAULT_CONNECTION_TIMEOUT_MS);

/**
 * Applies the pool connection timeout from settings to the LIVE Pool
 * (v0.19.4 — `dbPoolConnectionTimeoutMs`). pg-pool reads
 * `options.connectionTimeoutMillis` on every connect(), so this takes effect
 * immediately for all subsequent connections — no restart needed. Invalid
 * values are ignored and the current timeout is kept.
 */
export function applyPoolSettings(settings: { connectionTimeoutMs?: number }): void {
  const ms = Math.floor(Number(settings.connectionTimeoutMs));
  if (Number.isFinite(ms) && ms >= 1_000) pool.options.connectionTimeoutMillis = ms;
}

export const pool = new Pool({ connectionString: DATABASE_URL, max: POOL_MAX, connectionTimeoutMillis: CONNECTION_TIMEOUT_MS });
export const db = drizzle(pool, { schema });

/**
 * The Postgres SQLSTATE of a failed query, or undefined. drizzle-orm ≥0.45 wraps
 * pg errors in `DrizzleQueryError` ("Failed query: …") and moves the original
 * error — the one carrying `.code` — onto `.cause`, so callers must check both
 * levels (a top-level-only check silently misses every constraint violation).
 */
export function pgErrorCode(err: unknown): string | undefined {
  const e = err as { code?: string; cause?: { code?: string } };
  return e?.code ?? e?.cause?.code;
}

export type User = typeof schema.users.$inferSelect;
export type Device = typeof schema.devices.$inferSelect;
export type Plugin = typeof schema.plugins.$inferSelect;
export type Telemetry = typeof schema.telemetry.$inferSelect;
export type Secret = typeof schema.secrets.$inferSelect;

/** Progress-tick interval for long bootstrap statements (cosmetic log cadence only). */
const BOOTSTRAP_PROGRESS_TICK_MS = 30_000;

/**
 * pg's query() takes either a plain SQL string or a QueryConfig object
 * ({ name, text, values, ... }) — drizzle-orm's prepared-statement path uses
 * the object form. Extract printable SQL for log labels instead of assuming
 * strings (v0.19.6 boot crash: sql.replace is not a function).
 */
function sqlTextOf(arg: unknown): string {
  if (typeof arg === 'string') return arg;
  if (arg !== null && typeof arg === 'object' && typeof (arg as { text?: unknown }).text === 'string') {
    return (arg as { text: string }).text;
  }
  return '<prepared statement>';
}

/** Short human-readable label for one bootstrap statement, used in the [db] bootstrap logs. */
export function summarizeBootstrapSql(sql: string): string {
  const s = sql.replace(/\s+/g, ' ').trim();
  const patterns: RegExp[] = [
    /^CREATE\s+UNIQUE\s+INDEX(?:\s+CONCURRENTLY)?(?:\s+IF\s+NOT\s+EXISTS)?\s+(?:"[^"]+"|[\w.]+)/i,
    /^CREATE\s+INDEX(?:\s+CONCURRENTLY)?(?:\s+IF\s+NOT\s+EXISTS)?\s+(?:"[^"]+"|[\w.]+)/i,
    /^CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+(?:"[^"]+"|[\w.]+)/i,
    /^ALTER\s+TABLE\s+(?:"[^"]+"|[\w.]+)\s+(?:ADD\s+COLUMN(?:\s+IF\s+NOT\s+EXISTS)?|DROP\s+COLUMN(?:\s+IF\s+EXISTS)?)\s+(?:"[^"]+"|[\w.]+)/i,
    /^ALTER\s+TABLE\s+(?:"[^"]+"|[\w.]+)/i,
    /^(?:DROP\s+(?:UNIQUE\s+)?INDEX(?:\s+CONCURRENTLY)?(?:\s+IF\s+EXISTS)?|TRUNCATE(?:\s+TABLE)?|INSERT\s+INTO|DELETE\s+FROM)\s+(?:"[^"]+"|[\w.]+)?/i,
    /^UPDATE\s+(?:"[^"]+"|[\w.]+)/i,
  ];
  for (const re of patterns) {
    const m = s.match(re);
    if (m) return m[0];
  }
  if (/^DO\b/i.test(s)) return 'DO block';
  return s.slice(0, 60) + (s.length > 60 ? '…' : '');
}

/**
 * Wraps pool.query so every statement executed during initDb() is visible in the container
 * logs: a start line, a completion line with duration, a "still running" tick for statements
 * longer than BOOTSTRAP_PROGRESS_TICK_MS (e.g. CREATE INDEX on a large table), and a final
 * summary listing the slowest ones. This turns "container printed nothing for 10 minutes" into
 * "last log line says which migration/index is being built right now".
 *
 * Returns a restore function that reinstates the original query method — the wrapper must not
 * outlive bootstrap, it would log every runtime query. Only valid while initDb() runs: the API
 * is not serving traffic yet, so no unrelated queries interleave the log stream.
 */
export function instrumentBootstrapPool(p: Pool): () => void {
  const original = p.query;
  const raw = original.bind(p);
  let statements = 0;
  let failedStatements = 0;
  const timings: Array<{ label: string; ms: number }> = [];
  const startedAt = Date.now();

  (p as { query: unknown }).query = ((...args: Array<unknown>) => {
    statements += 1;
    const label = summarizeBootstrapSql(sqlTextOf(args[0]));
    const stmtStart = Date.now();
    console.log(`[db] bootstrap ▸ ${label}`);
    const tick = setInterval(() => {
      console.log(`[db] bootstrap … ${label} still running (${Math.round((Date.now() - stmtStart) / 1000)}s)`);
    }, BOOTSTRAP_PROGRESS_TICK_MS);
    tick.unref();
    // pg's callback form: pass through untouched, clear the tick when it settles.
    // (Promise form — what drizzle and initDbSteps use — is handled below.)
    const cbIdx = args.findIndex((a) => typeof a === 'function');
    if (cbIdx !== -1) {
      const origCb = args[cbIdx] as (...c: unknown[]) => void;
      args[cbIdx] = ((...c: unknown[]) => {
        clearInterval(tick);
        return origCb(...c);
      }) as typeof origCb;
      return raw(...(args as [string, unknown[] | undefined]));
    }
    return (raw(...(args as [string, unknown[] | undefined])) as Promise<unknown>).then(
      (result: unknown) => {
        const ms = Date.now() - stmtStart;
        timings.push({ label, ms });
        console.log(`[db] bootstrap ✓ ${label} (${ms}ms)`);
        return result;
      },
      (err: Error) => {
        failedStatements += 1;
        console.error(`[db] bootstrap ✗ ${label} FAILED after ${Date.now() - stmtStart}ms — ${err.message}`);
        throw err;
      }
    ).finally(() => clearInterval(tick));
  }) as typeof p.query;

  return () => {
    (p as { query: unknown }).query = original;
    const totalMs = Date.now() - startedAt;
    const slowest = [...timings].sort((a, b) => b.ms - a.ms).slice(0, 5)
      .filter((t) => t.ms >= 1000)
      .map((t) => `${t.label} (${(t.ms / 1000).toFixed(1)}s)`);
    console.log(
      `[db] bootstrap complete: ${statements} statement(s) in ${(totalMs / 1000).toFixed(1)}s` +
        (failedStatements > 0 ? `, ${failedStatements} FAILED` : '') +
        (slowest.length > 0 ? ` — slowest: ${slowest.join(', ')}` : '')
    );
  };
}

/**
 * Database bootstrap hook.
 *
 * The API owns the `users` table (the single source of truth for local
 * identities). Identity *verification* is delegated to the active identity
 * provider plugin, but user *provisioning* (seeding the default admin) stays
 * here so the API is always able to resolve usernames (e.g. for secrets).
 */
export async function initDb(): Promise<void> {
  console.log('[db] bootstrap: starting database initialization');
  const restore = instrumentBootstrapPool(pool);
  try {
    await initDbSteps();
  } finally {
    restore();
  }
}

async function initDbSteps(): Promise<void> {
  // Defensive migration: ensure the telemetry.metricDescriptors column exists.
  // (drizzle-kit push handles this on setup, but this covers hot-reload / dev.)
  await pool.query(
    `ALTER TABLE telemetry ADD COLUMN IF NOT EXISTS "metricDescriptors" TEXT`
  );

  // Defensive migrations for status transparency: plugin-reported health
  // reasons per snapshot + the derived worst-wins reasons on the device row.
  await pool.query(`ALTER TABLE telemetry ADD COLUMN IF NOT EXISTS "healthReasons" TEXT`);
  await pool.query(`ALTER TABLE devices ADD COLUMN IF NOT EXISTS "healthReasons" TEXT`);

  // Defensive migrations for plugin options: descriptor cache column + the
  // settings table. Same rationale as above — host-dev hot reload may run
  // before drizzle-kit push has created them.
  await pool.query(
    `ALTER TABLE plugins ADD COLUMN IF NOT EXISTS "optionDescriptors" TEXT`
  );
  // Build tag (CI branch/release stamped into the image at build time).
  await pool.query(`ALTER TABLE plugins ADD COLUMN IF NOT EXISTS "buildTag" TEXT`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS plugin_settings (
      id TEXT PRIMARY KEY,
      "pluginId" TEXT NOT NULL,
      "deviceId" TEXT,
      "optionKey" TEXT NOT NULL,
      value TEXT NOT NULL,
      "updatedAt" TEXT NOT NULL
    )`);
  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_plugin_settings_global
      ON plugin_settings ("pluginId", "optionKey") WHERE "deviceId" IS NULL`);
  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_plugin_settings_device
      ON plugin_settings ("pluginId", "deviceId", "optionKey") WHERE "deviceId" IS NOT NULL`);

  // Multi-plugin-per-device model: the device_plugins join table is the single
  // source of truth for which plugins serve a device (each with its own secret).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_plugins (
      id TEXT PRIMARY KEY,
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      "secretId" TEXT,
      "isPrimary" BOOLEAN NOT NULL DEFAULT FALSE,
      "createdAt" TEXT NOT NULL
    )`);
  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_device_plugins
      ON device_plugins ("deviceId", "pluginId")`);

  // Multi-IP-per-device model: secondary addresses live in device_ips; the
  // primary is always devices.managementAddress (validated to IPv4/IPv6/DNS).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_ips (
      id TEXT PRIMARY KEY,
      "deviceId" TEXT NOT NULL,
      address TEXT NOT NULL,
      "createdAt" TEXT NOT NULL
    )`);
  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_device_ips
      ON device_ips ("deviceId", address)`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_device_ips_device
      ON device_ips ("deviceId")`);

  // User-assigned port roles (uplink / trunk) — persistent, per device+plugin+port.
  // Complements the LIVE trunk detection from preflight: a marked-uplink port is
  // always offered in the rollout dialog's "Uplinks" quick-select even when the
  // live probe cannot see multi-VLAN tagging (e.g. a fresh switch).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_port_roles (
      id TEXT PRIMARY KEY,
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      "portName" TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('uplink', 'trunk')),
      note TEXT,
      "createdAt" TEXT NOT NULL
    )`);
  // Repair for the first deploy: an unquoted `portName` in the DDL above was
  // folded to lowercase by Postgres — rename it back so Drizzle's quoted
  // identifier matches. No-op once fixed (or on fresh installs).
  await pool.query(`
    DO $$ BEGIN
      IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'device_port_roles' AND column_name = 'portname')
         AND NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'device_port_roles' AND column_name = 'portName') THEN
        ALTER TABLE device_port_roles RENAME COLUMN portname TO "portName";
      END IF;
    END $$`);
  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_device_port_roles
      ON device_port_roles ("deviceId", "pluginId", "portName")`);

  // Sites: first-class site objects; devices reference one via siteId.
  // Replaces the legacy free-text `devices.site` column (see backfillDeviceSites).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS sites (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT,
      address TEXT,
      country TEXT,
      timezone TEXT,
      latitude DOUBLE PRECISION,
      longitude DOUBLE PRECISION,
      "createdAt" TEXT NOT NULL
    )`);
  // GPS columns for sites created before they existed (dev DBs).
  await pool.query(`ALTER TABLE sites ADD COLUMN IF NOT EXISTS latitude DOUBLE PRECISION`);
  await pool.query(`ALTER TABLE sites ADD COLUMN IF NOT EXISTS longitude DOUBLE PRECISION`);
  await pool.query(
    `ALTER TABLE devices ADD COLUMN IF NOT EXISTS "siteId" TEXT`
  );

  // Plans: last terminal-status timestamp (top-bar plans icon "recently done").
  await pool.query(
    `ALTER TABLE plans ADD COLUMN IF NOT EXISTS "recentlyFinishedAt" TEXT`
  );

  // Plans: payload transparency + execution attribution. intentInputs keeps the
  // raw intent inputs on the row so every execution (incl. re-runs/retries) is
  // auditable; executedBy names who started the current run; startedAt marks
  // when that run actually began (set by the executor).
  await pool.query(
    `ALTER TABLE plans ADD COLUMN IF NOT EXISTS "intentInputs" TEXT NOT NULL DEFAULT '{}'`
  );
  await pool.query(`ALTER TABLE plans ADD COLUMN IF NOT EXISTS "executedBy" TEXT`);
  await pool.query(`ALTER TABLE plans ADD COLUMN IF NOT EXISTS "startedAt" TEXT`);
  // Plans created via retry duplicate another plan — link them for traceability.
  await pool.query(`ALTER TABLE plans ADD COLUMN IF NOT EXISTS "retriedFrom" TEXT`);

  // Plan scheduling (workers/planScheduler.ts): scheduledAt is the due instant,
  // schedulePolicy decides what happens when a due run cannot reach its plugin
  // ('run-asap' retries with backoff, 'skip' marks the plan skipped), and
  // preScheduleStatus remembers where an unschedule should return the plan.
  await pool.query(`ALTER TABLE plans ADD COLUMN IF NOT EXISTS "scheduledAt" TEXT`);
  await pool.query(`ALTER TABLE plans ADD COLUMN IF NOT EXISTS "schedulePolicy" TEXT`);
  await pool.query(`ALTER TABLE plans ADD COLUMN IF NOT EXISTS "preScheduleStatus" TEXT`);
  await pool.query(`ALTER TABLE plans ADD COLUMN IF NOT EXISTS "scheduleAttempts" INTEGER NOT NULL DEFAULT 0`);

  // Plans: per-plan retry policy for failed steps (JSON, null = global defaults).
  await pool.query(`ALTER TABLE plans ADD COLUMN IF NOT EXISTS "retryPolicy" TEXT`);

  // Roles: named bundles of permissions (see backfillAdminRole for the seed).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS roles (
      name TEXT PRIMARY KEY,
      description TEXT,
      permissions TEXT NOT NULL DEFAULT '[]',
      "createdAt" TEXT NOT NULL
    )`);

  // Attribute telemetry + config jobs to the plugin that produced/executed them.
  await pool.query(
    `ALTER TABLE telemetry ADD COLUMN IF NOT EXISTS "pluginId" TEXT`
  );
  await pool.query(
    `ALTER TABLE config_jobs ADD COLUMN IF NOT EXISTS "pluginId" TEXT`
  );

  // Action catalog cache: plugins advertise their executable actions in
  // /discover; the API persists them so plan creation is data-driven.
  await pool.query(
    `ALTER TABLE plugins ADD COLUMN IF NOT EXISTS "actionDescriptors" TEXT`
  );

  // Plugin icon + device model catalog (see schema.plugins.iconUrl/deviceModels).
  await pool.query(`ALTER TABLE plugins ADD COLUMN IF NOT EXISTS "iconUrl" TEXT`);
  await pool.query(`ALTER TABLE plugins ADD COLUMN IF NOT EXISTS "deviceModels" TEXT`);

  // Generic credential slots: plugins may declare additional named credential
  // slots in /discover (e.g. a web-UI user/password distinct from SNMP). The
  // slot descriptors are cached on the plugin row; bound secrets live per
  // assignment as JSON { slotName: secretId } on device_plugins.extraCredentials.
  await pool.query(`ALTER TABLE plugins ADD COLUMN IF NOT EXISTS "credentialSlots" TEXT`);
  // Quick actions for the Devices page (see schema.plugins.quickActions).
  await pool.query(`ALTER TABLE plugins ADD COLUMN IF NOT EXISTS "quickActions" TEXT`);
  // Device support metadata — license/help/docs + supported-device matrix with
  // capability/intent gating conditions (see schema.plugins.deviceSupport).
  await pool.query(`ALTER TABLE plugins ADD COLUMN IF NOT EXISTS "deviceSupport" TEXT`);
  // Short catalog description for the webapp's plugin picker (see
  // schema.plugins.description) — advertised in /discover, NULL when undeclared.
  await pool.query(`ALTER TABLE plugins ADD COLUMN IF NOT EXISTS "description" TEXT`);
  // Ready-made automation rule drafts advertised in /discover (see
  // schema.plugins.automationTemplates) — served by GET /automations/templates.
  await pool.query(`ALTER TABLE plugins ADD COLUMN IF NOT EXISTS "automationTemplates" TEXT`);
  // mTLS state (Stage 1): discovery persists whether a plugin is serving TLS
  // with a CA-signed leaf; the API's pluginHttp factory picks https+client-cert.
  await pool.query(`ALTER TABLE plugins ADD COLUMN IF NOT EXISTS "tlsLive" BOOLEAN`);
  await pool.query(
    `ALTER TABLE device_plugins ADD COLUMN IF NOT EXISTS "extraCredentials" TEXT`
  );

  // Long-lived API tokens for agents/scripts (MCP server, CI). Only the
  // SHA-256 hash of the token is stored; the raw value is shown once at creation.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS api_tokens (
      id TEXT PRIMARY KEY,
      "userId" TEXT NOT NULL,
      label TEXT,
      "tokenHash" TEXT NOT NULL UNIQUE,
      "tokenPrefix" TEXT,
      permissions TEXT NOT NULL DEFAULT '[]',
      "expiresAt" TEXT,
      "lastUsedAt" TEXT,
      "createdAt" TEXT NOT NULL
    )`);

  // User-selected hardware model / firmware version on devices — chosen from a
  // plugin's advertised catalog, forwarded to every /monitoring call.
  await pool.query(`ALTER TABLE devices ADD COLUMN IF NOT EXISTS "model" TEXT`);
  await pool.query(`ALTER TABLE devices ADD COLUMN IF NOT EXISTS "firmwareVersion" TEXT`);

  // Disabled devices are skipped by the telemetry worker (no polling); their
  // historical data + last metrics stay preserved. Default enabled.
  await pool.query(
    `ALTER TABLE devices ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN NOT NULL DEFAULT TRUE`
  );

  // Per-device metrics poll window in ms (window-based telemetry scheduling).
  // NULL = inherit the plugin's global option / system setting.
  await pool.query(`ALTER TABLE devices ADD COLUMN IF NOT EXISTS "pollIntervalMs" INTEGER`);

  // Multi-type device roles + free-form tags (JSON arrays of strings).
  // The legacy single `deviceType` column is kept for old clients but becomes
  // nullable; its value is split into the array below.
  await pool.query(`ALTER TABLE devices ADD COLUMN IF NOT EXISTS "deviceTypes" TEXT NOT NULL DEFAULT '[]'`);
  await pool.query(`ALTER TABLE devices ADD COLUMN IF NOT EXISTS "tags" TEXT NOT NULL DEFAULT '[]'`);
  // One-time data migration: split legacy slash/comma-separated types
  // ("Router/Firewall", "Access Point") into the array, lowercase-normalized.
  await pool.query(`
    UPDATE devices SET "deviceTypes" = (
      SELECT COALESCE(jsonb_agg(DISTINCT LOWER(TRIM(elem))), '[]'::jsonb)
      FROM UNNEST(string_to_array(REPLACE("deviceType", '/', ','), ',')) AS elem
      WHERE TRIM(elem) <> ''
    )
    WHERE "deviceTypes" = '[]'
      AND "deviceType" IS NOT NULL
      AND TRIM(COALESCE("deviceType", '')) <> ''`);
  await pool.query(`ALTER TABLE devices ALTER COLUMN "deviceType" DROP NOT NULL`);

  // Network layers: registry for the topology view's horizontal bands. Seeded
  // with four built-ins; users may add custom ones (see routes/layers.ts). The
  // upsert only refreshes name/color of EXISTING built-in rows, so user edits
  // to a built-in's color persist across restarts — but new built-ins added in
  // future releases still appear.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS network_layers (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      sort INTEGER NOT NULL DEFAULT 0,
      color TEXT NOT NULL,
      is_builtin BOOLEAN NOT NULL DEFAULT FALSE
    )`);
  const BUILTIN_LAYERS: Array<{ id: string; name: string; sort: number; color: string }> = [
    { id: 'core', name: 'Core', sort: 1, color: '#e11d48' },
    { id: 'distribution', name: 'Distribution', sort: 2, color: '#f59e0b' },
    { id: 'access', name: 'Access', sort: 3, color: '#10b981' },
    { id: 'endpoint', name: 'Endpoint', sort: 4, color: '#6366f1' },
  ];
  for (const l of BUILTIN_LAYERS) {
    await pool.query(
      `INSERT INTO network_layers (id, name, sort, color, is_builtin)
       VALUES ($1, $2, $3, $4, TRUE)
       ON CONFLICT (id) DO UPDATE SET
         name = EXCLUDED.name,
         color = EXCLUDED.color
       WHERE network_layers.is_builtin = TRUE`,
      [l.id, l.name, l.sort, l.color]
    );
  }

  // Manual topology-layer override on devices (NULL = auto-classify).
  await pool.query(`ALTER TABLE devices ADD COLUMN IF NOT EXISTS "layerOverride" TEXT`);

  // Telemetry retention sweep (workers/telemetryRetention.ts): a plain
  // timestamp index makes the periodic DELETE WHERE collectedAt < cutoff cheap.
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_telemetry_collected_at
      ON telemetry ("collectedAt")`);

  // Runtime-tunable system settings (Workers page → HA & workers panel).
  // Key/value rows; a stored value overrides the env default for that knob.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS system_settings (
      "key" TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      "updatedAt" TEXT NOT NULL
    )`);

  // Issued-leaf registry for UNM's own CA (see schema.ts caCertificates).
  // Operational mirror of step-ca's issuance state — written by the ACME
  // enrollment flow + POST /ca/revoke; drives UI badges and expiry notifications.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS ca_certificates (
      id TEXT PRIMARY KEY,
      serial TEXT NOT NULL UNIQUE,
      subject TEXT NOT NULL,
      "dnsNames" TEXT NOT NULL DEFAULT '[]',
      source TEXT NOT NULL DEFAULT 'plugin',
      issuer TEXT NOT NULL DEFAULT '',
      "notBefore" TEXT NOT NULL,
      "notAfter" TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'issued',
      "revokedAt" TEXT,
      "createdAt" TEXT NOT NULL
    )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_ca_certificates_subject ON ca_certificates (subject)`);
  // Which UNM service holds the leaf ('api' | 'mcp' | plugin name) — added when
  // the Certificates page started listing UNM-issued mTLS leaves alongside device certs.
  await pool.query(`ALTER TABLE ca_certificates ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'plugin'`);
  await pool.query(`ALTER TABLE ca_certificates ADD COLUMN IF NOT EXISTS issuer TEXT NOT NULL DEFAULT ''`);
  // Leaf class: 'mtls' (service leaves, the original ACME flow) vs 'wifi'
  // (EAP-TLS client certs for WiFi enrollment). Existing rows are mTLS.
  await pool.query(`ALTER TABLE ca_certificates ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'mtls'`);

  // WiFi (EAP-TLS) client certificates issued via POST /ca/enroll — long-lived
  // user/client certs with the private key stored encrypted (see schema.ts).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS wifi_client_certs (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      cn TEXT NOT NULL,
      organization TEXT NOT NULL DEFAULT '',
      "organizationalUnit" TEXT NOT NULL DEFAULT '',
      "sansJson" TEXT NOT NULL DEFAULT '[]',
      "keyType" TEXT NOT NULL,
      serial TEXT NOT NULL UNIQUE,
      issuer TEXT NOT NULL DEFAULT '',
      "notBefore" TEXT NOT NULL,
      "notAfter" TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'issued',
      "revokedAt" TEXT,
      "keyEncrypted" TEXT NOT NULL,
      "certPem" TEXT NOT NULL,
      "createdAt" TEXT NOT NULL
    )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_wifi_client_certs_name ON wifi_client_certs (name)`);

  // Reusable enrollment presets for EAP-TLS client certs (see schema.ts
  // clientCertTemplates). Created here too so EXISTING deployments get the table
  // without a drizzle-kit push — on an existing DB, `push` would otherwise hit
  // its interactive rename-resolution prompt (orphaned raw-SQL tables like
  // radacct/flow_agg_* + one new schema table) and throw in the TTY-less container.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS client_cert_templates (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      cn TEXT NOT NULL DEFAULT '',
      organization TEXT NOT NULL DEFAULT '',
      "organizationalUnit" TEXT NOT NULL DEFAULT '',
      "sansJson" TEXT NOT NULL DEFAULT '[]',
      "keyType" TEXT NOT NULL,
      days INTEGER,
      "createdAt" TEXT NOT NULL,
      "updatedAt" TEXT NOT NULL
    )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_client_cert_templates_name ON client_cert_templates (name)`);

  // RADIUS accounting (unm-radius sidecar — FreeRADIUS rlm_sql writes here).
  // Stock schema from freeradius's mods-config/sql/main/postgresql/schema.sql;
  // the API owns it so a fresh Postgres works before the first auth.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS radacct (
      RadAcctId               bigserial PRIMARY KEY,
      AcctSessionId           text NOT NULL,
      AcctUniqueId            text NOT NULL UNIQUE,
      UserName                text,
      Realm                   text,
      NASIPAddress            inet NOT NULL,
      NASPortId               text,
      NASPortType             text,
      AcctStartTime           timestamp with time zone,
      AcctUpdateTime          timestamp with time zone,
      AcctStopTime            timestamp with time zone,
      AcctInterval            bigint,
      AcctSessionTime         bigint,
      AcctAuthentic           text,
      ConnectInfo_start       text,
      ConnectInfo_stop        text,
      AcctInputOctets         bigint,
      AcctOutputOctets        bigint,
      CalledStationId         text,
      CallingStationId        text,
      AcctTerminateCause      text,
      ServiceType             text,
      FramedProtocol          text,
      FramedIPAddress         inet,
      FramedIPv6Address       inet,
      FramedIPv6Prefix        inet,
      FramedInterfaceId       text,
      DelegatedIPv6Prefix     inet,
      Class                   text
    )`);
  // Stock indexes. PG ≥ 9.5 supports IF NOT EXISTS on CREATE INDEX (we run 16),
  // so these are idempotent without exception handling — a re-run over an existing
  // index is a no-op, not a "relation already exists" error.
  await pool.query(`CREATE INDEX IF NOT EXISTS radacct_active_session_idx ON radacct (AcctUniqueId) WHERE AcctStopTime IS NULL`);
  await pool.query(`CREATE INDEX IF NOT EXISTS radacct_bulk_close ON radacct (NASIPAddress, AcctStartTime) WHERE AcctStopTime IS NULL`);
  await pool.query(`CREATE INDEX IF NOT EXISTS radacct_start_user_idx ON radacct (AcctStartTime, UserName)`);

  // RADIUS authentication log — one row per completed auth attempt (ACCEPT and
  // REJECT), written by rlm_sql's postauth_query from the EAP-TLS site's
  // post-auth section. This is the audit trail for unsuccessful logins: the
  // radiusMonitor worker turns fresh rejects into notifications (deduped per
  // username) and prunes rows past the retention window. Stock column names
  // from freeradius's mods-config/sql/main/postgresql/schema.sql; `reply` holds
  // %{reply:Packet-Type} ("Access-Accept" / "Access-Reject").
  await pool.query(`
    CREATE TABLE IF NOT EXISTS radpostauth (
      id                bigserial PRIMARY KEY,
      username          text NOT NULL,
      pass              text,
      reply             text,
      CalledStationId   text,
      CallingStationId  text,
      authdate          timestamp with time zone NOT NULL default now(),
      Class             text
    )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS radpostauth_username_idx ON radpostauth (username)`);
  // Historical drift: radpostauth_authdate_idx used to be created on
  // (id, authdate) — a name that promised the authdate-leading index the 24h
  // counters and retention DELETE never got. CREATE INDEX IF NOT EXISTS never
  // replaces a wrong index, so heal existing databases explicitly: rename the
  // old-shape index to its honest name (gated on the exact old shape), then
  // (re)create both indexes under their real names.
  // The rename target can already be OCCUPIED: ensureSchemaBootstrapped()
  // runs BEFORE initDb() and its additive sync ensures indexes by NAME only —
  // on an upgraded database it creates radpostauth_id_authdate_idx (the fresh
  // name from schema.ts) while the misnamed (id, authdate) index keeps its
  // old name. Renaming into an occupied name fails with 42P07 and takes the
  // whole boot down (observed in the field on v0.23.0: crash loop on every
  // restart). So: if the target name is already taken by an index with the
  // SAME shape, the old index is a redundant duplicate — DROP it instead of
  // renaming; the CREATE INDEX IF NOT EXISTS below then creates the
  // authdate-leading index under its promised name.
  await pool.query(`
    DO $$
    DECLARE cols text[]; target_cols text[];
    BEGIN
      SELECT array_agg(a.attname::text ORDER BY k.ord) INTO cols
      FROM pg_index i
      JOIN pg_class c ON c.oid = i.indexrelid
      JOIN unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true
      JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
      WHERE c.relname = 'radpostauth_authdate_idx';
      IF cols = ARRAY['id', 'authdate']::text[] THEN
        SELECT array_agg(a.attname::text ORDER BY k.ord) INTO target_cols
        FROM pg_index i
        JOIN pg_class c ON c.oid = i.indexrelid
        JOIN unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
        WHERE c.relname = 'radpostauth_id_authdate_idx';
        IF target_cols IS NULL THEN
          ALTER INDEX radpostauth_authdate_idx RENAME TO radpostauth_id_authdate_idx;
        ELSIF target_cols = ARRAY['id', 'authdate']::text[] THEN
          DROP INDEX radpostauth_authdate_idx;
        END IF;
      END IF;
    END $$`);
  // (id, authdate): the worker's NEW-row cursor scan path.
  await pool.query(`CREATE INDEX IF NOT EXISTS radpostauth_id_authdate_idx ON radpostauth (id, authdate)`);
  // authdate-LEADING: the 24h counters + retention DELETE range-scan authdate.
  await pool.query(`CREATE INDEX IF NOT EXISTS radpostauth_authdate_idx ON radpostauth (authdate)`);
  // The drizzle-push path creates radpostauth WITHOUT bigserial's identity
  // (`id bigint PRIMARY KEY` has no default) — then rlm_sql's id-omitting
  // postauth INSERTs fail with a NOT NULL violation and the
  // radpostauth_id_seq GRANT below fails every boot ("relation does not
  // exist"). Heal only when the column has NEITHER identity NOR a sequence
  // default — bigserial-created tables (the raw DDL above) already have the
  // latter and must be left alone. BY DEFAULT (not ALWAYS): backup restores
  // and replication re-insert rows with explicit ids.
  await pool.query(`
    DO $$
    BEGIN
      IF (SELECT attidentity FROM pg_attribute
            WHERE attrelid = 'radpostauth'::regclass AND attname = 'id') = ''
         AND pg_get_serial_sequence('radpostauth', 'id') IS NULL THEN
        ALTER TABLE radpostauth ALTER COLUMN id ADD GENERATED BY DEFAULT AS IDENTITY;
      END IF;
    END $$`);

  // The push path also created radpostauth WITHOUT the stock `Class` column
  // and WITHOUT authdate's `default now()` — schema.ts diverged from the raw
  // DDL above. Nothing in the live write path breaks today (the real postauth
  // writer, the unmauthlog exec script, passes authdate explicitly and never
  // touches Class; rlm_sql has no post-auth method binding on FreeRADIUS
  // 3.2.x), but fresh installs and old ones must converge on one shape so
  // restores and replication see a consistent table. Both statements are
  // natively idempotent; bigserial-created tables already match.
  await pool.query(`ALTER TABLE radpostauth ADD COLUMN IF NOT EXISTS class text`);
  await pool.query(`ALTER TABLE radpostauth ALTER COLUMN authdate SET DEFAULT now()`);

  // UNM's own RADIUS probe client (self-monitoring). FreeRADIUS silently DROPS
  // requests from source IPs not in clients.conf ("Ignoring request … from
  // unknown client", no reply — verified), so a liveness check is only possible
  // from an allowlisted address. The API renders ONE internal entry for its own
  // container IP with this generated secret; the radiusMonitor worker sends a
  // test Access-Request and treats ANY well-formed response (the EAP-only site
  // answers PAP with Access-Reject) as proof that radiusd is up, listening on
  // 1812, has loaded its config, and recognizes UNM's source IP. The secret is
  // machine-generated at bootstrap — like radius_db_credentials it lives in the
  // DB (never user-supplied), rendered into clients.conf by the API only.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS radius_probe_client (
      id TEXT PRIMARY KEY,
      ip TEXT NOT NULL,
      secret TEXT NOT NULL,
      "createdAt" TEXT NOT NULL
    )`);

  // RADIUS self-monitoring state — ONE row (id='unm'), owned by the
  // radiusMonitor worker. Holds the latest probe outcome (for GET /radius/status
  // + the webapp) and the radpostauth scan cursor (lastAuthLogId), so a restart
  // never re-notifies old rejects or misses new ones.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS radius_monitor_state (
      id TEXT PRIMARY KEY,
      "lastProbeAt" TEXT,
      "probeOutcome" TEXT,
      "packetType" TEXT,
      "latencyMs" INTEGER,
      "detail" TEXT,
      "lastAuthLogId" BIGINT DEFAULT 0
    )`);

  // RADIUS failover — per-SLAVE monitoring snapshot (one row per replication
  // target carrying the `radius` section; id = the target's id). Owned by the
  // radiusMonitor worker's slave-poll job, which fetches each peer's
  // GET /replication/slave-status and stores probe outcome + 24h counters.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS radius_slave_monitor (
      id TEXT PRIMARY KEY,
      "lastCheckAt" TEXT,
      "reachable" BOOLEAN,
      "radiusEnabled" BOOLEAN,
      "probeOutcome" TEXT,
      "packetType" TEXT,
      "latencyMs" INTEGER,
      "detail" TEXT,
      "accepts24h" INTEGER,
      "rejects24h" INTEGER,
      "lastAttemptAt" TEXT,
      "eventsCursor" TEXT,
      "error" TEXT
    )`);

  // RADIUS failover — mirrored auth attempts from SLAVES (best-effort mirror of
  // each slave's radpostauth; the slave stays the system of record). Feeds the
  // primary's webapp panel + notifications for failed logins on a failover slave.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS radius_slave_auth_events (
      id BIGSERIAL PRIMARY KEY,
      "targetId" TEXT NOT NULL,
      "username" TEXT NOT NULL,
      "result" TEXT,
      "calledStationId" TEXT,
      "callingStationId" TEXT,
      "authdate" TIMESTAMP WITH TIME ZONE NOT NULL
    )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS radius_slave_auth_events_target_idx ON radius_slave_auth_events ("targetId", id)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS radius_slave_auth_events_date_idx ON radius_slave_auth_events ("authdate")`);

  // Revoked WiFi client cert serials — the per-auth revocation list FreeRADIUS
  // checks via the exec module (radius-user-profile.sh). step-ca has no CRL endpoint,
  // so this table is the enforcement point: both revoke routes insert here after
  // a successful CA revocation. Serials are lowercase hex (no 0x prefix) — the
  // same format FreeRADIUS puts in TLS-Client-Cert-Serial and step-ca reports.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS revoked_serials (
      serial TEXT PRIMARY KEY,
      subject TEXT NOT NULL DEFAULT '',
      "revokedAt" TEXT NOT NULL
    )`);

  // RADIUS NAS clients (unm-radius sidecar). The shared secret is a reference to
  // secrets.id — never plaintext here; the renderer resolves + decrypts it via
  // the owning provider at render time (same pattern as device_plugins.secretId).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS radius_nas_clients (
      id TEXT PRIMARY KEY,
      name TEXT,
      ip TEXT NOT NULL UNIQUE,
      "secretId" TEXT,
      "createdAt" TEXT NOT NULL
    )`);

  // Per-user RADIUS reply profiles (VLAN, static IP, session limits) keyed by
  // client cert serial — see schema.radiusUserProfiles. The exec script reads
  // this at auth time and prints the set fields as reply attributes.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS radius_user_profiles (
      id TEXT PRIMARY KEY,
      serial TEXT NOT NULL UNIQUE,
      name TEXT,
      "vlanId" INTEGER,
      "framedIp" TEXT,
      "framedIpv6" TEXT,
      "sessionTimeoutSec" INTEGER,
      "idleTimeoutSec" INTEGER,
      "replyMessage" TEXT,
      "createdAt" TEXT NOT NULL
    )`);

  // Least-privilege Postgres role for the unm-radius sidecar. The rendered
  // sql-unm.conf + radius-user-profile.sh must NOT carry the API's own credentials —
  // a compromised radius container would otherwise read/write every table in
  // the appliance DB (secrets ciphertext, users, …). This role can only write
  // accounting rows and read the revocation list. The password is generated
  // once here and persisted; the renderer reads it back at render time
  // (radiusConfig.ts → getRadiusDbCredentials), which falls back to DATABASE_URL
  // when no row exists — i.e. exactly what happens on managed Postgres where
  // the `unm` user cannot CREATE ROLE (best-effort, see below).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS radius_db_credentials (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      password TEXT NOT NULL,
      "createdAt" TEXT NOT NULL
    )`);
  {
    const role = 'unm_radius';
    // Self-healing bootstrap: skip only when BOTH the credential row and the
    // Postgres role exist (the normal restart case — we are the only writer of
    // this password). Any other combination is repaired here: no role → create
    // it; role without row (e.g. created manually on a managed DB) → adopt it;
    // row without role (dropped externally / partial failure) → recreate +
    // re-seed the row. A failed bootstrap leaves no usable pair, and the
    // renderer then falls back to DATABASE_URL (getRadiusDbCredentials).
    const [rowRes, roleRes] = await Promise.all([
      pool.query(`SELECT 1 FROM radius_db_credentials WHERE id = $1`, [role]),
      pool.query(`SELECT 1 FROM pg_roles WHERE rolname = $1`, [role])
    ]);
    if (rowRes.rows.length === 0 || roleRes.rows.length === 0) {
      try {
        const pw = crypto.randomBytes(32).toString('hex');
        if (roleRes.rows.length > 0) {
          // Role exists but no credential row — e.g. created manually by an admin
          // on a managed DB. Take it over: set the password we will render.
          await pool.query(`ALTER ROLE ${role} WITH LOGIN PASSWORD '${pw.replace(/'/g, "''")}'`);
        } else {
          await pool.query(
            `CREATE ROLE ${role} LOGIN PASSWORD '${pw.replace(/'/g, "''")}' NOINHERIT NOSUPERUSER NOCREATEDB NOREPLICATION`
          );
        }
        if (rowRes.rows.length > 0) {
          await pool.query(
            `UPDATE radius_db_credentials SET password = $2, username = $3 WHERE id = $1`,
            [role, pw, role]
          );
        } else {
          await pool.query(
            `INSERT INTO radius_db_credentials (id, username, password, "createdAt") VALUES ($1, $2, $3, $4)`,
            [role, role, pw, new Date().toISOString()]
          );
        }
      } catch (err) {
        // Managed Postgres (RDS, Hetzner Cloud, …): the `unm` user usually has no
        // CREATE ROLE privilege. Not fatal — RADIUS then runs with the API's own
        // credentials (renderer fallback). Documented in README.md ("Postgres").
        console.warn(
          `[api] could not create least-privilege Postgres role "${role}" for the ` +
          `RADIUS sidecar (${(err as Error).message}) — RADIUS will use the API's own DB credentials. ` +
          `To restore isolation, create the role manually (see README.md → Postgres).`
        );
      }
    }
    // Idempotent grants on EVERY boot (not just first creation): an upgrade that
    // adds a table the sidecar needs (e.g. radius_user_profiles) must reach roles
    // created by older versions too. GRANT is idempotent — re-running it is a no-op.
    if ((await pool.query(`SELECT 1 FROM pg_roles WHERE rolname = $1`, [role])).rows.length > 0) {
      try {
        // Exactly what rlm_sql (accounting + post-auth logging) +
        // radius-user-profile.sh need — and nothing else. No access to
        // secrets/users/devices/… is possible.
        await pool.query(`GRANT INSERT, UPDATE ON radacct TO ${role}`);
        await pool.query(`GRANT SELECT ON revoked_serials TO ${role}`);
        await pool.query(`GRANT SELECT ON radius_user_profiles TO ${role}`);
        await pool.query(`GRANT USAGE ON SEQUENCE radacct_RadAcctId_seq TO ${role}`);
        // Post-auth logging (unsuccessful-login audit trail): rlm_sql's
        // postauth_query INSERTs one row per completed auth attempt.
        await pool.query(`GRANT INSERT ON radpostauth TO ${role}`);
        await pool.query(`GRANT USAGE ON SEQUENCE radpostauth_id_seq TO ${role}`);
      } catch (err) {
        console.warn(
          `[api] could not refresh grants for Postgres role "${role}" (${(err as Error).message}) — ` +
          `RADIUS may lack access to new tables until an admin re-runs the GRANTs manually.`
        );
      }
    }
  }

  // UNM's internal RADIUS probe client (self-monitoring, see radius_probe_client
  // DDL above). The row is created ONCE with a machine-generated secret and never
  // rotated — it is not user data. The `ip` column records the source address the
  // renderer used at bootstrap; the renderer re-detects its own IP on every
  // render (container IPs can change across recreations) and updates this row,
  // so the rendered clients.conf entry always matches where the probe actually
  // comes from. Best-effort: a failure here only disables self-monitoring — it
  // must never block DB init or RADIUS itself.
  try {
    const [probeRes] = await Promise.all([pool.query(`SELECT 1 FROM radius_probe_client WHERE id = $1`, ['unm'])]);
    if (probeRes.rows.length === 0) {
      const secret = crypto.randomBytes(24).toString('hex');
      // The API's own IP is not knowable from SQL — the renderer fills it in on
      // its first render. A placeholder keeps the NOT NULL constraint happy.
      await pool.query(
        `INSERT INTO radius_probe_client (id, ip, secret, "createdAt") VALUES ($1, $2, $3, $4)`,
        ['unm', '0.0.0.0', secret, new Date().toISOString()]
      );
    }
  } catch (err) {
    console.warn(`[api] could not bootstrap the RADIUS probe client row: ${(err as Error).message}`);
  }

  // Migration for DBs created before the columns were quoted: unquoted DDL
  // folded them to lowercase, which broke drizzle's quoted queries.
  await pool.query(`DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'wifi_client_certs' AND column_name = 'keytype') THEN
      ALTER TABLE wifi_client_certs RENAME COLUMN keytype TO "keyType";
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'wifi_client_certs' AND column_name = 'certpem') THEN
      ALTER TABLE wifi_client_certs RENAME COLUMN certpem TO "certPem";
    END IF;
  END $$`);

  // Execution plans (see workers/planExecutor.ts). Plans persist a plugin's
  // /plan output + its provisioned secrets; steps run in dependency order.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS plans (
      id TEXT PRIMARY KEY,
      "pluginId" TEXT NOT NULL,
      "intentActionId" TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'ready',
      "provisionedSecrets" TEXT NOT NULL DEFAULT '{}',
      error TEXT,
      "createdBy" TEXT NOT NULL,
      "cancelledAt" TEXT,
      "createdAt" TEXT NOT NULL,
      "updatedAt" TEXT NOT NULL,
      "finishedAt" TEXT
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_plans_plugin_created
      ON plans ("pluginId", "createdAt")`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS plan_steps (
      id TEXT PRIMARY KEY,
      "planId" TEXT NOT NULL,
      "stepIndex" INTEGER NOT NULL,
      "deviceId" TEXT NOT NULL,
      "actionId" TEXT NOT NULL,
      input TEXT NOT NULL DEFAULT '{}',
      "dependsOn" TEXT NOT NULL DEFAULT '[]',
      "secretRefs" TEXT NOT NULL DEFAULT '[]',
      "bestEffort" BOOLEAN NOT NULL DEFAULT FALSE,
      status TEXT NOT NULL DEFAULT 'pending',
      result TEXT,
      "startedAt" TEXT,
      "finishedAt" TEXT
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_plan_steps_plan_index
      ON plan_steps ("planId", "stepIndex")`);

  // Traceability: config jobs dispatched as part of a plan step.
  await pool.query(
    `ALTER TABLE config_jobs ADD COLUMN IF NOT EXISTS "planId" TEXT`
  );

  // Device clock table (Time page) — one row per (device, plugin) that can read a
  // wall clock. Populated by the telemetry worker from each poll's `system.deviceTime`
  // metric; only clock-capable plugins ever write here, so "newest row per device"
  // is always valid clock data and never masked by an ICMP/SNMP poll (those emit no
  // such key). Keeps GET /device-time a trivial indexed read instead of scanning the
  // multi-GB telemetry table. See workers/telemetry.ts ingestDeviceTime().
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_times (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      "localIso" TEXT,
      "timezone" TEXT,
      "utcOffsetMinutes" INTEGER,
      "epochMs" BIGINT,
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId")
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_device_times_device ON device_times ("deviceId")`);

  // NTP-served time (Time page) — the instant a device SERVES over its NTP/SNTP
  // service, as reported by the generic-ntp plugin's `system.ntpServed` metric.
  // Kept on the SAME row as the system clock so one read yields both: a box can
  // serve accurate NTP while its own wall clock is off (or vice versa). The
  // columns are NULL for every non-NTP assignment — only ntp-capable plugins
  // ever write them, exactly like the system-clock columns.
  await pool.query(`ALTER TABLE device_times ADD COLUMN IF NOT EXISTS "ntpTimeUtc" TEXT`);
  await pool.query(`ALTER TABLE device_times ADD COLUMN IF NOT EXISTS "ntpEpochMs" BIGINT`);
  await pool.query(`ALTER TABLE device_times ADD COLUMN IF NOT EXISTS "ntpStratum" INTEGER`);
  await pool.query(`ALTER TABLE device_times ADD COLUMN IF NOT EXISTS "ntpReferenceId" TEXT`);

  // Public NTP reference readings (Time page "Time base" card) — one row per
  // configured public server, upserted by the ntpReferences worker.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS ntp_reference_readings (
      "server" TEXT PRIMARY KEY,
      port INTEGER,
      status TEXT NOT NULL DEFAULT 'ok',
      error TEXT NOT NULL DEFAULT '',
      "rttMs" INTEGER,
      "driftMs" BIGINT,
      stratum INTEGER,
      precision INTEGER,
      "rootDelaySeconds" DOUBLE PRECISION,
      "rootDispersionSeconds" DOUBLE PRECISION,
      "referenceId" TEXT NOT NULL DEFAULT '',
      "timeUtc" TEXT NOT NULL DEFAULT '',
      "collectedAt" TEXT NOT NULL
    )`);

  // Normalized inventory tables (Networks + Hosts pages). Populated by the
  // telemetry worker from plugin /monitoring metrics — see workers/telemetry.ts.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS networks (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      ip TEXT NOT NULL DEFAULT '',
      prefix INTEGER,
      version TEXT,
      "vlanId" INTEGER,
      mac TEXT,
      status TEXT,
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name, ip)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_networks_device ON networks ("deviceId")`);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS hosts (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      mac TEXT NOT NULL,
      ip TEXT NOT NULL,
      source TEXT NOT NULL,
      hostname TEXT,
      manufacturer TEXT,
      intf TEXT,
      expiry TEXT,
      "lastSeenAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", mac, ip, source)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_hosts_device ON hosts ("deviceId")`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_hosts_mac ON hosts (mac)`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_hosts_ip ON hosts (ip)`);

  // Documented hosts — USER-MAINTAINED inventory (the "Hosts documentation"
  // page). Permanent records, unlike the live `hosts` table: DNS names +
  // friendly name/description + optional site/layer + per-address MAC/network.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS documented_hosts (
      id TEXT PRIMARY KEY,
      "dnsNames" TEXT NOT NULL DEFAULT '[]',
      "friendlyName" TEXT,
      description TEXT,
      "siteId" TEXT,
      "layerId" TEXT,
      "createdAt" TEXT NOT NULL,
      "updatedAt" TEXT NOT NULL
    )`);
  // isActive was added after the table existed — idempotent upgrade for old DBs.
  // Default TRUE: every pre-existing host counts as active until marked stale.
  await pool.query(`ALTER TABLE documented_hosts ADD COLUMN IF NOT EXISTS "isActive" BOOLEAN NOT NULL DEFAULT TRUE`);
  // Free-form tags (same data basis as devices.tags) — added after the table existed.
  await pool.query(`ALTER TABLE documented_hosts ADD COLUMN IF NOT EXISTS "tags" TEXT NOT NULL DEFAULT '[]'`);
  // Additional known MACs of a host (rotated/randomized client MACs synced from
  // the live inventory by the import wizard) — added after the table existed.
  await pool.query(`ALTER TABLE documented_hosts ADD COLUMN IF NOT EXISTS "macs" TEXT NOT NULL DEFAULT '[]'`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_documented_hosts_site ON documented_hosts ("siteId")`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_documented_hosts_layer ON documented_hosts ("layerId")`);

  // One row per documented IP address of a documented host. `mac` is the
  // DOCUMENTED (expected) MAC — auto-filled from live observations but
  // user-overridable; future change-detection compares against it.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS documented_host_ips (
      id TEXT PRIMARY KEY,
      "hostId" TEXT NOT NULL,
      address TEXT NOT NULL,
      mac TEXT,
      "networkLabel" TEXT,
      "vlanId" INTEGER,
      "createdAt" TEXT NOT NULL,
      UNIQUE ("hostId", address)
    )`);
  // vlanId was added after the table existed — idempotent upgrade for old DBs.
  await pool.query(`ALTER TABLE documented_host_ips ADD COLUMN IF NOT EXISTS "vlanId" INTEGER`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_documented_host_ips_mac ON documented_host_ips (mac)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_documented_host_ips_address ON documented_host_ips (address)`);

  // Documented networks — USER-MAINTAINED network inventory (the "Networks
  // documentation" page). Permanent records, unlike the live `networks` table:
  // name + subnets/VLAN/gateways/DNS servers + optional site/layer. Flat table
  // (JSON arrays) — no child table because there are no per-subnet attributes.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS documented_networks (
      id TEXT PRIMARY KEY,
      "name" TEXT NOT NULL,
      "subnets" TEXT NOT NULL DEFAULT '[]',
      "vlanId" INTEGER,
      "gateways" TEXT NOT NULL DEFAULT '[]',
      "dnsServers" TEXT NOT NULL DEFAULT '[]',
      "ntpServers" TEXT NOT NULL DEFAULT '[]',
      "friendlyName" TEXT,
      description TEXT,
      "siteId" TEXT,
      "layerId" TEXT,
      "tags" TEXT NOT NULL DEFAULT '[]',
      "isActive" BOOLEAN NOT NULL DEFAULT TRUE,
      "createdAt" TEXT NOT NULL,
      "updatedAt" TEXT NOT NULL
    )`);
  // Name uniqueness — the identity key of a documented network. Plain column
  // index so it matches the schema.ts declaration exactly (drizzle-kit push in
  // setup.sh must not plan a drop/recreate diff). Case-INSENSITIVE uniqueness
  // is enforced at the API layer (routes/documentedNetworks.ts compares with
  // toLowerCase() and returns 409) — every write goes through that check.
  await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS uq_documented_networks_name ON documented_networks ("name")`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_documented_networks_site ON documented_networks ("siteId")`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_documented_networks_layer ON documented_networks ("layerId")`);
  // NTP servers added after the initial release — existing databases need the column.
  await pool.query(`ALTER TABLE documented_networks ADD COLUMN IF NOT EXISTS "ntpServers" TEXT NOT NULL DEFAULT '[]'`);

  // Tunnels inventory table (Tunnels page) — same lifecycle as networks/hosts.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS tunnels (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      type TEXT NOT NULL,
      "peerAddress" TEXT NOT NULL DEFAULT '',
      "localAddress" TEXT NOT NULL DEFAULT '',
      subnet TEXT,
      status TEXT NOT NULL DEFAULT 'unknown',
      "uptimeSeconds" DOUBLE PRECISION,
      "lastHandshakeSeconds" DOUBLE PRECISION,
      "interfaceName" TEXT,
      "rxRate" DOUBLE PRECISION,
      "txRate" DOUBLE PRECISION,
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name, type)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_tunnels_device ON tunnels ("deviceId")`);
  // Added after the initial release — existing deployments need the column.
  await pool.query(`ALTER TABLE tunnels ADD COLUMN IF NOT EXISTS "lastHandshakeSeconds" DOUBLE PRECISION`);

  // Routes inventory table (Routes page) — same lifecycle as networks/hosts/tunnels.
  // One row per route entry on one device, protocol-labeled. `protocol` is part of the
  // PK so static and dynamically-learned routes to the SAME destination coexist
  // (e.g. a static default + an OSPF-learned prefix), and delete-on-absent at ingest
  // keys on destination|protocol so one plugin's snapshot never wipes another protocol.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS routes (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      destination TEXT NOT NULL,
      gateway TEXT NOT NULL DEFAULT '',
      protocol TEXT NOT NULL DEFAULT 'static',
      distance DOUBLE PRECISION,
      metric DOUBLE PRECISION,
      mtu INTEGER,
      status TEXT NOT NULL DEFAULT 'unknown',
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", destination, protocol)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_routes_device ON routes ("deviceId")`);

  // DNS entries inventory table (DNS page) — same lifecycle as tunnels/routes.
  // One row per static DNS host entry on one device; `name` is lowercased at
  // ingest so the page groups case-insensitively. PK = deviceId+pluginId+name+ip
  // so a name with several addresses yields multiple rows, and delete-on-absent
  // at ingest keys on name|ip pairs (a plugin's snapshot never wipes another).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_dns_entries (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      ip TEXT NOT NULL,
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name, ip)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_device_dns_entries_device ON device_dns_entries ("deviceId")`);
  // Optional free-text note per entry (e.g. RouterOS /ip/dns/static `comment`).
  // NULL = the vendor has no native field for it. Idempotent — pre-existing rows keep NULL.
  await pool.query(`ALTER TABLE device_dns_entries ADD COLUMN IF NOT EXISTS description TEXT`);
  // Optional domain suffix per entry (OPNsense unbound splits records into bare
  // hostname + domain). NULL = the vendor has no separate field (name is full).
  await pool.query(`ALTER TABLE device_dns_entries ADD COLUMN IF NOT EXISTS "domain" TEXT`);

  // DHCP networks inventory table (DHCP page) — same lifecycle as tunnels/routes/dns.
  // One row per configured DHCP server network/pool range, normalized by the plugin.
  // PK = deviceId+pluginId+name+rangeStart so a scope with several ranges yields rows;
  // delete-on-absent at ingest keys on name|rangeStart pairs (a snapshot never wipes another).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_dhcp_networks (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      iface TEXT,
      "rangeStart" TEXT NOT NULL,
      "rangeEnd" TEXT NOT NULL,
      cidr TEXT,
      "leaseTimeSeconds" INTEGER,
      gateway TEXT,
      "dnsServers" TEXT,
      "refId" TEXT,
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name, "rangeStart")
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_device_dhcp_networks_device ON device_dhcp_networks ("deviceId")`);

  // DHCP reservations inventory table (DHCP page) — same lifecycle as the other tables.
  // One row per static MAC→IP reservation, normalized by the plugin. PK = deviceId+pluginId+mac;
  // delete-on-absent at ingest keys on mac (a snapshot never wipes another).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_dhcp_reservations (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      mac TEXT NOT NULL,
      ip TEXT,
      hostname TEXT,
      iface TEXT,
      "refId" TEXT,
      status TEXT,
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", mac)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_device_dhcp_reservations_device ON device_dhcp_reservations ("deviceId")`);
  // iface was added after the table first shipped in dev — idempotent upgrade for existing DBs.
  await pool.query(`ALTER TABLE device_dhcp_reservations ADD COLUMN IF NOT EXISTS iface TEXT`);

  // Firewall rules inventory table (Firewall page) — same lifecycle as tunnels/routes.
  // One row per firewall rule (filter + NAT kinds) on one device, normalized by the
  // plugin to a unified shape. PK = deviceId+pluginId+ruleType+vendorRuleId so
  // reordering rules (position changes) never churns rows; delete-on-absent at
  // ingest keys on vendorRuleId per ruleType.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS firewall_rules (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      "ruleType" TEXT NOT NULL,
      "vendorRuleId" TEXT NOT NULL,
      position INTEGER NOT NULL DEFAULT 0,
      "ipVersion" TEXT NOT NULL DEFAULT 'v4',
      protocol TEXT NOT NULL DEFAULT '',
      "sourceIp" TEXT NOT NULL DEFAULT '',
      "destIp" TEXT NOT NULL DEFAULT '',
      "sourcePort" TEXT,
      "destPort" TEXT,
      action TEXT NOT NULL DEFAULT 'other',
      enabled BOOLEAN NOT NULL DEFAULT TRUE,
      description TEXT NOT NULL DEFAULT '',
      scope TEXT NOT NULL DEFAULT '',
      packets DOUBLE PRECISION,
      bytes DOUBLE PRECISION,
      states INTEGER,
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", "ruleType", "vendorRuleId")
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_firewall_rules_device ON firewall_rules ("deviceId")`);

  // Services inventory table (Services page) — same lifecycle as tunnels/routes.
  // One row per service on one device, normalized by the plugin to a unified
  // shape. PK = deviceId+pluginId+name+type so a service managed by two
  // frameworks coexists; delete-on-absent at ingest keys on name|type pairs.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_services (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      type TEXT NOT NULL DEFAULT 'unknown',
      status TEXT NOT NULL DEFAULT 'unknown',
      enabled BOOLEAN,
      pid INTEGER,
      description TEXT NOT NULL DEFAULT '',
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name, type)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_device_services_device ON device_services ("deviceId")`);

  // Mail inventory tables (Mail page) — same lifecycle as services. One row per
  // domain / mailbox / alias on one device, normalized by the plugin (mailcow).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS mail_domains (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      domain TEXT NOT NULL,
      active BOOLEAN NOT NULL DEFAULT FALSE,
      description TEXT NOT NULL DEFAULT '',
      "quotaBytes" DOUBLE PRECISION,
      "maxQuotaPerMailboxBytes" DOUBLE PRECISION,
      "defaultQuotaBytes" DOUBLE PRECISION,
      "mailboxCount" INTEGER,
      "aliasCount" INTEGER,
      "backupMx" BOOLEAN NOT NULL DEFAULT FALSE,
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", domain)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_mail_domains_device ON mail_domains ("deviceId")`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS mail_mailboxes (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      username TEXT NOT NULL,
      domain TEXT NOT NULL DEFAULT '',
      "localPart" TEXT NOT NULL DEFAULT '',
      name TEXT NOT NULL DEFAULT '',
      active BOOLEAN NOT NULL DEFAULT FALSE,
      "quotaBytes" DOUBLE PRECISION,
      "quotaUsedBytes" DOUBLE PRECISION,
      "messageCount" INTEGER,
      "forcePwUpdate" BOOLEAN NOT NULL DEFAULT FALSE,
      "forceTfa" BOOLEAN NOT NULL DEFAULT FALSE,
      "sogoAccess" BOOLEAN NOT NULL DEFAULT FALSE,
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", username)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_mail_mailboxes_device ON mail_mailboxes ("deviceId")`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS mail_aliases (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      address TEXT NOT NULL,
      domain TEXT NOT NULL DEFAULT '',
      goto TEXT NOT NULL DEFAULT '',
      active BOOLEAN NOT NULL DEFAULT FALSE,
      "isCatchAll" BOOLEAN NOT NULL DEFAULT FALSE,
      "mailcowId" INTEGER,
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", address)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_mail_aliases_device ON mail_aliases ("deviceId")`);
  // Mailbox-bound alias flags (added after the initial table creation).
  await pool.query(
    `ALTER TABLE mail_aliases ADD COLUMN IF NOT EXISTS "isMailboxBound" BOOLEAN NOT NULL DEFAULT FALSE`
  );
  await pool.query(
    `ALTER TABLE mail_aliases ADD COLUMN IF NOT EXISTS "senderAllowed" BOOLEAN NOT NULL DEFAULT TRUE`
  );

  // Certificates inventory table (Certificates page) — same lifecycle as tunnels/routes.
  // One row per certificate endpoint on one device: the management HTTPS cert and/or
  // the SSH host key. PK = deviceId+pluginId+name so re-probes upsert in place; a
  // present-but-empty `certificates` array at ingest wipes this device's rows (a
  // plugin that stops reporting certs must not leave stale ones behind).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS certificates (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      type TEXT NOT NULL DEFAULT 'https',
      host TEXT NOT NULL DEFAULT '',
      port INTEGER,
      fingerprint TEXT,
      "trustedFingerprint" TEXT,
      "commonName" TEXT NOT NULL DEFAULT '',
      subject TEXT NOT NULL DEFAULT '',
      issuer TEXT NOT NULL DEFAULT '',
      "selfSigned" BOOLEAN NOT NULL DEFAULT FALSE,
      "notBefore" TEXT NOT NULL DEFAULT '',
      "notAfter" TEXT NOT NULL DEFAULT '',
      "keyAlgorithm" TEXT NOT NULL DEFAULT '',
      "keySizeBits" INTEGER,
      "curveName" TEXT,
      "signatureAlgorithm" TEXT NOT NULL DEFAULT '',
      "sanNames" TEXT NOT NULL DEFAULT '[]',
      "serialNumber" TEXT NOT NULL DEFAULT '',
      valid BOOLEAN,
      "invalidReason" TEXT,
      "daysToExpiry" INTEGER,
      "chainDaysToExpiry" INTEGER,
      chain TEXT NOT NULL DEFAULT '[]',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_certificates_device ON certificates ("deviceId")`);

  // Trusted-fingerprint column for certificate pinning (added after the initial
  // certificates table shipped to existing deployments).
  await pool.query(`ALTER TABLE certificates ADD COLUMN IF NOT EXISTS "trustedFingerprint" TEXT`);

  // Certificate HISTORY (append-only) — one row per DISTINCT fingerprint ever
  // observed on an endpoint. The telemetry worker inserts when a key changes or
  // first appears; re-observing the same key only refreshes lastSeenAt. Lets the
  // Certificates page show "which key was used when" and audit re-keying events.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS certificate_history (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      type TEXT NOT NULL DEFAULT 'https',
      fingerprint TEXT NOT NULL,
      "commonName" TEXT NOT NULL DEFAULT '',
      subject TEXT NOT NULL DEFAULT '',
      issuer TEXT NOT NULL DEFAULT '',
      "selfSigned" BOOLEAN NOT NULL DEFAULT FALSE,
      "notBefore" TEXT NOT NULL DEFAULT '',
      "notAfter" TEXT NOT NULL DEFAULT '',
      "keyAlgorithm" TEXT NOT NULL DEFAULT '',
      "keySizeBits" INTEGER,
      "curveName" TEXT,
      "signatureAlgorithm" TEXT NOT NULL DEFAULT '',
      "firstSeenAt" TEXT NOT NULL,
      "lastSeenAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name, fingerprint)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_certificate_history_device ON certificate_history ("deviceId")`);

  // Added after the initial release — existing deployments need the columns.
  await pool.query(`ALTER TABLE firewall_rules ADD COLUMN IF NOT EXISTS "ipVersion" TEXT NOT NULL DEFAULT 'v4'`);
  await pool.query(`ALTER TABLE firewall_rules ADD COLUMN IF NOT EXISTS packets DOUBLE PRECISION`);
  await pool.query(`ALTER TABLE firewall_rules ADD COLUMN IF NOT EXISTS bytes DOUBLE PRECISION`);
  await pool.query(`ALTER TABLE firewall_rules ADD COLUMN IF NOT EXISTS states INTEGER`);

  // WiFi inventory tables (WiFi page) — same lifecycle as networks/hosts/tunnels.
  // One row per SSID×band as reported by a plugin's `wifiNetworks` metric.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS wifi_ssids (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      band TEXT NOT NULL DEFAULT '',
      channel INTEGER,
      bssid TEXT,
      encryption TEXT,
      "vlanId" INTEGER,
      ifc TEXT,
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name, band)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_wifi_ssids_device ON wifi_ssids ("deviceId")`);

  // One row per channel with an airtime-utilization sample (`wifiAirtime`).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS wifi_channels (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      channel INTEGER NOT NULL,
      "utilizationPct" DOUBLE PRECISION,
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", channel)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_wifi_channels_device ON wifi_channels ("deviceId")`);

  // One row per radio (`wifiRadios`) — noise floor + bandwidth for the
  // spectrum view.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS wifi_radios (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      ifc TEXT NOT NULL DEFAULT '',
      band TEXT NOT NULL DEFAULT '',
      channel INTEGER,
      "bandwidthMhz" INTEGER,
      "noiseFloorDbm" DOUBLE PRECISION,
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", ifc)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_wifi_radios_device ON wifi_radios ("deviceId")`);

  // One row per neighbor network (`wifiNeighbors`) — scanner-style list.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS wifi_neighbors (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      bssid TEXT NOT NULL,
      ssid TEXT,
      band TEXT NOT NULL DEFAULT '',
      channel INTEGER,
      "signalDbm" DOUBLE PRECISION,
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", bssid)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_wifi_neighbors_device ON wifi_neighbors ("deviceId")`);

  // One row per associated WLAN client (`wlanClients`) — powers the per-SSID
  // connected-client counts on the WiFi page.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS wifi_clients (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      mac TEXT NOT NULL,
      ssid TEXT,
      ip TEXT,
      hostname TEXT,
      intf TEXT,
      "signalDbm" DOUBLE PRECISION,
      "txRateMbps" DOUBLE PRECISION,
      "rxRateMbps" DOUBLE PRECISION,
      "vlanId" INTEGER,
      "lastSeenAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", mac)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_wifi_clients_device ON wifi_clients ("deviceId")`);

  // Port inventory table (per-device Config page + future cross-device views).
  // One row per port/interface as reported by a plugin's `ports` metric — same
  // upsert-per-poll + delete-on-absent lifecycle as tunnels/routes.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_ports (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'unknown',
      speed TEXT,
      duplex TEXT,
      "vlanId" INTEGER,
      poe TEXT,
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_device_ports_device ON device_ports ("deviceId")`);

  // Storage inventory tables (Storage page) — same lifecycle as tunnels/routes:
  // one row per filesystem/pool/dataset and per physical disk, upserted per
  // poll from the plugin's `filesystems` / `disks` metrics.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS storage_filesystems (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      type TEXT NOT NULL DEFAULT 'other',
      mountpoint TEXT,
      "sizeBytes" DOUBLE PRECISION,
      "usedBytes" DOUBLE PRECISION,
      "freeBytes" DOUBLE PRECISION,
      status TEXT NOT NULL DEFAULT 'unknown',
      parent TEXT,
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_storage_filesystems_device ON storage_filesystems ("deviceId")`);

  // Plugin-specific details for filesystem rows (ZFS dataset props, ...) —
  // added after the initial release; existing tables get it via ALTER.
  await pool.query(`ALTER TABLE storage_filesystems ADD COLUMN IF NOT EXISTS extra TEXT NOT NULL DEFAULT '{}'`);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS storage_disks (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      model TEXT,
      serial TEXT,
      "capacityBytes" DOUBLE PRECISION,
      "rotationRate" TEXT NOT NULL DEFAULT 'unknown',
      health TEXT NOT NULL DEFAULT 'unknown',
      "poolName" TEXT,
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_storage_disks_device ON storage_disks ("deviceId")`);

  // Plugin-specific details for disk rows — added after the initial release.
  await pool.query(`ALTER TABLE storage_disks ADD COLUMN IF NOT EXISTS extra TEXT NOT NULL DEFAULT '{}'`);

  // Shares inventory table (Shares page) — one row per file-share export
  // (SMB/CIFS, NFS, iSCSI, NVMe-oF), upserted per poll from the plugin's `shares`
  // metric. Same lifecycle as storage_filesystems (upsert + delete-on-absent +
  // 24h sweep). `type` is part of the PK so two protocols sharing a name coexist.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS shares (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      type TEXT NOT NULL DEFAULT 'other',
      path TEXT,
      status TEXT NOT NULL DEFAULT 'unknown',
      "sessionCount" INTEGER,
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name, type)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_shares_device ON shares ("deviceId")`);

  // Share-session table (Shares page bottom panel) — one row per ACTIVE CIFS/SMB
  // or NFS client session. LIVE state: replaced wholesale per device+plugin each
  // poll (delete-all-then-insert), not upserted. No PK — a single share can have
  // many concurrent sessions, and the same client may hold several.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS share_sessions (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      type TEXT NOT NULL DEFAULT 'smb',
      "shareName" TEXT NOT NULL,
      "clientAddress" TEXT NOT NULL DEFAULT '',
      "user" TEXT,
      "uptimeSeconds" DOUBLE PRECISION,
      "collectedAt" TEXT NOT NULL
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_share_sessions_device ON share_sessions ("deviceId")`);

  // Containers inventory table (Containers page) — one row per App/container
  // workload, upserted per poll from the plugin's `containers` metric. Same
  // lifecycle as storage_filesystems (upsert + delete-on-absent + 24h sweep).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS containers (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      state TEXT NOT NULL DEFAULT 'UNKNOWN',
      image TEXT,
      version TEXT,
      "upgradeAvailable" BOOLEAN,
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_containers_device ON containers ("deviceId")`);

  // UNM-observed start of the current RUNNING period — added after the initial
  // release (the TrueNAS API exposes no container start-time; see schema.ts).
  await pool.query(`ALTER TABLE containers ADD COLUMN IF NOT EXISTS "startedAt" TEXT`);

  // Docker images inventory table (Containers page → collapsible images panel) —
  // one row per image, upserted per poll from the plugin's `images` metric.
  // Same lifecycle as containers (upsert + delete-on-absent + 24h sweep).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS docker_images (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      "sizeBytes" DOUBLE PRECISION,
      "createdAt" TEXT,
      "updateAvailable" BOOLEAN,
      "dangling" BOOLEAN NOT NULL DEFAULT FALSE,
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_docker_images_device ON docker_images ("deviceId")`);

  // VMs inventory table (VMs page) — one row per virtual machine, upserted per
  // poll from the plugin's `vms` metric. Same lifecycle as containers
  // (upsert + delete-on-absent + 24h sweep). TrueNAS SCALE VMs today; any
  // plugin may emit the generic key (e.g. a future Proxmox plugin).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS vms (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      state TEXT NOT NULL DEFAULT 'UNKNOWN',
      vcpus INTEGER,
      "memoryMiB" DOUBLE PRECISION,
      "archType" TEXT,
      "startedAt" TEXT,
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", name)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_vms_device ON vms ("deviceId")`);

  // GPUs inventory table (DeviceDetail GPU cards) — one row per card, upserted
  // per poll from the plugin's `gpus` metric. Same lifecycle as containers/vms
  // (upsert + delete-on-absent + 24h sweep). PK includes the PCI slot so a
  // multi-GPU host keeps one row per card; live counters (util/temp/power/
  // clocks) are refreshed in place on every inventory poll.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS gpus (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      name TEXT NOT NULL,
      vendor TEXT NOT NULL DEFAULT 'UNKNOWN',
      slot TEXT NOT NULL,
      driver TEXT,
      "driverVersion" TEXT,
      "vramBytes" DOUBLE PRECISION,
      "utilPercent" INTEGER,
      "memUtilPercent" INTEGER,
      "tempCelsius" INTEGER,
      "powerWatts" DOUBLE PRECISION,
      "coreClockMhz" INTEGER,
      "maxCoreClockMhz" INTEGER,
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", slot)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_gpus_device ON gpus ("deviceId")`);

  // Device updates inventory table (Updates page) — one row per available update,
  // upserted per poll from the plugin's `updates` metric (capability 'updates').
  // Same lifecycle as containers (upsert + delete-on-absent + 24h sweep). Only
  // rows with available=true are persisted; see schema.deviceUpdates.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_updates (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'firmware',
      name TEXT NOT NULL,
      "currentVersion" TEXT,
      "latestVersion" TEXT,
      "rebootRequired" BOOLEAN,
      "sizeBytes" DOUBLE PRECISION,
      "applyActionId" TEXT,
      "applyInput" TEXT NOT NULL DEFAULT '{}',
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", kind, name)
    )`);
  // Branch column added after the table's initial release — idempotent ALTER
  // so existing deployments pick it up without a migration.
  await pool.query(`ALTER TABLE device_updates ADD COLUMN IF NOT EXISTS "branch" TEXT`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_device_updates_device ON device_updates ("deviceId")`);

  // Device security-check findings (Security page) — one row per ACTIONABLE finding,
  // upserted per inventory poll from the plugin's `securityChecks` metric
  // (capability 'securityChecks'). Same lifecycle as device_updates; only rows with
  // status warning/critical persist ('ok' is dropped at ingest). See schema.deviceSecurityChecks.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_security_checks (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'other',
      name TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'warning',
      detail TEXT,
      count INTEGER,
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", kind, name)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_device_security_checks_device ON device_security_checks ("deviceId")`);

  // Installed-package inventory / BOM (CVE tracking) — one row per package,
  // upserted per poll from the plugin's `installedPackages` metric. Same
  // lifecycle as containers (upsert + delete-on-absent + 24h sweep). See
  // schema.devicePackages.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_packages (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      component TEXT NOT NULL DEFAULT 'host',
      "componentName" TEXT NOT NULL DEFAULT '',
      name TEXT NOT NULL,
      version TEXT,
      ecosystem TEXT NOT NULL DEFAULT 'unknown',
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", component, "componentName", name)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_device_packages_device ON device_packages ("deviceId")`);
  // BOM generalization migration (existing DBs): additive schema sync adds the
  // two columns but can NEVER alter a constraint, so widen the PK here —
  // idempotent (no-op when component is already part of it). Existing rows all
  // carry ('host','') by default → no duplicate conflict under the wider key.
  await pool.query(`ALTER TABLE device_packages ADD COLUMN IF NOT EXISTS component TEXT NOT NULL DEFAULT 'host'`);
  await pool.query(`ALTER TABLE device_packages ADD COLUMN IF NOT EXISTS "componentName" TEXT NOT NULL DEFAULT ''`);
  await pool.query(`
    DO $$ BEGIN
      IF EXISTS (
        SELECT 1 FROM pg_constraint c
        WHERE c.conname = 'device_packages_pkey' AND c.contype = 'p'
          AND NOT EXISTS (
            SELECT 1 FROM pg_index i
            JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
            WHERE i.indexrelid = c.conindid AND a.attname = 'component'
          )
      ) THEN
        ALTER TABLE device_packages DROP CONSTRAINT device_packages_pkey;
        ALTER TABLE device_packages ADD PRIMARY KEY ("deviceId", "pluginId", component, "componentName", name);
      END IF;
    END $$`);

  // CVE advisory knowledge base (Security page) — one row per (ecosystem,
  // package, advisory). Worker-managed only: fetched from an OSINT provider and
  // pruned for packages no longer in the fleet. NOT swept (global knowledge,
  // not per-device inventory). See schema.cveAdvisories.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS cve_advisories (
      ecosystem TEXT NOT NULL,
      "packageName" TEXT NOT NULL,
      id TEXT NOT NULL,
      "severityScore" DOUBLE PRECISION,
      "severityRank" TEXT NOT NULL DEFAULT 'unknown',
      "affectedRanges" JSONB NOT NULL DEFAULT '[]'::jsonb,
      summary TEXT,
      url TEXT,
      "publishedAt" TEXT,
      provider TEXT NOT NULL DEFAULT 'osv',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY (ecosystem, "packageName", id)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_cve_advisories_pkg ON cve_advisories (ecosystem, "packageName")`);

  // Per-component CVE matches (Security page) — the join of device_packages
  // with cve_advisories, recomputed wholesale by the CVE worker each cycle.
  // Swept like other inventory so offline devices drop out of the views. See
  // schema.deviceCves.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_cves (
      "deviceId" TEXT NOT NULL,
      "pluginId" TEXT NOT NULL,
      component TEXT NOT NULL DEFAULT 'host',
      "componentName" TEXT NOT NULL DEFAULT '',
      ecosystem TEXT NOT NULL,
      "packageName" TEXT NOT NULL,
      "cveId" TEXT NOT NULL,
      "installedVersion" TEXT,
      "severityScore" DOUBLE PRECISION,
      "severityRank" TEXT NOT NULL DEFAULT 'unknown',
      summary TEXT,
      url TEXT,
      extra TEXT NOT NULL DEFAULT '{}',
      "collectedAt" TEXT NOT NULL,
      PRIMARY KEY ("deviceId", "pluginId", component, "componentName", ecosystem, "packageName", "cveId")
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_device_cves_device ON device_cves ("deviceId")`);
  // BOM generalization migration — same pattern as device_packages above.
  await pool.query(`ALTER TABLE device_cves ADD COLUMN IF NOT EXISTS component TEXT NOT NULL DEFAULT 'host'`);
  await pool.query(`ALTER TABLE device_cves ADD COLUMN IF NOT EXISTS "componentName" TEXT NOT NULL DEFAULT ''`);
  await pool.query(`
    DO $$ BEGIN
      IF EXISTS (
        SELECT 1 FROM pg_constraint c
        WHERE c.conname = 'device_cves_pkey' AND c.contype = 'p'
          AND NOT EXISTS (
            SELECT 1 FROM pg_index i
            JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
            WHERE i.indexrelid = c.conindid AND a.attname = 'component'
          )
      ) THEN
        ALTER TABLE device_cves DROP CONSTRAINT device_cves_pkey;
        ALTER TABLE device_cves ADD PRIMARY KEY ("deviceId", "pluginId", component, "componentName", ecosystem, "packageName", "cveId");
      END IF;
    END $$`);

  // Generic per-plugin persistent state (see schema.pluginState). Plugins store
  // opaque JSON blobs here across polls/restarts via the internal /plugin/state/*
  // routes — e.g. file-integrity baselines keyed by host+path. The API never
  // interprets `value`; it is owned entirely by the plugin.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS plugin_state (
      "pluginId" TEXT NOT NULL,
      "deviceId" TEXT,
      namespace TEXT NOT NULL,
      key TEXT NOT NULL,
      value TEXT NOT NULL DEFAULT '{}',
      "updatedAt" TEXT NOT NULL,
      PRIMARY KEY ("pluginId", namespace, key)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_plugin_state_device ON plugin_state ("deviceId")`);

  // Plugin log entries (see schema.pluginLogs). Pushed by plugins in batches
  // via POST /plugin/logs; swept by the retention worker after LOG_RETENTION_DAYS.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS plugin_logs (
      id TEXT PRIMARY KEY,
      "pluginId" TEXT NOT NULL,
      "deviceId" TEXT,
      level TEXT NOT NULL DEFAULT 'info',
      message TEXT NOT NULL,
      context TEXT,
      "emittedAt" TEXT NOT NULL
    )`);
  // Repair for pre-rename DBs: the column was `timestamp` — rename it so
  // Drizzle's quoted identifier matches. No-op once fixed (or on fresh installs).
  await pool.query(`
    DO $$ BEGIN
      IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'plugin_logs' AND column_name = 'timestamp')
         AND NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'plugin_logs' AND column_name = 'emittedAt') THEN
        ALTER TABLE plugin_logs RENAME COLUMN timestamp TO "emittedAt";
      END IF;
    END $$`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_plugin_logs_device_emitted_at
      ON plugin_logs ("deviceId", "emittedAt")`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_plugin_logs_plugin_emitted_at
      ON plugin_logs ("pluginId", "emittedAt")`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_plugin_logs_emitted_at
      ON plugin_logs ("emittedAt")`);
  // Cleanup for pre-rename DBs: when the column was still named `timestamp`,
  // bootstrap created idx_plugin_logs_{device,plugin,_}timestamp. RENAME COLUMN
  // kept those indexes alive — silently re-pointed at "emittedAt" — so existing
  // databases carry three EXACT duplicates of the indexes above (≈43 MB wasted
  // on a small install + double write amplification on every log insert).
  // Fresh installs never had them; DROP IF EXISTS is a no-op there.
  await pool.query(`
    DO $$ BEGIN
      DROP INDEX IF EXISTS idx_plugin_logs_device_timestamp;
      DROP INDEX IF EXISTS idx_plugin_logs_plugin_timestamp;
      DROP INDEX IF EXISTS idx_plugin_logs_timestamp;
    END $$`);
  // Trigram GIN index so the Logs page's ILIKE '%term%' search can use an
  // index instead of a sequential scan once the retention window holds
  // millions of rows (btree cannot serve leading-wildcard LIKE). pg_trgm ships
  // with stock Postgres images. Write cost per insert is modest and bounded by
  // retention, which caps table size.
  await pool.query(`CREATE EXTENSION IF NOT EXISTS pg_trgm`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_plugin_logs_message_trgm
      ON plugin_logs USING gin (message gin_trgm_ops)`);

  // Firewall event-log rows (Firewall Events page) — append-only log pushed by
  // plugins via POST /plugin/firewall-events. Dedupe key = vendorEventId
  // (the appliance's per-row __digest__); swept after firewallEventRetentionDays.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS firewall_events (
      id TEXT PRIMARY KEY,
      "pluginId" TEXT NOT NULL,
      "deviceId" TEXT NOT NULL,
      ts TEXT NOT NULL,
      "tsMs" BIGINT,
      action TEXT NOT NULL DEFAULT 'unknown',
      reason TEXT,
      "interfaceName" TEXT NOT NULL DEFAULT '',
      "srcIp" TEXT NOT NULL DEFAULT '',
      "dstIp" TEXT NOT NULL DEFAULT '',
      proto TEXT,
      "srcPort" INTEGER,
      "dstPort" INTEGER,
      "ruleId" TEXT,
      "ruleName" TEXT,
      "vendorEventId" TEXT NOT NULL
    )`);
  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_firewall_events_vendor
      ON firewall_events ("deviceId", "pluginId", "vendorEventId")`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_firewall_events_device_ts_ms
      ON firewall_events ("deviceId", "tsMs")`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_firewall_events_ts_ms
      ON firewall_events ("tsMs")`);

  // Live session rows replicated from every firewall-capable device (replace-
  // on-push per device — see POST /plugin/firewall-sessions). Bounded by the
  // plugins' replication caps, so no retention sweep is needed.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS firewall_sessions (
      id TEXT PRIMARY KEY,
      "pluginId" TEXT NOT NULL,
      "deviceId" TEXT NOT NULL,
      "collectedAtMs" BIGINT NOT NULL,
      "srcIp" TEXT NOT NULL DEFAULT '',
      "dstIp" TEXT NOT NULL DEFAULT '',
      "srcPort" INTEGER,
      "dstPort" INTEGER,
      proto TEXT,
      state TEXT NOT NULL DEFAULT '',
      "timeoutSec" INTEGER,
      iface TEXT,
      queue TEXT
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_firewall_sessions_device_collected_at
      ON firewall_sessions ("deviceId", "collectedAtMs")`);

  // Security events — syslog lines ingested by the syslog-collector plugin
  // (UDP/TCP 514, RFC5424 + BSD) via POST /plugin/security-events. Append-only
  // log: `level` is the syslog severity normalized to UNM levels so the
  // automation log trigger's level filter works uniformly across all three
  // sources; `severity`/`facility` keep the raw RFC5424 names for display.
  // deviceId is resolved at ingest from an in-memory index (deviceIndex.ts):
  // per-row/top-level deviceId, then the packet sender address (registered
  // device primary/secondary IPs, then discovered hosts), then hostname —
  // NULL when unresolvable. `senderIp` stores the packet's network origin.
  // Dedupe key = vendorEventId (plugin-computed stable hash of host+ts+message),
  // so a re-sent batch after a lost ack is harmless. Swept after
  // securityEventRetentionDays (workers/securityEventRetention.ts).
  //
  // security_events became RANGE("tsMs")-partitioned by UTC day (2026-12):
  // retention DROPs whole expired days instead of batched DELETEs churning a
  // 68 GB heap (the 2026-12 pool-starvation incident). An existing plain
  // table is renamed aside — data preserved for inspection/rollback — and the
  // partitioned parent below is created empty and fills from the next ingest.
  // Best-effort: a failed rename (e.g. an unexpected lock) leaves the plain
  // table in place; the batched-delete retention still works on it.
  try {
    const kindRes = await pool.query(
      `SELECT c.relkind FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = 'public' AND c.relname = 'security_events'`
    );
    if (kindRes.rows.length > 0 && kindRes.rows[0].relkind === 'r') {
      await pool.query(`ALTER TABLE security_events RENAME TO security_events_pre_partition`);
      // eslint-disable-next-line no-console
      console.log(
        '[db] security_events converted to a partitioned table — previous data kept in ' +
          'security_events_pre_partition (inspect, then DROP TABLE when satisfied)'
      );
    }
  } catch (err) {
    // eslint-disable-next-line no-console
    console.warn('[db] security_events partition conversion skipped:', (err as Error).message);
  }
  await pool.query(`
    CREATE TABLE IF NOT EXISTS security_events (
      id TEXT PRIMARY KEY,
      "pluginId" TEXT NOT NULL,
      "deviceId" TEXT,
      "tsMs" BIGINT NOT NULL,
      level TEXT NOT NULL DEFAULT 'info',
      severity TEXT,
      facility TEXT,
      hostname TEXT,
      appname TEXT,
      "senderIp" TEXT,
      "srcIp" TEXT,
      "dstIp" TEXT,
      message TEXT NOT NULL,
      "vendorEventId" TEXT NOT NULL
    )
    PARTITION BY RANGE ("tsMs")`);
  // Defensive migration for existing installs (pre-senderIp schema).
  await pool.query(`ALTER TABLE security_events ADD COLUMN IF NOT EXISTS "senderIp" TEXT`);
  // Unique indexes on a partitioned table must include the partition key.
  // Dedupe semantics are preserved: vendorEventId is a plugin-computed stable
  // hash of host+ts+message, so a re-sent batch carries the same tsMs (still
  // deduped) and a different ts hashes to a different vendorEventId anyway.
  // DROP-then-CREATE (instead of bare IF NOT EXISTS) also replaces an older
  // 2-column version of the index that survives on unconverted installs —
  // the ingest conflict target now includes tsMs.
  await pool.query(`DROP INDEX IF EXISTS uq_security_events_vendor`);
  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_security_events_vendor
      ON security_events ("pluginId", "vendorEventId", "tsMs")`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_device_ts_ms
      ON security_events ("deviceId", "tsMs")`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_ts_ms
      ON security_events ("tsMs")`);
  // Same trigram treatment as plugin_logs.message — device log lines are the
  // bulk of search volume on the unified Logs page.
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_message_trgm
      ON security_events USING gin (message gin_trgm_ops)`);
  // The unified Logs page also ILIKEs these six columns (btree cannot serve a
  // leading-wildcard LIKE). Values are short (hostnames, IPs, app names), so the
  // per-insert GIN cost stays low; retention caps table size.
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_hostname_trgm
      ON security_events USING gin (hostname gin_trgm_ops)`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_appname_trgm
      ON security_events USING gin (appname gin_trgm_ops)`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_facility_trgm
      ON security_events USING gin (facility gin_trgm_ops)`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_src_ip_trgm
      ON security_events USING gin ("srcIp" gin_trgm_ops)`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_dst_ip_trgm
      ON security_events USING gin ("dstIp" gin_trgm_ops)`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_sender_ip_trgm
      ON security_events USING gin ("senderIp" gin_trgm_ops)`);
  // DEFAULT partition + the first daily partitions, created at boot so ingest
  // never hits a routing gap. The DEFAULT partition is the safety net for
  // device clock skew: syslog timestamps come from DEVICE clocks, so rows
  // outside every daily range (skewed-old, skewed-future) must still be
  // accepted — without it one bad row would fail the whole batched INSERT
  // (poison batch → 500 → collector retry loop). The retention sweep extends
  // the covered window hourly and drops expired days; the DEFAULT partition
  // itself is kept (out-of-window stragglers are swept by the batched delete).
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS security_events_default PARTITION OF security_events DEFAULT`);
    for (let d = 0; d <= 2; d++) {
      await pool.query(dailyPartitionDDL('security_events', utcDayStartMs(Date.now() + d * DAY_MS)));
    }
  } catch (err) {
    // Best-effort at boot — the hourly sweep retries maintenance.
    // eslint-disable-next-line no-console
    console.warn('[db] security_events initial partition ensure failed (sweep will retry):', (err as Error).message);
  }

  // Per-host firewall state-table snapshots (Hosts/Networks "States" columns) —
  // append-only, pushed by plugins via POST /plugin/host-states. One row per
  // (device, host IP) per walk; churn deltas are NULL without a baseline.
  // Swept after hostStateRetentionDays (see workers/hostStateRetention.ts).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS host_states (
      id TEXT PRIMARY KEY,
      "pluginId" TEXT NOT NULL,
      "deviceId" TEXT NOT NULL,
      "hostIp" TEXT NOT NULL,
      "walkedAtMs" BIGINT NOT NULL,
      "openStates" INTEGER NOT NULL DEFAULT 0,
      "createdSinceLastWalk" INTEGER,
      "destroyedSinceLastWalk" INTEGER
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_host_states_device_ip_walked_at
      ON host_states ("deviceId", "hostIp", "walkedAtMs")`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_host_states_walked_at
      ON host_states ("walkedAtMs")`);

  // Self-metrics samples of the plugin processes themselves (see schema.pluginMetrics).
  // Polled by workers/pluginMetrics.ts from each plugin's GET /metrics endpoint.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS plugin_metrics (
      id TEXT PRIMARY KEY,
      "pluginId" TEXT NOT NULL,
      "uptimeSeconds" INTEGER,
      "heapUsedBytes" BIGINT,
      "heapTotalBytes" BIGINT,
      "rssBytes" BIGINT,
      "cpuPercent" DOUBLE PRECISION,
      "eventLoopLagMs" DOUBLE PRECISION,
      "inFlight" INTEGER,
      "lastPollMs" DOUBLE PRECISION,
      "errorRatePercent" DOUBLE PRECISION,
      "emittedMetricsCount" INTEGER,
      "logQueueDepth" INTEGER,
      "sampledAt" TEXT NOT NULL
    )`);
  // Repair for pre-rename DBs: the column was `timestamp` — rename it so
  // Drizzle's quoted identifier matches. No-op once fixed (or on fresh installs).
  await pool.query(`
    DO $$ BEGIN
      IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'plugin_metrics' AND column_name = 'timestamp')
         AND NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'plugin_metrics' AND column_name = 'sampledAt') THEN
        ALTER TABLE plugin_metrics RENAME COLUMN timestamp TO "sampledAt";
      END IF;
    END $$`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_plugin_metrics_plugin_sampled_at
      ON plugin_metrics ("pluginId", "sampledAt")`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_plugin_metrics_sampled_at
      ON plugin_metrics ("sampledAt")`);

  // ── Flow data (sFlow/NetFlow collector feature) ────────────────────────────
  // Deliberate exception to the repo's TEXT-timestamp convention: this is true
  // high-volume time-series data, so it uses real timestamptz columns, weekly
  // RANGE partitions and BRIN indexes. Retention = instant DROP PARTITION
  // (no multi-GB cutoff DELETE / VACUUM pressure). Managed entirely by raw DDL
  // here — NOT in db/schema.ts — because drizzle-kit push cannot express
  // partitioning and would otherwise create plain tables on fresh setups.
  // workers/flows.ts owns partition creation/dropping (ensureFlowPartitions).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS flow_micro (
      ts TIMESTAMPTZ NOT NULL,
      "collectorId" TEXT NOT NULL,
      "srcIp" INET NOT NULL,
      "dstIp" INET NOT NULL,
      proto SMALLINT NOT NULL DEFAULT 0,
      bytes BIGINT NOT NULL DEFAULT 0,
      packets BIGINT NOT NULL DEFAULT 0,
      "sampleCount" INTEGER NOT NULL DEFAULT 1,
      "sampleRate" INTEGER NOT NULL DEFAULT 1,
      PRIMARY KEY (ts, "srcIp", "dstIp", proto, "collectorId")
    ) PARTITION BY RANGE (ts)`);
  // L4 ports — added after the table went live. Deliberately NOT part of the
  // PK: changing a partitioned table's PK would require recreating every
  // existing partition (data loss). Consequence: two tuples with the same
  // window/collector/IP-pair/proto but DIFFERENT ports merge into one row and
  // keep the first-seen ports — port statistics are therefore approximate for
  // co-occurring ports on the same IP pair within a 5 s collector window.
  // Ports are INTEGER, not SMALLINT — L4 ports go up to 65535 (smallint max is 32767).
  await pool.query(`ALTER TABLE flow_micro ADD COLUMN IF NOT EXISTS "srcPort" INTEGER NOT NULL DEFAULT 0`);
  await pool.query(`ALTER TABLE flow_micro ADD COLUMN IF NOT EXISTS "dstPort" INTEGER NOT NULL DEFAULT 0`);
  await pool.query(`ALTER TABLE flow_micro ALTER COLUMN "srcPort" TYPE INTEGER`);
  await pool.query(`ALTER TABLE flow_micro ALTER COLUMN "dstPort" TYPE INTEGER`);
// Exporter identity (multi-exporter dedup, added after the table went live):
// agentIp = the exporter whose counters were kept for this tuple — when several
// devices on the path export the SAME flow, every one sees ~100% of its packets,
// so summing all exporters would overcount ×N. The collector plugin dedups per
// window (best observation = highest estimated bytes) and reports agentCount =
// how many distinct exporters saw the tuple (>1 = deduped). NULL/0 on rows from
// older collector versions that predate exporter tracking.
await pool.query(`ALTER TABLE flow_micro ADD COLUMN IF NOT EXISTS "agentIp" TEXT`);
await pool.query(`ALTER TABLE flow_micro ADD COLUMN IF NOT EXISTS "agentCount" INTEGER NOT NULL DEFAULT 0`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS flow_agg_5m (
      bucket TIMESTAMPTZ NOT NULL,
      "srcIp" INET NOT NULL,
      "dstIp" INET NOT NULL,
      proto SMALLINT NOT NULL DEFAULT 0,
      bytes BIGINT NOT NULL DEFAULT 0,
      packets BIGINT NOT NULL DEFAULT 0,
      "estBytes" BIGINT NOT NULL DEFAULT 0,
      "srcDeviceId" TEXT,
      "dstDeviceId" TEXT,
      "srcClass" TEXT NOT NULL DEFAULT 'unknown',
      "dstClass" TEXT NOT NULL DEFAULT 'unknown',
      PRIMARY KEY (bucket, "srcIp", "dstIp", proto)
    ) PARTITION BY RANGE (bucket)`);
  // Network context + representative L4 ports — added after the table went
  // live (ADD COLUMN only; PKs of partitioned tables cannot change without
  // recreating partitions). Ports are ATTRIBUTES, not key columns: they do
  // not multiply tuple cardinality. "Representative" = MAX() over the window
  // (see workers/flows.ts) — accurate for destination ports in the common
  // case; source ports of long-lived pairs with many ephemeral connections
  // collapse to one value per tuple.
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "srcPort" INTEGER NOT NULL DEFAULT 0`);
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "dstPort" INTEGER NOT NULL DEFAULT 0`);
  await pool.query(`ALTER TABLE flow_agg_5m ALTER COLUMN "srcPort" TYPE INTEGER`);
  await pool.query(`ALTER TABLE flow_agg_5m ALTER COLUMN "dstPort" TYPE INTEGER`);
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "srcNetworkName" TEXT`);
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "dstNetworkName" TEXT`);
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "srcVlanId" INTEGER`);
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "dstVlanId" INTEGER`);
  // Per-endpoint hostnames from the live hosts inventory — identifies WHICH
  // host on a device an IP belongs to (container/VM name, DHCP lease), not
  // just which device. Filled at rollup time + backfilled for history.
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "srcHostname" TEXT`);
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "dstHostname" TEXT`);
  // Where a stored hostname came from: 'inventory' (hosts table — authoritative,
  // local) or 'reverse-dns' (PTR lookup via the configured resolver). NULL when
  // no name is known. Lets the UI tell its own names apart from external PTR
  // records (workers/flows.ts rollup + workers/reverseDns.ts backfill).
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "srcHostnameSource" TEXT`);
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "dstHostnameSource" TEXT`);
  // Exporter identity carried through from flow_micro (see the flow_micro
  // comment): which exporter's counters were kept + how many exporters saw it.
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "agentIp" TEXT`);
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "agentCount" INTEGER NOT NULL DEFAULT 0`);
  // Stored GeoIP country (ISO-3166 alpha-2) per endpoint — filled at rollup
  // time from the active database + backfilled for history by the geoip
  // worker. STORED (not looked up per request) so /flows/internet can do a
  // cheap GROUP BY "dstCountryCode" country aggregation over large windows,
  // and top-talkers enrichment stays O(1) per row instead of one lookup each.
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "srcCountryCode" TEXT`);
  await pool.query(`ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "dstCountryCode" TEXT`);
  // Partial indexes over the STILL-UNFILLED external rows — let the geoip
  // worker's backfill discover pending work with an index-only scan instead of
  // a windowed BRIN query (BRIN summaries go stale for in-place UPDATEs, so a
  // `bucket >= …` scan would intermittently miss already-updated pages). The
  // indexes shrink to zero as rows get filled and stay tiny at steady state.
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_src_geo_pending ON flow_agg_5m ("srcIp") WHERE "srcClass" = 'internet' AND "srcCountryCode" IS NULL`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_dst_geo_pending ON flow_agg_5m ("dstIp") WHERE "dstClass" = 'internet' AND "dstCountryCode" IS NULL`);
  // Same idea for INTERNAL rows still missing their stored country (site-country /
  // localTrafficCountry attribution) — backfillInternalCountries() in workers/flows.ts
  // discovers pending work with an index-only scan; these shrink to zero as it fills.
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_src_internal_country_pending ON flow_agg_5m ("srcIp") WHERE "srcClass" = 'internal' AND "srcCountryCode" IS NULL`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_dst_internal_country_pending ON flow_agg_5m ("dstIp") WHERE "dstClass" = 'internal' AND "dstCountryCode" IS NULL`);
  // Partial indexes over the STILL-UNNAMED external rows — let the rDNS
  // backfill worker (workers/reverseDns.ts) discover pending PTR work with an
  // index-only scan in 'external' mode (the default). Like the geoip pending
  // indexes they shrink to zero as rows get filled and stay tiny at steady
  // state. (internal/all modes fall back to a windowed BRIN scan instead.)
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_src_rdns_pending ON flow_agg_5m ("srcIp") WHERE "srcClass" = 'internet' AND "srcHostname" IS NULL`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_dst_rdns_pending ON flow_agg_5m ("dstIp") WHERE "dstClass" = 'internet' AND "dstHostname" IS NULL`);
  await pool.query(`CREATE INDEX IF NOT EXISTS brin_flow_agg_5m_bucket ON flow_agg_5m USING BRIN (bucket)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_src_device ON flow_agg_5m ("srcDeviceId")`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_dst_device ON flow_agg_5m ("dstDeviceId")`);
  // Per-IP lookup for GET /v1/flows/ip-history: ("srcIp" = $x OR "dstIp" = $x)
  // over a bucket range. The IP column leads so the equality is an index probe
  // and bucket follows to serve the range + ORDER BY bucket DESC; without these
  // an IP search seq-scans the whole time range (only BRIN-on-bucket + device
  // btrees exist otherwise).
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_src_ip_bucket ON flow_agg_5m ("srcIp", bucket)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_dst_ip_bucket ON flow_agg_5m ("dstIp", bucket)`);

  // Hourly aggregates rolled from the 5-minute tier; longest retention.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS flow_agg_1h (
      bucket TIMESTAMPTZ NOT NULL,
      "srcIp" INET NOT NULL,
      "dstIp" INET NOT NULL,
      proto SMALLINT NOT NULL DEFAULT 0,
      bytes BIGINT NOT NULL DEFAULT 0,
      packets BIGINT NOT NULL DEFAULT 0,
      "estBytes" BIGINT NOT NULL DEFAULT 0,
      "srcDeviceId" TEXT,
      "dstDeviceId" TEXT,
      "srcClass" TEXT NOT NULL DEFAULT 'unknown',
      "dstClass" TEXT NOT NULL DEFAULT 'unknown',
      PRIMARY KEY (bucket, "srcIp", "dstIp", proto)
    ) PARTITION BY RANGE (bucket)`);
  // Representative L4 ports on the hourly tier (MAX over the hour — see the
  // 5m comment for why these are attributes, not key columns).
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "srcPort" INTEGER NOT NULL DEFAULT 0`);
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "dstPort" INTEGER NOT NULL DEFAULT 0`);
  await pool.query(`ALTER TABLE flow_agg_1h ALTER COLUMN "srcPort" TYPE INTEGER`);
  await pool.query(`ALTER TABLE flow_agg_1h ALTER COLUMN "dstPort" TYPE INTEGER`);
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "srcNetworkName" TEXT`);
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "dstNetworkName" TEXT`);
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "srcVlanId" INTEGER`);
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "dstVlanId" INTEGER`);
  // Per-endpoint hostnames (see the flow_agg_5m comment above).
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "srcHostname" TEXT`);
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "dstHostname" TEXT`);
  // Hostname attribution carried through from the 5-minute tier (see there).
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "srcHostnameSource" TEXT`);
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "dstHostnameSource" TEXT`);
  // Exporter identity carried through from the 5-minute tier (see there).
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "agentIp" TEXT`);
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "agentCount" INTEGER NOT NULL DEFAULT 0`);
  // Stored GeoIP country (see the flow_agg_5m comment) — carried through by
  // the hourly rollup so long-term windows aggregate without lookups.
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "srcCountryCode" TEXT`);
  await pool.query(`ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "dstCountryCode" TEXT`);
  // Pending-geo partial indexes (see the flow_agg_5m comment).
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_src_geo_pending ON flow_agg_1h ("srcIp") WHERE "srcClass" = 'internet' AND "srcCountryCode" IS NULL`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_dst_geo_pending ON flow_agg_1h ("dstIp") WHERE "dstClass" = 'internet' AND "dstCountryCode" IS NULL`);
  // Same idea for INTERNAL rows still missing their stored country (site-country /
  // localTrafficCountry attribution) — see the 5m pair above.
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_src_internal_country_pending ON flow_agg_1h ("srcIp") WHERE "srcClass" = 'internal' AND "srcCountryCode" IS NULL`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_dst_internal_country_pending ON flow_agg_1h ("dstIp") WHERE "dstClass" = 'internal' AND "dstCountryCode" IS NULL`);
  // Pending-rDNS partial indexes (see the flow_agg_5m comment).
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_src_rdns_pending ON flow_agg_1h ("srcIp") WHERE "srcClass" = 'internet' AND "srcHostname" IS NULL`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_dst_rdns_pending ON flow_agg_1h ("dstIp") WHERE "dstClass" = 'internet' AND "dstHostname" IS NULL`);
  await pool.query(`CREATE INDEX IF NOT EXISTS brin_flow_agg_1h_bucket ON flow_agg_1h USING BRIN (bucket)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_src_device ON flow_agg_1h ("srcDeviceId")`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_dst_device ON flow_agg_1h ("dstDeviceId")`);
  // Per-IP lookup mirror of the 5m tier (see above) — the hourly tier serves
  // windows beyond 31 days, where the 5m partitions no longer exist.
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_src_ip_bucket ON flow_agg_1h ("srcIp", bucket)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_dst_ip_bucket ON flow_agg_1h ("dstIp", bucket)`);

  // NOTE: no separate per-port aggregate tables. Port statistics are computed
  // directly from the representative "srcPort"/"dstPort" columns on the two
  // agg tiers (GROUP BY port) — a dedicated (ip, direction, port) table would
  // only add rows for the same information that is already merged into each
  // tuple at ingest time (flow_micro's PK cannot gain ports without dropping
  // existing partitions).

  // ── Reverse-DNS result cache (utils/reverseDns.ts + workers/reverseDns.ts) ─
  // Persistent PTR results for flow endpoint IPs. One row per distinct IP —
  // the unit of resolution is the ADDRESS, not the flow row, so a large
  // network converges to "each unique external IP resolved once per TTL"
  // regardless of traffic volume. hostname NULL = negative result (no PTR /
  // lookup failed) cached for the shorter negative TTL; both kinds are
  // re-checked after their TTL expires so transient failures self-heal.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS reverse_dns_cache (
      ip INET PRIMARY KEY,
      hostname TEXT,
      "resolvedAt" TIMESTAMPTZ NOT NULL DEFAULT now()
    )`);
  // Pruning sweep (DELETE WHERE "resolvedAt" < cutoff) — plain btree is enough
  // at this cardinality (bounded by the distinct-IP population).
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_reverse_dns_cache_resolved ON reverse_dns_cache ("resolvedAt")`);

  // ── Flow security findings (security insights on top of the flow tiers) ────
  // Low-volume EVENT log written by workers/flowSecurity.ts: one row per
  // distinct (kind, srcIp, dstIp) condition while it is active. Plain table +
  // TEXT timestamps (repo convention) — no partitioning needed at this volume;
  // retention is a simple DELETE sweep in the same worker. `dstIp` is NULL for
  // port-scan findings (the condition aggregates over many destinations).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS flow_security_findings (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'warning',
      "srcIp" INET NOT NULL,
      "dstIp" INET,
      detail TEXT NOT NULL DEFAULT '',
      context TEXT NOT NULL DEFAULT '{}',
      "deviceId" TEXT,
      "firstSeenAt" TEXT NOT NULL,
      "lastSeenAt" TEXT NOT NULL,
      occurrences INTEGER NOT NULL DEFAULT 1,
      status TEXT NOT NULL DEFAULT 'open',
      "resolvedAt" TEXT
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_flow_security_findings_status_seen
      ON flow_security_findings (status, "lastSeenAt")`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_flow_security_findings_kind_src
      ON flow_security_findings (kind, "srcIp", "lastSeenAt")`);
  // Log-rule findings (workers/logRules.ts) are not always IP-centric — a rule
  // can fire on a line with no source address at all. Make srcIp nullable and
  // add an explicit dedupe key: when present it is the upsert identity of an
  // ongoing condition instead of (kind, srcIp, dstIp). Both changes are
  // additive — existing kinds keep their IP-keyed behavior untouched.
  await pool.query(`ALTER TABLE flow_security_findings ALTER COLUMN "srcIp" DROP NOT NULL`);
  await pool.query(`ALTER TABLE flow_security_findings ADD COLUMN IF NOT EXISTS "dedupeKey" TEXT`);
  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_flow_security_findings_dedupe_open
      ON flow_security_findings ("dedupeKey") WHERE status = 'open' AND "dedupeKey" IS NOT NULL`);

  // ── Flow-security seen-destination baseline (workers/flowSecurity.ts) ────
  // Persistent replacement for the old boot-time full-table DISTINCT scans over
  // flow_agg_5m/1h: one row per distinct destination IP the new-destination
  // detector has already classified as known. The worker loads this table into
  // memory on its first beat and keeps it current with an INSERT … ON CONFLICT
  // per processed window, so a restart no longer re-scans hundreds of GB of
  // aggregate tiers — that scan could not finish inside the statement timeout
  // on large fleets (2026-12 prod incident: 287M rows, 120 s timeout, the
  // detector silently dead). Rows are never pruned: the table converges to
  // "every distinct destination ever processed", which stays tiny next to the
  // flow tiers (distinct destinations, not flow rows).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS flow_security_seen_dst (
      "dstIp" INET PRIMARY KEY
    )`);
  // Backfill bookkeeping for the table above (singleton row, enforced by the
  // CHECK). On an upgraded deployment flow_security_seen_dst starts EMPTY —
  // without a historical pass every stored destination would look "new" and
  // the detector would fire on the whole fleet. The worker walks history
  // backwards from `cursorBucket` in bounded chunks (one statement per beat,
  // covered by flowSecuritySeenSetTimeoutMs), persisting the cursor in the
  // SAME transaction as the chunk inserts so a crash mid-chunk simply repeats
  // it (ON CONFLICT DO NOTHING makes repeats free). `completedAt` set =
  // coverage reached flowSecuritySeenSetBackfillDays; a baseline reset clears
  // both columns to re-verify coverage after backfills/retention changes.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS flow_security_seen_backfill (
      id SMALLINT PRIMARY KEY DEFAULT 1,
      "cursorBucket" TIMESTAMPTZ,
      "completedAt" TIMESTAMPTZ,
      "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT now(),
      CONSTRAINT flow_security_seen_backfill_singleton CHECK (id = 1)
    )`);

  // Log rules — Sigma-format detection over ingested device log lines
  // (security_events). Built-ins are seeded at boot by workers/logRules.ts;
  // user rules are managed via /v1/log-rules. sigmaYaml is the single source
  // of truth and re-parsed on every cache load.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS log_rules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      source TEXT NOT NULL DEFAULT 'user',
      "sigmaYaml" TEXT NOT NULL,
      enabled BOOLEAN NOT NULL DEFAULT true,
      "severityOverride" TEXT,
      "lastError" TEXT,
      "createdAt" TEXT NOT NULL,
      "updatedAt" TEXT NOT NULL
    )`);
  // Repair for DBs bootstrapped before the column was quoted (unquoted
  // camelCase gets lowercased by Postgres → sigmayaml).
  await pool.query(`
    DO $$ BEGIN
      IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'log_rules' AND column_name = 'sigmayaml') THEN
        ALTER TABLE log_rules RENAME COLUMN sigmayaml TO "sigmaYaml";
      END IF;
    END $$`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_log_rules_enabled ON log_rules (enabled)`);
  // Phase 2 — URL feeds: which feed manages a rule (NULL = builtin/user-owned).
  // Deleting a feed converts its rules to source='user' first, so no FK needed.
  await pool.query(`ALTER TABLE log_rules ADD COLUMN IF NOT EXISTS "feedId" TEXT`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_log_rules_feed ON log_rules ("feedId") WHERE "feedId" IS NOT NULL`);
  // Sigma rule feeds (logRules/feeds.ts): named sources the leader worker syncs
  // on an interval. kind 'yaml-url' = one https URL serving a (multi-doc) YAML
  // file; 'github-repo' = owner/repo (+ optional pathPrefix) crawled via the
  // GitHub trees API. Synced rules are upserted by name with source='feed';
  // rules missing from a sync are disabled, never deleted.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS log_rule_feeds (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      kind TEXT NOT NULL DEFAULT 'yaml-url',
      url TEXT NOT NULL,
      "pathPrefix" TEXT,
      enabled BOOLEAN NOT NULL DEFAULT true,
      "intervalMinutes" INTEGER NOT NULL DEFAULT 60,
      "lastSyncAt" TEXT,
      "lastSuccessAt" TEXT,
      "lastError" TEXT,
      "ruleCount" INTEGER NOT NULL DEFAULT 0,
      "createdAt" TEXT NOT NULL,
      "updatedAt" TEXT NOT NULL
    )`);
  // Raw snapshot pointer (central file repo, category 'log-rule-feeds') — one
  // current snapshot per feed; superseded files are pruned after the new lands.
  await pool.query(`ALTER TABLE log_rule_feeds ADD COLUMN IF NOT EXISTS "repoFileId" TEXT`);
  // Flat feature tags for repo files (fileRepo.ts) — pure metadata used to group/
  // filter files by the feature that produced them ('log-rules', 'threat-intel', …).
  // Deliberately NEVER encoded into storagePath or blob keys: file-repo backends
  // may be filesystem, S3 buckets or cloud stores where folder structure is not
  // portable — tags stay flat and live only in this column.
  await pool.query(`ALTER TABLE repo_files ADD COLUMN IF NOT EXISTS "tags" TEXT[] NOT NULL DEFAULT '{}'`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_repo_files_tags ON repo_files USING GIN ("tags")`);

  // ── Threat intelligence (workers/threatIntel.ts) ───────────────────────────
  // User-managed IOC feed sources + the fetched indicators. `ioc` is INET so a
  // single column holds both host addresses and CIDR networks (Postgres treats
  // a bare address as a /32 or /128 network for containment checks). Each fetch
  // cycle is an authoritative SNAPSHOT per source: rows not re-upserted in the
  // cycle are pruned by their lastSeenAt, so removed indicators drop out.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS threat_intel_sources (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      url TEXT NOT NULL,
      format TEXT NOT NULL DEFAULT 'ip-list',
      enabled BOOLEAN NOT NULL DEFAULT true,
      "iocCount" INTEGER NOT NULL DEFAULT 0,
      "lastSuccessAt" TEXT,
      "lastError" TEXT,
      "repoFileId" TEXT,
      "severity" TEXT NOT NULL DEFAULT 'warning',
      "createdAt" TEXT NOT NULL
    )`);
  // Raw feed snapshot pointer (central file repo) — added after the table existed.
  await pool.query(`ALTER TABLE threat_intel_sources ADD COLUMN IF NOT EXISTS "repoFileId" TEXT`);
  // Per-source notification severity for findings raised by this feed.
  await pool.query(`ALTER TABLE threat_intel_sources ADD COLUMN IF NOT EXISTS "severity" TEXT NOT NULL DEFAULT 'warning'`);
  // Manual (pasted) source body — the pasted list IS the feed; NULL for URL feeds,
  // which store '' in url. A source has exactly one input: URL or content.
  await pool.query(`ALTER TABLE threat_intel_sources ADD COLUMN IF NOT EXISTS "content" TEXT`);
  // Optional "Name: value" HTTP header sent with the feed download (URL feeds only).
  await pool.query(`ALTER TABLE threat_intel_sources ADD COLUMN IF NOT EXISTS "authHeader" TEXT`);
  // Consecutive fetch failures — drives the health pill + auto-pause threshold.
  await pool.query(`ALTER TABLE threat_intel_sources ADD COLUMN IF NOT EXISTS "failCount" INTEGER NOT NULL DEFAULT 0`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS threat_iocs (
      id TEXT PRIMARY KEY,
      "sourceId" TEXT NOT NULL REFERENCES threat_intel_sources(id) ON DELETE CASCADE,
      ioc INET NOT NULL,
      "firstSeenAt" TEXT NOT NULL,
      "lastSeenAt" TEXT NOT NULL,
      UNIQUE ("sourceId", ioc)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_threat_iocs_source ON threat_iocs ("sourceId")`);

  // Domain indicators for 'domain-list' feed sources (Pi-hole-style blocklists) —
  // the INET column in threat_iocs cannot hold names, so domains live in their
  // own table with identical snapshot semantics (upsert + lastSeenAt prune per
  // fetch cycle). Matching walks queried-name suffixes against this set.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS threat_domain_iocs (
      id TEXT PRIMARY KEY,
      "sourceId" TEXT NOT NULL REFERENCES threat_intel_sources(id) ON DELETE CASCADE,
      domain TEXT NOT NULL,
      "firstSeenAt" TEXT NOT NULL,
      "lastSeenAt" TEXT NOT NULL,
      UNIQUE ("sourceId", domain)
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_threat_domain_iocs_source ON threat_domain_iocs ("sourceId")`);

  // DNS query events pushed by plugins via POST /plugin/dns-queries (see
  // routes/internal.ts) — append-only log of per-query rows from the appliance's
  // resolver (OPNsense unbound qstats). `client` is verbatim as reported: an IP,
  // or a hostname when the appliance reverse-resolved it. Dedupe key = vendorEventId
  // (the appliance's per-query uuid), unique per device+plugin; growth bounded by
  // the dnsQueryRetentionDays sweep (workers/dnsQueryRetention.ts).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS dns_query_events (
      id TEXT PRIMARY KEY,
      "pluginId" TEXT NOT NULL,
      "deviceId" TEXT NOT NULL,
      "tsMs" BIGINT NOT NULL,
      client TEXT NOT NULL,
      domain TEXT NOT NULL,
      qtype TEXT,
      action TEXT NOT NULL DEFAULT 'pass',
      source TEXT,
      rcode TEXT,
      blocklist TEXT,
      dnssecStatus TEXT,
      "resolveTimeMs" INTEGER,
      ttl INTEGER,
      "vendorEventId" TEXT NOT NULL
    )`);
  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_dns_query_events_vendor
      ON dns_query_events ("deviceId", "pluginId", "vendorEventId")`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_dns_query_events_ts_ms ON dns_query_events ("tsMs")`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_dns_query_events_device_ts_ms
      ON dns_query_events ("deviceId", "tsMs")`);

  // WebAuthn passkeys per user + credential policies (see schema.ts). The
  // global policy row (userId IS NULL) is seeded once; it defaults to the
  // pre-passkey behavior: TOTP required at login, only `totp` satisfies the
  // require2FA gate.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS webauthn_credentials (
      id TEXT PRIMARY KEY,
      "userId" TEXT NOT NULL,
      "credentialId" TEXT NOT NULL UNIQUE,
      "publicKey" TEXT NOT NULL,
      "counter" BIGINT NOT NULL DEFAULT 0,
      "label" TEXT,
      "transports" TEXT,
      "createdAt" TEXT NOT NULL
    )`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user
      ON webauthn_credentials ("userId")`);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS credential_policies (
      id TEXT PRIMARY KEY,
      "userId" TEXT UNIQUE,
      "requiredMethods" TEXT NOT NULL DEFAULT '["totp"]',
      "gateAmrs" TEXT NOT NULL DEFAULT '["totp"]',
      "updatedAt" TEXT NOT NULL
    )`);

  const existingGlobalPolicy = await pool.query(
    `SELECT id FROM credential_policies WHERE "userId" IS NULL LIMIT 1`
  );
  if (existingGlobalPolicy.rows.length === 0) {
    await pool.query(
      `INSERT INTO credential_policies (id, "userId", "requiredMethods", "gateAmrs", "updatedAt")
       VALUES ($1, NULL, '["totp"]', '["totp"]', $2)`,
      [uuidv4(), new Date().toISOString()]
    );
  }

  // Notification center (see schema.notifications / notificationPrefs). The
  // partial unique index on dedupeKey is what makes the worker's upsert cheap:
  // one live row per ongoing condition.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY,
      "dedupeKey" TEXT,
      severity TEXT NOT NULL DEFAULT 'info',
      source TEXT NOT NULL DEFAULT 'system',
      "pluginId" TEXT,
      "deviceId" TEXT,
      title TEXT NOT NULL,
      message TEXT NOT NULL DEFAULT '',
      context TEXT,
      "createdAt" TEXT NOT NULL,
      "lastSeenAt" TEXT NOT NULL,
      occurrences INTEGER NOT NULL DEFAULT 1,
      status TEXT NOT NULL DEFAULT 'open',
      "acknowledgedBy" TEXT,
      "acknowledgedAt" TEXT,
      "resolvedAt" TEXT
    )`);
  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS idx_notifications_dedupe_key
      ON notifications ("dedupeKey")
      WHERE "status" IN ('open', 'acknowledged') AND "dedupeKey" IS NOT NULL`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_notifications_status_created
      ON notifications (status, "createdAt")`);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_notifications_device_id
      ON notifications ("deviceId")`);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS notification_prefs (
      "userId" TEXT PRIMARY KEY,
      visibility TEXT NOT NULL DEFAULT '{}',
      "updatedAt" TEXT NOT NULL
    )`);
  // Per-user UI preferences (nav order + hidden pages). Missing row = defaults.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS user_preferences (
      "userId" TEXT PRIMARY KEY,
      "navOrder" TEXT NOT NULL DEFAULT '[]',
      "hiddenPages" TEXT NOT NULL DEFAULT '[]',
      "updatedAt" TEXT NOT NULL
    )`);
  // Date/time display preferences (added after the initial release).
  // timezone NULL = follow the browser; dateFormat defaults to locale-aware.
  await pool.query(`ALTER TABLE user_preferences ADD COLUMN IF NOT EXISTS "timezone" TEXT`);
  await pool.query(`ALTER TABLE user_preferences ADD COLUMN IF NOT EXISTS "dateFormat" TEXT NOT NULL DEFAULT 'locale'`);
  await pool.query(`ALTER TABLE user_preferences ADD COLUMN IF NOT EXISTS "showTzSuffix" BOOLEAN NOT NULL DEFAULT FALSE`);

  // Interactive-session usage flags on secrets (SSH console / SFTP). Added after
  // the initial release — existing rows default to FALSE (opt-in per secret), so
  // no pre-existing secret becomes usable for live logins/file access by accident.
  await pool.query(`ALTER TABLE secrets ADD COLUMN IF NOT EXISTS "interactiveLoginAllowed" BOOLEAN NOT NULL DEFAULT FALSE`);
  await pool.query(`ALTER TABLE secrets ADD COLUMN IF NOT EXISTS "fileAccessAllowed" BOOLEAN NOT NULL DEFAULT FALSE`);

  // Per-user, per-device session-credential defaults (see schema.deviceSessionCredentials).
  // Ordered secret-id lists that decide which eligible credential an interactive SSH
  // console / SFTP file session uses on a device — first entry auto-used, rest offered.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS device_session_credentials (
      id TEXT PRIMARY KEY,
      "userId" TEXT NOT NULL,
      "deviceId" TEXT NOT NULL,
      purpose TEXT NOT NULL,
      "secretIds" TEXT NOT NULL DEFAULT '[]',
      "updatedAt" TEXT NOT NULL,
      UNIQUE ("userId", "deviceId", purpose)
    )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_device_session_creds_user ON device_session_credentials ("userId")`);

  // Credential-policy state on users: disabled flag + login/password timestamps.
  // Idempotent ADD COLUMN so existing deployments pick these up on restart.
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS "disabled" BOOLEAN NOT NULL DEFAULT FALSE`);
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS "lastLoginAt" TEXT`);
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS "passwordChangedAt" TEXT`);
  // First-run onboarding flag (NULL = wizard not yet completed/skipped).
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS "onboardedAt" TEXT`);

  // First-run onboarding: a FRESH initial admin (username 'admin', no TOTP
  // secret yet) signs in with password only until they finish the setup wizard.
  // That requires a per-user credential-policy override with requiredMethods []
  // — without it, login step 2 would demand a second factor that doesn't exist
  // yet and lock them out. Idempotent: only applies while onboardedAt IS NULL
  // AND no TOTP secret is enrolled (a completed onboarding re-arms the policy via
  // POST /auth/onboarding/complete; an admin who already has a second factor
  // keeps their normal 2FA-required login). Runs AFTER the onboardedAt ALTER
  // above so the column exists for the WHERE clause.
  const unonboardedAdmin = await pool.query(
    `SELECT id FROM users WHERE username = 'admin' AND "onboardedAt" IS NULL AND "totpSecret" IS NULL LIMIT 1`
  );
  if (unonboardedAdmin.rows.length > 0) {
    const adminId = unonboardedAdmin.rows[0].id as string;
    const existingOverride = await pool.query(
      `SELECT id FROM credential_policies WHERE "userId" = $1 LIMIT 1`,
      [adminId]
    );
    if (existingOverride.rows.length === 0) {
      await pool.query(
        `INSERT INTO credential_policies (id, "userId", "requiredMethods", "gateAmrs", "updatedAt")
         VALUES ($1, $2, '[]', '[]', $3)`,
        [uuidv4(), adminId, new Date().toISOString()]
      );
    }
  }

  // Extended credential-policy fields (per-user override of password/session rules).
  await pool.query(`ALTER TABLE credential_policies ADD COLUMN IF NOT EXISTS "minPasswordLength" INTEGER`);
  await pool.query(`ALTER TABLE credential_policies ADD COLUMN IF NOT EXISTS "passwordMaxAgeDays" INTEGER`);
  await pool.query(`ALTER TABLE credential_policies ADD COLUMN IF NOT EXISTS "inactiveDisableAfterDays" INTEGER`);
  await pool.query(`ALTER TABLE credential_policies ADD COLUMN IF NOT EXISTS "sessionTimeoutSeconds" INTEGER`);
  // NULL = allowed (pre-migration rows keep the default behavior); only an
  // explicit FALSE denies session extension.
  await pool.query(`ALTER TABLE credential_policies ADD COLUMN IF NOT EXISTS "allowSessionExtension" BOOLEAN`);

  // Device-level access control (see deviceAccess.ts): JSON scope rules on
  // users + roles. '{}' = unrestricted, so existing deployments keep full
  // visibility until an admin explicitly configures a scope.
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS "deviceScope" TEXT NOT NULL DEFAULT '{}'`);
  await pool.query(`ALTER TABLE roles ADD COLUMN IF NOT EXISTS "deviceScope" TEXT NOT NULL DEFAULT '{}'`);
  // The legacy singular columns are superseded by device_plugins. There is no
  // production data to migrate (confirmed), so drop them outright — any dev
  // devices must be recreated via the new multi-plugin create flow.
  await pool.query(`ALTER TABLE devices DROP COLUMN IF EXISTS "pluginId"`);
  await pool.query(`ALTER TABLE devices DROP COLUMN IF EXISTS "secretId"`);

  // Central file repository (see src/fileRepo.ts): device-independent store of
  // ISOs/firmware/config-backups/scripts. Content lives on a volume only the api
  // container mounts; metadata + usage audit trail live here.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS repo_files (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'other',
      "sizeBytes" BIGINT NOT NULL DEFAULT 0,
      sha256 TEXT NOT NULL UNIQUE,
      "storagePath" TEXT NOT NULL,
      "uploadedBy" TEXT,
      "createdAt" TEXT NOT NULL
    )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_repo_files_category ON repo_files (category)`);
  // File-repo broker: which file-repo PLUGIN stores a row's bytes. NULL = legacy
  // api-local volume (FILE_REPO_PATH). Added after the table existed in prod.
  await pool.query(`ALTER TABLE repo_files ADD COLUMN IF NOT EXISTS "providerId" TEXT`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_repo_files_provider ON repo_files ("providerId")`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS repo_file_uses (
      id TEXT PRIMARY KEY,
      "fileId" TEXT NOT NULL,
      "deviceId" TEXT,
      note TEXT,
      "usedBy" TEXT,
      "createdAt" TEXT NOT NULL
    )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_repo_file_uses_file ON repo_file_uses ("fileId")`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_repo_file_uses_device ON repo_file_uses ("deviceId")`);

  // Stored UNM backups (see src/backup.ts + routes/backups.ts). Metadata only —
  // the archive bytes live on the api-local volume (source='local') or in a
  // file-repo plugin named by providerId (content-addressed by sha256).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS backups (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      scope TEXT NOT NULL DEFAULT 'all',
      sections TEXT NOT NULL DEFAULT '[]',
      "sizeBytes" BIGINT NOT NULL DEFAULT 0,
      sha256 TEXT NOT NULL,
      source TEXT NOT NULL DEFAULT 'local',
      "providerId" TEXT,
      "createdAt" TEXT NOT NULL
    )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_backups_source ON backups (source, "providerId")`);

  // Replication targets — one-way sync peers of this instance (see
  // routes/backups.ts /replication/* + workers/replication.ts).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS replication_targets (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      "baseUrl" TEXT NOT NULL,
      token TEXT NOT NULL,
      direction TEXT NOT NULL DEFAULT 'push',
      enabled BOOLEAN NOT NULL DEFAULT TRUE,
      "intervalMinutes" INTEGER,
      "excludeKeys" TEXT NOT NULL DEFAULT '[]',
      "lastSyncAt" TEXT,
      "lastSyncStatus" TEXT,
      "lastError" TEXT,
      "lastReport" TEXT NOT NULL DEFAULT '{}',
      "createdAt" TEXT NOT NULL,
      -- RADIUS-failover replication (see docs/RADIUS-FAILOVER.md): which backup
      -- sections this target syncs (NULL/empty = all portable), whether the
      -- passphrase-encrypted secrets envelope is included (push-only), and the
      -- wrapping passphrase itself (never returned by list endpoints).
      "sections" TEXT,
      "includeSecrets" BOOLEAN NOT NULL DEFAULT FALSE,
      "secretsPassphrase" TEXT
    )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_replication_targets_enabled ON replication_targets (enabled)`);
  // Additive columns for pre-existing databases (drizzle push is not a reliable
  // migration path on live DBs — see the schema-bootstrap notes).
  await pool.query(`ALTER TABLE replication_targets ADD COLUMN IF NOT EXISTS "sections" TEXT`);
  await pool.query(
    `ALTER TABLE replication_targets ADD COLUMN IF NOT EXISTS "includeSecrets" BOOLEAN NOT NULL DEFAULT FALSE`
  );
  await pool.query(`ALTER TABLE replication_targets ADD COLUMN IF NOT EXISTS "secretsPassphrase" TEXT`);

  // Actions & Schedules (automation engine) — see schema.automations /
  // automationRuns / automationState. Trigger and action blocks are opaque JSON
  // TEXT validated in automations/types.ts, so new block types need no migration.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS automations (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT,
      enabled BOOLEAN NOT NULL DEFAULT TRUE,
      triggers TEXT NOT NULL DEFAULT '[]',
      actions TEXT NOT NULL DEFAULT '[]',
      "cooldownSec" INTEGER NOT NULL DEFAULT 0,
      "lastFiredAt" TEXT,
      "createdBy" TEXT,
      "createdAt" TEXT NOT NULL,
      "updatedAt" TEXT NOT NULL
    )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_automations_enabled ON automations (enabled)`);

  // One row per rule firing — the audit trail behind the Runs view. Swept by
  // the retention worker after automationRunRetentionDays.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS automation_runs (
      id TEXT PRIMARY KEY,
      "automationId" TEXT NOT NULL,
      "firedAt" TEXT NOT NULL,
      "triggerType" TEXT NOT NULL,
      context TEXT NOT NULL DEFAULT '{}',
      status TEXT NOT NULL DEFAULT 'succeeded',
      error TEXT,
      "planIds" TEXT NOT NULL DEFAULT '[]'
    )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_automation_runs_automation_id ON automation_runs ("automationId")`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_automation_runs_fired_at ON automation_runs ("firedAt")`);

  // Per-trigger evaluation state (log watermarks, sustained-condition windows).
  await pool.query(`
    CREATE TABLE IF NOT EXISTS automation_state (
      "automationId" TEXT NOT NULL,
      "triggerId" TEXT NOT NULL,
      "stateKey" TEXT NOT NULL,
      value TEXT NOT NULL DEFAULT '{}',
      "updatedAt" TEXT NOT NULL,
      PRIMARY KEY ("automationId", "triggerId", "stateKey")
    )`);

  const existingAdmin = await db.query.users.findFirst({
    where: (users, { eq }) => eq(users.username, 'admin'),
  });

  if (existingAdmin) {
    return;
  }

  const passwordHash = bcrypt.hashSync('admin', 10);

  // No TOTP secret is seeded: printing one to the container logs (the old
  // behavior) leaked a working second factor, and it forced a 2FA prompt on the
  // very first sign-in before any credential was set. The initial admin signs in
  // with password only (see the no-2FA policy below + the plugin's
  // twoFactorRequired flag), then MUST enroll TOTP or a passkey during the
  // mandatory setup wizard — which stamps onboardedAt and re-enables the 2FA
  // requirement for their account.
  const adminId = uuidv4();
  await db.insert(schema.users).values({
    id: adminId,
    username: 'admin',
    passwordHash,
    roles: JSON.stringify(['admin']),
    permissions: JSON.stringify(ADMIN_PERMISSIONS),
    createdAt: new Date().toISOString(),
  });

  // Per-user credential-policy override for the initial admin ONLY: no second
  // factor required until onboarding completes. This is what makes the very
  // first sign-in password-only (the plugin reports twoFactorRequired:false and
  // /auth/login/complete mints a bare-pwd session). POST /auth/onboarding/
  // complete rewrites this row to require whatever factor was enrolled, so from
  // the next login onward 2FA is mandatory again. gateAmrs mirrors it so
  // require2FA-gated endpoints stay locked for the pre-onboarding pwd-only
  // session (an empty gateAmrs list matches no amr).
  await db.insert(schema.credentialPolicies).values({
    id: uuidv4(),
    userId: adminId,
    requiredMethods: '[]',
    gateAmrs: '[]',
    updatedAt: new Date().toISOString(),
  });

  // eslint-disable-next-line no-console
  console.log('[db] seeded default admin user (username: admin, password: admin) — first sign-in is password-only; the setup wizard enforces a new password + 2FA');
}

/**
 * Idempotent backfill: users whose roles include `admin` get every permission
 * from the canonical catalog. Needed because the admin seed only runs when no
 * admin exists — dev databases created before new permissions were added would
 * otherwise lack them (e.g. sites:write, users:read/write).
 */
export async function backfillAdminPermissions(): Promise<void> {
  const users = await db.query.users.findMany();
  for (const user of users) {
    let roles: string[] = [];
    try {
      roles = JSON.parse(user.roles);
    } catch {
      continue;
    }
    if (!Array.isArray(roles) || !roles.includes('admin')) continue;

    let perms: string[] = [];
    try {
      perms = JSON.parse(user.permissions);
    } catch {
      /* treat as empty */
    }
    const missing = ADMIN_PERMISSIONS.filter((p) => !(Array.isArray(perms) && perms.includes(p)));
    if (missing.length === 0) continue;

    await db
      .update(schema.users)
      .set({ permissions: JSON.stringify([...(Array.isArray(perms) ? perms : []), ...missing]) })
      .where(eq(schema.users.id, user.id));
    // eslint-disable-next-line no-console
    console.log(`[db] backfilled ${missing.length} permission(s) for admin user "${user.username}"`);
  }
}

/**
 * Idempotent: ensures the built-in `admin` role exists in the roles table and
 * carries every catalog permission. Mirrors backfillAdminPermissions() — new
 * permissions added to the catalog flow into the admin role on next API start,
 * so users holding the role pick them up at their next login.
 */
export async function backfillAdminRole(): Promise<void> {
  const existing = await db.query.roles.findFirst({ where: eq(schema.roles.name, 'admin') });

  if (!existing) {
    await db.insert(schema.roles).values({
      name: 'admin',
      description: 'Full access to all platform features (built-in role)',
      permissions: JSON.stringify(ADMIN_PERMISSIONS),
      createdAt: new Date().toISOString(),
    });
    // eslint-disable-next-line no-console
    console.log('[db] seeded built-in admin role');
    return;
  }

  let perms: string[] = [];
  try {
    perms = JSON.parse(existing.permissions);
  } catch {
    /* treat as empty */
  }
  const missing = ADMIN_PERMISSIONS.filter((p) => !(Array.isArray(perms) && perms.includes(p)));
  if (missing.length === 0) return;

  await db
    .update(schema.roles)
    .set({ permissions: JSON.stringify([...(Array.isArray(perms) ? perms : []), ...missing]) })
    .where(eq(schema.roles.name, 'admin'));
  // eslint-disable-next-line no-console
  console.log(`[db] backfilled ${missing.length} permission(s) into the admin role`);
}

/**
 * One-time backfill for the new `auth:interactive-login` permission: every
 * existing user gets it granted additively, so nobody is locked out of the
 * web UI when the feature ships. Removing it afterwards is an explicit admin
 * action (service-only lockdown). Idempotent — no-ops once all users carry it.
 */
export async function backfillInteractiveLoginPermission(): Promise<void> {
  const PERM = 'auth:interactive-login';
  const users = await db.query.users.findMany();
  for (const user of users) {
    let perms: string[] = [];
    try {
      perms = JSON.parse(user.permissions);
    } catch {
      /* treat as empty */
    }
    if (!Array.isArray(perms)) perms = [];
    if (perms.includes(PERM)) continue;

    await db
      .update(schema.users)
      .set({ permissions: JSON.stringify([...perms, PERM]) })
      .where(eq(schema.users.id, user.id));
    // eslint-disable-next-line no-console
    console.log(`[db] backfilled "auth:interactive-login" for existing user "${user.username}"`);
  }
}

/**
 * One-time backfill for the new `devices:all` permission (device-level access
 * control): granted additively to EVERY existing user and role, so nobody
 * loses device visibility when the feature ships — an empty scope is only
 * meaningful once a scope rule actually exists. Removing it afterwards is an
 * explicit admin action that activates the account's/role's deviceScope rules.
 * Idempotent — no-ops once everyone carries it.
 */
export async function backfillDeviceAllPermission(): Promise<void> {
  const PERM = 'devices:all';

  for (const user of await db.query.users.findMany()) {
    let perms: string[] = [];
    try {
      perms = JSON.parse(user.permissions);
    } catch {
      /* treat as empty */
    }
    if (!Array.isArray(perms)) perms = [];
    if (perms.includes(PERM)) continue;

    await db
      .update(schema.users)
      .set({ permissions: JSON.stringify([...perms, PERM]) })
      .where(eq(schema.users.id, user.id));
    // eslint-disable-next-line no-console
    console.log(`[db] backfilled "devices:all" for existing user "${user.username}"`);
  }

  for (const role of await db.query.roles.findMany()) {
    let perms: string[] = [];
    try {
      perms = JSON.parse(role.permissions);
    } catch {
      /* treat as empty */
    }
    if (!Array.isArray(perms)) perms = [];
    if (perms.includes(PERM)) continue;

    await db
      .update(schema.roles)
      .set({ permissions: JSON.stringify([...perms, PERM]) })
      .where(eq(schema.roles.name, role.name));
    // eslint-disable-next-line no-console
    console.log(`[db] backfilled "devices:all" into existing role "${role.name}"`);
  }
}

/**
 * One-time migration from the legacy free-text `devices.site` column to the
 * sites table: each distinct non-empty site text becomes a Site row (named by
 * that text), devices are re-pointed at it, and the legacy column is dropped.
 * Idempotent — no-ops once the `site` column is gone.
 */
export async function backfillDeviceSites(): Promise<void> {
  const hasSiteCol = await pool.query(
    `SELECT 1 FROM information_schema.columns WHERE table_name = 'devices' AND column_name = 'site'`
  );
  if ((hasSiteCol.rowCount ?? 0) === 0) return;

  const distinct = await pool.query(
    `SELECT DISTINCT "site" AS s FROM devices WHERE "site" IS NOT NULL AND btrim("site") <> ''`
  );
  const now = new Date().toISOString();
  for (const { s } of distinct.rows as Array<{ s: string }>) {
    const name = String(s).trim();
    let siteId = (await db.query.sites.findFirst({ where: eq(schema.sites.name, name) }))?.id;
    if (!siteId) {
      siteId = uuidv4();
      await db.insert(schema.sites).values({ id: siteId, name, createdAt: now });
    }
    await pool.query(`UPDATE devices SET "siteId" = $1 WHERE btrim("site") = $2`, [siteId, String(s)]);
  }

  await pool.query(`ALTER TABLE devices DROP COLUMN IF EXISTS "site"`);
  // eslint-disable-next-line no-console
  console.log('[db] migrated legacy devices.site text values into sites and dropped the column');
}

/**
 * One-time backfill for the multi-provider secrets model: any secret rows that
 * predate the `type`/`providerId` columns are bound to the built-in
 * secrets-provider plugin and typed as `apiKey` (the legacy shape).
 */
export async function backfillSecrets(): Promise<void> {
  const SECRETS_PROVIDER_UUID = '00000000-0000-4000-8000-000000000002';
  const orphans = await db.query.secrets.findMany({
    where: (secrets, { isNull }) => isNull(secrets.providerId),
  });
  if (orphans.length === 0) {
    return;
  }
  await db
    .update(schema.secrets)
    .set({ providerId: SECRETS_PROVIDER_UUID, type: 'apiKey' })
    .where(isNull(schema.secrets.providerId));
  // eslint-disable-next-line no-console
  console.log(`[db] backfilled ${orphans.length} secret(s) to the built-in secrets provider`);
}