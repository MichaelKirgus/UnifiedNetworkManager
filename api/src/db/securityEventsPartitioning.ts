import type { Pool } from 'pg';
import { DAY_MS, dailyPartitionDDL, dailyPartitionName, utcDayStartMs } from './partitioning';

/**
 * Creates or heals the partitioned security_events table on the given pool.
 *
 * Shared by BOTH bootstraps (telemetry split, point 4): initDbSteps() runs
 * it against the core pool, initDbTelemetry() against the tier-2 pool.
 * Extracted verbatim from db.ts (2026-12) — idempotent: an existing plain
 * table is renamed aside (data preserved), an already-partitioned table is
 * left alone, an absent table is created fresh. Best-effort semantics kept:
 * a failed catalog read skips the conversion (batched-delete retention still
 * works); a failed partition ensure is retried by the hourly retention sweep.
 */
export interface EnsureRetryOptions {
  attempts?: number;
  delaysMs?: readonly number[];
  sleep?: (ms: number) => Promise<void>;
  run?: typeof ensureSecurityEventsPartitioning;
}

export async function ensureSecurityEventsPartitioning(p: Pool): Promise<void> {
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
    const kindRes = await p.query(
      `SELECT c.relkind FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = 'public' AND c.relname = 'security_events'`
    );
    if (kindRes.rows.length > 0 && kindRes.rows[0].relkind === 'r') {
      await p.query(`ALTER TABLE security_events RENAME TO security_events_pre_partition`);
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
  await p.query(`
    CREATE TABLE IF NOT EXISTS security_events (
      -- NO PRIMARY KEY here: Postgres requires every PK/unique constraint on a
      -- partitioned table to include the partition key (tsMs) — "id TEXT
      -- PRIMARY KEY" aborts startup (CI smoke 2026-12-15). Identity/dedupe is
      -- uq_security_events_vendor (pluginId, vendorEventId, tsMs) below, the
      -- same target ingest's ON CONFLICT uses. schema.ts keeps .primaryKey()
      -- on id because it describes the pre-conversion heap form.
      id TEXT NOT NULL,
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
  await p.query(`ALTER TABLE security_events ADD COLUMN IF NOT EXISTS "senderIp" TEXT`);
  // Unique indexes on a partitioned table must include the partition key.
  // Dedupe semantics are preserved: vendorEventId is a plugin-computed stable
  // hash of host+ts+message, so a re-sent batch carries the same tsMs (still
  // deduped) and a different ts hashes to a different vendorEventId anyway.
  // The DROP-then-CREATE exists ONLY to replace the older 2-column version of
  // the index that survives on unconverted installs (the ingest conflict target
  // now includes tsMs). It must be gated on the live index shape: an
  // unconditional DROP forces a FULL rebuild of the unique index across ALL
  // daily partitions on EVERY boot — minutes on large installs (the same
  // security_events heap that caused the 2026-12 pool-starvation incident).
  // Steady state (index already carries the partition-key shape) skips the
  // drop entirely; the CREATE below is then a name-check no-op. A failing
  // shape probe falls back to the old unconditional drop (safe direction).
  let uqCols: string[] | undefined;
  try {
    // The ::text cast is REQUIRED: pg_attribute.attname is type "name", and
    // node-postgres has no parser for name[] — without the cast the driver
    // returns the raw array literal ('{pluginId,vendorEventId,tsMs}') as a
    // string, Array.isArray() fails, and the gate never fires (drop + rebuild
    // on every boot). text[] parses into a JS array. The radpostauth heal in
    // db.ts uses the same cast for the same reason.
    const uqShape = await p.query(
      `SELECT array_agg(a.attname::text ORDER BY k.ord) AS cols
         FROM pg_index i
         JOIN pg_class c ON c.oid = i.indexrelid
         JOIN pg_namespace n ON n.oid = c.relnamespace
         JOIN unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true
         JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
        WHERE c.relname = 'uq_security_events_vendor' AND n.nspname = 'public'
        GROUP BY c.oid`
    );
    uqCols = uqShape.rows[0]?.cols as string[] | undefined;
  } catch {
    uqCols = undefined; // probe failed — treat as "shape unknown", drop defensively
  }
  const uqCurrent = Array.isArray(uqCols) && uqCols.join(',') === 'pluginId,vendorEventId,tsMs';
  if (!uqCurrent) {
    await p.query(`DROP INDEX IF EXISTS uq_security_events_vendor`);
  }
  await p.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_security_events_vendor
      ON security_events ("pluginId", "vendorEventId", "tsMs")`);
  await p.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_device_ts_ms
      ON security_events ("deviceId", "tsMs")`);
  await p.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_ts_ms
      ON security_events ("tsMs")`);
  // Same trigram treatment as plugin_logs.message — device log lines are the
  // bulk of search volume on the unified Logs page.
  await p.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_message_trgm
      ON security_events USING gin (message gin_trgm_ops)`);
  // The unified Logs page also ILIKEs these six columns (btree cannot serve a
  // leading-wildcard LIKE). Values are short (hostnames, IPs, app names), so the
  // per-insert GIN cost stays low; retention caps table size.
  await p.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_hostname_trgm
      ON security_events USING gin (hostname gin_trgm_ops)`);
  await p.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_appname_trgm
      ON security_events USING gin (appname gin_trgm_ops)`);
  await p.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_facility_trgm
      ON security_events USING gin (facility gin_trgm_ops)`);
  await p.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_src_ip_trgm
      ON security_events USING gin ("srcIp" gin_trgm_ops)`);
  await p.query(`
    CREATE INDEX IF NOT EXISTS idx_security_events_dst_ip_trgm
      ON security_events USING gin ("dstIp" gin_trgm_ops)`);
  await p.query(`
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
  //
  // Per-CREATE tolerance (2026-12-30 retention hardening): these CREATEs run
  // in autocommit (no explicit transaction), so tolerance is a plain
  // try/catch per statement + continue — NOT the sweep's SAVEPOINT/ROLLBACK TO
  // machinery (nothing to roll back here). Two error classes are tolerated:
  // 23505 (duplicate_object — a concurrent ensure won the race) and the
  // DEFAULT-constraint violation "updated partition constraint for default
  // partition … would be violated by some row" (SQLSTATE 23514 in real PG;
  // the MESSAGE match is the primary guard regardless of code). Without this,
  // a restart while today's rows sit in DEFAULT aborts the whole loop and
  // leaves tomorrow/day-after uncreated for up to an hour — the exact gap
  // that blocked tier-2's Dec 20+ partitions after the Dec 28 restart.
  try {
    await p.query(`
      CREATE TABLE IF NOT EXISTS security_events_default PARTITION OF security_events DEFAULT`);
    for (let d = 0; d <= 2; d++) {
      const dayStart = utcDayStartMs(Date.now() + d * DAY_MS);
      const name = dailyPartitionName('security_events', dayStart);
      try {
        await p.query(dailyPartitionDDL('security_events', dayStart));
      } catch (err) {
        const code = (err as { code?: string }).code;
        const message = (err as Error).message ?? '';
        if (code === '23505' || /would be violated by some row/.test(message)) {
          // eslint-disable-next-line no-console
          console.warn(`[db] security_events skipped partition ${name}: ${message}`);
          continue;
        }
        throw err; // unexpected — the outer catch contains it (best-effort at boot)
      }
    }
  } catch (err) {
    // Best-effort at boot — the hourly sweep retries maintenance.
    // eslint-disable-next-line no-console
    console.warn('[db] security_events initial partition ensure failed (sweep will retry):', (err as Error).message);
  }
}

/** Default retry schedule for the boot ensure (task 5): 6 attempts — 1 initial
 *  + 5 retries — spanning ~8.5 minutes total wait, enough to cover a
 *  telemetry container starting up to that long after the API. */
export const DEFAULT_ENSURE_DELAYS_MS: readonly number[] = [10_000, 30_000, 60_000, 120_000, 300_000];

/**
 * Boot-time wrapper around {@link ensureSecurityEventsPartitioning} with
 * bounded retries and backoff (2026-12-30 retention hardening, task 5).
 *
 * A slow-starting database used to leave security_events unpartitioned until
 * the hourly retention sweep ran; the wrapper now retries with backoff and —
 * critically — RESOLVES even after the final failure (boot must never die on
 * this): with the sweep's ensure unblocked (task 2), the hourly sweep will
 * complete the conversion. Adds NO new DDL — same statements as the wrapped
 * ensure.
 *
 * `run` is an injectable seam (defaults to this module's own ensure function)
 * so tests can drive the retry loop without module mocking; `sleep` is
 * injectable for the same reason (no fake-timer entanglement).
 */
export async function ensureSecurityEventsPartitioningWithRetry(
  p: Pool,
  opts: EnsureRetryOptions = {},
): Promise<void> {
  const attempts = opts.attempts ?? DEFAULT_ENSURE_DELAYS_MS.length + 1;
  const delaysMs = opts.delaysMs ?? DEFAULT_ENSURE_DELAYS_MS;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const run = opts.run ?? ensureSecurityEventsPartitioning;
  let lastMessage = 'unknown error';
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      await run(p);
      return;
    } catch (err) {
      lastMessage = (err as Error).message ?? String(err);
      // eslint-disable-next-line no-console
      console.warn(
        `[db] security_events partition ensure attempt ${attempt}/${attempts} failed: ${lastMessage}`,
      );
      if (attempt < attempts) {
        await sleep(delaysMs[attempt - 1] ?? delaysMs[delaysMs.length - 1] ?? 0);
      }
    }
  }
  // Boot must never die here: the hourly sweep's ensure (unblocked by task 2)
  // will complete the conversion on its next tick.
  // eslint-disable-next-line no-console
  console.error(
    `[db] security_events partition ensure gave up after ${attempts} attempts (hourly sweep will retry): ${lastMessage}`,
  );
}
