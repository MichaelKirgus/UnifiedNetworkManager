import { pool, poolTelemetry } from '../db';
import { getEffectiveValues, invalidateSystemSettingsCache } from '../systemSettings';
import { addRepoFile, deleteRepoFile, listRepoFiles } from '../fileRepo';
import { resolveWebFetchProvider, fetchViaWebFetch } from '../webFetchBroker';
import { emitNotification, resolveNotificationsByDedupeKeys } from '../notifications';
import { lookupGeoIp, resetGeoIpCache } from '../utils/geoIp';
import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';

/**
 * GeoIP database worker — keeps the central file repository's active GeoIP
 * database fresh so the Flows page can enrich external IPs with country/city.
 *
 * Cadence mirrors ntpReferences: a fixed 30 s beat + a settings-driven due
 * check (`geoipFetchIntervalHours`, default 720 h = monthly — GeoLite2 ships
 * monthly updates). Each cycle:
 *   1. resolve the effective download URL (source preset or custom override),
 *   2. fetch it THROUGH the web-fetch plugin (capability `webFetch`) — the API
 *      itself never opens an outbound internet connection; proxies/egress live
 *      in that plugin's network segment,
 *   3. store the bytes in the central file repository under category 'geoip'
 *      (content-addressed dedupe: unchanged content = no new row),
 *   4. point `geoipActiveFileId` at the stored file and — when enabled — prune
 *      superseded GeoIP files from the repo.
 *
 * The lookup engine (utils/geoIp.ts) reads `geoipActiveFileId` on demand; a
 * failed cycle never clears it, so lookups keep working off the last good
 * database until the next success.
 */

const BEAT_MS = 30_000; // fixed timer beat — the effective interval comes from settings

/**
 * Download URL presets per source (customUrl always wins when set). Sources
 * that need credentials or a non-stable download link return null — the user
 * pastes their full URL into geoipCustomUrl; failing clearly beats a
 * guaranteed-403 fetch on every cycle.
 */
export function geoipPresetUrl(source: string): string | null {
  switch (source) {
    case 'maxmind':
      return null; // license key in the query string → must be provided via geoipCustomUrl
    case 'dpip':
      return null; // free CSV is linked from a download page, no stable direct URL → customUrl
    case 'ip2location-lite':
      return 'https://lite.ip2location.com/download/geoip-lite-ipv4.zip';
    case 'ipinfo':
      return 'https://mmdb.ipinfo.io/mmdb-lite-v1.mmdb';
    default:
      return null;
  }
}

interface GeoipStatus {
  lastAttemptAt: string | null;
  lastSuccessAt: string | null;
  lastError: string;
}

/** Reads the worker-managed status rows (plain key/value, not user settings). */
async function readStatus(): Promise<GeoipStatus> {
  const out: GeoipStatus = { lastAttemptAt: null, lastSuccessAt: null, lastError: '' };
  try {
    const res = await pool.query(
      `SELECT "key", value FROM system_settings WHERE "key" IN ('geoipLastAttemptAt','geoipLastSuccessAt','geoipLastError')`
    );
    for (const row of res.rows) {
      if (row.key === 'geoipLastAttemptAt') out.lastAttemptAt = String(row.value);
      else if (row.key === 'geoipLastSuccessAt') out.lastSuccessAt = String(row.value);
      else if (row.key === 'geoipLastError') out.lastError = String(row.value);
    }
  } catch { /* table hiccup — treat as fresh */ }
  return out;
}

/** Persists one worker-managed status key (same upsert shape as settings writes). */
async function writeStatusKey(key: string, value: string): Promise<void> {
  await pool.query(
    `INSERT INTO system_settings ("key", value, "updatedAt") VALUES ($1, $2, $3)
     ON CONFLICT ("key") DO UPDATE SET value = EXCLUDED.value, "updatedAt" = EXCLUDED."updatedAt"`,
    [key, value, new Date().toISOString()]
  );
}

/** Persists the active-file pointer (the lookup engine reads this). */
async function setActiveFileId(fileId: string): Promise<void> {
  await writeStatusKey('geoipActiveFileId', fileId);
  invalidateSystemSettingsCache(); // the pointer is a registry entry — bust its cache too
}

/**
 * Resolves the effective download URL for the current settings. Returns null
 * when no usable source is configured (e.g. maxmind without a license key).
 */
export function resolveGeoipUrl(values: Record<string, string | number | boolean>): { url: string; name: string } | null {
  const custom = String(values.geoipCustomUrl ?? '').trim();
  if (custom) return { url: custom, name: 'custom' };

  const source = String(values.geoipSource ?? 'maxmind');
  const preset = geoipPresetUrl(source);
  if (!preset) return null; // needs credentials / no stable direct URL → customUrl required
  return { url: preset, name: source };
}

/** Derives a human-readable file name from the URL (+ extracted member). */
function fileNameFor(url: string, extractedFrom?: string): string {
  const base = extractedFrom ?? (() => {
    try {
      const u = new URL(url);
      const last = decodeURIComponent(u.pathname.split('/').filter(Boolean).pop() ?? 'geoip');
      return last.length > 0 ? last : 'geoip';
    } catch {
      return 'geoip';
    }
  })();
  // Strip query junk, keep it short + safe (addRepoFile sanitizes anyway).
  const clean = base.replace(/[^\w.\-]+/g, '-').slice(0, 120);
  const date = new Date().toISOString().slice(0, 10);
  return `geoip-${clean}-${date}`;
}

/** Prunes superseded GeoIP files (keeps only the active one). */
async function pruneOldFiles(activeFileId: string): Promise<void> {
  const all = await listRepoFiles('geoip');
  const stale = all.filter((f) => f.id !== activeFileId);
  for (const f of stale) {
    try {
      await deleteRepoFile(f.id);
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn(`[geoip] failed to prune old file ${f.name}:`, (err as Error).message);
    }
  }
}

/** One fetch cycle. Never throws — failures land in status + a notification. */
export async function geoipCycle(): Promise<void> {
  const values = await getEffectiveValues();
  if (!values.geoipEnabled) return; // master switch off — no cycles, no noise

  const nowIso = new Date().toISOString();
  await writeStatusKey('geoipLastAttemptAt', nowIso);

  const resolved = resolveGeoipUrl(values as Record<string, string | number | boolean>);
  if (!resolved) {
    const msg = 'No download URL configured — set a custom URL (e.g. the MaxMind link with your license key) or pick another source';
    await writeStatusKey('geoipLastError', msg);
    // eslint-disable-next-line no-console
    console.warn(`[geoip] ${msg}`);
    return;
  }

  const provider = await resolveWebFetchProvider();
  if (!provider) {
    const msg = 'No web-fetch plugin is registered/online — start the web-fetch-plugin service (or another plugin with capability `webFetch`)';
    await writeStatusKey('geoipLastError', msg);
    // eslint-disable-next-line no-console
    console.warn(`[geoip] ${msg}`);
    return;
  }

  try {
    const proxyUrl = String(values.webFetchProxyUrl ?? '').trim() || undefined;
    const timeoutMs = Number(values.webFetchTimeoutMs) || 120_000;
    const maxBytes = Number(values.webFetchMaxBytes) || 536_870_912;
    const authHeader = String(values.geoipAuthHeader ?? '').trim();

    // Parse "Name: value" into a header map (single header supported).
    const headers: Record<string, string> = {};
    if (authHeader) {
      const idx = authHeader.indexOf(':');
      if (idx > 0) headers[authHeader.slice(0, idx).trim()] = authHeader.slice(idx + 1).trim();
    }

    // eslint-disable-next-line no-console
    console.log(`[geoip] fetching ${resolved.url} via ${provider.name}`);
    // extract:'none' — store the bytes EXACTLY as delivered (plain CSV, MMDB,
    // .csv.gz or a multi-member archive). The lookup engine (utils/geoIp.ts)
    // auto-detects and parses every supported format itself, including
    // gunzipping single-file gzip and joining MaxMind's multi-file Country
    // bundle; extracting here would only lose information (e.g. which member
    // a zip came from) and break the raw-bundle feeds.
    const { bytes, result } = await fetchViaWebFetch(provider, {
      url: resolved.url,
      proxyUrl,
      timeoutMs,
      maxBytes,
      extract: 'none',
      headers,
    });

    // Store in the central file repository (category 'geoip'). Identical
    // content dedupes to the existing row — a no-op refresh costs nothing.
    const name = fileNameFor(resolved.url, result.extractedFrom);
    const { entry } = await addRepoFile({ data: bytes, name, category: 'geoip', tags: ['geoip'], uploadedBy: 'plugin' });

    await setActiveFileId(entry.id);
    // This process's lookup engine must see the new pointer immediately — drop
    // its loaded DB + caches (other replicas follow within their snapshot TTL).
    resetGeoIpCache();
    await writeStatusKey('geoipLastSuccessAt', new Date().toISOString());
    await writeStatusKey('geoipLastError', '');
    // eslint-disable-next-line no-console
    console.log(`[geoip] stored ${entry.name} (${result.sizeBytes} bytes, sha256 ${result.sha256.slice(0, 12)}…)`);

    if (values.geoipDeleteOldFiles) await pruneOldFiles(entry.id);

    // Healthy — clear any live geoip condition.
    await resolveNotificationsByDedupeKeys(['geoip-fetch-failed']);
  } catch (err) {
    const msg = (err as Error).message?.slice(0, 500) ?? String(err);
    await writeStatusKey('geoipLastError', msg);
    // eslint-disable-next-line no-console
    console.error(`[geoip] fetch cycle failed:`, msg);

    // One live notification per failure condition (dedupe key keeps it stable).
    const status = await readStatus();
    if (!status.lastSuccessAt) {
      await emitNotification({
        severity: 'warning',
        source: 'system',
        title: 'GeoIP database not available',
        message: `No GeoIP database has ever been fetched successfully — Flows location lookups are disabled. Last error: ${msg}`,
        dedupeKey: 'geoip-fetch-failed',
      });
    } else {
      await emitNotification({
        severity: 'warning',
        source: 'system',
        title: 'GeoIP refresh failed (serving last good database)',
        message: `The periodic GeoIP download failed — lookups keep using the previously stored file. Last error: ${msg}`,
        dedupeKey: 'geoip-fetch-failed',
      });
    }
  }
}

/** Max pending ROWS scanned per tier/direction in one backfill pass (index-only, stops at LIMIT). Default — overridable via setting `geoipBackfillBatchLimit` (v0.19.4; keep in sync with systemSettings.ts). */
const GEO_BACKFILL_BATCH = 2_000;

/** Max IPs per single UPDATE statement — keeps each write-back a bounded, index-driven job. Default — overridable via setting `geoipBackfillChunkSize` (v0.19.4; keep in sync with systemSettings.ts). */
const GEO_BACKFILL_CHUNK = 100;

/** Default row budget per beat when geoipBackfillMaxRowsPerBeat is unset/invalid. */
const GEO_BACKFILL_ROW_BUDGET_DEFAULT = 50_000;

/** Hard ceiling for one backfill UPDATE — even a hot IP with years of history cannot pin a backend indefinitely. Default — overridable via setting `geoipBackfillStatementTimeoutMs` (v0.19.4; keep in sync with systemSettings.ts). */
const GEO_BACKFILL_STATEMENT_TIMEOUT_MS = 600_000;

/**
 * Hard ceiling for the pending-IP discovery scan. An index-only LIMIT scan is
 * milliseconds; anything slower means lock contention or a missing index, and
 * must fail fast + retry next beat instead of pinning a backend for minutes
 * (the 2026-12 zombie-scan incident — three 12-minute scans sat in
 * pg_stat_activity after their owning process died). Default — overridable via
 * setting `geoipBackfillDiscoveryTimeoutMs` (v0.19.4; keep in sync with systemSettings.ts).
 */
const GEO_BACKFILL_DISCOVERY_TIMEOUT_MS = 60_000;

/** Coerces a settings value to a positive integer, or undefined → the caller falls back to its built-in default. */
function positiveInt(v: unknown): number | undefined {
  const n = Math.floor(Number(v));
  return Number.isFinite(n) && n > 0 ? n : undefined;
}

/** Splits resolved (ip, code) pairs into write chunks of at most `size` entries. */
export function chunkCodes(codes: Array<[string, string]>, size: number): Array<Array<[string, string]>> {
  const out: Array<Array<[string, string]>> = [];
  for (let i = 0; i < codes.length; i += size) out.push(codes.slice(i, i + size));
  return out;
}

/** Builds the `VALUES ($1::inet, $2), …` list + bind params for one chunk. */
function buildValuesSql(chunk: Array<[string, string]>): { sql: string; params: unknown[] } {
  const params: unknown[] = [];
  let p = 1;
  const sql = chunk.map(([ip, code]) => {
    params.push(ip, code);
    return `($${p++}::inet, $${p++})`;
  }).join(', ');
  return { sql, params };
}

/**
 * Fills the stored "srcCountryCode"/"dstCountryCode" columns on flow aggregate
 * rows that predate the active database (or were rolled before it loaded). Runs
 * on every beat while a database is active:
 *   - pending IPs are discovered via the partial indexes (index-only scan, so no
 *     BRIN windowed-query flakiness),
 *   - each IP is resolved through the cached lookup engine (in-memory read),
 *   - only FOUND codes are written back; genuinely-absent IPs stay NULL and cost
 *     one cheap re-check per beat until a fuller database arrives.
 *
 * Load control (post v0.19.0 incident — first active database in a deployment
 * with months of history turned this into an unbounded UPDATE swarm):
 *   - write-backs run in chunks of ≤ GEO_BACKFILL_CHUNK IPs, each on its own
 *     transaction with a statement timeout, so no single statement can pin a
 *     backend indefinitely,
 *   - a per-beat row budget (`geoipBackfillMaxRowsPerBeat`, default 50k) caps
 *     total writes; leftover work is re-discovered by the partial index on
 *     later beats, so a large backlog drains steadily instead of saturating the
 *     database in one go. Set the budget to 0 to pause the historical drain
 *     (newly-rolled flows are enriched at roll time regardless).
 * Never throws — the fetch cycle is unaffected if this fails, and it no-ops
 * when no database has been fetched.
 */
export async function backfillStoredGeo(): Promise<void> {
  const values = await getEffectiveValues();
  if (!values.geoipEnabled) return;
  if (!String(values.geoipActiveFileId ?? '').trim()) return; // no DB yet — nothing to fill with

  const budgetRaw = Number(values.geoipBackfillMaxRowsPerBeat);
  const rowBudget = Number.isFinite(budgetRaw) && budgetRaw >= 0 ? Math.floor(budgetRaw) : GEO_BACKFILL_ROW_BUDGET_DEFAULT;
  // v0.19.4 — the remaining backfill limits are settings-configurable too
  // (defaults = the built-in constants above, so a default deployment is unchanged).
  const discoveryTimeoutMs = positiveInt(values.geoipBackfillDiscoveryTimeoutMs) ?? GEO_BACKFILL_DISCOVERY_TIMEOUT_MS;
  const statementTimeoutMs = positiveInt(values.geoipBackfillStatementTimeoutMs) ?? GEO_BACKFILL_STATEMENT_TIMEOUT_MS;
  const batchLimit = positiveInt(values.geoipBackfillBatchLimit) ?? GEO_BACKFILL_BATCH;
  const chunkSize = positiveInt(values.geoipBackfillChunkSize) ?? GEO_BACKFILL_CHUNK;
  let remaining = rowBudget;

  for (const table of ['flow_agg_5m', 'flow_agg_1h'] as const) {
    for (const dir of ['src', 'dst'] as const) {
      if (remaining <= 0) break; // budget exhausted — later beats pick the rest up
      const ipCol = `${dir}Ip`;
      const classCol = `${dir}Class`;
      const codeCol = `${dir}CountryCode`;
      try {
        // External IPs still missing a country — served by the partial index
        // idx_flow_agg_*_${dir}_geo_pending. Deliberately NO DISTINCT (v0.19.x
        // had it): with LIMIT, DISTINCT forces Postgres to materialize EVERY
        // matching row before it can return the first batch — minutes on large
        // fleets, and the direct cause of the 2026-12 zombie-scan incident. A
        // plain column select is an index-only scan that stops at LIMIT; the
        // duplicates it can return are deduped below (cached lookup + the
        // budget-capped UPDATE make repeats free). The statement timeout is
        // defense in depth: a slow discovery must fail fast and retry next
        // beat, never pin a backend for minutes.
        const client = await poolTelemetry.connect();
        let pendingRows: Array<{ ip: string }>;
        try {
          await client.query('BEGIN');
          await client.query(`SET LOCAL statement_timeout = ${discoveryTimeoutMs}`);
          const res = await client.query(
            `SELECT "${ipCol}" AS ip FROM ${table} WHERE "${classCol}" = 'internet' AND "${codeCol}" IS NULL LIMIT $1`,
            [batchLimit]
          );
          await client.query('COMMIT');
          pendingRows = res.rows;
        } catch (err) {
          await client.query('ROLLBACK').catch(() => {});
          throw err;
        } finally {
          client.release();
        }
        if (!pendingRows.length) continue;

        // Resolve each DISTINCT IP through the cached engine (in-memory, never throws).
        const codes: Array<[string, string]> = [];
        const seenIps = new Set<string>();
        for (const r of pendingRows) {
          const ip = String(r.ip);
          if (seenIps.has(ip)) continue; // plain scan can repeat an IP across rows
          seenIps.add(ip);
          const geo = await lookupGeoIp(ip);
          if (geo?.countryCode) codes.push([ip, geo.countryCode]);
        }
        if (!codes.length) continue; // nothing found this pass — retry next beat

        // Write back in bounded chunks: VALUES join on the IP, one statement per
        // chunk (bind params stay far under Postgres's 65535 cap), each with its
        // own transaction + statement timeout. Shrink the last chunk to the
        // remaining budget so small budgets stay proportionally gentle.
        let updated = 0;
        for (const chunk of chunkCodes(codes, Math.max(1, Math.min(chunkSize, remaining)))) {
          if (remaining <= 0) break;
          const client = await poolTelemetry.connect();
          try {
            await client.query('BEGIN');
            await client.query(`SET LOCAL statement_timeout = ${statementTimeoutMs}`);
            const { sql, params } = buildValuesSql(chunk);
            const res = await client.query(
              `UPDATE ${table} t SET "${codeCol}" = v.code
               FROM (VALUES ${sql}) AS v(ip, code)
               WHERE t."${ipCol}" = v.ip AND t."${classCol}" = 'internet' AND t."${codeCol}" IS NULL`,
              params
            );
            await client.query('COMMIT');
            const n = res.rowCount ?? 0;
            updated += n;
            remaining -= n;
          } catch (err) {
            await client.query('ROLLBACK').catch(() => {});
            throw err;
          } finally {
            client.release();
          }
        }
        if (updated > 0) {
          // eslint-disable-next-line no-console
          console.log(`[geoip] backfilled ${updated} row(s) in ${table}.${codeCol}`);
        }
      } catch (err) {
        // eslint-disable-next-line no-console
        console.warn(`[geoip] stored-geo backfill failed for ${table}.${codeCol}:`, (err as Error).message);
      }
    }
  }
}

/**
 * Starts the geoip worker loop. Must be called only after the API has bound its
 * port (same rule as every other worker — see index.ts app.listen).
 */
export function startGeoIpWorker(): () => void {
  initWorker('geoip', LEADER_KEYS.geoip);
  // eslint-disable-next-line no-console
  console.log('[geoip] worker started');

  let lastCycleAt = 0;
  const beat = async (): Promise<void> => {
    const values = await getEffectiveValues();
    if (!values.geoipEnabled) return;
    // The FETCH is interval-gated (monthly by default); the stored-geo backfill
    // below runs every beat so newly-rolled rows + pre-existing history fill in.
    const intervalMs = (Number(values.geoipFetchIntervalHours) || 720) * 3_600_000;
    if (Date.now() - lastCycleAt >= intervalMs) { // fetch due — settings may have been raised mid-flight
      lastCycleAt = Date.now();
      await geoipCycle();
    }
    await backfillStoredGeo();
  };

  // In-flight guard: a beat that outlives BEAT_MS (e.g. the backfill draining a
  // large history backlog) must not pile up overlapping copies of itself — that
  // pile-up is exactly what saturated prod in the v0.19.0 incident. Ticks that
  // land while a beat is still running are skipped; pending work is re-discovered
  // via the partial index on the next tick, so nothing is lost.
  let beatInFlight = false;
  const runBeat = (): Promise<unknown> => {
    if (beatInFlight) return Promise.resolve(); // a beat is already running — don't stack
    beatInFlight = true;
    return trackBeat('geoip', beat).finally(() => {
      beatInFlight = false;
    });
  };

  void runBeat().catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[geoip] beat failed:', err);
  }); // initial cycle (fetch due on first start — lastCycleAt = 0)

  const timer = setInterval(() => {
    void runBeat().catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[geoip] beat failed:', err);
    });
  }, BEAT_MS);

  registerWorkerTrigger('geoip', () => runBeat(), BEAT_MS);

  return () => {
    unregisterWorkerTrigger('geoip');
    clearInterval(timer);
  };
}
