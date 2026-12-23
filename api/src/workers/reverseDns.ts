/**
 * Reverse-DNS backfill worker (leader-gated, key 9024).
 *
 * The 5-min rollup (workers/flows.ts) already PTR-enriches NEW tuples as they
 * land — this worker covers what the rollup cannot:
 *   - pre-existing history rows rolled up before rDNS was enabled/configured,
 *   - overflow beyond the rollup's per-tick batch limit on high-churn networks.
 *
 * Each beat (60 s) selects up to `rdnsBatchLimit` DISTINCT unresolved endpoint
 * IPs from flow_agg_5m (per scope: 'external' uses the pending partial indexes
 * — index-only scan; 'all' falls back to a windowed BRIN scan over the last 7
 * days), resolves them through utils/reverseDns.ts (persistent per-ADDRESS
 * cache, so already-known IPs cost one indexed lookup and no wire traffic),
 * and writes the POSITIVE results back into recent history (bounded by
 * rdnsBackfillWindowDays — new rows are enriched live by the rollup). Negative
 * results are only cached — a row whose IP has no PTR record stays hostname-less
 * by design.
 *
 * The flow_agg_1h tier is NOT backfilled directly: new hours inherit hostnames
 * via MAX() from the 5m tier, and top-talkers falls back to one live (cached)
 * lookup for older hourly rows — keeping this worker's write volume bounded.
 */

import { poolTelemetry } from '../db';
import { getEffectiveValues } from '../systemSettings';
import { parseRdnsConfig, pruneRdnsCache, resolveHostnames } from '../utils/reverseDns';
import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';

const BEAT_MS = 60_000; // fixed beat — the per-beat work is budget-capped in settings
/** 'all'-scope window bound (no partial index covers internal rows). */
const ALL_SCOPE_WINDOW_MS = 7 * 86_400_000;
/** Cache pruning cadence — far beyond any TTL, so growth stays bounded. */
const PRUNE_INTERVAL_MS = 3_600_000;
/**
 * Statement timeout for the history write-back (v0.19.3). Each write-back
 * CHUNK transaction (see WRITE_BACK_CHUNK_IPS) runs under this timeout: a
 * stalled chunk must not pin a backend forever. On timeout the chunk rolls
 * back and the beat retries it (and only it) on a later minute; the `IS NULL`
 * guard makes every retry idempotent and completed chunks persist.
 */
const WRITE_BACK_TIMEOUT_MS = 300_000; // default — overridable via setting `rdnsWriteBackTimeoutMs` (v0.19.4; keep in sync with systemSettings.ts)
/**
 * IPs per write-back transaction (fix 4). The old single UPDATE ... FROM
 * unnest(...) join over the whole backfill window ran 233 s on a 114 GB
 * prod table — one statement, one transaction: it held locks for minutes,
 * threatened the 300 s timeout (a timeout rolled back EVERYTHING and the
 * next beat started from zero — starvation), and let the planner pick a
 * full-window scan. Now the write-back is per-IP equality UPDATEs (only an
 * index seek is plannable — no join) grouped into transactions of this size:
 * each statement is bounded, a timeout loses only one group, and commits
 * stay small. Pinned by reverseDns.worker.test.ts — changing it is deliberate.
 */
export const WRITE_BACK_CHUNK_IPS = 20;

let lastPruneAt = 0;
/** Overlap guard — a slow beat must not pile up unbounded concurrent scans. */
let busy = false;

/** One beat: resolve + write back one budget-sized batch of pending IPs. */
async function reverseDnsBeat(): Promise<void> {
  if (busy) return; // previous beat still running — skip this tick
  busy = true;
  try {
    await runReverseDnsBeat();
  } finally {
    busy = false;
  }
}

async function runReverseDnsBeat(): Promise<void> {
  const values = await getEffectiveValues();
  if (values.rdnsEnabled !== true) return; // master switch off — no work at all

  const cfg = parseRdnsConfig(values);
  const budget = Math.min(Math.max(Number(values.rdnsBatchLimit) || 200, 10), 5_000);
  const scopeAll = String(values.rdnsScope ?? 'external') === 'all';

  // Hourly cache prune — keeps reverse_dns_cache bounded (4× max TTL retention).
  if (Date.now() - lastPruneAt >= PRUNE_INTERVAL_MS) {
    lastPruneAt = Date.now();
    try {
      const pruned = await pruneRdnsCache(cfg);
      if (pruned > 0) console.log(`[reverse-dns] pruned ${pruned} stale cache row(s)`);
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn('[reverse-dns] cache prune failed:', (err as Error).message);
    }
  }

  const dirs = [
    { ipCol: 'srcIp', classCol: 'srcClass', hostCol: 'srcHostname', sourceCol: 'srcHostnameSource' },
    { ipCol: 'dstIp', classCol: 'dstClass', hostCol: 'dstHostname', sourceCol: 'dstHostnameSource' },
  ] as const;

  // external scope → the pending partial index; all scope → windowed BRIN scan
  // over the recent 7 days. NO DISTINCT / no ::text cast — both would force a
  // full pass over every matching row before LIMIT can apply (minutes on large
  // networks). Plain column select = index-only scan that stops at LIMIT;
  // duplicates are harmless (candidates is a Set, resolveHostnames dedupes and
  // the per-IP cache makes repeats one indexed lookup).
  const windowFromIso = new Date(Date.now() - ALL_SCOPE_WINDOW_MS).toISOString();
  const candidates = new Set<string>();
  for (const d of dirs) {
    const sql = scopeAll
      ? `SELECT "${d.ipCol}" AS ip FROM flow_agg_5m WHERE "${d.hostCol}" IS NULL AND bucket >= $1 LIMIT $2`
      : `SELECT "${d.ipCol}" AS ip FROM flow_agg_5m WHERE "${d.classCol}" = 'internet' AND "${d.hostCol}" IS NULL LIMIT $1`;
    let res;
    try {
      res = scopeAll
        ? await poolTelemetry.query<{ ip: string }>(sql, [windowFromIso, budget])
        : await poolTelemetry.query<{ ip: string }>(sql, [budget]);
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn(`[reverse-dns] pending scan failed for ${d.ipCol}:`, (err as Error).message);
      continue;
    }
    for (const r of res.rows) candidates.add(String(r.ip));
  }

  if (candidates.size === 0) return; // nothing pending — steady state

  const names = await resolveHostnames([...candidates], budget);
  const positives: Array<{ ip: string; hostname: string }> = [];
  for (const [ip, hostname] of names) {
    if (hostname) positives.push({ ip, hostname });
  }
  if (positives.length === 0) return; // all negatives — cached, rows stay nameless

  const ips = positives.map((p) => p.ip);
  const hostnames = positives.map((p) => p.hostname);
  // Write-back is bounded to the recent window (rdnsBackfillWindowDays): new
  // rows are enriched live by the rollup, so only history from before rDNS was
  // enabled needs backfilling — and an unbounded UPDATE across every weekly
  // partition is what made beats take an hour+ on large fleets.
  const windowDays = Number(values.rdnsBackfillWindowDays) || 7;
  // v0.19.4 — write-back timeout is settings-configurable; invalid/missing → built-in default.
  const wbtRaw = Number(values.rdnsWriteBackTimeoutMs);
  const writeBackTimeoutMs = Number.isFinite(wbtRaw) && wbtRaw > 0 ? Math.floor(wbtRaw) : WRITE_BACK_TIMEOUT_MS;
  const backfillFromIso = new Date(Date.now() - windowDays * 86_400_000).toISOString();
  let written = 0;
  for (const d of dirs) {
    const scopeClause = scopeAll ? '' : `AND "${d.classCol}" = 'internet'`;
    // fix 4 — CHUNKED write-back (see WRITE_BACK_CHUNK_IPS): per-IP equality
    // UPDATEs grouped into transactions. A failed/timed-out chunk rolls back
    // only itself — completed chunks persist and the next beat retries just
    // the remainder (the IS NULL guard makes every retry idempotent).
    for (let start = 0; start < ips.length; start += WRITE_BACK_CHUNK_IPS) {
      const chunkIps = ips.slice(start, start + WRITE_BACK_CHUNK_IPS);
      const chunkHosts = hostnames.slice(start, start + WRITE_BACK_CHUNK_IPS);
      // v0.19.3: explicit transaction + statement timeout — a stalled write-back
      // must not pin a backend forever (see WRITE_BACK_TIMEOUT_MS).
      let client: import('pg').PoolClient;
      try {
        client = await poolTelemetry.connect(); // bounded wait — fails fast when the pool is exhausted
      } catch (err) {
        // Pool exhausted — the remaining chunks would fail identically; skip
        // this direction's rest and let a later beat retry (idempotent).
        // eslint-disable-next-line no-console
        console.warn(`[reverse-dns] write-back chunk at ${d.ipCol}[${start}] skipped (pool unavailable):`, (err as Error).message);
        break;
      }
      try {
        await client.query('BEGIN');
        await client.query(`SET LOCAL statement_timeout = ${writeBackTimeoutMs}`);
        for (let i = 0; i < chunkIps.length; i++) {
          const res = await client.query(
            `UPDATE flow_agg_5m SET "${d.hostCol}" = $2, "${d.sourceCol}" = 'reverse-dns'
             WHERE "${d.ipCol}" = $1::inet AND "${d.hostCol}" IS NULL ${scopeClause}
               AND bucket >= $3`,
            [chunkIps[i], chunkHosts[i], backfillFromIso],
          );
          written += Number(res.rowCount ?? 0);
        }
        await client.query('COMMIT');
      } catch (err) {
        try { await client.query('ROLLBACK'); } catch { /* connection already unusable */ }
        // Only THIS chunk is lost — log and carry on with the next one.
        // eslint-disable-next-line no-console
        console.warn(`[reverse-dns] write-back chunk failed for ${d.ipCol}[${start}..${start + chunkIps.length}):`, (err as Error).message);
      } finally {
        client.release();
      }
    }
  }
  if (written > 0) {
    // eslint-disable-next-line no-console
    console.log(`[reverse-dns] backfilled ${written} row(s) from ${positives.length} resolved IP(s)`);
  }
}

/**
 * Starts the reverse-DNS backfill loop. Must be called only after the API has
 * bound its port (same rule as every other worker — see index.ts app.listen).
 */
export function startReverseDnsWorker(): () => void {
  initWorker('reverseDns', LEADER_KEYS.reverseDns);
  // eslint-disable-next-line no-console
  console.log('[reverse-dns] worker started');

  void trackBeat('reverseDns', reverseDnsBeat).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[reverse-dns] initial beat failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('reverseDns', reverseDnsBeat).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[reverse-dns] backfill beat failed:', err);
    });
  }, BEAT_MS);

  registerWorkerTrigger('reverseDns', () => trackBeat('reverseDns', reverseDnsBeat), BEAT_MS);

  return () => {
    unregisterWorkerTrigger('reverseDns');
    clearInterval(timer);
  };
}
