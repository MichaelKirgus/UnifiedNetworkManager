/**
 * Structural gate for the flows IP-history feature: the aggregate tiers must
 * carry per-IP lookup indexes. GET /v1/flows/ip-history filters
 * ("srcIp" = $x OR "dstIp" = $x) over a bucket range — without an
 * (ip, bucket) btree on each side of each tier, every search seq-scans the
 * whole time range (the tiers only have BRIN-on-bucket + device-id btrees).
 *
 * Same pattern as db.radpostauthIndex.test.ts: parse the source and assert the
 * exact statements — flow tables are raw DDL (db/tier2Ddl.ts, shared by the
 * core and tier-2 bootstraps since the telemetry split), not drizzle, so there
 * is no catalog to query in a unit test.
 */
import { readFileSync } from 'fs';
import { join } from 'path';

const src = readFileSync(join(__dirname, 'db', 'tier2Ddl.ts'), 'utf8');

// [index name, table, column list] — IP column first (equality), bucket second
// (serves the range predicate and the ORDER BY bucket DESC of the route).
const EXPECTED: [string, string, string][] = [
  ['idx_flow_agg_5m_src_ip_bucket', 'flow_agg_5m', '"srcIp", bucket'],
  ['idx_flow_agg_5m_dst_ip_bucket', 'flow_agg_5m', '"dstIp", bucket'],
  ['idx_flow_agg_1h_src_ip_bucket', 'flow_agg_1h', '"srcIp", bucket'],
  ['idx_flow_agg_1h_dst_ip_bucket', 'flow_agg_1h', '"dstIp", bucket'],
];

test('flow aggregate tiers carry per-IP (ip, bucket) lookup indexes', () => {
  // This repo's @types/jest has no two-arg expect(actual, message) — collect
  // the missing statements and assert the list is empty, so a failure names
  // exactly which index is absent.
  const missing = EXPECTED
    .filter(([name, table, cols]) => !src.includes(`CREATE INDEX IF NOT EXISTS ${name} ON ${table} (${cols})`))
    .map(([name]) => name);
  expect(missing).toEqual([]);
});