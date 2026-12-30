import type { PostgresTableStat } from '../api/client';

/**
 * Names of core-pool tables that are empty mirrors of tier-2 tables: the core
 * copy holds 0 rows while the same-named tier-2 table holds the real data.
 *
 * The shells exist by design — the core additive schema sync is deliberately
 * unfiltered (see the comment in api/src/schemaBootstrap.ts and the "never
 * drift" note in api/src/db.ts), so tier-2 tables also land on the core
 * instance as empty tables. The Postgres page badges them with a "Tier-2"
 * chip instead of hiding them; a core table with rows, or one whose tier-2
 * counterpart is also empty, is never a mirror.
 */
export function tier2MirrorNames(
  coreTables: PostgresTableStat[],
  tier2Tables: PostgresTableStat[] | undefined
): Set<string> {
  if (!tier2Tables) return new Set();
  const tier2Rows = new Map(tier2Tables.map((t) => [t.name, t.approxRows]));
  const mirrors = new Set<string>();
  for (const t of coreTables) {
    if (t.approxRows === 0 && (tier2Rows.get(t.name) ?? 0) > 0) mirrors.add(t.name);
  }
  return mirrors;
}
