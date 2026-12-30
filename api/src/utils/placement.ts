import { eq } from 'drizzle-orm';
import { db } from '../db';
import * as schema from '../db/schema';

/**
 * Site / layer reference resolution for the documented-hosts and
 * documented-networks write validators — the "Site / layer references — must
 * exist when provided" block was duplicated verbatim in
 * routes/documentedHosts.ts (validateHostInput) and
 * routes/documentedNetworks.ts (validateNetworkInput); one owner now.
 *
 * Semantics are preserved EXACTLY from the inline copies:
 *  - `undefined` / `null` → no-op, resolved id is null (no DB query).
 *  - anything that is not a non-empty string → the per-field
 *    `"<field>" must be a non-empty string or null` error.
 *  - a string that matches no row → `Unknown <field> "<value>"`.
 *  - otherwise the resolved row id.
 *
 * The bulk-route variants in the same two files keep their own inline blocks:
 * they deliver errors via `res.status(400)` and use `undefined` as
 * "field omitted" (PATCH no-op) rather than `null`, so they are a different
 * contract and were deliberately left alone.
 */

export interface PlacementResolution {
  /** Resolved row id, or null when the field was absent/null. */
  id?: string | null;
  /** Error message to report — set when id is absent. */
  error?: string;
}

/**
 * Resolve one placement reference (`siteId` or `layerId`) from a request body,
 * verifying the referenced row exists.
 */
export async function resolveSiteAndLayer(
  body: { siteId?: unknown; layerId?: unknown },
  field: 'siteId' | 'layerId'
): Promise<PlacementResolution> {
  const raw = body[field];
  if (raw === undefined || raw === null) return { id: null };
  if (typeof raw !== 'string' || !raw) return { error: `"${field}" must be a non-empty string or null` };
  if (field === 'siteId') {
    const site = await db.query.sites.findFirst({ where: eq(schema.sites.id, raw) });
    if (!site) return { error: `Unknown siteId "${raw}"` };
    return { id: site.id };
  }
  const layer = await db.query.networkLayers.findFirst({ where: eq(schema.networkLayers.id, raw) });
  if (!layer) return { error: `Unknown layerId "${raw}"` };
  return { id: layer.id };
}
