/**
 * Dataset-inventory collection for /monitoring — pool.dataset.query.
 *
 * Why this lives in its own module (pure logic, unit-tested in
 * datasetQuery.test.ts, no server side effects):
 *
 * 1. The unfiltered query (no options) makes the middleware fetch the default
 *    property set per dataset (~25 properties: BASE_PROPS + per-type extras +
 *    encryption), and on 26.2+/27.x the ZFS-tiering hook ALSO runs per
 *    FILESYSTEM row (special-vdev check + 3-property read + zfstierd job
 *    lookup — middlewared/plugins/zfs/tier.py). On large degraded pools that
 *    can exceed this call's 20 s budget and drop the ENTIRE dataset tree from
 *    the Storage page (observed on TrueNAS 27.0.1: DATA01/* vanished while
 *    pool rows and boot-environment rows survived).
 *
 * 2. Requesting an explicit property subset via query-options.extra.properties
 *    makes the middleware fetch exactly those properties and nothing else
 *    (the mechanism exists in both 25.10 and 27.x; unknown names are silently
 *    skipped, so older releases simply keep their default fetch — safe either
 *    way). The subset below is everything parseDataset (index.ts) and the
 *    share/mountpoint resolver consume. `state` is deliberately absent: the
 *    middleware never emits it (verified — dataset rows report status
 *    'unknown' on every release), and user properties are opted out via
 *    retrieve_user_props=false.
 *
 * 3. retrieve_children must stay at the middleware default (true): for
 *    unfiltered queries the middleware only recurses into child datasets when
 *    retrieve_children OR filters are set — setting it false would silently
 *    drop every non-root dataset, the exact bug this module exists to fix.
 *
 * Retry semantics (deliberately the OPPOSITE of inventoryCall): a timeout
 * consumes the whole budget, so retrying in the same poll would blow the
 * API's 30 s /monitoring ceiling — surface it instead (the API's
 * delete-on-absent guard keeps stored rows alive; the next inventory poll
 * retries naturally). Fast failures (connection reset, RPC error, malformed
 * response) get ONE retry with a reduced budget so a transient blip doesn't
 * cost a full 15-minute inventory window.
 */
import { TruenasRpcError } from './client/truenasClient';
import type { TruenasClient, TruenasCredentials } from './client/truenasClient';

/**
 * Property subset requested via query-options.extra.properties — everything
 * parseDataset and the mountpoint resolver read. Size properties arrive with
 * parsed bytes AND the human-readable string; the `*Parsed` variants in row
 * `extra` come from the same fetch (normalize_zfs_properties returns
 * {parsed, value, ...} per property) — no extra property names needed.
 */
export const DATASET_QUERY_PROPS: readonly string[] = [
  'mountpoint', 'referenced', 'used', 'volsize', 'quota', 'reservation',
  'usedbydataset', 'usedbychildren', 'usedbysnapshots',
  'compression', 'compressratio', 'mounted', 'readonly', 'atime',
  'sync', 'xattr', 'creation', 'origin',
];

/** First-attempt budget — generous, because big pools legitimately take time;
 * the API worker's /monitoring timeout (30 s) covers this plus the rest of
 * the parallel batch. */
const FIRST_BUDGET_MS = 20_000;
/** Retry budget after a fast failure — small enough that first + retry stays
 * comfortably inside the 30 s ceiling even when the first attempt burned most
 * of its budget without tripping the timeout detector. */
const RETRY_BUDGET_MS = 10_000;

export interface DatasetQueryResult {
  /** Raw pool.dataset.query rows. Empty when collection failed — consumers
   * distinguish success from failure via `error`, never via rows.length. */
  rows: Record<string, unknown>[];
  /** Failure message when collection failed; null on success. Surfaced by the
   * poll as metrics['storage.datasetInventoryError'] so the API keeps stored
   * dataset rows alive instead of treating the absent rows as deletions. */
  error: string | null;
}

/** Builds the pool.dataset.query params (filters, options). Exported so the
 * on-demand mountpoint resolver (index.ts) uses the IDENTICAL call shape. */
export function buildDatasetQueryParams(): unknown[] {
  return [
    // No server-side filters — filter formats are version-sensitive (same
    // reasoning as resolveDatasetMountpoint); match by name client-side.
    [],
    {
      extra: {
        properties: [...DATASET_QUERY_PROPS],
        retrieve_user_props: false,
      },
    },
  ];
}

function msgOf(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * Collects the full dataset inventory. NEVER rejects: failures come back as
 * `{ rows: [], error }` so the batch's allSettled slot stays fulfilled and the
 * caller gets a clean error channel for surfacing.
 */
export async function collectDatasetInventory(
  client: TruenasClient,
  creds: TruenasCredentials | undefined,
): Promise<DatasetQueryResult> {
  const params = buildDatasetQueryParams();
  const attempt = async (timeoutMs: number): Promise<Record<string, unknown>[]> => {
    const raw = await client.call<unknown>('pool.dataset.query', params, creds, timeoutMs);
    if (!Array.isArray(raw)) {
      throw new Error(`pool.dataset.query returned non-array (${raw === null ? 'null' : typeof raw})`);
    }
    return raw as Record<string, unknown>[];
  };
  try {
    return { rows: await attempt(FIRST_BUDGET_MS), error: null };
  } catch (e) {
    const first = msgOf(e);
    // Timeout/unresponsive: the budget is spent — do NOT retry inside the same
    // poll (would blow the API's 30 s ceiling). Same detector as
    // inventoryCall so both helpers agree on what counts as a timeout.
    if (e instanceof TruenasRpcError && /timed out|unresponsive/i.test(e.message)) {
      return { rows: [], error: first };
    }
    // Fast failure — one retry with a reduced budget.
    try {
      return { rows: await attempt(RETRY_BUDGET_MS), error: null };
    } catch (e2) {
      return { rows: [], error: msgOf(e2) };
    }
  }
}