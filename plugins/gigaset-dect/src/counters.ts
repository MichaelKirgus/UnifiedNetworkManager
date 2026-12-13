import { CounterTracker } from '@unm/plugin-sdk';
import type { DectBsRow } from './gigasetMib';

/** Per-base-station counter deltas + rates since the previous poll of the same host. */
export interface BsDeltas {
  /**
   * True when the statistics window rolled over (`since` changed) or any
   * counter decreased — deltas/rates are meaningless for this sample.
   */
  reset: boolean;
  /** Deltas since the previous poll; empty on first poll and after a reset. */
  deltas: Partial<
    Record<'conn' | 'hoIn' | 'hoOut' | 'callDrop' | 'syncLoss' | 'busy' | 'dpcOff', number>
  >;
  /** Per-second rates (null on first poll / reset; event counters, not bits). */
  rates: {
    callSetupRate: number | null;
    callDropRate: number | null;
    lanDropRate: number | null;
    syncLossRate: number | null;
  };
}

const COUNTER_FIELDS = [
  'conn',
  'hoIn',
  'hoOut',
  'callDrop',
  'syncLoss',
  'busy',
  'dpcOff',
] as const;
type CounterField = (typeof COUNTER_FIELDS)[number];

/** Counter → reported rate name. */
const RATE_FIELDS: Array<[CounterField, keyof BsDeltas['rates']]> = [
  ['conn', 'callSetupRate'],
  ['callDrop', 'callDropRate'],
  ['dpcOff', 'lanDropRate'],
  ['syncLoss', 'syncLossRate'],
];

interface LastSeen {
  values: Record<CounterField, number>;
  since: string | null;
  at: number;
}

/** Module-level state — one shared client instance per plugin process. */
const lastSeen = new Map<string, LastSeen>();
const rateTracker = new CounterTracker({ toBitsPerSec: false });
const STALE_MS = 2 * 60 * 60 * 1000;

/**
 * Sample one poll's rows and return per-BS deltas + rates, keyed by BS MAC.
 * Rates come from the shared `CounterTracker` (per-second, event counters);
 * reset detection additionally covers the statistics-window rollover that
 * `CounterTracker` alone cannot see (`since` changed).
 */
export function computeBsDeltas(
  host: string,
  rows: DectBsRow[],
  now: number = Date.now(),
): Map<string, BsDeltas> {
  const out = new Map<string, BsDeltas>();
  for (const row of rows) {
    const key = `${host}:${row.mac}`;
    const prev = lastSeen.get(key);
    const values: Record<CounterField, number> = {
      conn: row.conn,
      hoIn: row.hoIn,
      hoOut: row.hoOut,
      callDrop: row.callDrop,
      syncLoss: row.syncLoss,
      busy: row.busy,
      dpcOff: row.dpcOff,
    };

    let reset = false;
    const deltas: Partial<Record<CounterField, number>> = {};
    if (prev) {
      if (row.since !== prev.since) {
        reset = true; // statistics window rolled over
      } else {
        for (const f of COUNTER_FIELDS) {
          if (values[f] < prev.values[f]) {
            reset = true;
            break;
          }
        }
      }
      if (!reset) {
        for (const f of COUNTER_FIELDS) deltas[f] = values[f] - prev.values[f];
      }
    }

    // Always feed the tracker so its baseline stays in sync; rates are only
    // reported when the sample is meaningful (not first poll, not reset).
    const rates: BsDeltas['rates'] = {
      callSetupRate: null,
      callDropRate: null,
      lanDropRate: null,
      syncLossRate: null,
    };
    for (const [field, rateKey] of RATE_FIELDS) {
      const rate = rateTracker.sample(`${key}:${field}`, values[field], now);
      if (!reset) rates[rateKey] = rate;
    }

    lastSeen.set(key, { values, since: row.since, at: now });
    out.set(row.mac, { reset, deltas, rates });
  }

  rateTracker.evictStale(now);
  for (const [k, v] of lastSeen) {
    if (now - v.at > STALE_MS) lastSeen.delete(k);
  }
  return out;
}

/** Test hook — drops all module-level counter state. */
export function resetCounterState(): void {
  lastSeen.clear();
  rateTracker.clear();
}