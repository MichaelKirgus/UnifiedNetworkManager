/**
 * Pure helpers for daily RANGE partitions — shared by db.ts bootstrap and the
 * security_events retention sweep. Deliberately import-free (no db/schema
 * imports) so both sides can use it without an import cycle.
 *
 * Partitions are named `${table}_${YYYYMMDD}` (UTC day) and bounded by
 * [dayStart, dayStart + 24h) in epoch ms. This mirrors the flow tier's
 * ensure/drop pattern (workers/flows.ts) with day granularity, which lines up
 * with retention settings expressed in days.
 */

/** One UTC day in milliseconds — UTC days are exactly this long (no DST). */
export const DAY_MS = 86_400_000;

/** Floors an instant to its UTC-midnight epoch ms. */
export function utcDayStartMs(t: number | Date): number {
  const d = t instanceof Date ? t : new Date(t);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
}

/** Partition name for one UTC day: `${table}_${YYYYMMDD}`. */
export function dailyPartitionName(table: string, dayStartMs: number): string {
  const d = new Date(dayStartMs);
  const yyyy = String(d.getUTCFullYear()).padStart(4, '0');
  const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(d.getUTCDate()).padStart(2, '0');
  return `${table}_${yyyy}${mm}${dd}`;
}

/**
 * Exact CREATE statement for one daily partition. DDL does not support bind
 * parameters, so the internally-generated epoch-ms bounds are interpolated —
 * never user input.
 */
export function dailyPartitionDDL(table: string, dayStartMs: number): string {
  const from = dayStartMs;
  const to = from + DAY_MS;
  return `CREATE TABLE IF NOT EXISTS ${dailyPartitionName(table, from)} PARTITION OF ${table} FOR VALUES FROM (${from}) TO (${to})`;
}

/** Exclusive upper bound of the daily partition starting at `dayStartMs`. */
export function partitionEndMs(dayStartMs: number): number {
  return dayStartMs + DAY_MS;
}

/**
 * Parses the day start back out of a daily partition name. Returns null for
 * anything that is not a well-formed `${table}_YYYYMMDD` of THIS table —
 * including the `_default` / `_pre_partition` names — and for impossible
 * calendar dates (month 13, Feb 30), which Date.UTC would silently roll over
 * into the following month.
 */
export function partitionNameDayStartMs(table: string, name: string): number | null {
  const m = new RegExp(`^${table}_(\\d{4})(\\d{2})(\\d{2})$`).exec(name);
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const start = Date.UTC(year, month - 1, day);
  const d = new Date(start);
  if (d.getUTCFullYear() !== year || d.getUTCMonth() + 1 !== month || d.getUTCDate() !== day) {
    return null; // impossible date — refuse to roll over
  }
  return start;
}

// TEXT-key variants below mirror the epoch-ms helpers above for tables whose
// partition key is an ISO-8601 string column instead of an epoch-millis one.

/** Inclusive-exclusive ISO-8601 string bounds `[from, to)` for one UTC day. */
export function isoDayBounds(dayStartMs: number): { from: string; to: string } {
  return { from: new Date(dayStartMs).toISOString(), to: new Date(dayStartMs + DAY_MS).toISOString() };
}

/**
 * Exact CREATE statement for one daily partition with quoted ISO-string
 * bounds. DDL does not support bind parameters, so the internally-generated
 * bounds are interpolated — never user input.
 */
export function dailyPartitionDDLText(table: string, dayStartMs: number): string {
  const { from, to } = isoDayBounds(dayStartMs);
  return `CREATE TABLE IF NOT EXISTS ${dailyPartitionName(table, dayStartMs)} PARTITION OF ${table} FOR VALUES FROM ('${from}') TO ('${to}')`;
}

/** Exact CREATE statement for the catch-all DEFAULT partition of `table`. */
export function defaultPartitionDDLText(table: string): string {
  return `CREATE TABLE IF NOT EXISTS ${table}_default PARTITION OF ${table} DEFAULT`;
}