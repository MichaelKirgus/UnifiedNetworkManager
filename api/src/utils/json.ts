/**
 * Defensive JSON parsing shared by routes and workers.
 *
 * Every call site treats a missing/blank/invalid JSON column as "use the
 * fallback" — never as an error. `null`/empty strings and parse failures both
 * return `fallback`; a parsed `null`/`undefined` also falls back (so a stored
 * literal `null` behaves like an absent column).
 */
export function parseJson<T>(raw: string | null, fallback: T): T {
  if (!raw) return fallback;
  try {
    const parsed = JSON.parse(raw);
    return (parsed ?? fallback) as T;
  } catch {
    return fallback;
  }
}
