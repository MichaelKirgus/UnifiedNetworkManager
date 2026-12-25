/**
 * Shared helpers for the JSON-string-array columns that several route files
 * store on their tables (devices.tags/deviceTypes, documented hosts' tags +
 * macs/dnsNames, documented networks' subnets/gateways/…). Previously each of
 * those routes re-implemented these two functions verbatim — one owner now.
 */

/** Parses a stored JSON string array defensively (bad data → []). Trims + dedupes. */
export function readStringArray(raw: unknown): string[] {
  let arr: unknown = raw;
  if (typeof raw === 'string') {
    try { arr = JSON.parse(raw); } catch { return []; }
  }
  if (!Array.isArray(arr)) return [];
  const out: string[] = [];
  for (const v of arr) {
    if (typeof v !== 'string') continue;
    const t = v.trim();
    if (t !== '' && !out.includes(t)) out.push(t);
  }
  return out;
}

/** Validates a request-body field as an array of non-empty strings; returns the deduped list or an error. */
export function parseStringArrayField(raw: unknown, field: string): { value?: string[]; error?: string } {
  if (!Array.isArray(raw)) return { error: `"${field}" must be an array of strings` };
  for (const v of raw as unknown[]) {
    if (typeof v !== 'string' || v.trim() === '') return { error: `"${field}" entries must be non-empty strings` };
  }
  const out: string[] = [];
  for (const v of raw as string[]) {
    const t = v.trim();
    if (!out.includes(t)) out.push(t);
  }
  return { value: out };
}

/** Case-insensitive union of tag lists — first occurrence's casing wins.
 * (Was duplicated verbatim in routes/documentedHosts.ts and
 * routes/documentedNetworks.ts — one owner now.) */
export function mergeTagLists(...lists: string[][]): string[] {
  const out: string[] = [];
  for (const list of lists) {
    for (const t of list) {
      if (!out.some((x) => x.toLowerCase() === t.toLowerCase())) out.push(t);
    }
  }
  return out;
}

/** Sorts address/subnet strings IPv4-first, then lexicographically (repo
 * convention). Bodies were byte-identical copies in
 * routes/documentedHosts.ts, routes/documentedNetworks.ts and
 * routes/networks.ts — one owner now. */
export function sortAddresses(addrs: string[]): string[] {
  return [...addrs].sort((a, b) => {
    const av = a.includes(':') ? 1 : 0;
    const bv = b.includes(':') ? 1 : 0;
    return av !== bv ? av - bv : a.localeCompare(b);
  });
}
