/**
 * Render a value as an em dash ("—") when it is empty, blank, null or
 * undefined; otherwise return the value verbatim (untrimmed).
 *
 * Semantics: `v && v.trim() !== '' ? v : '—'` — a whitespace-only string, an
 * empty string, null or undefined all render as "—"; any other string is
 * returned exactly as-is (the trim is only a blankness test, the original
 * value — including any surrounding whitespace — is what gets returned).
 *
 * Extracted (Task 13c) from eleven byte-identical local copies across the
 * webapp pages (Certificates, Firewall, FirewallEvents, Flows, Mail, Routes,
 * Security, Shares, Storage, Tunnels, Updates).
 *
 * NOTE: components/WifiManagedWlan.tsx keeps its own divergent orDash (it also
 * accepts `number`, does not trim, and coerces with String()) and is
 * intentionally NOT migrated here (GC8 — divergent locals stay).
 */
export function orDash(v?: string | null): string {
  return v && v.trim() !== '' ? v : '—';
}
