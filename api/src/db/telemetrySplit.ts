/**
 * Telemetry-split configuration (point 4 of the UNM-SRV01 DB-resilience work).
 *
 * DATABASE_URL_TELEMETRY is the single switch that moves the high-volume
 * time-series tables (telemetry, security/firewall/DNS events, host/plugin
 * state, flow tier) to a second Postgres instance. Unset or empty =>
 * single-instance mode, where poolTelemetry IS pool and dbTelemetry IS db —
 * behaviour is bit-identical to before the split. The env var is therefore
 * also the rollback switch: unset + restart and every query returns to the
 * core instance. Pure logic — no db imports, unit-testable in isolation.
 */
export interface TelemetrySplitConfig {
  enabled: boolean;
  url: string | null;
}

/**
 * Resolves the split configuration from an env bag (process.env-shaped).
 * The value is trimmed so compose's `DATABASE_URL_TELEMETRY=` (empty) does not
 * accidentally enable a split against an empty connection string.
 */
export function resolveTelemetrySplit(env: Record<string, string | undefined>): TelemetrySplitConfig {
  const raw = env.DATABASE_URL_TELEMETRY;
  const url = typeof raw === 'string' ? raw.trim() : '';
  return url ? { enabled: true, url } : { enabled: false, url: null };
}

/**
 * The drizzle-declared tier-2 tables — allowlist for the tier-2 additive sync
 * pass (applyAdditiveSchema `onlyTables`). Raw-only tables (the flow tier) are
 * NOT here: they are created by FLOW_TIER_DDL in db/tier2Ddl.ts instead, since
 * drizzle-kit cannot express their partitioning.
 */
export const TIER2_TABLES: ReadonlySet<string> = new Set([
  'telemetry',
  'security_events',
  'firewall_events',
  'dns_query_events',
  'host_states',
  'firewall_sessions',
  'plugin_logs',
  'plugin_metrics',
  'device_times',
]);