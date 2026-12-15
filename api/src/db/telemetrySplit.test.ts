/**
 * Telemetry-split configuration (point 4): DATABASE_URL_TELEMETRY is the single
 * switch that moves the high-volume time-series tables to a second Postgres
 * instance. Unset/empty => single-instance mode (poolTelemetry IS pool), so the
 * split is opt-in and one env var rolls it back. Pure logic — no db imports.
 */
import { resolveTelemetrySplit, TIER2_TABLES } from './telemetrySplit';

describe('resolveTelemetrySplit', () => {
  it('is disabled when DATABASE_URL_TELEMETRY is unset', () => {
    expect(resolveTelemetrySplit({ DATABASE_URL: 'postgres://core' })).toEqual({ enabled: false, url: null });
  });

  it('is disabled for empty or whitespace-only values (compose often passes "")', () => {
    expect(resolveTelemetrySplit({ DATABASE_URL_TELEMETRY: '' }).enabled).toBe(false);
    expect(resolveTelemetrySplit({ DATABASE_URL_TELEMETRY: '   ' }).enabled).toBe(false);
  });

  it('is enabled with the trimmed url when set', () => {
    expect(resolveTelemetrySplit({ DATABASE_URL_TELEMETRY: ' postgres://tier2 ' })).toEqual({
      enabled: true,
      url: 'postgres://tier2',
    });
  });

  it('works without DATABASE_URL being present (tier-2 url stands alone)', () => {
    expect(resolveTelemetrySplit({}).enabled).toBe(false);
    expect(resolveTelemetrySplit({ DATABASE_URL_TELEMETRY: 'postgres://t2' })).toEqual({
      enabled: true,
      url: 'postgres://t2',
    });
  });
});

describe('TIER2_TABLES', () => {
  it('covers exactly the drizzle-declared high-volume tables (the sync-filter allowlist)', () => {
    expect([...TIER2_TABLES].sort()).toEqual([
      'device_times',
      'dns_query_events',
      'firewall_events',
      'firewall_sessions',
      'host_states',
      'plugin_logs',
      'plugin_metrics',
      'security_events',
      'telemetry',
    ]);
  });

  it('excludes core control-plane tables and the raw-only flow tier', () => {
    // The flow tier (flow_micro/flow_agg_*) is raw DDL only (tier2Ddl.ts), not
    // sync-managed, so it must NOT be in the additive-sync allowlist.
    expect(TIER2_TABLES.has('flow_micro')).toBe(false);
    expect(TIER2_TABLES.has('flow_agg_5m')).toBe(false);
    expect(TIER2_TABLES.has('flow_agg_1h')).toBe(false);
    expect(TIER2_TABLES.has('users')).toBe(false);
    expect(TIER2_TABLES.has('devices')).toBe(false);
    expect(TIER2_TABLES.has('threat_intel_sources')).toBe(false);
  });
});