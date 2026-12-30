/**
 * Unit tests for logRules/appRows.ts — the pure app-log scan-row mapping.
 * Pins: application name → appname, device name → hostname, level/srcIp/message
 * passthrough, facility/dstIp null, unresolved ids (deleted application/device)
 * → null without throwing, and the app-log finding context shape.
 */

import {
  AppLogNames,
  AppLogScanRow,
  buildAppLogFindingContext,
  mapAppLogRowToRuleRow,
} from './appRows';

const ROW = (over: Partial<AppLogScanRow> = {}): AppLogScanRow => ({
  tsMs: 1_700_000_000_000,
  applicationId: 'app-1',
  deviceId: 'dev-1',
  pluginId: 'plugin-1',
  level: 'error',
  srcIp: '10.0.0.9',
  message: 'login failed for alice',
  ...over,
});

const NAMES: AppLogNames = {
  appNames: new Map([['app-1', 'Nextcloud']]),
  deviceNames: new Map([['dev-1', 'edge-01']]),
};

describe('mapAppLogRowToRuleRow', () => {
  it('maps application name → appname, device name → hostname; level/srcIp/message pass through', () => {
    expect(mapAppLogRowToRuleRow(ROW(), NAMES)).toEqual({
      message: 'login failed for alice',
      appname: 'Nextcloud',
      facility: null,
      hostname: 'edge-01',
      srcIp: '10.0.0.9',
      dstIp: null,
      level: 'error',
    });
  });

  it('unresolved application/device ids map to null (deleted app must not break the scan)', () => {
    const row = mapAppLogRowToRuleRow(ROW({ applicationId: 'gone', deviceId: 'gone-dev' }), NAMES);
    expect(row.appname).toBeNull();
    expect(row.hostname).toBeNull();
    expect(row.message).toBe('login failed for alice'); // row data survives
  });

  it('null deviceId → null hostname; null srcIp passes through', () => {
    const row = mapAppLogRowToRuleRow(ROW({ deviceId: null, srcIp: null }), NAMES);
    expect(row.hostname).toBeNull();
    expect(row.srcIp).toBeNull();
  });
});

describe('buildAppLogFindingContext', () => {
  it('carries application identity, plugin and level', () => {
    expect(buildAppLogFindingContext(ROW(), NAMES)).toEqual({
      applicationId: 'app-1',
      applicationName: 'Nextcloud',
      pluginId: 'plugin-1',
      level: 'error',
    });
  });

  it('unresolved application → applicationName null, no throw', () => {
    const ctx = buildAppLogFindingContext(ROW({ applicationId: 'gone' }), NAMES);
    expect(ctx.applicationName).toBeNull();
    expect(ctx.applicationId).toBe('gone');
  });
});