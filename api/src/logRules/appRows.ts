/**
 * Pure mapping from app_log_micro scan rows onto the Sigma evaluation row
 * shape (sigma.ts LogRuleRow) + the finding context for app-log detections.
 * No DB access — the logRules worker resolves application/device names in
 * batch (core pool) and passes them in.
 *
 * Mapping (Plan 4a SD1): application name → appname, so logsource-scoped
 * rules can target applications (a name collision with a syslog service of
 * the same string is accepted cross-source behavior — same rule, same scope);
 * device name → hostname; level/srcIp/message pass through; facility/dstIp
 * have no app-log equivalent → null. Unresolved ids (deleted application or
 * device) map to null — only unscoped rules can then match, never a throw.
 */

import { LogRuleRow } from './sigma';

/** One row of the app_log_micro scan (columns selected by the logRules worker). */
export interface AppLogScanRow {
  tsMs: number;
  applicationId: string;
  deviceId: string | null;
  pluginId: string | null;
  level: string;
  srcIp: string | null;
  message: string;
}

/** Batch-resolved display names for one scan page (core-pool lookups). */
export interface AppLogNames {
  /** applicationId → name (missing when the application was deleted). */
  appNames: Map<string, string>;
  /** deviceId → name (missing when the device was deleted). */
  deviceNames: Map<string, string>;
}

/** Map one app-log scan row onto the Sigma row shape. */
export function mapAppLogRowToRuleRow(row: AppLogScanRow, names: AppLogNames): LogRuleRow {
  return {
    message: row.message,
    appname: names.appNames.get(row.applicationId) ?? null,
    facility: null,
    hostname: row.deviceId ? names.deviceNames.get(row.deviceId) ?? null : null,
    srcIp: row.srcIp,
    dstIp: null,
    level: row.level,
  };
}

/**
 * Finding-context extras for app-log detections — merged into the log-rule
 * finding's `context` so the finding carries application identity (and the
 * securityFinding automation trigger / notifications see it too).
 */
export function buildAppLogFindingContext(row: AppLogScanRow, names: AppLogNames): Record<string, unknown> {
  return {
    applicationId: row.applicationId,
    applicationName: names.appNames.get(row.applicationId) ?? null,
    pluginId: row.pluginId,
    level: row.level,
  };
}