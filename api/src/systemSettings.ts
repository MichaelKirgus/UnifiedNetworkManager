import { eq } from 'drizzle-orm';
import { db, pool, DEFAULT_CONNECTION_TIMEOUT_MS } from './db';
import { parseCidrList } from './utils/ipClassification';
import { parseTablePageSizeOptions } from './utils/pagination';
import { systemSettings } from './db/schema';
import { loadBuiltInProfiles, getBuiltInProfile, listBuiltInProfiles, profileKeys } from './profiles';
import { isValidTrustedCaPem } from './radius/radiusRender';
import { validateCaDnFieldValue } from './ca/dnSpec';

/**
 * Central registry of runtime-tunable system settings (the Settings page).
 *
 * These are the app-wide knobs that are NOT plugin- or device-specific: data
 * retention windows, session/timeout behaviour, worker cadence and execution
 * budgets. Values live in the `system_settings` table as key/value rows so they
 * survive restarts and are shared across API replicas. A stored value always
 * wins over the env default for that knob; workers read them through a short-TTL
 * cache on every beat, so changes take effect without a restart.
 *
 * The registry (SETTING_DESCRIPTORS) is the single source of truth: it drives
 * validation/clamping, the Settings page UI (labels, help text, limits), and —
 * for entries flagged `exposeToPlugins` — the values injected into plugins via
 * the `x-unm-global-settings` header.
 */

export type SettingType = 'integer' | 'string' | 'boolean';
export type SettingValue = number | string | boolean;

/** One tunable setting, fully described for validation + UI rendering. */
export interface SettingDescriptor {
  /** Stable key — the `system_settings.key` column and the wire name. */
  key: string;
  /** Human-friendly display name shown in the Settings page. */
  label: string;
  type: SettingType;
  /** Grouping used to order/section the Settings table (e.g. "Retention"). */
  category: string;
  /** Help text describing what the setting does — shown when a row is expanded. */
  help: string;
  /** Fallback value when no env var or stored override applies. */
  default: number | string | boolean;
  /** Optional deployment-level default (env var name); wins over `default`. */
  envVar?: string;
  min?: number;
  max?: number;
  pattern?: string;
  minLength?: number;
  maxLength?: number;
  /** Display unit hint for the UI ("ms", "s", "days", "%"). */
  unit?: string;
  /**
   * When set, this value is a plugin instance id and the Settings page renders
   * a combobox of registered instances advertising this capability (fetched via
   * GET /settings/plugin-providers) instead of a free-text input. The empty
   * value keeps its "auto-resolve" meaning — the broker picks the built-in or
   * first online provider at resolve time.
   */
  pluginCapability?: 'fileRepo' | 'webFetch';
  /**
   * When set, this value is a retention-policy id and the Settings page renders
   * a combobox of existing policies (fetched via GET /files/retention-policies)
   * instead of a free-text input. The empty value means "no default policy".
   */
  retentionPolicyPicker?: boolean;
  /**
   * When set, this value is a site id and the Settings page renders a combobox
   * of existing sites (fetched via GET /sites) instead of a free-text input.
   * The empty value means "no default".
   */
  sitePicker?: boolean;
  /** When true, this value is injected into plugins via x-unm-global-settings. */
  exposeToPlugins?: boolean;
  /**
   * Optional side-effect hook fired AFTER a successful update/reset of THIS
   * setting (e.g. re-rendering the CA config from the new values). Failures are
   * logged, never propagated — the settings write itself already succeeded.
   */
  onChange?: () => Promise<void> | void;
  /**
   * Optional structured validation for string settings that a regex cannot
   * express (e.g. comma-separated CIDR lists, or an id that must exist in the
   * database). Called with the coerced value AFTER pattern/length checks;
   * throwing rejects the update with a 400.
   */
  validate?: (value: string) => void | Promise<void>;
}

/** A setting as presented to the Settings page (effective value + metadata). */
export interface SettingView {
  key: string;
  label: string;
  type: SettingType;
  category: string;
  help: string;
  unit?: string;
  /** Effective value (stored override ⊕ env default), already clamped. */
  value: SettingValue;
  /** What the value reverts to on reset — i.e. the env/default baseline. */
  defaultValue: SettingValue;
  /** True when a stored override differs from the baseline. */
  isModified: boolean;
  min?: number;
  max?: number;
  pattern?: string;
  /** Set when the value is a plugin instance id — the UI renders a combobox. */
  pluginCapability?: 'fileRepo' | 'webFetch';
  /** Set when the value is a retention-policy id — the UI renders a policy combobox. */
  retentionPolicyPicker?: boolean;
  /** Set when the value is a site id — the UI renders a site combobox. */
  sitePicker?: boolean;
}

// --- The registry -----------------------------------------------------------

export const SETTING_DESCRIPTORS: SettingDescriptor[] = [
  // Instance identity.
  {
    key: 'instanceName',
    label: 'Instance name',
    type: 'string',
    category: 'General',
    default: 'UnifiedNetworkManager',
    envVar: 'UNM_INSTANCE_NAME',
    minLength: 1,
    maxLength: 64,
    help:
      'Display name for this UNM instance. Shown in the webapp window title (browser tab) and on the login page — useful when several instances are open side by side.',
  },

  // Scheduled auto-backup (leader-gated worker; see api/src/workers/autoBackup.ts).
  {
    key: 'autoBackupEnabled',
    label: 'Auto-backup enabled',
    type: 'boolean',
    category: 'General',
    default: false,
    help:
      'When on, the instance creates a backup automatically at the configured interval (leader-gated worker). The archive is named auto-backup-<preset>-<date> and appears in the Backups list like any manual one. Off by default — enable it from Settings or the first-run wizard.',
  },
  {
    key: 'autoBackupIntervalMinutes',
    label: 'Auto-backup interval',
    type: 'integer',
    category: 'General',
    unit: 'min',
    min: 15,
    max: 7 * 24 * 60,
    default: 24 * 60,
    help:
      'How often the auto-backup worker creates a new archive (minimum 15 minutes, maximum one week). A backup is due when no auto-backup-<preset>-* row exists from within this window — so it self-heals after downtime or manual deletes.',
  },
  {
    key: 'autoBackupPreset',
    label: 'Auto-backup preset',
    type: 'string',
    category: 'General',
    default: 'config',
    pattern: '^(config|planned|all)$',
    help:
      'Which sections the scheduled backup archives. config = identity+settings+devices+automations, planned = documented networks/hosts + plans, all = everything including live inventory.',
  },
  // App health worker exec gate (leader-gated; see api/src/workers/appObservability.ts).
  {
    key: 'appExecHealthEnabled',
    label: 'Application exec health checks',
    type: 'boolean',
    category: 'Applications',
    default: false,
    help:
      'When on, the app health worker may run read-only exec health checks inside application workloads (through the assigned plugin\'s workload exec), in addition to the http/tcp checks. Off by default — exec is opt-in and read-only.',
  },
  {
    key: 'autoBackupDestination',
    label: 'Auto-backup destination',
    type: 'string',
    category: 'General',
    default: 'local',
    pattern: '^(local|repo)$',
    help:
      'Where scheduled backups are stored: the local docker volume (unm-backups) or a file-repo plugin instance (see autoBackupProviderId).',
  },
  {
    key: 'autoBackupProviderId',
    label: 'Auto-backup file-repo instance',
    type: 'string',
    category: 'General',
    default: '',
    maxLength: 128,
    pluginCapability: 'fileRepo',
    help:
      'The file-repo instance that receives scheduled backups (chosen from the registered instances in the picker); only used when autoBackupDestination is "repo". Empty = local volume.',
  },

  // Table pagination (server-paginated tables in the webapp — Logs, Firewall
  // Events, CVEs, …). The effective list is also served to every authenticated
  // user via GET /auth/me (`tablePageSizeOptions`) so it needs no system:read.
  {
    key: 'tablePageSizeOptions',
    label: 'Table page-size options',
    type: 'string',
    category: 'Tables',
    default: '25,50,100',
    envVar: 'UNM_TABLE_PAGE_SIZE_OPTIONS',
    maxLength: 64,
    validate: (v) => { parseTablePageSizeOptions(v); }, // throws on a malformed list → 400
    help:
      'Comma-separated rows-per-page choices offered in the page-size dropdown of server-paginated tables. The FIRST value is also used as the initial page size for new tables, and the UI always appends a built-in "All" option (unpaginated). Example: "25,50,100".',
  },

  // Actions & Schedules (automation engine; see workers/automations.ts). Master
  // switch for the whole feature — off = no trigger evaluation at all.
  {
    key: 'automationsEnabled',
    label: 'Actions & Schedules enabled',
    type: 'boolean',
    category: 'General',
    default: true,
    help:
      'Master switch for the automation engine (the Actions & Schedules page). When off, no triggers are evaluated and no rules fire — existing rules keep their state and resume when re-enabled.',
  },

  // Settings profiles (see profiles.ts + api/config/profiles.json). The marker
  // row is stored here; ACTUAL apply happens via POST /settings/profiles/apply.
  {
    key: 'activeProfile',
    label: 'Active settings profile',
    type: 'string',
    category: 'Profiles',
    default: 'default',
    validate: (s) => {
      if (!getBuiltInProfile(s)) {
        throw new Error('Unknown settings profile — built-ins: ' + profileKeys().join(', '));
      }
    },
    help:
      'Which built-in profile is active. Change it from the Profiles card above the table (Apply replaces every stored override with the profile\'s values) — editing this value directly only changes the marker, it does NOT re-apply the profile\'s keys. Safe to reset here.',
  },

  // Telemetry / worker cadence (previously the only tunable knobs, on the Workers page).
  {
    key: 'telemetryPollIntervalMs',
    label: 'Metrics poll window',
    type: 'integer',
    category: 'Telemetry',
    unit: 'ms',
    min: 5_000,
    max: 3_600_000,
    default: 30_000,
    envVar: 'TELEMETRY_POLL_INTERVAL_MS',
    exposeToPlugins: true,
    help:
      'How often each device is polled for live metrics (/monitoring). Every device is polled at least once within this window — deadlines are staggered so polls spread out instead of bursting. Takes effect on the next beat; no restart.',
  },
  {
    key: 'telemetryInventoryWindowMs',
    label: 'Inventory refresh window',
    type: 'integer',
    category: 'Telemetry',
    unit: 'ms',
    min: 30_000,
    max: 12 * 60 * 60_000,
    default: 15 * 60_000,
    envVar: 'TELEMETRY_INVENTORY_WINDOW_MS',
    help:
      'How often the slow/static collection (networks, routes, WiFi clients, storage, …) runs. Metrics-only polls in between are cheap; raise this to reduce load on busy appliances.',
  },
  {
    key: 'telemetryMaxConcurrency',
    label: 'Max concurrent polls',
    type: 'integer',
    category: 'Telemetry',
    min: 1,
    max: 2_000,
    default: 64,
    envVar: 'TELEMETRY_MAX_CONCURRENCY',
    help:
      'Global in-flight /monitoring budget across all devices. Keeps the burst flat regardless of fleet size; raise for fast fleets or lower to be gentler on appliances.',
  },
  {
    key: 'telemetryJitterPercent',
    label: 'Deadline jitter',
    type: 'integer',
    category: 'Telemetry',
    unit: '%',
    min: 0,
    max: 90,
    default: 20,
    envVar: 'TELEMETRY_JITTER_PERCENT',
    help:
      'Random spread (±%) applied to each rescheduled poll deadline so devices do not re-align into synchronized bursts.',
  },
  {
    key: 'telemetryFailureBackoffCapMs',
    label: 'Unreachable poll backoff cap',
    type: 'integer',
    category: 'Telemetry',
    unit: 'ms',
    min: 0,
    max: 3_600_000,
    default: 10 * 60_000,
    envVar: 'TELEMETRY_FAILURE_BACKOFF_CAP_MS',
    help:
      'How long to wait before re-polling a device that just failed. Each consecutive unreachable poll doubles the delay up to this cap (e.g. 30 s → 1 min → 2 min → …), so dead devices stop hammering plugins and the database; one successful poll resets to the normal window. Set 0 to disable backoff (legacy constant-rate polling).',
  },
  {
    key: 'telemetryPackageIngestTouchMs',
    label: 'Package ingest touch interval',
    type: 'integer',
    category: 'Telemetry',
    unit: 'ms',
    min: 0,
    max: 86_400_000,
    default: 3_600_000,
    envVar: 'TELEMETRY_PACKAGE_INGEST_TOUCH_MS',
    help:
      'How often unchanged installed-package inventories are re-written to refresh their collectedAt timestamp. The per-poll wholesale replace of device_packages is the dominant DB cost on big fleets; with this at 1 h, a host reporting identical packages costs ~1 statement/hour instead of ~41 statements/30 s. Rows older than the interval are rewritten so the telemetry retention sweep never prunes them. 0 = legacy per-poll rewrite.',
  },
  {
    key: 'telemetryUpdatesTouchMs',
    label: 'Update ingest touch interval',
    type: 'integer',
    category: 'Telemetry',
    unit: 'ms',
    min: 0,
    max: 86_400_000,
    default: 3_600_000,
    envVar: 'TELEMETRY_UPDATES_TOUCH_MS',
    help:
      'How often unchanged device-update inventories are re-written to refresh their collectedAt timestamp. Update transitions (appeared / advanced / disappeared) still fire on the very poll where content changes — only identical polls are skipped. 0 = legacy per-poll rewrite.',
  },

  // Response caching — short-TTL in-process caches for read endpoints so
  // concurrent viewers of the same query share one database round-trip and
  // polled pages stop re-running identical heavy queries every beat. All TTLs
  // are seconds; 0 disables the cache (legacy per-request behavior).
  {
    key: 'devicesListCacheTtlSec',
    label: 'Device list response cache TTL',
    type: 'integer',
    category: 'Caching',
    unit: 'sec',
    min: 0,
    max: 3600,
    default: 45,
    envVar: 'DEVICES_LIST_CACHE_TTL_SEC',
    help:
      'How long identical GET /devices responses (same caller scope + vendor/site filters) are served from the in-process cache. The Devices page polls every 30 s, so the default exceeds one poll interval: repeated polls hit the cache instead of re-querying. Device writes (create/edit/delete/clone/bulk/IPs/plugins/refresh) invalidate the cache immediately, so edits show up without waiting for the TTL — only background changes (telemetry, firmware/serial inventories) can lag by up to this long. 0 = query every request.',
  },
  {
    key: 'logsQueryCacheTtlSec',
    label: 'Unified log query cache TTL',
    type: 'integer',
    category: 'Caching',
    unit: 'sec',
    min: 0,
    max: 3600,
    default: 15,
    envVar: 'LOGS_QUERY_CACHE_TTL_SEC',
    help:
      'How long identical GET /logs/unified queries (same filters, time window and page) are served from the in-process cache. New log lines appear at most this late; concurrent viewers of the same query share one database round-trip. 0 = query every request.',
  },
  {
    key: 'flowsResponseCacheTtlSeconds',
    label: 'Flows response cache TTL',
    type: 'integer',
    category: 'Caching',
    unit: 'sec',
    min: 0,
    max: 86_400,
    default: 300,
    envVar: 'FLOWS_RESPONSE_CACHE_TTL_SECONDS',
    help:
      'How long GET /flows/* responses (same query params) are served from the in-process cache. Flow data is pre-rolled on a 5-minute cadence, so the default matches the underlying granularity — each open Flows tab re-queries at most once per 5 minutes. 0 = query every request.',
  },
  {
    key: 'automationRulesCacheTtlSec',
    label: 'Automation rules cache TTL',
    type: 'integer',
    category: 'Caching',
    unit: 'sec',
    min: 0,
    max: 3600,
    default: 10,
    envVar: 'AUTOMATION_RULES_CACHE_TTL_SEC',
    help:
      'How long the automations worker keeps its in-memory copy of the rules table. The engine reads the whole table on every tick and per transition check; with this at 10 s those become cache hits. Rule writes and rule fires (lastFiredAt updates) invalidate immediately, so cooldowns stay correct. 0 = load from the database every time.',
  },
  {
    key: 'notificationCountCacheTtlSec',
    label: 'Notification count cache TTL',
    type: 'integer',
    category: 'Caching',
    unit: 'sec',
    min: 0,
    max: 3600,
    default: 5,
    envVar: 'NOTIFICATION_COUNT_CACHE_TTL_SEC',
    help:
      'How long the open-notification badge count is cached per user (and visibility-prefs set). The sidebar polls every 30 s; with this at 5 s only the first poll of each window hits the database. New notifications appear in the badge at most this late. 0 = count every request.',
  },

  // Device-originated network diagnostics — tests executed BY the managed
  // device toward its own network (ping, port-check, traceroute, DNS check,
  // route lookup, capture); the broker enforces these at run time.
  {
    key: 'diagnosticTimeoutMs',
    label: 'Diagnostic run timeout',
    type: 'integer',
    category: 'Diagnostics',
    unit: 'ms',
    min: 0,
    max: 600_000,
    default: 0,
    envVar: 'DIAGNOSTIC_TIMEOUT_MS',
    help:
      'Upper bound on how long a device-originated diagnostic run may take before it is marked timed out. 0 (default) = use the per-type built-in caps declared by the plugin SDK (e.g. traceroute 60 s, capture 60 s); a positive value overrides those with this single cap — the SDK per-type hard limits still apply on top.',
  },
  {
    key: 'diagnosticMaxConcurrentPerDevice',
    label: 'Max concurrent diagnostics per device',
    type: 'integer',
    category: 'Diagnostics',
    min: 1,
    max: 16,
    default: 2,
    envVar: 'DIAGNOSTIC_MAX_CONCURRENT_PER_DEVICE',
    help:
      'How many diagnostic runs a single device may have in flight at the same time — the diagnostics broker will not start more than this many runs per device concurrently. Lower it on slow appliances; each in-flight run occupies a device-side worker.',
  },

  // Data retention.
  {
    key: 'logRetentionDays',
    label: 'Log retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 7,
    envVar: 'LOG_RETENTION_DAYS',
    help:
      'How many days of plugin log entries are kept before the hourly retention sweep deletes them. Self-metrics samples share this window.',
  },
  {
    key: 'telemetryRetentionDays',
    label: 'Telemetry retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 7,
    envVar: 'TELEMETRY_RETENTION_DAYS',
    help:
      'How many days of raw telemetry snapshots are kept. At a 30 s beat this table grows fast (≈1M rows/day per 200 devices), so keep it as short as your history needs allow.',
  },
  {
    key: 'firewallEventRetentionDays',
    label: 'Firewall event retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 7,
    envVar: 'FIREWALL_EVENT_RETENTION_DAYS',
    help:
      'How many days of firewall event-log rows (blocked/allowed traffic events pushed by plugins) are kept before the hourly retention sweep deletes them.',
  },
  {
    key: 'securityEventRetentionDays',
    label: 'Security event (syslog) retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 7,
    envVar: 'SECURITY_EVENT_RETENTION_DAYS',
    help:
      'How many days of ingested syslog security events are kept before the hourly retention sweep deletes them. Devices forward their logs to the syslog-collector plugin (UDP/TCP 514); raise this if you want a longer audit trail for automation log triggers and future threat-intel matching.',
  },
  {
    key: 'diagnosticRetentionDays',
    label: 'Diagnostic run retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 14,
    envVar: 'DIAGNOSTIC_RETENTION_DAYS',
    help:
      'How many days of device-originated diagnostic run records (diagnostic_runs) are kept before the hourly retention sweep deletes them. Longer windows give better before/after comparisons after a change; the rows are small (no payloads beyond the result JSON), so the cost of a longer window is low.',
  },
  {
    key: 'syslogSenderIpAttribution',
    label: 'Syslog device attribution mode',
    type: 'string',
    category: 'Security',
    default: 'auto',
    envVar: 'SYSLOG_SENDER_IP_ATTRIBUTION',
    pattern: '^(auto|hostname|off)$',
    help:
      'How ingested syslog events are attributed to a device. "auto" (default): the packet\'s sender address is matched against registered devices first (primary managementAddress + secondary IPs), then discovered hosts, with hostname as the fallback for unknown senders. "hostname": legacy mode — only the syslog hostname field is used. "off": no automatic attribution at all; only explicit device ids sent by the plugin are stored. Resolution uses an in-memory index refreshed every 60s, so it stays fast even on networks with thousands of known hosts.',
  },
  {
    key: 'securityEventsMaxRowsPerRequest',
    label: 'Security events: max rows per request',
    type: 'integer',
    category: 'Security',
    unit: 'rows',
    min: 50,
    max: 10_000,
    default: 5_000,
    envVar: 'UNM_SECURITY_EVENTS_MAX_ROWS_PER_REQUEST',
    help:
      'Maximum number of security-event rows accepted per plugin POST /plugin/security-events request; larger payloads are truncated to this cap. Lower it (e.g. 500) on hosts with slow disks so each batch insert stays a short transaction — long inserts hold unique-index locks and can deadlock overlapping retries.',
  },
  {
    key: 'syslogSilenceDetectionEnabled',
    label: 'Syslog silence detection',
    type: 'boolean',
    category: 'Security',
    default: true,
    help:
      'Watches which devices/IPs normally send syslog messages and raises a notification when an expected sender goes quiet — a silent device can mean a broken forwarder, a network partition, or an attacker disabling logging. The heuristic knobs below are read live every check (5-minute beat).',
  },
  {
    key: 'syslogSilenceBaselineHours',
    label: 'Syslog silence baseline window',
    type: 'integer',
    category: 'Security',
    unit: 'h',
    min: 1,
    max: 168,
    default: 24,
    envVar: 'SYSLOG_SILENCE_BASELINE_HOURS',
    help:
      'Rolling window used to decide which senders are "expected" (they must reach the minimum volume inside it). Clamped to the security-event retention so a misconfigured pair can never silently disable monitoring.',
  },
  {
    key: 'syslogSilenceMinVolume',
    label: 'Syslog silence minimum volume',
    type: 'integer',
    category: 'Security',
    unit: 'messages',
    min: 1,
    max: 10_000_000,
    default: 10,
    envVar: 'SYSLOG_SILENCE_MIN_VOLUME',
    help:
      'A sender must log at least this many messages within the baseline window to count as "expected" — senders below it (rare event-only devices) are not monitored and cannot trigger silence alerts.',
  },
  {
    key: 'syslogSilenceThresholdMinutes',
    label: 'Syslog silence threshold',
    type: 'integer',
    category: 'Security',
    unit: 'min',
    min: 5,
    max: 1440,
    default: 60,
    envVar: 'SYSLOG_SILENCE_THRESHOLD_MINUTES',
    help:
      'An expected sender with no syslog messages for longer than this raises a notification (deduplicated while the silence persists, auto-resolved when the device starts logging again).',
  },
  {
    key: 'syslogSilenceSeverity',
    label: 'Syslog silence severity',
    type: 'string',
    category: 'Security',
    pattern: '^(info|warning|critical)$',
    default: 'warning',
    envVar: 'SYSLOG_SILENCE_SEVERITY',
    help: 'Severity of the silence notification.',
  },
  {
    key: 'flowSilenceDetectionEnabled',
    label: 'Flow silence detection',
    type: 'boolean',
    category: 'Flows',
    default: true,
    envVar: 'FLOW_SILENCE_DETECTION_ENABLED',
    help:
      'Watches which IPs normally send flow data (sFlow/NetFlow) to each collector and raises a notification when an expected exporter goes quiet — a silent exporter can mean a broken exporter config, a network partition, or a compromised device stopping its telemetry. Mirrors the syslog silence detection; the heuristic knobs below are read live every check (5-minute beat).',
  },
  {
    key: 'flowSilenceBaselineHours',
    label: 'Flow silence baseline window',
    type: 'integer',
    category: 'Flows',
    unit: 'h',
    min: 1,
    max: 168,
    default: 24,
    envVar: 'FLOW_SILENCE_BASELINE_HOURS',
    help:
      'Rolling window used to decide which exporters are "expected" (they must reach the minimum volume inside it). Clamped to the raw flow tier retention (flowMicroRetentionDays) so a misconfigured pair can never silently disable monitoring.',
  },
  {
    key: 'flowSilenceMinVolume',
    label: 'Flow silence minimum volume',
    type: 'integer',
    category: 'Flows',
    unit: 'tuples',
    min: 1,
    max: 10_000_000,
    default: 100,
    envVar: 'FLOW_SILENCE_MIN_VOLUME',
    help:
      'An exporter must contribute at least this many flow tuples within the baseline window to count as "expected" — exporters below it (rarely active segments) are not monitored and cannot trigger silence alerts. Tuple counts are used instead of bytes so sampling-rate differences between exporters do not skew the threshold.',
  },
  {
    key: 'flowSilenceThresholdMinutes',
    label: 'Flow silence threshold',
    type: 'integer',
    category: 'Flows',
    unit: 'min',
    min: 5,
    max: 1440,
    default: 30,
    envVar: 'FLOW_SILENCE_THRESHOLD_MINUTES',
    help:
      'An expected exporter with no flow data for longer than this raises a notification (deduplicated while the silence persists, auto-resolved when the exporter starts sending again). Flow exporters push every few seconds, so 30 minutes of silence is already significant.',
  },
  {
    key: 'flowSilenceSeverity',
    label: 'Flow silence severity',
    type: 'string',
    category: 'Flows',
    pattern: '^(info|warning|critical)$',
    default: 'warning',
    envVar: 'FLOW_SILENCE_SEVERITY',
    help: 'Severity of the flow-silence notification.',
  },
  {
    key: 'hostStateRetentionDays',
    label: 'Host state snapshot retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 7,
    envVar: 'HOST_STATE_RETENTION_DAYS',
    help:
      'How many days of per-host firewall state snapshots (open states + created/destroyed churn pushed by plugins) are kept before the hourly retention sweep deletes them. The Hosts/Networks pages show a 24h churn window, so 7 days leaves a week of history.',
  },
  {
    key: 'dnsQueryRetentionDays',
    label: 'DNS query event retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 7,
    envVar: 'DNS_QUERY_RETENTION_DAYS',
    help:
      'How many days of per-query DNS events (client → domain rows pushed by plugins from the appliance resolver) are kept before the hourly retention sweep deletes them. The Security page shows recent activity and threat-intel matching scans new rows; 7 days mirrors OPNsense\'s own on-box query-log retention.',
  },
  {
    key: 'notificationRetentionDays',
    label: 'Notification retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 30,
    envVar: 'NOTIFICATION_RETENTION_DAYS',
    help:
      'How many days terminal (resolved/closed) notifications are kept before the sweep prunes them. Active notifications are never pruned.',
  },
  {
    key: 'flowMicroRetentionDays',
    label: 'Flow micro retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 90,
    default: 7,
    envVar: 'FLOW_MICRO_RETENTION_DAYS',
    help:
      'How many days of raw (per-5s pre-aggregated) flow tuples are kept. Older weekly partitions are dropped instantly by the flows worker.',
  },
  {
    key: 'flowAgg5mRetentionDays',
    label: 'Flow 5-min aggregate retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 30,
    envVar: 'FLOW_AGG_5M_RETENTION_DAYS',
    help:
      'How many days of enriched 5-minute flow aggregates are kept. These power the Flows page for recent history.',
  },
  {
    key: 'flowAgg1hRetentionDays',
    label: 'Flow hourly aggregate retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 730,
    default: 180,
    envVar: 'FLOW_AGG_1H_RETENTION_DAYS',
    help:
      'How many days of hourly flow aggregates are kept — the long-term trend tier.',
  },
  {
    key: 'appLogRetentionDays',
    label: 'Application log retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 7,
    envVar: 'APP_LOG_RETENTION_DAYS',
    help:
      'How many days of raw application log lines are kept. Older daily partitions are dropped instantly by the app-log ingest worker.',
  },
  {
    key: 'appMetricRetentionDays',
    label: 'Application metric retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 30,
    envVar: 'APP_METRIC_RETENTION_DAYS',
    help:
      'How many days of collected application metric samples are kept. Swept in batches by the app-metric collect worker.',
  },
  {
    key: 'appLogAgg5mRetentionDays',
    label: 'Application log 5-min aggregate retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 30,
    envVar: 'APP_LOG_AGG_5M_RETENTION_DAYS',
    help:
      'How many days of 5-minute application log aggregates (per-level counts/bytes) are kept.',
  },
  {
    key: 'appLogAgg1hRetentionDays',
    label: 'Application log hourly aggregate retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 90,
    envVar: 'APP_LOG_AGG_1H_RETENTION_DAYS',
    help:
      'How many days of hourly application log aggregates are kept — the long-term trend tier.',
  },
  {
    key: 'retentionSweepBatchRows',
    label: 'Retention sweep batch size',
    type: 'integer',
    category: 'Retention',
    unit: 'rows',
    min: 100,
    max: 100_000,
    default: 5_000,
    envVar: 'RETENTION_SWEEP_BATCH_ROWS',
    help:
      'How many rows each retention sweep deletes per statement. Sweeps run in a loop of these batches (yielding between them) instead of one unbounded DELETE, so a huge backlog — e.g. after an ingestion flood or long outage — is cleaned up without long lock/vacuum pressure on the database. Lower it if sweeps still take too long on a very large deployment.',
  },

  // Flow IP classification (Flows page). The internal/external range lists
  // replace the hardcoded RFC 1918 assumption so each deployment can define
  // its own "inside" (e.g. a CGNAT range, or a public block that is actually
  // your own infrastructure).
  {
    key: 'flowInternalRanges',
    label: 'Flow internal IP ranges',
    type: 'string',
    category: 'Flows',
    default: '10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16',
    envVar: 'UNM_FLOW_INTERNAL_RANGES',
    maxLength: 4096,
    validate: (v) => { parseCidrList(v); }, // throws on a malformed CIDR → 400
    help:
      'Comma-separated IPv4 CIDR blocks classified as INTERNAL on the Flows page (default: RFC 1918 private space). Longest prefix wins; an IP matching a known device or network is always internal regardless of these lists. Add your own ranges here — e.g. "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10" for CGNAT space.',
  },
  {
    key: 'flowExternalRanges',
    label: 'Flow external IP ranges',
    type: 'string',
    category: 'Flows',
    default: '',
    envVar: 'UNM_FLOW_EXTERNAL_RANGES',
    maxLength: 4096,
    validate: (v) => { parseCidrList(v); }, // throws on a malformed CIDR → 400
    help:
      'Optional comma-separated IPv4 CIDR blocks classified as EXTERNAL (internet) even when they fall inside "Flow internal IP ranges" or an inventoried network — e.g. a public block you own but want counted as egress ("203.0.113.0/24"). Carve-outs beat the broad range/network matches, but an IP that is a known device (exact inventory hit) still counts as internal. Empty = no carve-outs.',
  },
  {
    key: 'flowsDefaultTimeRange',
    label: 'Default time range',
    type: 'string',
    category: 'Flows',
    pattern: '^(all|15m|1h|6h|24h|7d|30d)$',
    default: '6h',
    envVar: 'FLOWS_DEFAULT_TIME_RANGE',
    help:
      'Preset time range pre-selected on the Flows page. 24h means scanning a day of flow traffic — on big networks that is hundreds of thousands of events, slow page loads and laggy charts; 6h (the default) is plenty for operational questions. Shorter ranges show more recent detail at the cost of history; longer ranges are better for trend checks on quiet networks.',
  },
  {
    key: 'flowsDefaultSiteId',
    label: 'Default site',
    type: 'string',
    category: 'Flows',
    default: '',
    envVar: 'FLOWS_DEFAULT_SITE_ID',
    maxLength: 128,
    sitePicker: true,
    validate: async (value) => {
      if (!value.trim()) return; // empty = all sites
      const row = await db.query.sites.findFirst({ where: (t) => eq(t.id, value) });
      if (!row) {
        const e = new Error('"flowsDefaultSiteId" must reference an existing site');
        (e as { status?: number }).status = 400;
        throw e;
      }
    },
    help:
      'Site pre-selected in the site filter on the Flows page — the Flows page opens scoped to this site instead of every site. Empty = all sites (the default). Change this if you mostly watch one location and want the page to open there.',
  },

  // Reverse-DNS enrichment of flow endpoints (utils/reverseDns.ts + workers).
  // PTR results persist in reverse_dns_cache per ADDRESS — the unit of work is
  // the distinct IP, not the flow row — so large networks converge to "each IP
  // resolved once per TTL" regardless of traffic volume. The rollup enriches
  // new tuples as they land; workers/reverseDns.ts backfills history on a
  // budgeted beat (rdnsBatchLimit caps live lookups per beat).
  {
    key: 'rdnsEnabled',
    label: 'Reverse-DNS enrichment',
    type: 'boolean',
    category: 'Flows',
    default: true,
    envVar: 'UNM_RDNS_ENABLED',
    help:
      'Master switch for PTR lookups on flow endpoint IPs. When on, endpoints without an inventory hostname get a reverse-DNS name (stored per IP in the flow aggregates + a persistent cache). Off = no DNS traffic at all — hostnames stay as-is and nothing is looked up.',
  },
  {
    key: 'rdnsScope',
    label: 'Reverse-DNS scope',
    type: 'string',
    category: 'Flows',
    default: 'external',
    envVar: 'UNM_RDNS_SCOPE',
    pattern: '^(external|all)$',
    help:
      'Which flow endpoints get PTR lookups. "external" (default) = only internet-classified IPs — internal/known-device IPs are already identified by the inventory and never queried. "all" = also reverse-resolve INTERNAL IPs that have no inventory hostname (e.g. CGNAT or unmanaged private ranges).',
  },
  {
    key: 'rdnsMode',
    label: 'Reverse-DNS resolver mode',
    type: 'string',
    category: 'Flows',
    default: 'system',
    envVar: 'UNM_RDNS_MODE',
    pattern: '^(system|custom|doh)$',
    help:
      'Which resolver answers PTR queries. "system" = the container\'s default DNS (Docker DNS → host resolv.conf) — zero configuration, what UNM used before. "custom" = your own nameservers from "Reverse-DNS nameservers", queried over plain DNS/UDP with the configured strategy. "doh" = DNS-over-HTTPS against an RFC 8484 endpoint (e.g. https://dns.google/resolve) — useful where UDP/53 is blocked but HTTPS egress exists.',
  },
  {
    key: 'rdnsServers',
    label: 'Reverse-DNS nameservers',
    type: 'string',
    category: 'Flows',
    default: '',
    envVar: 'UNM_RDNS_SERVERS',
    maxLength: 512,
    validate: (v) => {
      // Comma-separated "host" or "host:port"; reject bare IPv6 literals.
      for (const raw of String(v).split(',')) {
        const entry = raw.trim();
        if (!entry) continue;
        const lastColon = entry.lastIndexOf(':');
        if (lastColon <= 0) {
          if (entry.includes(':')) throw new Error(`invalid nameserver "${entry}" (expected "host" or "host:port")`);
          continue; // bare hostname — fine
        }
        const host = entry.slice(0, lastColon);
        const port = Number(entry.slice(lastColon + 1));
        if (host.includes(':')) throw new Error(`IPv6 nameservers need bracket syntax — got "${entry}"`);
        if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`invalid nameserver "${entry}" (expected "host" or "host:port")`);
      }
    },
    help:
      'Only used when the resolver mode is "custom". Comma-separated list of nameservers, each "host" or "host:port" (default port 53) — e.g. "10.0.0.53, 192.168.1.1:5353". Order matters for failover; with the round-robin strategy lookups rotate across them.',
  },
  {
    key: 'rdnsStrategy',
    label: 'Reverse-DNS server strategy',
    type: 'string',
    category: 'Flows',
    default: 'failover',
    envVar: 'UNM_RDNS_STRATEGY',
    pattern: '^(failover|round-robin)$',
    help:
      'How multiple custom nameservers are used. "failover" = try in order, stick to the last server that answered (fastest path when one resolver is primary). "round-robin" = rotate across all servers per lookup (load-spreads queries over several resolvers).',
  },
  {
    key: 'rdnsDohUrl',
    label: 'Reverse-DNS DOH endpoint',
    type: 'string',
    category: 'Flows',
    default: 'https://dns.google/resolve',
    envVar: 'UNM_RDNS_DOH_URL',
    maxLength: 512,
    validate: (v) => { new URL(String(v)); }, // throws on a malformed URL → 400
    help:
      'Only used when the resolver mode is "doh". Base URL of an RFC 8484 DNS-over-HTTPS endpoint — UNM appends "/resolve?name=…&type=PTR" to it. Examples: https://dns.google/resolve, https://cloudflare-dns.com/dns-query, or a self-hosted blocky/pihole DOH front.',
  },
  {
    key: 'rdnsPositiveTtlHours',
    label: 'Reverse-DNS positive result TTL',
    type: 'integer',
    category: 'Flows',
    unit: 'h',
    min: 1,
    max: 720,
    default: 24,
    envVar: 'UNM_RDNS_POSITIVE_TTL_HOURS',
    help:
      'How long a successful PTR result (an IP → hostname mapping) is reused before re-querying. Lower = fresher names but more DNS traffic; higher = less traffic but stale hostnames linger.',
  },
  {
    key: 'rdnsNegativeTtlMinutes',
    label: 'Reverse-DNS negative result TTL',
    type: 'integer',
    category: 'Flows',
    unit: 'min',
    min: 1,
    max: 1440,
    default: 15,
    envVar: 'UNM_RDNS_NEGATIVE_TTL_MINUTES',
    help:
      'How long a FAILED or empty PTR result is cached before retrying. Kept short on purpose so a transient resolver outage (or DNS not ready right after a container start) self-heals within minutes instead of pinning "no hostname" for hours.',
  },
  {
    key: 'rdnsBatchLimit',
    label: 'Reverse-DNS lookups per beat',
    type: 'integer',
    category: 'Flows',
    unit: 'lookups',
    min: 10,
    max: 5_000,
    default: 200,
    envVar: 'UNM_RDNS_BATCH_LIMIT',
    help:
      'Scalability cap: the maximum number of NEW live PTR lookups a single worker beat may perform. On large networks with many distinct external IPs the backlog drains over several beats instead of bursting thousands of queries at once; already-cached IPs never count against it.',
  },
  {
    key: 'rdnsBackfillWindowDays',
    label: 'Reverse-DNS backfill window',
    type: 'integer',
    category: 'Flows',
    unit: 'days',
    min: 1,
    max: 365,
    default: 7,
    envVar: 'UNM_RDNS_BACKFILL_WINDOW_DAYS',
    help:
      'How far back the history write-back reaches. New flows are enriched live as they land; this only bounds how much OLDER flow_agg_5m history gets hostnames written in by the budgeted backfill beat. Keep it small on large fleets — an unbounded full-history UPDATE across every weekly partition is what made beats take an hour+.',
  },
  {
    key: 'rdnsWriteBackTimeoutMs',
    label: 'Reverse-DNS write-back timeout',
    type: 'integer',
    category: 'Flows',
    unit: 'ms',
    min: 10_000,
    max: 3_600_000,
    default: 300_000,
    envVar: 'UNM_RDNS_WRITE_BACK_TIMEOUT_MS',
    help:
      'Hard ceiling for each history write-back chunk (hostnames written into flow_agg_5m in per-IP groups — see the write-back chunk size). Each statement is a window-bounded equality update; if a chunk exceeds this timeout it is rolled back and retried on a later beat, while completed chunks persist — so a timeout costs only the failed group, not the whole backfill. Retries are always safe because only still-empty rows are updated. Raise it only if you see chunks being cut off.',
  },
  {
    key: 'rdnsTimeoutMs',
    label: 'Reverse-DNS query timeout',
    type: 'integer',
    category: 'Flows',
    unit: 'ms',
    min: 500,
    max: 30_000,
    default: 2_000,
    envVar: 'UNM_RDNS_TIMEOUT_MS',
    help:
      'Hard cap per individual PTR query (UDP or DOH). A dead or slow resolver fails over to the next server / is cached as a negative instead of stalling the enrichment beat.',
  },

  // Flow security insights (Flows page "Security" section; workers/flowSecurity.ts).
  // Deterministic heuristics over the enriched flow_agg_5m / flow_agg_1h tiers —
  // new internet destinations, horizontal port scans and sustained-egress
  // anomalies. Findings are recorded in flow_security_findings and raise
  // notifications; they can also drive automation rules (securityFinding trigger).
  {
    key: 'flowSecurityEnabled',
    label: 'Flow security insights',
    type: 'boolean',
    category: 'Flows',
    default: true,
    envVar: 'UNM_FLOW_SECURITY_ENABLED',
    help:
      'Master switch for the flow-based security detectors (new internet destinations, horizontal port scans, sustained-egress anomalies). Findings appear in the Flows page "Security" section and raise notifications; turning this off stops new detections but keeps existing findings visible.',
  },
  {
    key: 'flowSecuritySeenSetTimeoutMs',
    label: 'Seen-set baseline load timeout',
    type: 'integer',
    category: 'Flows',
    unit: 'ms',
    min: 10_000,
    max: 3_600_000,
    default: 120_000,
    envVar: 'UNM_FLOW_SECURITY_SEEN_SET_TIMEOUT_MS',
    help:
      'How long the seen-destination baseline load (reading the persistent flow_security_seen_dst table) and each historical-backfill chunk may run before they are killed and retried on the next beat. The table is small, so this only guards against pool/DB pathology — raise it only if you see baseline errors on the Workers page.',
  },
  {
    key: 'flowSecuritySeenSetBackfillDays',
    label: 'Seen-set backfill depth (days)',
    type: 'integer',
    category: 'Flows',
    unit: 'days',
    min: 1,
    max: 365,
    default: 30,
    envVar: 'UNM_FLOW_SECURITY_SEEN_SET_BACKFILL_DAYS',
    help:
      'How far back the historical seen-destination backfill covers before the new-destination detector goes live. Needed after an upgrade (the persistent baseline table starts empty) or a baseline reset, so the fleet\'s own past is not mistaken for "new destinations". Lower = detector activates sooner but older destinations may be flagged once; raising it later and resetting the baseline re-covers more history.',
  },
  {
    key: 'flowSecuritySeenSetBackfillChunkHours',
    label: 'Seen-set backfill chunk size (hours)',
    type: 'integer',
    category: 'Flows',
    unit: 'h',
    min: 1,
    max: 168,
    default: 48,
    envVar: 'UNM_FLOW_SECURITY_SEEN_SET_BACKFILL_CHUNK_HOURS',
    help:
      'How much flow history each backfill chunk absorbs per beat (one beat = one chunk). Bounds the database load of the backfill: smaller chunks mean a longer backfill but lighter beats. Each chunk runs inside the seen-set load timeout setting.',
  },
  {
    key: 'flowSecurityNewDstAlertMinBytes',
    label: 'New destination alert threshold',
    type: 'integer',
    category: 'Flows',
    unit: 'bytes',
    min: 0,
    max: 1_099_511_627_776,
    default: 1_048_576,
    envVar: 'UNM_FLOW_SECURITY_NEW_DST_ALERT_MIN_BYTES',
    help:
      'A destination IP never seen before on this network is always RECORDED as a finding; it raises a NOTIFICATION only when the source transferred at least this many estimated bytes to it in the triggering window. 0 = notify for every new destination (noisy — normal web browsing visits new sites all the time).',
  },
  {
    key: 'flowSecurityScanMinDsts',
    label: 'Port-scan threshold (distinct destinations)',
    type: 'integer',
    category: 'Flows',
    unit: 'dsts/5min',
    min: 2,
    max: 10_000,
    default: 10,
    envVar: 'UNM_FLOW_SECURITY_SCAN_MIN_DSTS',
    help:
      'One internal source talking to at least this many DISTINCT destination IPs within a single 5-minute flow bucket is flagged as a horizontal port-scan candidate (critical at three times this value). Raise it if legitimate fleet-wide updates or scans trip the detector.',
  },
  {
    key: 'flowSecurityEgressWindowHours',
    label: 'Egress anomaly window',
    type: 'integer',
    category: 'Flows',
    unit: 'hours',
    min: 1,
    max: 72,
    default: 6,
    envVar: 'UNM_FLOW_SECURITY_EGRESS_WINDOW_HOURS',
    help:
      'Rolling window (ending at the newest rolled-up bucket) over which per-pair internet egress is summed for the sustained-egress detector.',
  },
  {
    key: 'flowSecurityEgressMinBytes',
    label: 'Egress anomaly candidate floor',
    type: 'integer',
    category: 'Flows',
    unit: 'bytes',
    min: 1_048_576,
    max: 1_099_511_627_776,
    default: 262_144_000,
    envVar: 'UNM_FLOW_SECURITY_EGRESS_MIN_BYTES',
    help:
      'A (source → internet destination) pair only becomes a candidate for the sustained-egress detector when it moved at least this many estimated bytes inside the egress window. Pairs below the floor are ignored entirely.',
  },
  {
    key: 'flowSecurityEgressBaselineDays',
    label: 'Egress baseline lookback',
    type: 'integer',
    category: 'Flows',
    unit: 'days',
    min: 1,
    max: 90,
    default: 14,
    envVar: 'UNM_FLOW_SECURITY_EGRESS_BASELINE_DAYS',
    help:
      'How far back (hourly aggregate tier) the detector looks for a pair\'s historical per-hour egress to compute its median baseline. The current window must exceed this median by at least the configured multiple to be flagged.',
  },
  {
    key: 'flowSecurityEgressBaselineMultiple',
    label: 'Egress anomaly baseline multiple',
    type: 'integer',
    category: 'Flows',
    unit: '×',
    min: 2,
    max: 50,
    default: 3,
    envVar: 'UNM_FLOW_SECURITY_EGRESS_BASELINE_MULTIPLE',
    help:
      'The current egress window must be at least this multiple of the pair\'s historical per-hour median (and above the candidate floor) to raise a finding. A pair with no history is not flagged here — first-time destinations are covered by the new-destination detector.',
  },
  {
    key: 'flowSecurityBeaconMinBuckets',
    label: 'Beaconing threshold (active buckets)',
    type: 'integer',
    category: 'Flows',
    unit: 'buckets/24h',
    min: 4,
    max: 100,
    default: 6,
    envVar: 'UNM_FLOW_SECURITY_BEACON_MIN_BUCKETS',
    help:
      'A (source → internet destination) pair active in at least this many distinct 5-minute buckets inside the beaconing window becomes a candidate. Combined with the jitter gate, this is what separates periodic C2 check-ins from bursty normal traffic.',
  },
  {
    key: 'flowSecurityBeaconMaxJitterPercent',
    label: 'Beaconing max jitter',
    type: 'integer',
    category: 'Flows',
    unit: '%',
    min: 0,
    max: 100,
    default: 25,
    envVar: 'UNM_FLOW_SECURITY_BEACON_MAX_JITTER_PERCENT',
    help:
      'Maximum allowed jitter (coefficient of variation × 100) of the inter-bucket intervals for a pair to count as beaconing. 0 = perfectly periodic only; raise it if real C2 with timing noise is missed, lower it if bursty transfers false-positive.',
  },
  {
    key: 'flowSecurityBeaconWindowHours',
    label: 'Beaconing window',
    type: 'integer',
    category: 'Flows',
    unit: 'hours',
    min: 1,
    max: 72,
    default: 24,
    envVar: 'UNM_FLOW_SECURITY_BEACON_WINDOW_HOURS',
    help:
      'Rolling window over which the beacon detector counts a pair\'s active 5-minute buckets. Longer windows catch slow beacons (hourly check-ins) but need proportionally more history.',
  },
  {
    key: 'flowSecurityBeaconMaxAvgBytesPerBucket',
    label: 'Beaconing max avg bytes per bucket',
    type: 'integer',
    category: 'Flows',
    unit: 'bytes',
    min: 65_536,
    max: 1_099_511_627_776,
    default: 4_194_304,
    envVar: 'UNM_FLOW_SECURITY_BEACON_MAX_AVG_BYTES_PER_BUCKET',
    help:
      'Pairs whose average estimated bytes per active bucket exceed this are NOT flagged as beacons — a sustained heavy transfer is an exfiltration candidate (sustained-egress detector\'s domain), not a check-in. Beacons are small keep-alives.',
  },
  {
    key: 'flowSecurityFindingsRetentionDays',
    label: 'Flow security findings retention',
    type: 'integer',
    category: 'Retention',
    unit: 'days',
    min: 1,
    max: 365,
    default: 30,
    envVar: 'UNM_FLOW_SECURITY_FINDINGS_RETENTION_DAYS',
    help:
      'How many days flow security findings are kept (counted from lastSeenAt). Findings not re-observed for 24 h auto-resolve; resolved rows are pruned by this retention.',
  },

  // Threat intelligence (Security page "Threat Intelligence" section; workers/threatIntel.ts).
  // IOC feed sources are managed as rows (POST /threat-intel/sources) — these
  // settings steer the fetch worker and matching. Fetched indicators land in
  // threat_iocs; matches against flow destinations + firewall-event IPs raise
  // 'ioc-hit' findings in flow_security_findings (same pipeline as the flow
  // security detectors: notifications + securityFinding automation trigger).
  {
    key: 'threatIntelEnabled',
    label: 'Threat intelligence matching',
    type: 'boolean',
    category: 'Security',
    default: true,
    envVar: 'UNM_THREAT_INTEL_ENABLED',
    help:
      'Master switch for the threat-intel worker. When on, configured IOC feed sources are fetched through the web-fetch plugin and every flow destination plus firewall-event IP is checked against the active indicators; hits raise "threat intel hit" findings (notifications + securityFinding automation trigger). Turning this off stops fetching and matching but keeps existing data visible.',
  },

  // DNS security heuristics (workers/dnsSecurity.ts) — deterministic DGA and
  // tunneling detectors over dns_query_events. Findings land in the shared
  // flow_security_findings pipeline (kinds 'dga' / 'dns-tunnel').
  {
    key: 'dnsSecurityEnabled',
    label: 'DNS security heuristics',
    type: 'boolean',
    category: 'Security',
    default: true,
    envVar: 'UNM_DNS_SECURITY_ENABLED',
    help:
      'Master switch for the DNS heuristic detectors (DGA-like domains and DNS tunneling) over ingested resolver query logs. Findings appear in the Flows page "Security" section alongside the flow-based findings; turning this off stops new detections but keeps existing findings visible.',
  },
  {
    key: 'dnsSecurityDgaMinLabelLen',
    label: 'DGA minimum label length',
    type: 'integer',
    category: 'Security',
    unit: 'chars',
    min: 8,
    max: 63,
    default: 12,
    envVar: 'UNM_DNS_SECURITY_DGA_MIN_LABEL_LEN',
    help:
      'A domain is scored as DGA-like only when its longest non-TLD label has at least this many characters. Short labels are almost always human-readable.',
  },
  {
    key: 'dnsSecurityDgaMinEntropyX10',
    label: 'DGA minimum label entropy (×10)',
    type: 'integer',
    category: 'Security',
    unit: 'bits/char ×10',
    min: 25,
    max: 60,
    default: 36,
    envVar: 'UNM_DNS_SECURITY_DGA_MIN_ENTROPY_X10',
    help:
      'Minimum Shannon entropy (bits per character, ×10) of the longest non-TLD label. Random strings sit near 4.7 for lowercase; typical English words stay below ~3.5. Stored ×10 because settings are integers.',
  },
  {
    key: 'dnsSecurityDgaMaxVowelRatioPercent',
    label: 'DGA max vowel ratio',
    type: 'integer',
    category: 'Security',
    unit: '%',
    min: 0,
    max: 60,
    default: 25,
    envVar: 'UNM_DNS_SECURITY_DGA_MAX_VOWEL_RATIO_PERCENT',
    help:
      'Maximum vowel share (a/e/i/o/u, in percent) of the longest non-TLD label. DGA strings are consonant-heavy; English averages ~36–40%. All three DGA gates (length + entropy + vowel ratio) must hold.',
  },
  {
    key: 'dnsSecurityDgaMinDistinctDomainsPerClient',
    label: 'DGA min distinct domains per client',
    type: 'integer',
    category: 'Security',
    unit: 'domains/window',
    min: 1,
    max: 10_000,
    default: 10,
    envVar: 'UNM_DNS_SECURITY_DGA_MIN_DISTINCT_DOMAINS_PER_CLIENT',
    help:
      'Volume gate for DGA findings: a client must query at least this many DISTINCT DGA-like domains inside the volume window before any of them are reported. Real DGA campaigns generate dozens to hundreds of names per host; legitimate services with random-looking subdomain tokens (OneDrive, CloudFront, k8s ELBs) typically produce only a handful. Set 1 to report every DGA-like domain immediately.',
  },
  {
    key: 'dnsSecurityDgaVolumeWindowHours',
    label: 'DGA volume window',
    type: 'integer',
    category: 'Security',
    unit: 'hours',
    min: 1,
    max: 168,
    default: 24,
    envVar: 'UNM_DNS_SECURITY_DGA_VOLUME_WINDOW_HOURS',
    help:
      'Rolling window over which distinct DGA-like domains per client are counted for the volume gate.',
  },
  {
    key: 'dnsSecurityDgaBaseDomainWhitelist',
    label: 'DGA base-domain whitelist',
    type: 'string',
    category: 'Security',
    default: 'cloudapp.azure.com, cloudfront.net, amazonaws.com, a2z.com, myhomescreen.tv, pubmnet.com',
    maxLength: 1024,
    envVar: 'UNM_DNS_SECURITY_DGA_BASE_DOMAIN_WHITELIST',
    help:
      'Comma-separated domains that are NEVER scored as DGA — a query matches when its domain equals an entry or sits under it (e.g. "cloudapp.azure.com" covers every OneDrive-for-Business endpoint). Use for cloud/CDN services that legitimately use random-looking subdomain tokens (CloudFront distribution ids, AWS ELB names, Alexa device services). Extend the list when a new service false-positives; leave empty to disable.',
  },
  {
    key: 'dnsSecurityTunnelWindowHours',
    label: 'DNS tunneling window',
    type: 'integer',
    category: 'Security',
    unit: 'hours',
    min: 1,
    max: 24,
    default: 1,
    envVar: 'UNM_DNS_SECURITY_TUNNEL_WINDOW_HOURS',
    help:
      'Rolling window over which per-client query counts and subdomain label lengths are aggregated for the tunneling detector.',
  },
  {
    key: 'dnsSecurityTunnelMinQueries',
    label: 'DNS tunneling min queries',
    type: 'integer',
    category: 'Security',
    unit: 'queries/window',
    min: 5,
    max: 10_000,
    default: 30,
    envVar: 'UNM_DNS_SECURITY_TUNNEL_MIN_QUERIES',
    help:
      'A client must issue at least this many subdomain-bearing queries to the same base domain inside the tunneling window before it becomes a candidate.',
  },
  {
    key: 'dnsSecurityTunnelMinAvgLabelLen',
    label: 'DNS tunneling min avg label length',
    type: 'integer',
    category: 'Security',
    unit: 'chars',
    min: 8,
    max: 63,
    default: 24,
    envVar: 'UNM_DNS_SECURITY_TUNNEL_MIN_AVG_LABEL_LEN',
    help:
      'The average subdomain label length (labels left of the base domain) must reach this many characters. Tunneling tools encode data into very long labels; normal clients rarely exceed ~15.',
  },
  {
    key: 'threatIntelFetchIntervalMinutes',
    label: 'Threat-intel fetch interval',
    type: 'integer',
    category: 'Security',
    unit: 'min',
    min: 5,
    max: 1440,
    default: 60,
    envVar: 'UNM_THREAT_INTEL_FETCH_INTERVAL_MINUTES',
    help:
      'How often each enabled IOC feed source is re-fetched. A fetch is an authoritative snapshot — indicators absent from the new list are dropped. New sources are fetched immediately on creation.',
  },
  {
    key: 'threatIntelMaxIocsPerSource',
    label: 'Threat-intel max IOCs per source',
    type: 'integer',
    category: 'Security',
    unit: 'IOCs',
    min: 1_000,
    max: 3_000_000,
    default: 500_000,
    envVar: 'UNM_THREAT_INTEL_MAX_IOCS_PER_SOURCE',
    help:
      'Safety cap on how many indicators one feed may contribute per fetch cycle (excess entries are skipped and counted in the source status — raise this if a large blocklist is truncated). The download itself is additionally bounded by a 64 MiB size limit.',
  },
  {
    key: 'threatIntelAutoPauseAfterFailures',
    label: 'Threat-intel auto-pause after failures',
    type: 'integer',
    category: 'Security',
    unit: 'failures',
    min: 0,
    max: 100,
    default: 5,
    envVar: 'UNM_THREAT_INTEL_AUTO_PAUSE_AFTER_FAILURES',
    help:
      'A feed that fails this many consecutive fetches is automatically disabled (paused) and its health turns red — Re-enable it from the Security page once the upstream problem is gone — its stored indicators stop matching while paused (like a manually disabled feed) and come back without a re-fetch when enabled again. 0 disables auto-pause.',
  },
  {
    key: 'logRulesEnabled',
    label: 'Log rule detection',
    type: 'boolean',
    category: 'Security',
    default: true,
    envVar: 'UNM_LOG_RULES_ENABLED',
    help:
      'Master switch for Sigma log-rule matching over ingested device log lines (syslog forwarding + tailed files). Hits raise "log rule" findings into the same pipeline as threat-intel hits — notifications plus the securityFinding automation trigger. While off, scanning pauses and the scan watermark does NOT advance, so re-enabling resumes from where it stopped.',
  },
  {
    key: 'logRulesScanLimitPerBeat',
    label: 'Log rule scan limit per beat',
    type: 'integer',
    category: 'Security',
    unit: 'lines/beat',
    min: 1_000,
    max: 200_000,
    default: 20_000,
    envVar: 'UNM_LOG_RULES_SCAN_LIMIT_PER_BEAT',
    help:
      'How many log lines the rule scanner may evaluate per minute. On a busy fleet the worker catches up over subsequent beats instead of spiking — raise this if you want faster catch-up after downtime.',
  },
  {
    key: 'logRuleFeedMaxGithubFiles',
    label: 'Log-rule feed max files (GitHub)',
    type: 'integer',
    category: 'Security',
    unit: 'files',
    min: 1,
    max: 10_000,
    default: 500,
    envVar: 'UNM_LOG_RULE_FEED_MAX_GITHUB_FILES',
    help:
      'Hard cap on how many YAML files a single GitHub-repo log-rule feed may fetch per sync. A folder above this aborts the whole sync (nothing is imported) — raise it to import large rule repositories, or narrow the feed path prefix instead. The per-file download is additionally bounded by a 2 MiB size limit.',
  },

  // Certificate monitoring (Certificates page).
  {
    key: 'certExpiryWarnDays',
    label: 'Certificate expiry warning window',
    type: 'integer',
    category: 'Security',
    unit: 'days',
    min: 1,
    max: 365,
    default: 30,
    envVar: 'CERT_EXPIRY_WARN_DAYS',
    help:
      'A certificate expiring within this many days raises a warning notification; an already-expired cert (or one whose issuer is expired) raises a critical one. The condition auto-resolves once the renewed cert is collected.',
  },
  {
    key: 'certPinningMode',
    label: 'Certificate pinning mode',
    type: 'string',
    category: 'Security',
    default: 'strict',
    envVar: 'CERT_PINNING_MODE',
    pattern: '^(strict|ignore)$',
    exposeToPlugins: true,
    help:
      'How plugins react when a device presents a DIFFERENT certificate or SSH host key than UNM has in its inventory. "strict" (default): the connection is refused and NO credentials are transmitted — a mismatch means re-keying OR an active man-in-the-middle; unknown endpoints are accepted once (TOFU) and pinned from then on. "ignore": legacy behavior, certificates are not verified against the inventory.',
  },

  // Security / session behaviour.
  {
    key: 'sessionTimeoutSeconds',
    label: 'Session timeout',
    type: 'integer',
    category: 'Security',
    unit: 's',
    min: 300,
    max: 604_800,
    default: 3_600,
    help:
      'How long a signed-in session (JWT) stays valid before the user must authenticate again. Applies to new logins; existing sessions keep their original expiry.',
  },
  {
    key: 'sessionWarnSeconds',
    label: 'Session warning lead time',
    type: 'integer',
    category: 'Security',
    unit: 's',
    min: 0,
    max: 3_600,
    default: 120,
    help:
      'How long BEFORE a session expires the web UI starts warning the user (amber banner with an "Extend" button). Set to 0 to disable the warning — the session then ends silently at its expiry. The countdown chip in the top bar is always shown.',
  },
  {
    key: 'apiRateLimitPerMinute',
    label: 'API rate limit (per client)',
    type: 'integer',
    category: 'Security',
    unit: 'req/min',
    min: 1,
    max: 10_000,
    default: 300,
    envVar: 'UNM_API_RATE_LIMIT_PER_MINUTE',
    help:
      'How many /v1 API requests one client (IP address) may make per rolling minute before the API answers 429 Too Many Requests. The webapp polls most pages every ~30 s, so several users behind one NAT share this budget — raise it if legitimate use trips the limit; lower it to be stricter against abuse. Login attempts have their own fixed, tighter limiter and are NOT affected by this setting. Takes effect immediately (5 s cache); no restart.',
  },
  {
    key: 'consoleTicketTtlMs',
    label: 'Console ticket lifetime',
    type: 'integer',
    category: 'Security',
    unit: 'ms',
    min: 10_000,
    max: 600_000,
    default: 60_000,
    help:
      'How long a single-use SSH console ticket stays valid before it is swept and rejected. Tickets are minted when the console opens; keep this short so an abandoned ticket cannot be replayed.',
  },
  {
    key: 'passkeyLoginEnabled',
    label: 'Passkey login',
    type: 'boolean',
    category: 'Security',
    default: false,
    help: 'When enabled, the login page offers "Sign in with passkey" as the primary sign-in method. The second factor is still decided by each user\'s credential policy. Password login remains available as a fallback.',
  },

  // Execution budgets (also exposed to plugins).
  {
    key: 'planStepTimeoutMs',
    label: 'Plan step timeout',
    type: 'integer',
    category: 'Execution',
    unit: 'ms',
    min: 5_000,
    max: 3_600_000,
    default: 60_000,
    exposeToPlugins: true,
    help:
      'Default per-step dispatch timeout when a plan step runs against a plugin. Individual catalog actions may override this with their own timeoutMs.',
  },
  {
    key: 'planStepRetryMaxAttempts',
    label: 'Plan step retries (default)',
    type: 'integer',
    category: 'Execution',
    min: 0,
    max: 10,
    default: 2,
    exposeToPlugins: true,
    help:
      'Total dispatch attempts per FAILED plan step by default (initial + retries — e.g. 2 = one initial attempt plus one retry), applied only when the failure is TRANSIENT (the plugin reports retryable=true, or the dispatch itself timed out / could not reach the plugin). A hard failure (validation error, missing object, …) always fails the plan immediately. Individual plans can override this with their own retry policy; 1 disables step retries globally.',
  },
  {
    key: 'planStepRetryWaitMs',
    label: 'Plan step retry wait (default)',
    type: 'integer',
    category: 'Execution',
    unit: 'ms',
    min: 1_000,
    max: 3_600_000,
    default: 15_000,
    exposeToPlugins: true,
    help:
      'How long the executor waits between two attempts of a failed plan step (default policy). A plugin can suggest a longer wait per failure via ActionResult.waitMs — e.g. when an appliance needs minutes to settle after an update — and that hint wins over this value for that attempt.',
  },
  {
    key: 'pluginDispatchTimeoutMs',
    label: 'Plugin action timeout',
    type: 'integer',
    category: 'Execution',
    unit: 'ms',
    min: 5_000,
    max: 3_600_000,
    default: 30_000,
    help:
      'Timeout for ad-hoc single-device action dispatches (e.g. a notification "dismiss alert" button). Longer-running plan steps use the plan step timeout instead.',
  },

  // Discovery cadence.
  {
    key: 'discoveryPollIntervalMs',
    label: 'Plugin discovery interval',
    type: 'integer',
    category: 'Discovery',
    unit: 'ms',
    min: 10_000,
    max: 3_600_000,
    default: 60_000,
    envVar: 'PLUGIN_POLL_INTERVAL_MS',
    help:
      'How often the API polls configured plugin endpoints for discovery (the mDNS/DNS-SD fallback). A new or restarted plugin appears within one interval.',
  },

  // Stack self-update feed (Updates page "UNM itself" card + row). Defaults to
  // the official public GitHub releases endpoint so a fresh install checks for
  // UNM updates out of the box; set empty to disable, or point at your own
  // manifest. Accepts a bare manifest ({latestVersion, notesUrl}), a GitHub
  // /releases array, or a single GitHub release object (/releases/latest).
  {
    key: 'updateFeedUrl',
    label: 'Update feed URL',
    type: 'string',
    category: 'Updates',
    default: 'https://api.github.com/repos/MichaelKirgus/UnifiedNetworkManager/releases/latest',
    envVar: 'UNM_UPDATE_FEED_URL',
    maxLength: 2048,
    help:
      'HTTPS URL of a JSON release manifest for UNM itself. Defaults to the official public GitHub releases endpoint (…/releases/latest) so new installs check for updates automatically. Accepts a bare manifest {"latestVersion":"1.2.3","notesUrl":"https://…"}, a GitHub /releases array, or a single GitHub release object. Set empty to disable — then only current versions are shown and no update notification is raised.',
  },
  {
    key: 'updateFeedCheckIntervalMs',
    label: 'Update check interval',
    type: 'integer',
    category: 'Updates',
    unit: 'ms',
    min: 60_000,
    max: 86_400_000,
    default: 900_000,
    envVar: 'UNM_UPDATE_FEED_CHECK_INTERVAL_MS',
    help:
      'How often the API actively re-checks the update feed and raises/clears the "UnifiedNetworkManager update available" notification. The Updates page itself refreshes on its own 30 s cadence; this only controls how promptly the admin is NOTIFIED (bell + badge) when a new release appears. Takes effect on the next beat; no restart.',
  },
  {
    key: 'updateFeedWebFetchProviderId',
    label: 'Update feed web-fetch instance',
    type: 'string',
    category: 'Updates',
    default: '',
    envVar: 'UNM_UPDATE_FEED_WEBFETCH_PROVIDER_ID',
    maxLength: 128,
    pluginCapability: 'webFetch',
    help:
      'The web-fetch plugin instance (capability `webFetch`) that downloads the update feed — the API itself never opens outbound internet connections. Empty = auto-resolve: the built-in Web Fetch plugin if online, otherwise any registered online web-fetch provider. Pick a specific instance to pin the check to it (e.g. an egress proxy in another network segment).',
  },

  // Central file repository — which file-repo plugin stores NEW uploads by default.
  {
    key: 'fileRepoDefaultProviderId',
    label: 'Default file repository',
    type: 'string',
    category: 'Files',
    default: '',
    envVar: 'FILE_REPO_PLUGIN_ID',
    maxLength: 128,
    pluginCapability: 'fileRepo',
    help:
      'The file-repo plugin (capability `fileRepo`) that stores new uploads by default — the Files page preselects it so you normally never have to pick a repo per upload. Empty = auto-resolve (the built-in local-storage repo, or the first online provider). Individual uploads can still override this from the Files page.',
  },
  {
    key: 'fileRepoDefaultRetentionPolicyId',
    label: 'Default retention policy for plugin uploads',
    type: 'string',
    category: 'Files',
    default: '',
    envVar: 'FILE_REPO_DEFAULT_RETENTION_POLICY_ID',
    maxLength: 128,
    retentionPolicyPicker: true,
    validate: async (value) => {
      if (!value.trim()) return; // empty = no default → files are kept forever
      const row = await db.query.repoRetentionPolicies.findFirst({ where: (t) => eq(t.id, value) });
      if (!row) {
        const e = new Error('"fileRepoDefaultRetentionPolicyId" must reference an existing retention policy');
        (e as { status?: number }).status = 400;
        throw e;
      }
    },
    help:
      'The retention policy automatically assigned to files that PLUGINS store in the repo — i.e. backups created by intents and scheduled actions (config backups, firmware images, …). The policy only applies when its own matchers (category / name pattern) fit the file, so a "config-backup"-scoped default never touches other categories. Files uploaded manually from the Files page are NOT affected; files with no policy at all are kept forever.',
  },

  // Certificate Authority (the unm-ca service — step-ca, see api/src/ca/).
  // These knobs are rendered into the CA's ca.json by writeStepCaConfig() and
  // hot-applied via SIGHUP; they do NOT take effect on already-issued leaves.
  {
    key: 'caLeafMinDays',
    label: 'CA leaf minimum lifetime',
    type: 'integer',
    category: 'Certificate Authority',
    unit: 'days',
    min: 1,
    max: 3650,
    default: 7,
    envVar: 'UNM_CA_LEAF_MIN_DAYS',
    onChange: () => require('./ca/stepCaConfig').writeStepCaConfig(),
    help:
      'Shortest validity the CA will issue for a plugin/API leaf certificate. Requests below this are clamped up. Keep short so revoked or leaked leaves die quickly.',
  },
  {
    key: 'caLeafMaxDays',
    label: 'CA leaf maximum lifetime',
    type: 'integer',
    category: 'Certificate Authority',
    unit: 'days',
    min: 1,
    max: 3650,
    default: 365,
    envVar: 'UNM_CA_LEAF_MAX_DAYS',
    onChange: () => require('./ca/stepCaConfig').writeStepCaConfig(),
    help:
      'Longest validity the CA will issue for a leaf certificate. Requests above this are clamped down.',
  },
  {
    key: 'caLeafDefaultDays',
    label: 'CA leaf default lifetime',
    type: 'integer',
    category: 'Certificate Authority',
    unit: 'days',
    min: 1,
    max: 3650,
    default: 90,
    envVar: 'UNM_CA_LEAF_DEFAULT_DAYS',
    onChange: () => require('./ca/stepCaConfig').writeStepCaConfig(),
    help:
      'Validity used when a client does not request a specific one. Clients renew at ~2/3 of their leaf lifetime, so this also sets the renewal cadence.',
  },
  {
    key: 'caEnrollmentPublicBaseUrl',
    label: 'Enrollment portal base URL',
    type: 'string',
    category: 'Certificate Authority',
    default: '',
    envVar: 'UNM_CA_ENROLLMENT_BASE_URL',
    maxLength: 500,
    help: 'Public base URL of this UNM instance used in EAP-TLS enrollment invite links (e.g. https://unm.example.org). Leave empty to fall back to the Origin of the request that created the invite — set it when the API is reached through a different public hostname (reverse proxy, DMZ sidecar).',
  },
  {
    key: 'caAcmeEnrollmentPolicy',
    label: 'ACME enrollment policy',
    type: 'string',
    category: 'Certificate Authority',
    default: 'any',
    envVar: 'UNM_CA_ACME_ENROLLMENT_POLICY',
    pattern: '^(deny|allowlist|any)$',
    onChange: () => require('./ca/stepCaConfig').writeStepCaConfig(),
    help:
      'Who may request a certificate from the CA over ACME. "any" (default) — any name that passes its http-01 challenge is issued, so new plugins enroll without extra setup. "allowlist" — only names in "CA allowed DNS names" are issued. "deny" — no ACME enrollment at all (the CA stays manageable via its admin credential). Hot-applied to the running CA.',
  },
  {
    key: 'caAllowedDnsNames',
    label: 'CA allowed DNS names (SAN allow-list)',
    type: 'string',
    category: 'Certificate Authority',
    // Core UNM service names only — NO plugin catalog here. Every registered
    // plugin's advertised host is appended automatically at render time
    // (stepCaConfig.collectAllowedDnsNames), so third-party plugins enroll in
    // allowlist mode without anyone editing this list.
    default: 'unm-ca,localhost,api,mcp',
    envVar: 'UNM_CA_ALLOWED_DNS_NAMES',
    maxLength: 8192,
    onChange: () => require('./ca/stepCaConfig').writeStepCaConfig(),
    help:
      'Comma-separated DNS names the CA may put into leaf certificates. Only enforced when "ACME enrollment policy" is set to allowlist — in any mode this list is ignored, and in deny mode no ACME enrollment happens at all. The hosts of every registered plugin are added automatically on top of this list.',
  },
  {
    key: 'caAcmeChallenges',
    label: 'CA ACME challenge types',
    type: 'string',
    category: 'Certificate Authority',
    default: 'http-01',
    envVar: 'UNM_CA_ACME_CHALLENGES',
    pattern: '^(http-01|dns-01|tls-alpn-01)(,(http-01|dns-01|tls-alpn-01))*$',
    onChange: () => require('./ca/stepCaConfig').writeStepCaConfig(),
    help:
      'Which RFC 8555 challenge types the ACME provisioner accepts. http-01 (default) is what UNM plugins use — the CA fetches a token from the plugin over the compose network. dns-01 / tls-alpn-01 are opt-in for future remote-instance topologies.',
  },
  {
    key: 'caTlsMinVersion',
    label: 'CA minimum TLS version',
    type: 'string',
    category: 'Certificate Authority',
    default: '1.2',
    envVar: 'UNM_CA_TLS_MIN_VERSION',
    // Double-escape: the string literal must contain a backslash so that
    // `new RegExp(pattern)` sees `\.` (literal dot) rather than `.` (any char).
    pattern: '^(1\\.2|1\\.3)$',
    onChange: () => require('./ca/stepCaConfig').writeStepCaConfig(),
    help:
      'Minimum TLS version the CA\'s own listener negotiates (and the floor UNM documents for plugin listeners). 1.2 is the default; 1.3 requires all clients to support it.',
  },
  {
    key: 'caWifiCertDefaultDays',
    label: 'WiFi client cert default lifetime',
    type: 'integer',
    category: 'Certificate Authority',
    unit: 'days',
    min: 1,
    max: 3650,
    default: 1095,
    envVar: 'UNM_CA_WIFI_CERT_DEFAULT_DAYS',
    onChange: () => require('./ca/stepCaConfig').writeStepCaConfig(),
    help:
      "Validity used when a WiFi (EAP-TLS) client certificate enrollment does not specify days — 3 years by default. Rendered into the unm-admin provisioner's own claims block, so it does NOT affect plugin/API mTLS leaves. The actual issued validity is additionally clamped to the CA chain expiry minus a 7-day safety margin.",
  },
  {
    key: 'caWifiCertMaxDays',
    label: 'WiFi client cert maximum lifetime',
    type: 'integer',
    category: 'Certificate Authority',
    unit: 'days',
    min: 1,
    max: 3650,
    default: 3650,
    envVar: 'UNM_CA_WIFI_CERT_MAX_DAYS',
    onChange: () => require('./ca/stepCaConfig').writeStepCaConfig(),
    help:
      "Hard cap for WiFi (EAP-TLS) client certificate validity — step-ca enforces it per-provisioner, so requests above this are clamped down. Raise it to issue long-lived certificates (e.g. 10 years); the CA chain expiry still limits what can actually be issued.",
  },
  {
    key: 'caName',
    label: 'CA name',
    type: 'string',
    category: 'Certificate Authority',
    default: 'UNM CA',
    envVar: 'UNM_CA_NAME',
    maxLength: 128,
    help:
      'The name baked into the CA root and intermediate certificate subjects — step-ca derives "O=<name>, CN=<name> Root CA" and "CN=<name> Intermediate CA". Editing this does NOT rename the live CA: use the CA tab in the RADIUS page to re-bootstrap, which regenerates the whole chain under the new name and re-issues every client certificate.',
  },

  // CA subject DN customization (plan docs/superpowers/plans/2026-12-15-ca-custom-dn.md):
  // optional RDN attributes for the CA's own root + intermediate certificate
  // subjects. Like caName these apply ONLY at generation / re-bootstrap (no
  // onChange — nothing live changes); the CA entrypoint persists the effective
  // values to /data/ca/ca-dn-spec.json and reuses them for intermediate
  // renewal and re-bootstrap. All five empty = the native `step ca init`
  // path (turnkey default — identical behaviour to before the feature).
  // Validation is shared with the rebootstrap route via dnSpec, so the
  // Settings UI, updateSetting, and POST /ca/rebootstrap enforce one rule.
  {
    key: 'caOrganization',
    label: 'CA organization (O)',
    type: 'string',
    category: 'Certificate Authority',
    default: '',
    envVar: 'UNM_CA_ORGANIZATION',
    maxLength: 64,
    validate: (value) => {
      const err = validateCaDnFieldValue('organization', value);
      if (err) throw new Error(err);
    },
    help:
      'Optional organization (O=) attribute for the CA root and intermediate certificate subjects. Applied when the CA is generated or re-bootstrapped (CA tab in the RADIUS page) — editing this does NOT change the live CA. Empty = attribute omitted. Can also be set for a fresh install via UNM_CA_ORGANIZATION.',
  },
  {
    key: 'caOrganizationalUnit',
    label: 'CA organizational unit (OU)',
    type: 'string',
    category: 'Certificate Authority',
    default: '',
    envVar: 'UNM_CA_ORGANIZATIONAL_UNIT',
    maxLength: 64,
    validate: (value) => {
      const err = validateCaDnFieldValue('organizationalUnit', value);
      if (err) throw new Error(err);
    },
    help:
      'Optional organizational unit (OU=) attribute for the CA root and intermediate certificate subjects — same lifecycle as CA organization: applied at generation / re-bootstrap, empty = omitted (UNM_CA_ORGANIZATIONAL_UNIT).',
  },
  {
    key: 'caCountry',
    label: 'CA country (C)',
    type: 'string',
    category: 'Certificate Authority',
    default: '',
    envVar: 'UNM_CA_COUNTRY',
    maxLength: 3,
    validate: (value) => {
      const err = validateCaDnFieldValue('country', value);
      if (err) throw new Error(err);
    },
    help:
      'Optional country (C=) attribute for the CA root and intermediate certificate subjects — a 2-3 letter code such as DE. Applied at generation / re-bootstrap, empty = omitted (UNM_CA_COUNTRY).',
  },
  {
    key: 'caProvince',
    label: 'CA state/province (ST)',
    type: 'string',
    category: 'Certificate Authority',
    default: '',
    envVar: 'UNM_CA_PROVINCE',
    maxLength: 64,
    validate: (value) => {
      const err = validateCaDnFieldValue('province', value);
      if (err) throw new Error(err);
    },
    help:
      'Optional state/province (ST=) attribute for the CA root and intermediate certificate subjects — same lifecycle as CA organization: applied at generation / re-bootstrap, empty = omitted (UNM_CA_PROVINCE).',
  },
  {
    key: 'caLocality',
    label: 'CA locality (L)',
    type: 'string',
    category: 'Certificate Authority',
    default: '',
    envVar: 'UNM_CA_LOCALITY',
    maxLength: 64,
    validate: (value) => {
      const err = validateCaDnFieldValue('locality', value);
      if (err) throw new Error(err);
    },
    help:
      'Optional locality (L=) attribute for the CA root and intermediate certificate subjects — same lifecycle as CA organization: applied at generation / re-bootstrap, empty = omitted (UNM_CA_LOCALITY).',
  },

  // RADIUS / WiFi EAP-TLS (the unm-radius sidecar — FreeRADIUS, see api/src/radius/).
  // These knobs are rendered into the raddb files on the shared volume by
  // writeRadiusConfig() and hot-applied via SIGHUP; revocation is enforced per-auth
  // against the revoked_serials table (step-ca has no CRL endpoint).
  {
    key: 'radiusEnabled',
    label: 'RADIUS server enabled',
    type: 'boolean',
    category: 'RADIUS',
    default: true,
    envVar: 'UNM_RADIUS_ENABLED',
    onChange: () => require('./radius/radiusConfig').writeRadiusConfig(),
    help:
      'Master switch for the unm-radius sidecar (FreeRADIUS EAP-TLS). When off, no config is rendered and the service should not be started. WiFi clients authenticate with certificates issued by UNM\'s own CA.',
  },
  {
    key: 'radiusAccountingEnabled',
    label: 'RADIUS accounting enabled',
    type: 'boolean',
    category: 'RADIUS',
    default: true,
    envVar: 'UNM_RADIUS_ACCOUNTING_ENABLED',
    onChange: () => require('./radius/radiusConfig').writeRadiusConfig(),
    help:
      'Write RADIUS accounting (start/interim/stop) to the radacct table in UNM\'s Postgres via FreeRADIUS\' SQL module. Powers the WiFi session view on the Certificates page.',
  },
  {
    key: 'radiusAuthLogRetentionDays',
    label: 'RADIUS auth log retention (days)',
    type: 'integer',
    category: 'RADIUS',
    unit: 'days',
    min: 1,
    max: 3650,
    default: 30,
    envVar: 'UNM_RADIUS_AUTH_LOG_RETENTION_DAYS',
    help:
      "How long rows in the RADIUS authentication log (radpostauth — one row per completed EAP-TLS auth attempt, accept and reject) are kept. The radiusMonitor worker prunes older rows; failed logins also raise notifications while they happen.",
  },
  {
    key: 'radiusTrustedCaPem',
    label: 'RADIUS trusted CA roots (PEM)',
    type: 'string',
    category: 'RADIUS',
    default: '',
    envVar: 'UNM_RADIUS_TRUSTED_CA_PEM',
    validate: (s) => {
      // F5: empty = unset (the render gate skips). Otherwise the value must be
      // pure certificate PEM — garbage or key material rendered into
      // trusted-ca.pem lands in ca/bundle.pem and fails rlm_eap_tls
      // instantiation, taking down EVERY EAP-TLS auth (see
      // src/radius/trustedCaPem.test.ts). The render gate is the second layer.
      if (!s.trim()) return;
      if (!isValidTrustedCaPem(s)) {
        throw new Error(
          'radiusTrustedCaPem: value must be a PEM certificate (or empty) — no key material allowed',
        );
      }
    },
    onChange: () => require('./radius/radiusConfig').writeRadiusConfig(),
    help:
      "Extra CA root certificates (PEM, one or more) the RADIUS server trusts for EAP-TLS client validation — on top of UNM's own CA. A RADIUS failover slave receives this automatically from its replication source (the primary's root); you can also paste a PEM here manually. Public certificate data only — no keys.",
  },
  {
    key: 'radiusRejectBurstEnabled',
    label: 'RADIUS reject-burst alert',
    type: 'boolean',
    category: 'RADIUS',
    default: true,
    envVar: 'UNM_RADIUS_REJECT_BURST_ENABLED',
    help:
      'Raise an aggregated notification when the SAME client is rejected repeatedly within a configurable window — the "keeps failing" view on top of the per-reject notification (which dedupes per username). A client with a recent successful auth is not alerted. The alert resolves when the client authenticates successfully or the burst falls out of the window. The radiusMonitor worker reads this setting live on every beat.',
  },
  {
    key: 'radiusRejectBurstThreshold',
    label: 'RADIUS reject-burst threshold',
    type: 'integer',
    category: 'RADIUS',
    min: 2,
    max: 1000,
    default: 5,
    envVar: 'UNM_RADIUS_REJECT_BURST_THRESHOLD',
    help:
      'How many rejected EAP-TLS attempts by the SAME client — same MAC address, else same username — within the burst window trigger the alert. Clients with a successful auth inside the window are not alerted (they recovered).',
  },
  {
    key: 'radiusRejectBurstWindowMinutes',
    label: 'RADIUS reject-burst window',
    type: 'integer',
    category: 'RADIUS',
    unit: 'minutes',
    min: 5,
    max: 1440,
    default: 60,
    envVar: 'UNM_RADIUS_REJECT_BURST_WINDOW_MINUTES',
    help:
      'Rolling window (minutes) in which a client\'s rejects are counted for the burst alert. Larger windows catch slow burns; smaller windows react faster.',
  },

  // Fleet rollout safety net (network.create plans).
  {
    key: 'rolloutOverlapMode',
    label: 'Rollout overlap mode',
    type: 'string',
    category: 'Execution',
    default: 'warn',
    envVar: 'UNM_ROLLOUT_OVERLAP_MODE',
    pattern: '^(warn|block)$',
    help:
      'How the server-side network-overlap check treats a rollout whose name, subnet or VLAN ID collides with an already-detected live network. "warn" (default): plan creation proceeds — NAT\'d remote sites and multi-site designs legitimately reuse names/subnets/VLAN ids. "block": such rollouts are REJECTED at plan creation until the overlap is resolved or this setting is switched back to warn.',
  },

  // Public NTP reference monitoring (Time page "Time base" card). The ntpReferences
  // worker polls each configured public server and compares its served instant
  // against UNM's own clock — a large |drift| means the fleet's time base is off.
  {
    key: 'ntpReferenceServers',
    label: 'NTP reference servers',
    type: 'string',
    category: 'Time',
    default: 'pool.ntp.org:123,time.google.com:123',
    envVar: 'UNM_NTP_REFERENCE_SERVERS',
    maxLength: 500,
    help:
      'Comma-separated list of public NTP servers (host or IP, optional :port — default 123) polled by the time-base worker. Each server is queried with a single SNTP request; the median drift across healthy references is shown as "UNM clock vs international consensus" on the Time page. Use at least two independent sources so one bad reference cannot skew the verdict.',
  },
  {
    key: 'ntpReferencePollIntervalMs',
    label: 'NTP reference poll window',
    type: 'integer',
    category: 'Time',
    unit: 'ms',
    min: 60_000,
    max: 3_600_000,
    default: 300_000,
    envVar: 'UNM_NTP_REFERENCE_POLL_INTERVAL_MS',
    help:
      'How often the time-base worker re-queries every configured public NTP reference. One lightweight SNTP request per server — keep it at or above one minute to stay a polite client of public pools.',
  },

  // Web fetch (the web-fetch plugin, capability `webFetch`) — outbound internet
  // egress for UNM: the GeoIP worker and any future web-data feature download
  // through this plugin instead of from the API container itself.
  {
    key: 'webFetchProxyUrl',
    label: 'Egress proxy URL',
    type: 'string',
    category: 'Web Fetch',
    default: '',
    envVar: 'WEBFETCH_PROXY_URL',
    maxLength: 500,
    help:
      'Optional forward proxy every web fetch goes through — required in enterprise environments where plain egress TLS is not allowed. Format: scheme://[user:pass@]host:port (e.g. http://proxy.corp.example.com:3128). HTTPS targets are tunneled with CONNECT, so the proxy never sees the URL or payload. Empty = direct connection. The web-fetch plugin\'s own WEBFETCH_PROXY_URL env acts as a deployment-level default when this setting is empty.',
  },
  {
    key: 'webFetchTimeoutMs',
    label: 'Fetch timeout',
    type: 'integer',
    category: 'Web Fetch',
    unit: 'ms',
    min: 5_000,
    max: 600_000,
    default: 120_000,
    envVar: 'WEBFETCH_TIMEOUT_MS',
    help:
      'Maximum time a single web fetch may take (connect + download). Large GeoIP databases through a slow corporate proxy can need several minutes — raise this if refreshes time out.',
  },
  {
    key: 'webFetchMaxBytes',
    label: 'Max download size',
    type: 'integer',
    category: 'Web Fetch',
    unit: 'bytes',
    min: 1_048_576,
    max: 2_147_483_648,
    default: 536_870_912,
    envVar: 'WEBFETCH_MAX_BYTES',
    help:
      'Hard ceiling for a single download (default 512 MiB). Responses larger than this are aborted — GeoIP databases are well under 100 MiB, so keep the default unless you fetch something bigger.',
  },

  // Database resilience (v0.19.x incident hardening) — caps that keep a stalled
  // or overloaded postgres from pinning pool backends and dragging the API down
  // with it. Defaults are tuned for a normal deployment; override per site only
  // when the fleet is very large (longer scans) or the database is fast (shorter).
  {
    key: 'dbPoolConnectionTimeoutMs',
    label: 'Pool connection timeout',
    type: 'integer',
    category: 'Database Resilience',
    unit: 'ms',
    min: 1_000,
    max: 60_000,
    default: DEFAULT_CONNECTION_TIMEOUT_MS,
    envVar: 'PG_CONNECTION_TIMEOUT_MS',
    onChange: async () => {
      // Lazy require — db.ts is imported by this module, so a direct import here would cycle.
      const { applyPoolSettings } = require('./db') as typeof import('./db');
      const values = await getEffectiveValues();
      applyPoolSettings({ connectionTimeoutMs: Number(values.dbPoolConnectionTimeoutMs) });
    },
    help:
      'How long the API waits for a free Postgres pool connection before failing fast with an error instead of hanging. pg\'s own default is "wait forever" — that is exactly how a stalled database took the whole API down in the v0.19.x incident. Raise it only if your database legitimately needs longer under load; lower it to fail even faster. Applied live to new connections, no restart needed.',
  },
  {
    key: 'workerStartStaggerMs',
    label: 'Worker start stagger window',
    type: 'integer',
    category: 'Database Resilience',
    unit: 'ms',
    min: 0,
    max: 600_000,
    default: 30_000,
    envVar: 'UNM_WORKER_START_STAGGER_MS',
    help:
      'At boot (and after a leadership failover) every background worker fires its first beat immediately — ~27 first beats hit the database in the same seconds. Each worker now waits a random delay within this window before starting, so starts roll out evenly instead of bursting (same idea as the telemetry poll stagger). Default 30 s ≈ one worker start per second. Set 0 to restore the legacy simultaneous start.',
  },

  // GeoIP enrichment (Flows page "Location" column) — the geoip worker pulls a
  // database file through the web-fetch plugin into the central file repository
  // and the lookup engine resolves external IPs at request time.
  {
    key: 'geoipEnabled',
    label: 'GeoIP enrichment',
    type: 'boolean',
    category: 'GeoIP',
    default: true,
    help:
      'Master switch for GeoIP database fetching + IP location lookups on the Flows page. Disable to stop periodic downloads and hide country/city from top talkers (existing files are kept).',
  },
  {
    key: 'geoipSource',
    label: 'Database source',
    type: 'string',
    category: 'GeoIP',
    default: 'maxmind',
    pattern: '^(maxmind|dpip|ip2location-lite|ipinfo|custom)$',
    help:
      'Where the GeoIP database comes from. "maxmind" — MaxMind GeoLite2-City (MMDB, needs a free license key in the custom URL) or their GeoLite2-Country CSV bundle; "dpip" — dp-ip.com free CSV (single-IP rows); "ip2location-lite" — IP2Location LITE zip (CSV inside); "ipinfo" — ipinfo.io MMDB or lite.csv.gz CIDR feed; "custom" — any direct file/archive URL you provide. The source presets the download URL only when "Custom download URL" is empty.',
  },
  {
    key: 'localTrafficCountry',
    label: 'Default country for local traffic',
    type: 'string',
    category: 'GeoIP',
    default: '',
    pattern: '^([A-Z]{2}|)$',
    maxLength: 2,
    help:
      'ISO-3166-1 alpha-2 code (e.g. "DE") stored as the country for INTERNAL flow endpoints when no site country applies — traffic from devices without a site, or from discovered hosts. Site-assigned devices whose site has a country always take precedence; internet traffic always uses GeoIP. Empty (default) = leave such traffic unattributed.',
  },
  {
    key: 'geoipCustomUrl',
    label: 'Custom download URL',
    type: 'string',
    category: 'GeoIP',
    default: '',
    maxLength: 2048,
    help:
      'Full HTTPS/HTTP URL of the database file or archive (.mmdb / .csv / .csv.gz / .tar.gz / .zip) — wins over the source preset. For MaxMind use their download endpoint with your license key in the query string (https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-City&license_key=…&type=tar.gz&suf=tar.gz). Archives are opened automatically: an MMDB member wins, a single CSV parses standalone, and multiple CSVs are treated as a MaxMind Country bundle (Blocks + Locations joined on geoname id). A gzip-compressed single file (.csv.gz — e.g. ipinfo lite.csv) is transparently decompressed before layout detection.',
  },
  {
    key: 'geoipAuthHeader',
    label: 'Authorization header',
    type: 'string',
    category: 'GeoIP',
    default: '',
    maxLength: 500,
    help:
      'Optional raw HTTP header sent with the download request — e.g. "Authorization: Bearer <token>" for ipinfo.io or a private mirror. Leave empty when the URL itself carries all credentials.',
  },
  {
    key: 'geoipFetchIntervalHours',
    label: 'Refresh interval',
    type: 'integer',
    category: 'GeoIP',
    unit: 'h',
    min: 1,
    max: 8_760,
    default: 720,
    help:
      'How often the worker re-downloads the database (default 720 h = monthly — GeoLite2 is updated monthly). The manual "Refresh now" button on this page bypasses the interval.',
  },
  {
    key: 'geoipDeleteOldFiles',
    label: 'Delete old files after refresh',
    type: 'boolean',
    category: 'GeoIP',
    default: true,
    help:
      'When a new database file is stored successfully, delete the previous GeoIP file(s) from the central file repository (up to the last 5). Disable to keep history — useful when several consumers might still reference an older snapshot.',
  },
  {
    key: 'geoipBackfillMaxRowsPerBeat',
    label: 'History backfill row budget',
    type: 'integer',
    category: 'GeoIP',
    unit: 'rows',
    min: 0,
    max: 1_000_000,
    default: 50_000,
    help:
      'Row budget for the stored-geo backfill per 30-second beat — how many flow aggregate rows may have their country code filled in across all passes. The backfill drains pre-existing history once a database becomes active (newly-rolled flows are enriched at roll time regardless); with a large backlog it keeps working at this pace until caught up, then idles. Lower the value to reduce database load further, or set 0 to pause the historical drain entirely.',
  },
  {
    key: 'geoipBackfillDiscoveryTimeoutMs',
    label: 'History backfill discovery timeout',
    type: 'integer',
    category: 'GeoIP',
    unit: 'ms',
    min: 5_000,
    max: 300_000,
    default: 60_000,
    envVar: 'GEO_BACKFILL_DISCOVERY_TIMEOUT_MS',
    help:
      'How long the pending-IP discovery scan may run before it is killed and retried on the next beat. An index-only LIMIT scan normally takes milliseconds — anything slower means lock contention or a missing index, and failing fast keeps the database free for real traffic (2026-12 zombie-scan incident). Keep the default unless you know your scans are legitimately slow.',
  },
  {
    key: 'geoipBackfillStatementTimeoutMs',
    label: 'History backfill write timeout',
    type: 'integer',
    category: 'GeoIP',
    unit: 'ms',
    min: 10_000,
    max: 3_600_000,
    default: 600_000,
    envVar: 'GEO_BACKFILL_STATEMENT_TIMEOUT_MS',
    help:
      'Hard ceiling for a single backfill UPDATE statement (a chunk of at most "chunk size" IPs). Even a hot IP with years of history cannot pin a database backend longer than this — the statement is killed, rolled back and retried on a later beat. Raise it only if you see backfill writes being cut off on a very large fleet.',
  },
  {
    key: 'geoipBackfillBatchLimit',
    label: 'History backfill discovery batch',
    type: 'integer',
    category: 'GeoIP',
    unit: 'rows',
    min: 100,
    max: 10_000,
    default: 2_000,
    help:
      'How many pending rows one discovery scan fetches per table/direction before the next tier is processed. Larger batches drain a backlog faster but hold their locks slightly longer; smaller batches are gentler on a busy database. The row budget above still caps total work per beat.',
  },
  {
    key: 'geoipBackfillChunkSize',
    label: 'History backfill chunk size',
    type: 'integer',
    category: 'GeoIP',
    unit: 'IPs',
    min: 10,
    max: 500,
    default: 100,
    help:
      'How many IPs one write-back UPDATE statement covers. Each chunk is its own transaction with its own timeout, so a failure (or a timeout kill) re-runs at most this many rows on the next beat. Keep the default; only raise it to reduce per-statement overhead on very large backlogs.',
  },
  {
    key: 'geoipCsvFormat',
    label: 'CSV layout override',
    type: 'string',
    category: 'GeoIP',
    default: 'auto',
    pattern: '^(auto|dpip|ip2location-lite|cidr|maxmind-blocks)$',
    help:
      'Column layout for standalone CSV databases (MMDB sources ignore this). "auto" sniffs the header row and first data row, trying in order: MaxMind GeoLite2-Country Blocks (network + geoname-id columns), IP2Location LITE (FromIP/ToIP), CIDR feeds with a network column (ipinfo lite.csv, OPNsense country feeds — IPv4 and IPv6), then dp-ip single-IP rows. The other values only try that layout FIRST — its required columns are still validated, so a wrong override degrades back to auto-detection instead of mis-parsing. Set explicitly only for custom CSVs the sniffer can\'t identify.',
  },
  {
    key: 'geoipActiveFileId',
    label: 'Active database file (managed)',
    type: 'string',
    category: 'GeoIP',
    default: '',
    maxLength: 128,
    help:
      'Internal pointer to the currently active GeoIP file in the central repository — written by the geoip worker after each successful refresh. Do not edit manually; clear it to force a re-download on the next cycle.',
  },

  // Map basemap (Flows page "Map" tab) — world country boundaries for the flat
  // traffic map, kept fresh by workers/mapBasemap.ts. Like GeoIP, ALL egress
  // goes through the web-fetch plugin: the API never opens an outbound internet
  // connection itself, so a firewalled deployment only needs egress on that one
  // service's segment (or points mapBasemapCustomUrl at an internal mirror).
  {
    key: 'mapBasemapEnabled',
    label: 'Map basemap fetching',
    type: 'boolean',
    category: 'Flows',
    default: true,
    envVar: 'UNM_MAP_BASEMAP_ENABLED',
    help:
      'Master switch for the world-map boundary download (Flows page "Map" tab). When on, the worker keeps country boundaries fresh — by default from OpenStreetMap via Nominatim (one request per country, paced to 1/second), simplified and cached in the central file repository. Off = no downloads; an already-stored map keeps working.',
  },
  {
    key: 'mapBasemapCustomUrl',
    label: 'Custom basemap URL',
    type: 'string',
    category: 'Flows',
    default: '',
    maxLength: 2048,
    envVar: 'UNM_MAP_BASEMAP_CUSTOM_URL',
    help:
      'Optional direct URL to a GeoJSON world map (FeatureCollection of country polygons whose features carry properties.iso = ISO alpha-2 code). When set, it REPLACES the OpenStreetMap/Nominatim source and is fetched as one file through the web-fetch plugin — point it at an internal mirror in firewalled environments. Leave empty for the OSM default.',
  },
  {
    key: 'mapBasemapNominatimUrl',
    label: 'Nominatim base URL',
    type: 'string',
    category: 'Flows',
    default: 'https://nominatim.openstreetmap.org',
    maxLength: 512,
    pattern: '^https?://\\S+$',
    envVar: 'UNM_MAP_BASEMAP_NOMINATIM_URL',
    help:
      'Base URL of the Nominatim instance used for per-country boundary lookups (the worker queries <base>/search). Defaults to the public OpenStreetMap Nominatim — point it at a self-hosted Nominatim in firewalled or high-volume deployments. Only used while "Custom basemap URL" is empty.',
  },
  {
    key: 'mapBasemapRefreshDays',
    label: 'Basemap refresh interval',
    type: 'integer',
    category: 'Flows',
    unit: 'days',
    min: 1,
    max: 3650,
    default: 30,
    envVar: 'UNM_MAP_BASEMAP_REFRESH_DAYS',
    help:
      'How often the stored world map is re-fetched (boundaries change rarely — a full rebuild every 30 days by default). The manual "Fetch now" button on the Map tab bypasses this interval.',
  },
  {
    key: 'mapBasemapFileId',
    label: 'Active basemap file (managed)',
    type: 'string',
    category: 'Flows',
    default: '',
    maxLength: 128,
    help:
      'Internal pointer to the currently active map file in the central repository — written by the map-basemap worker after each successful build. Do not edit manually; clear it to force a rebuild on the next cycle.',
  },
  {
    key: 'mapBasemapBuildRequested',
    label: 'Build requested (managed)',
    type: 'string',
    category: 'Flows',
    default: 'false',
    maxLength: 5,
    help:
      'Internal flag set by the "Fetch now" button on the Map tab — consumed and cleared by the next worker cycle. Do not edit manually.',
  },

  // CVE vulnerability tracking (Security page) — the cve worker queries an OSINT
  // provider (OSV.dev today, commercial providers later via the CveProvider
  // interface) for every distinct package installed in the fleet and matches
  // the advisories against each device's versions. Egress goes through the same
  // web-fetch plugin as GeoIP (webFetchProxyUrl/TimeoutMs/MaxBytes apply).
  {
    key: 'cveEnabled',
    label: 'CVE vulnerability tracking',
    type: 'boolean',
    category: 'CVE Tracking',
    default: true,
    help:
      'Master switch for the CVE worker. When enabled it periodically fetches advisories (OSV.dev) for every package installed on your devices and matches them against the installed versions — results appear on the Security page. Disable to stop fetching; existing findings stay in place.',
  },
  {
    key: 'cveFetchIntervalHours',
    label: 'Advisory refresh interval',
    type: 'integer',
    category: 'CVE Tracking',
    unit: 'h',
    min: 1,
    max: 8_760,
    default: 24,
    help:
      'How often the worker re-queries the advisory provider (default 24 h — OSV.dev publishes new advisories continuously). The manual "Refresh now" button on the Security page bypasses the interval. Device-side matching is recomputed on every beat regardless, so a package upgrade clears its findings without waiting for the next fetch.',
  },
  {
    key: 'cveAlertMinRank',
    label: 'CVE finding alert severity',
    type: 'string',
    category: 'CVE Tracking',
    default: 'high',
    envVar: 'UNM_CVE_ALERT_MIN_RANK',
    pattern: '^(critical|high|medium)$',
    help:
      'New vulnerability matches at or above this CVSS rank raise a notification (critical → critical, high/medium → warning). The first recompute after enabling establishes the baseline silently — only findings that APPEAR later alert. Set to "medium" for more noise, "critical" for less.',
  },
];

const BY_KEY: Record<string, SettingDescriptor> = Object.fromEntries(
  SETTING_DESCRIPTORS.map((d) => [d.key, d])
);

// --- Typed view over the telemetry knobs (backward-compatible API) -----------
// The Workers page + telemetry worker consume this narrower shape; it is a
// projection of the registry so both stay in lockstep with the Settings page.

export interface SystemSettings {
  /** Metrics poll window in ms (env: TELEMETRY_POLL_INTERVAL_MS, min 5000). */
  telemetryPollIntervalMs: number;
  /** Inventory refresh window in ms (env: TELEMETRY_INVENTORY_WINDOW_MS, default 15 min). */
  telemetryInventoryWindowMs: number;
  /** Max concurrent /monitoring calls in flight (env: TELEMETRY_MAX_CONCURRENCY, min 1). */
  telemetryMaxConcurrency: number;
  /** Random spread applied to each rescheduled deadline, percent of the window (0–90). */
  telemetryJitterPercent: number;
  /** Unreachable-poll backoff cap in ms; delay doubles per consecutive failure up to this cap. 0 = disabled (env: TELEMETRY_FAILURE_BACKOFF_CAP_MS). */
  telemetryFailureBackoffCapMs: number;
}

const TELEMETRY_KEYS = [
  'telemetryPollIntervalMs',
  'telemetryInventoryWindowMs',
  'telemetryMaxConcurrency',
  'telemetryJitterPercent',
  'telemetryFailureBackoffCapMs',
] as const;

/** Projects the full effective-values map onto the narrow telemetry shape. */
function projectTelemetry(values: Record<string, SettingValue>): SystemSettings {
  return {
    telemetryPollIntervalMs: Number(values.telemetryPollIntervalMs),
    telemetryInventoryWindowMs: Number(values.telemetryInventoryWindowMs),
    telemetryMaxConcurrency: Number(values.telemetryMaxConcurrency),
    telemetryJitterPercent: Number(values.telemetryJitterPercent),
    telemetryFailureBackoffCapMs: Number(values.telemetryFailureBackoffCapMs),
  };
}

function clampInt(v: number, min: number, max: number): number {
  if (!Number.isFinite(v)) return min;
  return Math.min(max, Math.max(min, Math.round(v)));
}

/** Coerces an unknown raw value into the descriptor's type + range. */
function coerceRaw(desc: SettingDescriptor, raw: unknown): SettingValue {
  if (desc.type === 'integer') {
    const n = Number(raw);
    if (!Number.isFinite(n)) return desc.default as number;
    let v = Math.round(n);
    if (desc.min !== undefined) v = Math.max(desc.min, v);
    if (desc.max !== undefined) v = Math.min(desc.max, v);
    return v;
  }
  if (desc.type === 'boolean') {
    if (typeof raw === 'boolean') return raw;
    const s = String(raw).trim().toLowerCase();
    return s === 'true' || s === '1';
  }
  // string
  let s = typeof raw === 'string' ? raw : String(raw ?? '');
  if (desc.minLength !== undefined && s.length < desc.minLength) return desc.default as string;
  if (desc.maxLength !== undefined && s.length > desc.maxLength) s = s.slice(0, desc.maxLength);
  if (desc.pattern && !new RegExp(desc.pattern).test(s)) return desc.default as string;
  return s;
}

/** Deployment-level default: env var (if set + valid) else the descriptor default. */
function envDefault(desc: SettingDescriptor): SettingValue {
  if (desc.envVar) {
    const raw = process.env[desc.envVar];
    if (raw !== undefined && raw.trim() !== '') return coerceRaw(desc, raw);
  }
  return desc.default;
}

// --- Effective-values cache -------------------------------------------------
// One short-TTL snapshot of ALL effective values. Workers read it every beat; a
// write busts the local cache so this replica reflects its own change at once,
// and the TTL bounds how long OTHER replicas keep serving pre-change values.

let cache: { values: Record<string, SettingValue>; cachedAt: number } | null = null;
const CACHE_TTL_MS = 5_000; // one beat of staleness is fine for cadence knobs

async function loadEffectiveValues(): Promise<Record<string, SettingValue>> {
  const values: Record<string, SettingValue> = {};
  for (const d of SETTING_DESCRIPTORS) values[d.key] = envDefault(d);
  try {
    const rows = await db.query.systemSettings.findMany();
    for (const row of rows) {
      const d = BY_KEY[row.key];
      if (!d) continue; // unknown/foreign key — ignore rather than fail the beat
      values[d.key] = coerceRaw(d, row.value);
    }
  } catch {
    // Table missing / DB hiccup — fall back to env defaults.
  }
  return values;
}

export async function getEffectiveValues(): Promise<Record<string, SettingValue>> {
  const now = Date.now();
  if (cache && now - cache.cachedAt < CACHE_TTL_MS) return cache.values;
  const values = await loadEffectiveValues();
  cache = { values, cachedAt: now };
  return values;
}

/** Drops the local cache after a write from ANY replica. */
export function invalidateSystemSettingsCache(): void {
  cache = null;
}

/**
 * Synchronous read of one setting for callers that cannot await (e.g. console
 * ticket minting). Returns the last cached effective value, or the deployment
 * default when nothing is cached yet — a few seconds of staleness is acceptable
 * here since these knobs are not latency-critical.
 */
export function getCachedSettingValue(key: string): SettingValue {
  const d = BY_KEY[key];
  if (!d) return undefined as never;
  if (cache && cache.values[key] !== undefined) return cache.values[key];
  return envDefault(d);
}

/**
 * Validates + clamps a partial telemetry update. Unsent fields keep their
 * CURRENT value (base), so a one-field PUT never resets the other knob to its
 * default. Throws on bad types (route maps to 400).
 */
export function validateSettingsUpdate(body: Partial<SystemSettings>, base?: SystemSettings): SystemSettings {
  const out: SystemSettings = { ...(base ?? currentDefaults()) };
  for (const key of TELEMETRY_KEYS) {
    const raw = (body as Record<string, unknown>)[key];
    if (raw === undefined) continue;
    const d = BY_KEY[key];
    const n = Number(raw);
    if (!Number.isFinite(n)) throw new Error(`"${key}" must be a number`);
    (out as unknown as Record<string, number>)[key] = clampInt(n, d.min ?? 0, d.max ?? Number.MAX_SAFE_INTEGER);
  }
  return out;
}

function currentDefaults(): SystemSettings {
  const values: Record<string, SettingValue> = {};
  for (const k of TELEMETRY_KEYS) values[k] = envDefault(BY_KEY[k]);
  return projectTelemetry(values);
}

/** Effective settings: stored overrides ⊕ env defaults. Cached for CACHE_TTL_MS. */
export async function getSystemSettings(): Promise<SystemSettings> {
  return projectTelemetry(await getEffectiveValues());
}

/** Persists the telemetry settings object (all-or-nothing) and busts the cache. */
export async function saveSystemSettings(values: SystemSettings): Promise<SystemSettings> {
  const now = new Date().toISOString();
  for (const key of TELEMETRY_KEYS) {
    await pool.query(
      `INSERT INTO system_settings ("key", value, "updatedAt") VALUES ($1, $2, $3)
       ON CONFLICT ("key") DO UPDATE SET value = EXCLUDED.value, "updatedAt" = EXCLUDED."updatedAt"`,
      [key, String(values[key]), now]
    );
  }
  cache = null;
  return values;
}

// --- Generic Settings-page API ----------------------------------------------

function viewFor(d: SettingDescriptor, values: Record<string, SettingValue>): SettingView {
  const value = values[d.key];
  const defaultValue = envDefault(d);
  return {
    key: d.key,
    label: d.label,
    type: d.type,
    category: d.category,
    help: d.help,
    unit: d.unit,
    min: d.min,
    max: d.max,
    pattern: d.pattern,
    pluginCapability: d.pluginCapability,
    retentionPolicyPicker: d.retentionPolicyPicker,
    sitePicker: d.sitePicker,
    value,
    defaultValue,
    isModified: value !== defaultValue,
  };
}

/** Every setting with its effective value + metadata (for the Settings page). */
export async function listAllSettings(): Promise<SettingView[]> {
  const values = await getEffectiveValues();
  return SETTING_DESCRIPTORS.map((d) => viewFor(d, values));
}

function badType(key: string, expected: string): Error & { status?: number } {
  const e = new Error(`"${key}" must be a ${expected}`);
  (e as { status?: number }).status = 400;
  return e;
}

/** Coerces a raw (user/profile/import) value into a validated SettingValue. Throws on bad input. */
async function coerceSettingValue(d: SettingDescriptor, rawValue: unknown): Promise<SettingValue> {
  const key = d.key;
  if (d.type === 'integer') {
    const n = Number(rawValue);
    if (!Number.isFinite(n)) throw badType(key, 'number');
    return clampInt(n, d.min ?? -Infinity, d.max ?? Infinity);
  }
  if (d.type === 'boolean') {
    if (typeof rawValue === 'boolean') return rawValue;
    if (['true', 'false'].includes(String(rawValue).trim().toLowerCase()))
      return String(rawValue).trim().toLowerCase() === 'true';
    throw badType(key, 'boolean');
  }
  const s = typeof rawValue === 'string' ? rawValue : rawValue == null ? '' : String(rawValue);
  if (d.minLength !== undefined && s.length < d.minLength)
    throw new Error(`"${key}" must be at least ${d.minLength} characters`);
  if (d.maxLength !== undefined && s.length > d.maxLength)
    throw new Error(`"${key}" must be at most ${d.maxLength} characters`);
  if (d.pattern && !new RegExp(d.pattern).test(s))
    throw new Error(`"${key}" does not match the required pattern`);
  await d.validate?.(s); // structured check (e.g. CIDR list, existing id) — throws on failure
  return s;
}

/** Validates + clamps one setting and persists it. Returns the updated view. */
export async function updateSetting(key: string, rawValue: unknown): Promise<SettingView> {
  const d = BY_KEY[key];
  if (!d) {
    const e = new Error(`Unknown setting "${key}"`);
    (e as { status?: number }).status = 404;
    throw e;
  }

  let value: SettingValue;
  try {
    value = await coerceSettingValue(d, rawValue);
  } catch (err) {
    const e = err as Error & { status?: number };
    if (e.status) throw e;
    const wrapped = new Error(err instanceof Error ? err.message : String(err)) as Error & { status?: number };
    wrapped.status = 400;
    throw wrapped;
  }

  const now = new Date().toISOString();
  await pool.query(
    `INSERT INTO system_settings ("key", value, "updatedAt") VALUES ($1, $2, $3)
     ON CONFLICT ("key") DO UPDATE SET value = EXCLUDED.value, "updatedAt" = EXCLUDED."updatedAt"`,
    [key, String(value), now]
  );
  cache = null;
  if (d.onChange) {
    try {
      await d.onChange();
    } catch (err) {
      console.error(`[settings] onChange hook for "${key}" failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return viewFor(d, await getEffectiveValues());
}

/** Deletes a stored override so the setting reverts to its env/default baseline. */
export async function resetSetting(key: string): Promise<SettingView> {
  const d = BY_KEY[key];
  if (!d) {
    const e = new Error(`Unknown setting "${key}"`);
    (e as { status?: number }).status = 404;
    throw e;
  }
  await pool.query(`DELETE FROM system_settings WHERE "key" = $1`, [key]);
  cache = null;
  if (d.onChange) {
    try {
      await d.onChange();
    } catch (err) {
      console.error(`[settings] onChange hook for "${key}" failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return viewFor(d, await getEffectiveValues());
}

/** The subset of settings plugins may read via the x-unm-global-settings header. */
export async function getPluginGlobalSettings(): Promise<Record<string, SettingValue>> {
  const values = await getEffectiveValues();
  const out: Record<string, SettingValue> = {};
  for (const d of SETTING_DESCRIPTORS) if (d.exposeToPlugins) out[d.key] = values[d.key];
  return out;
}

/** Effective value of one setting by key (for workers/consumers). Undefined if unknown. */
export async function getEffectiveSettingValue(key: string): Promise<SettingValue | undefined> {
  const d = BY_KEY[key];
  if (!d) return undefined;
  const values = await getEffectiveValues();
  return values[key];
}

// Re-export for the route's error mapping convenience.
export const SETTINGS_LIMITS = {
  MIN_POLL_INTERVAL_MS: BY_KEY.telemetryPollIntervalMs.min!,
  MAX_POLL_INTERVAL_MS: BY_KEY.telemetryPollIntervalMs.max!,
  MIN_INVENTORY_WINDOW_MS: BY_KEY.telemetryInventoryWindowMs.min!,
  MAX_INVENTORY_WINDOW_MS: BY_KEY.telemetryInventoryWindowMs.max!,
  MIN_CONCURRENCY: BY_KEY.telemetryMaxConcurrency.min!,
  MAX_CONCURRENCY: BY_KEY.telemetryMaxConcurrency.max!,
  MIN_JITTER_PERCENT: BY_KEY.telemetryJitterPercent.min!,
  MAX_JITTER_PERCENT: BY_KEY.telemetryJitterPercent.max!,
};

// --- Built-in profiles + JSON export/import --------------------------------
// The profile values live in api/config/profiles.json (data, not code). The
// activeProfile marker is a regular stored row; applying a profile REPLACES
// every stored override with the profile's values (all-or-nothing, in a
// transaction) so a profile is a complete starting point, not a merge.

export interface ProfileSummary {
  key: string;
  label: string;
  description: string;
  settingCount: number;
}

/** Metadata of every built-in profile (from the shipped JSON file). */
export function listProfiles(): ProfileSummary[] {
  return listBuiltInProfiles();
}

/** Applies one built-in profile — replaces every stored override in a single transaction. */
export async function applyProfile(name: string): Promise<{ profile: string; applied: string[] }> {
  const key = String(name ?? '').trim().toLowerCase();
  const profile = getBuiltInProfile(key);
  if (!profile) {
    const e = new Error(`Unknown settings profile "${name}" — built-ins: ${profileKeys().join(', ')}`) as Error & { status?: number };
    e.status = 400;
    throw e;
  }
  const oldRows = await db.select({ key: systemSettings.key, value: systemSettings.value }).from(systemSettings);
  const oldByKey = new Map(oldRows.map((r) => [r.key, r.value]));
  // Coerce every key BEFORE touching the database — all-or-nothing.
  const toWrite = new Map<string, SettingValue>();
  toWrite.set('activeProfile', profile.key);
  for (const [k, rawValue] of Object.entries(profile.settings)) {
    const d = BY_KEY[k];
    if (!d) {
      const e = new Error(`Built-in profile "${profile.key}" references unknown setting "${k}"`) as Error & { status?: number };
      e.status = 500;
      throw e;
    }
    toWrite.set(k, await coerceSettingValue(d, rawValue));
  }
  const now = new Date().toISOString();
  await db.transaction(async (tx) => {
    await tx.delete(systemSettings);
    for (const [k, value] of toWrite) {
      await tx.insert(systemSettings).values({ key: k, value: String(value), updatedAt: now });
    }
  });
  cache = null;
  // Re-run onChange hooks for keys whose stored value changed — mirrors updateSetting.
  for (const [k, value] of toWrite) {
    if (k === 'activeProfile') continue;
    const d = BY_KEY[k];
    if (!d || !d.onChange) continue;
    if (oldByKey.get(k) === String(value)) continue;
    try {
      await d.onChange!();
    } catch (err) {
      console.error(`[settings] onChange hook for "${k}" failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return { profile: profile.key, applied: [...toWrite.keys()] };
}

export interface ExportSettingsResult {
  version: 1;
  exportedAt: string;
  app: string;
  profile: string;
  settings: Record<string, SettingValue>;
}

/**
 * Exports settings as a JSON document. `all` = every registry key with its
 * effective value; `non-default` = keys whose effective value differs from the
 * descriptor default. The `activeProfile` marker is included as a regular key.
 */
export async function exportSettings(mode: 'all' | 'non-default' = 'all'): Promise<ExportSettingsResult> {
  const values = await getEffectiveValues();
  const profileName = String(values['activeProfile'] ?? 'default');
  const settings: Record<string, SettingValue> = {};
  for (const d of SETTING_DESCRIPTORS) {
    const v = values[d.key];
    if (v === undefined) continue;
    if (mode === 'non-default' && JSON.stringify(v) === JSON.stringify(d.default)) continue;
    settings[d.key] = v;
  }
  return {
    version: 1,
    exportedAt: new Date().toISOString(),
    app: 'unified-network-manager',
    profile: profileName,
    settings,
  };
}

export interface ImportSettingsResult {
  applied: string[];
}

/**
 * Imports settings from a JSON document (the export shape, or a flat
 * { key: value, ... } object). Validation is all-or-nothing: every entry is
 * validated against the registry first — any failure rejects the whole import
 * with the list of failures — then the valid entries are written in one
 * transaction. Importing does NOT remove stored rows for keys that are absent
 * from the document (it is additive for unknown keys, overwriting only the
 * imported ones).
 */
export async function importSettings(input: unknown): Promise<ImportSettingsResult> {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    const e = new Error('Body must be a settings object: { "settings": { "key": value, ... } } or a flat { "key": value, ... }') as Error & { status?: number };
    e.status = 400;
    throw e;
  }
  const obj = input as Record<string, unknown>;
  const raw = obj.settings !== undefined ? obj.settings : obj;
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    const e = new Error('Body must carry a "settings" object (or be a flat { "key": value } object)') as Error & { status?: number };
    e.status = 400;
    throw e;
  }
  const oldRows = await db.select({ key: systemSettings.key, value: systemSettings.value }).from(systemSettings);
  const oldByKey = new Map(oldRows.map((r) => [r.key, r.value]));
  const failures: { key: string; reason: string }[] = [];
  const parsed = new Map<string, SettingValue>();
  for (const [key, rawValue] of Object.entries(raw as Record<string, unknown>)) {
    const d = BY_KEY[key];
    if (!d) {
      failures.push({ key, reason: 'unknown setting' });
      continue;
    }
    try {
      parsed.set(key, await coerceSettingValue(d, rawValue));
    } catch (err) {
      failures.push({ key, reason: err instanceof Error ? err.message : String(err) });
    }
  }
  if (failures.length > 0) {
    const e = new Error(`${failures.length} setting(s) rejected — no settings were imported`) as Error & { status?: number; failures?: Array<{ key: string; reason: string }> };
    e.status = 400;
    e.failures = failures;
    throw e;
  }
  const now = new Date().toISOString();
  await db.transaction(async (tx) => {
    for (const [key, value] of parsed) {
      await tx
        .insert(systemSettings)
        .values({ key, value: String(value), updatedAt: now })
        .onConflictDoUpdate({ target: systemSettings.key, set: { value: String(value), updatedAt: now } });
    }
  });
  cache = null;
  // Re-run onChange hooks for keys whose stored value changed — mirrors updateSetting.
  for (const [key, value] of parsed) {
    const d = BY_KEY[key];
    if (!d || !d.onChange) continue;
    if (oldByKey.get(key) === String(value)) continue;
    try {
      await d.onChange!();
    } catch (err) {
      console.error(`[settings] onChange hook for "${key}" failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return { applied: [...parsed.keys()] };
}

