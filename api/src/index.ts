import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import * as OpenApiValidator from 'express-openapi-validator';
import { loadOpenApiSpec, resolveOpenApiPath } from './openapi';
import { getEffectiveSettingValue } from './systemSettings';
import { initDb, backfillSecrets, backfillAdminPermissions, backfillDeviceSites, backfillAdminRole, backfillInteractiveLoginPermission, backfillDeviceAllPermission } from './db';
import { ensureSchemaBootstrapped } from './schemaBootstrap';
import authRouter from './routes/auth';
import devicesRouter from './routes/devices';
// Per-device health-check overrides + composite Health-tab read
// (/devices/:id/health*). Self-defining full paths; requires the OpenAPI
// spec entries added in Task 5 (validator 404s undocumented paths).
import deviceHealthRouter from './routes/deviceHealth';
import pluginsRouter from './routes/plugins';
import secretsRouter from './routes/secrets';
import sitesRouter from './routes/sites';
import deviceGroupsRouter from './routes/deviceGroups';
import layersRouter from './routes/layers';
import usersRouter from './routes/users';
import credentialPoliciesRouter from './routes/credentialPolicies';
import rolesRouter from './routes/roles';
import tokensRouter from './routes/tokens';
import { internalRouter } from './routes/internal';
import plansRouter from './routes/plans';
import automationsRouter from './routes/automations';
import networksRouter from './routes/networks';
import wlanRouter from './routes/wlan';
import flowsRouter from './routes/flows';
import applicationsRouter from './routes/applications';
import geoipRouter from './routes/geoip';
import mailRouter from './routes/mail';
import reverseProxyRouter from './routes/reverseProxy';
import documentedHostsRouter from './routes/documentedHosts';
import documentedNetworksRouter from './routes/documentedNetworks';
import updatesRouter from './routes/updates';
import securityChecksRouter from './routes/securityChecks';
import cveRouter from './routes/cve';
import securityEventsRouter from './routes/securityEvents';
import logRulesRouter from './routes/logRules';
import logRuleFeedsRouter from './routes/logRuleFeeds';
import threatIntelRouter from './routes/threatIntel';
// DNS query events (/dns-queries) — read view of the per-query log pushed via
// POST /plugin/dns-queries (OPNsense unbound qstats); feeds the Security page.
import dnsQueriesRouter from './routes/dnsQueries';
// Device diagnostics (/devices/:id/diagnostics/*, /diagnostics/runs*) — runs
// from the managed device via its diagnostics-capable plugin assignment.
import { diagnosticsRouter } from './routes/diagnostics';
import topologyRouter from './routes/topology';
import logsRouter from './routes/logs';
import notificationsRouter from './routes/notifications';
// Notification senders — delivery channels + rules (self-defining paths).
import notificationChannelsRouter from './routes/notificationChannels';
import notificationRulesRouter from './routes/notificationRules';
import systemRouter from './routes/system';
import settingsRouter from './routes/settings';
import caRouter from './routes/ca';
import caInvitesRouter from './routes/caInvites';
import publicEnrollmentRouter from './routes/publicEnrollment';
// RADIUS NAS clients (unm-radius sidecar) — self-defining /radius/nas-clients paths.
import radiusRouter from './routes/radius';
import countsRouter from './routes/counts';
import { filesRouter, internalFileRepoRouter } from './routes/files';
import { backupsRouter } from './routes/backups';
import { startNotificationsWorker } from './workers/notifications';
import { startTelemetryWorker } from './workers/telemetry';
import { startTelemetryRetentionWorker } from './workers/telemetryRetention';
import { startFirewallEventRetentionWorker } from './workers/firewallEventRetention';
import { startDnsQueryRetentionWorker } from './workers/dnsQueryRetention';
import { startDnsZoneRetentionWorker } from './workers/dnsZoneRetention';
import { startSecurityEventRetentionWorker } from './workers/securityEventRetention';
import { startSyslogSilenceWorker } from './workers/syslogSilence';
import { startFlowSilenceWorker } from './workers/flowSilence';
import { initDeviceIndex } from './deviceIndex';
import { startHostStateRetentionWorker } from './workers/hostStateRetention';
import { startPluginDiscovery } from './plugins/discovery';
import { startPlanExecutorWorker } from './workers/planExecutor';
import { startPlanSchedulerWorker } from './workers/planScheduler';
import { startLogRulesWorker } from './workers/logRules';
import { startLogRuleFeedsWorker } from './workers/logRuleFeeds';
import { startLogRetentionWorker } from './workers/logRetention';
import { startDiagnosticRetentionWorker } from './workers/diagnosticRetention';
import { startFileRepoRetentionWorker } from './workers/fileRepoRetention';
import { startPluginMetricsWorker } from './workers/pluginMetrics';
import { startNtpReferencesWorker } from './workers/ntpReferences';
import { startAppAutoSeedWorker } from './workers/appAutoSeed';
import { startAppObservabilityWorker } from './workers/appObservability';
import { startAppLogIngestWorker } from './appLogs/ingest';
import { startAppLogCollectWorker } from './appLogs/collect';
import { startAppMetricCollectWorker } from './workers/appMetricCollect';
import { startUpdateCheckWorker } from './workers/updateCheck';
import { startGeoIpWorker } from './workers/geoip';
import { startMapBasemapWorker } from './workers/mapBasemap';
import { startCveWorker } from './cve/worker';
import { startFlowsWorker } from './workers/flows';
import { startDnsSecurityWorker } from './workers/dnsSecurity';
import { startFlowSecurityWorker } from './workers/flowSecurity';
import { startReverseDnsWorker } from './workers/reverseDns';
import { startThreatIntelWorker } from './workers/threatIntel';
import { startInactiveUsersWorker } from './workers/inactiveUsers';
import { startReplicationSchedulerWorker } from './workers/replication';
import { startAutomationEvaluatorWorker } from './workers/automations';
import { startRadiusMonitorWorker } from './workers/radiusMonitor';
import { LEADER_KEYS, runAsLeader } from './workers/leader';
import { initWorker } from './workers/stats';
import { attachConsoleProxy } from './consoleProxy';
import { clientIpKeyGenerator, parseTrustProxy } from './utils/clientIp';
import { mountAuthLimiter } from './authRateLimit';
import { setPluginTransports } from './utils/pluginHttp';
import { startApiMtls } from './ca/apiMtls';
import { apiVersion } from './version';
import { db, applyPoolSettings } from './db';
import { installCrashGuards } from './utils/crashGuards';

const PORT = Number(process.env.PORT ?? 3000);
const API_PREFIX = '/v1';

/**
 * Explicitly allowed CORS origins, from UNM_CORS_ORIGINS (comma-separated).
 * WEBAUTHN_ORIGIN is folded in too: the webapp origin that passkeys are bound
 * to and the origin browsers may call cross-origin should be the same list —
 * keeping them separate invites a misconfiguration where one works and the
 * other doesn't. Read at request time (cheap string split) so `docker compose`
 * env changes apply on restart without code coupling.
 */
function corsAllowedOrigins(): string[] {
  const raw = [process.env.UNM_CORS_ORIGINS ?? '', process.env.WEBAUTHN_ORIGIN ?? '']
    .join(',')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);
  return [...new Set(raw)];
}

/**
 * True for any http(s)://localhost:<port> or http(s)://127.0.0.1:<port>. These
 * loopback origins are ALWAYS allowed regardless of configuration: the
 * development webapp is served from http://localhost:8080 without a
 * fully-qualified domain name, and local scripts/probes hit the API cross-origin
 * all the time — both must keep working out of the box on every machine. This
 * only ever widens access for loopback origins (unreachable off-host anyway);
 * it is deliberately not configurable away.
 */
function isLocalhostOrigin(origin: string): boolean {
  return /^(https?:\/\/)(localhost|127\.0\.0\.1)(:\d+)?\/?$/.test(origin);
}

// General limiter applied to every /v1 route to guard database-backed
// handlers against abuse/brute force. The per-window budget is a global setting
// (apiRateLimitPerMinute) so busy multi-user deployments — where the webapp's
// 30 s page polls share one IP bucket behind NAT — can raise or lower it without
// a code change. Read live through the short-TTL settings cache; on any hiccup
// the default budget applies (the limiter must never break request flow). The
// auth endpoints keep their own tight, FIXED limiter below — brute-force
// protection is not tunable from the UI.
//
// Client-IP resolution behind a reverse proxy: by default express-rate-limit
// buckets on req.ip, which is the PROXY's address when UNM sits behind one —
// collapsing every real client into a single bucket. Two env knobs fix that
// (see docs/REVERSE-PROXY.md):
//   UNM_TRUST_PROXY        → app.set('trust proxy', …) so req.ip comes from the
//                            leftmost X-Forwarded-For entry of TRUSTED peers.
//   UNM_CLIENT_IP_HEADER   → explicit client-IP header (e.g. Cloudflare's
//                            CF-Connecting-IP); wins over everything else via
//                            the keyGenerator below. Only set it if your proxy
//                            is the sole path to the API — otherwise clients
//                            can forge the header and reset their own bucket.
const generalLimiter = rateLimit({
  windowMs: 60_000,
  limit: async () => {
    try {
      const v = await getEffectiveSettingValue('apiRateLimitPerMinute');
      if (typeof v === 'number' && Number.isFinite(v)) return Math.max(1, Math.trunc(v));
    } catch { /* fall through to the default budget */ }
    return 300;
  },
  // undefined = library default (req.ip) — correct once trust proxy is set.
  keyGenerator: clientIpKeyGenerator(),
  standardHeaders: true,
  legacyHeaders: false,
  // JSON body so the webapp's error handling shows a useful message instead of
  // a bare "API error 429" (the default is a plain-text string).
  message: {
    error: 'Too many requests — the API rate limit was exceeded. Wait a minute and try again; an admin can raise the budget under Settings → Security ("API rate limit per client").',
  },
});

// The tight auth brute-force limiter (credential endpoints ONLY — see
// authRateLimit.ts) is mounted below, next to the auth router.

async function main(): Promise<void> {
  // LAST LINE OF DEFENSE (v0.19.3): a single unhandled promise rejection must
  // never kill the process (Node ≥15 default) — e.g. the v0.19.x deadlock
  // incident took the whole API down from one 40P01 in a fire-and-forget write.
  installCrashGuards();

  // Fresh-install bootstrap: create the core schema if it doesn't exist yet.
  // No-op on every existing deployment (one pg_class query); production images
  // have no host-side `drizzle-kit push` step, so this is what makes a fresh
  // database bootable. See src/schemaBootstrap.ts.
  await ensureSchemaBootstrapped();
  await initDb();
  // v0.19.4: the pool connection timeout is settings-configurable
  // (`dbPoolConnectionTimeoutMs`). The Pool was constructed with the env/default
  // value; pg-pool reads options.connectionTimeoutMillis on every connect(), so
  // applying any stored override here makes it live for every subsequent
  // connection. A DB hiccup at this point keeps the env/default timeout.
  try {
    const poolTimeoutMs = await getEffectiveSettingValue('dbPoolConnectionTimeoutMs');
    if (poolTimeoutMs !== undefined) applyPoolSettings({ connectionTimeoutMs: Number(poolTimeoutMs) });
  } catch { /* keep the env/default timeout */ }
  await backfillAdminRole();
  await backfillAdminPermissions();
  // New permission: keep every pre-existing user able to sign in until an
  // admin explicitly locks them down (service-only accounts).
  await backfillInteractiveLoginPermission();
  // Device-level access control: keep everyone unrestricted until an admin
  // configures scope rules + removes the bypass for a specific account/role.
  await backfillDeviceAllPermission();
  await backfillDeviceSites();
  await backfillSecrets();

  // mTLS (Stage 1): seed the per-endpoint transport registry from the last
  // discovery state so outbound calls pick https+client-cert for plugins that
  // are already mTLS-live — before the first discovery cycle runs.
  try {
    const pluginRows = await db.query.plugins.findMany();
    setPluginTransports(pluginRows.map((p) => ({ endpoint: p.endpoint, tlsLive: p.tlsLive })));
  } catch (err) {
    console.warn('[api] could not seed plugin transport registry:', (err as Error).message);
  }

  const spec = loadOpenApiSpec();
  const specPath = resolveOpenApiPath();

  // CORS: this is an admin API — never answer with a wildcard origin. Allowed
  // origins come from UNM_CORS_ORIGINS (comma-separated, e.g.
  // "https://unm.example.com") plus WEBAUTHN_ORIGIN so the passkey browser
  // check and the CORS allowlist can't drift apart. Localhost/127.0.0.1 origins
  // are ALWAYS allowed: the dev webapp runs on http://localhost:8080 (or any
  // port) without a fully-qualified domain name, and local scripts/probes must
  // keep working out of the box. Anything else gets no CORS headers at all —
  // cross-origin browsers then block the response.
  const corsOrigins = new Set<string>(corsAllowedOrigins());

  const app = express();

  // Reverse-proxy support (UNM_TRUST_PROXY): when set, Express reads the real
  // client IP from X-Forwarded-For for peers matching the policy — "1" trusts
  // exactly one hop (a single proxy), a number N trusts N hops, and CIDR lists
  // / named policies (loopback, link-local, …) trust whole networks. Without
  // it req.ip is always the direct TCP peer, which behind a proxy means every
  // client shares the proxy's rate-limit bucket. See docs/REVERSE-PROXY.md.
  //
  // Deliberately NOT set to `false` when unset: express-rate-limit v8 throws
  // ERR_ERL_UNEXPECTED_X_FORWARDED_FOR for XFF requests only when trust proxy
  // is strictly false, while the default (undefined) ignores the header — so
  // leaving it untouched keeps pre-existing proxy deployments working until
  // UNM_TRUST_PROXY is configured.
  const trustProxy = parseTrustProxy(process.env.UNM_TRUST_PROXY);
  if (trustProxy) { // truthy: unset/empty/"0" mean no trusted hops — leave the default alone
    app.set('trust proxy', trustProxy);
    console.log(`[api] trust proxy enabled: ${JSON.stringify(trustProxy)} — client IPs are read from X-Forwarded-For for matching peers`);
  }

  app.use(helmet());
  app.use(
    cors({
      origin(origin, callback) {
        // No Origin header (same-origin request or non-browser client) → allow.
        if (!origin || isLocalhostOrigin(origin) || corsOrigins.has(origin)) return callback(null, true);
        console.warn(`[api] CORS: rejecting cross-origin request from ${origin} (not in UNM_CORS_ORIGINS/WEBAUTHN_ORIGIN)`);
        return callback(null, false);
      },
    }),
  );
  // Filesystem writes (POST /devices/:id/filesystem op=write) carry base64 file
  // contents — allow up to ~10 MiB of inbound JSON so a user can upload files that size.
  app.use(express.json({ limit: '12mb' }));

  app.get('/healthz', (_req, res) => {
    res.status(200).json({ status: 'ok' });
  });

  const api = express.Router();
  api.use(generalLimiter);

  // Stack identity for the webapp's sidebar (product name + version + build tag).
  // The build tag is baked into the image at CI build time (UNM_BUILD_TAG env,
  // set from the branch/release by docker-publish.yml) and empty for local/dev.
  const infoRouter = express.Router();
  infoRouter.get('/info', (_req, res) => {
    res.status(200).json({
      name: 'UnifiedNetworkManager',
      version: apiVersion(),
      buildTag: process.env.UNM_BUILD_TAG?.trim() || null,
    });
  });

  // Routes not defined in the OpenAPI spec must be mounted ahead of the
  // validator, since the validator 404s any undocumented path. The internal
  // plugin routes are namespaced under /plugin/* (user data included) so they
  // never shadow public paths like POST /users — see routes/internal.ts.
  api.use(infoRouter);
  api.use(internalRouter());
  // Central file repository — internal plugin routes (/plugin/files/*, gated by
  // x-plugin-api-key). Mounted before the OpenAPI validator like the other
  // /plugin/* paths: plugins do repo CRUD here and NEVER touch the volume.
  api.use(internalFileRepoRouter);

  // Public EAP-TLS enrollment portal (single-use invite links) — mounted
  // BEFORE the OpenApi validator (undocumented paths 404 there); it has its
  // own per-IP limiter and never requires a session.
  api.use(publicEnrollmentRouter);

  api.use(
    OpenApiValidator.middleware({
      apiSpec: spec as never,
      validateRequests: true,
      validateResponses: false,
    })
  );

  // Brute-force limiter: credential-verification endpoints ONLY (login,
  // 2FA/passkey verification, revalidate, session-extend, password change —
  // see authRateLimit.ts). Session-management / app-chrome endpoints
  // (/auth/me, /auth/session, /auth/flow, /auth/me/preferences, ...) stay
  // on the general limiter above: sharing the brute-force bucket with them
  // is what let ordinary browsing exhaust it and 429 the login page itself.
  mountAuthLimiter(api);
  api.use(authRouter);
  api.use(devicesRouter);
  // Device health overrides + composite health read (Task 5) — mounted after
  // the validator like devicesRouter; its paths are in the OpenAPI spec.
  api.use(deviceHealthRouter);
  api.use(pluginsRouter);
  api.use('/secrets', secretsRouter);
  api.use(sitesRouter);
  api.use(deviceGroupsRouter);
  // Network layer registry (topology bands) — self-defining /layers paths.
  api.use(layersRouter);
  api.use(usersRouter);
  // Credential policies (2FA requirements + gate AMRs) — self-defining paths
  // (/auth/policies/global, /users/:id/policy).
  api.use(credentialPoliciesRouter);
  api.use(rolesRouter);
  // API tokens (self-service + admin) — long-lived bearer credentials for agents.
  api.use(tokensRouter);
  // Cross-device inventory views (/networks, /hosts) — self-defining paths.
  api.use(networksRouter);
  // WLAN configuration mirror (Managed WLAN tab): per-device reads of the
  // canonical wlan_* tables + the read-only import trigger. Gated on
  // wifi:read (reads) / wifi:write (import); no 2FA in phase 0.
  api.use(wlanRouter);
  // Traffic visibility (Flows page): top talkers, internet egress, device
  // pairs, timeseries + collector stats. All aggregate-table reads only.
  api.use(flowsRouter);
  api.use(applicationsRouter);
  // GeoIP database status + manual refresh (Settings page "GeoIP" category).
  api.use(geoipRouter);
  // Cross-device mail inventory (/mail/domains, /mail/mailboxes, /mail/aliases).
  api.use(mailRouter);
  // Cross-device reverse-proxy host inventory (Reverse Proxy page) — gated on reverseproxy:read.
  api.use(reverseProxyRouter);
  // User-maintained host documentation (/documented-hosts + CSV import).
  api.use(documentedHostsRouter);
  // User-maintained network documentation (/documented-networks + CSV import).
  api.use(documentedNetworksRouter);
  // Cross-device update center (/updates: device updates + stack self-update card).
  api.use(updatesRouter);
  // Cross-device security findings (Security page) — actionable checks only.
  api.use(securityChecksRouter);
  // CVE vulnerability tracking (Security page): per-device matches, summary
  // counts + manual advisory refresh. All gated on security:read.
  api.use(cveRouter);
  // Physical + logical topology graph for the Topology page (self-defining path).
  api.use(topologyRouter);
  // Plugin log entries (global view + per-device section in DeviceDetail).
  api.use(logsRouter);
  // Notification center (bell badge, panel, full page with filters + prefs).
  api.use(notificationsRouter);
  // Notification senders — delivery channels (CRUD + test) and rules
  // (filter → templates → channels), plus the delivery audit trail.
  api.use(notificationChannelsRouter);
  api.use(notificationRulesRouter);
  // System/HA observability + runtime tuning (/system/status, /system/settings).
  api.use(systemRouter);
  // Central system settings (the Settings page) — app-wide knobs.
  api.use(settingsRouter);
  // Certificate Authority management (/ca/status, /ca/certificates, /ca/revoke).
  api.use(caRouter);
  // EAP-TLS enrollment invites — single-use portal links (F3 admin side).
  api.use(caInvitesRouter);
  // RADIUS NAS clients (/radius/nas-clients) — the FreeRADIUS EAP-TLS allowlist.
  api.use(radiusRouter);
  // Aggregated nav-badge counts for the sidebar (permission-aware).
  api.use(countsRouter);
  // Central file repository (/files: list/upload/download/delete + usage audit).
  api.use(filesRouter);
  // The plans router defines its own /plans/... paths (like the devices router),
  // so it is mounted without an extra prefix.
  api.use(plansRouter);
  // Backup / restore of UNM's own database (/backups/*, instance:backup).
  api.use(backupsRouter);
  // Actions & Schedules — automation rules CRUD + test-run + run history
  // (self-defining /automations/... paths; engine in workers/automations.ts).
  api.use(automationsRouter);
  // Syslog security events (/security-events) — read view of the append-only log
  // filled by the syslog-collector plugin via POST /plugin/security-events.
  api.use(securityEventsRouter);
  api.use(logRulesRouter);
  // Sigma rule feeds (/log-rule-feeds) — URL/GitHub sources of log rules, synced
  // by the leader worker (workers/logRuleFeeds.ts) + on demand.
  api.use(logRuleFeedsRouter);
  // Threat intelligence (/threat-intel) — IOC feed sources + status; matching
  // runs in workers/threatIntel.ts and raises 'ioc-hit' findings.
  api.use(threatIntelRouter);
  // DNS query events (/dns-queries) — windowed read view of the per-query log
  // (OPNsense unbound qstats); aggregates + top blocked domains for the UI.
  api.use(dnsQueriesRouter);
  // Device diagnostics (/devices/:id/diagnostics/*) — ping / port-check /
  // traceroute / dns-check / route-lookup run from the device itself through
  // its diagnostics-capable plugin assignment; broker in deviceDiagnostics.ts.
  // Capture artifacts + run history (GET /diagnostics/runs*) are included.
  api.use(diagnosticsRouter());

  // OpenAPI validation error handler.
  api.use(
    (
      err: { status?: number; message?: string; errors?: unknown },
      _req: express.Request,
      res: express.Response,
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      _next: express.NextFunction
    ) => {
      res.status(err.status ?? 500).json({
        error: err.message ?? 'Internal server error',
        details: err.errors,
      });
    }
  );

  app.use(API_PREFIX, api);

  // Start background workers ONLY after the port is bound. Starting them before
  // (or regardless of) a successful listen lets orphaned instances that fail to
  // bind (EADDRINUSE) keep polling and writing conflicting status updates —
  // which manifests as device status flapping between online/degraded.
  //
  // HA: every worker below is gated by Postgres advisory-lock leader election
  // (workers/leader.ts). With N API replicas, exactly ONE runs each loop; the
  // others stay standby and serve HTTP only. The config-job worker is NOT
  // gated — it drains this instance's own in-process queue, so every replica
  // must run one to process jobs its routes enqueued.
  const workerStops: Array<() => Promise<void>> = [];
  const httpServer = app.listen(PORT, () => {
    // eslint-disable-next-line no-console
    console.log(`[api] UnifiedNetworkManager API listening on port ${PORT}`);
    // eslint-disable-next-line no-console
    console.log(`[api] OpenAPI spec loaded from ${specPath}`);

    // SSH console (capability 'sshConsole'): WS upgrades bypass express entirely, so
    // the proxy attaches to the raw HTTP server — it pipes browser ⇄ plugin /console
    // verbatim using single-use tickets minted by POST /devices/:id/console.
    attachConsoleProxy(httpServer);

    // mTLS (Stage 1): enroll the API itself against UNM's step-ca (identity
    // "api") and open a TLS listener on :8443 serving the same app. Gated by
    // UNM_TLS=1 (off by default — plain-HTTP fleets stay untouched). Non-fatal:
    // while the CA is down the API keeps serving plain HTTP on :3000 and talks
    // to plugins over http; enrollment retries every 30s in the background.
    if (process.env.UNM_TLS === '1') {
      void startApiMtls(app, {
        onServer: (server) => attachConsoleProxy(server),
      }).catch((err) => console.warn(`[api] mTLS not live yet: ${(err as Error).message}`));
    } else {
      console.log('[api] UNM_TLS not set — skipping API self-enrollment (plain HTTP only)');
    }

    // In-memory device index for syslog sender-IP attribution (deviceIndex.ts).
    // Runs on EVERY replica — any of them can serve POST /plugin/security-events —
    // and refreshes itself every 60s; the first build is fire-and-forget.
    initDeviceIndex();

    void runAsLeader(LEADER_KEYS.telemetry, 'telemetry', () => startTelemetryWorker()).then((stop) => workerStops.push(stop));
    void runAsLeader(LEADER_KEYS.planExecutor, 'planExecutor', () => startPlanExecutorWorker()).then((stop) => workerStops.push(stop));
    // Scheduled plans: flips due 'scheduled' plans to executing (leader-gated).
    void runAsLeader(LEADER_KEYS.planScheduler, 'planScheduler', () => startPlanSchedulerWorker()).then((stop) => workerStops.push(stop));
    void runAsLeader(LEADER_KEYS.retention, 'retention', () => {
      const stopLogs = startLogRetentionWorker();
      return () => stopLogs();
    }).then((stop) => workerStops.push(stop));
    // Diagnostics run-history retention: deletes diagnostic_runs rows past
    // diagnosticRetentionDays (default 14) together with their pcap artifacts.
    void runAsLeader(LEADER_KEYS.diagnosticsRetention, 'diagnostics-retention', () => startDiagnosticRetentionWorker()).then((stop) => workerStops.push(stop));
    void runAsLeader(LEADER_KEYS.telemetryRetention, 'telemetryRetention', () => startTelemetryRetentionWorker()).then((stop) => workerStops.push(stop));
    // Firewall event-log retention (append-only log pushed via /plugin/firewall-events).
    void runAsLeader(LEADER_KEYS.firewallEventRetention, 'firewallEventRetention', () => startFirewallEventRetentionWorker()).then((stop) => workerStops.push(stop));
    // Syslog security-event retention (append-only log pushed via /plugin/security-events).
    void runAsLeader(LEADER_KEYS.securityEventRetention, 'securityEventRetention', () => startSecurityEventRetentionWorker()).then((stop) => workerStops.push(stop));
    // Syslog silence detection — alerts when an expected log sender goes quiet (Settings-tunable heuristics).
    void runAsLeader(LEADER_KEYS.syslogSilence, 'syslogSilence', () => startSyslogSilenceWorker()).then((stop) => workerStops.push(stop));
    // Flow silence detection — alerts when an expected flow exporter (an IP sending
    // sFlow/NetFlow to a collector) goes quiet; the flow twin of syslog-silence.
    void runAsLeader(LEADER_KEYS.flowSilence, 'flowSilence', () => startFlowSilenceWorker()).then((stop) => workerStops.push(stop));
    // DNS query-event retention (append-only log pushed via /plugin/dns-queries).
    void runAsLeader(LEADER_KEYS.dnsQueryRetention, 'dnsQueryRetention', () => startDnsQueryRetentionWorker()).then((stop) => workerStops.push(stop));
    // DNS zone change-event retention (device_dns_zone_events from the dnsZones ingest).
    void runAsLeader(LEADER_KEYS.dnsZoneRetention, 'dnsZoneRetention', () => startDnsZoneRetentionWorker()).then((stop) => workerStops.push(stop));
    // Per-host state snapshot retention (append-only log pushed via /plugin/host-states).
    void runAsLeader(LEADER_KEYS.hostStateRetention, 'hostStateRetention', () => startHostStateRetentionWorker()).then((stop) => workerStops.push(stop));
    // File-repo retention: policy-driven sweep of repo files (no-policy files are kept forever).
    void runAsLeader(LEADER_KEYS.fileRepoRetention, 'fileRepoRetention', () => startFileRepoRetentionWorker()).then((stop) => workerStops.push(stop));
    void runAsLeader(LEADER_KEYS.pluginMetrics, 'pluginMetrics', () => startPluginMetricsWorker()).then((stop) => workerStops.push(stop));
    // Public NTP reference polling (Time page "Time base" card — fleet time-base check).
    void runAsLeader(LEADER_KEYS.ntpReferences, 'ntpReferences', () => startNtpReferencesWorker()).then((stop) => workerStops.push(stop));
    // Stack self-update check: proactively notifies the admin when a newer UNM release is available.
    void runAsLeader(LEADER_KEYS.stackUpdates, 'stackUpdates', () => startUpdateCheckWorker()).then((stop) => workerStops.push(stop));
    // Replication scheduler: runs due replication target syncs (leader-gated).
    void runAsLeader(LEADER_KEYS.replication, 'replication', () => startReplicationSchedulerWorker()).then((stop) => workerStops.push(stop));
    // Notification maintenance: auto-resolve recovered device states + retention.
    void runAsLeader(LEADER_KEYS.notifications, 'notifications', () => startNotificationsWorker()).then((stop) => workerStops.push(stop));
    // Inactivity auto-disable (credential policy inactiveDisableAfterDays).
    void runAsLeader(LEADER_KEYS.inactiveUsers, 'inactiveUsers', () => startInactiveUsersWorker()).then((stop) => workerStops.push(stop));
    // Flow data: drains the POST /plugin/flows queue into flow_micro and runs
    // the 5m/hourly rollups + partition maintenance (sFlow/NetFlow feature).
    void runAsLeader(LEADER_KEYS.flows, 'flows', () => startFlowsWorker()).then((stop) => workerStops.push(stop));
    // Flow security insights — new-destination / port-scan / egress-baseline /
    // beaconing detectors over the enriched flow tiers (findings + notifications).
    void runAsLeader(LEADER_KEYS.flowSecurity, 'flowSecurity', () => startFlowSecurityWorker()).then((stop) => workerStops.push(stop));
    // Threat-intel feed fetch + IOC matching (Security page; cadence from threatIntelFetchIntervalMinutes).
    void runAsLeader(LEADER_KEYS.threatIntel, 'threatIntel', () => startThreatIntelWorker()).then((stop) => workerStops.push(stop));
    // DNS security heuristics — DGA-like domains + tunneling over dns_query_events
    // (findings into the shared flow_security_findings pipeline).
    void runAsLeader(LEADER_KEYS.dnsSecurity, 'dnsSecurity', () => startDnsSecurityWorker()).then((stop) => workerStops.push(stop));

    // Log rules — Sigma detection over ingested device log lines (Security page;
    // watermark scan of security_events, findings into the shared pipeline).
    void runAsLeader(LEADER_KEYS.logRules, 'logRules', () => startLogRulesWorker()).then((stop) => workerStops.push(stop));

    // Log-rule feeds — scheduled sync of URL/GitHub Sigma rule sources (Phase 2;
    // per-feed intervalMinutes, manual sync runs in-process via the routes).
    void runAsLeader(LEADER_KEYS.logRuleFeeds, 'logRuleFeeds', () => startLogRuleFeedsWorker()).then((stop) => workerStops.push(stop));

    // GeoIP database refresh (leader-gated; cadence from geoipFetchIntervalHours).
    void runAsLeader(LEADER_KEYS.geoip, 'geoip', () => startGeoIpWorker()).then((stop) => workerStops.push(stop));

    // App auto-seed — reconcile the `applications` table against the container
    // inventory: catalog-matched workloads become durable application rows
    // (rename/move = new row + STALE old; absent = STALE, never deleted).
    void runAsLeader(LEADER_KEYS.appAutoSeed, 'appAutoSeed', () => startAppAutoSeedWorker()).then((stop) => workerStops.push(stop));

    // App observability — evaluate each application's profile health checks
    // (http/tcp against the container inventory; exec only when the
    // appExecHealthEnabled setting is on) and persist status/healthReasons on
    // the application row, write-only-on-change.
    void runAsLeader(LEADER_KEYS.appObservability, 'appObservability', () => startAppObservabilityWorker()).then((stop) => workerStops.push(stop));

    // App-log ingest — drain the log queue (1s), roll up 5m/1h aggregates
    // (60s), and maintain partitions + retention for app_log_micro/agg_5m/
    // agg_1h (hourly). Enqueue side: workload log collection + push ingest.
    void runAsLeader(LEADER_KEYS.appLogIngest, 'appLogIngest', () => startAppLogIngestWorker()).then((stop) => workerStops.push(stop));

    // App-log collect — pull docker-stdout/file log sources for every
    // profiled application (15s cadence) into the ingest queue, with durable
    // per-source watermarks in app_log_cursors (rotation-aware file reads).
    void runAsLeader(LEADER_KEYS.appLogCollect, 'appLogCollect', () => startAppLogCollectWorker()).then((stop) => workerStops.push(stop));

    // App-metric collect — scrape profile-declared metric endpoints/commands
    // (60s cadence) into app_metric_samples, hourly retention sweep.
    void runAsLeader(LEADER_KEYS.appMetricCollect, 'appMetricCollect', () => startAppMetricCollectWorker()).then((stop) => workerStops.push(stop));

    // World-map basemap for the Flows "Map" tab (leader-gated; OSM via web-fetch,
    // cadence from mapBasemapRefreshDays).
    void runAsLeader(LEADER_KEYS.mapBasemap, 'mapBasemap', () => startMapBasemapWorker()).then((stop) => workerStops.push(stop));

    // Reverse-DNS backfill — drains pre-existing/unresolved flow endpoint IPs
    // through the configured resolver (budgeted per beat; gated by rdnsEnabled).
    void runAsLeader(LEADER_KEYS.reverseDns, 'reverseDns', () => startReverseDnsWorker()).then((stop) => workerStops.push(stop));

    // CVE advisory fetch + device matching (Security page; cadence from cveFetchIntervalHours).
    void runAsLeader(LEADER_KEYS.cve, 'cve', () => startCveWorker()).then((stop) => workerStops.push(stop));

    // Actions & Schedules: evaluates automation rule triggers and fires their
    // actions (leader-gated; gated by the automationsEnabled setting).
    void runAsLeader(LEADER_KEYS.automationEvaluator, 'automationEvaluator', () => startAutomationEvaluatorWorker()).then((stop) => workerStops.push(stop));

    // RADIUS self-monitoring: probes the unm-radius sidecar with the internal
    // probe client + audits radpostauth for failed logins (leader-gated; no-op
    // while radiusEnabled is off).
    void runAsLeader(LEADER_KEYS.radiusMonitor, 'radiusMonitor', () => startRadiusMonitorWorker()).then((stop) => workerStops.push(stop));

    // CA config rendering: the API owns ca.json (rendered from global settings)
    // on the shared volume; the CA service SIGHUPs itself when it changes.
    // The CA container may not have bootstrapped its PKI yet at our first write,
    // so retry until it succeeds — after that, setting changes re-render via
    // their onChange hooks (systemSettings.ts).
    let caRenderWarned = false;
    const renderCaConfig = async (): Promise<boolean> => {
      try {
        const { changed } = await require('./ca/stepCaConfig').writeStepCaConfig();
        if (changed) console.log('[api] rendered CA config from global settings');
        return true;
      } catch (err) {
        // Volume not mounted / PKI not bootstrapped yet — retry on next beat.
        const e = err as { message?: string };
        if (!caRenderWarned) {
          caRenderWarned = true;
          console.log(`[api] CA config render deferred (CA service not ready?): ${e.message}`);
        }
        return false;
      }
    };
    void (async () => {
      for (;;) {
        if (await renderCaConfig()) break;
        await new Promise((r) => setTimeout(r, 15_000));
      }
    })();

    // RADIUS config rendering: the API owns the raddb files on the shared volume
    // (rendered from global settings + DATABASE_URL); the unm-radius service
    // SIGHUPs itself when they change. Same retry pattern as the CA — the volume
    // may not be mounted yet at our first write; after that, setting changes
    // re-render via their onChange hooks (systemSettings.ts).
    let radiusRenderWarned = false;
    const renderRadiusConfig = async (): Promise<boolean> => {
      try {
        const { changed } = await require('./radius/radiusConfig').writeRadiusConfig();
        if (changed) console.log('[api] rendered RADIUS config from global settings');
        return true;
      } catch (err) {
        // Volume not mounted yet — retry on next beat.
        const e = err as { message?: string };
        if (!radiusRenderWarned) {
          radiusRenderWarned = true;
          console.log(`[api] RADIUS config render deferred (volume not ready?): ${e.message}`);
        }
        return false;
      }
    };
    void (async () => {
      for (;;) {
        if (await renderRadiusConfig()) break;
        await new Promise((r) => setTimeout(r, 15_000));
      }
    })();

    // Discover plugins. Primary path: plugins SELF-REGISTER (POST /plugin/register,
    // SDK startRegistration) and land in the plugins table — no UNM-side catalog
    // of plugin endpoints exists anymore. The discovery worker re-reads that
    // table every cycle (registeredEndpoints) and polls each endpoint for
    // liveness + descriptor refresh; mDNS is a second path on networks where
    // multicast reaches. PLUGIN_POLL_ENDPOINTS remains only as an optional
    // legacy fallback for topologies where a plugin cannot reach the API at all.
    const staticPollEndpoints = (process.env.PLUGIN_POLL_ENDPOINTS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    initWorker('discovery', LEADER_KEYS.discovery);
    void runAsLeader(LEADER_KEYS.discovery, 'discovery', () => {
      const stopDiscovery = startPluginDiscovery({
        pollEndpoints: staticPollEndpoints,
        seededEndpoints: require('./plugins/discovery').registeredEndpoints,
        pollIntervalMs: Number(process.env.PLUGIN_POLL_INTERVAL_MS ?? 60_000),
      });
      return stopDiscovery;
    }).then((stop) => workerStops.push(stop));
  });

  // Graceful shutdown: step down from leadership so a standby takes over
  // immediately (rolling deploys) instead of waiting for the lock to be
  // released by process death.
  let shuttingDown = false;
  const stopAllWorkers = async (): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    await Promise.allSettled(workerStops.map((stop) => stop()));
    process.exit(0);
  };
  process.on('SIGTERM', () => void stopAllWorkers());
  process.on('SIGINT', () => void stopAllWorkers());
}

main().catch((err) => {
  // eslint-disable-next-line no-console
  console.error('[api] fatal startup error:', err);
  process.exit(1);
});
