// @vitest-environment jsdom
// Regression tests for the private buildQuery() helper in client.ts (Task 13a).
// buildQuery is module-private, so its behaviour — skip rules (undefined/null/''),
// key insertion order, String() coercion and percent-encoding — is exercised through
// the public api methods whose query strings it builds. Every expected URL below is
// byte-identical to the pre-rewrite hand-rolled URLSearchParams code (golden-captured
// across 77 endpoint calls). Do NOT change an expected URL without a matching API
// contract change — these pin the behavior-preserving guarantee of the de-dup.
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { api, isReauthError, ApiError } from './client';

let lastUrl = '';

beforeEach(() => {
  lastUrl = '';
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL) => {
      lastUrl = String(input);
      return { ok: true, status: 200, json: async () => ({}) } as Response;
    }),
  );
});

afterEach(() => {
  vi.unstubAllGlobals();
});

// [label, expected URL, call]
const cases: Array<[string, string, () => Promise<unknown>]> = [
  ["listDevices.full", "/v1/devices?vendor=ubiquiti&siteId=site-1&groupId=grp-1", () => api.listDevices({ vendor: 'ubiquiti', siteId: 'site-1', groupId: 'grp-1' })],
  ["hosts.full", "/v1/hosts?deviceId=dev-1&siteId=site-1&source=mac&q=a+b%26c%3Dd&page=2&pageSize=25&all=true&sort=mac&dir=asc", () => api.hosts({ deviceId: 'dev-1', siteId: 'site-1', source: 'mac', q: 'a b&c=d', page: 2, pageSize: 25, all: true, sort: 'mac', dir: 'asc' })],
  ["logs.edge", "/v1/logs?page=0&pageSize=0", () => api.logs({ from: '', to: '', search: '', page: 0, pageSize: 0, all: false, deviceId: '' })],
  ["unifiedLogs.edge", "/v1/logs/unified?page=0", () => api.unifiedLogs({ from: '', to: '', page: 0, all: false, search: '' })],
  ["listDiagnosticRuns.edge", "/v1/diagnostics/runs?page=0&pageSize=0", () => api.listDiagnosticRuns({ page: 0, pageSize: 0, all: false, deviceId: '' })],
  ["hostStates.edge", "/v1/host-states?windowHours=0", () => api.hostStates({ windowHours: 0, deviceId: '' })],
  ["notifications.edge", "/v1/notifications?page=0", () => api.notifications({ all: false, limit: 0, page: 0, search: '' })],
  ["radiusAuthLog.edge", "/v1/radius/auth-log?page=0&pageSize=0", () => api.radiusAuthLog({ limit: 0, page: 0, pageSize: 0, search: '' })],
  ["flowsTopTalkers.limit0", "/v1/flows/top-talkers?from=t1&to=t2", () => api.flowsTopTalkers({ limit: 0, from: 't1', to: 't2', siteId: '' })],
  ["firewallSessionsPaged.allFalse", "/v1/firewall-sessions?all=1", () => api.firewallSessionsPaged({ all: false })],
  ["firewallSessionsPaged.allTrue", "/v1/firewall-sessions?all=1", () => api.firewallSessionsPaged({ all: true })],
  ["appLogs.edge-zero", "/v1/applications/app-1/logs?from=0&to=0&before=0&limit=0", () => api.appLogs('app-1', { from: 0, to: 0, before: 0, limit: 0, level: '', q: '' })],
  ["appMetrics.edge-zero", "/v1/applications/app-1/metrics?from=0&to=0&limit=0", () => api.appMetrics('app-1', { from: 0, to: 0, limit: 0 })],
  ["caAudit.edge-zero", "/v1/ca/audit?limit=0&offset=0", () => api.caAudit({ limit: 0, offset: 0 })],
  ["cveVulnerabilities.full", "/v1/cve/vulnerabilities?deviceId=dev-1&siteId=site-1&severityRank=critical&ecosystem=apk&component=host&q=cve+a%26b&page=2&pageSize=25&sort=severity&dir=desc", () => api.cveVulnerabilities({ deviceId: 'dev-1', siteId: 'site-1', severityRank: 'critical', ecosystem: 'apk', component: 'host', q: 'cve a&b', page: 2, pageSize: 25, sort: 'severity', dir: 'desc' })],
  ["cveVulnerabilities.dropDefaults", "/v1/cve/vulnerabilities", () => api.cveVulnerabilities({ page: 1, pageSize: 50, dir: 'asc' })],
  ["cveVulnerabilities.allWins", "/v1/cve/vulnerabilities?q=x&all=true", () => api.cveVulnerabilities({ all: true, page: 2, pageSize: 25, q: 'x' })],
  ["cveVulnerabilities.dirNeedsSort", "/v1/cve/vulnerabilities", () => api.cveVulnerabilities({ dir: 'asc', sort: '' })],
  ["cvePackages.full", "/v1/cve/packages?deviceId=dev-1&siteId=site-1&q=pkg+1%262&page=3&pageSize=100&sort=package&dir=asc", () => api.cvePackages({ deviceId: 'dev-1', siteId: 'site-1', q: 'pkg 1&2', page: 3, pageSize: 100, sort: 'package', dir: 'asc' })],
  ["repoFiles.full", "/v1/files?category=firmware&tag=tag-1", () => api.repoFiles('firmware', 'tag-1')],
  ["repoFiles.emptyCategory", "/v1/files?tag=tag-1", () => api.repoFiles('', 'tag-1')],
  ["listDevices.empty", "/v1/devices", () => api.listDevices({})],
  ["wifi.empty", "/v1/wifi", () => api.wifi({})],
  ["networks.full", "/v1/networks?deviceId=dev-1&siteId=site-1", () => api.networks({ deviceId: 'dev-1', siteId: 'site-1' })],
  ["tunnels.full", "/v1/tunnels?deviceId=dev-1&siteId=site-1&type=wireguard", () => api.tunnels({ deviceId: 'dev-1', siteId: 'site-1', type: 'wireguard' })],
  ["notifications.full", "/v1/notifications?status=unread&severity=warning&source=system&deviceId=dev-1&pluginId=dnsmasq&search=n+1%262&all=true&limit=50&page=2&pageSize=25&sort=lastSeenAt&dir=desc", () => api.notifications({ status: 'unread', severity: 'warning', source: 'system', deviceId: 'dev-1', pluginId: 'dnsmasq', search: 'n 1&2', all: true, limit: 50, page: 2, pageSize: 25, sort: 'lastSeenAt', dir: 'desc' })],
  ["radiusAuthLog.full", "/v1/radius/auth-log?result=reject&search=r+1%262&limit=50&page=2&pageSize=25", () => api.radiusAuthLog({ result: 'reject', search: 'r 1&2', limit: 50, page: 2, pageSize: 25 })],
  ["caAudit.full", "/v1/ca/audit?limit=25&offset=10", () => api.caAudit({ limit: 25, offset: 10 })],
];

describe('buildQuery (via endpoint URL construction)', () => {
  for (const [label, expected, call] of cases) {
    it(label, async () => {
      await call().catch(() => {});
      expect(lastUrl).toBe(expected);
    });
  }
});

// Task 13d: the exported isReauthError() check — the single ApiError-401 test that
// replaced the identical local helpers in Radius.tsx, Plans.tsx and CaInvitesPanel.tsx.
describe('isReauthError', () => {
  it('is true for an ApiError with status 401', () => {
    expect(isReauthError(new ApiError('unauthorized', 401))).toBe(true);
  });

  it('is false for an ApiError with a non-401 status', () => {
    expect(isReauthError(new ApiError('forbidden', 403))).toBe(false);
    expect(isReauthError(new ApiError('server error', 500))).toBe(false);
  });

  it('is false for a non-ApiError Error', () => {
    expect(isReauthError(new Error('boom'))).toBe(false);
  });

  it('is false for non-Error values (duck-typed objects, strings, null/undefined)', () => {
    expect(isReauthError('401')).toBe(false);
    expect(isReauthError(null)).toBe(false);
    expect(isReauthError(undefined)).toBe(false);
    expect(isReauthError({ status: 401 })).toBe(false);
  });
});
