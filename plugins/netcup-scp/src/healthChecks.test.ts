/**
 * netcup-scp health-check catalog tests (device-health-catalog wave 3).
 *
 * Two layers:
 *  1. Behavioral pins on the exported catalog (ids/labels/severities/order)
 *     and on collectScpMonitoring's additive failedCheck marker, exercised
 *     with a stub client — no network.
 *  2. Source-structure guards (fs read of index.ts / monitoring.ts) proving
 *     the catalog is exposed via /discover, fired checks ride the unchanged
 *     verdicts, and the verdict gates + Keycloak hint stay byte-identical.
 *
 * index.ts starts the plugin server at module load, so it is never imported
 * here — hence the source guards for its wiring (same pattern as the other
 * wave-3 plugins).
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  NETCUP_SCP_ADDRESS_CONFIGURED,
  NETCUP_SCP_AUTHENTICATION,
  NETCUP_SCP_CREDENTIALS,
  NETCUP_SCP_DATA,
  NETCUP_SCP_HEALTH_CHECK_CATALOG,
  NETCUP_SCP_REACHABLE,
  NETCUP_SCP_SERVER_LIST,
} from './healthChecks';
import { collectScpMonitoring } from './monitoring';
import { ScpApiError } from './client/scpClient';
import type { ScpClient } from './client/scpClient';

const SRC = __dirname;
const indexSrc = fs.readFileSync(path.join(SRC, 'index.ts'), 'utf8');
const monitoringSrc = fs.readFileSync(path.join(SRC, 'monitoring.ts'), 'utf8');

// --- Catalog pins -----------------------------------------------------------------

describe('netcup-scp health-check catalog', () => {
  it('exposes exactly the six pinned checks, in catalog order', () => {
    expect(NETCUP_SCP_HEALTH_CHECK_CATALOG.map((c) => c.id)).toEqual([
      'netcup-scp-address-configured',
      'netcup-scp-credentials',
      'netcup-scp-reachable',
      'netcup-scp-authentication',
      'netcup-scp-server-list',
      'netcup-scp-data',
    ]);
  });

  it('pins ids, labels and default severities verbatim', () => {
    expect(NETCUP_SCP_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))).toEqual([
      { id: 'netcup-scp-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'netcup-scp-credentials', label: 'Credentials', defaultSeverity: 'critical' },
      { id: 'netcup-scp-reachable', label: 'API reachable', defaultSeverity: 'critical' },
      { id: 'netcup-scp-authentication', label: 'Authentication', defaultSeverity: 'critical' },
      { id: 'netcup-scp-server-list', label: 'Server list', defaultSeverity: 'critical' },
      { id: 'netcup-scp-data', label: 'Server data', defaultSeverity: 'warning' },
    ]);
  });

  it('exports every descriptor as a named constant used by the catalog', () => {
    const named = [
      NETCUP_SCP_ADDRESS_CONFIGURED,
      NETCUP_SCP_CREDENTIALS,
      NETCUP_SCP_REACHABLE,
      NETCUP_SCP_AUTHENTICATION,
      NETCUP_SCP_SERVER_LIST,
      NETCUP_SCP_DATA,
    ];
    for (const d of named) {
      expect(NETCUP_SCP_HEALTH_CHECK_CATALOG).toContain(d);
    }
    expect(NETCUP_SCP_HEALTH_CHECK_CATALOG).toHaveLength(named.length);
  });

  it('keeps ids kebab-case, plugin-prefixed and unique', () => {
    const ids = NETCUP_SCP_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) {
      expect(id).toMatch(/^netcup-scp-[a-z0-9]+(-[a-z0-9]+)*$/);
    }
  });

  it('gives every check an operator-facing description', () => {
    for (const c of NETCUP_SCP_HEALTH_CHECK_CATALOG) {
      expect(typeof c.description).toBe('string');
      expect((c.description ?? '').length).toBeGreaterThan(20);
    }
  });
});

// --- collectScpMonitoring: additive failedCheck marker (stub client, no network) ---

function stubClient(overrides: Partial<Record<keyof ScpClient, unknown>> = {}): ScpClient {
  const base = {
    ping: async () => undefined,
    listServers: async () => [],
    getServer: async (id: number) => ({ id, name: `srv-${id}`, nickname: '', maxCpuCount: 0 }),
    listTasks: async () => [],
    resolveUserId: async () => null,
  };
  return { ...base, ...overrides } as unknown as ScpClient;
}

describe('collectScpMonitoring failedCheck marker (Ruling W3-1, additive)', () => {
  it('marks "reachable" when the liveness ping fails', async () => {
    const result = await collectScpMonitoring(
      stubClient({ ping: async () => { throw new Error('ECONNREFUSED'); } }),
      { collectFirewall: false },
    );
    expect(result.failedCheck).toBe('reachable');
    expect(result.health).toBe('critical');
    expect(result.errors).toEqual([]);
  });

  it('marks "authentication" on an auth error from listServers', async () => {
    const result = await collectScpMonitoring(
      stubClient({ listServers: async () => { throw new ScpApiError(401, 'token expired'); } }),
      { collectFirewall: false },
    );
    expect(result.failedCheck).toBe('authentication');
    expect(result.health).toBe('critical');
    expect(result.errors).toEqual([]);
  });

  it('marks "server-list" on a non-auth listServers failure', async () => {
    const result = await collectScpMonitoring(
      stubClient({ listServers: async () => { throw new ScpApiError(500, 'boom'); } }),
      { collectFirewall: false },
    );
    expect(result.failedCheck).toBe('server-list');
    expect(result.health).toBe('critical');
    expect(result.errors).toEqual([]);
  });

  it('leaves failedCheck unset on a degraded poll (errors drive netcup-scp-data)', async () => {
    const result = await collectScpMonitoring(
      stubClient({ listTasks: async () => { throw new Error('tasks down'); } }),
      { collectFirewall: false },
    );
    expect(result.failedCheck).toBeUndefined();
    expect(result.health).toBe('warning');
    expect(result.errors.length).toBeGreaterThan(0);
  });

  it('leaves failedCheck unset and health ok on a clean poll', async () => {
    const result = await collectScpMonitoring(stubClient(), { collectFirewall: false });
    expect(result.failedCheck).toBeUndefined();
    expect(result.health).toBe('ok');
    expect(result.errors).toEqual([]);
  });
});

// --- Source-structure guards: index.ts wiring --------------------------------------

describe('index.ts health-check wiring (source guards)', () => {
  it('exposes the catalog via /discover (healthChecks extra)', () => {
    expect(indexSrc).toContain('healthChecks: NETCUP_SCP_HEALTH_CHECK_CATALOG');
    expect(indexSrc).toContain("from './healthChecks'");
  });

  it('fires the address check on the missing-baseUrl verdict', () => {
    expect(indexSrc).toContain("checks: [{ id: NETCUP_SCP_ADDRESS_CONFIGURED.id, status: 'critical'");
  });

  it('fires the credentials check on the missing-credentials verdict', () => {
    expect(indexSrc).toContain("checks: [{ id: NETCUP_SCP_CREDENTIALS.id, status: 'critical'");
  });

  it('derives the critical gates route-side from failedCheck, not message strings', () => {
    expect(indexSrc).toContain('if (result.failedCheck)');
    expect(indexSrc).toContain("NETCUP_SCP_REACHABLE");
    expect(indexSrc).toContain("NETCUP_SCP_AUTHENTICATION");
    expect(indexSrc).toContain("NETCUP_SCP_SERVER_LIST");
    // No display-string parsing for check discrimination (Ruling W3-1).
    expect(indexSrc).not.toContain("startsWith('SCP API unreachable");
    expect(indexSrc).not.toContain("includes('Invalid or expired SCP credential');");
  });

  it('fires the data check off the structured errors array at warning severity', () => {
    expect(indexSrc).toContain('if (result.errors.length > 0)');
    expect(indexSrc).toContain("id: NETCUP_SCP_DATA.id, status: 'warning'");
  });

  it('emits fired-only checks and omits the key on clean polls', () => {
    expect(indexSrc).toContain('...(firedChecks.length > 0 ? { checks: firedChecks } : {})');
  });

  it('lets fail() carry optional checks with the same omit-when-empty idiom', () => {
    expect(indexSrc).toContain('const fail = (health: Health, error: string, checks?: HealthCheckResult[])');
    expect(indexSrc).toContain('...(checks && checks.length > 0 ? { checks } : {})');
  });

  it('never stamps legacy healthReasons with checkId', () => {
    expect(indexSrc).not.toContain('checkId');
    expect(monitoringSrc).not.toContain('checkId');
  });
});

// --- Source-structure guards: monitoring.ts byte-identity --------------------------

describe('monitoring.ts verdict byte-identity (additive-only change)', () => {
  it('keeps the three critical verdict gates byte-identical', () => {
    expect(monitoringSrc).toContain("return { health: 'critical', metrics: { 'system.error': `SCP API unreachable: ${errMsg(err)}` }, errors, failedCheck: 'reachable' };");
    expect(monitoringSrc).toContain("errors, failedCheck: 'authentication' };");
    expect(monitoringSrc).toContain("return { health: 'critical', metrics: { 'system.error': `SCP server list failed: ${errMsg(err)}` }, errors, failedCheck: 'server-list' };");
    // The isAuthError discrimination itself is untouched.
    expect(monitoringSrc).toContain('if (isAuthError(err)) {');
  });

  it('keeps the Keycloak per-host-realm hint byte-identical', () => {
    expect(monitoringSrc).toContain(
      "' The token was issued by another host — set the management address to the SAME host you logged in with (the netcup CLI uses www.servercontrolpanel.de).'",
    );
    expect(monitoringSrc).toContain("/token issuer/i.test(msg)");
  });

  it('keeps the degraded-poll verdict gate byte-identical', () => {
    expect(monitoringSrc).toContain("const health: Health = errors.length > 0 ? 'warning' : 'ok';");
  });

  it('adds no catalog plumbing of its own (pure marker field only)', () => {
    expect(monitoringSrc).not.toContain('healthChecks');
    expect(monitoringSrc).not.toContain("from './healthChecks'");
    expect(monitoringSrc).not.toContain('HealthCheckResult');
    expect(monitoringSrc).toContain("failedCheck?: 'reachable' | 'authentication' | 'server-list';");
  });
});