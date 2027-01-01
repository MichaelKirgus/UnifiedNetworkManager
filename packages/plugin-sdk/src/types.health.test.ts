/**
 * Health-check catalog type fixtures (additive contract, device-health-catalog §1).
 *
 * Compile-time guards: the @ts-expect-error lines below are negative guards —
 * an unused one is itself a build error, so they prove the literal unions are
 * closed. Runtime assertions on the constructed values confirm the fixtures
 * evaluate as expected. Types are imported from the package entry to verify
 * the re-export path too.
 */
import type {
  HealthCheckDescriptor,
  HealthCheckResult,
  HealthReason,
  MonitoringResponseBody,
} from './index';

describe('health check catalog types (additive)', () => {
  it('constructs a valid descriptor + result and binds reasons to checks', () => {
    const descriptor: HealthCheckDescriptor = {
      id: 'pool-state',
      label: 'Pool state',
      description: 'ZFS pool health as reported by the appliance',
      defaultSeverity: 'warning',
      group: 'Storage',
    };
    const result: HealthCheckResult = {
      id: 'pool-state',
      status: 'ok',
      message: 'all pools online',
    };
    const reasonWithCheck: HealthReason = {
      severity: 'warning',
      message: 'tank is DEGRADED',
      checkId: 'pool-state',
    };
    const reasonWithoutCheck: HealthReason = {
      severity: 'critical',
      message: 'legacy aggregate reason',
    };
    const body: MonitoringResponseBody = {
      health: 'warning',
      healthReasons: [reasonWithCheck, reasonWithoutCheck],
      checks: [result],
    };

    expect(descriptor.defaultSeverity).toBe('warning');
    expect(result.status).toBe('ok');
    expect(reasonWithCheck.checkId).toBe('pool-state');
    expect(reasonWithoutCheck.checkId).toBeUndefined();
    expect(body.checks).toEqual([result]);
  });

  it('omitting the new optional fields still compiles (old-API compatibility)', () => {
    const reason: HealthReason = { severity: 'warning', message: 'no checkId here' };
    const body: MonitoringResponseBody = { health: 'ok' };
    expect(reason.checkId).toBeUndefined();
    expect(body.checks).toBeUndefined();
  });

  it('rejects invalid severity/status literals (compile-time negative guards)', () => {
    const badDescriptor: HealthCheckDescriptor = {
      id: 'bad',
      label: 'Bad',
      // @ts-expect-error 'fatal' is not a valid defaultSeverity
      defaultSeverity: 'fatal',
    };
    const badResult: HealthCheckResult = {
      id: 'bad',
      // @ts-expect-error 'fatal' is not a valid status
      status: 'fatal',
    };
    expect(badDescriptor.id).toBe('bad');
    expect(badResult.id).toBe('bad');
  });
});
