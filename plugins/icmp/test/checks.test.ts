/**
 * Unit tests for the icmp health-check catalog + deriveChecks() mapping
 * (device-health-catalog task-13 brief). The mapping is PURE — these tests
 * need no live ping, no network, and no server: PingResult fixtures only.
 */
import { ICMP_HEALTH_CHECK_CATALOG, deriveChecks } from '../src/healthChecks';
import type { PingResult } from '../src/ping';

function mkPing(over: Partial<PingResult> = {}): PingResult {
  return {
    reachable: true,
    avgMs: 1.23,
    jitterMs: 0.04,
    lossPercent: 0,
    sent: 4,
    received: 4,
    ...over,
  };
}

describe('ICMP_HEALTH_CHECK_CATALOG', () => {
  it('declares exactly the two brief-pinned ids with their default severities', () => {
    expect(ICMP_HEALTH_CHECK_CATALOG.map((c) => c.id)).toEqual(['icmp-replies', 'icmp-unreachable']);
    const byId = Object.fromEntries(ICMP_HEALTH_CHECK_CATALOG.map((c) => [c.id, c]));
    expect(byId['icmp-replies'].defaultSeverity).toBe('warning');
    expect(byId['icmp-unreachable'].defaultSeverity).toBe('critical');
  });

  it('gives every descriptor a label and description', () => {
    for (const c of ICMP_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
      expect(typeof c.description).toBe('string');
      expect((c.description ?? '').length).toBeGreaterThan(0);
    }
  });
});

describe('deriveChecks — healthy target', () => {
  it('emits no checks and no reasons at 0% loss', () => {
    const r = deriveChecks(mkPing(), 50);
    expect(r.health).toBe('ok');
    expect(r.checks).toEqual([]);
    expect(r.reasons).toEqual([]);
  });

  it('treats sub-threshold partial loss as background noise (0.2.0 churn fix)', () => {
    // 25% loss with the default 50% threshold: health stays ok and no check
    // fires — a single lost echo out of four must not degrade the device.
    const r = deriveChecks(mkPing({ lossPercent: 25, received: 3 }), 50);
    expect(r.health).toBe('ok');
    expect(r.checks).toEqual([]);
    expect(r.reasons).toEqual([]);
  });
});

describe('deriveChecks — partial loss at/above threshold', () => {
  it('fires icmp-replies (warning) carrying the loss percentage', () => {
    const r = deriveChecks(mkPing({ lossPercent: 50, received: 2 }), 50);
    expect(r.health).toBe('warning');
    expect(r.checks).toHaveLength(1);
    expect(r.checks[0].id).toBe('icmp-replies');
    expect(r.checks[0].status).toBe('warning');
    expect(r.checks[0].message).toContain('50%');
    expect(r.reasons).toHaveLength(1);
    expect(r.reasons[0].severity).toBe('warning');
    expect(r.reasons[0].checkId).toBe('icmp-replies');
    // reason and check stay in lockstep on the message text.
    expect(r.reasons[0].message).toBe(r.checks[0].message);
  });

  it('fires exactly at the threshold (>= comparison) and not below it', () => {
    expect(deriveChecks(mkPing({ lossPercent: 60, received: 2 }), 60).checks[0].id).toBe('icmp-replies');
    expect(deriveChecks(mkPing({ lossPercent: 59.9, received: 2 }), 60).checks).toEqual([]);
  });
});

describe('deriveChecks — total loss / no replies', () => {
  it('fires icmp-unreachable (critical) when no echo was answered', () => {
    const r = deriveChecks(mkPing({ reachable: false, avgMs: null, jitterMs: null, lossPercent: 100, received: 0 }), 50);
    expect(r.health).toBe('critical');
    expect(r.checks).toHaveLength(1);
    expect(r.checks[0]).toMatchObject({ id: 'icmp-unreachable', status: 'critical' });
    expect(r.checks[0].message).toBe('No ICMP replies (100% packet loss)');
    expect(r.reasons).toHaveLength(1);
    expect(r.reasons[0]).toMatchObject({ severity: 'critical', checkId: 'icmp-unreachable' });
  });

  it('maps a failed ping run (binary error) to icmp-unreachable too', () => {
    const r = deriveChecks(
      mkPing({ reachable: false, avgMs: null, jitterMs: null, lossPercent: 100, received: 0, error: 'spawn ping ENOENT' }),
      50,
    );
    expect(r.health).toBe('critical');
    expect(r.checks[0].id).toBe('icmp-unreachable');
    expect(r.checks[0].message).toContain('Ping failed');
    expect(r.checks[0].message).toContain('spawn ping ENOENT');
    expect(r.reasons[0].checkId).toBe('icmp-unreachable');
  });

  it('caps a verbose ping error like the pre-catalog reason did', () => {
    const long = 'x'.repeat(300);
    const r = deriveChecks(
      mkPing({ reachable: false, avgMs: null, jitterMs: null, lossPercent: 100, received: 0, error: long }),
      50,
    );
    expect(r.checks[0].message).toBe(`Ping failed — ${'x'.repeat(160)}`);
  });
});

describe('deriveChecks — catalog contract', () => {
  const samples: PingResult[] = [
    mkPing(),
    mkPing({ lossPercent: 25, received: 3 }),
    mkPing({ lossPercent: 75, received: 1 }),
    mkPing({ reachable: false, avgMs: null, jitterMs: null, lossPercent: 100, received: 0 }),
    mkPing({ reachable: false, avgMs: null, jitterMs: null, lossPercent: 100, received: 0, error: 'boom' }),
  ];

  it('only ever emits declared catalog ids, on both channels', () => {
    const ids = new Set(ICMP_HEALTH_CHECK_CATALOG.map((c) => c.id));
    for (const p of samples) {
      const r = deriveChecks(p, 50);
      for (const c of r.checks) expect(ids.has(c.id)).toBe(true);
      for (const reason of r.reasons) {
        if (reason.checkId !== undefined) expect(ids.has(reason.checkId)).toBe(true);
      }
      // checks and reasons stay in lockstep: every fired check has a reason line.
      expect(r.checks.length).toBe(r.reasons.length);
    }
  });

  it('keeps aggregate health identical to the pre-catalog healthFromPing mapping', () => {
    // The catalog is strictly additive — the health verdicts must not move.
    expect(deriveChecks(mkPing(), 50).health).toBe('ok');
    expect(deriveChecks(mkPing({ lossPercent: 49 }), 50).health).toBe('ok');
    expect(deriveChecks(mkPing({ lossPercent: 50, received: 2 }), 50).health).toBe('warning');
    expect(deriveChecks(mkPing({ reachable: false, avgMs: null, jitterMs: null, lossPercent: 100, received: 0 }), 50).health).toBe('critical');
    expect(
      deriveChecks(mkPing({ reachable: false, avgMs: null, jitterMs: null, lossPercent: 100, received: 0, error: 'x' }), 50).health,
    ).toBe('critical');
  });
});
