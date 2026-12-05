/**
 * Unit tests for the UPS health mapping (pure function over the upsd
 * variable map). Pins the flag → verdict matrix, the numeric parsing rules
 * (omit, never NaN), and the client-error → critical mapping.
 */

import { evaluateUps, clientErrorEvaluation } from '../src/health';
import { UpsdError } from '../src/upsdClient';
import type { HealthReason } from '@unm/plugin-sdk';

function vars(entries: Record<string, string>): Map<string, string> {
  return new Map(Object.entries(entries));
}

test('OL only → ok, no reasons', () => {
  const r = evaluateUps(vars({ 'ups.status': 'OL' }));
  expect(r.health).toBe('ok');
  expect(r.reasons).toEqual([]);
});

test('OB → warning On battery', () => {
  const r = evaluateUps(vars({ 'ups.status': 'OB DISCHARGING' }));
  expect(r.health).toBe('warning');
  expect(r.reasons.some((x) => x.severity === 'warning' && /on battery/i.test(x.message))).toBe(true);
});

test('LB → warning Low battery', () => {
  const r = evaluateUps(vars({ 'ups.status': 'OB LB' }));
  expect(r.health).toBe('warning');
  expect(r.reasons.some((x) => /low battery/i.test(x.message))).toBe(true);
});

test('OB + LB → two warning reasons', () => {
  const r = evaluateUps(vars({ 'ups.status': 'OB LB' }));
  expect(r.reasons.filter((x) => x.severity === 'warning')).toHaveLength(2);
});

test('BYPASS → warning On bypass', () => {
  const r = evaluateUps(vars({ 'ups.status': 'BYPASS' }));
  expect(r.health).toBe('warning');
  expect(r.reasons.some((x) => /bypass/i.test(x.message))).toBe(true);
});

test.each(['FAIL', 'ALARM', 'FSD', 'SHUTDOWN'])(
  '%s → critical',
  (flag) => {
    const r = evaluateUps(vars({ 'ups.status': `OL ${flag}` }));
    expect(r.health).toBe('critical');
    expect(r.reasons.some((x) => x.severity === 'critical')).toBe(true);
  },
);

test('COMORB → warning', () => {
  const r = evaluateUps(vars({ 'ups.status': 'COMORB' }));
  expect(r.health).toBe('warning');
});

test('missing ups.status → warning not reported', () => {
  const r = evaluateUps(vars({ 'battery.charge': '100' }));
  expect(r.health).toBe('warning');
  expect(r.reasons.some((x) => /ups\.status not reported/i.test(x.message))).toBe(true);
});

test('parses numeric metrics when present', () => {
  const r = evaluateUps(
    vars({
      'ups.status': 'OL',
      'battery.charge': '93.5',
      'battery.runtime': '1234',
      'battery.voltage': '24.1',
      'input.voltage': '230.2',
      'input.frequency': '50.0',
      'output.voltage': '230.0',
      'output.frequency': '50.0',
      'load.load': '23.4',
      'ups.temperature': '25.3',
    }),
  );
  expect(r.metrics['battery.charge']).toBe(93.5);
  expect(r.metrics['battery.runtime']).toBe(1234);
  expect(r.metrics['battery.voltage']).toBe(24.1);
  expect(r.metrics['input.voltage']).toBe(230.2);
  expect(r.metrics['input.frequency']).toBe(50);
  expect(r.metrics['output.voltage']).toBe(230);
  expect(r.metrics['output.frequency']).toBe(50);
  expect(r.metrics['load.load']).toBe(23.4);
  expect(r.metrics['ups.temperature']).toBe(25.3);
});

test('omits absent and unparseable metrics', () => {
  const r = evaluateUps(vars({ 'ups.status': 'OL', 'battery.charge': 'N/A' }));
  expect(r.metrics['battery.charge']).toBeUndefined();
  expect(r.metrics['battery.runtime']).toBeUndefined();
  for (const v of Object.values(r.metrics)) {
    expect(typeof v === 'number' ? Number.isNaN(v) : false).toBe(false);
  }
});

test('passes through text metrics', () => {
  const r = evaluateUps(
    vars({
      'ups.status': 'OL',
      'ups.mfr': 'APC',
      'ups.model': 'Smart-UPS 700',
      'ups.date': '10/17/96',
      'ups.type': 'ups',
      'ups.serial': '3C0123456789',
    }),
  );
  expect(r.metrics['ups.mfr']).toBe('APC');
  expect(r.metrics['ups.model']).toBe('Smart-UPS 700');
  expect(r.metrics['ups.date']).toBe('10/17/96');
  expect(r.metrics['ups.type']).toBe('ups');
  expect(r.metrics['ups.serial']).toBe('3C0123456789');
  expect(r.metrics['ups.status']).toBe('OL');
});

test('clientErrorEvaluation maps each code to critical', () => {
  const cases: Array<[UpsdError, RegExp]> = [
    [new UpsdError('connect', 'cannot reach upsd at 10.0.0.5:3493'), /unreachable/i],
    [new UpsdError('timeout', 'upsd did not answer within 8000 ms'), /unreachable/i],
    [new UpsdError('auth', 'upsd authentication failed: ERR ACCESS-DENIED'), /authentication failed/i],
    [new UpsdError('notfound', "UPS 'nut' not available on upsd: ERR UPS [nut] not in list"), /nut/],
    [new UpsdError('protocol', 'upsd protocol error: ERR UNKNOWN-CMD'), /protocol error/i],
  ];
  for (const [err, re] of cases) {
    const r = clientErrorEvaluation(err);
    expect(r.health).toBe('critical');
    expect(r.reasons).toHaveLength(1);
    expect(r.reasons[0]!.severity).toBe('critical');
    expect(re.test(r.reasons[0]!.message)).toBe(true);
  }
});

test('every produced reason is single-line and ≤ 120 chars', () => {
  const inputs: Array<Map<string, string>> = [
    vars({ 'ups.status': 'OB LB COMORB' }),
    vars({ 'ups.status': 'OL FAIL ALARM FSD SHUTDOWN' }),
    vars({}),
    new Map([['ups.serial', 'x'.repeat(300)]]),
  ];
  const all: HealthReason[] = [
    ...inputs.flatMap((v) => evaluateUps(v).reasons),
    ...(['connect', 'timeout', 'auth', 'notfound', 'protocol'] as const).flatMap((code) =>
      clientErrorEvaluation(new UpsdError(code, 'y'.repeat(300))).reasons,
    ),
  ];
  expect(all.length).toBeGreaterThan(0);
  for (const reason of all) {
    expect(reason.message.length).toBeLessThanOrEqual(120);
    expect(reason.message).not.toMatch(/[\r\n]/);
  }
});