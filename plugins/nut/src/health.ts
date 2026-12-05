/**
 * UPS health mapping — pure functions over the upsd variable map.
 *
 * evaluateUps: ups.status flags → Health verdict + short HealthReasons
 * (webapp status-badge tooltip wording: one line, ≤ 120 chars), plus the
 * metric subset UNM ingests (numeric parsed, text passed through, absent
 * metrics omitted — never NaN).
 *
 * clientErrorEvaluation: maps a failed upsd connection (UpsdError from
 * upsdClient) to the critical verdict + reason shown for that failure.
 */

import type { Health, HealthReason } from '@unm/plugin-sdk';
import { UpsdError } from './upsdClient';

export interface UpsEvaluation {
  health: Health;
  reasons: HealthReason[];
  metrics: Record<string, unknown>;
}

/** ups.status flags that mean the UPS or its driver is in a fault state. */
const CRITICAL_FLAGS = ['FAIL', 'ALARM', 'FSD', 'SHUTDOWN'];

/** ups.status flags that degrade health without being a fault. */
const WARNING_FLAGS: Array<[string, string]> = [
  ['OB', 'On battery'],
  ['LB', 'Low battery'],
  ['BYPASS', 'On bypass'],
  ['COMORB', 'UPS comorbidity (COMORB)'],
];

/** Variables parsed to numbers when present and finite. */
const NUMERIC_VARS = [
  'battery.charge',
  'battery.runtime',
  'battery.voltage',
  'input.voltage',
  'input.frequency',
  'output.voltage',
  'output.frequency',
  'load.load',
  'ups.temperature',
];

/** Variables passed through as text (inventory-ish, see spec non-goals). */
const TEXT_VARS = ['ups.status', 'ups.mfr', 'ups.model', 'ups.date', 'ups.type', 'ups.serial'];

const MAX_REASON_LEN = 120;

function clampReason(message: string): string {
  const oneLine = message.replace(/[\r\n]+/g, ' ');
  return oneLine.length <= MAX_REASON_LEN ? oneLine : `${oneLine.slice(0, MAX_REASON_LEN - 3)}...`;
}

function severityOf(reasons: HealthReason[]): Health {
  if (reasons.some((r) => r.severity === 'critical')) return 'critical';
  if (reasons.some((r) => r.severity === 'warning')) return 'warning';
  return 'ok';
}

/** Evaluate one upsd variable map into health verdict + reasons + metrics. */
export function evaluateUps(vars: Map<string, string>): UpsEvaluation {
  const reasons: HealthReason[] = [];
  const metrics: Record<string, unknown> = {};

  const status = (vars.get('ups.status') ?? '').trim();
  if (!status) {
    reasons.push({ severity: 'warning', message: clampReason('ups.status not reported') });
  } else {
    const flags = status.split(/\s+/);
    for (const flag of flags) {
      if (CRITICAL_FLAGS.includes(flag)) {
        reasons.push({ severity: 'critical', message: clampReason(`UPS reports ${flag}`) });
      }
    }
    for (const [flag, label] of WARNING_FLAGS) {
      if (flags.includes(flag)) {
        reasons.push({ severity: 'warning', message: clampReason(label) });
      }
    }
  }

  // Critical reasons first, then warnings (stable within severity).
  reasons.sort((a, b) => (a.severity === b.severity ? 0 : a.severity === 'critical' ? -1 : 1));

  for (const name of NUMERIC_VARS) {
    const raw = vars.get(name);
    if (raw === undefined) continue;
    const n = Number(raw);
    if (Number.isFinite(n)) metrics[name] = n;
  }
  for (const name of TEXT_VARS) {
    const raw = vars.get(name);
    if (raw !== undefined && raw !== '') metrics[name] = raw;
  }

  return { health: severityOf(reasons), reasons, metrics };
}

/** Map a failed upsd connection to the critical verdict + reason for it. */
export function clientErrorEvaluation(err: UpsdError): UpsEvaluation {
  let message: string;
  switch (err.code) {
    case 'connect':
      message = 'upsd unreachable';
      break;
    case 'timeout':
      message = 'upsd unreachable (no answer)';
      break;
    case 'auth':
      message = 'upsd authentication failed';
      break;
    case 'notfound':
      message = err.message; // already names the UPS
      break;
    case 'protocol':
    default:
      message = 'upsd protocol error';
      break;
  }
  return {
    health: 'critical',
    reasons: [{ severity: 'critical', message: clampReason(message) }],
    metrics: {},
  };
}