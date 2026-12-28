/**
 * Unit tests for the pure VM-uptime enrichment helpers in enrichment.ts.
 *
 * The SSH wave itself (collectVmUptimeViaSsh / ensureVmEnrichment) is
 * best-effort plumbing over sshPool and is covered by the kit conformance
 * suite; these two parsers are the new logic and are pure by construction
 * (house pattern: exported pure parsers, no network in tests — cf. the
 * parseDockerInspect tests).
 */

import { extractRunningVmPids, parsePsEtimes } from './enrichment';

describe('parsePsEtimes', () => {
  it('parses batched ps output (leading whitespace, multiple rows)', () => {
    const out = parsePsEtimes('  1234 189282\n  5678 60\n');
    expect(out.get(1234)).toBe(189282);
    expect(out.get(5678)).toBe(60);
    expect(out.size).toBe(2);
  });

  it('floors fractional seconds and skips malformed lines', () => {
    const out = parsePsEtimes('header line\n\n  12 34.7\nabc def\n  -5 100\n  0 99\n  7\n');
    expect(out.get(12)).toBe(34);
    expect(out.size).toBe(1); // junk, negative/zero pid and single-column rows skipped
  });

  it('empty or whitespace-only output yields an empty map', () => {
    expect(parsePsEtimes('').size).toBe(0);
    expect(parsePsEtimes('  \n \n').size).toBe(0);
  });
});

describe('extractRunningVmPids', () => {
  it('collects pid → name for RUNNING VMs with a numeric pid only', () => {
    const vms = [
      { name: 'vm-running', status: { state: 'RUNNING', pid: 4242 } },
      { name: 'vm-stopped', status: { state: 'STOPPED', pid: null } },
      { name: 'vm-nopid', status: { state: 'RUNNING', pid: null } },
      { name: 'vm-badpid', status: { state: 'RUNNING', pid: '4242' } },
      { name: 'vm-nostatus' },
      null,
      { name: '', status: { state: 'RUNNING', pid: 7 } },
      { name: 'vm-float', status: { state: 'RUNNING', pid: 1.5 } },
    ] as unknown as Record<string, unknown>[];
    const out = extractRunningVmPids(vms);
    expect(out.size).toBe(1);
    expect(out.get(4242)).toBe('vm-running');
  });

  it('accepts lowercase state (TrueNAS sends RUNNING, be lenient)', () => {
    const out = extractRunningVmPids([{ name: 'x', status: { state: 'running', pid: 9 } }] as Record<string, unknown>[]);
    expect(out.get(9)).toBe('x');
  });

  it('empty list yields an empty map', () => {
    expect(extractRunningVmPids([]).size).toBe(0);
  });
});