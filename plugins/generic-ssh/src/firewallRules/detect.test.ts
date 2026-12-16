/**
 * Backend detection tests — mocked CommandRunner (probe exec only).
 */

import { detectFirewallBackend, resetFirewallDetectionCache } from './detect';
import type { CommandRunner } from '../client/privilege';

interface ProbeKv {
  nft?: number; // NFT_BIN
  nftBytes?: number;
  iptSave?: number; // IPT_SAVE_BIN
  iptRules?: number;
  ufw?: number;
  fwm?: number;
}

function probeOutput(kv: ProbeKv): string {
  return [
    'UNM_FW_PROBE_BEGIN',
    `NFT_BIN=${kv.nft ?? 0}`,
    `NFT_BYTES=${kv.nftBytes ?? 0}`,
    `IPT_SAVE_BIN=${kv.iptSave ?? 0}`,
    `IPT_RULES=${kv.iptRules ?? 0}`,
    `UFW_BIN=${kv.ufw ?? 0}`,
    `FWM_BIN=${kv.fwm ?? 0}`,
    'UNM_FW_PROBE_END',
  ].join('\n') + '\n';
}

function mockBackend(stdout: string, code = 0): CommandRunner & { exec: jest.Mock } {
  return {
    host: 'mock',
    exec: jest.fn(async () => ({ code, stdout, stderr: '' })),
    runSections: jest.fn(async () => new Map<string, string>()),
  };
}

beforeEach(() => {
  resetFirewallDetectionCache();
});

describe('detectFirewallBackend — selection', () => {
  it('picks nftables when only nft is present', async () => {
    const b = mockBackend(probeOutput({ nft: 1, nftBytes: 500 }));
    const det = await detectFirewallBackend('h1', b);
    expect(det.backend).toBe('nftables');
    expect(det.ufw).toBe(false);
    expect(b.exec).toHaveBeenCalledTimes(1);
  });

  it('prefers iptables-save content when it has rules (shim hosts)', async () => {
    const b = mockBackend(probeOutput({ nft: 1, nftBytes: 999, iptSave: 1, iptRules: 5 }));
    const det = await detectFirewallBackend('h2', b);
    expect(det.backend).toBe('iptables');
  });

  it('falls back to nftables when iptables-save is empty but nft has a ruleset', async () => {
    const b = mockBackend(probeOutput({ nft: 1, nftBytes: 500, iptSave: 1, iptRules: 0 }));
    const det = await detectFirewallBackend('h3', b);
    expect(det.backend).toBe('nftables');
  });

  it('uses iptables-save as authoritative-empty last resort', async () => {
    const b = mockBackend(probeOutput({ iptSave: 1, iptRules: 0 }));
    const det = await detectFirewallBackend('h4', b);
    expect(det.backend).toBe('iptables');
  });

  it('reports ufw/firewalld presence alongside the backend', async () => {
    const b = mockBackend(probeOutput({ iptSave: 1, iptRules: 3, ufw: 1 }));
    const det = await detectFirewallBackend('h5', b);
    expect(det.backend).toBe('iptables');
    expect(det.ufw).toBe(true);
    expect(det.firewalld).toBe(false);
    expect(det.reason).toContain('ufw');
  });

  it('returns null backend when nothing is present', async () => {
    const b = mockBackend(probeOutput({}));
    const det = await detectFirewallBackend('h6', b);
    expect(det.backend).toBeNull();
    expect(det.reason).toMatch(/no nft\/iptables/);
  });
});

describe('detectFirewallBackend — overrides', () => {
  it('honours an explicit nftables override', async () => {
    const b = mockBackend(probeOutput({ nft: 1, nftBytes: 10 }));
    const det = await detectFirewallBackend('h7', b, { override: 'nftables' });
    expect(det.backend).toBe('nftables');
  });

  it('fails the override when the binary is missing', async () => {
    const b = mockBackend(probeOutput({}));
    const det = await detectFirewallBackend('h8', b, { override: 'nftables' });
    expect(det.backend).toBeNull();
    expect(det.reason).toContain('not found');
  });

  it('fails on an unknown override value', async () => {
    const b = mockBackend(probeOutput({ nft: 1, nftBytes: 10 }));
    const det = await detectFirewallBackend('h9', b, { override: 'bogus' });
    expect(det.backend).toBeNull();
    expect(det.reason).toContain('unknown');
  });
});

describe('detectFirewallBackend — caching + failures', () => {
  it('caches per host (second call does not re-probe)', async () => {
    const b = mockBackend(probeOutput({ nft: 1, nftBytes: 10 }));
    await detectFirewallBackend('h10', b);
    await detectFirewallBackend('h10', b);
    expect(b.exec).toHaveBeenCalledTimes(1);
    // different host → separate probe
    await detectFirewallBackend('h11', b);
    expect(b.exec).toHaveBeenCalledTimes(2);
  });

  it('re-probes when the TTL expires (ttlMs 0)', async () => {
    const b = mockBackend(probeOutput({ nft: 1, nftBytes: 10 }));
    await detectFirewallBackend('h12', b, { ttlMs: 0 });
    await detectFirewallBackend('h12', b, { ttlMs: 0 });
    expect(b.exec).toHaveBeenCalledTimes(2);
  });

  it('throws on missing markers and does NOT cache the failure', async () => {
    const b = mockBackend('some shell noise without markers');
    await expect(detectFirewallBackend('h13', b)).rejects.toThrow(/no markers/);
    await expect(detectFirewallBackend('h13', b)).rejects.toThrow(/no markers/);
    expect(b.exec).toHaveBeenCalledTimes(2); // retried, not cached
  });
});