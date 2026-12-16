// @vitest-environment jsdom
/**
 * Component tests for the shared diagnostics result renderer (Task 3).
 * The component is prop-driven — plain render, no providers or mocks.
 * Every numeric in the panels goes through the format helpers, so these
 * assertions double as format-helper coverage at the render level; no test
 * may ever see raw JSON (case 9).
 */
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DiagnosticResult } from './DiagnosticResult';
import type {
  DiagnosticCaptureSummary,
  DiagnosticDnsCheckResult,
  DiagnosticPingResult,
  DiagnosticPortCheckResult,
  DiagnosticRouteLookupResult,
  DiagnosticTracerouteResult,
} from '../../api/client';

// --- Fixtures (inline, mirroring the brief's cases) -------------------------

const ping: DiagnosticPingResult = {
  reachable: true,
  avgMs: 12.3,
  jitterMs: 1.2,
  lossPercent: 0,
  sent: 4,
  received: 4,
};

const pingUnreachable: DiagnosticPingResult = {
  reachable: false,
  avgMs: null,
  jitterMs: null,
  lossPercent: 100,
  sent: 4,
  received: 0,
};

// Asymmetric counts: mirrors `ping` but lossy (4 sent / 0 received) — pins
// the value order of the "Sent / received" field (sent first, per the label).
const pingLossy: DiagnosticPingResult = {
  reachable: false,
  avgMs: null,
  jitterMs: null,
  lossPercent: 100,
  sent: 4,
  received: 0,
};

const portCheck: DiagnosticPortCheckResult = {
  host: '10.0.0.1',
  port: 443,
  protocol: 'tcp',
  open: true,
  latencyMs: 5.5,
};

const traceroute: DiagnosticTracerouteResult = {
  target: 'example.com',
  completed: false,
  hops: [
    { hop: 1, ip: '192.168.1.1', rttMs: [1, 2, 3] },
    { hop: 2, ip: null, rttMs: null },
  ],
};

const dns: DiagnosticDnsCheckResult = {
  name: 'example.com',
  addresses: ['93.184.216.34'],
  serversUsed: ['10.0.0.53'],
  latencyMs: 8.2,
};

const routeLookup: DiagnosticRouteLookupResult = {
  target: '8.8.8.8',
  route: { interface: 'wan', gateway: '10.0.0.1', source: 'connected' },
  arp: [{ ip: '8.8.8.8', mac: 'aa:bb:cc:dd:ee:ff', interface: 'wan' }],
};

const capture: DiagnosticCaptureSummary = {
  packetCount: 120,
  byteCount: 15360,
  durationMs: 5000,
  filter: 'tcp port 80',
  truncated: true,
  topTalkers: [{ ip: '10.0.0.1', count: 80 }],
  protocols: [{ proto: 'tcp', count: 120 }],
};

afterEach(cleanup);

// --- Cases -------------------------------------------------------------------

describe('DiagnosticResult — ping panel', () => {
  it('renders sent/received, average latency and loss for a reachable host', () => {
    render(<DiagnosticResult testType="ping" result={ping} />);
    expect(screen.getByText('4/4')).toBeInTheDocument();
    expect(screen.getByText('12.3 ms')).toBeInTheDocument();
    expect(screen.getByText('0%')).toBeInTheDocument();
  });

  it('indicates unreachability and 100% loss', () => {
    render(<DiagnosticResult testType="ping" result={pingUnreachable} />);
    expect(screen.getByText(/not reachable/i)).toBeInTheDocument();
    expect(screen.getByText('100%')).toBeInTheDocument();
  });

  it('renders the sent/received values in label order on a lossy run (4 sent, 0 received)', () => {
    render(<DiagnosticResult testType="ping" result={pingLossy} />);
    const label = screen.getByText('Sent / received');
    const value = label.closest('div')?.querySelector('dd');
    expect(value?.textContent).toBe('4/0');
    expect(screen.queryByText('0/4')).not.toBeInTheDocument();
  });
});

describe('DiagnosticResult — port-check panel', () => {
  it('renders host, port, protocol, open state and latency', () => {
    render(<DiagnosticResult testType="port-check" result={portCheck} />);
    expect(screen.getByText('10.0.0.1')).toBeInTheDocument();
    expect(screen.getByText('443')).toBeInTheDocument();
    expect(screen.getByText('tcp')).toBeInTheDocument();
    expect(screen.getByText('Open')).toBeInTheDocument();
    expect(screen.getByText('5.5 ms')).toBeInTheDocument();
  });
});

describe('DiagnosticResult — traceroute panel', () => {
  it('renders hops, a * row for the timed-out hop and the not-completed indication', () => {
    render(<DiagnosticResult testType="traceroute" result={traceroute} />);
    expect(screen.getByText('1')).toBeInTheDocument(); // hop number
    expect(screen.getByText('192.168.1.1')).toBeInTheDocument();
    expect(screen.getByText('*')).toBeInTheDocument(); // timed-out hop row
    expect(screen.getByText(/not completed/i)).toBeInTheDocument();
  });
});

describe('DiagnosticResult — dns-check panel', () => {
  it('renders the name, resolved address, resolver and latency', () => {
    render(<DiagnosticResult testType="dns-check" result={dns} />);
    expect(screen.getByText('example.com')).toBeInTheDocument();
    expect(screen.getByText('93.184.216.34')).toBeInTheDocument();
    expect(screen.getByText('10.0.0.53')).toBeInTheDocument();
    expect(screen.getByText('8.2 ms')).toBeInTheDocument();
  });
});

describe('DiagnosticResult — route-lookup panel', () => {
  it('renders the route gateway and the ARP mac', () => {
    render(<DiagnosticResult testType="route-lookup" result={routeLookup} />);
    expect(screen.getByText('10.0.0.1')).toBeInTheDocument();
    expect(screen.getByText('aa:bb:cc:dd:ee:ff')).toBeInTheDocument();
  });

  it('renders a no-route indication without crashing when route is null', () => {
    render(<DiagnosticResult testType="route-lookup" result={{ target: 'x', route: null, arp: [] }} />);
    expect(screen.getByText(/no route/i)).toBeInTheDocument();
  });
});

describe('DiagnosticResult — capture panel', () => {
  it('renders counts, filter, truncation, top talkers and a working download button', async () => {
    const onDownload = vi.fn();
    render(<DiagnosticResult testType="capture" result={capture} artifactAvailable onDownloadArtifact={onDownload} />);
    expect(screen.getAllByText('120').length).toBeGreaterThan(0); // packet + protocol counts
    expect(screen.getByText('15.0 KB')).toBeInTheDocument();
    expect(screen.getByText('5.0 s')).toBeInTheDocument();
    expect(screen.getByText('tcp port 80')).toBeInTheDocument();
    expect(screen.getByText(/truncated/i)).toBeInTheDocument();
    expect(screen.getByText('10.0.0.1')).toBeInTheDocument(); // top talker
    expect(screen.getByText('80')).toBeInTheDocument(); // talker packet count
    const button = screen.getByRole('button', { name: 'Download pcap' });
    await userEvent.setup().click(button);
    expect(onDownload).toHaveBeenCalledTimes(1);
  });

  it('hides the download button when no artifact is available or no handler is given', () => {
    const { unmount } = render(
      <DiagnosticResult testType="capture" result={capture} artifactAvailable={false} onDownloadArtifact={vi.fn()} />,
    );
    expect(screen.queryByRole('button', { name: 'Download pcap' })).not.toBeInTheDocument();
    unmount();
    render(<DiagnosticResult testType="capture" result={capture} />);
    expect(screen.queryByRole('button', { name: 'Download pcap' })).not.toBeInTheDocument();
  });
});

describe('DiagnosticResult — error handling', () => {
  it('renders the error text and no panel content when result is null', () => {
    const { container } = render(<DiagnosticResult testType="capture" result={null} error="device refused" />);
    expect(screen.getByText('device refused')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Download pcap' })).not.toBeInTheDocument();
    expect(container.textContent).not.toContain('Packets');
  });

  it('renders both the result and the error text when both are present', () => {
    render(<DiagnosticResult testType="ping" result={ping} error="partial failure" />);
    expect(screen.getByText('4/4')).toBeInTheDocument();
    expect(screen.getByText('partial failure')).toBeInTheDocument();
  });

  it('renders a placeholder when neither result nor error is present', () => {
    render(<DiagnosticResult testType="ping" result={null} />);
    expect(screen.getByText('No result recorded.')).toBeInTheDocument();
  });
});

describe('DiagnosticResult — no raw JSON', () => {
  it('never renders a raw JSON dump', () => {
    const { container } = render(
      <DiagnosticResult testType="capture" result={capture} artifactAvailable onDownloadArtifact={vi.fn()} />,
    );
    expect(container.textContent).not.toContain('{');
    cleanup();
    render(<DiagnosticResult testType="traceroute" result={traceroute} />);
    expect(document.body.textContent).not.toContain('{');
  });
});
