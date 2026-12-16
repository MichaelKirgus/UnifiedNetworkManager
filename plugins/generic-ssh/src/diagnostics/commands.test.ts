/**
 * Command-builder tests (Task 2) — the exact command strings the runners send
 * over SSH. Pinned because these are the security boundary (every dynamic value
 * through the SDK's shQuote) AND the contract with the device-side tools.
 */
import {
  buildPingCommand,
  buildPortCheckCommand,
  buildTracerouteCommand,
  buildDnsCheckCommand,
  buildRouteLookupCommands,
} from './commands';

describe('buildPingCommand', () => {
  it('matches the iputils shape icmp uses: ping -c <count> -W <sec> <host>', () => {
    expect(buildPingCommand({ host: '8.8.8.8', count: 4, timeoutMs: 30000 })).toBe(
      "ping -c 4 -W 30 '8.8.8.8'"
    );
  });

  it('shQuotes the host (defence in depth on top of the validator)', () => {
    expect(buildPingCommand({ host: 'example.com', count: 1, timeoutMs: 5000 })).toBe(
      "ping -c 1 -W 5 'example.com'"
    );
  });

  it('clamps the per-reply wait to at least 1 second', () => {
    expect(buildPingCommand({ host: 'h', count: 4, timeoutMs: 1 })).toContain('-W 1 ');
  });
});

describe('buildPortCheckCommand', () => {
  it('builds the /dev/tcp form for tcp (script single-quoted for bash -c)', () => {
    expect(
      buildPortCheckCommand({ host: '10.0.0.1', port: 443, protocol: 'tcp', timeoutMs: 10000 })
    ).toBe("timeout 10 bash -c 'exec 3<>/dev/tcp/10.0.0.1/443'");
  });

  it('builds the nc form for udp', () => {
    expect(
      buildPortCheckCommand({ host: '10.0.0.1', port: 53, protocol: 'udp', timeoutMs: 10000 })
    ).toBe("timeout 10 nc -z -u -w 10 '10.0.0.1' 53");
  });

  it('defaults the protocol to tcp', () => {
    expect(buildPortCheckCommand({ host: 'h', port: 80, timeoutMs: 5000 })).toContain(
      "exec 3<>/dev/tcp/h/80"
    );
  });

  it('refuses a non-integer port (defence in depth — the validator rejects it upstream)', () => {
    expect(() =>
      buildPortCheckCommand({ host: 'h', port: '80; rm -rf /' as unknown as number, protocol: 'tcp', timeoutMs: 5000 })
    ).toThrow(/port/i);
  });

  it('refuses a host with shell metacharacters (defence in depth)', () => {
    expect(() =>
      buildPortCheckCommand({ host: 'h; id', port: 80, protocol: 'tcp', timeoutMs: 5000 })
    ).toThrow(/host/i);
  });
});

describe('buildTracerouteCommand', () => {
  it('splits the budget across hops: -w per-hop, -m maxHops, timeout wrapper', () => {
    // 60 s budget, 30 hops → per-hop ceil(60000/30/1000)=2 s, wrapper 60 s.
    expect(buildTracerouteCommand({ target: 'google.com', maxHops: 30, timeoutMs: 60000 })).toBe(
      "timeout 60 traceroute -n -q 1 -w 2 -m 30 'google.com'"
    );
  });

  it('clamps the per-hop timeout to at least 1 s on small budgets', () => {
    // 10 s / 30 hops → ceil(0.33)=1 (clamped), wrapper 10 s.
    expect(buildTracerouteCommand({ target: 'h', maxHops: 30, timeoutMs: 10000 })).toBe(
      "timeout 10 traceroute -n -q 1 -w 1 -m 30 'h'"
    );
  });

  it('keeps the wrapper at the request budget with few hops (big per-hop window)', () => {
    // 60 s / 3 hops → per-hop 20 s, wrapper still 60 s.
    expect(buildTracerouteCommand({ target: 'h', maxHops: 3, timeoutMs: 60000 })).toBe(
      "timeout 60 traceroute -n -q 1 -w 20 -m 3 'h'"
    );
  });
});

describe('buildDnsCheckCommand', () => {
  it('prefers dig with the pinned flags (brief shape: no explicit query type)', () => {
    expect(buildDnsCheckCommand({ name: 'example.com', tool: 'dig' })).toBe(
      "dig 'example.com' +noall +answer +stats"
    );
  });

  it('passes the optional DNS server to dig via @', () => {
    expect(buildDnsCheckCommand({ name: 'example.com', tool: 'dig', server: '1.1.1.1' })).toBe(
      "dig @'1.1.1.1' 'example.com' +noall +answer +stats"
    );
  });

  it('falls back to getent ahostsv4 when dig is missing', () => {
    expect(buildDnsCheckCommand({ name: 'example.com', tool: 'getent' })).toBe(
      "getent ahostsv4 'example.com'"
    );
  });

  it('shQuotes the name (defence in depth)', () => {
    expect(buildDnsCheckCommand({ name: 'a b', tool: 'getent' })).toBe("getent ahostsv4 'a b'");
  });
});

describe('buildRouteLookupCommands', () => {
  it('builds ip route get (and ip neigh only when arp is asked for)', () => {
    expect(buildRouteLookupCommands({ target: '1.1.1.1', arp: false })).toEqual({
      route: "ip route get '1.1.1.1'",
      neigh: null,
    });
    expect(buildRouteLookupCommands({ target: '1.1.1.1', arp: true })).toEqual({
      route: "ip route get '1.1.1.1'",
      neigh: "ip neigh show '1.1.1.1'",
    });
  });

  it('defaults arp to false', () => {
    expect(buildRouteLookupCommands({ target: '1.1.1.1' })).toEqual({
      route: "ip route get '1.1.1.1'",
      neigh: null,
    });
  });
});
