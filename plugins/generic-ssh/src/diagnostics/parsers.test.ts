/**
 * Parser tests — pure functions over REAL device output fixtures (Task 2,
 * network diagnostics). Every fixture mirrors actual tool output shapes
 * (iputils/BIND traceroute+dig, iproute2 `ip route get` / `ip neigh`, glibc
 * getent), so the parsers are pinned against reality, not against my regexes.
 */
import {
  parseTracerouteOutput,
  parseDigOutput,
  parseGetentOutput,
  parseIpRouteGetOutput,
  parseIpNeighOutput,
} from './parsers';

// --- traceroute ---------------------------------------------------------------

// Real iputils shape: `hop  name (ip)  t1 ms  t2 ms  t3 ms`, `*` = no reply.
const TRACEROUTE_STANDARD = `traceroute to google.com (142.250.72.14), 30 hops max, 60 byte packets
 1  _gateway (192.168.1.1)  0.871 ms  0.931 ms  0.976 ms
 2  * * *
 3  10.0.0.1 (10.0.0.1)  12.104 ms  12.233 ms  12.297 ms
`;

const TRACEROUTE_NUMERIC = `traceroute to 8.8.8.8 (8.8.8.8), 30 hops max, 60 byte packets
 1  192.168.1.1  0.871 ms  0.931 ms  0.976 ms
 2  10.0.0.1  12.104 ms  12.233 ms  12.297 ms
 3  8.8.8.8  25.104 ms  25.233 ms  25.297 ms
`;

// What our own command produces (-q 1 → ONE time per hop).
const TRACEROUTE_Q1 = `traceroute to 8.8.8.8 (8.8.8.8), 30 hops max, 60 byte packets
 1  192.168.1.1  0.871 ms
 2  *
 3  8.8.8.8  25.104 ms
`;

const TRACEROUTE_ALL_TIMEOUTS = `traceroute to 10.99.99.99 (10.99.99.99), 30 hops max, 60 byte packets
 1  * * *
 2  * * *
 3  * * *
`;

describe('parseTracerouteOutput', () => {
  it('parses standard hops (name + numeric form), * hops, rtt tuples', () => {
    const r = parseTracerouteOutput(TRACEROUTE_STANDARD, 30);
    expect(r.hops).toHaveLength(3);
    expect(r.hops[0]).toEqual({ hop: 1, ip: '192.168.1.1', rttMs: [0.871, 0.931, 0.976] });
    // A `* * *` hop: no reply — ip/rtt null.
    expect(r.hops[1]).toEqual({ hop: 2, ip: null, rttMs: null });
    expect(r.hops[2]).toEqual({ hop: 3, ip: '10.0.0.1', rttMs: [12.104, 12.233, 12.297] });
    // The last hop answered → final response → completed.
    expect(r.completed).toBe(true);
  });

  it('marks completed when the last hop answers before maxHops', () => {
    const r = parseTracerouteOutput(TRACEROUTE_NUMERIC, 30);
    expect(r.hops).toHaveLength(3);
    expect(r.hops[2]).toEqual({ hop: 3, ip: '8.8.8.8', rttMs: [25.104, 25.233, 25.297] });
    expect(r.completed).toBe(true);
  });

  it('handles -q 1 output (one time per hop): tuple repeats the sample', () => {
    const r = parseTracerouteOutput(TRACEROUTE_Q1, 30);
    expect(r.hops[0]).toEqual({ hop: 1, ip: '192.168.1.1', rttMs: [0.871, 0.871, 0.871] });
    expect(r.hops[1]).toEqual({ hop: 2, ip: null, rttMs: null });
    expect(r.hops[2]).toEqual({ hop: 3, ip: '8.8.8.8', rttMs: [25.104, 25.104, 25.104] });
    expect(r.completed).toBe(true);
  });

  it('handles all-star output (nothing reachable) without throwing', () => {
    const r = parseTracerouteOutput(TRACEROUTE_ALL_TIMEOUTS, 30);
    expect(r.hops).toHaveLength(3);
    expect(r.hops.every((h) => h.ip === null && h.rttMs === null)).toBe(true);
    // No final response and the hop budget (30) was NOT reached → not completed.
    expect(r.completed).toBe(false);
  });

  it('returns empty hops for empty/unparseable output', () => {
    expect(parseTracerouteOutput('', 30)).toEqual({ hops: [], completed: false });
    expect(parseTracerouteOutput('garbage\nno hops here\n', 30)).toEqual({ hops: [], completed: false });
  });

  it('caps hops at maxHops and treats reaching the budget as completed', () => {
    const many = [
      'traceroute to x (1.2.3.4), 2 hops max, 60 byte packets',
      ' 1  192.168.1.1  0.5 ms  0.5 ms  0.5 ms',
      ' 2  10.0.0.1  1.5 ms  1.5 ms  1.5 ms',
      ' 3  10.0.0.2  2.5 ms  2.5 ms  2.5 ms',
    ].join('\n');
    const r = parseTracerouteOutput(many, 2);
    expect(r.hops).toHaveLength(2);
    // Hop budget reached → the trace ran to its limit → completed.
    expect(r.completed).toBe(true);
  });
});

// --- dig ----------------------------------------------------------------------

const DIG_TWO_RECORDS = `
; <<>> DiG 9.18.24 <<>> google.com +noall +answer +stats
;; global options: +cmd
google.com.		300	IN	A	142.250.72.14
google.com.		300	IN	A	142.250.72.110
;; Query time: 12 msec
;; SERVER: 192.168.1.1#53(192.168.1.1) (UDP)
;; WHEN: Tue Dec 09 10:00:00 UTC 2026
;; MSG SIZE  rcvd: 67
`;

const DIG_NO_ANSWER = `
; <<>> DiG 9.18.24 <<>> nonexistent.invalid +noall +answer +stats
;; global options: +cmd
;; Query time: 5 msec
;; SERVER: 192.168.1.1#53(192.168.1.1) (UDP)
;; WHEN: Tue Dec 09 10:00:00 UTC 2026
;; MSG SIZE  rcvd: 0
`;

describe('parseDigOutput', () => {
  it('extracts A records from the answer section and the stats server', () => {
    expect(parseDigOutput(DIG_TWO_RECORDS)).toEqual({
      addresses: ['142.250.72.14', '142.250.72.110'],
      serversUsed: ['192.168.1.1'],
    });
  });

  it('returns empty arrays when dig answered but has no records', () => {
    expect(parseDigOutput(DIG_NO_ANSWER)).toEqual({ addresses: [], serversUsed: [] });
  });

  it('handles empty output', () => {
    expect(parseDigOutput('')).toEqual({ addresses: [], serversUsed: [] });
  });

  it('picks up AAAA records and ignores CNAME lines', () => {
    const mixed = `
example.com.		300	IN	CNAME	cdn.example.com.
example.com.		300	IN	AAAA	2606:2800:220:1:248:1893:25c8:1946
example.com.		300	IN	A	93.184.216.34
;; SERVER: 1.1.1.1#53(1.1.1.1) (UDP)
`;
    expect(parseDigOutput(mixed)).toEqual({
      addresses: ['2606:2800:220:1:248:1893:25c8:1946', '93.184.216.34'],
      serversUsed: ['1.1.1.1'],
    });
  });
});

// --- getent (dig-missing fallback) ---------------------------------------------

const GETENT_TWO = `142.250.72.14	STREAM google.com
142.250.72.14	DGRAM google.com
142.250.72.110	STREAM google.com
`;

describe('parseGetentOutput', () => {
  it('extracts unique addresses from ahostsv4 output (order preserved)', () => {
    expect(parseGetentOutput(GETENT_TWO)).toEqual(['142.250.72.14', '142.250.72.110']);
  });

  it('returns [] for empty output (getent exit 2 = not found)', () => {
    expect(parseGetentOutput('')).toEqual([]);
  });

  it('ignores malformed lines', () => {
    expect(parseGetentOutput('not-an-address\tSTREAM x\n10.0.0.1\tSTREAM ok')).toEqual(['10.0.0.1']);
  });
});

// --- ip route get -------------------------------------------------------------

const ROUTE_GET_WITH_VIA = `1.1.1.1 via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.50 metric 100`;
const ROUTE_GET_DIRECT = `192.168.2.0/24 dev br0 proto kernel scope link src 192.168.2.1`;

describe('parseIpRouteGetOutput', () => {
  it('parses a routed path (via + dev + src)', () => {
    expect(parseIpRouteGetOutput(ROUTE_GET_WITH_VIA)).toEqual({
      interface: 'eth0',
      gateway: '192.168.1.1',
      source: '192.168.1.50',
    });
  });

  it('parses a directly-connected route (no via → gateway absent)', () => {
    expect(parseIpRouteGetOutput(ROUTE_GET_DIRECT)).toEqual({
      interface: 'br0',
      source: '192.168.2.1',
    });
  });

  it('returns null for empty output', () => {
    expect(parseIpRouteGetOutput('')).toBeNull();
  });
});

// --- ip neigh -----------------------------------------------------------------

const IP_NEIGH_MIXED = `10.0.0.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
10.0.0.2 dev eth0 FAILED
10.0.0.3 dev wlan0 lladdr 11:22:33:44:55:66 STALE
`;

describe('parseIpNeighOutput', () => {
  it('parses REACHABLE / FAILED / STALE entries (FAILED → mac null)', () => {
    expect(parseIpNeighOutput(IP_NEIGH_MIXED)).toEqual([
      { ip: '10.0.0.1', interface: 'eth0', mac: 'aa:bb:cc:dd:ee:ff' },
      { ip: '10.0.0.2', interface: 'eth0', mac: null },
      { ip: '10.0.0.3', interface: 'wlan0', mac: '11:22:33:44:55:66' },
    ]);
  });

  it('returns an empty list for empty output', () => {
    expect(parseIpNeighOutput('')).toEqual([]);
  });

  it('handles lines without a state keyword', () => {
    expect(parseIpNeighOutput('10.0.0.9 dev eth0 lladdr aa:bb:cc:dd:ee:ff')).toEqual([
      { ip: '10.0.0.9', interface: 'eth0', mac: 'aa:bb:cc:dd:ee:ff' },
    ]);
  });
});
