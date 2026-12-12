/**
 * Tests for the capture-filter translator (diagnostics Task 1).
 *
 * The grammar is the tcpdump subset the OPNsense packet-capture model can
 * express: `host <addr>`, `port <n>` (1–65535), bare protocols
 * tcp|udp|icmp|icmp6, bare families ip|ip6|arp, `not <token>` negation,
 * joined by `and`/`&&`. Everything outside the grammar is rejected with a
 * message that lists the grammar — no silent drops, no partial passes
 * (plan review focus #3).
 *
 * Wire-format notes (verified against references/scripts_interfaces_capture.py
 * + references/mvc_app_models_OPNsense_Diagnostics_PacketCapture.xml): the
 * firmware's capture.py builds the tcpdump filter itself from the job
 * settings — CIDR hosts become `net <cidr>`, MAC-shaped hosts become
 * `ether host <mac>`, and `protocol_not`/`port_not` are boolean flags
 * compared against the string '1'. The translator therefore emits FLAGS,
 * not names: `not tcp` -> {protocol:'tcp', protocol_not:'1'} and
 * `not port 443` -> {port:443, port_not:1}. Host values pass through
 * verbatim (IPv4/IPv6/CIDR/MAC/hostname) for capture.py to map.
 */

import { translateCaptureFilter, type OpnsenseCaptureFields } from './filter';

/** Every rejection message must list the supported grammar. */
const GRAMMAR_SNIPPET = 'host <addr>';

describe('translateCaptureFilter — supported forms', () => {
  const accepted: [string, OpnsenseCaptureFields][] = [
    // --- single tokens -----------------------------------------------------
    ['host 10.0.0.1', { host: '10.0.0.1' }],
    ['HOST 10.0.0.1', { host: '10.0.0.1' }], // keywords are case-insensitive
    ['port 443', { port: 443 }],
    ['port 1', { port: 1 }], // lower bound
    ['port 65535', { port: 65535 }], // upper bound
    ['tcp', { protocol: 'tcp' }],
    ['TCP', { protocol: 'tcp' }], // protocol value normalised to lowercase
    ['udp', { protocol: 'udp' }],
    ['icmp', { protocol: 'icmp' }],
    ['icmp6', { protocol: 'icmp6' }],
    ['ip', { fam: 'ip' }],
    ['ip6', { fam: 'ip6' }],
    ['IP6', { fam: 'ip6' }],
    ['arp', { fam: 'arp' }],

    // --- negation (flags, per capture.py's `== '1'` comparisons) -----------
    ['not tcp', { protocol: 'tcp', protocol_not: '1' }],
    ['NOT TCP', { protocol: 'tcp', protocol_not: '1' }],
    ['not icmp6', { protocol: 'icmp6', protocol_not: '1' }],
    ['not port 53', { port: 53, port_not: 1 }],

    // --- host passthrough forms (capture.py maps CIDR→`net`, MAC→`ether host`)
    ['host 10.0.0.0/24', { host: '10.0.0.0/24' }], // CIDR → `net 10.0.0.0/24`
    ['host 00:11:22:33:44:55', { host: '00:11:22:33:44:55' }], // MAC → `ether host …`
    ['host 2001:db8::1', { host: '2001:db8::1' }],
    ['host example.com', { host: 'example.com' }], // hostnames pass through verbatim

    // --- joined terms -------------------------------------------------------
    ['host 10.0.0.1 and port 443', { host: '10.0.0.1', port: 443 }],
    ['tcp && port 80', { protocol: 'tcp', port: 80 }],
    ['not tcp and host 10.0.0.1', { protocol: 'tcp', protocol_not: '1', host: '10.0.0.1' }],
    ['ip6 and not port 53', { fam: 'ip6', port: 53, port_not: 1 }],
    ['tcp AND port 80', { protocol: 'tcp', port: 80 }], // separator case-insensitive
    ['icmp6 and ip6', { protocol: 'icmp6', fam: 'ip6' }], // protocol + family coexist
    ['arp and host 192.168.1.1', { fam: 'arp', host: '192.168.1.1' }],

    // --- whitespace handling --------------------------------------------------
    ['  host   10.0.0.1  ', { host: '10.0.0.1' }],
  ];

  it.each(accepted)('translates %j', (filter, expected) => {
    expect(translateCaptureFilter(filter)).toEqual({ ok: true, fields: expected });
  });
});

describe('translateCaptureFilter — rejections', () => {
  const rejected: [string, string][] = [
    // --- empty / whitespace-only -------------------------------------------
    ['', 'empty'],
    ['   ', 'empty'],
    ['\t', 'empty'],

    // --- unsupported tokens -------------------------------------------------
    ['tcp or udp', "unsupported token 'or'"], // `or` named explicitly in the plan
    ['(tcp)', "unsupported token '(tcp)'"], // parens = tcpdump grouping — not in the grammar
    ['src 10.0.0.1', "unsupported token 'src'"],
    ['tcp port 80', 'between filter terms'], // missing separator
    ['host 10.0.0.1 tcp', 'between filter terms'],

    // --- option injection / control characters -------------------------------
    ['-tcp', 'starts with'], // leading `-` = tcpdump option injection
    ['host 10.0.0.1\x00', 'control character'],
    ['host 10.0.0.1\nand tcp', 'control character'],

    // --- more than one protocol / family -------------------------------------
    ['tcp and udp', 'more than one protocol'],
    ['tcp and tcp', 'more than one protocol'], // even the same one twice
    ['not tcp and udp', 'more than one protocol'], // negated + bare
    ['ip and ip6', 'more than one family'],
    ['arp and ip', 'more than one family'],

    // --- negation limits -------------------------------------------------------
    ['not host 10.0.0.1', 'not host'], // plan: `not host` rejected
    ['not ip6', 'cannot be negated'],
    ['not arp', 'cannot be negated'],
    ['not', 'must be followed'],
    ['not not tcp', "after 'not'"],

    // --- port validation --------------------------------------------------------
    ['port 0', 'between 1 and 65535'],
    ['port 65536', 'between 1 and 65535'],
    ['port abc', 'between 1 and 65535'],
    ['port 8.5', 'between 1 and 65535'],
    ['port -1', 'between 1 and 65535'],
    ['port', 'must be followed'],
    ['not port', 'must be followed'],
    ['not port abc', 'between 1 and 65535'],

    // --- missing term values ----------------------------------------------------
    ['host', 'must be followed'],

    // --- dangling / leading separators -------------------------------------------
    ['tcp and', 'dangling separator'],
    ['tcp &&', 'dangling separator'],
    ['and tcp', 'found separator'],
    ['tcp and and udp', 'found separator'],
    ['&&', 'found separator'],

    // --- duplicate fields (single firmware field each — no silent overwrite) -----
    ['host 10.0.0.1 and host 10.0.0.2', 'more than one host'],
    ['port 80 and port 443', 'more than one port'],
    ['port 80 and not port 443', 'more than one port'],

    // --- keywords misused as host values -------------------------------------------
    ['host tcp', 'filter keyword'],
    ['host not', 'filter keyword'],
  ];

  it.each(rejected)('rejects %j', (filter, fragment) => {
    const r = translateCaptureFilter(filter);
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.error).toContain(fragment);
      expect(r.error).toContain(GRAMMAR_SNIPPET); // grammar listed in every message
    }
  });
});