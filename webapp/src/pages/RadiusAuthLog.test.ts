// @vitest-environment jsdom
import { describe, it, expect } from 'vitest';
import { parseCalledStationId } from './Radius';

// Called-Station-Id splitting for the auth-log BSSID/SSID/NAS columns.
// Prod APs report "BSSID:SSID"; wired NAS report an IP or a hostname — those
// must yield no BSSID/SSID rather than a bogus split.
describe('parseCalledStationId', () => {
  it('splits the prod shape: dash-separated BSSID + SSID', () => {
    expect(parseCalledStationId('02-12-34-56-78-9A:SampleNET')).toEqual({ bssid: '02-12-34-56-78-9A', ssid: 'SampleNET' });
  });

  it('splits colon-separated BSSID + SSID', () => {
    expect(parseCalledStationId('02:12:34:56:78:9a:SampleNET')).toEqual({ bssid: '02:12:34:56:78:9a', ssid: 'SampleNET' });
  });

  it('bare BSSID (no SSID suffix) → ssid null', () => {
    expect(parseCalledStationId('02-12-34-56-78-9A')).toEqual({ bssid: '02-12-34-56-78-9A', ssid: null });
  });

  it('keeps an SSID containing colons whole', () => {
    expect(parseCalledStationId('02-12-34-56-78-9A:My:Net')).toEqual({ bssid: '02-12-34-56-78-9A', ssid: 'My:Net' });
  });

  it('non-MAC leads (IP, hostname, IPv6) → both null', () => {
    expect(parseCalledStationId('10.99.1.2')).toEqual({ bssid: null, ssid: null });
    expect(parseCalledStationId('lobby-ap')).toEqual({ bssid: null, ssid: null });
    expect(parseCalledStationId('fe80::1')).toEqual({ bssid: null, ssid: null });
  });

  it('null / undefined / empty → both null', () => {
    expect(parseCalledStationId(null)).toEqual({ bssid: null, ssid: null });
    expect(parseCalledStationId(undefined)).toEqual({ bssid: null, ssid: null });
    expect(parseCalledStationId('')).toEqual({ bssid: null, ssid: null });
  });

  it('the MAC must LEAD the string (anchored — no mid-string hex runs)', () => {
    expect(parseCalledStationId('x02-12-34-56-78-9A:Net')).toEqual({ bssid: null, ssid: null });
  });

  it('splits Cisco dot notation', () => {
    expect(parseCalledStationId('0212.3456.789a:SampleNET')).toEqual({ bssid: '0212.3456.789a', ssid: 'SampleNET' });
  });

  it('splits bare 12-hex BSSID (bounded by separator or end)', () => {
    expect(parseCalledStationId('02123456789A:SampleNET')).toEqual({ bssid: '02123456789A', ssid: 'SampleNET' });
    expect(parseCalledStationId('02123456789A')).toEqual({ bssid: '02123456789A', ssid: null });
  });

  it('unbounded hex runs are not split (not a MAC)', () => {
    expect(parseCalledStationId('aabbccddeeff01')).toEqual({ bssid: null, ssid: null });
  });

  it('SSID-only reports yield nulls — raw value stays visible via the NAS column', () => {
    expect(parseCalledStationId('SampleNET')).toEqual({ bssid: null, ssid: null });
  });
});