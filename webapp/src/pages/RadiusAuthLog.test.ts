// @vitest-environment jsdom
import { describe, it, expect } from 'vitest';
import { parseCalledStationId } from './Radius';

// Called-Station-Id splitting for the auth-log BSSID/SSID/NAS columns.
// Prod APs report "BSSID:SSID"; wired NAS report an IP or a hostname — those
// must yield no BSSID/SSID rather than a bogus split.
describe('parseCalledStationId', () => {
  it('splits the prod shape: dash-separated BSSID + SSID', () => {
    expect(parseCalledStationId('00-A0-57-A8-1E-B1:KirgusNET')).toEqual({ bssid: '00-A0-57-A8-1E-B1', ssid: 'KirgusNET' });
  });

  it('splits colon-separated BSSID + SSID', () => {
    expect(parseCalledStationId('00:a0:57:a8:1e:b1:KirgusNET')).toEqual({ bssid: '00:a0:57:a8:1e:b1', ssid: 'KirgusNET' });
  });

  it('bare BSSID (no SSID suffix) → ssid null', () => {
    expect(parseCalledStationId('00-A0-57-A8-1E-B1')).toEqual({ bssid: '00-A0-57-A8-1E-B1', ssid: null });
  });

  it('keeps an SSID containing colons whole', () => {
    expect(parseCalledStationId('00-A0-57-A8-1E-B1:My:Net')).toEqual({ bssid: '00-A0-57-A8-1E-B1', ssid: 'My:Net' });
  });

  it('non-MAC leads (IP, hostname, IPv6) → both null', () => {
    expect(parseCalledStationId('10.25.1.2')).toEqual({ bssid: null, ssid: null });
    expect(parseCalledStationId('lobby-ap')).toEqual({ bssid: null, ssid: null });
    expect(parseCalledStationId('fe80::1')).toEqual({ bssid: null, ssid: null });
  });

  it('null / undefined / empty → both null', () => {
    expect(parseCalledStationId(null)).toEqual({ bssid: null, ssid: null });
    expect(parseCalledStationId(undefined)).toEqual({ bssid: null, ssid: null });
    expect(parseCalledStationId('')).toEqual({ bssid: null, ssid: null });
  });

  it('the MAC must LEAD the string (anchored — no mid-string hex runs)', () => {
    expect(parseCalledStationId('x00-A0-57-A8-1E-B1:Net')).toEqual({ bssid: null, ssid: null });
  });

  it('splits Cisco dot notation', () => {
    expect(parseCalledStationId('00a0.57a8.1eb1:KirgusNET')).toEqual({ bssid: '00a0.57a8.1eb1', ssid: 'KirgusNET' });
  });

  it('splits bare 12-hex BSSID (bounded by separator or end)', () => {
    expect(parseCalledStationId('00A057A81EB1:KirgusNET')).toEqual({ bssid: '00A057A81EB1', ssid: 'KirgusNET' });
    expect(parseCalledStationId('00A057A81EB1')).toEqual({ bssid: '00A057A81EB1', ssid: null });
  });

  it('unbounded hex runs are not split (not a MAC)', () => {
    expect(parseCalledStationId('aabbccddeeff01')).toEqual({ bssid: null, ssid: null });
  });

  it('SSID-only reports yield nulls — raw value stays visible via the NAS column', () => {
    expect(parseCalledStationId('KirgusNET')).toEqual({ bssid: null, ssid: null });
  });
});