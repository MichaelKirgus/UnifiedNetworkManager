/**
 * Proxy-host mapper tests (Task 4) — RED first.
 *
 * mapNpmProxyHosts() turns NPM proxy-host records into the flat
 * ReverseProxyHostMetricRow shape the `reverseProxyHosts` inventory metric
 * emits (Task 6's API read model ingests the same row shape). The fixture is
 * the Task 1 sample (test-fixtures/proxyHosts.sample.json, 4 rows): row 1 has
 * NO enabled field (the enabled-absent→true pin), rows 2/4 carry explicit
 * enabled:true, row 3 enabled:false; row 2 carries certificate_id 7 (resolved
 * through the certsById map the test constructs) and meta.nginx_online;
 * row 4 is a wildcard domain (preserved verbatim).
 */
import fs from 'node:fs';
import path from 'node:path';
import { mapNpmProxyHosts } from './proxyHosts';
import type { NpmProxyHost } from './client/npmClient';

const fixture = (): NpmProxyHost[] =>
  JSON.parse(
    fs.readFileSync(path.join(__dirname, '..', 'test-fixtures', 'proxyHosts.sample.json'), 'utf8'),
  ) as NpmProxyHost[];

const HOST = 'npm.example.lan';

describe('mapNpmProxyHosts — Task 1 fixture (4 rows)', () => {
  test('maps every fixture row to the exact metric-row shape', () => {
    const rows = mapNpmProxyHosts(fixture(), { host: HOST, certsById: new Map([[7, 'cert-7']]) });
    expect(rows).toEqual([
      {
        vendorHostId: '1', // String(id) — TEXT identity
        domains: ['app1.example.com'],
        forwardScheme: 'http',
        forwardHost: '10.20.0.11',
        forwardPort: 3000,
        enabled: true, // field ABSENT on fixture row 1 → true
        certificateName: '', // no certificate_id
        meta: null, // no meta
      },
      {
        vendorHostId: '2',
        domains: ['secure.example.com'],
        forwardScheme: 'https',
        forwardHost: '10.20.0.12',
        forwardPort: 8443,
        enabled: true, // explicit enabled:true on the fixture row
        certificateName: 'cert-7', // certificate_id 7 resolved via certsById
        meta: { nginx_online: true },
      },
      {
        vendorHostId: '3',
        domains: ['legacy.example.com'],
        forwardScheme: 'http',
        forwardHost: '10.20.0.13',
        forwardPort: 8080,
        enabled: false, // explicit enabled:false
        certificateName: '',
        meta: null,
      },
      {
        vendorHostId: '4',
        domains: ['*.example.com'], // wildcard domain preserved verbatim
        forwardScheme: 'https',
        forwardHost: '10.20.0.14',
        forwardPort: 443,
        enabled: true, // explicit enabled:true
        certificateName: '', // no certificate_id
        meta: null,
      },
    ]);
  });
});

describe('mapNpmProxyHosts — enabled semantics', () => {
  test('enabled absent → true; explicit false → false; explicit true → true', () => {
    const hosts = [
      { id: 1, domain_names: ['a.example.com'], forward_scheme: 'http', forward_host: 'h', forward_port: 80 },
      { id: 2, domain_names: ['b.example.com'], forward_scheme: 'http', forward_host: 'h', forward_port: 80, enabled: false },
      { id: 3, domain_names: ['c.example.com'], forward_scheme: 'http', forward_host: 'h', forward_port: 80, enabled: true },
    ] as unknown as NpmProxyHost[];
    expect(mapNpmProxyHosts(hosts, { host: HOST }).map((r) => r.enabled)).toEqual([true, false, true]);
  });
});

describe('mapNpmProxyHosts — certificateName resolution', () => {
  test('resolved via certsById; absent map or unknown id → ""', () => {
    const hosts = fixture(); // row 2 carries certificate_id 7
    const withMap = mapNpmProxyHosts(hosts, { host: HOST, certsById: new Map([[7, 'cert-7']]) });
    expect(withMap[1].certificateName).toBe('cert-7');
    // Non-inventory polls / cert-fetch failures pass no map at all → ''.
    const noMap = mapNpmProxyHosts(hosts, { host: HOST });
    expect(noMap[1].certificateName).toBe('');
    // Cert present on the host but missing from the list → ''.
    const otherMap = mapNpmProxyHosts(hosts, { host: HOST, certsById: new Map([[8, 'cert-8']]) });
    expect(otherMap[1].certificateName).toBe('');
    // Rows without certificate_id stay '' regardless of the map.
    expect(withMap[0].certificateName).toBe('');
  });
});

describe('mapNpmProxyHosts — malformed rows and edge shapes', () => {
  test('rows without a finite numeric id are skipped (null entry included)', () => {
    const hosts = [
      { id: Number.NaN, domain_names: ['a'], forward_scheme: 'http', forward_host: 'h', forward_port: 80 },
      { domain_names: ['b'], forward_scheme: 'http', forward_host: 'h', forward_port: 80 }, // no id
      { id: '7', domain_names: ['c'], forward_scheme: 'http', forward_host: 'h', forward_port: 80 }, // non-numeric id
      null,
      { id: 9, domain_names: ['d'], forward_scheme: 'https', forward_host: 'h2', forward_port: 443 },
    ] as unknown as NpmProxyHost[];
    const rows = mapNpmProxyHosts(hosts, { host: HOST });
    expect(rows.map((r) => r.vendorHostId)).toEqual(['9']);
  });

  test('empty list maps to an empty array', () => {
    expect(mapNpmProxyHosts([], { host: HOST })).toEqual([]);
  });

  test('domain_names coercion: bare string → [string]; missing/null → []', () => {
    const hosts = [
      { id: 1, domain_names: 'solo.example.com', forward_scheme: 'http', forward_host: 'h', forward_port: 80 },
      { id: 2, forward_scheme: 'http', forward_host: 'h', forward_port: 80 }, // missing
      { id: 3, domain_names: null, forward_scheme: 'http', forward_host: 'h', forward_port: 80 },
    ] as unknown as NpmProxyHost[];
    const rows = mapNpmProxyHosts(hosts, { host: HOST });
    expect(rows.map((r) => r.domains)).toEqual([['solo.example.com'], [], []]);
  });

  test('meta: only a boolean nginx_online survives; anything else → null', () => {
    const hosts = [
      { id: 1, domain_names: ['a'], forward_scheme: 'http', forward_host: 'h', forward_port: 80, meta: { nginx_online: 'yes' } },
      { id: 2, domain_names: ['b'], forward_scheme: 'http', forward_host: 'h', forward_port: 80, meta: { nginx_err: 'boom' } },
      { id: 3, domain_names: ['c'], forward_scheme: 'http', forward_host: 'h', forward_port: 80, meta: { nginx_online: false } },
    ] as unknown as NpmProxyHost[];
    const rows = mapNpmProxyHosts(hosts, { host: HOST });
    expect(rows.map((r) => r.meta)).toEqual([null, null, { nginx_online: false }]);
  });
});