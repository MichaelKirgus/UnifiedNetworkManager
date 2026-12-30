/**
 * Test config for plugins/netcup-dns — see packages/plugin-test-kit README.
 * T4 target: a plain-HTTP mock of the legacy netcup CCP DNS API (login,
 * logout, infoDnsZone, infoDnsRecords) with fixture-pinned envelope shapes
 * (acme.sh + aellwein Go client). The mock is self-contained here because the
 * test kit has no shared netcup appliance yet.
 */

import http from 'node:http';

const VALID_KEY = '***';
const VALID_SECRET = 'test-secret';
const VALID_CUSTOMER = '12345';

/** Minimal in-process legacy-CCP DNS API mock — just enough for /monitoring to go green. */
export async function startCcpMock() {
  const requests = []; // { action, param }
  const serials = { 'example.org': '2026122801' }; // mutable per-domain serials
  let authFail = false;
  let sessionCounter = 0;

  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => {
      const send = (body) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(body));
      };
      let body;
      try {
        body = JSON.parse(raw || '{}');
      } catch {
        return send({ status: 'error', statuscode: 5000, shortmessage: 'invalid JSON' });
      }
      const { action, param = {} } = body;
      requests.push({ action, param });

      const envelope = (overrides) => ({
        serverrequestid: 'srv-mock',
        clientrequestid: body.clientrequestid ?? '',
        action,
        status: 'success',
        statuscode: 5000,
        shortmessage: 'Call succeeded',
        longmessage: 'Call succeeded',
        ...overrides,
      });

      // Every call except login carries (and requires) a session id.
      const sessionOk = action === 'login' || Boolean(param.apisessionid);

      if (authFail && action !== 'logout') {
        return send(envelope({ status: 'error', statuscode: 5002, shortmessage: 'Authentication failed', longmessage: 'Mock auth-fail mode' }));
      }

      switch (action) {
        case 'login': {
          if (param.apikey !== VALID_KEY || param.apipassword !== VALID_SECRET || String(param.customernumber) !== VALID_CUSTOMER) {
            return send(envelope({ status: 'error', statuscode: 5002, shortmessage: 'Authentication failed', longmessage: 'Wrong API key, password or customer number' }));
          }
          sessionCounter += 1;
          return send(envelope({ responsedata: { apisessionid: `mock-session-${sessionCounter}` } }));
        }
        case 'logout':
          return send(envelope());
        case 'infoDnsZone': {
          if (!sessionOk) return send(envelope({ status: 'error', statuscode: 5001, shortmessage: 'Session invalid' }));
          const domain = String(param.domainname ?? '');
          if (domain === 'gone.example.org') {
            return send(envelope({ status: 'error', statuscode: 5028, shortmessage: 'Domain not found', longmessage: 'The requested domain does not exist in this customer account' }));
          }
          return send(envelope({
            responsedata: {
              name: domain,
              ttl: '3600',
              serial: serials[domain] ?? '1',
              refresh: '7200',
              retry: '3600',
              expire: '1209600',
              dnssecstatus: false,
            },
          }));
        }
        case 'infoDnsRecords': {
          if (!sessionOk) return send(envelope({ status: 'error', statuscode: 5001, shortmessage: 'Session invalid' }));
          const domain = String(param.domainname ?? '');
          if (domain === 'gone.example.org') {
            return send(envelope({ status: 'error', statuscode: 5028, shortmessage: 'Domain not found' }));
          }
          return send(envelope({
            responsedata: {
              dnsrecords: [
                { id: '1', hostname: domain, type: 'A', priority: '', destination: '93.184.216.34', deleterecord: false, state: 'active' },
                { id: '2', hostname: `mail.${domain}`, type: 'MX', priority: '10', destination: `mail.${domain}`, deleterecord: false, state: 'active' },
              ],
            },
          }));
        }
        default:
          return send(envelope({ status: 'error', statuscode: 5000, shortmessage: `unknown action ${action}` }));
      }
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return {
    name: 'ccp-dns-mock',
    port,
    requests,
    setSerial: (domain, serial) => { serials[domain] = serial; },
    setAuthFail: (v) => { authFail = v; },
    stop: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

const SETTINGS = {
  domains: 'example.org,gone.example.org',
  customerNumber: VALID_CUSTOMER,
  collectIntervalSec: 900,
};

const CREDENTIALS = { apiKey: VALID_KEY, apiSecret: VALID_SECRET };

export default {
  async setup({ getDeadTcpPort }) {
    const mock = await startCcpMock();
    const target = `http://127.0.0.1:${mock.port}`;
    return {
      mocks: [mock],
      config: {
        monitoringAddress: target,
        credentials: CREDENTIALS,
        settings: SETTINGS,
        expectHealth: 'ok',
        // settingsForDead keeps domains+credentials so T5 exercises the real
        // dead-target path (not the config-validation path).
        settingsForDead: { domains: 'example.org', customerNumber: VALID_CUSTOMER },
        deadAddress: `http://127.0.0.1:${getDeadTcpPort()}`,
        expectDeadHealth: 'critical',
        extraChecks: async ({ url, rec }) => {
          const poll = async (deviceId, overrides = {}) => {
            const r = await fetch(`${url}/monitoring`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', 'x-unm-settings': JSON.stringify({ ...SETTINGS, ...overrides }) },
              body: JSON.stringify({ deviceId, managementAddress: target, credentials: CREDENTIALS }),
            });
            return r.json().catch(() => ({}));
          };

          // --- Wire proof: the mock saw the full session flow. ---
          const actions = mock.requests.map((q) => q.action);
          rec.check('X', 'mock received login + infoDnsZone + infoDnsRecords + logout',
            actions.includes('login') && actions.includes('infoDnsZone') && actions.includes('infoDnsRecords') && actions.includes('logout'),
            `actions=${actions.join(',')}`);
          rec.check('X', 'login carried apikey+apipassword, NOT apisessionid',
            mock.requests.some((q) => q.action === 'login' && q.param.apikey === VALID_KEY && q.param.apipassword === VALID_SECRET && q.param.apisessionid === undefined),
            JSON.stringify(mock.requests.find((q) => q.action === 'login')?.param ?? {}));
          rec.check('X', 'infoDnsRecords was NOT called for the 5028 domain',
            !mock.requests.some((q) => q.action === 'infoDnsRecords' && q.param.domainname === 'gone.example.org'),
            JSON.stringify(mock.requests.filter((q) => q.action === 'infoDnsRecords').map((q) => q.param.domainname)));

          // --- Row shapes (fixture-pinned). ---
          const first = await poll('kit-extra-device-1');
          const zones = Array.isArray(first.metrics?.['netcup.dns.zones']) ? first.metrics['netcup.dns.zones'] : [];
          const records = Array.isArray(first.metrics?.['netcup.dns.records']) ? first.metrics['netcup.dns.records'] : [];
          rec.check('X', 'zones row carries domain/serial/ttl/refresh/retry/expire/dnssec',
            zones.length === 1 && zones[0].domain === 'example.org' && zones[0].serial === '2026122801'
              && zones[0].ttl === '3600' && zones[0].refresh === '7200' && zones[0].retry === '3600' && zones[0].expire === '1209600' && zones[0].dnssec === false,
            JSON.stringify(zones));
          rec.check('X', 'records rows carry domain/id/hostname/type/priority/destination/state (no deleterecord)',
            records.length === 2 && records[0].domain === 'example.org' && records[0].type === 'A' && records[1].type === 'MX' && records[1].priority === '10'
              && records.every((r) => r.deleterecord === undefined),
            JSON.stringify(records));
          rec.check('X', '5028 domain skipped, device still healthy (no system.error)',
            first.health === 'ok' && first.metrics?.['system.error'] === undefined && !zones.some((z) => z.domain === 'gone.example.org'),
            `health=${first.health} err=${JSON.stringify(first.metrics?.['system.error'] ?? '')}`);

          // --- Canonical keys (core telemetry ingest → DNS page Zones tab). ---
          // Same data as the vendor tables above, but in the TYPED shapes the
          // ingest expects: numbers (not wire strings), dnssec text, priority
          // numeric-or-null. Domain normalization is the ingest's job.
          const czones = Array.isArray(first.metrics?.dnsZones) ? first.metrics.dnsZones : [];
          const crecords = Array.isArray(first.metrics?.dnsRecords) ? first.metrics.dnsRecords : [];
          rec.check('X', 'canonical dnsZones row carries typed SOA fields + dnssec text',
            czones.length === 1 && czones[0].domain === 'example.org' && czones[0].serial === '2026122801'
              && czones[0].ttl === 3600 && czones[0].refresh === 7200 && czones[0].retry === 3600 && czones[0].expire === 1209600
              && czones[0].dnssec === 'unsigned',
            JSON.stringify(czones));
          rec.check('X', 'canonical dnsRecords rows carry typed priority/destination/state',
            crecords.length === 2 && crecords[0].type === 'A' && crecords[0].priority === null && crecords[0].destination === '93.184.216.34'
              && crecords[1].type === 'MX' && crecords[1].priority === 10 && crecords.every((r) => r.ttl === null),
            JSON.stringify(crecords));

          // --- TTL cache: a second poll within the interval costs ZERO mock requests. ---
          const before = mock.requests.length;
          const second = await poll('kit-extra-device-1');
          rec.check('X', 'second poll within TTL served from cache (zero new netcup requests)',
            mock.requests.length === before && second.health === 'ok',
            `requests before=${before} after=${mock.requests.length}`);

          // --- Serial flows through to the zone row (change-token source). ---
          mock.setSerial('example.org', '2026122999');
          const third = await poll('kit-extra-device-2'); // fresh device → cache miss → live read
          rec.check('X', 'zone serial reflects the mock serial (change token)',
            third.metrics?.['netcup.dns.zones']?.[0]?.serial === '2026122999',
            JSON.stringify(third.metrics?.['netcup.dns.zones'] ?? []));

          // --- Auth failure → critical even though a snapshot exists for other devices. ---
          mock.setAuthFail(true);
          const authRes = await poll('kit-extra-device-3');
          rec.check('X', 'auth failure → health critical + system.error',
            authRes.health === 'critical' && typeof authRes.metrics?.['system.error'] === 'string' && /auth/i.test(authRes.metrics['system.error']),
            `health=${authRes.health} err=${JSON.stringify(authRes.metrics?.['system.error'] ?? '')}`);
          mock.setAuthFail(false);

          // --- Options flow through x-unm-settings. ---
          const optRes = await poll('kit-extra-device-4', { collectIntervalSec: 120 });
          rec.check('X', 'collectIntervalSec option honored via x-unm-settings',
            optRes.activeSettings?.collectIntervalSec === 120,
            `activeSettings=${JSON.stringify(optRes.activeSettings ?? {})}`);
        },
      },
    };
  },
};
