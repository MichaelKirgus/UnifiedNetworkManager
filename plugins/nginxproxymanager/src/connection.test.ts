/**
 * Connection-helper unit tests (Plan 4c Task 5) — RED first.
 *
 * Pins: credential resolution (usernamePassword top-level fields), base-URL
 * candidate derivation (transport auto = https-first with http fallback;
 * explicit ports win; full URLs pass through), transport-error classification
 * (TLS/self-signed noise on a plain-HTTP NPM counts as transport, HTTP-status
 * errors do not), and the fallback loop semantics.
 */
import { NpmAuthError, NpmClientError } from './client/npmClient';
import {
  isTransportError,
  resolveNpmCredentials,
  urlCandidates,
  urlCandidatesForApplication,
  withTransportFallback,
  type NpmEndpointSettings,
} from './connection';

describe('resolveNpmCredentials (Plan 4c Task 5)', () => {
  test('reads the usernamePassword primary secret (username + password)', () => {
    const { creds, error } = resolveNpmCredentials({ username: 'admin@example.com', password: 'pw' });
    expect(error).toBeUndefined();
    expect(creds).toEqual({ identity: 'admin@example.com', secret: 'pw' });
  });

  test('accepts identity/email + secret field aliases', () => {
    const { creds } = resolveNpmCredentials({ identity: 'admin@example.com', secret: 'pw' });
    expect(creds).toEqual({ identity: 'admin@example.com', secret: 'pw' });
    const { creds: creds2 } = resolveNpmCredentials({ email: 'a@b.c', password: 'pw' });
    expect(creds2).toEqual({ identity: 'a@b.c', secret: 'pw' });
  });

  test('missing or incomplete credentials produce an actionable error', () => {
    expect(resolveNpmCredentials(undefined).error).toMatch(/No credentials/i);
    expect(resolveNpmCredentials({ username: 'admin@example.com' }).error).toMatch(/No credentials/i);
    expect(resolveNpmCredentials({ password: 'pw' }).error).toMatch(/No credentials/i);
  });
});

describe('urlCandidates (Plan 4c Task 5)', () => {
  test('auto prefers https (443) then falls back to http (NPM default 81)', () => {
    expect(urlCandidates('npm.example.com', {})).toEqual([
      'https://npm.example.com:443',
      'http://npm.example.com:81',
    ]);
  });

  test('transport pins the scheme', () => {
    expect(urlCandidates('npm.example.com', { transport: 'http' })).toEqual(['http://npm.example.com:81']);
    expect(urlCandidates('npm.example.com', { transport: 'https' })).toEqual(['https://npm.example.com:443']);
  });

  test('an explicit port in the address wins over the port options (both schemes)', () => {
    expect(urlCandidates('npm.example.com:8081', {})).toEqual([
      'https://npm.example.com:8081',
      'http://npm.example.com:8081',
    ]);
  });

  test('custom port options are honoured when the address has no port', () => {
    expect(urlCandidates('npm.example.com', { httpPort: 8080 })).toEqual([
      'https://npm.example.com:443',
      'http://npm.example.com:8080',
    ]);
  });

  test('a full URL passes through (trailing slash trimmed)', () => {
    expect(urlCandidates('https://npm.example.com/manage/', {})).toEqual(['https://npm.example.com/manage']);
  });

  test('empty address yields no candidates', () => {
    expect(urlCandidates('   ', {})).toEqual([]);
  });
});

describe('urlCandidatesForApplication (per-app bindings Task 5)', () => {
  const app = { ips: ['10.20.30.40'] };

  test('app ip preferred over the managementAddress', () => {
    expect(urlCandidatesForApplication(app, 'npm.example.com', {})).toEqual([
      'https://10.20.30.40:443',
      'http://10.20.30.40:81',
    ]);
  });

  test('settings ports apply to the app host', () => {
    expect(urlCandidatesForApplication(app, 'npm.example.com', { httpPort: 8080 })).toEqual([
      'https://10.20.30.40:443',
      'http://10.20.30.40:8080',
    ]);
    expect(urlCandidatesForApplication(app, 'npm.example.com', { httpsPort: 8443 })).toEqual([
      'https://10.20.30.40:8443',
      'http://10.20.30.40:81',
    ]);
  });

  test('transport auto ordering preserved (https first, http fallback)', () => {
    const c = urlCandidatesForApplication(app, 'npm.example.com', {});
    expect(c[0]).toMatch(/^https:\/\//);
    expect(c[1]).toMatch(/^http:\/\//);
  });

  test('transport pins the scheme on the app host', () => {
    expect(urlCandidatesForApplication(app, 'npm.example.com', { transport: 'http' })).toEqual([
      'http://10.20.30.40:81',
    ]);
    expect(urlCandidatesForApplication(app, 'npm.example.com', { transport: 'https' })).toEqual([
      'https://10.20.30.40:443',
    ]);
  });

  test('no app ip → byte-identical to urlCandidates(managementAddress)', () => {
    const settings: NpmEndpointSettings = { httpPort: 8080 };
    for (const addr of [
      'npm.example.com',
      'npm.example.com:8081',
      'https://npm.example.com/manage/',
      '   ',
      '',
    ]) {
      expect(urlCandidatesForApplication({}, addr, settings)).toEqual(urlCandidates(addr, settings));
      expect(urlCandidatesForApplication({ ips: [] }, addr, settings)).toEqual(
        urlCandidates(addr, settings),
      );
      expect(urlCandidatesForApplication({ ips: [''] }, addr, settings)).toEqual(
        urlCandidates(addr, settings),
      );
      expect(urlCandidatesForApplication({ ips: ['   '] }, addr, settings)).toEqual(
        urlCandidates(addr, settings),
      );
    }
  });

  test('bare IPv6 literal on the app instance is bracketed (litellm resolveBaseUrl precedent)', () => {
    expect(urlCandidatesForApplication({ ips: ['fd00::1'] }, 'npm.example.com', {})).toEqual([
      'https://[fd00::1]:443',
      'http://[fd00::1]:81',
    ]);
  });

  test('already-bracketed IPv6 passes through unchanged', () => {
    expect(urlCandidatesForApplication({ ips: ['[fd00::1]'] }, 'npm.example.com', {})).toEqual([
      'https://[fd00::1]:443',
      'http://[fd00::1]:81',
    ]);
  });
});

describe('isTransportError (Plan 4c Task 5)', () => {
  test('connection-level failures (incl. TLS noise against plain HTTP) are transport errors', () => {
    expect(isTransportError(new NpmClientError('NPM token request failed: connection refused'))).toBe(true);
    expect(isTransportError(new NpmClientError('NPM token request failed: request timed out'))).toBe(true);
    expect(isTransportError(new NpmClientError('NPM token request failed: read ECONNRESET'))).toBe(true);
    // A plain-HTTP NPM answering a TLS handshake: node reports cert/protocol noise.
    expect(isTransportError(new NpmClientError('NPM token request failed: unable to verify the first certificate'))).toBe(true);
    expect(isTransportError(new NpmClientError('NPM token request failed: wrong version number'))).toBe(true);
  });

  test('HTTP-status errors and auth errors are NOT transport errors', () => {
    expect(isTransportError(new NpmClientError('NPM GET failed with HTTP 500', 500))).toBe(false);
    expect(isTransportError(new NpmAuthError('NPM rejected the login credentials (401)'))).toBe(false);
    expect(isTransportError(new Error('random'))).toBe(false);
  });
});

describe('withTransportFallback (Plan 4c Task 5)', () => {
  test('tries candidates in order until one succeeds', async () => {
    const tried: string[] = [];
    const out = await withTransportFallback(['https://a:443', 'http://a:81'], async (baseUrl) => {
      tried.push(baseUrl);
      if (baseUrl.startsWith('https')) throw new NpmClientError('connection refused');
      return 'ok-http';
    });
    expect(out).toBe('ok-http');
    expect(tried).toEqual(['https://a:443', 'http://a:81']);
  });

  test('a non-transport error aborts immediately (no further candidates)', async () => {
    let calls = 0;
    await expect(
      withTransportFallback(['https://a:443', 'http://a:81'], async () => {
        calls++;
        throw new NpmAuthError('NPM rejected the login credentials (401)');
      }),
    ).rejects.toThrow(NpmAuthError);
    expect(calls).toBe(1);
  });

  test('all candidates failing rethrows the last transport error', async () => {
    await expect(
      withTransportFallback(['https://a:443', 'http://a:81'], async () => {
        throw new NpmClientError('NPM token request failed: connection refused');
      }),
    ).rejects.toThrow(/connection refused/);
  });

  test('no candidates → missing-address error', async () => {
    await expect(withTransportFallback([], async () => 'x')).rejects.toThrow(/managementAddress/i);
  });
});