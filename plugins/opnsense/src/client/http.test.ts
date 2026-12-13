/**
 * Unit tests for the OPNsense transport encoder (toPhpForm) and the POST wire
 * format in client/http.ts.
 *
 * OPNsense reads POST bodies through Phalcon's getPost() (PHP $_POST
 * semantics), which is populated ONLY for form-urlencoded bodies in PHP
 * bracket notation — a JSON body is invisible to it and every model write
 * silently no-ops or fails (opnsense/core#7313; dadl-registry opnsense.dadl).
 * These tests pin that every POST leaves as `client[field]=value` style
 * form encoding, and that GETs keep passing query params untouched.
 */
import { AxiosInstance } from 'axios';
import { toPhpForm, parsePhpForm, request } from './http';

describe('toPhpForm', () => {
  test('encodes nested model bodies in PHP bracket notation', () => {
    expect(toPhpForm({ client: { psk: 'x' } })).toBe('client[psk]=x');
  });

  test('encodes arrays with indexed brackets', () => {
    expect(toPhpForm({ client: { tunneladdress: ['::/0', 'fd00::/8'] } })).toBe(
      'client[tunneladdress][0]=%3A%3A%2F0&client[tunneladdress][1]=fd00%3A%3A%2F8'
    );
  });

  test('percent-encodes values so base64 PSKs survive the form round trip', () => {
    const encoded = toPhpForm({ client: { psk: 'abc+def/ghi=' } });
    expect(encoded).toBe('client[psk]=abc%2Bdef%2Fghi%3D');
    // PHP/URLSearchParams decoding must recover the exact value.
    const decoded = new URLSearchParams(encoded).get('client[psk]');
    expect(decoded).toBe('abc+def/ghi=');
  });

  test('skips null/undefined fields and encodes 0/false as strings', () => {
    expect(toPhpForm({ client: { psk: 'a', name: undefined, selected: null } })).toBe('client[psk]=a');
    // Booleans become '1'/'0' — PHP would cast the string 'false' to TRUE.
    expect(toPhpForm({ server: { enabled: 0, debug: false, on: true } })).toBe('server[enabled]=0&server[debug]=0&server[on]=1');
  });

  test('parsePhpForm inverts toPhpForm (round trip, values stay strings)', () => {
    const body = { client: { psk: 'abc+def/ghi=', servers: 'a,b', tunneladdress: ['::/0'], enabled: '1' } };
    expect(parsePhpForm(toPhpForm(body))).toEqual({
      client: { psk: 'abc+def/ghi=', servers: 'a,b', tunneladdress: ['::/0'], enabled: '1' },
    });
  });

  test('empty and non-object bodies encode to an empty string (no JSON "{}")', () => {
    expect(toPhpForm({})).toBe('');
    expect(toPhpForm(undefined)).toBe('');
    expect(toPhpForm(null)).toBe('');
    expect(toPhpForm('raw')).toBe('');
  });
});

describe('request() POST wire format', () => {
  function recordingInstance() {
    const posts: Array<{ path: string; body: unknown; config?: Record<string, unknown> }> = [];
    const gets: Array<{ path: string; config?: Record<string, unknown> }> = [];
    const instance = {
      post: async (path: string, body?: unknown, config?: Record<string, unknown>) => {
        posts.push({ path, body, config });
        return { status: 200, data: { result: 'saved' } };
      },
      get: async (path: string, config?: Record<string, unknown>) => {
        gets.push({ path, config });
        return { status: 200, data: { rows: [] } };
      },
    };
    return { instance: instance as unknown as AxiosInstance, posts, gets };
  }

  test('POSTs form-urlencoded PHP bracket bodies with the matching content type', async () => {
    const { instance, posts } = recordingInstance();
    const res = await request(instance, 'post', '/api/wireguard/client/setClient/u-1', {
      client: { psk: 'S=', servers: 'a,b' },
    });
    expect(res.ok).toBe(true);
    expect(posts[0].body).toBe('client[psk]=S%3D&client[servers]=a%2Cb');
    expect((posts[0].config as { headers?: Record<string, string> }).headers?.['Content-Type']).toBe(
      'application/x-www-form-urlencoded'
    );
  });

  test('POSTs an empty body (not "{}") when there is nothing to send', async () => {
    const { instance, posts } = recordingInstance();
    await request(instance, 'post', '/api/wireguard/client/toggleClient/u-1');
    expect(posts[0].body).toBe('');
  });

  test('GETs pass query params through untouched', async () => {
    const { instance, gets } = recordingInstance();
    await request(instance, 'get', '/api/wireguard/client/searchClient', { current: 1, rowCount: 20 });
    expect(gets[0].config).toMatchObject({ params: { current: '1', rowCount: '20' } });
  });
});