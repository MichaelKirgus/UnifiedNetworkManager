/**
 * Unit tests for the upsd wire-protocol client (RFC 9271 / NUT net-protocol).
 * Runs against the mock upsd TCP server in ./mock-upsdd.ts — real sockets,
 * real line protocol, no HTTP mocking.
 */

import net from 'net';
import { startMockUpsdd, MockUpsdd } from './mock-upsdd';
import { listUpsVars, UpsdError } from '../src/upsdClient';

const BASE = { host: '127.0.0.1', timeoutMs: 2000, upsName: 'nut' };

let mock: MockUpsdd | null = null;

afterEach(async () => {
  if (mock) {
    await mock.stop();
    mock = null;
  }
});

async function freeClosedPort(): Promise<number> {
  const s = net.createServer();
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  const port = (s.address() as net.AddressInfo).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

test('lists all variables from LIST VAR', async () => {
  mock = await startMockUpsdd({
    port: 0,
    vars: { 'ups.status': 'OL', 'battery.charge': '100' },
  });
  const vars = await listUpsVars({ ...BASE, port: mock.port });
  expect(vars.get('ups.status')).toBe('OL');
  expect(vars.get('battery.charge')).toBe('100');
  expect(vars.size).toBe(2);
});

test('unescapes quoted values', async () => {
  const raw = 'say "hi"\\ end';
  mock = await startMockUpsdd({ port: 0, vars: { 'ups.desc': raw } });
  const vars = await listUpsVars({ ...BASE, port: mock.port });
  expect(vars.get('ups.desc')).toBe(raw);
});

test('falls back to NETVER when PROTVER is ERR', async () => {
  mock = await startMockUpsdd({ port: 0, netverOnly: true });
  const vars = await listUpsVars({ ...BASE, port: mock.port });
  expect(vars.get('ups.status')).toBe('OL');
});

test('authenticates when credentials given', async () => {
  mock = await startMockUpsdd({
    port: 0,
    auth: { username: 'nutmon', password: 's3cret' },
  });
  const vars = await listUpsVars({
    ...BASE,
    port: mock.port,
    username: 'nutmon',
    password: 's3cret',
  });
  expect(vars.get('ups.status')).toBe('OL');
});

test('rejects with auth error on wrong password', async () => {
  mock = await startMockUpsdd({
    port: 0,
    auth: { username: 'nutmon', password: 's3cret' },
  });
  await expect(
    listUpsVars({ ...BASE, port: mock.port, username: 'nutmon', password: 'wrong' }),
  ).rejects.toMatchObject({ code: 'auth' });
});

test('works anonymously when no credentials and server allows it', async () => {
  mock = await startMockUpsdd({ port: 0 }); // no auth configured
  const vars = await listUpsVars({ ...BASE, port: mock.port });
  expect(vars.get('ups.status')).toBe('OL');
});

test('maps ERR ups-not-in-list to notfound', async () => {
  mock = await startMockUpsdd({ port: 0, knownUps: 'other-ups' });
  const err = await listUpsVars({ ...BASE, port: mock.port }).catch((e) => e);
  expect(err).toBeInstanceOf(UpsdError);
  expect((err as UpsdError).code).toBe('notfound');
  expect((err as UpsdError).message).toContain('nut');
});

test('maps ECONNREFUSED to connect', async () => {
  const port = await freeClosedPort();
  const err = await listUpsVars({ ...BASE, port }).catch((e) => e);
  expect(err).toBeInstanceOf(UpsdError);
  expect((err as UpsdError).code).toBe('connect');
});

test('times out on a hanging server', async () => {
  mock = await startMockUpsdd({ port: 0, hangMs: 5000 });
  const started = Date.now();
  const err = await listUpsVars({ ...BASE, port: mock.port, timeoutMs: 300 }).catch((e) => e);
  const elapsed = Date.now() - started;
  expect(err).toBeInstanceOf(UpsdError);
  expect((err as UpsdError).code).toBe('timeout');
  expect(elapsed).toBeLessThan(2000);
}, 10000);