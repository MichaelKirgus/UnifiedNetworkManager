/**
 * Unit tests for the lancom-lcos verification-reporting fixes.
 *
 *  - system.name.set / system.timezone.cli.set already read the OID back and
 *    HARD-fail on a mismatch, but never reported verified:true. These assert the
 *    new verified:true on the confirmed + no-op paths and that the mismatch path
 *    still hard-fails (success:false, verified absent).
 *  - config.restore is the true GAP: it computed expectedName + read afterName
 *    but never compared them. It now reports verified:true ONLY when the setup
 *    name actually CHANGED to the restored document's name; a same-name restore
 *    (vacuous — the OID cannot distinguish applied from not) or a mismatch /
 *    unreadable re-read omits verified rather than fabricating it. The SFTP write
 *    is stubbed; the LCF document is REAL (parsed by the real lcf.ts), so
 *    expectedName is genuinely extracted from OID 1.2.1.
 *
 * The router side is fake: @unm/snmp-client (readScalar) and the CLI transport
 * (runLcosCliCommands) are mocked; config.restore's SFTP session is served by
 * the context's sftpPool.
 */
import { registry } from '../src/actions/registry';
import type { ActionContext } from '../src/actions/types';
import { snmpGet } from '@unm/snmp-client';
import { runLcosCliCommands } from '../src/lcosCli';
import { SYS, SETUP_TIME, lcosMinutesToTimezoneEnum } from '../src/lcosOids';

jest.mock('@unm/snmp-client', () => {
  const actual = jest.requireActual('@unm/snmp-client');
  return {
    ...actual, // keep the real pure helpers (suffixOf, normalizeMac, buildSnmpCredentials)
    snmpGet: jest.fn(),
    snmpSet: jest.fn(),
    snmpWalk: jest.fn(),
    snmpWalkMulti: jest.fn(),
  };
});
jest.mock('../src/lcosCli', () => ({
  runLcosCliCommands: jest.fn(),
  stripCommandEcho: (raw: string) => raw,
}));

const mockSnmpGet = snmpGet as unknown as jest.Mock;
const mockRunCli = runLcosCliCommands as unknown as jest.Mock;

/** Fake context: bound ssh slot + an SFTP pool serving the virtual /config. */
function ctxFor(): ActionContext {
  return {
    host: '10.0.0.1',
    address: 'https://10.0.0.1',
    deviceId: 'dev-1',
    deviceName: 'lcos-test',
    credentials: { slots: { ssh: { username: 'admin', password: 'stub' } } },
    opts: {},
    webTransport: 'auto',
    backupPath: '',
    sftpPool: {
      get: async (): Promise<{
        readFile: (...a: unknown[]) => Promise<Buffer>;
        writeFile: (...a: unknown[]) => Promise<void>;
      }> => ({
        readFile: async (): Promise<Buffer> => Buffer.from('[TYPE: LCF]\n'),
        writeFile: async (): Promise<void> => {
          /* the restore write is a no-op stub */
        },
      }),
    },
    terminalPool: {},
  } as unknown as ActionContext;
}

/** readScalar does `m.get(oid)` on what snmpGet resolves — serve a Map. */
const snmpMap = (oid: string, value: unknown): Map<string, unknown> => new Map([[oid, value]]);
/** A completed CLI result (the action checks results.at(-1).completed). */
const cliOk = (): { raw: string; completed: boolean }[] => [{ raw: '', completed: true }];

beforeEach(() => {
  jest.resetAllMocks();
});

const nameAction = registry.getAction('system.name.set')!;
const tzAction = registry.getAction('system.timezone.cli.set')!;
const restoreAction = registry.getAction('config.restore')!;

describe('system.name.set — verified reporting', () => {
  it('reports verified:true when the re-read confirms the new name', async () => {
    mockSnmpGet
      .mockResolvedValueOnce(snmpMap(SYS.setupName, 'OldRouter'))
      .mockResolvedValueOnce(snmpMap(SYS.setupName, 'NewRouter'));
    mockRunCli.mockResolvedValue(cliOk());
    const r = await nameAction.execute(ctxFor(), { name: 'NewRouter' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect((r.details as Record<string, unknown>).after).toBe('NewRouter');
  });

  it('reports verified:true for a no-op (device already has the name) and skips the CLI', async () => {
    mockSnmpGet.mockResolvedValue(snmpMap(SYS.setupName, 'NewRouter'));
    const r = await nameAction.execute(ctxFor(), { name: 'NewRouter' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect((r.details as Record<string, unknown>).noOp).toBe(true);
    expect(mockRunCli).not.toHaveBeenCalled();
  });

  it('HARD-fails when the re-read does not confirm (verified absent)', async () => {
    mockSnmpGet
      .mockResolvedValueOnce(snmpMap(SYS.setupName, 'OldRouter'))
      .mockResolvedValueOnce(snmpMap(SYS.setupName, 'SomethingElse'));
    mockRunCli.mockResolvedValue(cliOk());
    const r = await nameAction.execute(ctxFor(), { name: 'NewRouter' });
    expect(r.success).toBe(false);
    expect(r.verified).toBeUndefined();
    expect(r.error).toMatch(/Verification failed/);
  });
});

describe('system.timezone.cli.set — verified reporting', () => {
  const enumVal = lcosMinutesToTimezoneEnum(60); // UTC+1 → whole-hour enum 1

  it('reports verified:true when the re-read confirms the enum', async () => {
    mockSnmpGet
      .mockResolvedValueOnce(snmpMap(SETUP_TIME.timezone, 'STALE'))
      .mockResolvedValueOnce(snmpMap(SETUP_TIME.timezone, String(enumVal)));
    mockRunCli.mockResolvedValue(cliOk());
    const r = await tzAction.execute(ctxFor(), { utcOffsetMinutes: 60 });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  });

  it('reports verified:true for a no-op', async () => {
    mockSnmpGet.mockResolvedValue(snmpMap(SETUP_TIME.timezone, String(enumVal)));
    const r = await tzAction.execute(ctxFor(), { utcOffsetMinutes: 60 });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect((r.details as Record<string, unknown>).noOp).toBe(true);
  });

  it('HARD-fails when the re-read does not confirm (verified absent)', async () => {
    mockSnmpGet
      .mockResolvedValueOnce(snmpMap(SETUP_TIME.timezone, 'STALE'))
      .mockResolvedValueOnce(snmpMap(SETUP_TIME.timezone, 'WRONG'));
    mockRunCli.mockResolvedValue(cliOk());
    const r = await tzAction.execute(ctxFor(), { utcOffsetMinutes: 60 });
    expect(r.success).toBe(false);
    expect(r.verified).toBeUndefined();
    expect(r.error).toMatch(/Verification failed/);
  });
});

describe('config.restore — guarded verification', () => {
  // A minimal but VALID LCF: isLcfDocument needs the [TYPE: LCF header plus >=10
  // OID rows; the real lcf.ts then extracts 1.2.1 as the setup name.
  function lcfWithSetupName(name: string): string {
    const rows = [
      `    1.2.1 = ${name}`,
      '    1.2.2 = a',
      '    1.2.3 = b',
      '    2.1.1 = c',
      '    2.1.2 = d',
      '    3.1.1 = e',
      '    3.1.2 = f',
      '    4.1.1 = g',
      '    4.1.2 = h',
      '    5.1.1 = i',
    ];
    return `[TYPE: LCF; VERSION: 1.00; HASHTYPE: none; STATUS: ok]\n${rows.join('\n')}\n[END: LCF;]\n`;
  }
  const b64 = (s: string): string => Buffer.from(s, 'utf8').toString('base64');

  it('reports verified:true when the setup name CHANGED to the document name', async () => {
    mockSnmpGet
      .mockResolvedValueOnce(snmpMap(SYS.setupName, 'OldRouter'))
      .mockResolvedValueOnce(snmpMap(SYS.setupName, 'NewRouter'));
    const r = await restoreAction.execute(ctxFor(), { fileBase64: b64(lcfWithSetupName('NewRouter')) });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
  }, 15_000);

  it('omits verified for a same-name restore (vacuous — the OID cannot confirm)', async () => {
    mockSnmpGet.mockResolvedValue(snmpMap(SYS.setupName, 'SameRouter'));
    const r = await restoreAction.execute(ctxFor(), { fileBase64: b64(lcfWithSetupName('SameRouter')) });
    expect(r.success).toBe(true);
    expect(r.verified).toBeUndefined();
  }, 15_000);

  it('omits verified when the re-read name does not match the document', async () => {
    mockSnmpGet
      .mockResolvedValueOnce(snmpMap(SYS.setupName, 'OldRouter'))
      .mockResolvedValueOnce(snmpMap(SYS.setupName, 'DifferentRouter'));
    const r = await restoreAction.execute(ctxFor(), { fileBase64: b64(lcfWithSetupName('NewRouter')) });
    expect(r.success).toBe(true);
    expect(r.verified).toBeUndefined();
  }, 15_000);
});