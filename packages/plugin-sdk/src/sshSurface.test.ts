/**
 * Entry-point contract for the plugin-SDK slimming (Task 1).
 *
 * - The SDK root entry ('./index') must load WITHOUT ssh2/ws present (they are
 *   optional peers now) and expose only the pure SSH symbols.
 * - The '@unm/plugin-sdk/ssh' entry ('./ssh') must expose the full SSH surface
 *   (client/pool + sftp/terminal/console + re-exported primitives).
 * - certificates.ts must lazy-require ssh2 so probeSshHostKey /
 *   collectDeviceCertificates never reject when ssh2 is absent.
 */

describe('SDK entry points', () => {
  it('root entry loads without ssh2 or ws present', () => {
    jest.resetModules();
    jest.doMock('ssh2', () => { throw new Error('ssh2 must not be loaded by root entry'); });
    jest.doMock('ws', () => { throw new Error('ws must not be loaded by root entry'); });
    jest.isolateModules(() => {
      expect(() => require('./index')).not.toThrow();
      const sdk = require('./index');
      expect(typeof sdk.SshError).toBe('function');             // pure errors stay in root
      expect(typeof sdk.resolveSshCredentials).toBe('function');
      expect(typeof sdk.shQuote).toBe('function');
      expect(typeof sdk.computeFingerprint).toBe('function');
      expect(typeof sdk.collectDeviceCertificates).toBe('function');
      expect(sdk.SshClient).toBeUndefined();                     // ssh2 surface left root
      expect(sdk.makeConsoleUpgrade).toBeUndefined();
    });
  });

  it('/ssh entry exports the full ssh surface when ssh2 is installed', () => {
    jest.resetModules();
    // jest.resetModules() does NOT clear explicit mock factories registered by
    // earlier tests (jest-runtime: "resetModules does not touch mock state"),
    // so drop test 1's throwing ssh2/ws mocks before requiring the real modules.
    jest.dontMock('ssh2');
    jest.dontMock('ws');
    jest.isolateModules(() => {
      const ssh = require('./ssh');
      expect(typeof ssh.SshClient).toBe('function');
      expect(typeof ssh.createSshPool).toBe('function');
      expect(typeof ssh.makeConsoleUpgrade).toBe('function');
      expect(typeof ssh.SftpSession).toBe('function');
      expect(typeof ssh.SshTerminalSession).toBe('function');
      expect(typeof ssh.SshError).toBe('function');              // re-exported primitives
      expect(typeof ssh.resolveSshCredentials).toBe('function');
    });
  });

  it('certificates lazy-load ssh2: probes resolve with { error } when ssh2 is absent', async () => {
    jest.resetModules();
    jest.doMock('ssh2', () => { throw new Error('ssh2 must not be loaded by certificates at module scope'); });
    let certificates: any;
    jest.isolateModules(() => {
      // Loading the module with ssh2 throwing must NOT throw: ssh2 is required
      // lazily inside probeSshHostKey, not at module scope.
      expect(() => { certificates = require('./certificates'); }).not.toThrow();
    });
    expect(typeof certificates.probeSshHostKey).toBe('function');
    expect(typeof certificates.collectDeviceCertificates).toBe('function');

    // Best-effort contract: missing ssh2 degrades to a { error } result, never a rejection.
    const probe = await certificates.probeSshHostKey({ host: '127.0.0.1' });
    expect(probe).toHaveProperty('error');
    expect(typeof probe.error).toBe('string');

    const rows = await certificates.collectDeviceCertificates({ host: '127.0.0.1' });
    expect(Array.isArray(rows)).toBe(true);
  });
});