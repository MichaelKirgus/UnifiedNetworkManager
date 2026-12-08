/**
 * F6: the shared render volume must not be looser than the sidecar's own tree.
 *
 * radius/entrypoint.sh tightens the raddb copies it syncs from /data/radius
 * (clients.conf / eap / exec-unm / sql-unm → 640, scripts → 750, site → 644),
 * but writeRadiusConfig() only chmod'ed radius-user-profile.sh — the rendered
 * SOURCES (NAS shared secrets in clients.conf, the DB password in
 * sql-unm.conf) stayed at the API process umask (world-readable under the
 * usual 022). Contract: every rendered file carries the sidecar-mirrored mode
 * on first write, a no-change re-render HEALS loose modes (a re-render must
 * never leave a loose file behind), and the rewrite path applies them too.
 */
jest.mock('../db', () => ({
  db: {
    query: {
      radiusNasClients: { findMany: jest.fn().mockResolvedValue([]) },
      radiusProbeClient: { findMany: jest.fn().mockResolvedValue([]) },
    },
    select: jest.fn().mockReturnValue({
      from: jest.fn().mockReturnValue({ limit: jest.fn().mockResolvedValue([]) }),
    }),
  },
  pool: { query: jest.fn().mockResolvedValue({ rows: [], rowCount: 0 }) },
}));
jest.mock('../systemSettings', () => ({ getEffectiveValues: jest.fn() }));
jest.mock('../secretsProvider', () => ({ getSecretFresh: jest.fn() }));

import fs from 'fs';
import os from 'os';
import path from 'path';

const FIXTURE_A = fs.readFileSync(path.join(__dirname, '__fixtures__', 'test-root-a.pem'), 'utf8');

// Mirrors radius/entrypoint.sh's chmod_if block: 640 for secret-bearing
// configs, 750 for the scripts freerad executes, 644 for public site config
// and public certificate data.
const EXPECTED_MODES: Record<string, number> = {
  'clients.conf': 0o640,
  'eap.conf': 0o640,
  'exec-unm.conf': 0o640,
  'sql-unm.conf': 0o640,
  'site-eaptls.conf': 0o644,
  'radius-user-profile.sh': 0o750,
  'radius-auth-log.sh': 0o750,
  'trusted-ca.pem': 0o644,
};

let RENDER_DIR = '';
let mockValues: jest.Mock;
let writeRadiusConfig: typeof import('./radiusConfig').writeRadiusConfig;
let warnSpy: jest.SpyInstance;
let errorSpy: jest.SpyInstance;

beforeAll(() => {
  // RADIUS_CONFIG_PATH is read from the env at module load — pin a temp dir
  // and load the REAL module after that (the module under test is not mocked).
  // resetModules() re-runs the jest.mock factories, so the settings mock the
  // test drives must come from the SAME post-reset registry radiusConfig sees.
  RENDER_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-radius-f6-'));
  process.env.UNM_RADIUS_CONFIG_PATH = RENDER_DIR;
  jest.resetModules();
  mockValues = require('../systemSettings').getEffectiveValues;
  writeRadiusConfig = require('./radiusConfig').writeRadiusConfig;
});

afterAll(() => {
  delete process.env.UNM_RADIUS_CONFIG_PATH;
  fs.rmSync(RENDER_DIR, { recursive: true, force: true });
});

beforeEach(() => {
  jest.clearAllMocks();
  mockValues.mockResolvedValue({ radiusEnabled: 'true', radiusTrustedCaPem: FIXTURE_A });
  warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => {});
  errorSpy = jest.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  warnSpy.mockRestore();
  errorSpy.mockRestore();
});

function modeOf(name: string): number {
  return fs.statSync(path.join(RENDER_DIR, name)).mode & 0o777;
}

describe('writeRadiusConfig file modes', () => {
  it('renders every file with the sidecar-mirrored mode (first render)', async () => {
    const oldUmask = process.umask(0o022);
    let res: { changed: boolean };
    try {
      res = await writeRadiusConfig();
    } finally {
      process.umask(oldUmask);
    }
    expect(res.changed).toBe(true);
    for (const [name, mode] of Object.entries(EXPECTED_MODES)) {
      expect(fs.existsSync(path.join(RENDER_DIR, name))).toBe(true);
      expect(modeOf(name)).toBe(mode);
    }
  });

  it('heals loose modes on a no-change re-render', async () => {
    await writeRadiusConfig(); // ensure the files exist (order-independent)
    // Simulate a pre-hardening render (or drift): everything world-writable.
    for (const name of Object.keys(EXPECTED_MODES)) {
      fs.chmodSync(path.join(RENDER_DIR, name), 0o666);
    }
    const res = await writeRadiusConfig(); // content identical → skip branch
    expect(res.changed).toBe(false);
    for (const [name, mode] of Object.entries(EXPECTED_MODES)) {
      expect(modeOf(name)).toBe(mode);
    }
  });

  it('applies the tight mode when it (re)writes changed content', async () => {
    // Flip accounting to force a content change in an existing file; clearing
    // the trusted CA exercises the removal branch in the same pass. umask 000
    // so a pre-fix rewrite would land world-writable and fail the assertion.
    mockValues.mockResolvedValue({
      radiusEnabled: 'true',
      radiusTrustedCaPem: '',
      radiusAccountingEnabled: 'false',
    });
    fs.chmodSync(path.join(RENDER_DIR, 'site-eaptls.conf'), 0o666);
    const oldUmask = process.umask(0o000);
    let res: { changed: boolean };
    try {
      res = await writeRadiusConfig();
    } finally {
      process.umask(oldUmask);
    }
    expect(res.changed).toBe(true);
    expect(modeOf('site-eaptls.conf')).toBe(0o644);
    expect(fs.existsSync(path.join(RENDER_DIR, 'trusted-ca.pem'))).toBe(false);
  });
});
