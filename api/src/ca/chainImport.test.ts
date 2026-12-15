/**
 * Unit tests for the CA chain-import API helpers (chainImport.ts).
 *
 * The module is pure string/file handling — no network, no CA. The files it
 * reads/writes are the ones ca/entrypoint.sh consumes and produces:
 *
 *   import-request  one-line JSON trigger written by the API
 *   import-status   'running' | 'done[ WARNING root expired]' |
 *                   'failed <reason>' (transient, request kept for retry) |
 *                   'failed-validation <reason>' (permanent, request removed)
 *   import-mode     durable keyless marker (known fields + optional note)
 *
 * All fs cases run against a temp dir via the UNM_CA_IMPORT_DIR env override —
 * the path helpers resolve their directory PER CALL (the serverCert.ts lesson:
 * module-level process.env constants cannot be redirected in tests).
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  buildImportTriggerPayload,
  parseImportStatus,
  readImportMarker,
  importTriggerPath,
  importStatusPath,
  importMarkerPath,
  IMPORT_POLL_INTERVAL_MS,
  IMPORT_POLL_DEADLINE_MS,
  type CaImportMarker,
  type ImportStatus,
} from './chainImport';

const SECRET_ID = '3f9a2c1e-8b4d-4e6a-9c1b-2d5e7f8a0b3c';
const PROVIDER_ENDPOINT = 'http://secrets-provider.test:4080';
const REQUESTED_BY = 'admin-user-1';
const FINGERPRINT = 'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA';

let tmpDir = '';
const origImportDir = process.env.UNM_CA_IMPORT_DIR;

beforeEach(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-chainimport-'));
  process.env.UNM_CA_IMPORT_DIR = tmpDir;
});

afterEach(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
  if (origImportDir === undefined) delete process.env.UNM_CA_IMPORT_DIR;
  else process.env.UNM_CA_IMPORT_DIR = origImportDir;
});

/** Mirrors the route's read pattern: a missing status file is 'idle'. */
function readStatusFile(): ImportStatus {
  try {
    return parseImportStatus(fs.readFileSync(importStatusPath(), 'utf8'));
  } catch {
    return parseImportStatus('');
  }
}

function validMarker(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    secretId: SECRET_ID,
    providerEndpoint: PROVIDER_ENDPOINT,
    importedAt: '2026-12-14T10:00:00Z',
    rootFingerprint: FINGERPRINT,
    rootNotAfter: 'Dec 14 10:00:00 2036 GMT',
    hasRootKey: true,
    ...overrides,
  };
}

// --- buildImportTriggerPayload ------------------------------------------------

describe('buildImportTriggerPayload', () => {
  it('emits single-line JSON with exactly the four contract keys', () => {
    const payload = buildImportTriggerPayload({
      secretId: SECRET_ID,
      providerEndpoint: PROVIDER_ENDPOINT,
      requestedBy: REQUESTED_BY,
    });
    expect(payload.includes('\n')).toBe(false);
    const parsed = JSON.parse(payload) as Record<string, unknown>;
    expect(Object.keys(parsed).sort()).toEqual(['providerEndpoint', 'requestedAt', 'requestedBy', 'secretId']);
    expect(parsed.secretId).toBe(SECRET_ID);
    expect(parsed.providerEndpoint).toBe(PROVIDER_ENDPOINT);
    expect(parsed.requestedBy).toBe(REQUESTED_BY);
  });

  it('requests a valid ISO requestedAt timestamp', () => {
    const parsed = JSON.parse(
      buildImportTriggerPayload({
        secretId: SECRET_ID,
        providerEndpoint: PROVIDER_ENDPOINT,
        requestedBy: REQUESTED_BY,
      })
    ) as { requestedAt: string };
    expect(Number.isNaN(Date.parse(parsed.requestedAt))).toBe(false);
    expect(new Date(parsed.requestedAt).toISOString()).toBe(parsed.requestedAt);
  });

  it('escapes hostile values so the trigger stays valid single-line JSON', () => {
    const payload = buildImportTriggerPayload({
      secretId: SECRET_ID,
      providerEndpoint: 'http://prov"test:4080\nx',
      requestedBy: 'a"b\\c',
    });
    expect(payload.includes('\n')).toBe(false);
    const parsed = JSON.parse(payload) as { providerEndpoint: string; requestedBy: string };
    expect(parsed.providerEndpoint).toBe('http://prov"test:4080\nx');
    expect(parsed.requestedBy).toBe('a"b\\c');
  });
});

// --- parseImportStatus ---------------------------------------------------------

describe('parseImportStatus', () => {
  it('maps empty/whitespace input (including a missing file) to idle', () => {
    expect(parseImportStatus('')).toEqual({ state: 'idle', detail: '' });
    expect(parseImportStatus('   \n ')).toEqual({ state: 'idle', detail: '' });
    // No status file on disk yet — the route's catch path yields idle.
    expect(readStatusFile()).toEqual({ state: 'idle', detail: '' });
  });

  it('maps bare states to empty details', () => {
    expect(parseImportStatus('running')).toEqual({ state: 'running', detail: '' });
    expect(parseImportStatus('done')).toEqual({ state: 'done', detail: '' });
  });

  it('splits on the FIRST space: state = first token, detail = remainder', () => {
    // The entrypoint's success variant — an expired imported root still seeds.
    expect(parseImportStatus('done WARNING root expired')).toEqual({
      state: 'done',
      detail: 'WARNING root expired',
    });
    // Detail may contain spaces (brief's example).
    expect(parseImportStatus('failed provider unreachable')).toEqual({
      state: 'failed',
      detail: 'provider unreachable',
    });
    // The entrypoint's actual reasons are hyphenated single tokens.
    expect(parseImportStatus('failed provider-unreachable')).toEqual({
      state: 'failed',
      detail: 'provider-unreachable',
    });
    expect(parseImportStatus('failed-validation key-mismatch-root')).toEqual({
      state: 'failed-validation',
      detail: 'key-mismatch-root',
    });
  });

  it('tolerates the trailing newline echo adds', () => {
    expect(parseImportStatus('done\n')).toEqual({ state: 'done', detail: '' });
    expect(parseImportStatus('failed-validation corrupt-request\n')).toEqual({
      state: 'failed-validation',
      detail: 'corrupt-request',
    });
  });

  it('passes unknown state tokens through (pollers wait on anything else)', () => {
    expect(parseImportStatus('weird-state some detail')).toEqual({
      state: 'weird-state' as ImportStatus['state'],
      detail: 'some detail',
    });
  });

  it('round-trips the status file the entrypoint writes', () => {
    fs.writeFileSync(importStatusPath(), 'running\n', 'utf8');
    expect(readStatusFile()).toEqual({ state: 'running', detail: '' });
    fs.writeFileSync(importStatusPath(), 'done WARNING root expired\n', 'utf8');
    expect(readStatusFile()).toEqual({ state: 'done', detail: 'WARNING root expired' });
  });
});

// --- readImportMarker ----------------------------------------------------------

describe('readImportMarker', () => {
  it('returns null when the marker file is absent', () => {
    expect(readImportMarker()).toBeNull();
  });

  it('returns null on corrupt JSON and never throws', () => {
    fs.writeFileSync(importMarkerPath(), '{"secretId": ', 'utf8');
    expect(readImportMarker()).toBeNull();
    fs.writeFileSync(importMarkerPath(), 'not json at all', 'utf8');
    expect(readImportMarker()).toBeNull();
    // Binary garbage — read as utf8 replacement chars, JSON.parse must fail.
    fs.writeFileSync(importMarkerPath(), Buffer.from([0xff, 0xfe, 0x00, 0x01]), 'utf8');
    expect(readImportMarker()).toBeNull();
  });

  it('returns null when the payload is valid JSON but not a marker object', () => {
    for (const bad of ['"hello"', '42', 'null', '[]', '{}']) {
      fs.writeFileSync(importMarkerPath(), bad, 'utf8');
      expect(readImportMarker()).toBeNull();
    }
  });

  it('parses a valid marker with all six known fields', () => {
    fs.writeFileSync(importMarkerPath(), `${JSON.stringify(validMarker())}\n`, 'utf8');
    const marker: CaImportMarker | null = readImportMarker();
    expect(marker).toEqual({
      secretId: SECRET_ID,
      providerEndpoint: PROVIDER_ENDPOINT,
      importedAt: '2026-12-14T10:00:00Z',
      rootFingerprint: FINGERPRINT,
      rootNotAfter: 'Dec 14 10:00:00 2036 GMT',
      hasRootKey: true,
    });
  });

  it('carries the optional note (expired-root warning) when present', () => {
    fs.writeFileSync(
      importMarkerPath(),
      `${JSON.stringify(validMarker({ note: 'WARNING root expired' }))}\n`,
      'utf8'
    );
    expect(readImportMarker()?.note).toBe('WARNING root expired');
  });

  it('tolerates unknown/extra keys — only the known fields are returned', () => {
    fs.writeFileSync(
      importMarkerPath(),
      `${JSON.stringify(validMarker({ futureKey: 'x', anotherOne: 7 }))}\n`,
      'utf8'
    );
    const marker = readImportMarker();
    expect(marker).not.toBeNull();
    expect(Object.keys(marker as object).sort()).toEqual(
      ['hasRootKey', 'importedAt', 'providerEndpoint', 'rootFingerprint', 'rootNotAfter', 'secretId'].sort()
    );
  });

  it('returns null when a known field is missing or the wrong type', () => {
    const missing = validMarker();
    delete missing.rootFingerprint;
    fs.writeFileSync(importMarkerPath(), JSON.stringify(missing), 'utf8');
    expect(readImportMarker()).toBeNull();

    fs.writeFileSync(importMarkerPath(), JSON.stringify(validMarker({ hasRootKey: 'yes' })), 'utf8');
    expect(readImportMarker()).toBeNull();

    fs.writeFileSync(importMarkerPath(), JSON.stringify(validMarker({ secretId: 42 })), 'utf8');
    expect(readImportMarker()).toBeNull();
  });

  it('accepts hasRootKey false', () => {
    fs.writeFileSync(importMarkerPath(), JSON.stringify(validMarker({ hasRootKey: false })), 'utf8');
    expect(readImportMarker()?.hasRootKey).toBe(false);
  });
});

// --- path helpers (per-call env overrides) --------------------------------------

describe('path helpers', () => {
  it('default to the shared /data/ca volume when the env override is unset', () => {
    delete process.env.UNM_CA_IMPORT_DIR;
    expect(importTriggerPath()).toBe(path.join('/data/ca', 'import-request'));
    expect(importStatusPath()).toBe(path.join('/data/ca', 'import-status'));
    expect(importMarkerPath()).toBe(path.join('/data/ca', 'import-mode'));
  });

  it('honor UNM_CA_IMPORT_DIR with the entrypoint\'s file names', () => {
    expect(importTriggerPath()).toBe(path.join(tmpDir, 'import-request'));
    expect(importStatusPath()).toBe(path.join(tmpDir, 'import-status'));
    expect(importMarkerPath()).toBe(path.join(tmpDir, 'import-mode'));
  });

  it('resolve per call — changing the env changes the paths immediately', () => {
    const first = importStatusPath();
    const other = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-chainimport-other-'));
    try {
      process.env.UNM_CA_IMPORT_DIR = other;
      expect(importStatusPath()).toBe(path.join(other, 'import-status'));
      expect(importStatusPath()).not.toBe(first);
    } finally {
      fs.rmSync(other, { recursive: true, force: true });
    }
  });
});

// --- poll constants ---------------------------------------------------------------

describe('poll constants', () => {
  it('match the contract (2s interval, 150s deadline)', () => {
    expect(IMPORT_POLL_INTERVAL_MS).toBe(2000);
    expect(IMPORT_POLL_DEADLINE_MS).toBe(150_000);
    expect(IMPORT_POLL_DEADLINE_MS).toBeGreaterThan(IMPORT_POLL_INTERVAL_MS);
  });
});
