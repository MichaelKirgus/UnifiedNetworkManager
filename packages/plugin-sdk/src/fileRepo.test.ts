/**
 * Tests for the file-repo client's provider targeting + the shared
 * provider-input schema fragment (Task 1 of file-repo instance selection).
 *
 * upload() must send `x-file-provider: <id>` when meta.providerId is set and
 * omit the header entirely when it is not; the returned entry surfaces the
 * API's providerId field. FILE_REPO_PROVIDER_INPUT is the one input-schema
 * fragment every file-repo-writing action reuses.
 */

import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createFileRepoClient, FILE_REPO_PROVIDER_INPUT } from './fileRepo';

/** The entry shape the stub server answers uploads with. */
const STUB_ENTRY = {
  id: 'f1',
  name: 'n',
  category: 'config-backup',
  tags: [],
  sizeBytes: 1,
  sha256: 'aa',
  uploadedBy: null,
  createdAt: '2026-12-18T00:00:00Z',
  providerId: 'prov-1',
};

let server: http.Server;
let baseUrl: string;
/** Headers of the most recent request seen by the stub, per request index. */
const seenRequests: http.IncomingHttpHeaders[] = [];

beforeAll(async () => {
  server = http.createServer((req, res) => {
    seenRequests.push(req.headers);
    // Drain the body so the client's request finishes cleanly.
    req.on('data', () => undefined);
    req.on('end', () => {
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(STUB_ENTRY));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${port}/v1`;
});

afterAll(async () => {
  await new Promise<void>((resolve, reject) =>
    server.close((err) => (err ? reject(err) : resolve()))
  );
});

afterEach(() => {
  seenRequests.length = 0;
});

describe('createFileRepoClient().upload() provider targeting', () => {
  it('sends x-file-provider and surfaces providerId when meta.providerId is set', async () => {
    const client = createFileRepoClient({ baseUrl });
    const entry = await client.upload(Buffer.from('x'), { name: 'n', providerId: 'prov-1' });

    expect(seenRequests).toHaveLength(1);
    expect(seenRequests[0]['x-file-provider']).toBe('prov-1');
    expect(entry.providerId).toBe('prov-1');
  });

  it('omits x-file-provider when meta.providerId is absent', async () => {
    const client = createFileRepoClient({ baseUrl });
    const entry = await client.upload(Buffer.from('x'), { name: 'n' });

    expect(seenRequests).toHaveLength(1);
    expect(seenRequests[0]['x-file-provider']).toBeUndefined();
    // The entry still carries whatever the API reported.
    expect(entry.providerId).toBe('prov-1');
  });
});

describe('FILE_REPO_PROVIDER_INPUT', () => {
  it('is a string input schema marked with the fileRepoProviders dynamic option', () => {
    expect(FILE_REPO_PROVIDER_INPUT.type).toBe('string');
    expect(FILE_REPO_PROVIDER_INPUT.dynamicOptions).toBe('fileRepoProviders');
    expect(FILE_REPO_PROVIDER_INPUT.label).toBe('File-repo instance');
  });
});