/**
 * Tests for the file-repo client's provider targeting + the shared
 * provider-input schema fragment (Task 1 of file-repo instance selection),
 * and the retention-policy targeting added on top (plan
 * 2026-12-28-action-retention-policy, Task 1).
 *
 * upload() must send `x-file-provider: <id>` when meta.providerId is set and
 * omit the header entirely when it is not; the returned entry surfaces the
 * API's providerId field. FILE_REPO_PROVIDER_INPUT is the one input-schema
 * fragment every file-repo-writing action reuses.
 *
 * Same contract for retention: upload() sends `x-file-retention-policy: <id>`
 * when meta.retentionPolicyId is set and omits the header when it is not; the
 * entry surfaces the API's retentionPolicyId — the ACTUAL assigned policy (a
 * deduped upload reports the EXISTING row's policy). RETENTION_POLICY_INPUT is
 * the shared policy-input fragment every repo-writing action reuses.
 */

import http from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  createFileRepoClient,
  FILE_REPO_PROVIDER_INPUT,
  RETENTION_POLICY_INPUT,
} from './fileRepo';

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
  retentionPolicyId: 'pol-1',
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

describe('createFileRepoClient().upload() retention-policy targeting', () => {
  it('sends x-file-retention-policy and surfaces retentionPolicyId when meta.retentionPolicyId is set', async () => {
    const client = createFileRepoClient({ baseUrl });
    const entry = await client.upload(Buffer.from('x'), { name: 'n', retentionPolicyId: 'pol-1' });

    expect(seenRequests).toHaveLength(1);
    expect(seenRequests[0]['x-file-retention-policy']).toBe('pol-1');
    expect(entry.retentionPolicyId).toBe('pol-1');
  });

  it('omits x-file-retention-policy when meta.retentionPolicyId is absent', async () => {
    const client = createFileRepoClient({ baseUrl });
    const entry = await client.upload(Buffer.from('x'), { name: 'n' });

    expect(seenRequests).toHaveLength(1);
    expect(seenRequests[0]['x-file-retention-policy']).toBeUndefined();
    // The entry still carries whatever the API reported.
    expect(entry.retentionPolicyId).toBe('pol-1');
  });
});

describe('RETENTION_POLICY_INPUT', () => {
  it('is a string input schema marked with the retentionPolicies dynamic option', () => {
    expect(RETENTION_POLICY_INPUT.type).toBe('string');
    expect(RETENTION_POLICY_INPUT.dynamicOptions).toBe('retentionPolicies');
    expect(RETENTION_POLICY_INPUT.label).toBe('Retention policy');
  });
});
