/**
 * Verification read-back tests for docker's two mutating actions that previously
 * reported `applied` without ever re-reading the device state:
 *
 *   containers.run-image      -> now calls the shipped verifyImage() helper and
 *                                reports a top-level soft `verified`.
 *   containers.deploy-compose -> now calls verifyComposeDeployed() (new helper:
 *                                pollUntil over listContainers for the compose
 *                                project label) and reports a soft `verified`.
 *
 * The Engine-API client (src/client) is mocked at the module boundary, so the
 * actions run end-to-end through the real registry with no daemon, no SSH and no
 * network. pollUntil's budgets (verifyImage 60s/2s; compose 15s/1.5s) are
 * collapsed with jest fake timers so the negative branches assert in ms.
 */
import { registry, verifyComposeDeployed } from '../src/actions';
import type { DockerActionContext } from '../src/actions';
import { listContainers, dockerRequest, dockerPost, pullImageStream } from '../src/client';
import type { DockerClientOptions } from '../src/client';

/* The Engine-API client is fully mocked: every function the registry touches is a
   jest.fn(); each test programs the behaviour it needs. DockerApiResult requires
   { ok, status, data }, so the fixtures below always carry all three. */
jest.mock('../src/client', () => ({
  containerLogsRaw: jest.fn(),
  demuxDockerStream: jest.fn(),
  dockerDelete: jest.fn(),
  dockerGet: jest.fn(),
  dockerPost: jest.fn(),
  dockerRequest: jest.fn(),
  listComposeMembers: jest.fn(),
  listContainers: jest.fn(),
  listImages: jest.fn(),
  pullImageStream: jest.fn(),
}));

/* actions.ts builds an SSH pool at module load; stub the SDK so importing the
   registry has no side effects. Neither action under test drives SSH in these
   tests (deploy-compose is exercised through its verify helper). */
jest.mock('@unm/plugin-sdk/ssh', () => ({
  createSshPool: () => ({
    get: async () => ({ exec: async () => ({ code: 0, stdout: '', stderr: '' }) }),
    closeAll: () => {},
  }),
}));

/* eslint-disable @typescript-eslint/no-explicit-any */
const opts = {} as DockerClientOptions;
const ctx = { opts, credentials: null } as unknown as DockerActionContext;

// dockerRequest/dockerPost are generic; drive them as loose mocks.
const mDockerRequest = dockerRequest as any;
const mDockerPost = dockerPost as any;
const mPull = jest.mocked(pullImageStream);
/* eslint-enable @typescript-eslint/no-explicit-any */

beforeEach(() => {
  jest.resetAllMocks();
});

afterEach(() => {
  jest.useRealTimers();
});

describe('containers.run-image — verification read-back', () => {
  const run = () => registry.getAction('containers.run-image')!.execute(ctx, { name: 'web', image: 'nginx:1.27' });

  it('reports verified=true once the container is observed running on the requested image', async () => {
    let created = false;
    jest.mocked(listContainers).mockImplementation(async () => ({
      ok: true,
      status: 200,
      data: created ? [{ Names: ['/web'], State: 'running', Image: 'nginx:1.27' }] : [],
    }));
    mPull.mockResolvedValue({ ok: true });
    mDockerRequest.mockImplementation(async () => {
      created = true;
      return { ok: true, status: 201, data: { Id: 'cid-1' } };
    });
    mDockerPost.mockResolvedValue({ ok: true, status: 200, data: undefined });

    jest.useFakeTimers();
    const p = run();
    await jest.advanceTimersByTimeAsync(5_000);
    const res = await p;

    expect(res.success).toBe(true);
    expect(res.applied).toBe(true);
    expect(res.verified).toBe(true);
  });

  it('reports verified=false (soft) when the container never comes up — the step still succeeds', async () => {
    jest.mocked(listContainers).mockResolvedValue({ ok: true, status: 200, data: [] });
    mPull.mockResolvedValue({ ok: true });
    mDockerRequest.mockResolvedValue({ ok: true, status: 201, data: { Id: 'cid-1' } });
    mDockerPost.mockResolvedValue({ ok: true, status: 200, data: undefined });

    jest.useFakeTimers();
    const p = run();
    await jest.advanceTimersByTimeAsync(70_000); // past verifyImage's 60s deadline
    const res = await p;

    expect(res.success).toBe(true);   // create+start succeeded
    expect(res.applied).toBe(true);
    expect(res.verified).toBe(false); // but the read-back could not confirm it
  });
});

describe('verifyComposeDeployed — deploy-compose verification read-back', () => {
  it('resolves true as soon as a project-labelled container appears', async () => {
    jest.mocked(listContainers).mockResolvedValue({
      ok: true,
      status: 200,
      data: [{ Labels: { 'com.docker.compose.project': 'mystack' } }],
    });

    jest.useFakeTimers();
    const p = verifyComposeDeployed(opts, 'mystack');
    await jest.advanceTimersByTimeAsync(3_000);
    await expect(p).resolves.toBe(true);
  });

  it('resolves false when no project container ever appears (soft "unverified")', async () => {
    jest.mocked(listContainers).mockResolvedValue({ ok: true, status: 200, data: [] });

    jest.useFakeTimers();
    const p = verifyComposeDeployed(opts, 'mystack');
    await jest.advanceTimersByTimeAsync(20_000); // past the 15s deadline
    await expect(p).resolves.toBe(false);
  });

  it('keeps polling through a transient list failure instead of reading it as absent', async () => {
    let calls = 0;
    jest.mocked(listContainers).mockImplementation(async () => {
      calls += 1;
      if (calls === 1) return { ok: false, status: 0, data: [], error: 'connection reset' };
      return { ok: true, status: 200, data: [{ Labels: { 'com.docker.compose.project': 'mystack' } }] };
    });

    jest.useFakeTimers();
    const p = verifyComposeDeployed(opts, 'mystack');
    await jest.advanceTimersByTimeAsync(5_000);
    await expect(p).resolves.toBe(true); // recovered on the next probe
  });
});
