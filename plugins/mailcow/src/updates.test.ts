/**
 * Unit tests for the mailcow stack-update detection (src/updates.ts).
 *
 * Mocks ONLY the web-fetch broker call (`webFetchViaApi`) — the version
 * comparator and row builder run for real. The module keeps a 6 h feed cache,
 * so every test clears it first.
 */
import { compareMailcowVersions, getMailcowUpdateRows, clearMailcowFeedCache } from './updates';
import { webFetchViaApi } from '@unm/plugin-sdk';

jest.mock('@unm/plugin-sdk', () => ({
  ...jest.requireActual('@unm/plugin-sdk'),
  webFetchViaApi: jest.fn(),
}));

const mockedFetch = webFetchViaApi as jest.MockedFunction<typeof webFetchViaApi>;

function feedResponse(tag: string, body = 'Release notes', htmlUrl?: string): { bytes: Buffer; status: number; contentType: string } {
  return {
    bytes: Buffer.from(
      JSON.stringify({
        tag_name: tag,
        html_url: htmlUrl ?? `https://github.com/mailcow/mailcow-dockerized/releases/tag/${tag}`,
        body,
      }),
    ),
    status: 200,
    contentType: 'application/json',
  };
}

beforeEach(() => {
  clearMailcowFeedCache();
  mockedFetch.mockReset();
});

describe('compareMailcowVersions', () => {
  test('revision suffix is newer than the plain month', () => {
    expect(compareMailcowVersions('2026-11', '2026-11b')).toBe(-1);
  });

  test('identical versions compare equal', () => {
    expect(compareMailcowVersions('2026-11b', '2026-11b')).toBe(0);
  });

  test('revision letters order among themselves', () => {
    expect(compareMailcowVersions('2026-11a', '2026-11b')).toBe(-1);
    expect(compareMailcowVersions('2026-11b', '2026-11a')).toBe(1);
  });

  test('month carries over revision letters', () => {
    expect(compareMailcowVersions('2026-10', '2026-11')).toBe(-1);
    expect(compareMailcowVersions('2026-12', '2026-11b')).toBe(1);
  });

  test('git-describe tail counts as at/above the base tag (no false update loop)', () => {
    expect(compareMailcowVersions('2026-11-3-g1a2b3c', '2026-11b')).toBe(0);
  });

  test('git-describe tail on an older month still updates', () => {
    expect(compareMailcowVersions('2026-10-2-g1a2b3c', '2026-11')).toBe(-1);
  });

  test('unparseable input falls back to the SDK comparator', () => {
    // Deterministic pair: both unparseable as mailcow CalVer → generic compare.
    expect(compareMailcowVersions('1.2', '1.3')).toBe(-1);
    // The 'v'-prefixed form must not throw whatever the generic comparator says.
    expect([-1, 0, 1]).toContain(compareMailcowVersions('v1.2.3', '2026-11'));
  });
});

describe('getMailcowUpdateRows', () => {
  test('no version reported → empty rows without touching the feed', async () => {
    await expect(getMailcowUpdateRows('')).resolves.toEqual([]);
    expect(mockedFetch).not.toHaveBeenCalled();
  });

  test('up-to-date instance → empty rows (authoritative wipe)', async () => {
    mockedFetch.mockResolvedValueOnce(feedResponse('2026-11b'));
    await expect(getMailcowUpdateRows('2026-11b')).resolves.toEqual([]);
  });

  test('newer release → one firmware row with the apply action wired', async () => {
    mockedFetch.mockResolvedValueOnce(feedResponse('2026-11b'));
    const rows = await getMailcowUpdateRows('2026-11');
    expect(rows).toHaveLength(1);
    const row = rows[0];
    expect(row.available).toBe(true);
    expect(row.kind).toBe('firmware');
    expect(row.currentVersion).toBe('2026-11');
    expect(row.latestVersion).toBe('2026-11b');
    expect(row.rebootRequired).toBe(false); // containers recreate; the host does not reboot
    expect(row.applyActionId).toBe('mailcow.stack.update');
    expect(row.releaseNotesUrl).toBe('https://github.com/mailcow/mailcow-dockerized/releases/tag/2026-11b');
    expect(row.releaseNotes).toBe('Release notes');
  });

  test('release notes are truncated to 4 KB', async () => {
    mockedFetch.mockResolvedValueOnce(feedResponse('2026-11b', 'x'.repeat(10_000)));
    const rows = await getMailcowUpdateRows('2026-11');
    expect(rows).toHaveLength(1);
    expect(rows[0].releaseNotes).toHaveLength(4096);
  });

  test('feed transport failure propagates (caller omits the key, rows survive)', async () => {
    mockedFetch.mockRejectedValueOnce(new Error('web-fetch broker offline'));
    await expect(getMailcowUpdateRows('2026-11')).rejects.toThrow('web-fetch broker offline');
  });

  test('feed without a tag_name is a hard error, not an empty result', async () => {
    mockedFetch.mockResolvedValueOnce({ bytes: Buffer.from(JSON.stringify({ message: 'Not Found' })), status: 404, contentType: 'application/json' });
    await expect(getMailcowUpdateRows('2026-11')).rejects.toThrow();
  });

  test('feed response is cached for the TTL window (one fetch per half-day fleet-wide)', async () => {
    mockedFetch.mockResolvedValue(feedResponse('2026-11b'));
    await getMailcowUpdateRows('2026-11');
    await getMailcowUpdateRows('2026-10');
    expect(mockedFetch).toHaveBeenCalledTimes(1);
  });
});