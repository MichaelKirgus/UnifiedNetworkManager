/** @vitest-environment jsdom */
/**
 * FileBrowser robustness tests (plan 2026-12-28-file-browser-robustness, Task 3):
 * transient retry, 409 picker passthrough, offline banner + disabled mutations,
 * throttled focus refresh, offline save preserving editor content, upload guard,
 * and give-up-after-retry surfacing.
 *
 * Real timers throughout (retry delay is 750 ms — tests stay under ~1.5 s each);
 * `vi.waitFor` bounds the waits.
 */
import { describe, it, expect, vi, beforeAll, afterEach, beforeEach } from 'vitest';
import { render, screen, fireEvent, act, cleanup } from '@testing-library/react';
import { FileBrowser, MAX_UPLOAD_BYTES } from './FileBrowserDialog';
import { ApiError } from '../api/client';

afterEach(cleanup); // no global auto-cleanup in this vitest setup (house pattern)

beforeAll(() => {
  // DialogShell measures its panel with ResizeObserver (jsdom lacks it).
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
});

const clientMock = vi.hoisted(() => ({ filesystem: vi.fn() }));
vi.mock('../api/client', () => {
  /** Real-constructor-shape stand-in: (message, status, fieldErrors?, code?, candidates?, …). */
  class MockApiError extends Error {
    status: number;
    code?: string;
    candidates?: { id: string; label: string }[];
    constructor(message: string, status: number, _fieldErrors?: unknown, code?: string, candidates?: { id: string; label: string }[]) {
      super(message);
      this.name = 'ApiError';
      this.status = status;
      if (code !== undefined) this.code = code;
      if (candidates !== undefined) this.candidates = candidates;
    }
  }
  return { api: { filesystem: clientMock.filesystem }, ApiError: MockApiError };
});
vi.mock('../utils/time', () => ({
  useTimeFormat: () => ({ formatDateTime: (ms: number) => String(ms) }),
}));
vi.mock('./CredentialPicker', () => ({
  CredentialPicker: () => <div data-testid="cred-picker" />,
}));

const listRes = (entries: unknown[] = []) => ({ result: { entries } });

function renderBrowser() {
  return render(<FileBrowser deviceId="dev1" context={{ kind: 'dataset', name: 'DATA01' }} />);
}

beforeEach(() => {
  clientMock.filesystem.mockReset();
  clientMock.filesystem.mockResolvedValue(listRes());
});

describe('FileBrowser robustness', () => {
  it('retries a transient list failure once', async () => {
    clientMock.filesystem
      .mockRejectedValueOnce(new ApiError('bad gateway', 502))
      .mockResolvedValueOnce(listRes([{ name: 'a.txt', isDirectory: false, sizeBytes: 3 }]));
    renderBrowser();
    await vi.waitFor(() => {
      expect(screen.queryByText('a.txt')).toBeInTheDocument();
    }, { timeout: 3000 });
    expect(clientMock.filesystem).toHaveBeenCalledTimes(2); // 1 + 1 retry
  });

  it('409 opens picker without retry', async () => {
    clientMock.filesystem.mockRejectedValue(
      new ApiError('pick', 409, undefined, 'credential_selection_required', []),
    );
    renderBrowser();
    await vi.waitFor(() => {
      expect(screen.getByTestId('cred-picker')).toBeInTheDocument();
    }, { timeout: 2000 });
    expect(clientMock.filesystem).toHaveBeenCalledTimes(1); // non-transient → no retry
  });

  it('shows offline banner and disables mutations', async () => {
    renderBrowser();
    await vi.waitFor(() => {
      expect(screen.queryByText('This directory is empty.')).toBeInTheDocument();
    }, { timeout: 2000 });

    act(() => { window.dispatchEvent(new Event('offline')); });

    expect(screen.getByText(/Offline — showing last known state/)).toBeInTheDocument();
    expect(screen.getByTitle('Upload a file here')).toBeDisabled();
    expect(screen.getByTitle('Refresh listing')).toBeDisabled();
    expect(screen.getByTitle('Create a new folder here')).toBeDisabled();
  });

  it('focus refresh is throttled', async () => {
    renderBrowser();
    await vi.waitFor(() => {
      expect(screen.queryByText('This directory is empty.')).toBeInTheDocument();
    }, { timeout: 2000 });
    expect(clientMock.filesystem).toHaveBeenCalledTimes(1); // initial list

    // visibilitychange + focus coalesce into ONE refresh (the handler updates
    // the ref timestamp synchronously, so the second event is throttled).
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
      window.dispatchEvent(new Event('focus'));
    });
    await vi.waitFor(() => {
      expect(clientMock.filesystem).toHaveBeenCalledTimes(2);
    }, { timeout: 2000 });

    // A second immediate pair adds nothing (< 5 s since the last refresh).
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
      window.dispatchEvent(new Event('focus'));
    });
    await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
    expect(clientMock.filesystem).toHaveBeenCalledTimes(2);

    // Past the throttle window, focus refreshes again.
    vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 6000);
    act(() => { window.dispatchEvent(new Event('focus')); });
    await vi.waitFor(() => {
      expect(clientMock.filesystem).toHaveBeenCalledTimes(3);
    }, { timeout: 2000 });
    vi.restoreAllMocks();
  });

  it('offline save keeps editor content', async () => {
    clientMock.filesystem
      .mockResolvedValueOnce(listRes([{ name: 'note.txt', isDirectory: false, sizeBytes: 4 }])) // list
      .mockResolvedValueOnce({ result: { contentBase64: btoa('hi\n') } }) // read
      .mockRejectedValue(new TypeError('Failed to fetch')); // write: attempt + retry both fail
    renderBrowser();
    await vi.waitFor(() => {
      expect(screen.queryByText('note.txt')).toBeInTheDocument();
    }, { timeout: 2000 });

    fireEvent.click(screen.getByText('note.txt')); // open → read
    const ta = await vi.waitFor(() => {
      const el = document.querySelector('textarea');
      expect(el).toBeTruthy();
      return el as HTMLTextAreaElement;
    }, { timeout: 2000 });
    fireEvent.change(ta, { target: { value: 'hi\nedited' } });

    act(() => { window.dispatchEvent(new Event('offline')); });
    fireEvent.click(screen.getByText('Save file'));

    await vi.waitFor(() => {
      expect(screen.getByText('Failed to fetch')).toBeInTheDocument();
    }, { timeout: 3000 });

    // The editor survived the failed save with the typed content intact.
    const still = document.querySelector('textarea') as HTMLTextAreaElement | null;
    expect(still).toBeTruthy();
    expect(still?.value).toBe('hi\nedited');
  });

  it('upload guard boundary', async () => {
    renderBrowser();
    await vi.waitFor(() => {
      expect(screen.queryByText('This directory is empty.')).toBeInTheDocument();
    }, { timeout: 2000 });

    const input = document.querySelector('input[type="file"]') as HTMLInputElement;

    // Over the limit → immediate clear error, no broker write.
    const big = new File([new Uint8Array(MAX_UPLOAD_BYTES + 1)], 'big.bin');
    fireEvent.change(input, { target: { files: [big] } });
    await vi.waitFor(() => {
      expect(screen.getByText(/too large/)).toBeInTheDocument();
    }, { timeout: 2000 });
    const writesAfterBig = clientMock.filesystem.mock.calls.filter((c) => c[1] === 'write');
    expect(writesAfterBig).toHaveLength(0);

    // Exactly at the limit → passes the guard (broker write happens).
    const ok = new File([new Uint8Array(MAX_UPLOAD_BYTES)], 'exact.bin');
    fireEvent.change(input, { target: { files: [ok] } });
    await vi.waitFor(() => {
      const writes = clientMock.filesystem.mock.calls.filter((c) => c[1] === 'write');
      expect(writes.length).toBeGreaterThan(0);
    }, { timeout: 3000 });
  });

  it('gives up after one retry and shows the real error', async () => {
    clientMock.filesystem.mockRejectedValue(new ApiError('service unavailable', 503));
    renderBrowser();
    await vi.waitFor(() => {
      expect(screen.getByText('service unavailable')).toBeInTheDocument();
    }, { timeout: 3000 });
    expect(clientMock.filesystem).toHaveBeenCalledTimes(2); // 1 + 1 retry, then stop
  });
});