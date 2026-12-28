# File Browser Robustness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the device file browser survive network blips: transient API failures auto-retry once, offline state is surfaced with mutations disabled, listings refresh when the window regains focus, and oversized uploads fail early with a clear message.

**Architecture:** Pure retry/classification utils (`utils/retry.ts`) + a `useOnlineStatus` hook; `FileBrowser` wraps its broker call in the retry helper, renders an offline banner, re-lists on focus/visibility (≥5 s throttle), and guards upload size client-side before base64 encoding.

**Tech Stack:** webapp — React 19, vitest (jsdom via docblock), @testing-library/react, @testing-library/user-event. No api changes.

**Spec:** `docs/superpowers/specs/2026-12-28-console-file-robustness-design.md` (section "File browser" + §3)

## Global Constraints

- Runs AFTER the console plan on the same worktree/branch (`feat/console-file-robustness`, `.worktrees/console-file-robustness`). If that worktree doesn't exist yet, create it per superpowers:using-git-worktrees with the same base/lockfile rules as the console plan's Global Constraints.
- **Commits only on explicit user authorization** (standing user rule): every "Commit" step is a PROPOSAL — batch and ask before running. Never `git add -A`; stage explicitly.
- Test budget: webapp `npx vitest run --maxWorkers=1` (8 GiB cgroup).
- No api changes, no new routes (no OpenAPI churn), no SDK changes.
- Values pinned by the spec: retry **once** after **~750 ms**, transient = network `TypeError` / HTTP 5xx / timeout only (never 4xx, never the 409 `credential_selection_required` flow); focus-refresh throttle **≥5 s**; upload guard **8 MB** raw bytes (base64 inflates ~33 %; server `express.json` limit is 12 mb).

## Review Focus

1. A 409 `credential_selection_required` during a retried op must open the picker exactly once and never be retried — pin: Task 1 test "never retries 4xx" + Task 3 component test "409 opens picker without retry".
2. Rapid focus/visibility flapping must not stack parallel `list` calls — pin: Task 3 test "focus refresh is throttled".
3. A failed save while offline must keep the editor open with the user's content intact (nothing typed is lost) — pin: Task 3 test "offline save keeps editor content".
4. Upload boundary: exactly 8 MB passes the guard, 8 MB + 1 byte is rejected client-side with no broker call — pin: Task 3 tests "upload guard boundary".
5. Two consecutive transient failures must surface the real error in the banner (retry must not swallow the final failure) — pin: Task 1 test "gives up after one retry and throws the last error".

---

### Task 1: Retry utils

**Files:**
- Create: `webapp/src/utils/retry.ts`
- Create: `webapp/src/utils/retry.test.ts`

**Interfaces:**
- Consumes: `ApiError` from `../api/client` (existing export, line ~14).
- Produces (Task 3 imports these):
  ```ts
  export function isTransientApiError(err: unknown): boolean;
  export async function withRetry<T>(fn: () => Promise<T>, opts?: { delayMs?: number }): Promise<T>;
  // defaults: one retry, delayMs = 750. Non-transient errors propagate immediately, unwrapped.
  ```

- [ ] **Step 1: Write the failing test** — `webapp/src/utils/retry.test.ts` (node env). Import the REAL `ApiError` from `../api/client` — verified safe: client.ts touches no DOM globals at module level (only `import.meta.env`, which vitest provides in any environment).

Tests for `isTransientApiError`:
1. `it('classifies transient errors')` — `new TypeError('Failed to fetch')` → true; `new ApiError('bad gateway', 502)` → true; `new ApiError('gateway timeout', 504)` → true.
2. `it('never retries 4xx or other errors')` — `new ApiError('not found', 404)` → false; `new ApiError('pick one', 409, undefined, 'credential_selection_required')` → false; `new Error('boom')` → false; `null`/`'string'` → false.

Tests for `withRetry` (use `vi.fn()` for the op; `{ delayMs: 1 }` to keep tests fast; `vi.useFakeTimers()` only if needed — with delayMs 1 plain awaits suffice):
3. `it('retries a transient failure once and succeeds')` — op rejects `TypeError` then resolves `'ok'` → result `'ok'`, op called twice.
4. `it('does not retry 4xx')` — op rejects `ApiError(404)` → throws same error, op called once.
5. `it('does not retry the 409 credential flow')` — op rejects `ApiError` 409 `credential_selection_required` → throws, called once.
6. `it('gives up after one retry and throws the last error')` — op rejects `ApiError(503)` twice → throws the 503, called exactly twice.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/utils/retry.test.ts --maxWorkers=1`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `webapp/src/utils/retry.ts`**

`isTransientApiError(err)`: `err instanceof TypeError` (fetch/network failures surface as TypeError from plain fetch) `|| (err instanceof ApiError && err.status >= 500)`. `withRetry(fn, { delayMs = 750 } = {})`: try `fn()`; on catch, if `!isTransientApiError(err)` rethrow immediately; else `await new Promise(r => setTimeout(r, delayMs))` and return `fn()` once more (second failure propagates). JSDoc noting the spec's "retry once on transient only" rule.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd webapp && npx vitest run src/utils/retry.test.ts --maxWorkers=1`
Expected: PASS (6 tests).

- [ ] **Step 5: Commit (PROPOSAL — needs user authorization)**

```bash
git add webapp/src/utils/retry.ts webapp/src/utils/retry.test.ts
git commit -m "feat(webapp): transient-error retry helper for filesystem ops"
```

---

### Task 2: `useOnlineStatus` hook

**Files:**
- Create: `webapp/src/hooks/useOnlineStatus.ts`
- Create: `webapp/src/hooks/useOnlineStatus.test.ts`

**Interfaces:**
- Consumes: nothing.
- Produces (Task 3 imports): `export function useOnlineStatus(): boolean` — initial value `navigator.onLine`, updates on window `online`/`offline` events.

- [ ] **Step 1: Write the failing test** — `webapp/src/hooks/useOnlineStatus.test.ts` (jsdom docblock):

```tsx
/** @vitest-environment jsdom */
import { renderHook, act } from '@testing-library/react';
import { useOnlineStatus } from './useOnlineStatus';
```

Tests:
1. `it('reflects navigator.onLine initially')` — `vi.stubGlobal('navigator', ...)` or `Object.defineProperty(window.navigator, 'onLine', { value: false, configurable: true })` before render → hook returns false; with true → true. (Use the defineProperty approach; jsdom's navigator.onLine is a getter on the prototype.)
2. `it('updates on online/offline events')` — start online; `act(() => { window.dispatchEvent(new Event('offline')); })` → false; `act(() => { window.dispatchEvent(new Event('online')); })` → true.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/hooks/useOnlineStatus.test.ts --maxWorkers=1`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `webapp/src/hooks/useOnlineStatus.ts`**

`useState(() => navigator.onLine)` + effect adding `online`/`offline` window listeners that `setOnline(true/false)`; cleanup removes them. Follow the pattern of the existing `webapp/src/hooks/useTablePageSizes.ts`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd webapp && npx vitest run src/hooks/useOnlineStatus.test.ts --maxWorkers=1`
Expected: PASS (2 tests).

- [ ] **Step 5: Commit (PROPOSAL — needs user authorization)**

```bash
git add webapp/src/hooks/useOnlineStatus.ts webapp/src/hooks/useOnlineStatus.test.ts
git commit -m "feat(webapp): useOnlineStatus hook"
```

---

### Task 3: FileBrowser wiring — retry, offline banner, focus refresh, upload guard

**Files:**
- Modify: `webapp/src/components/FileBrowserDialog.tsx` (`runOp` ~line 117-132; `onUploadChange` ~line 200-215; toolbar/listing ~line 247-341)
- Create: `webapp/src/components/FileBrowser.robustness.test.tsx`

**Interfaces:**
- Consumes: Task 1's `withRetry`, Task 2's `useOnlineStatus`.
- Produces: `export const MAX_UPLOAD_BYTES = 8 * 1024 * 1024;` (exported from FileBrowserDialog.tsx for the test).

**Behavior contract (pin these exactly):**
- `runOp` wraps ONLY the broker call: `return await withRetry(() => api.filesystem(deviceId, op, {...}))`. The existing catch (409 → picker, else banner) stays outside the retry — 409 is non-transient so `withRetry` rethrows it unwrapped and the picker logic is unchanged.
- `const online = useOnlineStatus();` in `FileBrowser`.
- Offline banner (rendered directly under the toolbar, above the error banner): `{!online && (<div className="mx-4 mt-3 rounded border border-warning-border bg-warning px-3 py-2 text-xs text-white">Offline — showing last known state. Changes are disabled until the connection is back.</div>)}`.
- While offline: disable ALL mutation affordances — toolbar buttons (Up, refresh, New folder, Upload) get `|| !online` in their `disabled` conditions; per-row action buttons (eye/pencil/trash) and the folder-name buttons render `disabled` + `opacity-40 cursor-not-allowed` when offline (simplest: wrap rows in a `<fieldset disabled={!online}>`? NO — keep markup churn minimal: add `disabled={!online}` to each button and the existing `disabled:opacity-40`-style classes where missing).
- Focus refresh: in `FileBrowser`, a `useEffect` keyed on `[refresh]` that registers `visibilitychange` (document) and `focus` (window) listeners; handler: if `document.visibilityState !== 'visible'` return; if `Date.now() - lastFocusRefresh.current < 5000` return; else set the ref and `void refresh()`. `lastFocusRefresh` is a `useRef(0)` reset never (monotonic).
- Upload guard: `export const MAX_UPLOAD_BYTES = 8 * 1024 * 1024;` at module top. In `onUploadChange`, before `fileToB64`: `if (file.size > MAX_UPLOAD_BYTES) { setError(`File is too large — ${formatBytes(file.size)} exceeds the ${formatBytes(MAX_UPLOAD_BYTES)} upload limit.`); return; }` (the existing `e.target.value = ''` reset stays before the guard).

- [ ] **Step 1: Write the failing test** — `webapp/src/components/FileBrowser.robustness.test.tsx` (jsdom docblock). Mocks:

```tsx
/** @vitest-environment jsdom */
```
- `vi.mock('../api/client', ...)` — `api.filesystem` is a `vi.fn()`; `ApiError` mocked as a class with the real constructor shape (`message, status, fieldErrors?, code?, candidates?, details?, failures?, requestPending?` — tests 2 needs `candidates` to be settable). Check what FileBrowserDialog imports from client (`api`, `ApiError`, types) and mock exactly those.
- `vi.mock('../utils/time', ...)` — `useTimeFormat: () => ({ formatDateTime: (ms: number) => String(ms) })` (verify the module's actual export names first).
- Render `<FileBrowser deviceId="dev1" context={{ kind: 'dataset', name: 'DATA01' }} />` directly (it's exported; no dialog shell needed).
- Default `api.filesystem` resolves `{ result: { entries: [] } }`.

Tests:
1. `it('retries a transient list failure once')` — `api.filesystem` rejects `ApiError(502)` once, then resolves entries `[{ name: 'a.txt', isDirectory: false, sizeBytes: 3 }]` → REAL timers (test takes ~1 s, acceptable): `await vi.waitFor(() => expect(screen.queryByText('a.txt')).toBeInTheDocument(), { timeout: 3000 })` → file row visible, `api.filesystem` called twice.
2. `it('409 opens picker without retry')` — rejects `ApiError('pick', 409, undefined, 'credential_selection_required')` with `candidates: []` → picker UI appears (CredentialPicker renders — mock `./CredentialPicker` to a stub div with `data-testid="cred-picker"` to keep it light), `api.filesystem` called exactly once.
3. `it('shows offline banner and disables mutations')` — `act(() => window.dispatchEvent(new Event('offline')))`) → banner text "Offline — showing last known state" visible; the Upload button is disabled.
4. `it('focus refresh is throttled')` — initial list resolves; `act(() => { document.dispatchEvent(new Event('visibilitychange')); window.dispatchEvent(new Event('focus')); })` → one extra `list` call (both events coalesce into one refresh because the handler updates the ref timestamp synchronously); assert a second immediate focus pair adds no further call (`api.filesystem` call count stays 2). Then stub the clock forward (`vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 6000)`) and fire focus once more → count 3.
5. `it('offline save keeps editor content')` — list resolves with one file; open it (click the name button) → editor textarea appears; type into it; dispatch `offline`; click "Save file" → `api.filesystem` write call fails with `TypeError('Failed to fetch')` (both the attempt and its 750 ms retry fail — REAL timers, ~1.5 s, acceptable) → error banner visible, textarea STILL mounted with the typed content.
6. `it('upload guard boundary')` — `const ok = new File([new Uint8Array(MAX_UPLOAD_BYTES)], 'exact.bin');` and `const big = new File([new Uint8Array(MAX_UPLOAD_BYTES + 1)], 'big.bin');` fire `change` on the hidden input with each: `big` → error banner matching `/too large/`, `api.filesystem` NOT called with a write; `ok` → passes the guard (broker called; resolve the promise; assert call happened). (8 MB Uint8Array in jsdom memory is fine.)
7. `it('gives up after one retry and shows the real error')` — `list` rejects `ApiError(503, 'service unavailable')` always → error banner shows the 503 message, `api.filesystem` called exactly twice (1 + 1 retry).

Implementation notes for the test file: `window.confirm`/`window.prompt` are not needed by these tests (no delete/rename/mkdir flows exercised). jsdom `File` + `FileReader` work natively; for test 6's `ok` case the write path calls `fileToB64` → FileReader — let it resolve naturally.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/components/FileBrowser.robustness.test.tsx --maxWorkers=1`
Expected: FAIL — no retry (test 1), no offline banner (3), no throttle (4), no guard (6).

- [ ] **Step 3: Implement per the Behavior contract** in `FileBrowserDialog.tsx`. Keep the diff surgical: `runOp` body changes by one wrapper; the rest is additive (hook call, banner JSX, disabled props, focus effect, guard).

- [ ] **Step 4: Run test to verify it passes**

Run: `cd webapp && npx vitest run src/components/FileBrowser.robustness.test.tsx --maxWorkers=1`
Expected: PASS (7 tests).

- [ ] **Step 5: Full webapp suite + typecheck**

Run: `cd webapp && npx vitest run --maxWorkers=1 && npx tsc --noEmit`
Expected: green — no regressions; existing FileBrowser consumers (Storage, Containers, DeviceDetail, FileBrowserPage) unaffected (props unchanged).

- [ ] **Step 6: Commit (PROPOSAL — needs user authorization)**

```bash
git add webapp/src/components/FileBrowserDialog.tsx webapp/src/components/FileBrowser.robustness.test.tsx
git commit -m "feat(webapp): file-browser resilience — transient retry, offline banner, focus refresh, upload guard"
```

---

### Task 4: Verification sweep

**Files:** none (verification only).

- [ ] **Step 1: Full automated sweep**

Run: `cd webapp && npx tsc --noEmit && npx vitest run --maxWorkers=1` and `cd ../api && npx tsc --noEmit && npx jest --maxWorkers=2` (api must still be green from the console plan — regression guard).
Expected: all green.

- [ ] **Step 2: No-spec-churn check**

Run: `git diff --stat -- api/ packages/plugin-sdk/ openapi/` (scoped to this plan's file-browser tasks: expect empty; console-plan changes from earlier tasks are fine and expected).
Expected: no NEW api/SDK changes beyond the console plan's.

- [ ] **Step 3: Manual QA checklist — hand to the user (agent cannot execute)**

1. Open a dataset file browser (Storage page) → listing works.
2. Throttle/offline the network (devtools) → refresh fails once automatically (~750 ms), then the offline banner appears; mutation buttons disabled.
3. Restore network → banner disappears after a focus/visibility event or manual refresh; listing updates.
4. Try uploading a file >8 MB → immediate clear error, no spinner hang.
5. Editor: open a file, kill network, hit Save → error banner, your text still in the editor.

- [ ] **Step 4: Report + commit proposal summary**

Report to the user: test counts, sweep results, manual-QA checklist, batched commit proposals (file-browser Tasks 1-3 + any console-plan commits still pending) awaiting authorization. Do NOT commit without explicit approval.