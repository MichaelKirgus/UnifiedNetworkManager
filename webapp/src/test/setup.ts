import '@testing-library/jest-dom/vitest';

/**
 * Web-Storage polyfill for the vitest jsdom environment.
 *
 * Node >= 23 defines an EXPERIMENTAL `localStorage`/`sessionStorage` global
 * (it needs `--localstorage-file` and returns undefined without it). Under
 * vitest's jsdom environment that accessor ends up on both `globalThis` AND
 * the jsdom `window`, shadowing jsdom's own Storage implementation — so every
 * test touching localStorage dies with
 * "Cannot read properties of undefined (reading 'removeItem')".
 *
 * CI runs Node 24 (no webstorage globals) where this is a no-op; local dev on
 * newer Node gets a small in-memory Storage instead. Install only when the
 * ambient storage is missing or broken — real browsers and older Node keep
 * their native implementation.
 */
function createMemoryStorage(): Storage {
  const map = new Map<string, string>();
  return {
    get length() {
      return map.size;
    },
    clear() {
      map.clear();
    },
    getItem(key: string) {
      return map.has(key) ? (map.get(key) as string) : null;
    },
    key(index: number) {
      return [...map.keys()][index] ?? null;
    },
    removeItem(key: string) {
      map.delete(key);
    },
    setItem(key: string, value: string) {
      map.set(String(key), String(value));
    },
  };
}

function storageUsable(storage: Storage | null | undefined): boolean {
  try {
    if (!storage) return false;
    storage.setItem('__probe__', '1');
    storage.removeItem('__probe__');
    return true;
  } catch {
    return false;
  }
}

if (typeof window !== 'undefined') {
  for (const name of ['localStorage', 'sessionStorage'] as const) {
    if (!storageUsable(window[name])) {
      const storage = createMemoryStorage();
      Object.defineProperty(window, name, { value: storage, configurable: true, writable: true });
      // The bare global can resolve to Node's undefined-returning accessor
      // instead of the window property — override that path too.
      Object.defineProperty(globalThis, name, { value: storage, configurable: true, writable: true });
    }
  }
}
