/** @vitest-environment jsdom */
/**
 * useOnlineStatus tests (plan 2026-12-28-file-browser-robustness, Task 2).
 */
import { describe, it, expect, afterEach } from 'vitest';
import { renderHook, act } from '@testing-library/react';
import { useOnlineStatus } from './useOnlineStatus';

/** jsdom's navigator.onLine is a prototype getter — shadow it per test. */
function setOnLine(value: boolean) {
  Object.defineProperty(window.navigator, 'onLine', { value, configurable: true });
}

describe('useOnlineStatus', () => {
  afterEach(() => {
    Reflect.deleteProperty(window.navigator, 'onLine'); // restore the prototype getter
  });

  it('reflects navigator.onLine initially', () => {
    setOnLine(false);
    const a = renderHook(() => useOnlineStatus());
    expect(a.result.current).toBe(false);
    a.unmount();

    setOnLine(true);
    const b = renderHook(() => useOnlineStatus());
    expect(b.result.current).toBe(true);
    b.unmount();
  });

  it('updates on online/offline events', () => {
    setOnLine(true);
    const { result } = renderHook(() => useOnlineStatus());
    expect(result.current).toBe(true);

    act(() => { window.dispatchEvent(new Event('offline')); });
    expect(result.current).toBe(false);

    act(() => { window.dispatchEvent(new Event('online')); });
    expect(result.current).toBe(true);
  });
});