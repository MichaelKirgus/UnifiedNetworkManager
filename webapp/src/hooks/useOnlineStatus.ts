import { useEffect, useState } from 'react';

/** Tracks `navigator.onLine`, updating on window `online`/`offline` events.
 *  Initial value is the live status; consumers use it to surface offline
 *  state and disable mutations (file browser robustness, Task 2). */
export function useOnlineStatus(): boolean {
  const [online, setOnline] = useState(() => navigator.onLine);

  useEffect(() => {
    const goOnline = () => setOnline(true);
    const goOffline = () => setOnline(false);
    window.addEventListener('online', goOnline);
    window.addEventListener('offline', goOffline);
    return () => {
      window.removeEventListener('online', goOnline);
      window.removeEventListener('offline', goOffline);
    };
  }, []);

  return online;
}