import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { shouldRetryQuery } from './api/queryPolicy';
import App from './App';
import { ExecutionModeProvider } from './executionMode';
import { NavLockProvider } from './components/NavLock';
import { TimeProvider } from './utils/time';
import './index.css';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // Never retry a 429 (see api/queryPolicy.ts) — retrying rate-limited
      // requests keeps the per-IP bucket exhausted.
      retry: shouldRetryQuery,
      refetchOnWindowFocus: false,
    },
  },
});

ReactDOM.createRoot(document.getElementById('root') as HTMLElement).render(
  <React.StrictMode>
    <QueryClientProvider client={queryClient}>
      {/* Central date/time display preferences — every timestamp in the app
          renders through useTimeFormat() (see utils/time.tsx). */}
      <TimeProvider>
        {/* Pauses sidebar navigation while a focused surface (wizard / action
            dialog) is active — see components/NavLock.tsx. */}
        <NavLockProvider>
          <BrowserRouter>
            <ExecutionModeProvider>
              <App />
            </ExecutionModeProvider>
          </BrowserRouter>
        </NavLockProvider>
      </TimeProvider>
    </QueryClientProvider>
  </React.StrictMode>
);
