// @vitest-environment jsdom
/**
 * Task 3 of the device-detail-tabs plan (2026-12-30): the per-device Config
 * page is retired — its URL redirects to the Device Detail page's Config tab
 * (`?tab=config`). These tests pin the redirect contract for
 * `DeviceConfigRedirect` exported from App.tsx.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { DeviceConfigRedirect } from './App';

/** Shows the current pathname + search so the redirect target is observable. */
function LocationDisplay() {
  const location = useLocation();
  return <div data-testid="loc">{location.pathname + location.search}</div>;
}

afterEach(cleanup);

describe('DeviceConfigRedirect', () => {
  it('redirects /devices/:deviceId/config to the Device Detail Config tab', () => {
    render(
      <MemoryRouter initialEntries={['/devices/dev-1/config']}>
        <Routes>
          <Route path="/devices/:deviceId/config" element={<DeviceConfigRedirect />} />
          <Route path="/devices/:deviceId" element={<LocationDisplay />} />
        </Routes>
      </MemoryRouter>
    );
    expect(screen.getByTestId('loc').textContent).toBe('/devices/dev-1?tab=config');
  });
});
