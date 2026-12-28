// @vitest-environment jsdom
/**
 * Reconnecting-UI tests (plan 2026-12-28-console-robustness, Task 4): the
 * status-pill reconnecting branch and the reconnect banner. Pure components —
 * no API mocks needed (the real client module is load-safe in jsdom).
 */
import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { ConsoleStatusPill, ConsoleReconnectBanner } from './ConsoleDialog';

describe('ConsoleStatusPill reconnecting state', () => {
  it('renders the reconnecting label and spinner', () => {
    const { container } = render(<ConsoleStatusPill status="reconnecting" exitCode={null} />);
    expect(screen.getByText('Reconnecting…')).toBeInTheDocument();
    expect(container.querySelector('svg.animate-spin')).toBeTruthy();
  });

  it('still renders Connected when connected (regression guard)', () => {
    render(<ConsoleStatusPill status="connected" exitCode={null} />);
    expect(screen.getByText('Connected')).toBeInTheDocument();
  });
});

describe('ConsoleReconnectBanner', () => {
  it('shows the lost-connection text and fires onReconnect', () => {
    const onReconnect = vi.fn();
    render(<ConsoleReconnectBanner onReconnect={onReconnect} />);
    expect(screen.getByText('Connection lost — reconnecting…')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Reconnect now' }));
    expect(onReconnect).toHaveBeenCalledTimes(1);
  });
});