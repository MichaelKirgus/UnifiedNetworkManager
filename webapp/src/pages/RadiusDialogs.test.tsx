// @vitest-environment jsdom
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { RadiusNasClientDialog, RadiusUserProfileDialog } from './Radius';
import { createAndExecuteSystemPlan } from '../executionMode';

// The dialogs pull the execution mode from a context hook — stub the whole
// module so submit() can be asserted without a plan backend. modeState lets
// individual tests flip execute/plan.
const modeState = vi.hoisted(() => ({ mode: 'execute' as 'execute' | 'plan' | 'readonly' }));

vi.mock('../executionMode', () => ({
  createAndExecuteSystemPlan: vi.fn().mockResolvedValue('plan-1'),
  waitForPlan: vi.fn().mockResolvedValue(undefined),
  stepResultOf: vi.fn(() => ({})),
  useExecutionMode: () => ({ mode: modeState.mode }),
}));

// DialogShell measures its body with ResizeObserver/MutationObserver — jsdom
// does neither; stub them so the component mounts (same as RuleFormDialog.test).
beforeAll(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('MutationObserver', class { observe() {} unobserve() {} disconnect() {} });
});

beforeEach(() => {
  modeState.mode = 'execute';
  vi.mocked(createAndExecuteSystemPlan).mockClear();
});

afterEach(cleanup);

function renderDialog(ui: ReactNode) {
  return render(<QueryClientProvider client={new QueryClient()}>{ui}</QueryClientProvider>);
}

describe('RadiusNasClientDialog — footer submit button must be form-associated', () => {
  // Regression: the button lived in the DialogShell footer while the <form> was
  // nested inside the body. A type="submit" button with no form owner (no
  // ancestor <form>, no form= attribute) is a DEAD button — clicking did
  // nothing in any mode; only the label changed with execute/plan.
  it('the submit button has a form owner', () => {
    renderDialog(<RadiusNasClientDialog initial={null} secrets={[]} onClose={() => {}} />);
    const button = screen.getByRole('button', { name: /add client/i }) as HTMLButtonElement;
    expect(button.form).not.toBeNull();
    expect(button.form?.id).toBe('nas-client-form');
  });

  it('clicking Add client submits the form (execute mode)', async () => {
    const user = userEvent.setup();
    renderDialog(<RadiusNasClientDialog initial={null} secrets={[]} onClose={() => {}} />);
    // Anchored: the BSSID field's help text also mentions "IP address", so an
    // unanchored /ip address/i would match two labels (intent: the IP field).
    await user.type(screen.getByLabelText(/^\s*ip address/i), '192.168.1.50');
    await user.click(screen.getByRole('button', { name: /add client/i }));
    await waitFor(() =>
      expect(createAndExecuteSystemPlan).toHaveBeenCalledWith(
        'radius.nas-client.create',
        expect.objectContaining({ ip: '192.168.1.50' }),
        'execute',
      ),
    );
  });

  it('plan mode changes the label only — the button still submits', async () => {
    modeState.mode = 'plan';
    const user = userEvent.setup();
    renderDialog(<RadiusNasClientDialog initial={null} secrets={[]} onClose={() => {}} />);
    const button = screen.getByRole('button', { name: /save as plan/i }) as HTMLButtonElement;
    expect(button.form).not.toBeNull();
    await user.type(screen.getByLabelText(/^\s*ip address/i), '10.0.0.9');
    await user.click(button);
    await waitFor(() =>
      expect(createAndExecuteSystemPlan).toHaveBeenCalledWith(
        'radius.nas-client.create',
        expect.objectContaining({ ip: '10.0.0.9' }),
        'plan',
      ),
    );
    expect(await screen.findByText(/saved as a plan/i)).toBeInTheDocument();
  });
});

describe('RadiusNasClientDialog — multi-value BSSID input', () => {
  // The field takes comma/semicolon/newline/whitespace-separated MACs (paste
  // straight from AP config pages) and parses them into the plan-input array.
  it('parses separated entries into the bssids array', async () => {
    const user = userEvent.setup();
    renderDialog(<RadiusNasClientDialog initial={null} secrets={[]} onClose={() => {}} />);
    await user.type(screen.getByLabelText(/^\s*ip address/i), '10.0.0.9');
    const field = screen.getByLabelText(/bssids \/ radio macs/i);
    await user.click(field);
    await user.paste('02-12-34-56-78-9A, 02-12-34-56-78-9B\n0212.3456.789C;');
    await user.click(screen.getByRole('button', { name: /add client/i }));
    await waitFor(() =>
      expect(createAndExecuteSystemPlan).toHaveBeenCalledWith(
        'radius.nas-client.create',
        expect.objectContaining({
          bssids: ['02-12-34-56-78-9A', '02-12-34-56-78-9B', '0212.3456.789C'],
        }),
        'execute',
      ),
    );
  });

  it('empty input sends an empty array (clears the stored list)', async () => {
    const user = userEvent.setup();
    renderDialog(<RadiusNasClientDialog initial={null} secrets={[]} onClose={() => {}} />);
    await user.type(screen.getByLabelText(/^\s*ip address/i), '10.0.0.9');
    await user.click(screen.getByRole('button', { name: /add client/i }));
    await waitFor(() =>
      expect(createAndExecuteSystemPlan).toHaveBeenCalledWith(
        'radius.nas-client.create',
        expect.objectContaining({ bssids: [] }),
        'execute',
      ),
    );
  });

  it('edit mode seeds the field comma-joined from the row and resubmits the array', async () => {
    const user = userEvent.setup();
    const initial = {
      id: 'n1',
      name: 'AP_TriBand',
      ip: '10.99.3.1',
      bssids: ['02-12-34-56-78-9A', '02-12-34-56-78-9B', '02-12-34-56-78-9C'],
      createdAt: '2026-12-30T00:00:00.000Z',
    };
    renderDialog(<RadiusNasClientDialog initial={initial} secrets={[]} onClose={() => {}} />);
    expect((screen.getByLabelText(/bssids \/ radio macs/i) as HTMLTextAreaElement).value).toBe(
      '02-12-34-56-78-9A, 02-12-34-56-78-9B, 02-12-34-56-78-9C'
    );
    await user.click(screen.getByRole('button', { name: /save changes/i }));
    await waitFor(() =>
      expect(createAndExecuteSystemPlan).toHaveBeenCalledWith(
        'radius.nas-client.update',
        expect.objectContaining({
          id: 'n1',
          bssids: ['02-12-34-56-78-9A', '02-12-34-56-78-9B', '02-12-34-56-78-9C'],
        }),
        'execute',
      ),
    );
  });
});

describe('RadiusUserProfileDialog — same defect, same fix', () => {
  it('the submit button has a form owner', () => {
    renderDialog(<RadiusUserProfileDialog initial={null} wifiCerts={[]} onClose={() => {}} />);
    const button = screen.getByRole('button', { name: /add profile/i }) as HTMLButtonElement;
    expect(button.form).not.toBeNull();
    expect(button.form?.id).toBe('radius-user-profile-form');
  });

  it('clicking Add profile submits the form', async () => {
    const user = userEvent.setup();
    renderDialog(<RadiusUserProfileDialog initial={null} wifiCerts={[]} onClose={() => {}} />);
    // Empty wifiCerts → the dialog renders a free-text serial input instead
    // of the certificate <select> (see RadiusUserProfileDialog).
    await user.type(screen.getByPlaceholderText(/cert serial/i), 'abc123');
    await user.click(screen.getByRole('button', { name: /add profile/i }));
    await waitFor(() =>
      expect(createAndExecuteSystemPlan).toHaveBeenCalledWith(
        'radius.profile.create',
        expect.objectContaining({ serial: 'abc123' }),
        'execute',
      ),
    );
  });
});