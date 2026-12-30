// @vitest-environment jsdom
import { describe, it, expect, afterEach } from 'vitest';
import { render, screen, cleanup } from '@testing-library/react';
import { Check } from 'lucide-react';
import { SavedPlanBanner, ActionError } from './Notices';
import { ReadOnlyBanner } from './ReadOnlyBanner';
import { bannerSuccessCls } from './styles';
import { READONLY_MESSAGE } from '../executionMode';

// Exact wrapper class strings and pinned banner text the shared banners must
// reproduce byte-for-byte (GC2). These mirror the markup that was inlined at
// each replaced site, trailing ')' included.
const SUCCESS_WRAPPER = `text-success-fg ${bannerSuccessCls}`;
const READONLY_WRAPPER =
  'flex items-start gap-2 rounded border border-warning-border bg-warning px-3 py-2 text-xs text-warning-fg';
const DANGER_BOX = 'rounded border border-danger-border bg-danger px-3 py-2 text-xs text-danger-fg';

describe('SavedPlanBanner', () => {
  afterEach(cleanup);

  it('renders the success wrapper class, the text, and an icon', () => {
    const { container } = render(
      <SavedPlanBanner text="Pull saved as a plan — it was NOT executed. Open the Plans center to run it later (or schedule it)." />
    );
    const div = container.querySelector('div');
    expect(div?.getAttribute('class')).toBe(SUCCESS_WRAPPER);
    expect(div?.textContent).toBe(
      'Pull saved as a plan — it was NOT executed. Open the Plans center to run it later (or schedule it).'
    );
    // A 14px success icon (CheckCircle2 by default) is present.
    expect(container.querySelector('svg')).toBeTruthy();
  });

  it('honours a custom icon glyph (Radius historically passes Check)', () => {
    const { container } = render(<SavedPlanBanner text="x" icon={Check} />);
    expect(container.querySelector('div')?.getAttribute('class')).toBe(SUCCESS_WRAPPER);
    expect(container.querySelector('svg')).toBeTruthy();
  });
});

describe('ReadOnlyBanner', () => {
  afterEach(cleanup);

  it('defaults its text to executionMode READONLY_MESSAGE', () => {
    render(<ReadOnlyBanner />);
    expect(screen.getByText(READONLY_MESSAGE)).toBeTruthy();
  });

  it('renders the readonly wrapper class, custom text, and the EyeOff icon', () => {
    const text =
      'Read-only mode is active — this action cannot be saved or executed. Switch to Plan or Execute in the top bar.';
    const { container } = render(<ReadOnlyBanner text={text} />);
    const div = container.querySelector('div');
    expect(div?.getAttribute('class')).toBe(READONLY_WRAPPER);
    expect(div?.textContent).toBe(text);
    expect(container.querySelector('svg')).toBeTruthy();
  });
});

describe('ActionError', () => {
  afterEach(cleanup);

  it('renders the plain danger box with the message', () => {
    const { container } = render(<ActionError message="boom" />);
    const div = container.querySelector('div');
    expect(div?.getAttribute('class')).toBe(DANGER_BOX);
    expect(div?.textContent).toBe('boom');
  });
});
