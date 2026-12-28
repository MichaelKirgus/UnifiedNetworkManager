// @vitest-environment jsdom
/**
 * DialogShell fit-cap regression tests.
 *
 * The panel opens content-sized, capped by `maxWidth` (a Tailwind class on the
 * panel) and `bodyMaxHeight` (an inline style on the body). Those caps exist to
 * size the dialog at OPEN time — once the user grabs a resize handle they must
 * come off, or the window grows while its body stays pinned at the cap (dead
 * space below the footer) and its width stays clamped by max-width (the drag
 * silently stops following the cursor).
 */
import { act, cleanup, render } from '@testing-library/react';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { DialogShell } from './DialogShell';

// DialogShell measures its body with ResizeObserver/MutationObserver and grabs
// pointer capture on the drag/resize handles — jsdom implements neither; stub
// both so the component mounts and the handle interaction can be driven (the
// observer stubs follow RuleBuilderDialog.test.tsx).
beforeAll(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('MutationObserver', class { observe() {} unobserve() {} disconnect() {} });
  Element.prototype.setPointerCapture = () => {};
  Element.prototype.releasePointerCapture = () => {};
});

afterEach(() => cleanup());

function renderShell() {
  const { container } = render(
    <DialogShell title="Test dialog" onClose={() => {}} maxWidth="max-w-lg" bodyMaxHeight="640px">
      <div>content</div>
    </DialogShell>,
  );
  // Overlay root → panel → body wrapper. The panel's first div child is the
  // body (the header is a <header> element) — the same ':scope > div' selector
  // DialogShell itself uses to find it.
  const overlay = container.firstElementChild as HTMLElement;
  const panel = overlay.firstElementChild as HTMLElement;
  const body = panel.querySelector<HTMLElement>(':scope > div')!;
  const handle = panel.querySelector<HTMLElement>('[class*="cursor-se-resize"]')!;
  const header = panel.querySelector<HTMLElement>('header')!;
  return { overlay, panel, body, handle, header };
}

// jsdom has no PointerEvent; React keys its handlers off the event TYPE, so a
// bubbling MouseEvent named 'pointerdown' drives onPointerDown all the same.
const pointerDown = (el: Element) => {
  act(() => {
    el.dispatchEvent(new MouseEvent('pointerdown', { bubbles: true, cancelable: true }));
  });
};

describe('DialogShell fit caps', () => {
  it('opens capped: panel carries maxWidth, body carries maxHeight', () => {
    const { panel, body } = renderShell();
    expect(panel.className).toContain('max-w-lg');
    expect(body.style.maxHeight).toBe('640px');
  });

  it('lifts both caps once a resize handle is grabbed, so content follows the drag', () => {
    const { panel, body, handle } = renderShell();
    pointerDown(handle);
    expect(panel.className).not.toContain('max-w-lg');
    expect(body.style.maxHeight).toBe('');
  });

  it('keeps the caps when the header is dragged — moving is not resizing', () => {
    const { panel, body, header } = renderShell();
    pointerDown(header);
    expect(panel.className).toContain('max-w-lg');
    expect(body.style.maxHeight).toBe('640px');
  });
});