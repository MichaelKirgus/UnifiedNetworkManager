import { EyeOff } from 'lucide-react';
import { READONLY_MESSAGE } from '../executionMode';

/**
 * Read-only mode banner for dialogs/forms.
 *
 * Promoted from Radius.tsx's local `ReadOnlyNotice`; the markup is byte-identical
 * (hand-rolled warning box + 14px EyeOff icon — NOT the `bannerWarningCls`
 * rounded-md/text-sm variant used by Containers/CreateVmPage, which stays local).
 *
 * `text` defaults to executionMode's READONLY_MESSAGE; the dialog sites pass
 * their own wording ("this action/change cannot be saved or executed/applied"),
 * so every current call site supplies `text` (GC2: rendered output unchanged).
 */
export function ReadOnlyBanner({ text = READONLY_MESSAGE }: { text?: string }) {
  return (
    <div className="flex items-start gap-2 rounded border border-warning-border bg-warning px-3 py-2 text-xs text-warning-fg">
      <EyeOff size={14} className="mt-0.5 shrink-0" />
      {text}
    </div>
  );
}
