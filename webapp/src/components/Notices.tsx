import type { ReactNode } from 'react';
import { CheckCircle2, type LucideIcon } from 'lucide-react';
import { bannerSuccessCls } from './styles';

/**
 * Inline "saved as a plan — it was NOT executed" success banner.
 *
 * Consolidates the byte-identical success-banner markup that was inlined on the
 * Containers / Shares / Storage dialogs and Radius's local `SavedPlanNotice`:
 * a `text-success-fg` + `bannerSuccessCls` flex row with a 14px success icon.
 *
 * The icon is a prop because the sites historically diverged on the glyph —
 * Radius used `Check`, the dialog pages used `CheckCircle2`. Pages keep the
 * default; Radius passes `icon={Check}` so each site's rendered SVG is unchanged
 * (GC2: rendered output byte-identical).
 */
export function SavedPlanBanner({
  text,
  icon: Icon = CheckCircle2,
}: {
  text: ReactNode;
  icon?: LucideIcon;
}) {
  return (
    <div className={`text-success-fg ${bannerSuccessCls}`}>
      <Icon size={14} className="mt-0.5 shrink-0" />
      {text}
    </div>
  );
}

/**
 * Inline error box for a failed plan-based action.
 *
 * Promoted verbatim from Radius.tsx's local `ActionError` — a plain danger box
 * (no icon, no flex row), kept single-line so the rendered markup is unchanged.
 */
export function ActionError({ message }: { message: string }) {
  return <div className="rounded border border-danger-border bg-danger px-3 py-2 text-xs text-danger-fg">{message}</div>;
}
