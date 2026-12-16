/**
 * UNM design language — canonical control classes.
 *
 * This module is the single source of truth for form-control styling. The
 * contract is documented in docs/DESIGN-LANGUAGE.md; read that first.
 *
 * Rules in one breath:
 *  - Pages import these constants; they never hand-write control class strings.
 *  - Fields are transparent (`bg-transparent`): they sit on whatever surface
 *    they are placed on (card, dialog, page) instead of punching a
 *    `bg-background` "hole" through dark-theme cards.
 *  - Borders always name a theme token (`border-border`, `border-danger-border`,
 *    …). A bare `border` falls back to Tailwind's default gray-200, which is
 *    off-palette and nearly invisible in the dark themes.
 *  - Error states use the danger *border* token, never the danger *fill* token
 *    (`--danger` is a pale red fill; as a border it vanishes on dark themes).
 *  - Minimum text size is `text-xs` (12px). Arbitrary `text-[7px]`…`text-[11px]`
 *    sizes are deprecated app-wide (contrast and readability).
 *  - Class strings here must stay static literals: Tailwind JIT scans source
 *    text, so interpolated names like `border-${tone}-border` are never
 *    generated. That is why banners come as one constant per tone.
 *  - Additive tokens (margins, `w-full`, `justify-center`, `font-mono`, hover
 *    affordances) are composed onto a constant in a template literal — never
 *    re-write the chassis (docs/DESIGN-LANGUAGE.md rule 9).
 */

// ---------------------------------------------------------------------------
// Form fields — <input>, <select>, <textarea>
// ---------------------------------------------------------------------------

/** Shared field chassis; the border-color token is prepended per variant so
 *  error states can swap it without class-order ambiguity. */
const fieldBase =
  'w-full rounded-md border bg-transparent px-3 py-2 text-sm text-foreground ' +
  'placeholder:text-faint focus:border-focus-ring focus:outline-none disabled:opacity-50';

/** Standard field for forms and dialogs (the Devices "Register device" style). */
export const fieldCls = `border-border ${fieldBase}`;

/** Error state — same chassis, danger-border token. Use as:
 *  `className={hasError ? fieldErrorCls : fieldCls}` (never append the color on
 *  top of fieldCls — two border-color utilities would race). */
export const fieldErrorCls = `border-danger-border ${fieldBase}`;

/** Compact field for dense toolbars and table filters — never for forms.
 *  No `w-full`: compact fields hug their content. */
export const fieldCompactCls =
  'rounded-md border border-border bg-transparent px-2 py-1.5 text-xs text-foreground ' +
  'placeholder:text-faint focus:border-focus-ring focus:outline-none disabled:opacity-50';

// ---------------------------------------------------------------------------
// Labels
// ---------------------------------------------------------------------------

/** Field label above an input: <label className={labelCls}>Name</label>. */
export const labelCls = 'mb-1 block text-sm font-medium text-secondary';

/** Field label in a stacked (flex-col) layout — the constant already carries
 *  the flex wrapper, so <label className={labelStackedCls}> needs none. */
export const labelStackedCls = 'flex flex-col gap-1 text-sm font-medium text-secondary';

// ---------------------------------------------------------------------------
// Help / caption text
// ---------------------------------------------------------------------------

/** Helper line under a field (spacing included). Standalone captions without
 *  margin use the same type verbatim: `text-xs text-faint`. */
export const helpCls = 'mt-1 text-xs text-faint';

// ---------------------------------------------------------------------------
// Badges / chips — inline status pills (table cells, headings)
// ---------------------------------------------------------------------------

/** Neutral chip (muted fill, secondary text). */
export const chipNeutralCls =
  'rounded bg-muted px-1.5 py-0.5 text-xs font-semibold uppercase tracking-wide text-secondary';
/** Semantic chips — translucent tone fill + tone fg (AA in all themes). */
export const chipSuccessCls =
  'rounded bg-success/15 px-1.5 py-0.5 text-xs font-semibold uppercase tracking-wide text-success-fg';
export const chipDangerCls =
  'rounded bg-danger/15 px-1.5 py-0.5 text-xs font-semibold uppercase tracking-wide text-danger-fg';
export const chipWarningCls =
  'rounded bg-warning/15 px-1.5 py-0.5 text-xs font-semibold uppercase tracking-wide text-warning-fg';
export const chipInfoCls =
  'rounded bg-info/15 px-1.5 py-0.5 text-xs font-semibold uppercase tracking-wide text-info-fg';
export const chipPrimaryCls =
  'rounded bg-primary/10 px-1.5 py-0.5 text-xs font-semibold uppercase tracking-wide text-primary';
/** Chips with a leading icon: compose at the call site, e.g.
 *  `className={`inline-flex items-center gap-1 ${chipSuccessCls}`}`. */

// ---------------------------------------------------------------------------
// Buttons
// ---------------------------------------------------------------------------

/** Primary action (save, register, create). White text on --primary passes AA
 *  in all three themes. */
export const btnPrimaryCls =
  'inline-flex items-center gap-2 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-white hover:bg-primary-hover disabled:opacity-50';

/** Secondary action / dialog cancel. Outline on the token border. */
export const btnSecondaryCls =
  'inline-flex items-center gap-1.5 rounded-md border border-border bg-transparent px-3 py-1.5 text-sm font-medium text-secondary hover:bg-muted hover:text-foreground disabled:opacity-50';

/** Destructive action (delete, revoke) — outline variant. For filled
 *  destructive buttons the theme also provides `bg-danger-solid
 *  text-white hover:bg-danger-solid-hover`. */
export const btnDangerCls =
  'inline-flex items-center gap-1.5 rounded-md border border-danger-border bg-transparent px-3 py-1.5 text-sm font-medium text-danger-fg hover:bg-danger/10 disabled:opacity-50';

/** Icon-only button (toolbars, table rows). Pair with `title` + aria-label. */
export const btnIconCls =
  'rounded-md p-1.5 text-secondary hover:bg-muted hover:text-foreground disabled:opacity-40';

// ---------------------------------------------------------------------------
// Surfaces & feedback
// ---------------------------------------------------------------------------

/** Standalone card / form panel. Dialogs bring their own chrome via
 *  DialogShell — do not wrap dialog content in this. */
export const cardCls = 'rounded-md border border-border bg-card p-4 shadow-sm';

/** Feedback banners — one constant per tone (static strings; Tailwind JIT
 *  cannot see interpolated class names). */
export const bannerDangerCls =
  'flex items-start gap-2 rounded-md border border-danger-border bg-danger px-3 py-2 text-sm text-danger-fg';
export const bannerWarningCls =
  'flex items-start gap-2 rounded-md border border-warning-border bg-warning px-3 py-2 text-sm text-warning-fg';
export const bannerSuccessCls =
  'flex items-start gap-2 rounded-md border border-success-border bg-success px-3 py-2 text-sm text-success-fg';
export const bannerInfoCls =
  'flex items-start gap-2 rounded-md border border-info-border bg-info px-3 py-2 text-sm text-info-fg';