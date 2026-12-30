# UNM Web Design Language

The contract for how controls look in the webapp. One style per control type,
defined once, imported everywhere — no more mixed ad-hoc class strings.

- **Tokens** (colors): `webapp/src/index.css` — three theme blocks:
  `:root` (light), `.theme-black` (dark, default), `.theme-slate` (dark).
- **Classes** (controls): `webapp/src/components/styles.ts` — the canonical
  constants. This document explains them; the constants are the source of truth.
- **Reference implementation**: the *Devices → Register device* form
  (`webapp/src/pages/Devices.tsx`). When in doubt, match that form.

## Why this exists

The December 2026 readability audit found:

- **55 distinct input class strings** across 234 usages — every page invented
  its own field style (some with `bg-background`, some without; some with
  `text-xs`, some `text-sm`; some themed borders, some not).
- **`--faint` failed WCAG AA in all three themes** (2.4–4.2:1 against card
  surfaces) — every hint, caption and placeholder was hard to read.
- **396 text elements below 12px** (`text-[7px]`…`text-[11px]`), including the
  RADIUS "Authentication log" caption at 11px.
- **Bare `border` classes** fall back to Tailwind's default gray-200 (there is
  no `borderColor` override in `tailwind.config.js`) — off-palette and nearly
  invisible in the dark themes.
- **RADIUS form fields used `bg-background`** — a darker "hole" punched through
  the `bg-card` dialog surface in dark themes.

## Rules

1. **Import the canonical constants** from `components/styles.ts`. Never
   hand-write a class string for a control type covered by the manifest.
2. **Fields are transparent** (`bg-transparent`): they sit on whatever surface
   they are placed on (card, dialog, page). Never give a field its own
   `bg-background`/`bg-card` fill.
3. **Borders always name a token**: `border-border`, `border-danger-border`,
   `border-success-border`, … A bare `border` is Tailwind gray-200 — forbidden.
4. **Error states use the danger _border_ token** (`border-danger-border`).
   `--danger` is a pale red *fill*; as a border it vanishes on dark themes.
5. **Error variants are swapped, never appended**:
   `className={hasError ? fieldErrorCls : fieldCls}`. Appending a second
   border-color utility on top of `fieldCls` creates a CSS race — which color
   wins depends on stylesheet order, not on your class order.
6. **12px is the floor.** `text-xs` is the smallest text size in the app;
   `text-[7px]`…`text-[11px]` are deprecated. (Shared `StatusBadge` already
   complies.) **Documented exception — dense physical-geometry widgets:**
   topology canvas nodes (`components/topology/*`) and rack/switch port
   panels (`VirtualSwitch`, `EnclosureTray`) keep 7–11px labels; their node
   and port geometry is fixed in design space, so raising type would break
   the physical proportions. Readability there comes from canvas zoom and
   `title` tooltips. The floor applies to all other DOM text.
7. **Text hierarchy colors**: labels use `text-secondary`; help/caption text
   and placeholders use `text-faint` (AA-compliant in every theme since the
   December 2026 token bump). Keep the ladder ordered per theme:
   `foreground` > `secondary` > `muted-foreground` > `faint`.
   Form-field labels always use `labelCls`/`labelStackedCls`. Display-surface
   keys (definition-list `dt`s, metric-grid labels, panel section captions,
   dense inline row labels) keep their compact `text-xs … uppercase
   tracking-wide` styling but must carry `text-secondary`. Table-header rows,
   fieldset legends, menu section captions, and inline/decorative captions
   may stay `text-faint` (caption role, AA-compliant).
8. **Class strings must be static literals.** Tailwind JIT scans source text;
   interpolated names like `` `border-${tone}-border` `` are never generated.
   That is why tone-parameterized styles exist as one constant per tone.
9. **Compose, don't re-write.** Manifest constants are complete chassis.
   Additive tokens — margins (`mb-4`, `mt-2`), `w-full`, `justify-center`,
   `shrink-0`, `break-all`, a `font-mono` suffix, a chip hover affordance —
   are composed onto the constant in a template literal:
   `` `mb-4 ${bannerDangerCls}` ``, `` `${chipWarningCls} hover:opacity-80` ``.
   Never append a second chassis of the same family (two border colors or
   fills = a rule-5 race). Families with no manifest chassis (drag handles,
   `rounded-full` pills, runtime-tone `clsx` maps, fixed-size tiles) stay
   ad-hoc — the kept list lives in
   audit §6.5; anything new must be added there, not sprinkled silently.

## Control manifest

| Constant | Use for |
|---|---|
| `fieldCls` | Standard `<input>` / `<select>` / `<textarea>` in forms and dialogs. `w-full rounded-md border border-strong bg-transparent px-3 py-2 text-sm text-foreground` + themed placeholder + focus ring + disabled state. `border-strong` = ≥3:1 control boundary (see Tokens & contrast). |
| `fieldErrorCls` | Same, error state (`border-danger-border`). Swap, don't append (rule 5). |
| `fieldCompactCls` | Dense toolbars / table filters only — never forms. No `w-full` (hugs content), `px-2 py-1.5 text-xs`. |
| `labelCls` | Field label above an input: `mb-1 block text-sm font-medium text-secondary`. |
| `labelStackedCls` | Field label inside a `flex flex-col gap-1` stacked layout (constant carries the wrapper). |
| `helpCls` | Helper line under a field: `mt-1 text-xs text-faint`. Standalone captions without margin: `text-xs text-faint` verbatim. |
| `chipNeutralCls` | Neutral status pill (muted fill, secondary text). |
| `chipSuccessCls` / `chipDangerCls` / `chipWarningCls` / `chipPrimaryCls` | Semantic status pills (translucent tone fill + tone fg). Icons: compose `` `inline-flex items-center gap-1 ${chipSuccessCls}` ``. |
| `btnPrimaryCls` | Primary action (save / register / create). White on `--primary`, AA in all themes. |
| `btnSecondaryCls` | Secondary action / dialog cancel. Outline on `border-border`. |
| `btnIconCls` | Icon-only button (toolbars, table rows). Pair with `title` + `aria-label`. |
| `btnGhostCls` | Ghost action — borderless text button (toolbars, secondary actions): `rounded-md px-3 py-1.5 text-sm text-secondary hover:bg-muted`. |
| `bannerDangerCls` / `bannerWarningCls` / `bannerSuccessCls` / `bannerInfoCls` | Feedback banners, one per tone (rule 8). |

Additive, non-conflicting utilities may be composed at the call site
(``${fieldCls} font-mono`` for IP/serial/numeric fields). Border-/text-color
utilities may not.

## Tokens & contrast (measured, WCAG 2.1)

Text targets **4.5:1** on card surfaces; borders target **3:1** (UI component).

| Token | Light | Black | Slate | On-card, before → after |
|---|---|---|---|---|
| `--foreground` | slate-900 | #cccccc | slate-100 | 17.9 / 9.5 / 16.3 — pass |
| `--secondary` | slate-600 | #9d9d9d | slate-300 | 7.6 / 5.7 / 12.0 — pass |
| `--muted-foreground` | slate-500 | **#969696** (was #8b8b8b) | slate-400 | 4.8 / **5.1** / 7.0 — pass |
| `--faint` | **slate-500** (was slate-400) | **#909090** (was #7a7a7a) | **#7d8ba1** (was slate-500) | **4.8 / 4.8 / 5.2** (was 2.6 / 3.6 / 3.8) — pass |

The `--faint` bump heals every existing `text-faint` usage app-wide (850+
occurrences in 101 files) without touching a single component.

**Resolved 2026-12-16 — border contrast (targeted fix).** The decorative `--border`
stays as-is for card/section separators (1.2/1.6/1.7 on card — below 3:1 by design).
Form-control boundaries get a dedicated `--border-strong` token, ≥3:1 against both
`--card` and `--background` in all three themes (light/slate slate-500 `100 116 139` →
4.8/4.6 and 3.8/4.2; black neutral `122 122 122` → 3.6/4.1; class `border-strong`).
Applied to `fieldCls`/`fieldCompactCls` and 145 hand-written input/select/textarea
borders (43 files) — audit §6.7. Measured, flagged, deliberately NOT changed (future
candidates): `--danger-border` 1.9/1.5/2.2, `--focus-ring` light 2.6 (black 4.5), and
the `btnSecondaryCls` outline (rides decorative `--border`).

## Anti-patterns found in the audit (do not reintroduce)

- `bg-background` on a field inside a dialog/card → visible "hole" in dark themes.
- Bare `border` → Tailwind gray-200 default, off-palette in dark themes.
- `border-danger` as a border color → that's the pale red *fill* token.
- `text-[7px]`…`text-[11px]` anywhere → below the 12px floor (exception:
  dense physical-geometry widgets — topology nodes, rack/switch port panels).
- 10px `uppercase tracking-wide text-faint` labels → the old RADIUS label
  style; unreadable in every theme. Now `labelStackedCls`.
- `` `${fieldCls}${err ? ' border-danger-border' : ''}` `` → color-utility race.
- `` `border-${tone}-border` `` → Tailwind JIT never generates it.

## Migration status

**Done (this change, branch `feat/ui-form-unification`):**

- `index.css`: `--faint` bumped to AA in all three themes; black-theme
  `--muted-foreground` #8b8b8b → #969696.
- `components/styles.ts`: new — the canonical constants above.
- `pages/Radius.tsx`: all 34 field usages → `fieldCls`/`fieldCompactCls`
  (6 duplicate local `inputCls` constants removed); 28 labels →
  `labelCls`/`labelStackedCls`; 25 status chips → `chip*Cls`; every caption
  and label raised to the 12px floor; bare borders → `border-border`;
  error border race → `fieldErrorCls` swap. Zero sub-12px text remains.
- `pages/Devices.tsx` (reference page): 9 fields → `fieldCls`/`fieldErrorCls`,
  13 labels → `labelCls`, 5 help lines → `helpCls`; plus 7 post-baseline
  leftover fixes (3 tiny pills, 2 banners → `bannerDangerCls`, bare-border
  error field → `fieldErrorCls` swap, faint header → `text-secondary`).
- **P1 batch (6 files, audit §6.1):** `components/IpCidrInput.tsx` (bare
  border + danger *fill* → tokens, transparent field), `pages/Security.tsx`
  (5 local `fieldCls` deleted; latent `w-48`-on-`w-full` width bug fixed),
  `pages/Files.tsx` (local `fieldCls` + 11px-faint `labelCls` deleted),
  `pages/Mail.tsx` (`inputCls`/`inputClsPlain` deleted),
  `pages/RuleBuilderDialog.tsx` (`inputCls`, `hintCls`, byte-identical
  duplicate `labelCls` deleted; 46 fields → `fieldCls`),
  `components/CaInvitesPanel.tsx` (`inputCls` deleted; buttons →
  `btnSecondaryCls`/`btnIconCls`). **13 local style constants removed in
  total**; zero unused imports introduced.

- **P2 batch (31 files, audit §6.2):** all 154 remaining `bg-background`
  field holes migrated — 111 onto `fieldCls`/`fieldCompactCls` (direct or
  composed), 9 conditional-error fields onto the `fieldErrorCls`/`fieldCls`
  swap (Dhcp, Dns), 43 conflicting-geometry shapes fixed in place (incl.
  Settings' `disabled:bg-background` hole and NRT's `border-danger` fill).
  Verification re-scan: zero control holes remain.
- **P3 batch (61 files, audit §6.3):** the 12px floor enforced — 224
  sub-12px strings (`text-[7px]`…`text-[11px]`) → `text-xs`. 26 strings in
  dense physical-geometry widgets (topology canvas nodes, VirtualSwitch /
  EnclosureTray port panels) are a documented exception (rule 6): zoom and
  `title` tooltips carry their readability. Re-scan: zero non-exception
  sub-12px strings remain.

- **P4 batch (18 files, audit §6.4):** old-style labels split by role —
  11 form-field labels (Backups ×10, BackupRestorePage) → `labelCls`;
  42 display-surface keys/section captions raised `text-faint` →
  `text-secondary` in place (compact uppercase style kept per rule 7);
  33 intentional remainders documented (table headers/legends/menu
  captions stay faint; 6 badges deferred to P5 chips; interactive/inline
  captions; topology/rack exceptions). Re-scan: every remaining
  D4-fingerprint string is an accounted role.

- **P5 batch (83 files, audit §6.5):** chips/banners/buttons normalized —
  75 chips → `chip*Cls` (`chipInfoCls` added to the manifest; the info tone
  had no constant), 115 solid-tone banners → `banner*Cls`, 434 buttons →
  `btn{Primary,Secondary,Icon}Cls`. The corrected scan showed the true
  button population is ~2× the audit's 233 (the old scanner truncated
  attribute blocks at `=>` in `onClick` expressions). Additive tokens are
  composed onto constants (rule 9). **Latent defect fixed:**
  `text-primary-fg` was never defined in `tailwind.config.js` — 14 compact
  primary buttons carried a dead class and inherited `--foreground`, which
  equals `--primary` (15 23 42) in the light theme: dark-on-dark text. All
  now render `text-white` via `btnPrimaryCls`. Kept families (dynamic-tone
  `clsx` maps, ghost borderless buttons, drag handles, `rounded-full`
  pills, fixed-size tiles, floating map controls, compact info strip) are
  listed in audit §6.5. All 6 badges deferred from P4 migrated.

- **P6 batch (2 files, audit §6.6):** polish complete — **migration done.** The audit's "10 no-`className`
  controls" were 7-of-10 JSDoc-comment matches; the true visible defects were 3 `Files` dismiss buttons
  (fixed per the banner-dismiss convention) and 1 raw-emerald `Firewall` notice (→ `bg-success/10
  text-success-fg`). 57 bare checkboxes/radios kept as app-wide convention (107/112 bare); 8 of 9 `dark:`
  variants kept as deliberate dark-theme adjustments (`dark:` is live — `useTheme` toggles `.dark` on
  `<html>`); Radius' "4 residual chips" were already consumed by P5. Devices' `rounded-full` tag pills
  kept (distinct family from the `rounded` status chips).

- **Decision batch (audit §6.7):** the three deferred design decisions, executed — `--border-strong`
  control-boundary token (3 themes, ≥3:1) + `border-strong` utility; 145 control borders swapped in
  43 files + both field constants; zero-use `btnDangerCls`/`cardCls` removed; `btnGhostCls` added
  and its 25-site ghost family migrated (9 files). `pillCls` deferred pending a census.

**Decisions (interview 2026-12-16 — all resolved):**

1. **Border-token 3:1 — targeted fix (done):** `--border-strong` for form-control boundaries;
   decorative `--border` unchanged; adjacent-boundary candidates flagged, not changed (audit §6.7).
2. **`btnDangerCls`/`cardCls` — removed** (leftovers rule; re-add on first consumer).
3. **`btnGhostCls` — done** (25 sites / 9 files); **`pillCls` — deferred** pending a census that
   separates text pills from decorative circles among the 152 `rounded-full` strings.