# Design Language Application Audit — whole webapp

Baseline: `feat/ui-form-unification` @ `3dcc885` · 2026-12-16 · Scope: `webapp/src` (129 `.tsx` files, tests excluded)
Companion document: [`DESIGN-LANGUAGE.md`](DESIGN-LANGUAGE.md) — the manifest itself (rules, control table, tokens).

## 1. Executive summary

| | |
|---|---|
| Files scanned | 129 |
| Form controls (`input`/`select`/`textarea`) | 567 (445 text-like, 112 checkbox/radio, 10 unstyled) |
| Files with controls | 74 |
| **Fully applied** (canonical constants, zero defects) | **2** — `Radius.tsx`, `Devices.tsx` (the reference pages) |
| Partial | 19 |
| Needs work | 90 |
| Clean, no controls | 18 |

**Headline defects (all quantified per file in §7):**

- **152 controls (27%) carry `bg-background` fills** — the "hole in the card" pattern the audit started from
- **90 bare-border class strings in 44 files** — Tailwind gray-200 fallback, off-palette in dark themes (incl. 1 shared component)
- **229 sub-12px text strings in 68 files** (`text-[7px]`…`text-[11px]`)
- **87 old-style labels** (`… uppercase tracking-wide text-faint`) in 30 files
- **8 duplicate local field-class constants** in 5 files (`Security` ×5, `Files`, `Mail`, `RuleBuilderDialog`, `CaInvitesPanel`)
- **547/567 controls (96%) have no themed placeholder**

The December token fix (`--faint`, `--muted-foreground` → AA in all three themes) already healed contrast for all
850+ remaining `text-faint` usages app-wide **without touching a single component** — what remains is *consistency*
debt, not readability emergency. Six prioritized batches (§6), ≈3.5–4 days of mechanical migration total.

## 2. Method

- **String-level scan** of every class-like literal in all 129 files — including `clsx(...)` arguments and ternary
  branches, not just plain `className="…"` attributes (Dhcp's bare borders hide inside `clsx()` calls).
- **Element-level extraction** of all 567 controls to measure surface fills (`bg-background` holes), border tokens,
  text sizes and placeholder theming per element.
- **Token-based border analysis**: a bare `border` is flagged only when no `border-<color>` token is present in the
  same class string (width tokens like `border-b` excluded). *Note: an earlier element-attributed bare-border count
  (19) suffered window-bleed artifacts; the string-level counts in this report are authoritative.*
- **Constant resolution**: local `const xxxCls = '…'` definitions and imported manifest constants are resolved before
  judging sizes, so `className={fieldCls}` is not miscounted as unsized.
- Chip/banner counts use corrected tone-fill patterns (slashed `bg-*/15` chip fills excluded from banner matches).
- Cross-checked against the build: `tsc` clean, vitest 165/165, `vite build` OK; themed `placeholder:text-faint` and
  `focus:border-focus-ring` confirmed present in emitted CSS (JIT picks up the manifest constants).

## 3. Already compliant — no change needed

- **Tokens** (after `3dcc885`): `--faint` and `--muted-foreground` meet WCAG AA on card surfaces in light, black and
  slate themes; the text ladder `foreground > secondary > muted-foreground > faint` is ordered in every theme.
- **Shared chrome components**: `DialogShell`, `DataTable`, `Layout`, `StatusBadge`, `OptionForm`, `SchemaForm`,
  `ChipInput` — **zero true bare-border strings**, fully token-driven; `StatusBadge` already at `text-xs`.
- **`color-scheme: light/dark` is set** in `index.css` — unstyled form controls render with the correct scheme, so
  fields without explicit backgrounds do **not** turn white in dark themes (this downgrades the severity of the
  "no bg class" pattern; the explicit `bg-background` fills remain defects).
- **`Radius.tsx` + `Devices.tsx`**: fully migrated reference implementations (34+9 fields, 28+13 labels, 25 chips,
  12px floor, token borders, themed placeholders, focus rings).

## 4. Defect catalog (ordered by impact)

| # | Defect | Count | Rule | Fix |
|---|---|---|---|---|
| D1 | `bg-background` fills on fields (holes in card/dialog surfaces) | 152 controls / ~45 files | 2 | → `fieldCls` (`bg-transparent`) |
| D2 | Bare-border class strings (gray-200 fallback) | 90 strings / 44 files | 3 | → `border-border`; error states → `fieldErrorCls` |
| D3 | Sub-12px text (`text-[7..11]px`) | 229 strings / 68 files | 6 | → `text-xs`; 9–10px chips → `chip*Cls` |
| D4 | Old-style labels (`uppercase tracking-wide text-faint`) | 87 / 30 files | 6+7 | → `labelCls` / `labelStackedCls` |
| D5 | Duplicate local field constants | 8 defs / 5 files | 1 | delete, import manifest |
| D6 | No themed placeholder | 547 / 567 controls (96%) | 2 | resolved by D1 migration (`fieldCls` includes `placeholder:text-faint`) |
| D7 | Inline chip strings (not `chip*Cls`) | 42 / 21 files | 8 | → `chip*Cls` |
| D8 | Inline banner strings (not `banner*Cls`) | 195 / 57 files | 8 | → `banner*Cls` (visually consistent already — consistency debt, not a bug) |
| D9 | Text-like controls without explicit text size (inherit 16px vs canonical 14px) | 97 / 445 | — | resolved by D1 migration; remainder gets `text-sm` |
| D10 | `IpCidrInput.tsx:58` — bare border **and** `border-danger` (fill token) on a shared component | 1 | 3+4 | → `fieldCls` / `fieldErrorCls` |
| D11 | Misc: 3 opacity-modified text colors (`Containers`), 10 `dark:` variants (5 in `Containers` — review), 10 controls with no `className` (`Mail` 3, `ClockSyncDialog` 2, `ScheduleDialog` 2, `Storage`, `Shares`, `PluginCatalogPicker`) | ~25 | 7+8 | review / style explicitly |

**Representative examples (file:line):**

- D1: `CreateAppPage.tsx:770`, `Dhcp.tsx:307/315/411/415/522/530/538` (also D2 — double defect inside `clsx()`),
  `Vms.tsx` ×14, `DocumentedNetworks.tsx` ×13, `Backups.tsx` ×11
- D2: `CaInvitesPanel.tsx:212` (old Radius-style `inputCls`: `border bg-background … text-xs`), `Dhcp.tsx:1134`
  (notice panel), `IpCidrInput.tsx:58` (shared)
- D3: `CaInvitesPanel.tsx:37` (`text-[10px]` chip with dynamic `${cls}`), `:61` (`text-[11px]` mono),
  `topology/HubNode.tsx` ×9 (SVG canvas labels — **review before bulk change**, may be intentional)
- D4: `Backups.tsx:129`, `diagnostics/DiagnosticResult.tsx` ×7, `RuleBuilderDialog.tsx` ×6, `MetricView.tsx` ×6
- D5: `Security.tsx:69/89/111/129/156` (five near-canonical `fieldCls` copies — `border-border` ✓ but
  `bg-background` ✗ and no placeholder theming), `Files.tsx:139`, `Mail.tsx:204`, `RuleBuilderDialog.tsx:188`,
  `CaInvitesPanel.tsx:212`

## 5. Area scorecard

| Area | Files | w/ controls | Controls | Holes (D1) | Bare borders (D2) | Sub-12px (D3) | Old labels (D4) | Inline chips (D7) | Inline banners (D8) |
|---|---|---|---|---|---|---|---|---|---|
| Access & Security | 12 | 11 | 114 | 16 | 13 | 36 | 15 | 15 | 27 |
| Devices & Network | 22 | 19 | 130 | 52 | 20 | 55 | 8 | 13 | 27 |
| Compute & Storage | 11 | 11 | 98 | 68 | 21 | 37 | 19 | 1 | 73 |
| Operations & Automation | 20 | 19 | 157 | 12 | 21 | 43 | 16 | 9 | 38 |
| Platform & Shell | 14 | 6 | 16 | 2 | 3 | 11 | 16 | 1 | 5 |
| Other | 50 | 8 | 52 | 2 | 12 | 47 | 13 | 3 | 25 |
| **Total** | **129** | **74** | **567** | **152** | **90** | **229** | **87** | **42** | **195** |

Reading: **Compute & Storage** is the worst area for field holes (68 of 98 controls — the `CreateAppPage`/`CreateVmPage`/
`Backups` wizards all use the `bg-background` pattern). **Devices & Network** follows (52). **Operations & Automation**
has the most bare-border strings (12 files affected). **Platform & Shell** is essentially clean (the chrome components
were already token-driven).
## 6. Migration batches (priority order)

| Batch | Scope | Files | Est. | Kills |
|---|---|---|---|---|
| **P1 — Shared + near-canonical** | `IpCidrInput:58` (bare border + `border-danger` fill), `Security.tsx` (5 local consts → import `fieldCls`, 3 holes), `Files.tsx` (1 const → `fieldCompactCls`), `Mail.tsx` (hole, keeps `font-mono` via composition), `RuleBuilderDialog.tsx` (delete `inputCls`, 42 unsized fields), `CaInvitesPanel.tsx` (bare border + hole + 17 tiny + dynamic-`${cls}` chip) | 6 | 0.5 d | D5, D10, part of D1/D2/D3/D9 — highest leverage per hour |
| **P2 — Field holes** | 152 `bg-background` controls → `fieldCls`/`fieldCompactCls`: `CreateAppPage` 19, `Dhcp` 17 (+ its 7 bare borders + notice), `Vms` 14, `DocumentedNetworks` 13, `Backups` 11, `CreateVmPage` 9, both import pages 14, notification tabs 12, `Shares` 5, remainder | ~30 | 1 d | D1, D6, most of D9 |
| **P3 — 12px floor** | 229 sub-12px strings → `text-xs`; 9–10px chips → `chip*Cls`: `CaInvitesPanel` 17, `Containers` 12, `Certificates` 12, `Wifi` 10, `topology/HubNode` 9 (**SVG labels — review first**), `Time` 8, `DocumentedHosts` 8, `Files` 8, remainder | ~65 | 1 d | D3, part of D7 |
| **P4 — Labels** | 87 old-style labels → `labelCls`/`labelStackedCls`: `Backups` 14, `DiagnosticResult` 7, `RuleBuilderDialog` 6, `MetricView` 6, `Security`/`NetworkRolloutPage`/`Certificates` 4 each, remainder | ~28 | 0.5 d | D4 |
| **P5 — Chips, banners, buttons** | 42 inline chips → `chip*Cls`; 195 inline banners → `banner*Cls`; app-wide button normalization → `btn*Cls` (clears remaining bare-border buttons) | ~70 | 1 d | D7, D8, part of D2 |
| **P6 — Polish** | 10 no-`className` controls styled explicitly; 3 opacity text colors (`Containers`); 10 `dark:` variants reviewed; `Radius.tsx` 4 remaining inline 12px chips → `chip*Cls` | ~8 | 0.25 d | D11 |

**Total ≈ 3.5–4 days** of mechanical migration. Alternative slicing: one pass per *area* (§5) touching every defect
class at once — same work, different order. P1 should go first regardless: it fixes the only shared-component defect
(`IpCidrInput`) and deletes 8 duplicate constants.

### 6.1 P1 status — ✅ executed 2026-12-16 (commit `9222f7d`)

All six P1 files migrated; gates green (tsc clean · vitest 24 files/165 tests · `npm run build` OK). Diff: 7 files,
+124/−134 (net −10 — the manifest absorbed the duplication).

| File | What changed |
|---|---|
| `IpCidrInput.tsx` | field: `bg-transparent` added, error state `border-danger` → `border-danger-border` (fill → border token, rule 5); `/24` select de-holed |
| `Security.tsx` | **5× local `fieldCls` deleted** → canonical import (de-holed ×5 use sites); 3 toolbar selects → `fieldCompactCls`; 4 mono textareas: conflicting `text-xs`-on-`text-sm` override dropped; severity select: **latent width bug fixed** — `w-48` composed onto `w-full` never applied (CSS order); now wrapped in a `w-48` div |
| `Files.tsx` | local `fieldCls` + old-style 11px-faint `labelCls` deleted → canonical imports (labels upgrade to `text-sm text-secondary`); 2 toolbar controls de-holed in place (keep intentional `text-secondary`) |
| `Mail.tsx` | `inputCls` + `inputClsPlain` deleted → `fieldCls` / `` `${fieldCls} font-mono` `` (14 use sites); DeviceSelect + domain select de-holed; toolbar filter de-holed in place |
| `RuleBuilderDialog.tsx` | `inputCls`, `hintCls` (≡ `helpCls`), and a **byte-identical duplicate `labelCls`** (52 uses) deleted → canonical imports; 46 fields → `fieldCls`; redundant `disabled:opacity-50` compositions dropped (already in `fieldCls`); 21 hint paragraphs → `helpCls` |
| `CaInvitesPanel.tsx` | `inputCls` (bare border + hole) deleted → `fieldCompactCls` ×5; 2 icon buttons → `btnIconCls`; 3 secondary buttons → `btnSecondaryCls`; 3 surfaces → `border-border`; `Certificate *` label → `labelCls` |

**Leftover removal tally: 13 local style constants deleted** (plan estimated 8 — execution found 5 more: RuleBuilder's
duplicate `labelCls`/`hintCls`, CaInvites' `inputCls`, Files' `labelCls`, Mail's `inputClsPlain`), plus 3 redundant
`disabled:` compositions, 5 conflicting size overrides, and 1 dead `w-48`. Zero unused imports introduced (verified).
Deferred as planned: CaInvites' 17 sub-12px strings (P3) and dynamic `${cls}` chip (P5).

**Manifest export usage after P1** (for the strict-zero-dead-code policy): all exports used **except** `btnPrimaryCls`,
`btnDangerCls`, `cardCls`, `bannerWarning/Success/InfoCls` — these are the documented button/banner API reserved for
P5 (~70 files) and P2 cards; they are consumed the moment those batches land. Remove-on-demand is also an option.

### 6.2 P2 status — ✅ executed 2026-12-16 (commit `3c14de8`)

**154/154 `bg-background` field holes migrated across 31 files** (verification re-scan: 0 remaining control holes).
Diff: 31 files, +175/−158. Gates green: tsc 0 errors · vitest 24/165 · build OK. 21 files gained a `styles` import;
10 were in-place-only.

| Migration | Count |
|---|---|
| → `fieldCls` (direct) | 44 |
| → `` `${fieldCls} font-mono` `` / `mb-2` / `mb-3` / `mt-1` compositions | 31 |
| → `fieldCompactCls` (direct) | 16 |
| → `` `${fieldCompactCls} w-56/w-72/w-full/max-w-[180px]/mt-2` `` compositions | 11 |
| → `fieldErrorCls`/`fieldCls` clsx swaps (Dhcp ×7, Dns ×2) | 9 |
| In-place token fixes (conflicting shapes) | 43 |

**In-place fixes** — shapes that race the canonical chassis keep their geometry, tokens get fixed:

- `Settings.tsx` ×8: `bg-card` fields → `bg-transparent`; **`disabled:bg-background` (disabled-state hole) →
  `disabled:opacity-50`**.
- `NotificationRulesTab.tsx`: ×2 regex fields `border-danger` **fill** → `border-danger-border` (rule 5) + de-holed;
  ×2 mono `text-xs` fields de-holed (size floor is P3).
- `Workers.tsx` ×4: fields with **no background** + `disabled:bg-background` → `` `${fieldCls} mt-1` ``.
- Micro/geometry shapes (bg→transparent only): CreateAppPage icon-padded (pl-6/pl-7) + px-1.5/w-24/w-40/flex-1 micros,
  DocumentedNetworks inline editors (px-1.5/w-14/min-w-[220px]), CreateVmPage flex-1 mono, Firewall `w-64`,
  ScheduleDialog `w-24`, Secrets `text-muted-foreground`, NetworkRollout/Services `rounded` (≠ `rounded-md`),
  PolicyEditor `py-1.5`, big textareas (`h-[46vh]`/`h-[50vh]`/`p-3`), DataTable/ContainerLogs/FileBrowser/
  PluginCatalogPicker micro-fields.
- `Containers.tsx:629` keeps its intentional `border-accent-sky-border` changed-highlight; hole removed only.

**Leftover hygiene:** two unused style imports introduced by the migration were removed (NRT `fieldErrorCls`,
Containers both) — verified zero unused imports app-wide.

### 6.3 P3 status — ✅ executed 2026-12-16 (commit `1d81a6b`)

**12px floor enforced: 224 sub-12px strings → `text-xs` across 61 files** (re-scan inventory found 250 in 70 files —
the audit baseline of 229/68 undercounted strings inside `clsx`/template contexts; the re-scan is authoritative).
Diff: 63 files. Gates green: tsc 0 errors · vitest 24/165 · build OK.

By value: `text-[10px]` ×119-ish, `text-[11px]` ×108-ish, `text-[9px]`, `text-[8px]`, `text-[7px]` — all → `text-xs`
(compositions kept: `leading-none/tight`, `uppercase`, `tracking-*` ride along untouched).

**Documented exception — 26 strings in dense physical-geometry widgets** (manifest rule 6 now carries the clause):

- `components/topology/*` (20): canvas node labels (HubNode 7–10px incl. SW/AP micro-badges, DeviceNode, HostNode,
  SegmentNode, RemoteNode, TrafficBadge, TrunkEdge edge tooltip). Node/port geometry is fixed in design space;
  raising type breaks physical proportions. Readability via canvas zoom + `title` tooltips.
- `components/VirtualSwitch.tsx` (3) + `components/EnclosureTray.tsx` (3): rack/switch port panels — same rationale.

Page-level UI inside those areas was still raised (Topology.tsx legend/captions ×4, WorldTrafficMap legend card ×1) —
only strings inside node/port geometry are exempt.

### 6.4 P4 status — ✅ executed 2026-12-16 (commit `70dbf7f`)

**Old-style labels (`uppercase tracking-wide text-faint`) split by element role — 53 migrated across 18 files**
(re-scan inventory: 86 hits / 29 files; audit baseline 87/30 — the delta were labels P1 had already migrated).
Diff: 18 files. Gates green: tsc 0 errors · vitest 24/165 · build OK.

| Bucket | Count | Treatment |
|---|---|---|
| **L — form-field labels** | 11 | → `labelCls` wholesale (Backups ×10, BackupRestorePage ×1; all `<label class="block">`+span+input — exact canonical structure). Imports added/extended. |
| **S — display-surface keys** | 42 | In-place `text-faint` → `text-secondary` (rule 7), compact `text-xs uppercase tracking-wide` style kept: `dt` keys (MyAccount ×3, CredentialPolicies ×3, DiagnosticResult), metric labels (MetricCell ×2, MetricView ×5), panel/dialog section captions (Plans ×3, Plugins ×2, Security ×2, DeviceDetail, DiagnosticRunDetail, Automations, BackupRestorePage, NRT preview, NetworkRolloutPage ×3, RuleBuilderDialog h3 ×2), dense rollout row labels (NetworkRolloutPage ×2 truncate), Certificates keys ×3, Backups toolbar labels ×4. |
| **K — table headers** | 15 | Kept faint: `tr`/`thead` header rows + captions (DataTable ×2, NRT legends ×2, ThemeToggle menu captions ×2, MetricView, DiagnosticResult ×4, DeviceDetail ×2, OnboardingPage, Certificates) — the shared DataTable quiet-caption pattern; AA-compliant post token-bump. |
| **B — badges** | 6 | Deferred to P5 (`chip*Cls`): Automations source pill, Security ×2, Updates ×3. |
| **I — interactive/inline** | 7 | Kept: RuleBuilder summary toggles ×2 (faint + `hover:text-secondary` affordance), "Add:" inline prefixes ×2, Login "or" separator, Files "tags:" caption, Containers "custom" marker. |
| **X — exceptions** | 5 | Topology/rack widgets (HubNode ×2, SegmentNode, EnclosureTray, VirtualSwitch) — P3 rule 6. |

All 25 replacement ops ran full-attribute-string with count assertions (0 mismatches); post-scan remainder = 33,
each line accounted for by K/B/I/X.

### 6.5 P5 status — ✅ executed 2026-12-16 (working tree, uncommitted)

**Chips, banners, buttons normalized onto the manifest.** All replacements were content-based with per-file count
assertions; gates green (tsc 0 errors · vitest 24 files/165 tests · build ✓ 3.9s). Diff: 85 files (83 source +
2 docs), +743/−638.

| Family | Migrated | Files | Notes |
|---|---|---|---|
| **Chips (D7)** | 75 | 22 | tone chassis → `chip{Neutral,Success,Danger,Warning,Info}Cls`. **`chipInfoCls` added to the manifest** — the info tone had no constant. Non-chassis prefix tokens (margins, `inline-flex`, `gap-*`, `break-all`, `shrink-0`) and a `hover:opacity-80` affordance are composed onto the constant (rule 9). All 6 badges deferred from P4 (Automations ×1, Security ×2, Updates ×3) migrated. |
| **Banners (D8)** | 115 | 47 | solid-tone chassis → `banner{Danger,Warning,Success,Info}Cls`; margin prefixes and a `font-mono` suffix composed. Audit baseline was 195 — the remainder are dynamic-tone `clsx` strips, dialog header strips (`border-b`/`justify-between`), soft `/5`–`/10` panels, and `p-3`/`py-1.5` geometry variants (kept, below). |
| **Buttons (D2 tail)** | 434 | ~75 | primary/secondary/icon chassis → `btn{Primary,Secondary,Icon}Cls`; `w-full`/`justify-center`/margin prefixes composed. The corrected scan found the true button population is **~2× the audit's 233**: the original tag scanner truncated attribute blocks at the `>` in `onClick={() => …}` arrows, so any button with a handler before `className` was invisible to inventory. File-truth replacement (exact full-string match, all four attr forms) closed the gap. |

**Latent contrast defect fixed:** `text-primary-fg` was never defined in `tailwind.config.js` — 14 compact primary
buttons (`text-xs … text-primary-fg hover:opacity-90`) carried a dead class, inherited `--foreground`, and in the
light theme `--foreground` **equals** `--primary` (15 23 42): dark-on-dark text. All now render `text-white` via
`btnPrimaryCls` (AA per the manifest's measured table).

**Kept families (documented exceptions — no manifest chassis, tokens already canonical):**
- dynamic-tone maps: `clsx`/`${}` conditional banners & buttons (`dangerous ? … : …`, `isReadOnly ? …`) — a static
  chassis cannot express a runtime tone without a rule-5 race;
- ~~ghost borderless buttons~~ — **migrated 2026-12-16 (§6.7):** `btnGhostCls` added; the exact
  chassis matched at 25 sites (9 files). The "~30" estimate included icon-button lookalikes
  (h-6 w-6 squares, danger-hover variants), which stay ad-hoc;
- danger-hover icon buttons (`hover:bg-danger hover:text-danger-fg`), drag handles (`cursor-grab` + `touch-none`),
  fixed-size `h-6 w-6`/`h-8 w-8` tiles, floating `bg-card/95` map controls, `bg-card` chips, pulse indicators
  (loading bars, tab dots), `rounded-full` pills, `font-mono`/bordered chips, accent chips, link-style buttons
  (`text-primary hover:underline`), `hover:bg-white/10` surface buttons, inline mini-buttons, and the Plans.tsx
  compact info strip (`px-3 py-1.5 text-xs` — banner geometry without `py-2`/`text-sm`).

**Manifest usage after P5:** `btnPrimaryCls` 225 · `btnSecondaryCls` 190 · `btnIconCls` 135 · `bannerDangerCls` 121 ·
`bannerSuccessCls` 34 · `bannerWarningCls` 23 · `bannerInfoCls` 6 · `chipNeutralCls` 54 · `chipSuccessCls` 30 ·
`chipWarningCls` 27 · `chipDangerCls` 23 · `chipInfoCls` 11 · `chipPrimaryCls` 2. **Zero-use remainders:
`btnDangerCls`, `cardCls`** — complete-family API with no consumer yet; flagged for a keep/remove decision
(the leftovers rule says remove; the API-completeness view says keep until the first consumer exists).

### 6.6 P6 status — ✅ executed 2026-12-16 (working tree, uncommitted)

**Scope re-census first (two scanner corrections).** The audit's "10 controls with no `className`" turned
out to be mostly false positives: the tag scan matched JSX-shaped text inside JSDoc comments
(`Containers:2474` ×2 "nested `<button>` inside a `<button>` is invalid", `PluginCatalogPicker:38`,
`ClockSyncDialog:22/29`, `ScheduleDialog:30/39`, `Secrets:451`, `PluginAssignmentBuilder:416` — 7 of the
10). A first re-scan parser also carried an absolute-position bug (`match(src, pos).end()` is already
absolute; adding `pos` on top produced garbage attrs slices — 99 phantom hits until a spot-check against
known-styled tags caught it). The corrected quote/brace/paren-aware parser + per-hit manual verification
gives the true unstyled population:

- **54 checkboxes + 3 radios — kept as convention.** Bare is the app-wide norm: 107 of 112 checkbox/radio
  inputs carry no `className` (the 5 styled ones are incidental `mt-0.5` alignment tweaks). UA rendering +
  `color-scheme` keeps them legible in all three themes. `accent-*` unification would be a visual-redesign
  decision, not a migration.
- **1 hidden file input** (`Settings:647`, `hidden` attribute) — intentional.
- **3 visible dismiss buttons (`Files:158/754/760`)** — the only true defect: bare X-icon buttons inside
  danger/success banners. Fixed per app convention (`Containers:2355` opacity affordance + `Secrets:567`
  explicit tone fg): `rounded p-0.5 text-{tone}-fg opacity-70 hover:opacity-100`.
- **datetime-local / password / select hits** — all comment matches; the real instances already carry
  `field*Cls`.

**Opacity text colors (3 — `Containers` STATE_STYLES `dark:text-foreground/85`): kept.** `dark:` is live
(`darkMode: 'class'`; `useTheme.ts:41` toggles `.dark` on `<html>`). The override lifts black-theme chip
contrast from ≈3.9:1 (secondary-on-muted) to ≈5.6:1 (foreground/85); redundant-but-harmless on slate
(≈9.6:1). Deliberate scoped contrast fix — a global `--secondary` change would ripple everywhere.

**`dark:` variants (9 total; audit said 10): reviewed — 8 kept, 1 fixed.**

- 5× row-header `bg-accent-sky/40 dark:bg-muted/70` (`Containers:1260`, `Updates:879`, `Storage:918`,
  `Vms:236`, `Workers:316`) — kept: the accent-sky token goes dark in dark themes (32 63 77 / 8 47 73),
  so /40 is unreadable as a header row; `dark:bg-muted/70` is the deliberate dark-theme stand-in.
- 1× `Firewall:1001` `bg-emerald-500/10 text-emerald-700 dark:text-emerald-300` — **fixed**: raw-palette
  violation → `bg-success/10 text-success-fg`. The token fg is theme-aware (dark green on light tint,
  light green on dark tint) and matches the sibling error branch's `bg-danger/10 text-danger-fg` shape.

**Radius' 4 residual chips: already consumed by P5.** Every badge site in `Radius.tsx` uses `chip*Cls`;
no `rounded-full` or `text-[11/12px]` strings remain. The audit's P6 row was stale on this item.

**Devices `rounded-full` pills (5 — the §7 note deferred them to P6): kept.** Chips are `rounded` +
uppercase + semibold (status chips); these are `rounded-full` + `font-medium` + capitalize (tag pills) —
a distinct shape family, internally consistent. App-wide `rounded-full` census: 152 strings mixing text
pills with decorative circles (avatars, toggle knobs, spinners); a `pillCls` unification is a separate
design decision (still open; `btnGhostCls` has since been added — §6.7).

Gates green (tsc 0 errors · vitest 24 files/165 tests · build ✓ 4.0s). Diff: 2 files, +4/−4 — the P6
estimate (~8 files) is superseded. §8 caveat 6 corrected.

### 6.7 Decision batch — ✅ executed 2026-12-16 (working tree, uncommitted)

The three deferred design decisions (interview, 2026-12-16), executed as one batch.

**1. Border-token 3:1 — targeted fix.** A new `--border-strong` token gives form-control
boundaries ≥3:1 against both `--card` and `--background` in every theme, while the decorative
`--border` (card/section separators) stays subtle:

| Theme | `--border-strong` | vs card | vs background |
|---|---|---|---|
| Light | `100 116 139` (slate-500) | 4.76:1 | 4.55:1 |
| Black | `122 122 122` (neutral) | 3.57:1 | 4.14:1 |
| Slate | `100 116 139` (slate-500) | 3.75:1 | 4.24:1 |

(Before: `--border` 1.23 / 1.60 / 1.72 on card. Hue-matched per theme — the black theme is fully
neutral so it gets a neutral gray; slate-500 only reached 3.22 there.) Tailwind key `strong` →
class `border-strong` (verified present in the built CSS). Applied to: `fieldCls`,
`fieldCompactCls`, and **145 hand-written control borders in 43 files** (input/select/textarea
only — a same-length `border-border`→`border-strong` swap inside scanned tag spans; buttons,
cards, and separators untouched). `fieldErrorCls` keeps `border-danger-border` (tone token).

**Measured, flagged, NOT changed** (adjacent boundary tokens outside the decision's scope):
`--danger-border` 1.90 / 1.51 / 2.15 on card; `--focus-ring` light 2.56 (black 4.49);
`btnSecondaryCls`'s outline rides decorative `--border`. Each is a future contrast candidate.

**2. `btnDangerCls` / `cardCls` — removed** (zero-use confirmed by grep; leftovers rule).
Re-add on first consumer.

**3. `btnGhostCls` — added and migrated.** The §6.5 ghost family (`rounded-md px-3 py-1.5
text-sm text-secondary hover:bg-muted`) matched **exactly at 25 sites in 9 files** — the audit's
"~30" estimate included icon-button lookalikes (h-6 w-6 squares, danger-hover variants), which
stay ad-hoc. All 25 sites → `className={btnGhostCls}` + import. **`pillCls` deferred** pending a
census separating text pills from decorative circles among the 152 `rounded-full` strings.

Gates green (tsc 0 · vitest 24 files/165 tests — a first run showed load-flake timeouts in
untouched test files; all 4 pass in isolation and the suite is green at `--maxWorkers=2` ·
build ✓; `.border-strong` verified in `dist/assets/*.css`).

### 6.8 Post-merge defect batch — ✅ executed 2026-12-16 (branch `fix/webapp-design-defects`, base `09a01fb`)

A violation scan of merge `d311c71` (PR #257) found **zero newly-introduced violations**
(all `bg-background` counts went down or held; bare-`border` and sub-12px hits were doc
comments / `fieldBase` by design) — but it surfaced **pre-existing defects on main** that
the migration's literal `className=`-attribute scans missed: class strings hiding behind
local `const` definitions.

**1. Dead token `text-primary-fg` ×2.** Light theme has `--primary` = `--foreground` =
`15 23 42`, so `bg-primary text-primary-fg` = navy-on-navy (invisible label). P5 fixed 14
of the family; these two carried different chassis strings and slipped through:
- `Radius.tsx:3198` filled primary CTA → `{btnPrimaryCls}` (constant already imported;
  `bg-primary text-white hover:bg-primary-hover`).
- `Vms.tsx:691` selected dtype tab → `text-white` (matches the `btnPrimaryCls` pairing;
  white on `--primary` passes AA in all three themes).

**2. `bg-background` field holes ×3 constants / 8 controls.** P2's "zero remain" was an
attribute-scoped census; constant-hidden field chassis escaped it:
- `Diagnostics.tsx:28` `selectClass` → 3 filter selects (also gained the missing
  `focus:border-focus-ring focus:outline-none`).
- `DeviceDiagnosticsSection.tsx:314` `inputClass` → 3 inputs.
- `TimeRangeFilter.tsx:137` `fieldCls` → preset select + 2 `datetime-local` inputs;
  **shared component** — every filter bar using it was affected.

Fix: `bg-background` → `bg-transparent`, `border-border` → `border-strong`, focus ring
added where missing. Filter-bar geometry (`px-2.5 py-1.5`) kept per the Logs/Flows
precedent; consolidating these constants onto `fieldCls` (`py-2`) is deferred as a
geometry decision.

**Sweep scope:** all 75 non-hover `bg-background` literals on main were triaged — the
remaining ~70 are surface conventions (recessed wizard panels, sticky `thead` needing
opacity, page shells, the log console, badges, topology nodes), not field holes.
`PluginAssignmentBuilder:105` (`<li>` drag card) verified as a surface.

**Lesson (recorded in skill):** class-string censuses must scan string-literal assignments
(`const xClass = '…'`) and trace usage to elements — not just `className=` attributes.

Gates green (tsc 0 · vitest 25 files/173 tests at `--maxWorkers=2` · build ✓).

## 7. Per-file appendix

Verdicts: ✅ applied = manifest constants + zero defects · 🟡 partial = controls present, only consistency debt ·
🔴 needs work = at least one hard defect (D1–D5) · 🟢 clean = no controls, no defects. Columns: controls · const uses ·
holes · bare-border strings · sub-12px · old labels · chips · banners (chips/banners are pattern-based, ±).

### Access & Security

| File | Ctrl | Consts | Holes | Bare | Tiny | OldLbl | Chips | Bann | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| `components/CaInvitesPanel.tsx` | 6 | – | – | 9 | 17 | – | 2 | – | 🔴 |
| `pages/Security.tsx` | 19 | 21 | 3 | – | 7 | 4 | 3 | 6 | 🔴 |
| `components/NotificationRulesTab.tsx` | 14 | – | 6 | 2 | – | 3 | – | – | 🔴 |
| `pages/Certificates.tsx` | – | – | – | 1 | 12 | 4 | 4 | – | 🔴 |
| `components/NotificationChannelsTab.tsx` | 9 | – | 6 | – | – | – | – | – | 🔴 |
| `pages/Radius.tsx` | 36 | 100 | – | – | – | – | 4 | 10 | ✅ |
| `pages/MyAccount.tsx` | 2 | – | – | – | – | 3 | – | 2 | 🔴 |
| `pages/Tokens.tsx` | 6 | – | 1 | – | – | – | 2 | 3 | 🔴 |
| `pages/Notifications.tsx` | 6 | – | – | 1 | – | – | – | – | 🔴 |
| `pages/Login.tsx` | 5 | – | – | – | – | 1 | – | 2 | 🔴 |
| `pages/Users.tsx` | 8 | – | – | – | – | – | – | 3 | 🟡 |
| `pages/Roles.tsx` | 3 | – | – | – | – | – | – | 1 | 🟡 |

### Devices & Network

| File | Ctrl | Consts | Holes | Bare | Tiny | OldLbl | Chips | Bann | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| `pages/Dhcp.tsx` | 17 | – | 17 | 8 | 2 | – | – | 4 | 🔴 |
| `pages/DocumentedNetworks.tsx` | 17 | – | 13 | – | 3 | – | 2 | 2 | 🔴 |
| `pages/DocumentedHostImportPage.tsx` | 13 | – | 7 | – | 5 | – | – | 1 | 🔴 |
| `pages/DocumentedNetworkImportPage.tsx` | 11 | – | 7 | – | 2 | – | – | 1 | 🔴 |
| `pages/NetworkRolloutPage.tsx` | 14 | – | 2 | 2 | 3 | 4 | – | 1 | 🔴 |
| `pages/Dns.tsx` | 2 | – | 2 | 3 | 2 | – | 2 | 4 | 🔴 |
| `pages/DocumentedHosts.tsx` | 14 | – | 2 | 1 | 8 | – | 2 | 2 | 🔴 |
| `pages/DeviceDetail.tsx` | 2 | – | – | 2 | 2 | 3 | – | 5 | 🔴 |
| `pages/Wifi.tsx` | – | – | – | – | 10 | – | 3 | – | 🔴 |
| `pages/Devices.tsx` | 11 | 28 | – | – | – | – | 1 | – | ✅ |
| `components/IpCidrInput.tsx` | 2 | – | 1 | 1 | – | – | – | – | 🔴 |
| `pages/DeviceConfig.tsx` | 1 | – | – | 1 | 2 | – | 1 | 2 | 🔴 |
| `pages/Flows.tsx` | 4 | – | – | – | 4 | – | 2 | – | 🔴 |
| `pages/Firewall.tsx` | 3 | – | 1 | – | 2 | – | – | – | 🔴 |
| `pages/FirewallEvents.tsx` | 2 | – | – | 1 | 1 | – | – | – | 🔴 |
| `pages/Topology.tsx` | 7 | – | – | – | 3 | – | – | – | 🔴 |
| `pages/Layers.tsx` | 4 | – | – | – | 2 | – | – | 1 | 🔴 |
| `components/WorldTrafficMap.tsx` | 3 | – | – | – | 1 | – | – | – | 🔴 |
| `components/DeviceActionsCell.tsx` | – | – | – | – | – | – | – | 1 | 🟡 |
| `components/DeviceScopeEditor.tsx` | 2 | – | – | – | – | – | – | – | 🟡 |
| `components/ExtendSessionDialog.tsx` | 1 | – | – | – | – | – | – | 1 | 🟡 |

### Compute & Storage

| File | Ctrl | Consts | Holes | Bare | Tiny | OldLbl | Chips | Bann | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| `pages/Backups.tsx` | 16 | – | 11 | 3 | 7 | 14 | 1 | 4 | 🔴 |
| `pages/CreateAppPage.tsx` | 19 | – | 19 | 3 | 4 | – | – | 4 | 🔴 |
| `pages/Vms.tsx` | 18 | – | 14 | 3 | 3 | – | – | 17 | 🔴 |
| `pages/Containers.tsx` | 3 | – | 3 | 5 | 12 | 1 | – | 16 | 🔴 |
| `pages/Files.tsx` | 17 | 26 | 2 | 5 | 8 | 2 | – | 6 | 🔴 |
| `pages/CreateVmPage.tsx` | 9 | – | 9 | – | – | – | – | 4 | 🔴 |
| `pages/Shares.tsx` | 6 | – | 5 | 1 | 1 | – | – | 6 | 🔴 |
| `pages/Storage.tsx` | 3 | – | 2 | 1 | 1 | – | – | 9 | 🔴 |
| `pages/BackupRestorePage.tsx` | 4 | – | 1 | – | – | 2 | – | 4 | 🔴 |
| `components/ContainerLogs.tsx` | 1 | – | 1 | – | 1 | – | – | 2 | 🔴 |
| `components/FileBrowserDialog.tsx` | 2 | – | 1 | – | – | – | – | 1 | 🔴 |

### Operations & Automation

| File | Ctrl | Consts | Holes | Bare | Tiny | OldLbl | Chips | Bann | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| `pages/Mail.tsx` | 26 | – | 3 | 1 | 6 | – | – | 12 | 🔴 |
| `pages/OnboardingPage.tsx` | 14 | – | 2 | 4 | – | 1 | 2 | 3 | 🔴 |
| `pages/RuleBuilderDialog.tsx` | 58 | 54 | – | 2 | 2 | 6 | – | 1 | 🔴 |
| `pages/Updates.tsx` | 1 | – | – | 1 | 3 | 3 | 3 | – | 🔴 |
| `components/PluginCatalogPicker.tsx` | 2 | – | 1 | 3 | 1 | – | – | – | 🔴 |
| `pages/PlanDetail.tsx` | 8 | – | – | – | 6 | 1 | 2 | 9 | 🔴 |
| `pages/Plans.tsx` | 5 | – | – | 1 | 3 | 3 | – | 5 | 🔴 |
| `components/ScheduleDialog.tsx` | 5 | – | 2 | 2 | – | – | – | 1 | 🔴 |
| `pages/Services.tsx` | 2 | – | 2 | 1 | – | – | – | 3 | 🔴 |
| `pages/Time.tsx` | – | – | – | – | 8 | – | 2 | – | 🔴 |
| `components/OptionForm.tsx` | 4 | – | – | 3 | – | – | – | 2 | 🔴 |
| `components/CredentialPicker.tsx` | 2 | – | – | 1 | 3 | – | – | 1 | 🔴 |
| `pages/Workers.tsx` | 4 | – | – | – | 6 | – | – | – | 🔴 |
| `components/ClockSyncDialog.tsx` | 8 | – | – | 1 | 2 | – | – | 1 | 🔴 |
| `pages/Automations.tsx` | 1 | – | – | – | 1 | 2 | – | – | 🔴 |
| `components/PluginAssignmentBuilder.tsx` | 2 | – | – | 1 | 1 | – | – | – | 🔴 |
| `components/PolicyEditor.tsx` | 5 | – | 1 | – | 1 | – | – | – | 🔴 |
| `pages/RuleFormDialog.tsx` | 1 | – | 1 | – | – | – | – | – | 🔴 |
| `components/SchemaForm.tsx` | 6 | – | – | – | – | – | – | – | 🟡 |
| `pages/Diagnostics.tsx` | 3 | – | – | – | – | – | – | – | 🟡 |

### Platform & Shell

| File | Ctrl | Consts | Holes | Bare | Tiny | OldLbl | Chips | Bann | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| `components/diagnostics/DiagnosticResult.tsx` | – | – | – | 1 | – | 7 | 1 | 1 | 🔴 |
| `components/MetricView.tsx` | – | – | – | – | 3 | 6 | – | – | 🔴 |
| `components/DataTable.tsx` | 7 | – | 1 | – | 4 | 1 | – | 1 | 🔴 |
| `components/MetricCell.tsx` | – | – | – | – | 2 | 2 | – | – | 🔴 |
| `components/TimePreferencesCard.tsx` | 3 | – | 1 | 1 | – | – | – | – | 🔴 |
| `components/StatusBadge.tsx` | – | – | – | 1 | – | – | – | – | 🔴 |
| `components/Layout.tsx` | – | – | – | – | 1 | – | – | 2 | 🔴 |
| `components/PageTabs.tsx` | – | – | – | – | 1 | – | – | – | 🔴 |
| `components/ChipInput.tsx` | 1 | – | – | – | – | – | – | – | 🟡 |
| `components/NavCustomizer.tsx` | 1 | – | – | – | – | – | – | – | 🟡 |
| `components/ReauthDialog.tsx` | 1 | – | – | – | – | – | – | 1 | 🟡 |
| `components/TimeRangeFilter.tsx` | 3 | 4 | – | – | – | – | – | – | 🟡 |

### Other

| File | Ctrl | Consts | Holes | Bare | Tiny | OldLbl | Chips | Bann | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| `components/topology/HubNode.tsx` | – | – | – | 1 | 9 | 2 | – | – | 🔴 |
| `pages/Secrets.tsx` | 12 | – | 2 | 1 | 2 | – | – | 4 | 🔴 |
| `components/EnclosureTray.tsx` | – | – | – | 2 | 3 | 1 | – | – | 🔴 |
| `components/VirtualSwitch.tsx` | – | – | – | 2 | 3 | 1 | – | – | 🔴 |
| `components/topology/DeviceNode.tsx` | – | – | – | 2 | 3 | – | – | – | 🔴 |
| `pages/CredentialPolicies.tsx` | – | – | – | – | 2 | 3 | – | 1 | 🔴 |
| `components/ThemeToggle.tsx` | – | – | – | – | 2 | 2 | – | – | 🔴 |
| `pages/Plugins.tsx` | – | – | – | – | – | 2 | 1 | – | 🔴 |
| `components/topology/SegmentNode.tsx` | – | – | – | – | 2 | 1 | – | – | 🔴 |
| `components/ExecutionModeToggle.tsx` | – | – | – | 1 | – | – | – | – | 🔴 |
| `components/PlansCenter.tsx` | – | – | – | – | 3 | – | – | – | 🔴 |
| `components/SessionTimer.tsx` | – | – | – | 1 | – | – | – | 1 | 🔴 |
| `components/Sidebar.tsx` | – | – | – | – | 3 | – | – | – | 🔴 |
| `components/Wizard.tsx` | – | – | – | 1 | – | – | – | – | 🔴 |
| `pages/DiagnosticRunDetail.tsx` | – | – | – | – | 1 | 1 | – | – | 🔴 |
| `pages/DnsRolloutPage.tsx` | 9 | – | – | 1 | – | – | – | 1 | 🔴 |
| `components/NotificationCenter.tsx` | – | – | – | – | 2 | – | – | – | 🔴 |
| `components/topology/HostNode.tsx` | – | – | – | – | 2 | – | – | – | 🔴 |
| `pages/Settings.tsx` | 10 | – | – | – | 2 | – | – | – | 🔴 |
| `pages/Tunnels.tsx` | – | – | – | – | 1 | – | 1 | – | 🔴 |
| `components/ActionDialog.tsx` | – | – | – | – | – | – | – | 5 | 🟡 |
| `components/BulkActionDialog.tsx` | – | – | – | – | – | – | – | 5 | 🟡 |
| `components/DeviceChip.tsx` | – | – | – | – | 1 | – | – | – | 🔴 |
| `components/topology/RemoteNode.tsx` | – | – | – | – | 1 | – | – | – | 🔴 |
| `components/topology/TrafficBadge.tsx` | – | – | – | – | 1 | – | – | – | 🔴 |
| `components/topology/TrunkEdge.tsx` | – | – | – | – | 1 | – | – | – | 🔴 |
| `pages/ConsolePage.tsx` | – | – | – | – | 1 | – | – | 1 | 🔴 |
| `pages/FileBrowserPage.tsx` | – | – | – | – | 1 | – | – | – | 🔴 |
| `pages/Logs.tsx` | 5 | – | – | – | 1 | – | – | – | 🔴 |
| `pages/Networks.tsx` | – | – | – | – | – | – | 1 | – | 🟡 |
| `components/ConsoleDialog.tsx` | – | – | – | – | – | – | – | 2 | 🟡 |
| `components/DeviceDiagnosticsSection.tsx` | 4 | – | – | – | – | – | – | 2 | 🟡 |
| `components/PasskeyManager.tsx` | 1 | – | – | – | – | – | – | 1 | 🟡 |
| `pages/Groups.tsx` | 4 | – | – | – | – | – | – | 1 | 🟡 |
| `pages/Sites.tsx` | 7 | – | – | – | – | – | – | 1 | 🟡 |

**🟢 Clean (no controls, no defects — 18):** `App.tsx`, `components/DeviceIcon.tsx`, `components/DialogShell.tsx`, `components/FirewallAddressCell.tsx`, `components/IpGroups.tsx`, `components/LoadingBar.tsx`, `components/Markdown.tsx`, `components/NavLock.tsx`, `components/OnboardingRedirect.tsx`, `components/PlanStepProgress.tsx`, `components/ResizableDialog.tsx`, `components/TotpEnrollmentDialog.tsx`, `executionMode.tsx`, `main.tsx`, `pages/ContainerLogsPage.tsx`, `pages/Hosts.tsx`, `pages/Routes.tsx`, `utils/time.tsx`

**Post-baseline note:** the `Devices.tsx` row above reflects seven leftover fixes applied after `3dcc885` (three
`text-[10px]` pills → `text-xs`, two inline banners → `bannerDangerCls`, the bare-border IP field → `fieldErrorCls`/`fieldCls`
swap, one faint section header → `text-secondary`); those changes are uncommitted at audit time. The remaining `1` in its
Chips column is the runtime-dynamic `+N` counter pill (custom `rounded-full` shape, P6).

## 8. Caveats & judgement calls

1. **`bg-background` holes are only *visibly* wrong on card/dialog surfaces** (dialogs and cards are `bg-card`; the
   field fill then reads as a darker hole). On page-level panels the difference is subtle. The canonical fix
   (`bg-transparent`) is safe on every surface, so the migration is uniform regardless — no per-surface triage needed.
2. **`topology/HubNode.tsx` (9 tiny strings) and other SVG/canvas labels may be intentionally small** — topology nodes
   render at fixed zoom. Review before bulk-applying the 12px floor there; exclude from P3 if so.
3. **Inline banners/chips already use the correct tone tokens** (`border-X-border` + `bg-X` + `text-X-fg`) — they are
   visually consistent today. P5 is consistency/maintainability debt, not a readability bug; safe to defer.
4. **Border-token contrast — resolved 2026-12-16 (§6.7):** targeted fix chosen — a new
   `--border-strong` control-boundary token (≥3:1 in all themes); the decorative `--border` is
   unchanged. Adjacent boundary tokens (`--danger-border`, `--focus-ring` light, the
   `btnSecondaryCls` outline) are measured and flagged as future candidates.
5. Element-level bare-border attribution in the first scan pass had window-bleed artifacts; §4/§5/§7 use the corrected
   string-level counts (a string is flagged only when it contains a standalone `border` token and no `border-<color>`
   token). The one shared-component hit (`IpCidrInput:58`) was verified by hand.
6. **112 checkbox/radio inputs** are excluded from text-size analysis (they need no text size). The 10 controls with no
   `className` at all rely on UA defaults + `color-scheme` — functional, but unstyled (P6). *(Corrected in §6.6: 7 of
   those 10 were JSDoc-comment matches; the true unstyled population is 57 checkbox/radio (app-wide convention —
   kept), 3 `Files` dismiss buttons (fixed in P6), and 1 hidden file input (intentional).)*

---
*Generated 2026-12-16 from a static scan of `webapp/src` @ `3dcc885`; scanner outputs (per-file JSON) retained in the
session workspace. Re-run after each migration batch to track burn-down.*