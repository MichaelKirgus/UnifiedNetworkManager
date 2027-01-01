import { useEffect, useMemo, useRef, useState } from 'react';
import {
  findOrphanPermissions,
  groupPermissionCatalog,
  type PermissionCatalogItem,
  type PermissionSection,
} from '../auth/permissions';
import { btnSecondaryCls, fieldCompactCls } from './styles';

export interface PermissionPickerProps {
  value: string[];
  onChange: (next: string[]) => void;
  catalog: PermissionCatalogItem[];
  /** Optional "Copy from…" menu entries. `permissions` is copied AS-IS (the
   *  owning page pre-computes effective sets for user sources). */
  copySources?: PermissionCopySource[];
}

/** One "Copy from…" menu entry: `key` doubles as the option value, `label`
 *  is what the admin sees (role name / username), `permissions` the set that
 *  gets copied — replace semantics, never merged into the current draft. */
export interface PermissionCopySource {
  key: string;
  label: string;
  permissions: string[];
}

/** Section header with a tri-state checkbox: empty → click selects the whole
 *  section; full → click clears it; partial → native `indeterminate` (a DOM
 *  property, set via ref — not an attribute) and click SELECTS ALL. The count
 *  `{selected}/{total}` always reflects the WHOLE section, even while a
 *  filter hides rows — the filter only narrows what is visible, never what
 *  a toggle operates on. */
function SectionToggle({
  name,
  selectedCount,
  total,
  onToggle,
}: {
  name: string;
  selectedCount: number;
  total: number;
  onToggle: () => void;
}) {
  const ref = useRef<HTMLInputElement>(null);
  const all = total > 0 && selectedCount === total;
  const partial = selectedCount > 0 && !all;
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = partial;
  }, [partial]);
  return (
    <label className="flex items-center gap-2 py-1">
      <input type="checkbox" className="mt-0.5" ref={ref} checked={all} onChange={onToggle} />
      <span className="text-xs font-semibold uppercase tracking-wide text-faint">{name}</span>
      <span className="text-xs text-faint">{`${selectedCount}/${total}`}</span>
    </label>
  );
}

/**
 * Grouped permission picker for the Roles/Users forms (fine-grained RBAC).
 * One shared component so every form behaves identically: sections via
 * `groupPermissionCatalog` (Core first, then per-plugin), tri-state section
 * checkboxes with live counts, master Select all / Clear, a filter box over
 * id + description, and orphan chips for stored ids no installed plugin
 * declares anymore (`findOrphanPermissions`).
 *
 * Bulk semantics (deliberately asymmetric):
 *  - `Select all` is ADDITIVE — unions the current value with every catalog
 *    id; it can never revoke an existing grant (stored or orphan).
 *  - `Clear` empties the ENTIRE draft, orphan ids included.
 *
 * Controlled component: `value`/`onChange` — the owning page keeps the draft.
 * Every manual mutation funnels through `apply` (which also clears a stale
 * copy hint); the copy-from path bypasses it deliberately — copying REPLACES
 * the draft with the source's set and shows "Copied N permissions from X —
 * review and save" until the next manual edit (spec §3).
 */
export function PermissionPicker({ value, onChange, catalog, copySources }: PermissionPickerProps) {
  const [filter, setFilter] = useState('');
  const [copyPick, setCopyPick] = useState('');
  const [copyHint, setCopyHint] = useState<string | null>(null);
  const sections = useMemo(() => groupPermissionCatalog(catalog), [catalog]);
  const selected = useMemo(() => new Set(value), [value]);
  const orphans = useMemo(() => findOrphanPermissions(value, catalog), [value, catalog]);

  const needle = filter.trim().toLowerCase();
  const matches = (p: PermissionCatalogItem): boolean =>
    !needle || p.id.toLowerCase().includes(needle) || p.description.toLowerCase().includes(needle);

  /** The single mutation funnel — every MANUAL path goes through here (and
   *  clears a stale copy hint). The copy path bypasses it on purpose. */
  const apply = (next: string[]) => {
    setCopyHint(null);
    onChange(next);
  };

  /** Copy-from: REPLACE the draft with the source's set (never merged), show
   *  the hint, reset the select to its placeholder. */
  const copyFrom = (nextValue: string) => {
    setCopyPick('');
    const source = copySources?.find((s) => s.key === nextValue);
    if (!source) return;
    onChange(source.permissions);
    setCopyHint(`Copied ${source.permissions.length} permissions from ${source.label} — review and save`);
  };

  const toggleId = (id: string) =>
    apply(selected.has(id) ? value.filter((x) => x !== id) : [...value, id]);

  const toggleSection = (section: PermissionSection) => {
    const ids = section.permissions.map((p) => p.id);
    const all = ids.every((id) => selected.has(id));
    // Whole-section semantics: the filter never narrows a toggle.
    apply(all ? value.filter((x) => !ids.includes(x)) : [...new Set([...value, ...ids])]);
  };

  const selectAll = () => apply([...new Set([...value, ...catalog.map((p) => p.id)])]);

  const visibleSections = sections
    .map((section) => ({ section, rows: section.permissions.filter(matches) }))
    .filter(({ rows }) => !needle || rows.length > 0);

  return (
    <div>
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <input
          type="text"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter permissions…"
          aria-label="Filter permissions"
          className={`${fieldCompactCls} w-44`}
        />
        <button type="button" onClick={selectAll} className={btnSecondaryCls}>
          Select all
        </button>
        <button type="button" onClick={() => apply([])} className={btnSecondaryCls}>
          Clear
        </button>
        {copySources && copySources.length > 0 && (
          <select
            aria-label="Copy permissions from"
            className={fieldCompactCls}
            value={copyPick}
            onChange={(e) => copyFrom(e.target.value)}
          >
            <option value="">Copy from…</option>
            {copySources.map((s) => (
              <option key={s.key} value={s.key}>
                {s.label}
              </option>
            ))}
          </select>
        )}
      </div>
      {copyHint && <p className="mb-2 text-xs text-secondary">{copyHint}</p>}
      <div className="max-h-64 space-y-2 overflow-y-auto pr-1">
        {visibleSections.map(({ section, rows }) => (
          <div key={section.name}>
            <SectionToggle
              name={section.name}
              selectedCount={section.permissions.filter((p) => selected.has(p.id)).length}
              total={section.permissions.length}
              onToggle={() => toggleSection(section)}
            />
            <div className="space-y-1">
              {rows.map((p) => (
                <label key={p.id} title={p.description} className="flex items-start gap-2 py-1 text-sm text-secondary">
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={selected.has(p.id)}
                    onChange={() => toggleId(p.id)}
                  />
                  <span>
                    {p.id}
                    <span className="block text-xs font-normal text-faint">{p.description}</span>
                  </span>
                </label>
              ))}
            </div>
          </div>
        ))}
        {needle && visibleSections.length === 0 && (
          <p className="text-xs text-faint">{`No permissions match "${filter}".`}</p>
        )}
        {/* Orphan surfacing (Review Focus #1/#8 of the RBAC migration): stored
            ids no installed plugin declares anymore render as disabled chips,
            never silent. Markup pinned by the page tests — keep verbatim. */}
        {orphans.map((id) => (
          <div key={id} className="py-1 text-sm text-faint">
            <span
              aria-disabled="true"
              title="Not declared by any installed plugin"
              className="inline-flex items-center rounded-full bg-muted px-2 py-0.5 text-xs font-medium text-faint opacity-60"
            >
              {id}
            </span>
            <span className="ml-2 text-xs text-faint">Not declared by any installed plugin</span>
          </div>
        ))}
      </div>
    </div>
  );
}