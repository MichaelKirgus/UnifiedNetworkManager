import { useState, type ChangeEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Layout } from '../components/Layout';
import { DataTable, DataTableColumn } from '../components/DataTable';
import { api, ApiError, PluginProviderOption, RetentionPolicy, SettingView, Site } from '../api/client';
import { formatMs } from '../components/formatMetric';
import { can } from '../auth/permissions';
import { ChevronDown, ChevronRight, Download, Layers, RotateCcw, Save, Settings2, Upload, X } from 'lucide-react';
import { COUNTRIES, countryName } from '../utils/countries';

/** Compact duration for seconds values ("1 h" / "30 min"). */
function fmtSeconds(s: number): string {
  if (s < 60) return `${s} s`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} h`;
  return `${Math.round(h / 24)} d`;
}

/** Human-friendly rendering of a setting value given its unit hint. */
function fmtValue(v: number | string | boolean, unit?: string | null): string {
  if (typeof v === 'boolean') return v ? 'on' : 'off';
  if (typeof v === 'string') return v;
  switch (unit) {
    case 'ms':
      return formatMs(v);
    case 's':
      return fmtSeconds(v);
    case 'days':
      return `${v} d`;
    case '%':
      return `${v}%`;
    default:
      return String(v);
  }
}

/**
 * Extracts the option list from an enum-style pattern like `^(warn|block)$`.
 * Returns null for free-form strings (no such pattern) — those keep a text input.
 */
function enumOptions(pattern?: string | null): string[] | null {
  if (!pattern) return null;
  const m = pattern.match(/^\^?\(([^()]+)\)\$$/);
  if (!m) return null;
  const opts = m[1].split('|').map((s) => s.trim()).filter(Boolean);
  return opts.length >= 2 ? opts : null;
}

/** One-line summary of a retention policy's rules (for option labels). */
function retentionSummary(p: RetentionPolicy): string {
  const parts: string[] = [];
  if (p.maxAgeDays != null) parts.push(`max age ${p.maxAgeDays} d`);
  if (p.keepLatestPerDevice != null) parts.push(`keep latest ${p.keepLatestPerDevice}/device`);
  return `${parts.join(' · ')}${p.category ? ` · cat=${p.category}` : ''}${p.namePattern ? ` · name~${p.namePattern}` : ''}`;
}

const CATEGORY_STYLES: Record<string, string> = {
  General: 'bg-accent-purple text-accent-purple-fg',
  Telemetry: 'bg-info text-info-fg',
  Retention: 'bg-warning text-warning-fg',
  Security: 'bg-danger text-danger-fg',
  Execution: 'bg-success text-success-fg',
  Discovery: 'bg-muted text-secondary',
  Flows: 'bg-accent-teal text-accent-teal-fg',
  Files: 'bg-accent-sky text-accent-sky-fg',
  Time: 'bg-accent-violet text-accent-violet-fg',
  'Web Fetch': 'bg-accent-cyan text-accent-cyan-fg',
  GeoIP: 'bg-accent-indigo text-accent-indigo-fg',
};

/** Inline editor for one expanded setting — owns its own draft state. */
function SettingEditor({
  setting,
  canWrite,
  saving,
  onSave,
  providers,
  policies,
  sites,
}: {
  setting: SettingView;
  canWrite: boolean;
  saving: boolean;
  onSave: (value: number | string | boolean) => void;
  /** Registered instances for `setting.pluginCapability` — undefined while loading. */
  providers?: PluginProviderOption[];
  /** Retention policies for `setting.retentionPolicyPicker` — undefined while loading. */
  policies?: RetentionPolicy[];
  /** Sites for `setting.sitePicker` — undefined while loading. */
  sites?: Site[];
}) {
  const [draft, setDraft] = useState<string>(String(setting.value));

  if (!canWrite) {
    return <span className="text-xs text-faint">Read-only — requires system:write to change this setting.</span>;
  }

  // Boolean settings get a native checkbox that applies immediately on toggle —
  // no draft/Save round-trip (same behaviour as the date/time card on My Account).
  if (setting.type === 'boolean') {
    const on = setting.value === true;
    return (
      <label className="flex cursor-pointer items-center gap-2 text-sm font-medium text-secondary">
        <input
          type="checkbox"
          checked={on}
          disabled={saving}
          onChange={(e) => onSave(e.target.checked)}
          className="h-4 w-4 accent-[var(--color-primary)]"
        />
        {on ? 'Enabled' : 'Disabled'}
        {saving && <span className="text-xs text-faint">Saving…</span>}
      </label>
    );
  }

  const isInt = setting.type === 'integer';
  const opts = enumOptions(setting.pattern); // enum-style string settings render as a dropdown
  const parsed = Number(draft);
  const dirty = draft !== String(setting.value);
  const invalid = isInt && (!Number.isFinite(parsed) || (setting.min != null && parsed < setting.min) || (setting.max != null && parsed > setting.max));

  // Plugin-instance settings render a combobox of registered instances — the
  // empty value keeps its "auto-resolve" meaning, so it stays an explicit option.
  if (setting.pluginCapability) {
    if (!providers) {
      return <span className="text-xs text-faint">Loading plugin instances…</span>;
    }
    const known = providers.some((p) => p.id === draft);
    return (
      <div className="flex flex-wrap items-center gap-2">
        <select
          value={draft}
          disabled={saving}
          onChange={(e) => setDraft(e.target.value)}
          className="w-72 rounded-md border border-border bg-transparent px-3 py-1.5 text-sm focus:border-focus-ring focus:outline-none disabled:opacity-50"
        >
          <option value="">Auto — built-in / first online instance</option>
          {providers.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}{p.online ? '' : ' (offline)'}
            </option>
          ))}
          {!known && draft !== '' && <option value={draft}>{draft} (not registered)</option>}
        </select>
        {dirty && (
          <>
            <button
              type="button"
              onClick={() => onSave(draft)}
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-white hover:bg-primary-hover disabled:opacity-50"
            >
              <Save className="h-4 w-4" />
              {saving ? 'Saving…' : 'Save'}
            </button>
            <button
              type="button"
              onClick={() => setDraft(String(setting.value))}
              disabled={saving}
              className="inline-flex items-center gap-1 rounded-md border border-border px-3 py-1.5 text-sm text-secondary hover:bg-muted disabled:opacity-50"
            >
              <X className="h-4 w-4" />
              Cancel
            </button>
          </>
        )}
      </div>
    );
  }

  // Site settings render a combobox of managed sites — the empty value keeps
  // its "all sites" meaning, so it stays an explicit option.
  if (setting.sitePicker) {
    if (!sites) {
      return <span className="text-xs text-faint">Loading sites…</span>;
    }
    const known = sites.some((s) => s.id === draft);
    return (
      <div className="flex flex-wrap items-center gap-2">
        <select
          value={draft}
          disabled={saving}
          onChange={(e) => setDraft(e.target.value)}
          className="w-96 rounded-md border border-border bg-transparent px-3 py-1.5 text-sm focus:border-focus-ring focus:outline-none disabled:opacity-50"
        >
          <option value="">All sites</option>
          {sites.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}
            </option>
          ))}
          {!known && draft !== '' && <option value={draft}>{draft} (unknown site)</option>}
        </select>
        {dirty && (
          <>
            <button
              type="button"
              onClick={() => onSave(draft)}
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-white hover:bg-primary-hover disabled:opacity-50"
            >
              <Save className="h-4 w-4" />
              {saving ? 'Saving…' : 'Save'}
            </button>
            <button
              type="button"
              onClick={() => setDraft(String(setting.value))}
              disabled={saving}
              className="inline-flex items-center gap-1 rounded-md border border-border px-3 py-1.5 text-sm text-secondary hover:bg-muted disabled:opacity-50"
            >
              <X className="h-4 w-4" />
              Cancel
            </button>
          </>
        )}
      </div>
    );
  }

  // Retention-policy settings render a combobox of lifecycle templates — the
  // empty value means "no default policy" (files without an explicit policy are
  // kept forever), so it stays an explicit option.
  if (setting.retentionPolicyPicker) {
    if (!policies) {
      return <span className="text-xs text-faint">Loading retention policies…</span>;
    }
    const known = policies.some((p) => p.id === draft);
    return (
      <div className="flex flex-wrap items-center gap-2">
        <select
          value={draft}
          disabled={saving}
          onChange={(e) => setDraft(e.target.value)}
          className="w-96 rounded-md border border-border bg-transparent px-3 py-1.5 text-sm focus:border-focus-ring focus:outline-none disabled:opacity-50"
        >
          <option value="">None — files without an explicit policy are kept forever</option>
          {policies.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}{p.enabled ? '' : ' (disabled)'} — {retentionSummary(p)}
            </option>
          ))}
          {!known && draft !== '' && <option value={draft}>{draft} (unknown policy)</option>}
        </select>
        {dirty && (
          <>
            <button
              type="button"
              onClick={() => onSave(draft)}
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-white hover:bg-primary-hover disabled:opacity-50"
            >
              <Save className="h-4 w-4" />
              {saving ? 'Saving…' : 'Save'}
            </button>
            <button
              type="button"
              onClick={() => setDraft(String(setting.value))}
              disabled={saving}
              className="inline-flex items-center gap-1 rounded-md border border-border px-3 py-1.5 text-sm text-secondary hover:bg-muted disabled:opacity-50"
            >
              <X className="h-4 w-4" />
              Cancel
            </button>
          </>
        )}
      </div>
    );
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      {isInt ? (
        <input
          type="number"
          value={draft}
          min={setting.min ?? undefined}
          max={setting.max ?? undefined}
          step={setting.unit === 'ms' ? 1000 : setting.unit === 's' ? 60 : 1}
          disabled={saving || invalid}
          onChange={(e) => setDraft(e.target.value)}
          className="w-40 rounded-md border border-border bg-transparent px-3 py-1.5 text-sm focus:border-focus-ring focus:outline-none disabled:opacity-50"
        />
      ) : opts ? (
        <select
          value={draft}
          disabled={saving || invalid}
          onChange={(e) => setDraft(e.target.value)}
          className="w-48 rounded-md border border-border bg-transparent px-3 py-1.5 text-sm focus:border-focus-ring focus:outline-none disabled:opacity-50"
        >
          {opts.map((o) => (<option key={o} value={o}>{o}</option>))}
        </select>
      ) : setting.key === 'localTrafficCountry' ? (
        <select
          value={draft}
          disabled={saving || invalid}
          onChange={(e) => setDraft(e.target.value)}
          className="w-64 rounded-md border border-border bg-transparent px-3 py-1.5 text-sm focus:border-focus-ring focus:outline-none disabled:opacity-50"
        >
          <option value="">(none — leave unattributed)</option>
          {COUNTRIES.map((c) => (
            <option key={c.code} value={c.code}>
              {countryName(c.code)} ({c.code})
            </option>
          ))}
        </select>
      ) : (
        <input
          type="text"
          value={draft}
          disabled={saving || invalid}
          onChange={(e) => setDraft(e.target.value)}
          className="w-64 rounded-md border border-border bg-transparent px-3 py-1.5 text-sm focus:border-focus-ring focus:outline-none disabled:opacity-50"
        />
      )}
      {setting.unit && <span className="text-xs text-faint">{setting.unit}</span>}
      {(dirty || invalid) && (
        <>
          <button
            type="button"
            onClick={() => onSave(isInt ? parsed : draft)}
            disabled={saving || invalid}
            className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-white hover:bg-primary-hover disabled:opacity-50"
          >
            <Save className="h-4 w-4" />
            {saving ? 'Saving…' : 'Save'}
          </button>
          <button
            type="button"
            onClick={() => setDraft(String(setting.value))}
            disabled={saving}
            className="inline-flex items-center gap-1 rounded-md border border-border px-3 py-1.5 text-sm text-secondary hover:bg-muted disabled:opacity-50"
          >
            <X className="h-4 w-4" />
            Cancel
          </button>
        </>
      )}
      {invalid && (
        <span className="text-xs text-danger-fg">
          Must be a number{setting.min != null ? ` ≥ ${fmtValue(setting.min, setting.unit)}` : ''}{setting.max != null ? ` ≤ ${fmtValue(setting.max, setting.unit)}` : ''}
        </span>
      )}
    </div>
  );
}

/**
 * Central system settings page. Lists every app-wide knob (retention windows,
 * session/timeout behaviour, worker cadence, execution budgets) in a table; each
 * row expands to show its help text + an inline editor, and carries a per-row
 * Reset button that reverts the value to its default. Gated by system:read /
 * system:write (the server enforces both).
 */
export default function Settings() {
  const queryClient = useQueryClient();
  const [expandedKeys, setExpandedKeys] = useState<Set<string>>(new Set());
  const settingsQuery = useQuery({
    queryKey: ['settings'],
    queryFn: api.listSettings,
  });

  const invalidate = () => void queryClient.invalidateQueries({ queryKey: ['settings'] });
  const settings = settingsQuery.data?.settings ?? [];

  // Built-in settings profiles (data-driven from api/config/profiles.json).
  const profilesQ = useQuery({ queryKey: ['profiles'], queryFn: api.listProfiles });
  const activeProfile = String(settings?.find((s) => s.key === 'activeProfile')?.value ?? 'default');
  const [profilePick, setProfilePick] = useState<string>('');
  const effectiveProfile = profilePick || activeProfile;
  const applyMutation = useMutation({
    mutationFn: (name: string) => api.applyProfile(name),
    onSuccess: () => {
      setProfilePick('');
      invalidate();
    },
  });
  const [importState, setImportState] = useState<{ ok: boolean; message: string; failures?: { key: string; reason: string }[] } | null>(null);
  const onImportFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setImportState(null);
    try {
      const text = await file.text();
      let doc: unknown;
      try {
        doc = JSON.parse(text);
      } catch {
        throw new Error('Not valid JSON — expected a settings export document');
      }
      const out = await api.importSettings(doc);
      setImportState({ ok: true, message: `Imported ${out.applied.length} setting(s) — imported keys overwrite existing overrides; untouched keys keep their values.` });
      invalidate();
    } catch (err) {
      const failures = err instanceof ApiError ? err.failures : undefined;
      setImportState({ ok: false, message: err instanceof Error ? err.message : 'Import failed', failures });
    }
  };
  const downloadSettings = async (mode: 'all' | 'non-default') => {
    try {
      const doc = await api.exportSettingsJSON(mode);
      const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `unm-settings-${mode}-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setImportState({ ok: false, message: err instanceof Error ? err.message : 'Export failed' });
    }
  };


  const updateMutation = useMutation({
    mutationFn: ({ key, value }: { key: string; value: number | string | boolean }) => api.updateSetting(key, value),
    onSuccess: invalidate,
  });
  const resetMutation = useMutation({
    mutationFn: (key: string) => api.resetSetting(key),
    onSuccess: invalidate,
  });

  const canWrite = can('system:write');

  // Provider comboboxes — one query per capability the registry uses for a
  // setting value (currently fileRepo + webFetch). Disabled until we know the
  // registry actually needs that capability.
  const needsFileRepo = settings.some((s) => s.pluginCapability === 'fileRepo');
  const needsWebFetch = settings.some((s) => s.pluginCapability === 'webFetch');
  const needsRetentionPicker = settings.some((s) => s.retentionPolicyPicker);
  const needsSitePicker = settings.some((s) => s.sitePicker);
  const fileRepoProvidersQ = useQuery({
    queryKey: ['plugin-providers', 'fileRepo'],
    queryFn: () => api.listPluginProviders('fileRepo'),
    enabled: needsFileRepo,
  });
  const webFetchProvidersQ = useQuery({
    queryKey: ['plugin-providers', 'webFetch'],
    queryFn: () => api.listPluginProviders('webFetch'),
    enabled: needsWebFetch,
  });
  const retentionPoliciesQ = useQuery({
    queryKey: ['retention-policies'],
    queryFn: () => api.listRetentionPolicies(),
    enabled: needsRetentionPicker,
  });
  const sitesQ = useQuery({
    queryKey: ['sites'],
    queryFn: () => api.sites(),
    enabled: needsSitePicker,
  });

  /** Display name for a plugin-instance setting value ('' → Auto; unknown id → shortened). */
  const providerLabel = (cap: 'fileRepo' | 'webFetch', id: string): string => {
    if (!id) return 'Auto';
    const list = cap === 'fileRepo' ? fileRepoProvidersQ.data?.providers : webFetchProvidersQ.data?.providers;
    const p = list?.find((x) => x.id === id);
    return p ? (p.online ? p.name : `${p.name} (offline)`) : id.length > 12 ? `${id.slice(0, 8)}…` : id;
  };

  /** Display name for a retention-policy setting value ('' → None; unknown id → shortened). */
  const retentionLabel = (id: string): string => {
    if (!id) return 'None';
    const p = retentionPoliciesQ.data?.policies.find((x) => x.id === id);
    return p ? p.name : id.length > 12 ? `${id.slice(0, 8)}…` : id;
  };

  /** Display name for a site setting value ('' → All sites; unknown id → shortened). */
  const siteLabel = (id: string): string => {
    if (!id) return 'All sites';
    const s = sitesQ.data?.find((x) => x.id === id);
    return s ? s.name : id.length > 12 ? `${id.slice(0, 8)}…` : id;
  };

  const toggle = (key: string) =>
    setExpandedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });

  const columns: DataTableColumn<SettingView>[] = [
    {
      header: 'Setting',
      key: 'label',
      width: 280,
      render: (row) => {
        const expanded = expandedKeys.has(row.key);
        return (
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => toggle(row.key)}
              aria-expanded={expanded}
              title={expanded ? 'Collapse' : 'Show details'}
              className="flex h-6 w-6 shrink-0 items-center justify-center rounded text-faint hover:bg-muted hover:text-secondary"
            >
              {expanded ? <ChevronDown size={18} /> : <ChevronRight size={18} />}
            </button>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-sm font-medium text-foreground">
                {row.label}
                {row.isModified && (
                  <span title="Modified from default" className="h-1.5 w-1.5 shrink-0 rounded-full bg-warning" />
                )}
              </div>
              <div className="truncate font-mono text-[11px] text-faint">{row.key}</div>
            </div>
          </div>
        );
      },
    },
    {
      header: 'Category',
      key: 'category',
      width: 120,
      render: (row) => (
        <span className={`inline-flex rounded px-2 py-0.5 text-xs font-medium ${CATEGORY_STYLES[row.category] ?? 'bg-muted text-secondary'}`}>
          {row.category}
        </span>
      ),
    },
    { header: 'Type', key: 'type', width: 90, render: (row) => <span className="font-mono text-xs">{row.type}</span> },
    {
      header: 'Value',
      key: 'value',
      width: 170,
      sortAccessor: (row) => String(row.value),
      render: (row) => (
        <span className="font-mono text-sm">
          {row.pluginCapability && typeof row.value === 'string' ? providerLabel(row.pluginCapability, row.value)
            : row.retentionPolicyPicker && typeof row.value === 'string' ? retentionLabel(row.value)
              : row.sitePicker && typeof row.value === 'string' ? siteLabel(row.value)
              : fmtValue(row.value, row.unit)}
          {row.isModified && <span className="ml-1.5 rounded bg-warning px-1 py-0.5 text-[10px] font-semibold text-warning-fg">modified</span>}
        </span>
      ),
    },
    {
      header: 'Default',
      key: 'defaultValue',
      width: 140,
      render: (row) => (
        <span className="font-mono text-sm text-muted-foreground">
          {row.pluginCapability && typeof row.defaultValue === 'string' ? providerLabel(row.pluginCapability, row.defaultValue)
            : row.retentionPolicyPicker && typeof row.defaultValue === 'string' ? retentionLabel(row.defaultValue)
              : row.sitePicker && typeof row.defaultValue === 'string' ? siteLabel(row.defaultValue)
              : fmtValue(row.defaultValue, row.unit)}
        </span>
      ),
    },
    {
      header: 'Actions',
      key: '__actions',
      width: 120,
      excludeFromExport: true,
      render: (row) =>
        canWrite ? (
          <button
            type="button"
            onClick={() => resetMutation.mutate(row.key)}
            disabled={!row.isModified || resetMutation.isPending}
            title={row.isModified ? 'Reset to default' : 'Already at default'}
            className="inline-flex items-center gap-1 rounded-md border border-border px-2.5 py-1 text-xs text-secondary hover:bg-muted disabled:cursor-not-allowed disabled:opacity-40"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset
          </button>
        ) : (
          <span className="text-xs text-faint">—</span>
        ),
    },
  ];

  return (
    <Layout
      title="Settings"
      actions={
        !canWrite && (
          <span className="rounded bg-muted px-2 py-1 text-xs text-muted-foreground">read-only — requires system:write</span>
        )
      }
    >
      <div className="space-y-4">
        <section className="rounded-md border border-border bg-card shadow-sm">
          <div className="flex items-center gap-2 border-b border-border px-4 py-3">
            <Layers className="h-4 w-4 text-muted-foreground" />
            <h2 className="text-sm font-semibold text-foreground">Settings profiles</h2>
            <span className="ml-auto text-xs text-faint">built-in · data-driven (api/config/profiles.json)</span>
          </div>
          <div className="space-y-3 px-4 py-3">
            <div className="flex flex-wrap items-center gap-3">
              <select
                aria-label="Settings profile"
                value={effectiveProfile}
                onChange={(e) => setProfilePick(e.target.value)}
                className="rounded-md border border-border bg-transparent px-3 py-1.5 text-sm focus:border-focus-ring focus:outline-none disabled:opacity-50"
              >
                {(profilesQ.data?.profiles ?? []).map((p) => (
                  <option key={p.key} value={p.key}>
                    {p.label}{p.key === 'default' ? ' — reset everything' : ` — ${p.settingCount} keys`}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => applyMutation.mutate(effectiveProfile)}
                disabled={!canWrite || applyMutation.isPending || !effectiveProfile}
                className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-white hover:bg-primary-hover disabled:opacity-50"
              >
                {applyMutation.isPending ? 'Applying…' : 'Apply profile'}
              </button>
              <span className="text-xs text-faint">
                Active: <span className="font-medium text-foreground">{activeProfile}</span>
              </span>
            </div>
            <p className="text-xs leading-relaxed text-secondary">
              <strong className="text-foreground">Apply</strong> replaces every stored override with the profile&apos;s values in one transaction — you will need to re-apply your custom settings afterwards.
              The Default profile clears everything back to the defaults.
              The profile values live in a JSON file (api/config/profiles.json) — edit the file to change them, no code change needed.
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void downloadSettings('non-default')}
                className="inline-flex items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-sm text-secondary hover:bg-muted"
              >
                <Download className="h-4 w-4" /> Export modified
              </button>
              <button
                type="button"
                onClick={() => void downloadSettings('all')}
                className="inline-flex items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-sm text-secondary hover:bg-muted"
              >
                <Download className="h-4 w-4" /> Export all
              </button>
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-sm text-secondary hover:bg-muted">
                <Upload className="h-4 w-4" /> Import JSON
                <input type="file" accept="application/json,.json" hidden onChange={onImportFile} />
              </label>
            </div>
            {importState && (
              <div role="status" className={`text-xs ${importState.ok ? 'text-success' : 'text-danger'}`}>
                {importState.message}
                {importState.failures && importState.failures.length > 0 && (
                  <ul className="mt-1 list-disc pl-5">
                    {importState.failures.map((f) => (
                      <li key={f.key}>
                        <span className="font-mono">{f.key}</span> — {f.reason}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
            {applyMutation.isSuccess && (
              <div role="status" className="text-xs text-success">
                Applied {applyMutation.data.profile} ({applyMutation.data.applied.length} keys).
              </div>
            )}
            {applyMutation.isError && (
              <div role="alert" className="text-xs text-danger">
                {applyMutation.error instanceof Error ? applyMutation.error.message : 'Failed to apply profile'}
              </div>
            )}
          </div>
        </section>

        <section className="rounded-md border border-border bg-card shadow-sm">
          <div className="flex items-center gap-2 border-b border-border px-4 py-3">
            <Settings2 className="h-4 w-4 text-muted-foreground" />
            <h2 className="text-sm font-semibold text-foreground">System settings</h2>
            <span className="ml-auto text-xs text-faint">app-wide behaviour — not plugin or device specific · changes apply live, no restart</span>
          </div>
          <DataTable<SettingView>
            columns={columns}
            rows={settings}
            rowKey={(row) => row.key}
            storageKey="unm:table:settings"
            isFetching={settingsQuery.isFetching}
            searchPlaceholder="Search settings…"
            emptyMessage="No settings available"
            renderRowDetail={(row) => {
              if (!expandedKeys.has(row.key)) return null;
              const saving = updateMutation.isPending && updateMutation.variables?.key === row.key;
              return (
                <div className="space-y-3 py-1">
                  <p className="max-w-3xl text-xs leading-relaxed text-secondary">{row.help}</p>
                  <SettingEditor
                    key={row.key}
                    setting={row}
                    canWrite={canWrite}
                    saving={saving}
                    onSave={(value) => updateMutation.mutate({ key: row.key, value })}
                    providers={
                      row.pluginCapability === 'fileRepo'
                        ? fileRepoProvidersQ.data?.providers
                        : row.pluginCapability === 'webFetch'
                          ? webFetchProvidersQ.data?.providers
                          : undefined
                    }
                    policies={row.retentionPolicyPicker ? retentionPoliciesQ.data?.policies : undefined}
                    sites={row.sitePicker ? sitesQ.data : undefined}
                  />
                </div>
              );
            }}
          />
        </section>
      </div>
    </Layout>
  );
}
