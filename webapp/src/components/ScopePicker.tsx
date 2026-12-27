import clsx from 'clsx';
import type { UseDeviceScopeResult } from '../hooks/useDeviceScope';

/**
 * ScopePicker — the "Target scope" selection chrome shared by the fleet
 * rollout wizards (DNS rollout + network rollout). Renders the whole section:
 * heading + manual-pick toggle, the scope selects grid, the manual checkbox
 * list and the in-scope/targets/skipped summary line.
 *
 * All state and filtering comes from useDeviceScope() — this component only
 * renders. Extracted verbatim from DnsRolloutPage.tsx / NetworkRolloutPage.tsx
 * (Task 19): every string, className and behavior is byte-identical to the
 * pre-extraction pages.
 *
 * GC8 — the ONE genuinely divergent region between the two pages is the
 * selects arrangement, kept as a documented option on `grid`:
 *   - 'nested' (DNS rollout): 3-column grid; the device-group select sits
 *     INSIDE the "Topology layer" label with an "Any device group" empty option.
 *   - 'dedicated' (network rollout): 4-column grid; Group gets its own label
 *     with an "All groups" empty option.
 * Forcing a single layout would change rendered markup on one of the pages,
 * so both are preserved here instead.
 */
export interface ScopePickerProps {
  /** Everything the picker renders from — see useDeviceScope(). */
  scope: UseDeviceScopeResult;
  /** Intent id quoted in the skipped-devices summary ("no dns.set support: …"). */
  intentId: string;
  /** Selects-grid arrangement — see the GC8 note above. */
  grid: 'nested' | 'dedicated';
}

export function ScopePicker({ scope, intentId, grid }: ScopePickerProps) {
  const {
    siteId, setSiteId,
    groupId, setGroupId,
    tagInput, setTagInput,
    layerId, setLayerId,
    sites, groupsList, layers,
    scopedDevices, manualMode, selectedIds, toggleManualMode, toggleDevice,
    layerOfDevice, targetDevices, totalTargets, skippedDevices,
  } = scope;

  return (
    <section className="rounded-md border border-border bg-background p-3 sm:p-4">
      <div className="mb-2 flex items-center justify-between">
        <h3 className="text-sm font-semibold text-secondary">Target scope</h3>
        {scopedDevices.length > 0 && (
          <button type="button" onClick={toggleManualMode} className={clsx('rounded-md border px-2 py-1 text-xs', manualMode ? 'border-primary bg-primary/10 text-primary' : 'border-border text-secondary hover:bg-muted')}>
            {manualMode ? `Picking ${selectedIds.size}/${scopedDevices.length} manually` : 'Pick devices manually'}
          </button>
        )}
      </div>
      {grid === 'nested' ? (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <label className="block text-sm">
            <span className="mb-1 block font-medium text-secondary">Site</span>
            <select value={siteId} onChange={(e) => setSiteId(e.target.value)} className="w-full rounded-md border border-strong px-2 py-2 text-sm">
              <option value="">All sites</option>
              {sites.map((s) => (<option key={s.id} value={s.id}>{s.name}</option>))}
            </select>
          </label>
          <label className="block text-sm">
            <span className="mb-1 block font-medium text-secondary">Topology layer</span>
            <select value={groupId} onChange={(e) => setGroupId(e.target.value)} className="w-full rounded-md border border-strong px-2 py-2 text-sm">
              <option value="">Any device group</option>
              {groupsList.map((g) => <option key={g.id} value={g.id}>{g.name} ({g.memberCount})</option>)}
            </select>
            <select value={layerId} onChange={(e) => setLayerId(e.target.value)} className="w-full rounded-md border border-strong px-2 py-2 text-sm">
              <option value="">All layers</option>
              {layers.map((l) => (<option key={l.id} value={l.id}>{l.name}</option>))}
            </select>
          </label>
          <label className="block text-sm">
            <span className="mb-1 block font-medium text-secondary">Tags (comma-separated, OR)</span>
            <input type="text" value={tagInput} onChange={(e) => setTagInput(e.target.value)} placeholder="router, site-hq" className="w-full rounded-md border border-strong px-2 py-2 text-sm" />
          </label>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <label className="block text-sm">
            <span className="mb-1 block font-medium text-secondary">Site</span>
            <select value={siteId} onChange={(e) => setSiteId(e.target.value)} className="w-full rounded-md border border-strong px-2 py-2 text-sm">
              <option value="">All sites</option>
              {sites.map((s) => (<option key={s.id} value={s.id}>{s.name}</option>))}
            </select>
          </label>
          <label className="block text-sm">
            <span className="mb-1 block font-medium text-secondary">Group</span>
            <select value={groupId} onChange={(e) => setGroupId(e.target.value)} className="w-full rounded-md border border-strong px-2 py-2 text-sm">
              <option value="">All groups</option>
              {groupsList.map((g) => (<option key={g.id} value={g.id}>{g.name} ({g.memberCount})</option>))}
            </select>
          </label>
          <label className="block text-sm">
            <span className="mb-1 block font-medium text-secondary">Topology layer</span>
            <select value={layerId} onChange={(e) => setLayerId(e.target.value)} className="w-full rounded-md border border-strong px-2 py-2 text-sm">
              <option value="">All layers</option>
              {layers.map((l) => (<option key={l.id} value={l.id}>{l.name}</option>))}
            </select>
          </label>
          <label className="block text-sm">
            <span className="mb-1 block font-medium text-secondary">Tags (comma-separated, OR)</span>
            <input type="text" value={tagInput} onChange={(e) => setTagInput(e.target.value)} placeholder="router, site-hq" className="w-full rounded-md border border-strong px-2 py-2 text-sm" />
          </label>
        </div>
      )}

      {manualMode && (
        <div className="mt-3 max-h-48 space-y-1 overflow-y-auto rounded-md border border-border p-2">
          {scopedDevices.map((d) => (
            <label key={d.id} className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={selectedIds.has(d.id)}
                onChange={(e) => toggleDevice(d.id, e.target.checked)}
              />
              <span className="text-foreground">{d.name}</span>
              <span className="text-xs text-faint">
                {layerOfDevice.get(d.id) ? `· ${layers.find((l) => l.id === layerOfDevice.get(d.id))?.name ?? ''}` : ''}
                {d.tags.length > 0 && ` · ${d.tags.join(', ')}`}
              </span>
            </label>
          ))}
        </div>
      )}

      <p className="mt-2 text-xs text-faint">
        {targetDevices.length} device{targetDevices.length === 1 ? '' : 's'} in scope — {totalTargets} target{totalTargets === 1 ? '' : 's'} on supporting plugin(s)
        {skippedDevices.length > 0 && `, ${skippedDevices.length} skipped (no ${intentId} support: ${skippedDevices.map((d) => d.name).join(', ')})`}.
      </p>
    </section>
  );
}
