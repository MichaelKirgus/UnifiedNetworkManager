import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api, NetworkLayer, Site } from '../api/client';
import { DialogShell } from './DialogShell';
import { btnGhostCls, btnPrimaryCls } from './styles';

// ---------------------------------------------------------------------------
// Bulk placement picker — sets a site or layer on every selected row in one
// bulk call (the registries are the SAME ones devices use).
//
// Task 20b: extracted from the near-verbatim copies in DocumentedHosts.tsx and
// DocumentedNetworks.tsx. A line-by-line diff of the two originals showed
// exactly three intended divergences, all parameterized here:
//   1. the bulk API method (bulkSetDocumentedHostPlacement vs …NetworkPlacement),
//   2. the query keys invalidated on success (hosts additionally refresh the
//      server-paginated table under ['serverTable', 'documented-hosts']),
//   3. the entity noun in the title/Apply strings (host vs network).
// Every other string, attribute and behaviour is byte-identical to the
// originals (verified by a throwaway render-diff harness — task-20-report.md).
// ---------------------------------------------------------------------------

export interface PlacementPickerModalProps {
  /** Entity being placed — selects the bulk API, invalidation keys and noun. */
  kind: 'host' | 'network';
  /** Registry to place into ('site' | 'layer'); was the pages' local `kind` prop. */
  registry: 'site' | 'layer';
  /** Ids of the selected rows to update. */
  ids: string[];
  sites: Site[];
  layers: NetworkLayer[];
  onClose: () => void;
}

export function PlacementPickerModal({ kind, registry, ids, sites, layers, onClose }: PlacementPickerModalProps) {
  const queryClient = useQueryClient();
  const [value, setValue] = useState(''); // '' = not chosen yet; 'clear' = unassign
  const options = registry === 'site' ? sites : layers;
  const label = registry === 'site' ? 'Site' : 'Layer';
  const noun = kind === 'host' ? 'host' : 'network';

  function apply() {
    if (!value) return;
    const targetId = value === 'clear' ? null : value;
    const placement = registry === 'site' ? { siteId: targetId } : { layerId: targetId };
    const request =
      kind === 'host'
        ? api.bulkSetDocumentedHostPlacement(ids, placement)
        : api.bulkSetDocumentedNetworkPlacement(ids, placement);
    request
      .then((res) => {
        if (kind === 'host') {
          queryClient.invalidateQueries({ queryKey: ['documentedHosts'] });
          // The table is server-paginated under its own key — refresh it too.
          void queryClient.invalidateQueries({ queryKey: ['serverTable', 'documented-hosts'] });
        } else {
          queryClient.invalidateQueries({ queryKey: ['documentedNetworks'] });
        }
        if (res.missing.length > 0) alert(`${res.updated} updated, ${res.missing.length} id(s) no longer exist.`);
      })
      .catch((err) => alert(`Failed to set ${label.toLowerCase()}: ${(err as Error).message}`));
    onClose();
  }

  return (
    <DialogShell
      title={`Set ${label.toLowerCase()} for ${ids.length} selected ${noun}${ids.length === 1 ? '' : 's'}`}
      subtitle={<>Assigns the chosen {label.toLowerCase()} to every selected row in one call — no per-row editing needed.</>}
      onClose={onClose}
      zIndex="z-40"
      maxWidth="max-w-sm"
      footer={
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onClose} className={btnGhostCls}>
            Cancel
          </button>
          <button
            type="button"
            disabled={!value}
            onClick={apply}
            className={btnPrimaryCls}
          >
            Apply to {ids.length} {noun}{ids.length === 1 ? '' : 's'}
          </button>
        </div>
      }
    >
      <select className="w-full rounded-md border border-strong px-2 py-1.5 text-sm" value={value} onChange={(e) => setValue(e.target.value)}>
        <option value="">— choose {label.toLowerCase()} —</option>
        {options.map((o) => (
          <option key={o.id} value={o.id}>{o.name}</option>
        ))}
        <option value="clear">— unassign (clear) —</option>
      </select>
    </DialogShell>
  );
}
