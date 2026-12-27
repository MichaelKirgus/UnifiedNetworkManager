import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import type { CatalogEntry } from '../api/client';

/**
 * Per-plugin action-catalog query + lookups, extracted from the ten pages that
 * each built the same `useQuery(['pluginActionCatalogs', …])` over
 * `api.pluginActions(pluginId)` and gated UI on `hasAction(pluginId, actionId)`
 * (Task 21a).
 *
 * The query key keeps its exact original shape — `['pluginActionCatalogs',
 * <namespace,> ids.join('|')]` — so existing react-query cache entries and
 * invalidations are unaffected. `namespace` is optional: Containers and Vms
 * pass no namespace (two-element key), the other eight pass their page name
 * (three-element key).
 *
 * `hasAction` / `actionsOf` are plain per-render closures (no useCallback),
 * matching the function-identity behaviour of the inlined originals they
 * replace.
 */
export function usePluginActionCatalogs(pluginIds: string[], namespace?: string) {
  const queryKey = namespace
    ? ['pluginActionCatalogs', namespace, pluginIds.join('|')]
    : ['pluginActionCatalogs', pluginIds.join('|')];

  const catalogsQuery = useQuery({
    queryKey,
    queryFn: async () => {
      const entries = await Promise.all(
        pluginIds.map(async (pluginId) => [pluginId, (await api.pluginActions(pluginId)).actions] as const),
      );
      return Object.fromEntries(entries);
    },
    enabled: pluginIds.length > 0,
  });

  /** True when the plugin's advertised action catalog contains `actionId`. */
  function hasAction(pluginId: string, actionId: string): boolean {
    const actions = catalogsQuery.data?.[pluginId];
    return Array.isArray(actions) && actions.some((a) => a.id === actionId);
  }

  /** The raw action list advertised by `pluginId`, once the catalog has loaded. */
  function actionsOf(pluginId: string): CatalogEntry[] | undefined {
    return catalogsQuery.data?.[pluginId];
  }

  return { catalogsQuery, hasAction, actionsOf };
}
