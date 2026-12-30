import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import clsx from 'clsx';
import { SchemaForm, validateSchema, defaultValues } from '../components/SchemaForm';
import { DialogShell } from '../components/DialogShell';
import { api } from '../api/client';
import type { Device, InputSchema, ReverseProxyHostRow } from '../api/client';
import { useExecutionMode, createAndExecutePlan, READONLY_MESSAGE } from '../executionMode';
import { useReauthAction } from '../hooks/useReauthAction';
import { usePlanTracking } from '../hooks/usePlanTracking';
import { usePluginActionCatalogs } from '../hooks/usePluginActionCatalogs';
import { btnSecondaryCls } from '../components/styles';

/** Canonical intent ids (plugin-sdk) for reverse-proxy host writes. These are
 * the ONLY ids this dialog may reference — never vendor ids (npm.proxyhost.*),
 * never a sniffed pluginId (spec §1 layering rule). Exported so the page and
 * its tests share one source of truth. */
export const INTENT_ADD = 'reverseproxy.host.add';
export const INTENT_EDIT = 'reverseproxy.host.update';

export interface ProxyHostFormDialogProps {
  open: boolean;
  mode: 'create' | 'edit';
  /** The host row being edited (mode='edit' only). */
  row?: ReverseProxyHostRow;
  /** All devices (api.devices()) — create-mode target resolution. */
  devices: Device[];
  onClose: () => void;
}

/** Present-only input builder: the update schema is PARTIAL (omit = unchanged),
 * so undefined/null/'' never ride along. vendorHostId is injected separately
 * (and only in edit mode) — always as the row's TEXT, never coerced. */
function presentOnly(values: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(values)) {
    if (v === undefined || v === null || v === '') continue;
    out[k] = v;
  }
  return out;
}

/** First non-empty string in an unknown list (container extra.ips / app ips).
 * Entries with no usable IP are skipped entirely (Ruling E). */
function firstNonEmptyIp(raw: unknown): string | null {
  if (!Array.isArray(raw)) return null;
  for (const item of raw) {
    if (typeof item === 'string' && item.trim() !== '') return item;
  }
  return null;
}

const selectCls =
  'w-full rounded-md border border-strong px-2.5 py-1.5 text-sm focus:border-focus-ring focus:ring-1 focus:ring-focus-ring';
const textInputCls = selectCls;
const primaryBtnCls =
  'inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-white hover:bg-primary-hover disabled:opacity-40';
const chipCls =
  'rounded bg-muted px-1.5 py-0.5 text-xs font-medium text-secondary hover:text-foreground';

/**
 * ProxyHostFormDialog — create/edit a reverse-proxy host through the plan
 * workflow. The form is FULLY schema-driven: the catalog's composed
 * ADD/UPDATE inputSchema (SDK core fields + the plugin's 11 host extras)
 * renders via SchemaForm with NO per-vendor webapp code.
 *
 * Deviations from a plain ActionDialog, all deliberate:
 *  - create resolves its target device/plugin at submit time (Firewall
 *    runAddRule precedent) instead of taking a fixed deviceId;
 *  - edit renders the UPDATE schema MINUS vendorHostId (SchemaForm has no
 *    per-field disable) and pins the id as read-only text, injecting it as a
 *    STRING at submit (TEXT end-to-end, never coerced);
 *  - an upstream picker (containers/applications) and DNS zone-apex
 *    suggestions fill forwardHost/domains through the normal onChange
 *    boundary — SchemaForm itself is never modified;
 *  - plan-path semantics mirror ReverseProxy.runForHost (readonly guard,
 *    plan-mode "saved" notice, trackPlan, 401 reauth) — NOT useActionSubmit
 *    (its tail navigates to /plans, a different path).
 */
export function ProxyHostFormDialog({ open, mode, row, devices, onClose }: ProxyHostFormDialogProps) {
  const { mode: execMode } = useExecutionMode();
  const isPlanMode = execMode === 'plan';
  const isReadOnly = execMode === 'readonly';
  const { runWithReauth, dialog: reauthDialog } = useReauthAction();

  const [notice, setNotice] = useState<{ kind: 'ok' | 'info' | 'error'; text: string } | null>(null);
  const { trackPlan } = usePlanTracking({ invalidateKey: ['reverseProxyHosts'], onNotice: setNotice });

  const [selectedDeviceId, setSelectedDeviceId] = useState('');
  const [editedValues, setEditedValues] = useState<Record<string, unknown> | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [upstreamSearch, setUpstreamSearch] = useState('');

  // --- Catalog over the devices' plugins PLUS the edited row's plugin -------
  const catalogPluginIds = useMemo(
    () =>
      Array.from(
        new Set([
          ...devices.flatMap((d) => (d.plugins ?? []).map((p) => p.pluginId)),
          ...(row?.pluginId ? [row.pluginId] : []),
        ]),
      ),
    [devices, row],
  );
  const { catalogsQuery, hasAction, actionsOf } = usePluginActionCatalogs(catalogPluginIds, 'reverseProxy');
  const catalogSettled = !catalogsQuery.isLoading;

  // --- Create-mode device/plugin resolution (Firewall runAddRule shape) ----
  const eligibleDevices =
    mode === 'create'
      ? devices.filter((d) => (d.plugins ?? []).some((p) => hasAction(p.pluginId, INTENT_ADD)))
      : [];
  const effectiveDeviceId =
    mode === 'create'
      ? eligibleDevices.some((d) => d.id === selectedDeviceId)
        ? selectedDeviceId
        : (eligibleDevices[0]?.id ?? '')
      : (row?.deviceId ?? '');
  const targetDevice = devices.find((d) => d.id === effectiveDeviceId);
  const targetPluginId =
    mode === 'create'
      ? (targetDevice?.plugins ?? []).find((p) => hasAction(p.pluginId, INTENT_ADD))?.pluginId
      : row?.pluginId;
  const actionId = mode === 'create' ? INTENT_ADD : INTENT_EDIT;
  const entry = targetPluginId ? actionsOf(targetPluginId)?.find((a) => a.id === actionId) : undefined;
  const fullSchema: InputSchema | undefined = entry ? (entry.inputSchema ?? {}) : undefined;

  // Edit renders the UPDATE schema MINUS vendorHostId (pinned read-only text
  // instead — SchemaForm has no per-field disable).
  const formSchema = useMemo(() => {
    if (!fullSchema || mode !== 'edit') return fullSchema;
    const rest: InputSchema = {};
    for (const [k, v] of Object.entries(fullSchema)) if (k !== 'vendorHostId') rest[k] = v;
    return rest;
  }, [fullSchema, mode]);

  // --- Values: seeded synchronously from the schema (+ row prefill in edit) -
  // The 11 extras CANNOT be prefilled (the read-model meta column is never
  // populated by ingest — verified): they render empty and update is partial
  // (omit = unchanged), so that is correct behavior, not a gap.
  const seedValues = useMemo<Record<string, unknown> | null>(() => {
    if (!formSchema) return null;
    if (mode === 'edit' && row) {
      return {
        domains: row.domains ?? [],
        forwardScheme: row.forwardScheme || undefined,
        forwardHost: row.forwardHost || undefined,
        forwardPort: row.forwardPort || undefined,
        enabled: row.enabled,
      };
    }
    return defaultValues(formSchema);
  }, [formSchema, mode, row]);
  const values = editedValues ?? seedValues ?? {};
  const updateValues = (next: Record<string, unknown>) => setEditedValues(next);

  // --- Upstream picker + zone-apex suggestion sources -----------------------
  const containersQuery = useQuery({ queryKey: ['containers'], queryFn: () => api.containers() });
  const applicationsQuery = useQuery({ queryKey: ['applications'], queryFn: () => api.applications() });
  const zonesQuery = useQuery({ queryKey: ['dnsZones'], queryFn: () => api.dnsZones() });
  const pickersSettled =
    !containersQuery.isLoading && !applicationsQuery.isLoading && !zonesQuery.isLoading;

  const upstreamEntries = useMemo(() => {
    const entries: { key: string; name: string; deviceName?: string | null; ip: string }[] = [];
    for (const c of containersQuery.data?.containers ?? []) {
      const ip = firstNonEmptyIp(c.extra?.ips);
      if (ip) entries.push({ key: `container:${c.deviceId}:${c.name}`, name: c.name, deviceName: c.deviceName, ip });
    }
    for (const a of applicationsQuery.data ?? []) {
      const ip = firstNonEmptyIp(a.ips);
      if (ip) entries.push({ key: `application:${a.id}`, name: a.name, deviceName: a.deviceName, ip });
    }
    return entries;
  }, [containersQuery.data, applicationsQuery.data]);
  const visibleUpstreams = upstreamEntries.filter(
    (e) => upstreamSearch.trim() === '' || e.name.toLowerCase().includes(upstreamSearch.trim().toLowerCase()),
  );

  const zoneApexes = useMemo(() => {
    const set = new Set<string>();
    for (const z of zonesQuery.data ?? []) if (z.domain) set.add(z.domain);
    return Array.from(set).sort();
  }, [zonesQuery.data]);

  /** Suggestion click applies through the normal onChange boundary (deduped) —
   * SchemaForm is never modified. */
  function addDomainSuggestion(apex: string) {
    const cur = Array.isArray(values.domains) ? (values.domains as unknown[]) : [];
    if (cur.some((x) => String(x) === apex)) return;
    updateValues({ ...values, domains: [...cur, apex] });
  }

  // --- Submit (runForHost semantics: readonly guard, plan notice, track,
  //     401 reauth) -----------------------------------------------------------
  const formReady =
    !!formSchema &&
    (mode === 'edit' ? !!row && !!entry : !!targetPluginId && effectiveDeviceId !== '');
  const submitLabel = pending
    ? isPlanMode
      ? 'Saving…'
      : 'Executing…'
    : isPlanMode
      ? 'Save as plan'
      : mode === 'create'
        ? 'Add host'
        : 'Update host';

  async function handleSubmit() {
    if (isReadOnly || pending || !formSchema) return; // safety net — the button is disabled
    const errors = validateSchema(formSchema, values);
    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      return;
    }
    setFieldErrors({});
    setSubmitError(null);

    let pluginId: string;
    let deviceId: string;
    if (mode === 'edit') {
      if (!row) return;
      pluginId = row.pluginId;
      deviceId = row.deviceId;
    } else {
      const target = devices.find((d) => d.id === effectiveDeviceId);
      const targetPlugin = (target?.plugins ?? []).find((p) => hasAction(p.pluginId, INTENT_ADD));
      if (!target || !targetPlugin) {
        setSubmitError('Target device has no reverse-proxy plugin.');
        return;
      }
      pluginId = targetPlugin.pluginId;
      deviceId = target.id;
    }

    // Present-only input (omit = unchanged on update); the pinned vendorHostId
    // is injected as TEXT — never coerced.
    const input = presentOnly(values);
    if (mode === 'edit' && row) input.vendorHostId = row.vendorHostId;
    const firstDomain =
      Array.isArray(values.domains) && typeof values.domains[0] === 'string' ? (values.domains[0] as string) : '';
    const label =
      mode === 'edit' && row
        ? `Update host ${row.domains[0] || row.vendorHostId}`
        : `Add host ${firstDomain || 'reverse proxy entry'}`;

    const attempt = async () => {
      setPending(true);
      try {
        const planId = await createAndExecutePlan(pluginId, actionId, [{ deviceId, input }], execMode);
        if (isPlanMode) {
          setNotice({
            kind: 'ok',
            text: `${label}: saved as a plan — not executed. Open the Plans center to run it later.`,
          });
          return;
        }
        trackPlan(planId, [deviceId], [label]);
      } finally {
        setPending(false);
      }
    };
    await runWithReauth(label, attempt, (err) =>
      setNotice({ kind: 'error', text: `${label} failed: ${err instanceof Error ? err.message : String(err)}` }),
    );
  }

  if (!open) return null;

  const showForm = pickersSettled && formReady;
  const createNoDevice = mode === 'create' && catalogSettled && eligibleDevices.length === 0;
  const editNoAction = mode === 'edit' && !!row && catalogSettled && !entry;

  return (
    <>
      <DialogShell
        title={mode === 'create' ? 'Add reverse proxy host' : 'Edit reverse proxy host'}
        onClose={onClose}
      >
        <div>
          {isReadOnly && (
            <div className="mb-3 rounded-md bg-muted px-3 py-2 text-sm text-secondary" role="status">
              {READONLY_MESSAGE}
            </div>
          )}
          {notice && (
            <div
              className={clsx(
                'mb-3 rounded-md px-3 py-2 text-sm',
                notice.kind === 'ok' && 'bg-success/10 text-success-fg',
                notice.kind === 'info' && 'bg-muted text-secondary',
                notice.kind === 'error' && 'bg-danger/10 text-danger-fg',
              )}
              role="status"
            >
              {notice.text}
            </div>
          )}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleSubmit();
            }}
            className="space-y-3"
          >
            {mode === 'create' && !catalogSettled && (
              <p className="text-sm text-muted-foreground">Loading…</p>
            )}
            {createNoDevice && (
              <p className="text-sm text-secondary">
                No device has a reverse-proxy plugin assigned — assign one (e.g. Nginx Proxy Manager) to a
                device, then reopen this dialog.
              </p>
            )}
            {mode === 'create' && catalogSettled && !createNoDevice && (
              <div>
                <label htmlFor="rp-host-device" className="mb-1 block text-sm font-medium text-secondary">
                  Device
                </label>
                <select
                  id="rp-host-device"
                  value={effectiveDeviceId}
                  onChange={(e) => setSelectedDeviceId(e.target.value)}
                  className={selectCls}
                >
                  {eligibleDevices.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name}
                    </option>
                  ))}
                </select>
              </div>
            )}

            {mode === 'edit' && row && !catalogSettled && (
              <p className="text-sm text-muted-foreground">Loading…</p>
            )}
            {editNoAction && (
              <p className="text-sm text-secondary">
                This host's plugin does not advertise the update action — it cannot be edited from UNM.
              </p>
            )}
            {mode === 'edit' && row && catalogSettled && entry && (
              <p className="text-sm text-secondary">
                {`Vendor host ID: ${row.vendorHostId} — pinned, not editable`}
              </p>
            )}

            {showForm && formSchema && (
              <>
                {/* Upstream picker — fills forwardHost from a discovered IP; the
                    port stays MANUAL (published ports are ~1% filled in fleet). */}
                <div className="rounded-md border border-border p-2">
                  <label htmlFor="rp-upstream-search" className="mb-1 block text-xs font-medium text-secondary">
                    Search upstreams
                  </label>
                  <input
                    id="rp-upstream-search"
                    type="text"
                    value={upstreamSearch}
                    onChange={(e) => setUpstreamSearch(e.target.value)}
                    placeholder="Filter containers & applications…"
                    className={textInputCls}
                  />
                  {visibleUpstreams.length > 0 ? (
                    <div className="mt-2 flex flex-wrap gap-1">
                      {visibleUpstreams.map((e) => (
                        <button
                          key={e.key}
                          type="button"
                          title={`Use ${e.name} — ${e.ip}`}
                          onClick={() => updateValues({ ...values, forwardHost: e.ip })}
                          className={btnSecondaryCls}
                        >
                          {e.name}
                          {e.deviceName ? ` · ${e.deviceName}` : ''}
                        </button>
                      ))}
                    </div>
                  ) : (
                    <p className="mt-2 text-xs text-faint">No containers or applications with IPs discovered.</p>
                  )}
                </div>

                {/* Zone-apex suggestions (Ruling F) — dialog-level, applied
                    through the normal onChange boundary. */}
                {zoneApexes.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1">
                    <span className="text-xs font-medium text-secondary">Zone apexes:</span>
                    {zoneApexes.map((z) => (
                      <button key={z} type="button" onClick={() => addDomainSuggestion(z)} className={chipCls}>
                        {z}
                      </button>
                    ))}
                  </div>
                )}

                <SchemaForm
                  schema={formSchema}
                  values={values}
                  onChange={updateValues}
                  fieldErrors={fieldErrors}
                />
              </>
            )}

            {submitError && (
              <div className="rounded-md bg-danger/10 px-3 py-2 text-sm text-danger-fg" role="alert">
                {submitError}
              </div>
            )}

            <div className="flex items-center justify-end gap-2 pt-1">
              <button type="button" onClick={onClose} disabled={pending} className={btnSecondaryCls}>
                Cancel
              </button>
              <button
                type="submit"
                disabled={pending || isReadOnly || !formReady}
                title={isReadOnly ? 'Read-only mode — switch to Plan or Execute to make changes' : undefined}
                className={primaryBtnCls}
              >
                {submitLabel}
              </button>
            </div>
          </form>
        </div>
      </DialogShell>
      {reauthDialog}
    </>
  );
}