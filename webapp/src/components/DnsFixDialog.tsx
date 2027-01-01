import { useState } from 'react';
import { useQueries, useQuery } from '@tanstack/react-query';
import clsx from 'clsx';
import { DeviceChip } from './DeviceChip';
import { DialogShell } from './DialogShell';
import { btnSecondaryCls } from './styles';
import { api } from '../api/client';
import type { Device, DnsCheckEntry, DnsZoneRecordRow, ReverseProxyHostRow } from '../api/client';
import { useExecutionMode, createAndExecutePlan, READONLY_MESSAGE } from '../executionMode';
import { useReauthAction } from '../hooks/useReauthAction';
import { usePlanTracking } from '../hooks/usePlanTracking';

/**
 * Task 11 — the DNS fix dialog + the orphan-records panel for the Reverse
 * Proxy page.
 *
 * DnsFixDialog repairs ONE dnsCheck-defective entry through the plan workflow:
 *  - 'no-record'                    → dnszone.record.add    (create it)
 *  - 'points-elsewhere' + vendor id → dnszone.record.update (repoint it)
 * The fix step ALWAYS targets entry.targetDeviceId — the zone-SERVING DNS
 * device named by the enrichment — and NEVER row.deviceId (the proxy device;
 * ReverseProxy.runForHost is deliberately NOT reused: its target is pinned to
 * the proxy row). ok/wildcard/not-in-zones entries never reach the dialog —
 * the page gates the affordance (Review Focus 3: wildcard stays a plain
 * span, a status only, never a defect to repair).
 *
 * OrphanRecordsPanel is informational: every zone record whose FQDN matches
 * NO proxied domain on the page (case + trailing-dot normalized; '@' = the
 * zone apex). Co-located with the dialog so both live under the brief's
 * single test file.
 */

/** Canonical intent ids (plugin-sdk) for DNS-record writes — the netcup-dns
 * plugin advertises them in its catalog, so runtime gating works. Exported so
 * the page's chip gating and its tests share one source of truth (the Task 10
 * ProxyHostFormDialog export pattern). */
export const INTENT_DNS_ADD = 'dnszone.record.add';
export const INTENT_DNS_EDIT = 'dnszone.record.update';

const selectCls =
  'w-full rounded-md border border-strong px-2.5 py-1.5 text-sm focus:border-focus-ring focus:ring-1 focus:ring-focus-ring';
const textInputCls = selectCls;
const primaryBtnCls =
  'inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-white hover:bg-primary-hover disabled:opacity-40';

/** Present-only input builder (ProxyHostFormDialog precedent): the dnszone
 * record schemas are PARTIAL, so undefined/null/'' never ride along — an
 * empty ttl is omitted and the zone default applies. */
function presentOnly(values: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(values)) {
    if (v === undefined || v === null || v === '') continue;
    out[k] = v;
  }
  return out;
}

/** Lowercase + strip trailing dots — the FQDN comparison normalization
 * (row domains and record FQDNs are normalized on BOTH sides). */
function normalizeFqdn(value: string): string {
  return value.trim().toLowerCase().replace(/\.+$/, '');
}

export interface DnsFixDialogProps {
  /** The dnsCheck-defective entry being repaired. */
  entry: DnsCheckEntry;
  /** The owning proxy host row. The destination default is its management
   *  address (ruling A: the row's only device address — the enrichment's
   *  ingressAddresses set is enrich-internal and never exposed). */
  row: ReverseProxyHostRow;
  /** All devices (api.devices()) — the confirm view resolves the target
   *  device's name for a DeviceChip; unresolvable → a muted id line
   *  ('zone-serving DNS device'). Optional/additive to the brief's
   *  signature (ruling E). */
  devices?: Device[];
  onClose: () => void;
}

export function DnsFixDialog({ entry, row, devices = [], onClose }: DnsFixDialogProps) {
  const { mode: execMode } = useExecutionMode();
  const isPlanMode = execMode === 'plan';
  const isReadOnly = execMode === 'readonly';
  const { runWithReauth, dialog: reauthDialog } = useReauthAction();

  const [notice, setNotice] = useState<{ kind: 'ok' | 'info' | 'error'; text: string } | null>(null);
  const { trackPlan } = usePlanTracking({ invalidateKey: ['reverseProxyHosts'], onNotice: setNotice });

  // Repoint requires 'points-elsewhere' AND a vendorRecordId (ruling B);
  // the update identity is then the vendorRecordId (schema-preferred).
  const isRepoint = entry.status === 'points-elsewhere' && !!entry.vendorRecordId;
  const actionId = isRepoint ? INTENT_DNS_EDIT : INTENT_DNS_ADD;

  const [typeValue, setTypeValue] = useState<string>(entry.suggestedType ?? 'A');
  const [destination, setDestination] = useState(row.managementAddress ?? '');
  const [ttl, setTtl] = useState('');
  const [pending, setPending] = useState(false);

  const targetDevice = devices.find((d) => d.id === entry.targetDeviceId);
  // UPDATE pins type to suggestedType ?? 'A' (schema-required; identity is
  // the vendorRecordId) — the select is disabled while repointing. ADD uses
  // the select value.
  const effectiveType = isRepoint ? entry.suggestedType ?? 'A' : typeValue;

  const submitDisabled =
    pending ||
    isReadOnly ||
    !entry.targetPluginId ||
    !entry.targetDeviceId ||
    destination.trim() === '' ||
    typeValue.trim() === '';
  const submitLabel = pending
    ? isPlanMode
      ? 'Saving…'
      : 'Executing…'
    : isPlanMode
      ? 'Save as plan'
      : isRepoint
        ? 'Repoint record'
        : 'Create record';

  /** Input building (ruling C). PRESENT-ONLY: empty fields are omitted, not
   *  sent as ''. hostname/domain are NEVER user-editable (pinned read-only). */
  function buildInput(): Record<string, unknown> {
    if (isRepoint) {
      return presentOnly({
        domain: entry.zoneDomain,
        hostname: entry.hostname,
        type: entry.suggestedType ?? 'A',
        vendorRecordId: entry.vendorRecordId,
        oldDestination: entry.destination,
        destination,
      });
    }
    const ttlNum = ttl.trim() === '' ? undefined : Number(ttl);
    return presentOnly({
      domain: entry.zoneDomain,
      hostname: entry.hostname,
      type: typeValue,
      destination,
      ttl: ttlNum !== undefined && Number.isFinite(ttlNum) ? ttlNum : undefined,
    });
  }

  /** Submit — self-contained, mirroring ProxyHostFormDialog: readonly guard,
   *  plan-mode 'saved' notice, trackPlan on execute, 401 reauth. Exactly the
   *  4-arg createAndExecutePlan shape; the step targets the ZONE-SERVING DNS
   *  device (entry.targetDeviceId), never the proxy row's device. */
  async function handleSubmit() {
    if (submitDisabled) return; // safety net — the button is disabled
    const targetPluginId = entry.targetPluginId;
    const targetDeviceId = entry.targetDeviceId;
    if (!targetPluginId || !targetDeviceId) return;
    const input = buildInput();
    const label = isRepoint
      ? `Repoint DNS record ${entry.domain}`
      : `Create DNS record ${entry.domain}`;
    const attempt = async () => {
      setPending(true);
      try {
        const planId = await createAndExecutePlan(
          targetPluginId,
          actionId,
          [{ deviceId: targetDeviceId, input }],
          execMode,
        );
        if (isPlanMode) {
          setNotice({
            kind: 'ok',
            text: `${label}: saved as a plan — not executed. Open the Plans center to run it later.`,
          });
          return;
        }
        trackPlan(planId, [targetDeviceId], [label]);
      } finally {
        setPending(false);
      }
    };
    await runWithReauth(label, attempt, (err) =>
      setNotice({ kind: 'error', text: `${label} failed: ${err instanceof Error ? err.message : String(err)}` }),
    );
  }

  return (
    <>
      <DialogShell
        title={isRepoint ? 'Repoint DNS record' : 'Create DNS record'}
        subtitle={entry.domain}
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
            {/* Pinned identity — domain + hostname are never user-editable. */}
            <div className="grid grid-cols-2 gap-3">
              <div>
                <span className="mb-1 block text-sm font-medium text-secondary">Zone (domain)</span>
                <div className="rounded-md border border-border bg-muted px-2.5 py-1.5 font-mono text-sm text-secondary">
                  {entry.zoneDomain ?? '—'}
                </div>
              </div>
              <div>
                <span className="mb-1 block text-sm font-medium text-secondary">Hostname</span>
                <div className="rounded-md border border-border bg-muted px-2.5 py-1.5 font-mono text-sm text-secondary">
                  {entry.hostname ?? '—'}
                </div>
              </div>
            </div>

            <div>
              <label htmlFor="dns-fix-type" className="mb-1 block text-sm font-medium text-secondary">
                Record type
              </label>
              <select
                id="dns-fix-type"
                value={typeValue}
                disabled={isRepoint}
                onChange={(e) => setTypeValue(e.target.value)}
                className={selectCls}
                title={
                  isRepoint
                    ? 'The record type is fixed while repointing — the record is identified by its vendor record id'
                    : undefined
                }
              >
                <option value="A">A</option>
                <option value="AAAA">AAAA</option>
                <option value="CNAME">CNAME</option>
              </select>
            </div>

            <div>
              <label htmlFor="dns-fix-destination" className="mb-1 block text-sm font-medium text-secondary">
                Destination
              </label>
              <input
                id="dns-fix-destination"
                type="text"
                value={destination}
                onChange={(e) => setDestination(e.target.value)}
                placeholder="e.g. 10.0.0.10"
                className={textInputCls}
              />
            </div>

            {!isRepoint && (
              <div>
                <label htmlFor="dns-fix-ttl" className="mb-1 block text-sm font-medium text-secondary">
                  TTL (seconds, optional)
                </label>
                <input
                  id="dns-fix-ttl"
                  type="number"
                  min={1}
                  value={ttl}
                  onChange={(e) => setTtl(e.target.value)}
                  placeholder="Zone default"
                  className={textInputCls}
                />
              </div>
            )}

            {/* Confirm view — the EXACT record line, live as the fields are
                edited (the safety net ruling A's default relies on), plus the
                target device and, for repoint, the current → new line. */}
            <div
              role="group"
              aria-label="DNS record preview"
              className="rounded-md border border-border bg-muted/40 p-3"
            >
              <p className="mb-2 text-xs font-medium uppercase tracking-wide text-secondary">
                DNS record preview
              </p>
              <div className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
                <span className="text-secondary">Zone</span>
                <span className="font-mono">{entry.zoneDomain ?? '—'}</span>
                <span className="text-secondary">Hostname</span>
                <span className="font-mono">{entry.hostname ?? '—'}</span>
                <span className="text-secondary">Type</span>
                <span className="font-mono">{effectiveType}</span>
                <span className="text-secondary">Destination</span>
                <span className="font-mono">{destination.trim() === '' ? '—' : destination}</span>
              </div>
              {isRepoint && entry.destination && (
                <p className="mt-2 text-xs text-secondary">
                  Current → new: <span className="font-mono">{entry.destination}</span>
                  {' → '}
                  <span className="font-mono">{destination}</span>
                </p>
              )}
              <div className="mt-2 flex items-center gap-2">
                <span className="text-xs text-secondary">Target:</span>
                {targetDevice ? (
                  <DeviceChip
                    deviceName={targetDevice.name}
                    managementAddress={targetDevice.managementAddress}
                    interfaces={[]}
                  />
                ) : (
                  <span className="text-xs text-muted-foreground">
                    Zone-serving DNS device: <span className="font-mono">{entry.targetDeviceId ?? '—'}</span>
                  </span>
                )}
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 pt-1">
              <button type="button" onClick={onClose} disabled={pending} className={btnSecondaryCls}>
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitDisabled}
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

export interface OrphanRecordsPanelProps {
  /** The page's FULL rows array (unfiltered — device/site filters are a table
   *  concern); the match set is the union of their domains (ruling F). */
  rows: ReverseProxyHostRow[];
}

export function OrphanRecordsPanel({ rows }: OrphanRecordsPanelProps) {
  // Shared cache: SAME key + fn as the ProxyHostFormDialog zone autocomplete
  // (house pattern, ruling F). Records use per-zone keys (the ZonesPanel
  // useQueries precedent) — the query shape choice is disclosed in the report.
  const zonesQuery = useQuery({ queryKey: ['dnsZones'], queryFn: () => api.dnsZones() });
  const zones = zonesQuery.data ?? [];
  const recordQueries = useQueries({
    queries: zones.map((z) => ({
      queryKey: ['dnsZoneRecords', z.domain],
      queryFn: () => api.dnsZoneRecords(z.domain),
    })),
  });

  const loading = zonesQuery.isLoading || recordQueries.some((q) => q.isLoading);
  const allRecords: DnsZoneRecordRow[] = [];
  for (const q of recordQueries) if (q.data) allRecords.push(...q.data);

  // Match set = union of ALL loaded rows' domains, normalized.
  const proxied = new Set<string>();
  for (const r of rows) for (const d of r.domains ?? []) proxied.add(normalizeFqdn(d));

  // List EVERY record type whose FQDN matches no proxy domain (brief-literal:
  // informational panel; MX/TXT noise accepted). '@' (and empty) = apex.
  const orphans = allRecords
    .filter((rec) => {
      const fqdn = !rec.hostname || rec.hostname === '@' ? rec.domain : `${rec.hostname}.${rec.domain}`;
      return !proxied.has(normalizeFqdn(fqdn));
    })
    .sort((a, b) => a.domain.localeCompare(b.domain) || a.hostname.localeCompare(b.hostname));

  if (loading) {
    return <p className="text-sm text-muted-foreground">Loading DNS zone records…</p>;
  }
  if (zonesQuery.isError) {
    return (
      <p className="text-sm text-danger-fg">Failed to load DNS zones: {(zonesQuery.error as Error).message}</p>
    );
  }
  if (orphans.length === 0) {
    return (
      <div className="rounded-md border border-border px-3 py-8 text-center text-sm text-muted-foreground">
        No orphan DNS records — every zone record maps to a domain proxied by this page.
      </div>
    );
  }
  return (
    <div className="overflow-x-auto rounded-md border border-border">
      <table className="w-full text-left text-sm">
        <thead>
          <tr className="border-b border-border text-xs uppercase tracking-wide text-secondary">
            <th className="px-3 py-2 font-medium">Zone</th>
            <th className="px-3 py-2 font-medium">Hostname</th>
            <th className="px-3 py-2 font-medium">Type</th>
            <th className="px-3 py-2 font-medium">Destination</th>
            <th className="px-3 py-2 font-medium">Device</th>
          </tr>
        </thead>
        <tbody>
          {orphans.map((rec, i) => (
            <tr
              key={`${rec.domain}|${rec.hostname}|${rec.type}|${rec.destination}|${i}`}
              className="border-b border-border last:border-0"
            >
              <td className="px-3 py-2 font-mono text-xs text-secondary">{rec.domain}</td>
              <td className="px-3 py-2 font-mono text-xs">{rec.hostname}</td>
              <td className="px-3 py-2">
                <span className="rounded bg-muted px-1.5 py-0.5 text-xs font-medium text-secondary">
                  {rec.type}
                </span>
              </td>
              <td className="px-3 py-2 font-mono text-xs">{rec.destination}</td>
              <td className="px-3 py-2">
                <DeviceChip deviceName={rec.deviceName} interfaces={[]} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
