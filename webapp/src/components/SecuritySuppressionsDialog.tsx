import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ShieldCheck } from 'lucide-react';
import { DialogShell } from './DialogShell';
import { api, FLOW_SECURITY_FINDING_KINDS, FLOW_SECURITY_FINDING_KIND_LABEL, ApiError, type FlowSecurityFinding, type FlowSecurityFindingKind, type SecuritySuppression, type SecuritySuppressionInput, type SecuritySuppressionListing } from '../api/client';
import { formatNumber } from './formatMetric';
import { useTimeFormat } from '../utils/time';
import { btnGhostCls, btnPrimaryCls, btnSecondaryCls, chipNeutralCls, chipWarningCls, fieldCls, fieldErrorCls, helpCls, labelCls } from './styles';

/**
 * "Suppress…" bridge — build an editable rule draft from one findings row.
 *
 * IOC-kind rows pre-check the IOC opt-in: without it the saved rule could
 * never match the originating row (ioc-hit/dns-ioc-hit are exempt by design
 * unless the rule opts in), which would break the "hide at once" promise for
 * exactly those rows. The checkbox stays visible so the user can uncheck it.
 */
export function suppressionPrefillFromFinding(row: FlowSecurityFinding): SecuritySuppressionInput {
  const ctx = row.context ?? {};
  const hostname = typeof ctx.hostname === 'string' ? ctx.hostname
    : typeof ctx.srcHostname === 'string' ? ctx.srcHostname
    : typeof ctx.client === 'string' ? ctx.client
    : null;
  const subject = hostname ?? row.srcIp ?? row.deviceName ?? row.kind;
  return {
    name: `${subject} ${FLOW_SECURITY_FINDING_KIND_LABEL[row.kind] ?? row.kind}`.trim(),
    kinds: [row.kind],
    srcIp: row.srcIp ?? null,
    dstIp: row.dstIp ?? null,
    deviceId: row.deviceId ?? null,
    hostname,
    includeIocHits: row.kind === 'ioc-hit' || row.kind === 'dns-ioc-hit',
  };
}

/**
 * Security-finding suppression rules (Flows → Security tab).
 *
 * Two modes in one DialogShell: LIST (all rules with their match summary,
 * kinds, suppressed counts and an enabled switch) and FORM (create/edit).
 * The "Suppress…" bridge on a findings row opens this prefilled in create
 * mode; every mutation calls `onChanged()` so the page can invalidate the
 * findings + listings queries — the server reconciles open findings inside
 * the mutation itself, so the originating row hides immediately.
 *
 * `canWrite=false` renders the list read-only (no New/Edit/Delete/toggle).
 */
export interface SecuritySuppressionsDialogProps {
  open: boolean;
  onClose: () => void;
  /** Fired after every successful mutation — the page invalidates its queries here. */
  onChanged: () => void;
  canWrite: boolean;
  /** "Suppress…" bridge: open straight into create mode with these fields. */
  prefill?: Partial<SecuritySuppressionInput>;
}

interface FormState {
  name: string;
  enabled: boolean;
  deviceId: string;
  deviceTag: string;
  srcIp: string;
  srcCidr: string;
  dstIp: string;
  dstCidr: string;
  hostname: string;
  kinds: FlowSecurityFindingKind[];
  includeIocHits: boolean;
  note: string;
}

const EMPTY_FORM: FormState = {
  name: '', enabled: true, deviceId: '', deviceTag: '', srcIp: '', srcCidr: '',
  dstIp: '', dstCidr: '', hostname: '', kinds: [], includeIocHits: false, note: '',
};

function fromRule(rule: SecuritySuppression): FormState {
  return {
    name: rule.name, enabled: rule.enabled,
    deviceId: rule.deviceId ?? '', deviceTag: rule.deviceTag ?? '',
    srcIp: rule.srcIp ?? '', srcCidr: rule.srcCidr ?? '',
    dstIp: rule.dstIp ?? '', dstCidr: rule.dstCidr ?? '',
    hostname: rule.hostname ?? '',
    kinds: [...rule.kinds], includeIocHits: rule.includeIocHits, note: rule.note,
  };
}

function fromPrefill(p: Partial<SecuritySuppressionInput>): FormState {
  return {
    ...EMPTY_FORM,
    name: p.name ?? '',
    enabled: p.enabled ?? true,
    deviceId: p.deviceId ?? '', deviceTag: p.deviceTag ?? '',
    srcIp: p.srcIp ?? '', srcCidr: p.srcCidr ?? '',
    dstIp: p.dstIp ?? '', dstCidr: p.dstCidr ?? '',
    hostname: p.hostname ?? '',
    kinds: p.kinds ? [...p.kinds] : [],
    includeIocHits: p.includeIocHits ?? false,
    note: p.note ?? '',
  };
}

/** Human match summary for a rule — `k=v` pairs, ' · ' separated. */
function matchSummary(rule: SecuritySuppression): string {
  const parts: string[] = [];
  if (rule.deviceId) parts.push(`device=${rule.deviceId}`);
  if (rule.deviceTag) parts.push(`deviceTag=${rule.deviceTag}`);
  if (rule.srcIp) parts.push(`srcIp=${rule.srcIp}`);
  if (rule.srcCidr) parts.push(`srcCidr=${rule.srcCidr}`);
  if (rule.dstIp) parts.push(`dstIp=${rule.dstIp}`);
  if (rule.dstCidr) parts.push(`dstCidr=${rule.dstCidr}`);
  if (rule.hostname) parts.push(`hostname=${rule.hostname}`);
  return parts.join(' · ');
}

type FormError = { field: 'name' | 'dimensions' | 'other'; message: string };

function validate(form: FormState): FormError | null {
  if (!form.name.trim()) return { field: 'name', message: 'Name is required' };
  const hasDimension = [form.deviceId, form.deviceTag, form.srcIp, form.srcCidr, form.dstIp, form.dstCidr, form.hostname]
    .some((v) => v.trim() !== '');
  if (!hasDimension) {
    return {
      field: 'dimensions',
      message: 'Add at least one match dimension (device, tag, IP, CIDR or hostname) — a kinds-only rule would silence the whole fleet.',
    };
  }
  return null;
}

function buildInput(form: FormState): SecuritySuppressionInput {
  const trimOrNull = (v: string) => (v.trim() === '' ? null : v.trim());
  return {
    name: form.name.trim(),
    enabled: form.enabled,
    deviceId: trimOrNull(form.deviceId),
    deviceTag: trimOrNull(form.deviceTag),
    srcIp: trimOrNull(form.srcIp),
    srcCidr: trimOrNull(form.srcCidr),
    dstIp: trimOrNull(form.dstIp),
    dstCidr: trimOrNull(form.dstCidr),
    hostname: trimOrNull(form.hostname),
    kinds: form.kinds,
    includeIocHits: form.includeIocHits,
    note: form.note.trim(),
  };
}

function errorMessage(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

export function SecuritySuppressionsDialog({ open, onClose, onChanged, canWrite, prefill }: SecuritySuppressionsDialogProps) {
  const { formatDateTime } = useTimeFormat();
  const [mode, setMode] = useState<'list' | 'form'>('list');
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [formError, setFormError] = useState<FormError | null>(null);
  const [saving, setSaving] = useState(false);
  const [listError, setListError] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const listingQuery = useQuery({
    queryKey: ['security-suppressions'],
    queryFn: () => api.flowsSecuritySuppressions(),
  });

  // The "Suppress…" bridge hands us a prefill — open straight into create mode.
  useEffect(() => {
    if (!open || !prefill) return;
    setForm(fromPrefill(prefill));
    setEditingId(null);
    setFormError(null);
    setMode('form');
  }, [open, prefill]);

  if (!open) return null;

  const listings: SecuritySuppressionListing[] = listingQuery.data?.suppressions ?? [];

  function openCreate() {
    setForm(EMPTY_FORM);
    setEditingId(null);
    setFormError(null);
    setMode('form');
  }

  function openEdit(rule: SecuritySuppression) {
    setForm(fromRule(rule));
    setEditingId(rule.id);
    setFormError(null);
    setMode('form');
  }

  function cancelForm() {
    setFormError(null);
    setMode('list');
  }

  async function save() {
    const validation = validate(form);
    if (validation) {
      setFormError(validation);
      return;
    }
    setFormError(null);
    setSaving(true);
    try {
      const input = buildInput(form);
      if (editingId) await api.updateFlowSecuritySuppression(editingId, input);
      else await api.createFlowSecuritySuppression(input);
      setMode('list');
      onChanged();
    } catch (e) {
      setFormError({ field: 'other', message: errorMessage(e, 'Save failed') });
    } finally {
      setSaving(false);
    }
  }

  async function toggleEnabled(rule: SecuritySuppression) {
    setListError(null);
    try {
      await api.updateFlowSecuritySuppression(rule.id, {
        name: rule.name,
        enabled: !rule.enabled,
        deviceId: rule.deviceId,
        deviceTag: rule.deviceTag,
        srcIp: rule.srcIp,
        srcCidr: rule.srcCidr,
        dstIp: rule.dstIp,
        dstCidr: rule.dstCidr,
        hostname: rule.hostname,
        kinds: rule.kinds,
        includeIocHits: rule.includeIocHits,
        note: rule.note,
      });
      onChanged();
    } catch (e) {
      setListError(errorMessage(e, 'Failed to update rule'));
    }
  }

  async function remove(rule: SecuritySuppression) {
    setListError(null);
    try {
      await api.deleteFlowSecuritySuppression(rule.id);
      setConfirmDeleteId(null);
      onChanged();
    } catch (e) {
      setListError(errorMessage(e, 'Failed to delete rule'));
    }
  }

  const set = <K extends keyof FormState>(key: K, value: FormState[K]) => setForm((f) => ({ ...f, [key]: value }));

  type DimensionKey = 'deviceId' | 'deviceTag' | 'srcIp' | 'srcCidr' | 'dstIp' | 'dstCidr' | 'hostname';
  const dimensionField = (key: DimensionKey, label: string, placeholder: string) => (
    <div>
      <label className={labelCls} htmlFor={`supp-${key}`}>{label}</label>
      <input
        id={`supp-${key}`}
        className={formError?.field === 'dimensions' ? fieldErrorCls : fieldCls}
        value={form[key]}
        placeholder={placeholder}
        onChange={(e) => set(key, e.target.value)}
      />
    </div>
  );

  return (
    <DialogShell
      title={mode === 'form' ? (editingId ? 'Edit suppression rule' : 'New suppression rule') : 'Suppression rules'}
      subtitle={mode === 'form' ? undefined : 'Known-good devices (Tor relays, snowflake proxies, monitoring agents) whose findings should stop alerting. Suppressed findings are still stored — they never notify or fire automations.'}
      icon={<ShieldCheck className="h-4 w-4 text-primary" />}
      onClose={onClose}
      maxWidth="max-w-2xl"
      footer={
        mode === 'form' ? (
          <div className="flex justify-end gap-2">
            <button type="button" className={`${btnGhostCls} px-3 py-1.5 text-xs`} onClick={cancelForm}>Cancel</button>
            <button type="button" className={`${btnPrimaryCls} px-3 py-1.5 text-xs`} disabled={saving} onClick={() => void save()}>
              {saving ? 'Saving…' : 'Save'}
            </button>
          </div>
        ) : (
          <div className="flex justify-between gap-2">
            {canWrite ? (
              <button type="button" className={`${btnSecondaryCls} px-3 py-1.5 text-xs`} onClick={openCreate}>New rule</button>
            ) : <span />}
            <button type="button" className={`${btnGhostCls} px-3 py-1.5 text-xs`} onClick={onClose}>Close</button>
          </div>
        )
      }
    >
      {mode === 'form' ? (
        <div className="grid grid-cols-2 gap-3">
          {formError && (
            <p className="col-span-2 text-xs text-danger-fg" role="alert">
              {formError.message}
            </p>
          )}
          <div className="col-span-2">
            <label className={labelCls} htmlFor="supp-name">Name</label>
            <input
              id="supp-name"
              className={formError?.field === 'name' ? fieldErrorCls : fieldCls}
              value={form.name}
              placeholder="e.g. Tor relays"
              onChange={(e) => set('name', e.target.value)}
            />
          </div>
          {dimensionField('deviceId', 'Device ID', 'collector device id')}
          {dimensionField('deviceTag', 'Device tag', 'e.g. tor')}
          {dimensionField('srcIp', 'Src IP', 'exact source address')}
          {dimensionField('srcCidr', 'Src CIDR', 'e.g. 10.116.2.0/24')}
          {dimensionField('dstIp', 'Dst IP', 'exact destination address')}
          {dimensionField('dstCidr', 'Dst CIDR', 'e.g. 2a03:4000::/24')}
          {dimensionField('hostname', 'Hostname', 'case-insensitive')}
          <div className="col-span-2">
            <span className={labelCls}>Detector kinds</span>
            <div className="flex flex-wrap gap-x-3 gap-y-1.5">
              {FLOW_SECURITY_FINDING_KINDS.map((kind) => (
                <label key={kind} className="flex items-center gap-1.5 text-xs text-secondary">
                  <input
                    type="checkbox"
                    checked={form.kinds.includes(kind)}
                    onChange={(e) => set('kinds', e.target.checked ? [...form.kinds, kind] : form.kinds.filter((k) => k !== kind))}
                  />
                  {FLOW_SECURITY_FINDING_KIND_LABEL[kind]}
                </label>
              ))}
            </div>
            <p className={helpCls}>Leave empty to suppress every detector kind for the matched identity.</p>
          </div>
          <div className="col-span-2">
            <label className="flex items-center gap-1.5 text-xs text-secondary">
              <input
                type="checkbox"
                checked={form.includeIocHits}
                onChange={(e) => set('includeIocHits', e.target.checked)}
              />
              Include IOC hits
            </label>
            <p className={helpCls}>Threat-intel hits ('ioc-hit' / 'dns-ioc-hit') stay visible unless this is on — they are usually worth seeing.</p>
          </div>
          <div className="col-span-2">
            <label className={labelCls} htmlFor="supp-note">Note</label>
            <textarea
              id="supp-note"
              className={fieldCls}
              rows={2}
              value={form.note}
              placeholder="Why this device is known-good (shown as the pill tooltip on suppressed rows)"
              onChange={(e) => set('note', e.target.value)}
            />
          </div>
        </div>
      ) : (
        <div>
          {listingQuery.isLoading && <p className="text-xs text-muted-foreground">Loading…</p>}
          {listingQuery.isError && (
            <p className="text-xs text-danger-fg">{(listingQuery.error as Error)?.message || 'Failed to load suppression rules'}</p>
          )}
          {listError && <p className="mb-2 text-xs text-danger-fg" role="alert">{listError}</p>}
          {!listingQuery.isLoading && !listingQuery.isError && listings.length === 0 && (
            <p className="text-xs text-faint">
              No suppression rules yet — create one to declare known-good devices fine and quiet their findings.
            </p>
          )}
          <ul className="divide-y divide-border">
            {listings.map((listing) => {
              const rule = listing.rule;
              const summary = matchSummary(rule);
              return (
                <li key={rule.id} className="flex items-start justify-between gap-3 py-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      {canWrite && (
                        <button
                          type="button"
                          role="switch"
                          aria-checked={rule.enabled}
                          aria-label={`Enable ${rule.name}`}
                          onClick={() => void toggleEnabled(rule)}
                          className={`relative inline-flex h-4 w-7 shrink-0 cursor-pointer rounded-full transition-colors ${rule.enabled ? 'bg-success' : 'bg-border'}`}
                        >
                          <span className={`absolute top-0.5 h-3 w-3 rounded-full bg-card transition-all ${rule.enabled ? 'left-3.5' : 'left-0.5'}`} />
                        </button>
                      )}
                      <span className={`truncate text-sm font-medium ${rule.enabled ? '' : 'text-muted-foreground line-through'}`}>{rule.name}</span>
                      {rule.includeIocHits && <span className={`${chipWarningCls} shrink-0`}>IOC opt-in</span>}
                    </div>
                    <p className="mt-0.5 truncate text-xs text-secondary" title={summary}>
                      {summary || 'no match dimensions'}
                    </p>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {rule.kinds.length === 0
                        ? <span className={chipNeutralCls}>all kinds</span>
                        : rule.kinds.map((kind) => (
                            <span key={kind} className={chipNeutralCls}>{FLOW_SECURITY_FINDING_KIND_LABEL[kind]}</span>
                          ))}
                    </div>
                    <p className="mt-0.5 text-xs text-faint">
                      {formatNumber(listing.suppressedCount)} suppressed (within retention)
                      {listing.lastSuppressedAt && <> · last {formatDateTime(listing.lastSuppressedAt)}</>}
                      {rule.note && <> · <span title={rule.note}>{rule.note.length > 60 ? `${rule.note.slice(0, 60)}…` : rule.note}</span></>}
                    </p>
                  </div>
                  {canWrite && (
                    <div className="flex shrink-0 gap-1">
                      <button type="button" className={`${btnSecondaryCls} px-2 py-1 text-xs`} onClick={() => openEdit(rule)}>Edit</button>
                      <button
                        type="button"
                        className={`${btnGhostCls} px-2 py-1 text-xs ${confirmDeleteId === rule.id ? 'text-danger-fg' : ''}`}
                        onClick={() => (confirmDeleteId === rule.id ? void remove(rule) : setConfirmDeleteId(rule.id))}
                      >
                        {confirmDeleteId === rule.id ? 'Confirm delete' : 'Delete'}
                      </button>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </DialogShell>
  );
}