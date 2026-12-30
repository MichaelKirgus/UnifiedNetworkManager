import { useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { DialogShell } from './DialogShell';
import { api, FLOW_SECURITY_FINDING_KINDS, FLOW_SECURITY_FINDING_KIND_LABEL, ApiError, type FlowSecurityFinding, type FlowSecurityFindingKind, type SecuritySuppression, type SecuritySuppressionInput } from '../api/client';
import { btnGhostCls, btnPrimaryCls, fieldCls, fieldErrorCls, helpCls, labelCls } from './styles';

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
 * Security-finding suppression rule FORM (create/edit).
 *
 * The rule LIST lives in the Flows → Suppressions tab (DataTable + bulk
 * actions); this dialog is the single create/edit surface both that tab and
 * the "Suppress…" bridge on a findings row open. `editRule` seeds edit mode,
 * `prefill` seeds create mode (the bridge), neither opens an empty form.
 * Every successful save calls `onChanged()` then `onClose()` — the page
 * invalidates the findings + listings queries and the server reconciles open
 * findings inside the mutation itself, so the originating row hides at once.
 */
export interface SecuritySuppressionsDialogProps {
  open: boolean;
  onClose: () => void;
  /** Fired after a successful save — the page invalidates its queries here. */
  onChanged: () => void;
  /** "Suppress…" bridge: seed create mode with these fields. */
  prefill?: Partial<SecuritySuppressionInput>;
  /** Suppressions tab: seed edit mode from this rule. */
  editRule?: SecuritySuppression | null;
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

export function SecuritySuppressionsDialog({ open, onClose, onChanged, prefill, editRule }: SecuritySuppressionsDialogProps) {
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [formError, setFormError] = useState<FormError | null>(null);
  const [saving, setSaving] = useState(false);

  // Seed the form whenever the dialog opens: edit mode from editRule, create
  // mode from the bridge prefill (or empty). Hooks stay above the early
  // return so the state survives close/reopen cycles.
  useEffect(() => {
    if (!open) return;
    if (editRule) {
      setForm(fromRule(editRule));
      setEditingId(editRule.id);
    } else {
      setForm(fromPrefill(prefill ?? {}));
      setEditingId(null);
    }
    setFormError(null);
  }, [open, prefill, editRule]);

  if (!open) return null;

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
      onChanged();
      onClose();
    } catch (e) {
      setFormError({ field: 'other', message: errorMessage(e, 'Save failed') });
    } finally {
      setSaving(false);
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
      title={editingId ? 'Edit suppression rule' : 'New suppression rule'}
      subtitle="Known-good devices (Tor relays, snowflake proxies, monitoring agents) whose findings should stop alerting. Suppressed findings are still stored — they never notify or fire automations."
      icon={<ShieldCheck className="h-4 w-4 text-primary" />}
      onClose={onClose}
      maxWidth="max-w-2xl"
      footer={
        <div className="flex justify-end gap-2">
          <button type="button" className={`${btnGhostCls} px-3 py-1.5 text-xs`} onClick={onClose}>Cancel</button>
          <button type="button" className={`${btnPrimaryCls} px-3 py-1.5 text-xs`} disabled={saving} onClick={() => void save()}>
            {saving ? 'Saving…' : 'Save'}
          </button>
        </div>
      }
    >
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
    </DialogShell>
  );
}