import { useEffect, useMemo, useState } from 'react';
import clsx from 'clsx';
import { Loader2, Pencil, Plus } from 'lucide-react';
import type { CatalogEntry, FirewallRuleRow, InputSchema } from '../api/client';
import { defaultValues, SchemaForm, validateSchema } from '../components/SchemaForm';
import { DialogShell } from '../components/DialogShell';

/**
 * RuleFormDialog — add/edit form for a firewall rule, rendered generically
 * from the catalog entry's input schema (same machinery as ActionDialog), so
 * each vendor's advertised fields drive the rendering. In ADD mode it carries
 * a device picker (only firewalls advertising the action); in EDIT mode the
 * identity field is read-only context (the device is fixed to the row being
 * edited).
 *
 * Submit is delegated to the parent — the parent owns the plan lifecycle
 * (plan vs execute, notices, reauth, plan tracking) and passes `onSubmit`
 * which returns a Promise the dialog awaits to gate its busy/error display.
 */

export interface RuleTarget {
  id: string;
  name: string;
  pluginId: string;
  pluginName?: string | null;
}

export interface RuleFormDialogProps {
  /** ADD mode: omit `editRow`. Renders the device picker. */
  editRow?: FirewallRuleRow | null;
  /** ADD mode: firewall targets to pick from (parent filters to plugin-with-action). */
  devices?: RuleTarget[];
  /** ADD mode: catalog entry per target pluginId (the `firewall.rule.add` entry). */
  entriesByPlugin?: Record<string, CatalogEntry>;
  /** ADD mode: preselected deviceId (defaults to the first target). */
  defaultDeviceId?: string;
  /** EDIT mode: the update catalog entry for the row's pluginId. */
  updateEntry?: CatalogEntry | null;
  /** Submit button verb — Execute / Save depending on the execution mode. */
  submitLabel: string;
  busy?: boolean;
  submitError?: string | null;
  /** Called with the validated values + chosen deviceId. Awaits in flight. */
  onSubmit: (values: Record<string, unknown>, deviceId: string) => Promise<void>;
  onClose: () => void;
}

/** Strip `vendorRuleId` from a render schema — the identity rides in the
 * hidden payload, it isn't something the user types. */
function renderSchema(schema: CatalogEntry['inputSchema'] | undefined, edit: boolean): InputSchema {
  if (!schema) return {};
  if (!edit) return schema;
  const { vendorRuleId: _omit, ...rest } = schema;
  return rest;
}

export function RuleFormDialog({
  editRow = null,
  devices = [],
  entriesByPlugin = {},
  defaultDeviceId,
  updateEntry = null,
  submitLabel,
  busy = false,
  submitError = null,
  onSubmit,
  onClose,
}: RuleFormDialogProps) {
  const addMode = editRow == null;
  const edit = !addMode;

  // Device picker: edit mode is fixed to the row; add mode defaults to the
  // suggested device (or the first target) and tracks the selection. An
  // uncontrolled-looking init that can still drift after async device loads —
  // corrected by the [devices] effect below.
  const [deviceId, setDeviceId] = useState<string>(
    edit ? editRow!.deviceId : defaultDeviceId ?? '',
  );

  const pluginId = edit ? editRow!.pluginId : (devices.find((d) => d.id === deviceId)?.pluginId ?? '');
  const entry: CatalogEntry | undefined = edit
    ? updateEntry ?? undefined
    : entriesByPlugin[pluginId];

  const fullSchema = entry?.inputSchema ?? {};
  const schema = useMemo(() => renderSchema(fullSchema, edit), [fullSchema, edit]);

  // ADD mode: keep the picker pointed at a live device — async device loads
  // can leave deviceId stale ('' or a since-deleted id).
  useEffect(() => {
    if (addMode && devices.length > 0) {
      const valid = devices.some((d) => d.id === deviceId);
      if (!valid) {
        setDeviceId(defaultDeviceId && devices.some((d) => d.id === defaultDeviceId) ? defaultDeviceId : devices[0].id);
      }
    }
  }, [devices, deviceId, addMode, defaultDeviceId]);

  // Prefill: edit mode maps the row onto the update schema (plus the hidden
  // vendorRuleId in the payload); add mode starts from schema defaults.
  function prefillValues(): Record<string, unknown> {
    const out: Record<string, unknown> = { ...defaultValues(schema) };
    if (edit && editRow) {
      out.vendorRuleId = editRow.vendorRuleId;
      if (editRow.description) out.description = editRow.description;
      out.enabled = editRow.enabled;
      if (editRow.protocol) out.protocol = editRow.protocol;
      if (editRow.sourceIp) out.sourceIp = editRow.sourceIp;
      if (editRow.destIp) out.destIp = editRow.destIp;
      if (editRow.sourcePort) out.sourcePort = editRow.sourcePort;
      if (editRow.destPort) out.destPort = editRow.destPort;
      if (editRow.scope) out.scope = editRow.scope;
      if (editRow.ipVersion) out.ipVersion = editRow.ipVersion;
      out.action = editRow.action;
    } else {
      // ADD: schema defaults (e.g. action: 'allow') + nothing else — leave the
      // user to fill required fields (the schema marks them).
      if (Object.prototype.hasOwnProperty.call(schema, 'action') && schema.action.default === undefined) out.action = 'allow';
    }
    return out;
  }

  const [values, setValues] = useState<Record<string, unknown>>(prefillValues);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  // Re-seed the form whenever the advertised schema changes (add-mode device
  // switch OR edit-mode catalog load). Render-time state adjustment is the
  // documented React pattern for derived resets.
  const [lastSchema, setLastSchema] = useState(schema);
  if (lastSchema !== schema) {
    setLastSchema(schema);
    setValues(prefillValues());
    setFieldErrors({});
  }

  function handleDeviceChange(id: string) {
    setDeviceId(id);
  }

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const errors = validateSchema(schema, values);
    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      return;
    }
    const payload: Record<string, unknown> = { ...values };
    if (edit && editRow) payload.vendorRuleId = editRow.vendorRuleId;
    // Drop empty optional fields so the plan carries only what the user set.
    // Drop empty/undefined optional fields so the plan carries only what was set.
    for (const [k, v] of Object.entries(payload)) {
      if (v === undefined || v === null) { delete payload[k]; continue; }
      if (typeof v === 'string' && v.trim() === '') delete payload[k];
    }
    onSubmit(payload, edit ? editRow!.deviceId : deviceId);
  }

  const noEntry = !entry;
  const pickedDevice = addMode ? (devices.find((d) => d.id === deviceId) ?? null) : null;
  const submitDisabled = busy || noEntry || !deviceId || (addMode && devices.length === 0);

  return (
    <DialogShell
      title={edit ? 'Edit firewall rule' : 'New firewall rule'}
      subtitle={
        edit ? (
          <span>
            {editRow!.deviceName ?? 'Unknown device'}
            {editRow!.pluginName ? ` · ${editRow!.pluginName}` : ''}
          </span>
        ) : (
          <span>{pickedDevice ? `${pickedDevice.name}` : 'Pick a firewall'}</span>
        )
      }
      icon={edit ? <Pencil className="h-4 w-4 text-primary" /> : <Plus className="h-4 w-4 text-primary" />}
      onClose={onClose}
      maxWidth="max-w-xl"
      footer={
        <div className="flex items-center justify-between gap-2">
          <div>
            {submitError && <span className="text-xs text-danger-fg">{submitError}</span>}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-md border border-border px-3 py-1.5 text-sm font-medium text-secondary hover:bg-background"
            >
              Cancel
            </button>
            <button
              type="submit"
              form="rule-form"
              disabled={submitDisabled}
              className={clsx(
                'rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-white hover:bg-primary-hover',
                submitDisabled && 'cursor-not-allowed opacity-50',
              )}
            >
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : submitLabel}
            </button>
          </div>
        </div>
      }
    >
      <form id="rule-form" onSubmit={handleSubmit}>
        {addMode && (
          <div className="mb-4">
            <label htmlFor="rule-device" className="mb-1 block text-sm font-medium text-secondary">Firewall</label>
            <select
              id="rule-device"
              value={deviceId || devices[0]?.id || ''}
              onChange={(e) => handleDeviceChange(e.target.value)}
              disabled={busy}
              className="w-full rounded-md border border-border bg-background px-2.5 py-1.5 text-sm"
            >
              {devices.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name}{d.pluginName ? ` · ${d.pluginName}` : ''}
                </option>
              ))}
            </select>
          </div>
        )}

        {edit && (
          <div className="mb-3 flex items-center justify-between gap-2 rounded-md border border-border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
            <span>Identity: <span className="font-mono">{editRow!.vendorRuleId}</span></span>
            <span className="text-faint">managed — not editable</span>
          </div>
        )}

        {noEntry ? (
          <p className="py-2 text-sm text-muted-foreground">
            This firewall's plugin does not advertise a {addMode ? 'firewall.rule.add' : 'firewall.rule.update'} action.
          </p>
        ) : (
          <SchemaForm
            schema={schema}
            values={values}
            onChange={(v) => { setValues(v); setFieldErrors({}); }}
            fieldErrors={fieldErrors}
          />
        )}
      </form>
    </DialogShell>
  );
}
