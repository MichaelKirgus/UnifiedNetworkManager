import { useMemo, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { useMutation } from '@tanstack/react-query';
import {
  DEFAULT_DIAGNOSTIC_LIMITS,
  api,
  type DiagnosticCaptureParams,
  type DiagnosticCaptureSummary,
  type DiagnosticProbeResult,
  type DiagnosticsTestType,
  type PluginDiagnosticsDescriptor,
} from '../api/client';
import { can } from '../auth/permissions';
import { DiagnosticResult } from './diagnostics/DiagnosticResult';
import { initialParamsFor } from './diagnostics/params';

export { findDiagnosticsPlugin } from './diagnostics/params';

/** All six SDK test types, in SDK order — the descriptor-null fallback
 *  (ruling R2: offer everything; the server validates anyway). */
const ALL_TYPES: DiagnosticsTestType[] = [
  'ping',
  'port-check',
  'traceroute',
  'dns-check',
  'route-lookup',
  'capture',
];

const TYPE_LABELS: Record<DiagnosticsTestType, string> = {
  ping: 'Ping',
  'port-check': 'Port check',
  traceroute: 'Traceroute',
  'dns-check': 'DNS check',
  'route-lookup': 'Route lookup',
  capture: 'Capture',
};

/** Body fields parsed as numbers (everything else stays a string). */
const NUMERIC_FIELDS = new Set(['count', 'timeoutMs', 'port', 'maxHops', 'durationMs', 'maxPackets', 'maxBytes']);

interface FieldSpec {
  key: string;
  label: string;
  kind: 'text' | 'number' | 'select' | 'checkbox';
  placeholder?: string;
  required?: boolean;
  options?: { value: string; label: string }[];
}

/** Per-type form fields, mirroring initialParamsFor's field sets. Numeric
 *  placeholders advertise the caps (plugin descriptor merged over the SDK
 *  defaults) without hard-coding numbers the server still enforces. */
function fieldSpecsFor(
  testType: DiagnosticsTestType,
  limits: Partial<(typeof DEFAULT_DIAGNOSTIC_LIMITS)[DiagnosticsTestType]>,
): FieldSpec[] {
  const timeout = { key: 'timeoutMs', label: 'Timeout (ms)', kind: 'number' as const };
  const timeoutPlaceholder =
    limits.defaultTimeoutMs !== undefined ? `default ${limits.defaultTimeoutMs} ms` : undefined;
  switch (testType) {
    case 'ping':
      return [
        { key: 'host', label: 'Host', kind: 'text', placeholder: 'Hostname or IP address' },
        {
          key: 'count',
          label: 'Count',
          kind: 'number',
          placeholder: limits.maxCount !== undefined ? `≤ ${limits.maxCount}` : undefined,
        },
        { ...timeout, placeholder: timeoutPlaceholder },
      ];
    case 'port-check':
      return [
        { key: 'host', label: 'Host', kind: 'text', placeholder: 'Hostname or IP address' },
        {
          key: 'port',
          label: 'Port',
          kind: 'number',
          placeholder: limits.maxPort !== undefined ? `1–${limits.maxPort}` : undefined,
        },
        {
          key: 'protocol',
          label: 'Protocol',
          kind: 'select',
          options: [
            { value: 'tcp', label: 'TCP' },
            { value: 'udp', label: 'UDP' },
          ],
        },
        { ...timeout, placeholder: timeoutPlaceholder },
      ];
    case 'traceroute':
      return [
        { key: 'target', label: 'Target', kind: 'text', placeholder: 'Hostname or IP address' },
        {
          key: 'maxHops',
          label: 'Max hops',
          kind: 'number',
          placeholder: limits.maxHops !== undefined ? `≤ ${limits.maxHops}` : undefined,
        },
        { ...timeout, placeholder: timeoutPlaceholder },
      ];
    case 'dns-check':
      return [
        { key: 'name', label: 'Name', kind: 'text', placeholder: 'Hostname to resolve' },
        { key: 'server', label: 'Server', kind: 'text', placeholder: 'Resolver override (optional)' },
        { ...timeout, placeholder: timeoutPlaceholder },
      ];
    case 'route-lookup':
      return [
        { key: 'target', label: 'Target', kind: 'text', placeholder: 'IP address or hostname' },
        { key: 'arp', label: 'Include ARP/neighbor table', kind: 'checkbox' },
      ];
    case 'capture':
      return [
        { key: 'filter', label: 'Filter (BPF)', kind: 'text', placeholder: 'e.g. tcp port 80', required: true },
        { key: 'interface', label: 'Interface', kind: 'text', placeholder: 'Capture interface (optional)' },
        {
          key: 'durationMs',
          label: 'Duration (ms)',
          kind: 'number',
          placeholder: limits.maxDurationMs !== undefined ? `≤ ${limits.maxDurationMs}` : undefined,
        },
        {
          key: 'maxPackets',
          label: 'Max packets',
          kind: 'number',
          placeholder: limits.maxPackets !== undefined ? `≤ ${limits.maxPackets}` : undefined,
        },
        {
          key: 'maxBytes',
          label: 'Max bytes',
          kind: 'number',
          placeholder: limits.maxBytes !== undefined ? `≤ ${limits.maxBytes}` : undefined,
        },
      ];
  }
}

/** Drop empty/whitespace-only values, parse the numeric fields, keep booleans
 *  (arp) and fixed strings (protocol) — the request body only carries what
 *  the operator actually filled in. */
function cleanValues(values: Record<string, string | boolean>): Record<string, string | number | boolean> {
  const out: Record<string, string | number | boolean> = {};
  for (const [key, value] of Object.entries(values)) {
    if (typeof value === 'boolean') {
      out[key] = value;
      continue;
    }
    const trimmed = value.trim();
    if (trimmed === '') continue;
    out[key] = NUMERIC_FIELDS.has(key) ? Number(trimmed) : trimmed;
  }
  return out;
}

/** Type-narrowed capture params built from the same cleaned values. */
function captureParams(values: Record<string, string | boolean>): DiagnosticCaptureParams {
  const clean = cleanValues(values);
  const params: DiagnosticCaptureParams = { filter: String(clean.filter ?? '') };
  if (clean.interface !== undefined) params.interface = String(clean.interface);
  if (clean.durationMs !== undefined) params.durationMs = Number(clean.durationMs);
  if (clean.maxPackets !== undefined) params.maxPackets = Number(clean.maxPackets);
  if (clean.maxBytes !== undefined) params.maxBytes = Number(clean.maxBytes);
  return params;
}

interface LastRun {
  testType: DiagnosticsTestType;
  result: DiagnosticProbeResult | DiagnosticCaptureSummary;
  /** Run-level error text only — the 200 capture path forwards response.error. */
  error: string | null;
  artifactId: string | null;
}

interface RunVars {
  testType: DiagnosticsTestType;
  values: Record<string, string | boolean>;
}

/**
 * The "Network diagnostics" section on DeviceDetail: pick a test type the
 * assigned plugin advertises, fill its params, run it against the device,
 * and read the result. Gated on `diagnostics:execute` (renders null
 * without it); the capture option and artifact download additionally need
 * `diagnostics:capture`. The pluginId prop pins WHICH diagnostics-capable
 * plugin serves the run (amendment R-T2) — the section never relies on the
 * backend's first-capable-plugin default.
 */
export default function DeviceDiagnosticsSection({
  deviceId,
  pluginId,
  descriptor,
}: {
  deviceId: string;
  pluginId: string;
  descriptor: PluginDiagnosticsDescriptor | null;
}) {
  const canExecute = can('diagnostics:execute');
  const canCapture = can('diagnostics:capture');

  // The types this plugin advertises, minus capture when the operator lacks
  // the capture permission. Descriptor null → all six (SDK order).
  const offeredTypes = useMemo(() => {
    const base = descriptor?.types ?? ALL_TYPES;
    return canCapture ? base : base.filter((t) => t !== 'capture');
  }, [descriptor, canCapture]);

  function limitsFor(testType: DiagnosticsTestType) {
    return { ...DEFAULT_DIAGNOSTIC_LIMITS[testType], ...(descriptor?.limits?.[testType] ?? {}) };
  }

  // The form remembers which type its values belong to, so a descriptor
  // update that shrinks the offered list can never leave stale params
  // under a clamped type — mismatched values derive fresh from initialParamsFor.
  const [formState, setFormState] = useState<{ type: DiagnosticsTestType; values: Record<string, string | boolean> }>(() => {
    const initialType = offeredTypes[0] ?? 'ping';
    return { type: initialType, values: initialParamsFor(initialType, undefined) };
  });
  const activeType = offeredTypes.includes(formState.type) ? formState.type : (offeredTypes[0] ?? formState.type);
  const limits = limitsFor(activeType);
  const params =
    activeType === formState.type
      ? formState.values
      : initialParamsFor(activeType, limitsFor(activeType));

  const [lastRun, setLastRun] = useState<LastRun | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);

  const mutation = useMutation({
    mutationFn: async ({ testType, values }: RunVars) => {
      if (testType === 'capture') {
        const response = await api.runCapture(deviceId, captureParams(values), pluginId);
        return {
          testType,
          result: response.summary,
          // The capture-200 path carries its error through the run-level
          // `error` prop — DiagnosticResult renders nothing else.
          error: response.error ?? null,
          artifactId: response.artifactId,
        };
      }
      const result = await api.runProbe(deviceId, testType, cleanValues(values), pluginId);
      return { testType, result, error: null, artifactId: null };
    },
    onSuccess: (run) => {
      setDownloadError(null);
      setLastRun(run);
    },
  });

  const busy = mutation.isPending;

  function handleTypeChange(next: DiagnosticsTestType) {
    setFormState({ type: next, values: initialParamsFor(next, limitsFor(next)) });
  }

  function handleFieldChange(key: string, value: string | boolean) {
    setFormState((prev) => {
      const base =
        prev.type === activeType ? prev.values : initialParamsFor(activeType, limitsFor(activeType));
      return { type: activeType, values: { ...base, [key]: value } };
    });
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    mutation.mutate({ testType: activeType, values: params });
  }

  /** The capture-200 response carries the artifact's FILE-repo id, but the
   *  download endpoint is RUN-scoped (GET /diagnostics/runs/{id}/artifact,
   *  gated diagnostics:capture — the same permission that shows the button),
   *  so re-fetch the newest capture run for this device and download that
   *  run's artifact (amendment R-T3). Captures are exclusive per device (the
   *  API 409s concurrent runs) and the run row is persisted before the 200
   *  returns, so the newest capture run IS the just-completed capture. */
  async function handleDownload() {
    if (!lastRun?.artifactId || downloading) return;
    setDownloading(true);
    setDownloadError(null);
    try {
      const page = await api.listDiagnosticRuns({ deviceId, testType: 'capture', pageSize: 1 });
      const runId = page?.rows?.[0]?.id;
      if (!runId) {
        throw new Error(
          'No capture run found for this device — the artifact may no longer be available.',
        );
      }
      const blob = await api.downloadDiagnosticArtifact(runId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `diagnostic-${runId}.pcap`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
    } catch (err) {
      setDownloadError(err instanceof Error ? err.message : 'Failed to download the artifact.');
    } finally {
      setDownloading(false);
    }
  }

  if (!canExecute) return null;

  const fieldSpecs = fieldSpecsFor(activeType, limits);
  const inputClass =
    'w-full rounded-md border border-border bg-background px-3 py-1.5 text-sm focus:border-focus-ring focus:outline-none disabled:opacity-50';

  return (
    <section className="mb-8 rounded-md border border-border bg-card p-4 shadow-sm">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-muted-foreground">Network diagnostics</h2>
        <Link
          to={`/diagnostics?deviceId=${encodeURIComponent(deviceId)}`}
          className="text-sm font-medium text-secondary hover:text-foreground"
        >
          Recent runs
        </Link>
      </div>

      {mutation.isError && mutation.error && (
        <div className="mb-4 rounded-md border border-danger-border bg-danger px-3 py-2 text-sm text-danger-fg">
          {mutation.error.message}
        </div>
      )}

      {offeredTypes.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          The assigned plugin advertises no diagnostics tests available for your permissions.
        </p>
      ) : (
        <form onSubmit={handleSubmit}>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-secondary">Test type</span>
              <select
                value={activeType}
                disabled={busy}
                onChange={(e) => handleTypeChange(e.target.value as DiagnosticsTestType)}
                className={inputClass}
              >
                {offeredTypes.map((t) => (
                  <option key={t} value={t}>
                    {TYPE_LABELS[t]}
                  </option>
                ))}
              </select>
            </label>

            {fieldSpecs.map((f) => (
              <label key={f.key} className="block">
                <span className="mb-1 block text-xs font-medium text-secondary">{f.label}</span>
                {f.kind === 'checkbox' ? (
                  <input
                    type="checkbox"
                    checked={params[f.key] === true}
                    disabled={busy}
                    onChange={(e) => handleFieldChange(f.key, e.target.checked)}
                    className="h-4 w-4 rounded border-border"
                  />
                ) : f.kind === 'select' ? (
                  <select
                    value={String(params[f.key] ?? '')}
                    disabled={busy}
                    onChange={(e) => handleFieldChange(f.key, e.target.value)}
                    className={inputClass}
                  >
                    {f.options?.map((o) => (
                      <option key={o.value} value={o.value}>
                        {o.label}
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    type={f.kind === 'number' ? 'number' : 'text'}
                    value={String(params[f.key] ?? '')}
                    placeholder={f.placeholder}
                    required={f.required}
                    disabled={busy}
                    onChange={(e) => handleFieldChange(f.key, e.target.value)}
                    className={inputClass}
                  />
                )}
              </label>
            ))}
          </div>

          <button
            type="submit"
            disabled={busy}
            className="mt-4 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-white hover:bg-primary-hover disabled:opacity-50"
          >
            {busy ? 'Run in progress…' : 'Run test'}
          </button>
        </form>
      )}

      {lastRun && (
        <div className="mt-4 border-t border-border pt-4">
          <DiagnosticResult
            testType={lastRun.testType}
            result={lastRun.result}
            error={lastRun.error}
            artifactAvailable={lastRun.artifactId !== null && canCapture}
            onDownloadArtifact={canCapture ? handleDownload : undefined}
          />
          {downloadError && (
            <div className="mt-2 rounded-md border border-danger-border bg-danger px-3 py-2 text-sm text-danger-fg">
              {downloadError}
            </div>
          )}
        </div>
      )}
    </section>
  );
}