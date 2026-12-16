import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import { Layout } from '../components/Layout';
import { DiagnosticResult, RunStatusBadge } from '../components/diagnostics/DiagnosticResult';
import { formatDurationMs } from '../components/diagnostics/format';
import { api, type DiagnosticsTestType } from '../api/client';
import { can } from '../auth/permissions';
import { useTimeFormat } from '../utils/time';

// Human labels for the six probe types — mirrors the list page and the
// DeviceDetail section (there is no shared map in the codebase).
const TEST_TYPE_LABELS: Record<DiagnosticsTestType, string> = {
  ping: 'Ping',
  'port-check': 'Port check',
  traceroute: 'Traceroute',
  'dns-check': 'DNS check',
  'route-lookup': 'Route lookup',
  capture: 'Capture',
};

/** Triggers a browser download of an already-fetched blob under `name`. Copied
 *  from Backups.tsx (module-local; the webapp has no shared download helper). */
function saveBlob(blob: Blob, name: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/**
 * Per-run audit detail — the structured result, the persisted params verbatim,
 * and (for capture runs with `diagnostics:capture`) the pcap artifact download.
 * The run-level `error` text is passed through DiagnosticResult's `error` prop;
 * per-result error fields are not rendered (matching the Task-4 section).
 */
export default function DiagnosticRunDetail() {
  const { runId = '' } = useParams();
  const { formatDateTime } = useTimeFormat();
  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  const runQuery = useQuery({
    queryKey: ['diagnostic-run', runId],
    queryFn: () => api.getDiagnosticRun(runId),
  });

  // Client-side mirror of the server's artifact gate — the server stays the
  // authority; this only hides the button for users who cannot download.
  const canCapture = can('diagnostics:capture');

  async function handleDownload() {
    if (downloading) return;
    setDownloading(true);
    setDownloadError(null);
    try {
      const blob = await api.downloadDiagnosticArtifact(runId);
      saveBlob(blob, `diagnostic-${runId}.pcap`);
    } catch (err) {
      setDownloadError(err instanceof Error ? err.message : 'Failed to download the artifact.');
    } finally {
      setDownloading(false);
    }
  }

  const run = runQuery.data;

  return (
    <Layout title="Diagnostic run">
      <div className="mb-3">
        <Link to="/diagnostics" className="text-sm text-muted-foreground hover:text-secondary">
          ← Back to diagnostics
        </Link>
      </div>

      {runQuery.isError ? (
        <p className="text-sm text-danger-fg">
          Failed to load run: {(runQuery.error as Error)?.message ?? 'not found'}
        </p>
      ) : !run ? (
        <p className="text-sm text-muted-foreground">Loading run…</p>
      ) : (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
            <RunStatusBadge status={run.status} />
            {run.deviceName ? (
              <Link to={`/devices/${run.deviceId}`} className="font-medium text-secondary hover:text-foreground">
                {run.deviceName}
              </Link>
            ) : (
              <span className="font-medium text-secondary">{run.deviceId}</span>
            )}
            <span className="text-muted-foreground">{TEST_TYPE_LABELS[run.testType] ?? run.testType}</span>
            <span className="text-muted-foreground">
              {formatDateTime(run.startedAt)}
              {run.finishedAt ? ` → ${formatDateTime(run.finishedAt)}` : ''}
              {run.durationMs != null ? ` · ${formatDurationMs(run.durationMs)}` : ''}
            </span>
            <span className="text-muted-foreground">
              Executed by <span className="text-secondary">{run.executedByName ?? run.executedBy ?? '—'}</span>
            </span>
          </div>

          <section className="mb-4">
            <h2 className="mb-1 text-xs font-medium uppercase tracking-wide text-faint">Params</h2>
            {/* Persisted params ARE meant to be shown verbatim — audit view, not an
                error path (brief Step 4). */}
            <pre className="max-h-64 overflow-auto rounded bg-code-bg p-2 font-mono text-[11px] leading-relaxed text-code-fg">
              {JSON.stringify(run.params, null, 2)}
            </pre>
          </section>

          <DiagnosticResult
            testType={run.testType}
            result={run.result}
            error={run.error}
            artifactAvailable={canCapture && !!run.artifactAvailable}
            onDownloadArtifact={canCapture ? handleDownload : undefined}
          />

          {downloadError && <p className="mt-2 text-sm text-danger-fg">{downloadError}</p>}
        </>
      )}
    </Layout>
  );
}