/**
 * Shared diagnostics result renderer (Task 3).
 *
 * `DiagnosticResult` dispatches on `testType` to one of six internal panels;
 * every numeric goes through the pure helpers in ./format (no raw JSON is
 * ever rendered). `RunStatusBadge` renders the four run statuses for the
 * history rows (Task 5 pages consume it).
 */
import type { ReactNode } from 'react';
import type {
  DiagnosticCaptureSummary,
  DiagnosticDnsCheckResult,
  DiagnosticPingResult,
  DiagnosticPortCheckResult,
  DiagnosticProbeResult,
  DiagnosticRouteLookupResult,
  DiagnosticTracerouteResult,
  DiagnosticsTestType,
} from '../../api/client';
import { STATUS_LABELS, formatByteCount, formatDurationMs, formatLatencyMs } from './format';

export interface DiagnosticResultProps {
  testType: DiagnosticsTestType;
  /** Structured result for the run; null on error/rejected runs. */
  result: DiagnosticProbeResult | DiagnosticCaptureSummary | null;
  /** Failure text; capture passes device-side errors through with a 200. */
  error?: string | null;
  /** True when a downloadable artifact (pcap) exists. */
  artifactAvailable?: boolean;
  onDownloadArtifact?: () => void;
}

/** Danger banner for run failure text — the same tokens the forms use. */
function ErrorBanner({ text }: { text: string }) {
  return (
    <div className="rounded-md border border-danger-border bg-danger px-3 py-2 text-sm text-danger-fg">
      {text}
    </div>
  );
}

/** One label/value pair inside a panel's definition list. */
function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-xs uppercase tracking-wide text-secondary">{label}</dt>
      <dd className="text-foreground">{children}</dd>
    </div>
  );
}

function PingPanel({ result }: { result: DiagnosticPingResult }) {
  return (
    <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-3">
      <Field label="Reachability">
        {result.reachable ? (
          <span className="text-success-fg">Reachable</span>
        ) : (
          <span className="text-danger-fg">Not reachable</span>
        )}
      </Field>
      <Field label="Sent / received">{`${result.sent}/${result.received}`}</Field>
      <Field label="Avg">{formatLatencyMs(result.avgMs)}</Field>
      <Field label="Jitter">{formatLatencyMs(result.jitterMs)}</Field>
      <Field label="Loss">{`${result.lossPercent}%`}</Field>
    </dl>
  );
}

function PortCheckPanel({ result }: { result: DiagnosticPortCheckResult }) {
  return (
    <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-3">
      <Field label="Host">{result.host}</Field>
      <Field label="Port">{result.port}</Field>
      <Field label="Protocol">{result.protocol}</Field>
      <Field label="State">
        {result.open ? (
          <span className="text-success-fg">Open</span>
        ) : (
          <span className="text-danger-fg">Closed</span>
        )}
      </Field>
      <Field label="Latency">{formatLatencyMs(result.latencyMs)}</Field>
    </dl>
  );
}

function TraceroutePanel({ result }: { result: DiagnosticTracerouteResult }) {
  return (
    <div className="space-y-2">
      <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm">
        <Field label="Target">{result.target}</Field>
        <Field label="Status">
          {result.completed ? (
            <span className="text-success-fg">Completed</span>
          ) : (
            <span className="text-warning-fg">Not completed</span>
          )}
        </Field>
      </dl>
      <table className="w-full text-left text-sm">
        <thead>
          <tr className="border-b border-border text-xs uppercase tracking-wide text-faint">
            <th className="py-2 pr-3 font-medium">Hop</th>
            <th className="py-2 pr-3 font-medium">IP</th>
            <th className="py-2 font-medium">RTT (min / avg / max)</th>
          </tr>
        </thead>
        <tbody>
          {result.hops.map((hop) => (
            <tr key={hop.hop} className="border-b border-border last:border-0">
              <td className="py-2 pr-3">{hop.hop}</td>
              <td className="py-2 pr-3">{hop.ip ?? '*'}</td>
              <td className="py-2">
                {hop.rttMs
                  ? `${formatLatencyMs(hop.rttMs[0])} / ${formatLatencyMs(hop.rttMs[1])} / ${formatLatencyMs(hop.rttMs[2])}`
                  : '—'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DnsCheckPanel({ result }: { result: DiagnosticDnsCheckResult }) {
  return (
    <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm">
      <Field label="Name">{result.name}</Field>
      <Field label="Latency">{formatLatencyMs(result.latencyMs)}</Field>
      <Field label="Addresses">{result.addresses.join(', ') || '—'}</Field>
      <Field label="Servers">{result.serversUsed.join(', ') || '—'}</Field>
    </dl>
  );
}

function RouteLookupPanel({ result }: { result: DiagnosticRouteLookupResult }) {
  return (
    <div className="space-y-2">
      <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-3">
        <Field label="Target">{result.target}</Field>
        {result.route ? (
          <>
            <Field label="Interface">{result.route.interface ?? '—'}</Field>
            <Field label="Gateway">{result.route.gateway ?? '—'}</Field>
            <Field label="Source">{result.route.source ?? '—'}</Field>
          </>
        ) : (
          <Field label="Route">
            <span className="text-muted-foreground">No route to target</span>
          </Field>
        )}
      </dl>
      {result.arp.length > 0 && (
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-border text-xs uppercase tracking-wide text-faint">
              <th className="py-2 pr-3 font-medium">IP</th>
              <th className="py-2 pr-3 font-medium">MAC</th>
              <th className="py-2 font-medium">Interface</th>
            </tr>
          </thead>
          <tbody>
            {result.arp.map((entry) => (
              <tr key={`${entry.ip}-${entry.interface ?? ''}`} className="border-b border-border last:border-0">
                <td className="py-2 pr-3">{entry.ip}</td>
                <td className="py-2 pr-3">{entry.mac ?? '—'}</td>
                <td className="py-2">{entry.interface ?? '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function CapturePanel({
  result,
  artifactAvailable,
  onDownloadArtifact,
}: {
  result: DiagnosticCaptureSummary;
  artifactAvailable?: boolean;
  onDownloadArtifact?: () => void;
}) {
  return (
    <div className="space-y-3">
      {result.truncated && (
        <span className="inline-flex rounded-full bg-warning px-2 py-0.5 text-xs font-medium text-warning-fg">
          Truncated
        </span>
      )}
      <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
        <Field label="Packets">{result.packetCount}</Field>
        <Field label="Bytes">{formatByteCount(result.byteCount)}</Field>
        <Field label="Duration">{formatDurationMs(result.durationMs)}</Field>
        <Field label="Filter">
          <code className="rounded bg-muted px-1.5 py-0.5 text-xs">{result.filter}</code>
        </Field>
      </dl>
      {result.topTalkers.length > 0 && (
        <div className="space-y-1">
          <p className="text-xs uppercase tracking-wide text-secondary">Top talkers</p>
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-border text-xs uppercase tracking-wide text-faint">
                <th className="py-2 pr-3 font-medium">IP</th>
                <th className="py-2 font-medium">Packets</th>
              </tr>
            </thead>
            <tbody>
              {result.topTalkers.map((talker) => (
                <tr key={talker.ip} className="border-b border-border last:border-0">
                  <td className="py-2 pr-3">{talker.ip}</td>
                  <td className="py-2">{talker.count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {result.protocols.length > 0 && (
        <div className="space-y-1">
          <p className="text-xs uppercase tracking-wide text-secondary">Protocols</p>
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-border text-xs uppercase tracking-wide text-faint">
                <th className="py-2 pr-3 font-medium">Protocol</th>
                <th className="py-2 font-medium">Packets</th>
              </tr>
            </thead>
            <tbody>
              {result.protocols.map((entry) => (
                <tr key={entry.proto} className="border-b border-border last:border-0">
                  <td className="py-2 pr-3">{entry.proto}</td>
                  <td className="py-2">{entry.count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {artifactAvailable === true && onDownloadArtifact && (
        <button
          type="button"
          onClick={onDownloadArtifact}
          className="rounded-md border border-border px-3 py-1.5 text-sm font-medium text-foreground hover:bg-muted"
        >
          Download pcap
        </button>
      )}
    </div>
  );
}

/** Pick the panel for the run's test type; the cast is safe because the API
 *  guarantees the result shape matches the test type. */
function renderPanel(
  testType: DiagnosticsTestType,
  result: DiagnosticProbeResult | DiagnosticCaptureSummary,
  artifactAvailable: boolean | undefined,
  onDownloadArtifact: (() => void) | undefined,
): ReactNode {
  switch (testType) {
    case 'ping':
      return <PingPanel result={result as DiagnosticPingResult} />;
    case 'port-check':
      return <PortCheckPanel result={result as DiagnosticPortCheckResult} />;
    case 'traceroute':
      return <TraceroutePanel result={result as DiagnosticTracerouteResult} />;
    case 'dns-check':
      return <DnsCheckPanel result={result as DiagnosticDnsCheckResult} />;
    case 'route-lookup':
      return <RouteLookupPanel result={result as DiagnosticRouteLookupResult} />;
    case 'capture':
      return (
        <CapturePanel
          result={result as DiagnosticCaptureSummary}
          artifactAvailable={artifactAvailable}
          onDownloadArtifact={onDownloadArtifact}
        />
      );
  }
}

/**
 * Renders one diagnostics run's result: the error banner (when the run
 * carries failure text — capture passes device-side errors through with a
 * 200), the type-specific panel, or the "No result recorded." placeholder
 * when there is neither.
 */
export function DiagnosticResult({ testType, result, error, artifactAvailable, onDownloadArtifact }: DiagnosticResultProps) {
  if (result == null) {
    return (
      <div className="space-y-2">
        {error ? <ErrorBanner text={error} /> : <p className="text-sm text-muted-foreground">No result recorded.</p>}
      </div>
    );
  }
  return (
    <div className="space-y-3">
      {error && <ErrorBanner text={error} />}
      {renderPanel(testType, result, artifactAvailable, onDownloadArtifact)}
    </div>
  );
}

const RUN_STATUS_STYLES: Record<'ok' | 'error' | 'timeout' | 'rejected', string> = {
  ok: 'bg-success text-success-fg border-success-border',
  error: 'bg-danger text-danger-fg border-danger-border',
  timeout: 'bg-warning text-warning-fg border-warning-border',
  rejected: 'bg-muted text-muted-foreground border-border',
};

/** Status pill for diagnostics history rows — visual only. */
export function RunStatusBadge({ status }: { status: 'ok' | 'error' | 'timeout' | 'rejected' }) {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${RUN_STATUS_STYLES[status]}`}
    >
      {STATUS_LABELS[status]}
    </span>
  );
}
