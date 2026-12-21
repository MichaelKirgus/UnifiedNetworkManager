import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import { Layout } from '../components/Layout';
import { StatusBadge } from '../components/StatusBadge';
import { api } from '../api/client';

// Detail view for one durable application identity (Plan 2 Task 9): health
// status + reasons, last-seen/stale-since, profile and source. Read-only —
// health evaluation is the appObservability worker's job (Plan 2 Task 7);
// writes land through plans (2FA-gated) in later plans.

/** ISO timestamp → local string; tolerates null/invalid (fresh rows have none). */
function fmtSeen(iso: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
}

const SEVERITY_DOT: Record<string, string> = {
  critical: 'bg-danger',
  warning: 'bg-warning',
};

export default function ApplicationDetail() {
  const { id = '' } = useParams();
  const query = useQuery({ queryKey: ['application', id], queryFn: () => api.application(id) });
  const app = query.data;

  return (
    <Layout title="Application">
      <div className="mb-3">
        <Link to="/applications" className="text-sm text-muted-foreground hover:text-secondary">
          ← Back to applications
        </Link>
      </div>

      {query.isError ? (
        <p className="text-sm text-danger-fg">
          Failed to load application: {(query.error as Error)?.message ?? 'not found'}
        </p>
      ) : !app ? (
        <p className="text-sm text-muted-foreground">Loading application…</p>
      ) : (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
            <span className="text-lg font-medium">{app.name}</span>
            <StatusBadge status={app.status} />
            {app.profileName && (
              <span className="text-muted-foreground">
                Profile: <span className="text-secondary">{app.profileName}</span>
              </span>
            )}
            {app.deviceName && (
              <span className="text-muted-foreground">
                Device: <span className="text-secondary">{app.deviceName}</span>
              </span>
            )}
          </div>

          <section className="mb-4">
            <h2 className="mb-1 text-xs font-medium uppercase tracking-wide text-secondary">
              Health
            </h2>
            {app.healthReasons.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                {app.status === 'HEALTHY'
                  ? 'No health findings.'
                  : 'No health findings recorded yet — the health worker evaluates seeded profiles on its interval.'}
              </p>
            ) : (
              <ul className="space-y-1">
                {app.healthReasons.map((r, i) => (
                  <li key={i} className="flex items-start gap-2 text-sm">
                    <span
                      className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${SEVERITY_DOT[r.severity] ?? 'bg-muted'}`}
                    />
                    <span className="text-secondary">{r.message}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section>
            <h2 className="mb-1 text-xs font-medium uppercase tracking-wide text-secondary">
              Details
            </h2>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
              <dt className="text-muted-foreground">Last seen</dt>
              <dd className="font-mono text-xs">{fmtSeen(app.lastSeenAt)}</dd>
              <dt className="text-muted-foreground">Stale since</dt>
              <dd className="font-mono text-xs">{fmtSeen(app.staleSince)}</dd>
              <dt className="text-muted-foreground">Image</dt>
              <dd className="font-mono text-xs">{app.image ?? '—'}</dd>
              <dt className="text-muted-foreground">Source</dt>
              <dd className="font-mono text-xs">{app.sourceKind}</dd>
            </dl>
          </section>
        </>
      )}
    </Layout>
  );
}