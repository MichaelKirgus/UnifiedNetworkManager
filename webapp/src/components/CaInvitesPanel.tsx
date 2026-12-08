import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Copy, Eye, KeyRound, Mail, Plus, RefreshCw, ShieldOff, X } from 'lucide-react';
import {
  api,
  ApiError,
  NotificationChannel,
  WifiCertInviteCreateResult,
  WifiCertInviteView,
} from '../api/client';
import { can } from '../auth/permissions';
import { ReauthDialog } from './ReauthDialog';

/** True when an error is a 401 (expired 2FA) — callers open the reauth dialog. */
function isReauthError(err: unknown): boolean {
  return err instanceof ApiError && err.status === 401;
}

async function copyToClipboard(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    /* clipboard unavailable (e.g. insecure context) — user can select manually */
  }
}

function statusBadge(status: WifiCertInviteView['status']) {
  const cls =
    status === 'pending'
      ? 'bg-success/15 text-success-fg'
      : status === 'redeemed'
        ? 'bg-muted text-secondary'
        : status === 'expired'
          ? 'bg-warning/15 text-warning-fg'
          : 'bg-danger/15 text-danger-fg';
  return (
    <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${cls}`}>
      {status}
    </span>
  );
}

/**
 * Link/token panel shown right after create or re-show. The raw token is only
 * returned by those two calls (create once, re-show with fresh 2FA) — after
 * this panel closes it cannot be recovered from the list endpoint.
 */
function TokenPanel({ result, onClose }: { result: WifiCertInviteCreateResult; onClose: () => void }) {
  return (
    <div className="rounded-md border border-success-border bg-success/5 p-3 text-xs">
      <div className="mb-1 flex items-start justify-between gap-2">
        <span className="font-semibold">
          Enrollment link for "{result.invite.name}" — share it now. The raw token is not shown again
          after this panel closes (re-show needs fresh 2FA and is audited).
        </span>
        <button type="button" onClick={onClose} aria-label="Close" className="rounded p-0.5 text-secondary hover:text-foreground">
          <X className="h-3.5 w-3.5" />
        </button>
      </div>
      <div className="flex items-center gap-1.5">
        <code className="flex-1 select-all break-all rounded bg-muted/50 px-2 py-1.5 font-mono text-[11px]">
          {result.url}
        </code>
        <button
          type="button"
          onClick={() => void copyToClipboard(result.url)}
          title="Copy link"
          className="rounded-md border p-1.5 hover:bg-muted/40"
        >
          <Copy className="h-3.5 w-3.5" />
        </button>
      </div>
      <p className="mt-1.5 text-[10px] text-faint">
        Recipient opens the link, optionally enters a 6-digit emailed code, and downloads the .p12 +
        root certificate for the enrolled device.
      </p>
    </div>
  );
}

/**
 * CaInvitesPanel — EAP-TLS enrollment invites: mint single-use portal links for
 * pre-enrolled certificates, re-show / resend / revoke them, and watch the CA
 * security audit trail. Viewing needs ca:read; every mutation needs ca:manage;
 * re-showing a link goes through the fresh-2FA ReauthDialog (the API gates it
 * with require2FA and audits every reveal).
 */
export function CaInvitesPanel() {
  const queryClient = useQueryClient();
  const canRead = can('ca:read');
  const canManage = can('ca:manage');

  const invitesQuery = useQuery({
    queryKey: ['caWifiCertInvites'],
    queryFn: api.caWifiCertInvites,
    enabled: canRead,
  });
  const certsQuery = useQuery({
    queryKey: ['caWifiCerts'],
    queryFn: api.caWifiCerts,
    enabled: canManage,
  });
  const channelsQuery = useQuery({
    queryKey: ['notificationChannels'],
    queryFn: api.notificationChannels,
    enabled: canManage,
  });
  const auditQuery = useQuery({
    queryKey: ['caAudit'],
    queryFn: () => api.caAudit({ limit: 100 }),
    enabled: canRead,
  });

  const [createOpen, setCreateOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tokenPanel, setTokenPanel] = useState<WifiCertInviteCreateResult | null>(null);
  const [reauth, setReauth] = useState<{ label: string; retry: () => Promise<void> } | null>(null);

  // Create form state.
  const [serial, setSerial] = useState('');
  const [name, setName] = useState('');
  const [contactEmail, setContactEmail] = useState('');
  const [otpEnabled, setOtpEnabled] = useState(false);
  const [channelId, setChannelId] = useState('');
  const [ttlHours, setTtlHours] = useState('72');

  const invalidateInvites = () => void queryClient.invalidateQueries({ queryKey: ['caWifiCertInvites'] });

  async function submitCreate() {
    if (!serial) {
      setError('Pick the certificate this invite is for.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const body: Parameters<typeof api.caCreateWifiCertInvite>[0] = { serial };
      if (name.trim()) body.name = name.trim();
      if (contactEmail.trim()) body.contactEmail = contactEmail.trim();
      if (otpEnabled) body.otpEnabled = true;
      if (channelId) body.channelId = channelId;
      const ttl = Number(ttlHours);
      if (Number.isFinite(ttl) && ttl >= 1 && ttl <= 720) body.ttlHours = Math.trunc(ttl);
      const res = await api.caCreateWifiCertInvite(body);
      setTokenPanel(res);
      setCreateOpen(false);
      setSerial('');
      setName('');
      setContactEmail('');
      setOtpEnabled(false);
      setChannelId('');
      setTtlHours('72');
      invalidateInvites();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  /** Re-show a pending invite's URL — gated by fresh 2FA server-side. */
  const showLink = async (id: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.caWifiCertInviteLink(id);
      setTokenPanel(res);
    } catch (err) {
      if (isReauthError(err)) setReauth({ label: 'Re-show enrollment link', retry: () => showLink(id) });
      else setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const resend = async (id: string) => {
    setBusy(true);
    setError(null);
    try {
      await api.caResendWifiCertInvite(id);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (row: WifiCertInviteView) => {
    const reason = window.prompt(
      `Revoke the invite for "${row.name}"? The certificate itself stays valid — only the enrollment link dies.\nOptional reason (leave empty for none):`,
    );
    if (reason === null) return; // cancelled
    setBusy(true);
    setError(null);
    try {
      await api.caRevokeWifiCertInvite(row.id, reason.trim() || undefined);
      invalidateInvites();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  if (!canRead && !canManage) return null;

  const invites = invitesQuery.data?.invites ?? [];
  const certs = certsQuery.data?.certificates ?? [];
  const channels: NotificationChannel[] = (channelsQuery.data ?? []).filter((c) => c.enabled);
  const entries = auditQuery.data?.entries ?? [];
  const inputCls = 'w-full rounded-md border bg-background px-2 py-1.5 text-xs';

  return (
    <section className="mb-6 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="inline-flex items-center gap-2 text-sm font-semibold">
          <KeyRound className="h-4 w-4" /> Enrollment invites
          {invites.length > 0 && (
            <span className="rounded bg-muted px-1.5 py-0.5 text-[10px] font-semibold">
              {invites.length}
            </span>
          )}
        </h2>
        <div className="flex flex-wrap items-center gap-2">
          {canManage && (
            <button
              type="button"
              onClick={() => setCreateOpen((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium hover:bg-muted/40"
            >
              <Plus className="h-3.5 w-3.5" /> New invite
            </button>
          )}
          <button
            type="button"
            onClick={() => void invitesQuery.refetch()}
            title="Refresh invites"
            className="rounded-md border p-1.5 hover:bg-muted/40"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {tokenPanel && <TokenPanel result={tokenPanel} onClose={() => setTokenPanel(null)} />}
      {error && (
        <div className="rounded border border-danger-border bg-danger/10 px-3 py-2 text-xs text-danger-fg">
          {error}
        </div>
      )}

      {createOpen && canManage && (
        <div className="space-y-2 rounded-md border p-3">
          <div className="grid gap-2 sm:grid-cols-2">
            <label className="text-xs">
              <span className="mb-1 block font-medium">Certificate *</span>
              <select value={serial} onChange={(e) => setSerial(e.target.value)} className={inputCls}>
                <option value="">— pick an enrolled certificate —</option>
                {certs
                  .filter((c) => c.status !== 'revoked')
                  .map((c) => (
                    <option key={c.serial} value={c.serial}>
                      {c.name} ({c.cn}) — {c.serial.slice(0, 10)}…
                    </option>
                  ))}
              </select>
            </label>
            <label className="text-xs">
              <span className="mb-1 block font-medium">Label (optional)</span>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Defaults to the cert CN"
                className={inputCls}
              />
            </label>
            <label className="text-xs">
              <span className="mb-1 block font-medium">Contact email (optional)</span>
              <input
                value={contactEmail}
                onChange={(e) => setContactEmail(e.target.value)}
                type="email"
                className={inputCls}
              />
            </label>
            <label className="text-xs">
              <span className="mb-1 block font-medium">Link TTL (hours, 1–720)</span>
              <input
                value={ttlHours}
                onChange={(e) => setTtlHours(e.target.value)}
                type="number"
                min={1}
                max={720}
                className={inputCls}
              />
            </label>
            <label className="text-xs">
              <span className="mb-1 block font-medium">
                Notification channel (optional — enables resend + OTP mail)
              </span>
              <select value={channelId} onChange={(e) => setChannelId(e.target.value)} className={inputCls}>
                <option value="">— link only —</option>
                {channels.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.typeLabel ?? c.channelType})
                  </option>
                ))}
              </select>
            </label>
            <label className="flex items-center gap-2 text-xs">
              <input
                type="checkbox"
                checked={otpEnabled}
                onChange={(e) => setOtpEnabled(e.target.checked)}
                className="h-3.5 w-3.5"
              />
              Require a 6-digit emailed code at redemption (OTP)
            </label>
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => void submitCreate()}
              disabled={busy}
              className="rounded-md border px-3 py-1.5 text-xs font-medium hover:bg-muted/40 disabled:opacity-50"
            >
              Create invite
            </button>
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="rounded-md border px-3 py-1.5 text-xs font-medium hover:bg-muted/40"
            >
              Cancel
            </button>
          </div>
          <p className="text-[10px] text-faint">
            An invite binds a single-use portal link to an already-enrolled certificate — enroll
            first (plan-gated), then invite. The raw token is returned once; re-showing needs fresh
            2FA.
          </p>
        </div>
      )}

      {canRead && (
        <div className="overflow-x-auto rounded-md border">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b bg-muted/30 text-left text-[10px] uppercase tracking-wide text-secondary">
                <th className="px-2 py-1.5">Invite</th>
                <th className="px-2 py-1.5">Serial</th>
                <th className="px-2 py-1.5">Status</th>
                <th className="px-2 py-1.5">Expires</th>
                <th className="px-2 py-1.5">OTP</th>
                {canManage && <th className="px-2 py-1.5 text-right">Actions</th>}
              </tr>
            </thead>
            <tbody>
              {invites.length === 0 && (
                <tr>
                  <td colSpan={canManage ? 6 : 5} className="px-2 py-3 text-center text-faint">
                    No enrollment invites yet — create one for an enrolled certificate.
                  </td>
                </tr>
              )}
              {invites.map((row) => (
                <tr key={row.id} className="border-b last:border-0">
                  <td className="px-2 py-1.5">
                    <div className="font-medium">{row.name}</div>
                    <div className="text-[10px] text-faint">
                      {row.contactEmail ?? 'no contact'} · by {row.createdBy}
                    </div>
                  </td>
                  <td className="px-2 py-1.5">
                    <span className="font-mono text-[10px]" title={row.serial}>
                      {row.serial.length > 12 ? `${row.serial.slice(0, 9)}…` : row.serial}
                    </span>
                  </td>
                  <td className="px-2 py-1.5">
                    {statusBadge(row.status)}
                    {row.revokedReason && (
                      <div className="mt-0.5 text-[10px] text-faint">{row.revokedReason}</div>
                    )}
                    {row.redeemedAt && (
                      <div className="mt-0.5 text-[10px] text-faint">
                        used {new Date(row.redeemedAt).toLocaleString()}
                      </div>
                    )}
                  </td>
                  <td className="px-2 py-1.5 text-[10px]">{new Date(row.expiresAt).toLocaleString()}</td>
                  <td className="px-2 py-1.5 text-[10px]">
                    {row.otpEnabled ? `on (${row.otpSends} sends)` : '—'}
                  </td>
                  {canManage && (
                    <td className="px-2 py-1.5">
                      <div className="flex justify-end gap-1">
                        {row.status === 'pending' && (
                          <>
                            <button
                              type="button"
                              aria-label={`Show link for ${row.name}`}
                              title="Show the portal link (fresh 2FA + audited)"
                              onClick={() => void showLink(row.id)}
                              disabled={busy}
                              className="rounded-md p-1.5 text-secondary hover:bg-muted hover:text-foreground"
                            >
                              <Eye className="h-3.5 w-3.5" />
                            </button>
                            {row.channelId && (
                              <button
                                type="button"
                                aria-label={`Resend invite for ${row.name}`}
                                title="Re-email the link via the notification channel"
                                onClick={() => void resend(row.id)}
                                disabled={busy}
                                className="rounded-md p-1.5 text-secondary hover:bg-muted hover:text-foreground"
                              >
                                <Mail className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </>
                        )}
                        {(row.status === 'pending' || row.status === 'expired') && (
                          <button
                            type="button"
                            aria-label={`Revoke invite for ${row.name}`}
                            title="Revoke this invite (the certificate stays valid)"
                            onClick={() => void revoke(row)}
                            disabled={busy}
                            className="rounded-md p-1.5 text-secondary hover:bg-danger hover:text-danger-fg"
                          >
                            <ShieldOff className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {canRead && (
        <details className="rounded-md border">
          <summary className="cursor-pointer px-3 py-2 text-xs font-semibold">
            CA security audit trail
            {entries.length > 0 && (
              <span className="ml-1 rounded bg-muted px-1.5 py-0.5 text-[10px] font-semibold">
                {entries.length}
              </span>
            )}
          </summary>
          <div className="overflow-x-auto border-t">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b bg-muted/30 text-left text-[10px] uppercase tracking-wide text-secondary">
                  <th className="px-2 py-1.5">When</th>
                  <th className="px-2 py-1.5">Actor</th>
                  <th className="px-2 py-1.5">Action</th>
                  <th className="px-2 py-1.5">Target</th>
                  <th className="px-2 py-1.5">IP</th>
                </tr>
              </thead>
              <tbody>
                {entries.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-2 py-3 text-center text-faint">
                      No audit entries yet.
                    </td>
                  </tr>
                )}
                {entries.map((e) => (
                  <tr key={e.id} className="border-b last:border-0">
                    <td className="whitespace-nowrap px-2 py-1.5 text-[10px]">
                      {new Date(e.tsMs).toLocaleString()}
                    </td>
                    <td className="px-2 py-1.5 font-mono text-[10px]">{e.actor}</td>
                    <td className="px-2 py-1.5">{e.action}</td>
                    <td className="px-2 py-1.5 text-[10px] text-secondary">
                      {e.targetType}/
                      {e.targetId.length > 12 ? `${e.targetId.slice(0, 9)}…` : e.targetId}
                    </td>
                    <td className="px-2 py-1.5 font-mono text-[10px]">{e.ip ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="border-t px-3 py-1.5">
            <button
              type="button"
              onClick={() => void auditQuery.refetch()}
              className="text-[10px] font-medium text-secondary hover:text-foreground"
            >
              Refresh audit trail
            </button>
          </div>
        </details>
      )}

      {reauth && (
        <ReauthDialog
          contextLabel={reauth.label}
          onClose={() => setReauth(null)}
          onSuccess={() => void reauth.retry()}
        />
      )}
    </section>
  );
}