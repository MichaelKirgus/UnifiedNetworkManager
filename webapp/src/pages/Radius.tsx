import { useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, Check, ChevronDown, ChevronRight, Copy, Download, Eye, EyeOff, Fingerprint, KeyRound, Loader2, Network, Pencil, Plus, RefreshCw, Router, Server, ShieldCheck, ShieldOff, Trash2, TriangleAlert, Upload } from 'lucide-react';
import { Layout } from '../components/Layout';
import { PageTabs, type PageTab } from '../components/PageTabs';
import { DialogShell } from '../components/DialogShell';
import { DataTable, DataTableColumn } from '../components/DataTable';
import { useServerTable } from '../components/useServerTable';
import { ReauthDialog } from '../components/ReauthDialog';
import { CaInvitesPanel } from '../components/CaInvitesPanel';
import { api, ApiError, CaStatus, CaKeyType, CaImportResult, CertIdentity, CaDnFields, CaRebootstrapResult, ClientCertTemplate, Device, RadiusAuthLogRow, RadiusNasClient, RadiusServerCertSummary, RadiusSlaveMonitorSnapshot, RadiusSlaveStatus, RadiusStatus, RadiusUserProfile, Secret, WlanMobileconfigSsid, WifiClientCert } from '../api/client';
import { can } from '../auth/permissions';
import { useTimeFormat } from '../utils/time';
import { createAndExecuteSystemPlan, stepResultOf, waitForPlan, useExecutionMode } from '../executionMode';
import { bannerDangerCls, bannerSuccessCls, bannerWarningCls, btnIconCls, btnPrimaryCls, btnSecondaryCls, chipDangerCls, chipNeutralCls, chipPrimaryCls, chipSuccessCls, chipWarningCls, fieldCls, fieldCompactCls, fieldErrorCls, helpCls, labelCls, labelStackedCls } from '../components/styles';

/**
 * Every mutation on this page (NAS clients, user profiles, EAP-TLS client-cert
 * enroll / revoke) flows through the 2FA-gated plan workflow as a SYSTEM plan —
 * there is no direct mutation route left. In Execute mode the plan is created AND run; in
 * Plan mode it is saved without executing ("saved" notice); in Read-Only mode
 * nothing happens. A 401 (expired 2FA) opens the revalidation dialog and retries.
 */

/** Inline "plan saved, not executed" notice for Plan mode. */
function SavedPlanNotice({ text }: { text: string }) {
  return (
    <div className={`text-success-fg ${bannerSuccessCls}`}>
      <Check size={14} className="mt-0.5 shrink-0" />
      {text}
    </div>
  );
}

/** Read-only banner for dialogs/forms when the global mode is readonly. */
function ReadOnlyNotice() {
  return (
    <div className="flex items-start gap-2 rounded border border-warning-border bg-warning px-3 py-2 text-xs text-warning-fg">
      <EyeOff size={14} className="mt-0.5 shrink-0" />
      Read-only mode is active — this action cannot be saved or executed. Switch to Plan or Execute in the top bar.
    </div>
  );
}

/** Error box for a failed plan-based action. */
function ActionError({ message }: { message: string }) {
  return <div className="rounded border border-danger-border bg-danger px-3 py-2 text-xs text-danger-fg">{message}</div>;
}

/** True when an error is a 401 (expired 2FA) — callers open the reauth dialog. */
function isReauthError(err: unknown): boolean {
  return err instanceof ApiError && err.status === 401;
}

/** Triggers a browser download of an already-fetched blob under `name`. */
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

/** Base64 → Blob (for the P12 download). */
function base64ToBlob(b64: string, type = 'application/x-pkcs12'): Blob {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new Blob([bytes], { type });
}

/**
 * Client platforms that import the EAP-TLS cert. Windows/Android/iOS/macOS all
 * consume PKCS#12 (.p12) — PEM is offered as a generic fallback (Linux, custom
 * supplicants). `steps` = short per-platform import instructions shown in the
 * install dialog after the download starts.
 */
const INSTALL_PLATFORMS: Array<{ id: string; label: string; format: 'pem' | 'p12'; steps: string[] }> = [
  {
    id: 'windows',
    label: 'Windows (.p12)',
    format: 'p12',
    steps: [
      'Double-click the .p12 file and follow the Personal Certificates import wizard.',
      'Enter the password shown below when prompted (twice).',
      'Keep "Export this private key" selected; finish the wizard. The cert appears in certmgr.msc → Personal.',
    ],
  },
  {
    id: 'android',
    label: 'Android (.p12)',
    format: 'p12',
    steps: [
      'Copy the .p12 file to the phone (e.g. via USB or a shared link).',
      'Settings → Security → Encryption & credentials → Install certificates → VPN and apps.',
      'Pick the .p12 file and enter the password shown below.',
    ],
  },
  {
    id: 'ios',
    label: 'iOS (.p12)',
    format: 'p12',
    steps: [
      'Open the .p12 file on the iPhone/iPad (e.g. from Files or Mail).',
      'Settings → General → VPN & Device Management → import the profile, then enter the password shown below.',
      'Trust the UNM CA root under Settings → General → About → Certificate Trust Settings if prompted.',
    ],
  },
  {
    id: 'macos',
    label: 'macOS (.p12)',
    format: 'p12',
    steps: [
      'Double-click the .p12 file and import it into the "login" keychain.',
      'Enter the password shown below when prompted.',
      'In Keychain Access, double-click the imported certificate → Trust → set "When using this certificate" to Always Trust.',
    ],
  },
  {
    id: 'pem',
    label: 'PEM bundle (Linux / other)',
    format: 'pem',
    steps: [
      'The file contains the full chain plus the private key in one PEM document.',
      'Install per your supplicant, e.g. copy to /etc/ssl and reference it from wpa_supplicant/wpa_supplicant-iwd (EAP-TLS).',
    ],
  },
];

/** The optional RADIUS plugin advertises this capability — its presence is what
 * makes the EAP-TLS sections relevant on this instance. */
const RADIUS_CAPABILITY = 'radius';

/** localStorage key for "show the EAP-TLS client-cert section even without a radius plugin". */
const WIFI_FORCE_SHOW_KEY = 'unm.wifiCerts.forceShow';

/**
 * Page tabs — one per view group (shared PageTabs design, same as Flows/Mail).
 * The page used to stack all five sections in one long scroll; each now gets
 * its own tab. Tab visibility mirrors each section's own gate (see Radius()).
 */
type RadiusTab = 'status' | 'slaves' | 'nas' | 'profiles' | 'certs' | 'ca';

function readWifiForceShow(): boolean {
  try {
    return window.localStorage.getItem(WIFI_FORCE_SHOW_KEY) === '1';
  } catch {
    return false;
  }
}

/** Copy text to the clipboard with a transient "copied" state. */
function useCopyState(): [boolean, (text: string) => void] {
  const [copied, setCopied] = useState(false);
  const copy = (text: string) => {
    void navigator.clipboard?.writeText(text).then(
      () => {
        setCopied(true);
        setTimeout(() => setCopied(false), 2_000);
      },
      () => undefined,
    );
  };
  return [copied, copy];
}

/** Password display for a downloaded P12 — mono field + copy button. */
function P12PasswordPanel({ password }: { password: string }) {
  const [copied, copy] = useCopyState();
  return (
    <div className="rounded-md border border-border bg-background p-3">
      <div className={labelCls}>Import password — enter this when the import dialog asks</div>
      <div className="flex items-center gap-2">
        <code className="flex-1 select-all break-all rounded bg-muted/50 px-2 py-1.5 font-mono text-xs">{password}</code>
        <button
          type="button"
          onClick={() => copy(password)}
          title="Copy password"
          className={`shrink-0 ${btnSecondaryCls}`}
        >
          {copied ? <Check className="h-3 w-3 text-success-fg" /> : <Copy className="h-3 w-3" />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <p className="mt-1.5 text-xs text-faint">This is the certificate's stable vault import password — the same one on every .p12 download. Reveal it any time from the password column (fresh 2FA, audited).</p>
    </div>
  );
}

/**
 * Install dialog for one EAP-TLS client cert: pick the target platform, download
 * the matching bundle (P12 for Windows/Android/iOS/macOS, PEM otherwise), and
 * get per-platform import steps + the P12 password.
 */
function WifiInstallDialog({ row, onClose }: { row: WifiClientCert; onClose: () => void }) {
  const [platformId, setPlatformId] = useState('windows');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [p12Password, setP12Password] = useState<string | null>(null);

  const platform = INSTALL_PLATFORMS.find((p) => p.id === platformId) ?? INSTALL_PLATFORMS[0];

  async function download() {
    setBusy(true);
    setError(null);
    try {
      if (platform.format === 'p12') {
        const bundle = await api.caWifiDownloadP12(row.serial);
        saveBlob(base64ToBlob(bundle.p12Base64), `${row.cn}-eaptls.p12`);
        setP12Password(bundle.password);
      } else {
        saveBlob(await api.caWifiDownload(row.serial), `${row.cn}-eaptls.pem`);
        setP12Password(null);
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <DialogShell
      title={`Install certificate — ${row.name}`}
      subtitle={`${row.cn} · valid until ${new Date(row.notAfter).toLocaleDateString()}`}
      icon={<KeyRound className="h-4 w-4" />}
      onClose={onClose}
      maxWidth="max-w-md"
    >
      <div className="space-y-3">
        <label className={labelStackedCls}>
          Target platform
          <select value={platformId} onChange={(e) => setPlatformId(e.target.value)} className={fieldCls}>
            {INSTALL_PLATFORMS.map((p) => (
              <option key={p.id} value={p.id}>{p.label}</option>
            ))}
          </select>
        </label>

        <button
          type="button"
          onClick={() => void download()}
          disabled={busy}
          className={`w-full justify-center ${btnPrimaryCls}`}
        >
          <Download className={`h-3.5 w-3.5 ${busy ? 'animate-pulse' : ''}`} />
          {busy ? 'Preparing…' : `Download ${platform.format === 'p12' ? '.p12 file' : 'PEM bundle'}`}
        </button>

        {error && <div className="text-xs text-danger-fg">{error}</div>}

        {p12Password !== null && (
          <>
            <P12PasswordPanel password={p12Password} />
            <ol className="list-decimal space-y-1 pl-4 text-xs text-secondary">
              {platform.steps.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ol>
          </>
        )}

        {p12Password === null && !error && (
          <p className="text-xs text-faint">Pick the platform matching the device you are configuring, then download. The file contains the full certificate chain plus the private key.</p>
        )}
      </div>
    </DialogShell>
  );
}

/**
 * Credential indicator for one SSID group (metadata only — never a secret
 * value or id). An ABSENT credentialType reads as 'no credential' (Task 6
 * Minor #2): eap-tls/open groups carry no credentialType key on the wire.
 */
function MobileconfigCredentialNote({ ssid }: { ssid: WlanMobileconfigSsid }) {
  if (ssid.credentialConfigured) {
    return (
      <p className="text-xs text-success-fg">
        Credential bound{ssid.credentialType ? ` (${ssid.credentialType})` : ''}
      </p>
    );
  }
  if (ssid.type === 'psk' || ssid.type === 'eap-peap') {
    // No binding-creation UI exists in the webapp — point at the API instead
    // of a dead link (Task 7 brief §3).
    return (
      <p className="text-xs text-warning-fg">
        <span className="font-medium">Credential needed</span>
        {' — '}
        <span>configure a PSK secret via the API (wlanSsidCredentials binding); this UI has no binding editor.</span>
      </p>
    );
  }
  return <p className="text-xs text-faint">No credential needed.</p>;
}

/**
 * SSID-selection dialog for the Apple .mobileconfig enrollment profile.
 * Discovery is per-device (GET /wlan/mobileconfig-options?deviceId=), generation
 * is per-cert (POST /ca/wifi-certs/:serial/mobileconfig). Every group the
 * options route returns is listed — no disabled-SSID filtering (deferred).
 */
function WifiMobileconfigDialog({ row, devices, onClose }: { row: WifiClientCert; devices: Device[]; onClose: () => void }) {
  // The options route is device-gated (the API 400s without a deviceId), so the
  // dialog picks the SSID source device — defaulting to the first registered one.
  const [deviceChoice, setDeviceChoice] = useState<string | null>(null);
  const deviceId = deviceChoice ?? devices[0]?.id ?? '';
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const optionsQuery = useQuery({
    queryKey: ['wlanMobileconfigOptions', deviceId],
    queryFn: () => api.wlanMobileconfigOptions(deviceId),
    enabled: deviceId !== '',
  });
  const ssids = optionsQuery.data?.ssids ?? [];

  function toggleSsid(rawName: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(rawName)) next.delete(rawName);
      else next.add(rawName);
      return next;
    });
  }

  async function generate() {
    if (selected.size === 0) return;
    setBusy(true);
    setError(null);
    try {
      const blob = await api.caWifiMobileconfig(row.serial, Array.from(selected));
      saveBlob(blob, `${row.cn}-wifi.mobileconfig`);
      onClose();
    } catch (err) {
      // Typed errors (400/404/409, body { error, kind }) arrive as ApiError —
      // surface the message; never fail silently.
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <DialogShell
      title={`Enrollment profile — ${row.name}`}
      subtitle={`${row.cn} · Apple .mobileconfig WiFi enrollment`}
      icon={<Network className="h-4 w-4" />}
      onClose={onClose}
      maxWidth="max-w-lg"
    >
      <div className="space-y-3">
        {devices.length > 0 ? (
          <label className={labelStackedCls}>
            SSID source device
            <select
              value={deviceId}
              onChange={(e) => { setDeviceChoice(e.target.value); setSelected(new Set()); setError(null); }}
              className={fieldCls}
            >
              {devices.map((d) => (
                <option key={d.id} value={d.id}>{d.name}</option>
              ))}
            </select>
          </label>
        ) : (
          <p className="text-xs text-faint">No devices registered — SSID discovery needs at least one device with a WLAN plugin.</p>
        )}

        {optionsQuery.isLoading && <p className="text-xs text-faint">Discovering SSID groups…</p>}
        {optionsQuery.isError && (
          <div className="text-xs text-danger-fg">{(optionsQuery.error as Error).message}</div>
        )}

        {ssids.length > 0 && (
          <ul className="space-y-1.5">
            {ssids.map((s) => (
              <li key={s.rawName} className="flex items-start gap-2 rounded border border-border px-2.5 py-2">
                <input
                  type="checkbox"
                  aria-label={`Include SSID ${s.rawName}`}
                  checked={selected.has(s.rawName)}
                  onChange={() => toggleSsid(s.rawName)}
                  disabled={busy}
                  className="mt-0.5"
                />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-mono text-xs font-semibold">{s.rawName}</span>
                    <span className={chipNeutralCls}>{s.type}</span>
                    <span className={chipNeutralCls}>{s.encryptionType}</span>
                    {s.hidden && <span className={chipWarningCls}>hidden</span>}
                  </div>
                  <MobileconfigCredentialNote ssid={s} />
                </div>
              </li>
            ))}
          </ul>
        )}

        {deviceId !== '' && ssids.length === 0 && !optionsQuery.isLoading && !optionsQuery.isError && (
          <p className="text-xs text-faint">No SSID groups discovered for this device.</p>
        )}

        <button
          type="button"
          onClick={() => void generate()}
          disabled={busy || selected.size === 0 || deviceId === ''}
          className={`w-full justify-center ${btnPrimaryCls}`}
        >
          <Download className={`h-3.5 w-3.5 ${busy ? 'animate-pulse' : ''}`} />
          {busy ? 'Generating…' : `Confirm${selected.size > 0 ? ` & download (${selected.size})` : ''}`}
        </button>

        {error && <div className="text-xs text-danger-fg">{error}</div>}
      </div>
    </DialogShell>
  );
}

/** Days until an ISO date (negative when already past). */
function daysUntil(iso?: string | null): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return null;
  return Math.floor((t - Date.now()) / 86_400_000);
}

/** One CA chain element: name, expiry date + colored days-left badge. */
function ChainChip({ label, iso }: { label: string; iso?: string | null }) {
  const { formatDate } = useTimeFormat();
  const d = daysUntil(iso);
  if (d === null) return <span className="text-xs text-faint">{label}: unknown</span>;
  const cls = d < 0 ? 'bg-danger/15 text-danger-fg' : d <= 365 ? 'bg-warning/15 text-warning-fg' : 'bg-success/15 text-success-fg';
  return (
    <span className="inline-flex items-center gap-2 rounded-md border border-border bg-card px-2.5 py-1.5">
      <span className="text-xs font-medium">{label}</span>
      <span className="font-mono text-xs text-secondary">{formatDate(iso!)}</span>
      <span className={`rounded px-1.5 py-0.5 font-mono text-xs font-semibold ${cls}`}>
        {d < 0 ? `expired ${-d}d ago` : `${d}d left`}
      </span>
    </span>
  );
}

/**
 * EAP-TLS client certificates — UNM's own CA issues long-lived certs for 802.1X
 * supplicants: WiFi AND wired clients alike (any EAP-TLS-capable device). Shows
 * the CA chain health, an enrollment form (all fields overridable), and the
 * enrolled-certs table with install/revoke actions.
 *
 * VISIBILITY: EAP-TLS only matters when a RADIUS server plugin is loaded on this
 * instance (capability 'radius'). Without one, the section collapses into a slim
 * hint card — but can be re-shown ("Show anyway", persisted) for setups where an
 * external RADIUS/EAP server consumes UNM-issued certificates. The gate lives in
 * THIS component; all data hooks live in WifiCertsPanel below (rules of hooks).
 */
function WifiCertsSection() {
  // Plugin-aware visibility — is any loaded plugin advertising the 'radius' capability?
  const pluginsQuery = useQuery({ queryKey: ['plugins'], queryFn: api.plugins, staleTime: 5 * 60_000 });
  const radiusLoaded = (pluginsQuery.data ?? []).some((p) => (p.capabilities ?? []).includes(RADIUS_CAPABILITY));
  const [forceShow, setForceShow] = useState(readWifiForceShow);

  function persistForceShow(v: boolean): void {
    setForceShow(v);
    try { window.localStorage.setItem(WIFI_FORCE_SHOW_KEY, v ? '1' : '0'); } catch { /* ignore */ }
  }

  if (!radiusLoaded && !forceShow) {
    return (
      <section className="mb-6 rounded-lg border border-border bg-card p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs text-secondary">
            <KeyRound className="h-4 w-4 shrink-0" />
            <span>
              EAP-TLS client certificates (WiFi and wired 802.1X) are available when a RADIUS server plugin is loaded — none is currently.
              {pluginsQuery.isLoading ? ' Checking plugins…' : ''}
            </span>
          </div>
          <button
            type="button"
            onClick={() => persistForceShow(true)}
            className={btnSecondaryCls}
          >
            Show anyway (external RADIUS)
          </button>
        </div>
      </section>
    );
  }

  return (
    <>
      <WifiCertsPanel radiusLoaded={radiusLoaded} onHide={() => persistForceShow(false)} />
      <CaInvitesPanel />
    </>
  );
}

/** The full EAP-TLS client-cert section body — CA chain health, enrollment form, table. */
export function WifiCertsPanel({ radiusLoaded, onHide }: { radiusLoaded: boolean; onHide: () => void }) {
  const queryClient = useQueryClient();
  const canManage = can('ca:manage');
  // Deleting a revoked cert destroys its stored private key permanently —
  // gated by its OWN permission (ca:certs:delete), not ca:manage.
  const canDelete = can('ca:certs:delete');

  // Install dialog target (a full table row, or a minimal one right after enrollment).
  const [installRow, setInstallRow] = useState<WifiClientCert | null>(null);
  // Mobileconfig enrollment dialog target (an issued row).
  const [mobileconfigRow, setMobileconfigRow] = useState<WifiClientCert | null>(null);

  const statusQuery = useQuery({
    queryKey: ['caStatus'],
    queryFn: () => api.caStatus(),
    refetchInterval: 60_000,
  });
  const wifiQuery = useQuery({
    queryKey: ['caWifiCerts'],
    queryFn: () => api.caWifiCerts(),
    refetchInterval: 60_000,
  });

  // Execution mode — every mutation on this page is a system plan.
  const { mode } = useExecutionMode();
  const isPlanMode = mode === 'plan';
  const isReadOnly = mode === 'readonly';

  // Enrollment form state.
  const [name, setName] = useState('');
  const [cn, setCn] = useState('');
  const [organization, setOrganization] = useState('');
  const [organizationalUnit, setOrganizationalUnit] = useState('');
  const [sans, setSans] = useState('');
  const [keyType, setKeyType] = useState<CaKeyType>('ec-p256');
  const [days, setDays] = useState('');

  // Enrollment templates — pure metadata (CRUD is NOT plan-gated); USING one
  // still enrolls through the 'ca.client-cert.enroll' system plan.
  const templatesQuery = useQuery({
    queryKey: ['caClientCertTemplates'],
    queryFn: () => api.caClientCertTemplates(),
    enabled: canManage,
  });
  const [templateId, setTemplateId] = useState('');
  const [templatesOpen, setTemplatesOpen] = useState(false);
  const templates: ClientCertTemplate[] = templatesQuery.data?.templates ?? [];

  /** Fill the enrollment form from a saved template (name stays — it's per-enrollment). */
  function applyTemplate(id: string): void {
    setTemplateId(id);
    const t = templates.find((x) => x.id === id);
    if (!t) return; // 'custom' or unknown id → keep current values.
    setCn(t.cn);
    setOrganization(t.organization);
    setOrganizationalUnit(t.organizationalUnit);
    setSans(t.sans.join(', '));
    setKeyType(t.keyType);
    setDays(t.days == null ? '' : String(t.days));
  }

  // Host autofill — pick a known host (device or documented host) to derive name + CN.
  const devicesQuery = useQuery({ queryKey: ['devices'], queryFn: api.devices, staleTime: 5 * 60_000 });
  // Legacy call (no page/pageSize) → plain array of every row; normalize for safety.
  const docHostsQuery = useQuery({
    queryKey: ['documentedHosts'],
    queryFn: async () => {
      const res = await api.documentedHosts();
      return Array.isArray(res) ? res : res.rows;
    },
    staleTime: 5 * 60_000,
  });

  interface HostOption { value: string; label: string }
  const hostOptions: HostOption[] = [
    ...(devicesQuery.data ?? []).map((d) => ({ value: d.name, label: `device · ${d.name}` })),
    ...(docHostsQuery.data ?? [])
      .filter((h) => h.isActive && (h.dnsNames.length > 0 || h.friendlyName))
      .map((h) => ({ value: h.dnsNames[0] ?? h.friendlyName!, label: `host · ${h.dnsNames[0] ?? h.friendlyName}` })),
  ];

  function applyHost(value: string): void {
    setTemplateId(''); // a host pick is a fresh start, not a template fill
    if (!value) return;
    setName(value);
    setCn(value);
  }

  // Plan-based action state (enroll + revokes share the reauth dialog).
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedPlan, setSavedPlan] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [reauth, setReauth] = useState<{ label: string; retry: () => Promise<void> } | null>(null);

  async function submitEnroll() {
    if (isReadOnly) return; // Read-Only — button disabled; safety net.
    setBusy(true);
    setError(null);
    const input: Record<string, unknown> = {
      name: name.trim(),
      cn: cn.trim() || undefined,
      organization: organization.trim() || undefined,
      organizationalUnit: organizationalUnit.trim() || undefined,
      sans: sans.split(',').map((s) => s.trim()).filter(Boolean),
      keyType,
      days: days.trim() === '' ? undefined : Number(days),
    };
    const attempt = async () => {
      const planId = await createAndExecuteSystemPlan('ca.client-cert.enroll', input, mode);
      if (isPlanMode) {
        setSavedPlan(true);
        return;
      }
      // Execute mode: the executor signs via the CA — poll until done and read
      // the new serial from the step result.
      const detail = await waitForPlan(planId);
      void queryClient.invalidateQueries({ queryKey: ['caWifiCerts'] });
      setName(''); setCn(''); setOrganization(''); setOrganizationalUnit(''); setSans(''); setDays(''); setTemplateId('');
      const r = stepResultOf(detail.steps[0] ?? { result: null }) as { serial?: string; cn?: string; issuer?: string; notBefore?: string; notAfter?: string };
      if (!r.serial) throw new Error('Plan succeeded but no certificate serial was returned');
      // Offer the install dialog immediately — the fresh cert is ready to ship.
      setInstallRow({
        name: r.cn ?? String(input.name),
        cn: r.cn ?? String(input.name),
        organization: '',
        organizationalUnit: '',
        sans: [],
        keyType,
        serial: r.serial,
        issuer: r.issuer ?? '',
        notBefore: r.notBefore ?? new Date().toISOString(),
        notAfter: r.notAfter ?? new Date().toISOString(),
        status: 'issued',
        createdAt: new Date().toISOString(),
      });
    };
    try {
      await attempt();
    } catch (err) {
      if (isReauthError(err)) setReauth({ label: 'Enroll client certificate', retry: submitEnroll });
      else setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  /** Revoke one serial through a system plan (ca.client-cert.revoke). */
  async function doRevoke(serial: string, label: string) {
    if (isReadOnly) return; // Read-Only — safety net.
    setBusy(true);
    setError(null);
    const attempt = async () => {
      const planId = await createAndExecuteSystemPlan('ca.client-cert.revoke', { serial }, mode);
      if (isPlanMode) {
        setNotice(`Revoke of ${label} saved as a plan — it was NOT executed. Open the Plans center to run it later (or schedule it).`);
        return;
      }
      await waitForPlan(planId);
      void queryClient.invalidateQueries({ queryKey: ['caWifiCerts'] });
    };
    try {
      await attempt();
    } catch (err) {
      if (isReauthError(err)) setReauth({ label: `Revoke ${label}`, retry: () => doRevoke(serial, label) });
      else setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  /** Revoke many serials through ONE system plan (ca.client-cert.bulk-revoke). */
  async function doRevokeBulk(serials: string[], label: string) {
    if (isReadOnly) return; // Read-Only — safety net.
    setBusy(true);
    setError(null);
    const attempt = async () => {
      const planId = await createAndExecuteSystemPlan('ca.client-cert.bulk-revoke', { serials }, mode);
      if (isPlanMode) {
        setNotice(`Bulk revoke of ${label} saved as a plan — it was NOT executed. Open the Plans center to run it later (or schedule it).`);
        return;
      }
      await waitForPlan(planId);
      void queryClient.invalidateQueries({ queryKey: ['caWifiCerts'] });
    };
    try {
      await attempt();
    } catch (err) {
      if (isReauthError(err)) setReauth({ label: `Bulk revoke ${label}`, retry: () => doRevokeBulk(serials, label) });
      else setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const revokeWifi = async (row: WifiClientCert) => {
    if (!window.confirm(`Revoke "${row.name}" (${row.cn})? The certificate stops being usable for new EAP-TLS authentications and can no longer be downloaded.`)) return;
    await doRevoke(row.serial, row.name);
  };

  /** Permanently delete one REVOKED cert (ca.client-cert.delete) — frees its name for re-enrollment. */
  async function doDelete(serial: string, label: string) {
    if (isReadOnly) return; // Read-Only — safety net.
    setBusy(true);
    setError(null);
    const attempt = async () => {
      const planId = await createAndExecuteSystemPlan('ca.client-cert.delete', { serial }, mode);
      if (isPlanMode) {
        setNotice(`Delete of ${label} saved as a plan — it was NOT executed. Open the Plans center to run it later (or schedule it).`);
        return;
      }
      await waitForPlan(planId);
      void queryClient.invalidateQueries({ queryKey: ['caWifiCerts'] });
    };
    try {
      await attempt();
    } catch (err) {
      if (isReauthError(err)) setReauth({ label: `Delete ${label}`, retry: () => doDelete(serial, label) });
      else setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const deleteWifi = async (row: WifiClientCert) => {
    if (!window.confirm(`Delete "${row.name}" (${row.cn})? The certificate record and its stored private key are destroyed permanently — this cannot be undone. The name becomes available for a new enrollment, the serial stays on the RADIUS revocation list (the old certificate can never authenticate again), and its RADIUS reply profile and any pending enrollment invites are removed.`)) return;
    await doDelete(row.serial, row.name);
  };

  const renewMutation = useMutation({
    mutationFn: () => api.caRenewIntermediate(),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['caStatus'] });
    },
  });

  // P12 password reveal — separate permission (ca:passwords:read) + fresh 2FA,
  // audited server-side on every reveal.
  const canReadPasswords = can('ca:passwords:read');
  const [revealedPw, setRevealedPw] = useState<{ serial: string; password: string } | null>(null);
  const revealPassword = async (serial: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.caWifiPassword(serial);
      setRevealedPw({ serial, password: res.password });
    } catch (err) {
      if (isReauthError(err)) setReauth({ label: 'Reveal P12 import password', retry: () => revealPassword(serial) });
      else setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  // Template management dialog (create / edit). Templates are metadata only —
  // plain mutations, no plan workflow.
  const [templateDialog, setTemplateDialog] = useState<{ id?: string } | null>(null);
  const invalidateTemplates = () => void queryClient.invalidateQueries({ queryKey: ['caClientCertTemplates'] });

  const deleteTemplateMutation = useMutation({
    mutationFn: (id: string) => api.deleteClientCertTemplate(id),
    onSuccess: invalidateTemplates,
  });

  const [rootFormat, setRootFormat] = useState<'pem' | 'cer' | 'p7b'>('pem');
  const downloadRoot = async () => {
    try {
      saveBlob(await api.caRootBundle(rootFormat), `unm-ca-root.${rootFormat}`);
    } catch (err) {
      alert((err as Error).message);
    }
  };

  const status: CaStatus | undefined = statusQuery.data?.status;
  const certs = wifiQuery.data?.certificates ?? [];

  const certColumns: DataTableColumn<WifiClientCert>[] = [
    {
      header: 'Name / CN',
      key: 'name',
      width: 200,
      exportValue: (row) => row.name,
      render: (row) => (
        <div>
          <div className="font-medium">{row.name}</div>
          {row.cn !== row.name && <div className="font-mono text-xs text-secondary">CN: {row.cn}</div>}
          {(row.organization || row.organizationalUnit) && (
            <div className="text-xs text-faint">{[row.organization, row.organizationalUnit].filter(Boolean).join(' / ')}</div>
          )}
        </div>
      ),
    },
    { header: 'Key', key: 'keyType', width: 120, render: (row) => <span className="font-mono text-xs">{row.keyType}</span> },
    {
      header: 'Serial',
      key: 'serial',
      width: 160,
      exportValue: (row) => row.serial,
      render: (row) => <span className="font-mono text-xs" title={row.serial}>{row.serial.length > 16 ? `${row.serial.slice(0, 13)}…` : row.serial}</span>,
    },
    {
      header: 'Validity',
      key: 'notAfter',
      width: 140,
      sortAccessor: (row) => daysUntil(row.notAfter) ?? Number.MAX_SAFE_INTEGER,
      exportValue: (row) => row.notAfter,
      render: (row) => {
        const d = daysUntil(row.notAfter);
        const validCls = row.status === 'revoked' ? 'text-faint' : d !== null && d < 0 ? 'bg-danger/15 text-danger-fg' : d !== null && d <= 30 ? 'bg-warning/15 text-warning-fg' : 'bg-success/15 text-success-fg';
        return (
          <span className={`rounded px-1.5 py-0.5 font-mono text-xs font-semibold ${validCls}`}>
            {row.status === 'revoked' ? 'revoked' : d !== null && d < 0 ? `expired ${-d}d ago` : `${d}d left`}
          </span>
        );
      },
    },
    {
      header: 'Status',
      key: 'status',
      width: 100,
      render: (row) =>
        row.status === 'revoked' ? (
          <span className={chipDangerCls}>revoked</span>
        ) : (
          <span className={chipSuccessCls}>issued</span>
        ),
    },
    ...(canReadPasswords
      ? [
          {
            header: 'Password',
            key: 'passwordReveal',
            width: 64,
            sortable: false,
            filterable: false,
            excludeFromExport: true,
            render: (row: WifiClientCert) =>
              row.status !== 'revoked' ? (
                <button
                  type="button"
                  aria-label={`Reveal P12 password for ${row.name}`}
                  onClick={() => void revealPassword(row.serial)}
                  title="Reveal the stored P12 import password (fresh 2FA + audited)"
                  className={btnIconCls}
                >
                  <Eye className="h-4 w-4" />
                </button>
              ) : null,
          },
        ]
      : []),
    ...(canManage || canDelete
      ? [
          {
            header: 'Actions',
            key: 'actions',
            width: 128,
            sortable: false,
            filterable: false,
            excludeFromExport: true,
            render: (row: WifiClientCert) =>
              row.status === 'revoked'
                ? (canDelete ? (
                    // Revoked certs have nothing else to do — deletion is the
                    // only remaining lifecycle step (frees the name, destroys
                    // the stored key). The serial stays on the RADIUS
                    // enforcement list, so the old cert can never re-auth.
                    <button
                      type="button"
                      aria-label={`Delete certificate ${row.name}`}
                      onClick={() => void deleteWifi(row)}
                      title="Delete this revoked certificate permanently — the name becomes available for a new enrollment"
                      className="rounded-md p-1.5 text-secondary hover:bg-danger hover:text-danger-fg"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  ) : null)
                : (canManage ? (
                    <div className="flex gap-1">
                      <button type="button" aria-label={`Download certificate ${row.name}`} onClick={() => setInstallRow(row)} title="Download for Windows / Android / iOS / macOS (.p12) or PEM bundle" className={btnIconCls}>
                        <Download className="h-4 w-4" />
                      </button>
                      <button type="button" aria-label={`Enrollment profile for ${row.name}`} onClick={() => setMobileconfigRow(row)} title="Enrollment profile (.mobileconfig) — generate an Apple WiFi enrollment profile embedding this certificate and the selected SSIDs" className={btnIconCls}>
                        <Network className="h-4 w-4" />
                      </button>
                      <button type="button" aria-label={`Revoke certificate ${row.name}`} onClick={() => void revokeWifi(row)} title="Revoke this certificate" className="rounded-md p-1.5 text-secondary hover:bg-danger hover:text-danger-fg">
                        <ShieldOff className="h-4 w-4" />
                      </button>
                    </div>
                  ) : null),
          },
        ]
      : []),
  ];

  return (
    <div className="space-y-3">
      {revealedPw && (
        <div className="rounded-md border border-border p-2">
          <P12PasswordPanel password={revealedPw.password} />
          <button type="button" onClick={() => setRevealedPw(null)} className="mt-1 text-xs font-medium text-secondary hover:text-foreground">
            Hide password
          </button>
        </div>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          {!radiusLoaded && (
            <span className={chipWarningCls}>no RADIUS plugin</span>
          )}
          {!radiusLoaded && (
            <button type="button" onClick={onHide} title="Hide this section again — it reappears automatically when a RADIUS plugin is loaded" className={btnSecondaryCls}>
              Hide
            </button>
          )}
        </div>
        {canManage && (
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" onClick={() => setTemplatesOpen(true)} title="Reusable enrollment presets — fill the form with one click" className={btnSecondaryCls}>
              <KeyRound className="h-3.5 w-3.5" /> Templates{templates.length ? ` (${templates.length})` : ''}
            </button>
            <div className="inline-flex items-center gap-1">
              <select
                value={rootFormat}
                onChange={(e) => setRootFormat(e.target.value as 'pem' | 'cer' | 'p7b')}
                aria-label="Root bundle format"
                title="Root certificate format: PEM text, DER (.cer — Windows import dialog) or PKCS#7 (.p7b — RADIUS trust stores / mobile profiles)"
                className={fieldCompactCls}
              >
                <option value="pem">PEM</option>
                <option value="cer">DER (.cer)</option>
                <option value="p7b">PKCS#7 (.p7b)</option>
              </select>
              <button type="button" onClick={downloadRoot} className={btnSecondaryCls}>
                <Download className="h-3.5 w-3.5" /> Root bundle
              </button>
            </div>
            <button
              type="button"
              onClick={() => renewMutation.mutate()}
              disabled={renewMutation.isPending}
              title="Renew the intermediate CA now — same key, new validity window clamped to the root expiry minus 7 days (the chain can never break)"
              className={btnSecondaryCls}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${renewMutation.isPending ? 'animate-spin' : ''}`} />
              {renewMutation.isPending ? 'Renewing… (up to 90s)' : 'Renew intermediate'}
            </button>
          </div>
        )}
      </div>

      {/* CA chain health — the guard that keeps issued certs valid. */}
      <div className="flex flex-wrap items-center gap-2">
        {status ? (
          <>
            <ChainChip label="Root" iso={status.rootNotAfter} />
            <ChainChip label="Intermediate" iso={status.intermediateNotAfter ?? null} />
            <span className="font-mono text-xs text-faint">step-ca {status.version}</span>
          </>
        ) : (
          <span className="text-xs text-warning-fg">{statusQuery.isError ? 'CA unreachable — chain status unknown' : 'Loading CA status…'}</span>
        )}
      </div>

      {/* Enrollment form. */}
      {canManage && (
        <div className="rounded-lg border border-border bg-card p-3">
          <div className="mb-2 flex items-center justify-between gap-2">
            <span className="text-xs font-medium">Enroll a new client certificate</span>
            {canManage && (
              <button type="button" onClick={() => setTemplatesOpen(true)} className="inline-flex items-center gap-1 text-xs font-medium text-primary underline-offset-2 hover:underline">
                Manage templates…
              </button>
            )}
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {canManage && (
              <>
                <label className={labelStackedCls}>
                  Template
                  <select value={templateId} onChange={(e) => applyTemplate(e.target.value)} disabled={!templates.length} title={templates.length ? undefined : 'No templates yet — create one via "Manage templates"'} className={fieldCls}>
                    <option value="">Custom (no template)</option>
                    {templates.map((t) => (
                      <option key={t.id} value={t.id}>{t.name}</option>
                    ))}
                  </select>
                </label>
                <label className={labelStackedCls}>
                  Fill from host
                  <select value="" onChange={(e) => applyHost(e.target.value)} title="Pick a known device or documented host to pre-fill name + CN" className={fieldCls}>
                    <option value="">— pick a host —</option>
                    {hostOptions.map((h) => (
                      <option key={`${h.label}:${h.value}`} value={h.value}>{h.label}</option>
                    ))}
                  </select>
                </label>
              </>
            )}
            <label className={labelStackedCls}>
              Name *
              <input value={name} onChange={(e) => setName(e.target.value)} placeholder="office-ap-01" className={fieldCls} />
            </label>
            <label className={labelStackedCls}>
              CN (defaults to name)
              <input value={cn} onChange={(e) => setCn(e.target.value)} placeholder={name || 'office-ap-01'} className={fieldCls} />
            </label>
            <label className={labelStackedCls}>
              Organization (O)
              <input value={organization} onChange={(e) => setOrganization(e.target.value)} placeholder="Acme Corp" className={fieldCls} />
            </label>
            <label className={labelStackedCls}>
              Organizational unit (OU)
              <input value={organizationalUnit} onChange={(e) => setOrganizationalUnit(e.target.value)} placeholder="IT" className={fieldCls} />
            </label>
            <label className={labelStackedCls}>
              Extra SANs (comma-separated)
              <input value={sans} onChange={(e) => setSans(e.target.value)} placeholder="ap01.lan, ap01.example.com" className={fieldCls} />
            </label>
            <label className={labelStackedCls}>
              Key type
              <select value={keyType} onChange={(e) => setKeyType(e.target.value as CaKeyType)} className={fieldCls}>
                <option value="ec-p256">ECDSA P-256 (default)</option>
                <option value="ec-p384">ECDSA P-384</option>
                <option value="rsa-2048">RSA 2048</option>
                <option value="rsa-3072">RSA 3072</option>
                <option value="rsa-4096">RSA 4096</option>
              </select>
            </label>
            <label className={labelStackedCls}>
              Validity (days)
              <input value={days} onChange={(e) => setDays(e.target.value)} placeholder="default 3 years" inputMode="numeric" className={fieldCls} />
            </label>
            <div className="flex items-end justify-end">
              <button
                type="button"
                onClick={() => void submitEnroll()}
                disabled={!name.trim() || busy || isReadOnly}
                title={isReadOnly ? 'Read-only mode — switch to Plan or Execute to make changes' : undefined}
                className={btnPrimaryCls}
              >
                {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <KeyRound className="h-3.5 w-3.5" />}
                {isPlanMode ? 'Save as plan' : busy ? 'Enrolling…' : 'Enroll'}
              </button>
            </div>
          </div>
          <p className="mt-2 text-xs text-faint">
            The validity is clamped to the CA chain expiry minus a 7-day safety margin — issued certificates can never outlive their issuer.
            Post-quantum key types (e.g. ML-DSA) are not offered yet: current supplicant/EAP-TLS stacks do not accept them; ECDSA P-256 is the default.
          </p>
          {isReadOnly && <div className="mt-2"><ReadOnlyNotice /></div>}
          {savedPlan && (
            <div className="mt-2">
              <SavedPlanNotice text={`Enrollment of ${name.trim() || 'the certificate'} saved as a plan — it was NOT executed. Open the Plans center to run it later (or schedule it).`} />
            </div>
          )}
          {error && !reauth && <div className="mt-2"><ActionError message={error} /></div>}
        </div>
      )}

      {/* Enrolled certs table. */}
      <DataTable
        columns={certColumns}
        rows={certs}
        rowKey={(row) => row.serial}
        storageKey="radius-wifi-certs"
        searchPlaceholder="Search client certificates…"
        emptyMessage="No EAP-TLS client certificates enrolled yet."
        isFetching={wifiQuery.isFetching}
        autoRefresh={{ intervalMs: 60_000, queries: [wifiQuery] }}
        selectable={canManage}
        bulkActions={
          canManage
            ? [
                {
                  label: 'Revoke selected',
                  confirm: (count) => `Revoke ${count} certificate${count === 1 ? '' : 's'}? They stop working for new EAP-TLS authentications immediately and can no longer be downloaded.`,
                  enabled: (rows) => rows.some((r) => r.status !== 'revoked'),
                  onClick: async (selected) => {
                    const serials = selected.filter((r) => r.status !== 'revoked').map((r) => r.serial);
                    await doRevokeBulk(serials, `${serials.length} certificate${serials.length === 1 ? '' : 's'}`);
                  },
                },
              ]
            : undefined
        }
      />

      {renewMutation.isSuccess && (
        <p className="text-xs text-success-fg">Intermediate renewed — now valid until {renewMutation.data.intermediateNotAfter ? new Date(renewMutation.data.intermediateNotAfter).toLocaleDateString() : 'a later date'}.</p>
      )}
      {renewMutation.isError && (
        <p className="text-xs text-danger-fg">{(renewMutation.error as Error).message}</p>
      )}

      {/* Plan-mode notice for revokes (enroll has its own inline notice). */}
      {notice && !savedPlan && (
        <div className={`text-success-fg ${bannerSuccessCls}`}>
          <Check size={14} className="mt-0.5 shrink-0" />
          <span>{notice}</span>
          <button type="button" onClick={() => setNotice(null)} className="ml-auto shrink-0 font-medium underline-offset-2 hover:underline">Dismiss</button>
        </div>
      )}

      {/* Install dialog — platform picker + P12 password. */}
      {installRow && <WifiInstallDialog row={installRow} onClose={() => setInstallRow(null)} />}

      {/* Mobileconfig enrollment dialog — SSID picker + profile download. */}
      {mobileconfigRow && (
        <WifiMobileconfigDialog
          row={mobileconfigRow}
          devices={devicesQuery.data ?? []}
          onClose={() => setMobileconfigRow(null)}
        />
      )}

      {/* Enrollment templates manager (metadata CRUD — not plan-gated). */}
      {templatesOpen && canManage && (
        <TemplatesDialog
          templates={templates}
          loading={templatesQuery.isLoading}
          deleteError={deleteTemplateMutation.isError ? (deleteTemplateMutation.error as Error).message : null}
          onClose={() => setTemplatesOpen(false)}
          onNew={() => setTemplateDialog({})}
          onEdit={(t) => setTemplateDialog({ id: t.id })}
          onDelete={(t) => {
            if (!window.confirm(`Delete template "${t.name}"? Enrollments already issued are unaffected.`)) return;
            deleteTemplateMutation.mutate(t.id);
          }}
        />
      )}

      {/* Template create/edit form. */}
      {templateDialog && canManage && (
        <TemplateFormDialog
          template={templateDialog.id ? templates.find((t) => t.id === templateDialog.id) : undefined}
          existingNames={templates.map((t) => t.name)}
          onClose={() => setTemplateDialog(null)}
          onSaved={() => {
            invalidateTemplates();
            setTemplateDialog(null);
          }}
        />
      )}

      {/* 2FA revalidation for plan-based actions (enroll / revoke). */}
      {reauth && (
        <div onClick={(e) => e.stopPropagation()}>
          <ReauthDialog
            contextLabel={reauth.label}
            onClose={() => setReauth(null)}
            onSuccess={async () => {
              const retry = reauth.retry;
              setReauth(null);
              try { await retry(); } catch { /* error state already shown */ }
            }}
          />
        </div>
      )}
    </div>
  );
}

/** Enrollment templates manager — list + create/edit/delete. Templates are pure
 *  metadata (subject fields, SANs, key type, validity), so CRUD is a plain
 *  mutation; USING a template still enrolls through the plan-gated workflow. */
function TemplatesDialog({
  templates, loading, deleteError, onClose, onNew, onEdit, onDelete,
}: {
  templates: ClientCertTemplate[];
  loading: boolean;
  deleteError: string | null;
  onClose: () => void;
  onNew: () => void;
  onEdit: (t: ClientCertTemplate) => void;
  onDelete: (t: ClientCertTemplate) => void;
}) {
  return (
    <DialogShell
      title="Enrollment templates"
      subtitle="Reusable presets for the enrollment form — pick one to pre-fill CN, O/OU, SANs, key type and validity."
      icon={<KeyRound className="h-4 w-4" />}
      onClose={onClose}
      maxWidth="max-w-xl"
      footer={
        <div className="flex items-center justify-end gap-2">
          <button type="button" onClick={onNew} className={btnPrimaryCls}>
            <Plus className="h-3.5 w-3.5" /> New template
          </button>
          <button type="button" onClick={onClose} className={btnSecondaryCls}>Done</button>
        </div>
      }
    >
      {loading ? (
        <p className="text-xs text-secondary">Loading templates…</p>
      ) : templates.length === 0 ? (
        <p className="text-xs text-secondary">No templates yet — create one to pre-fill the enrollment form.</p>
      ) : (
        <div className="space-y-1.5">
          {templates.map((t) => (
            <div key={t.id} className="flex items-center gap-2 rounded-md border border-border bg-background px-2.5 py-2">
              <div className="min-w-0 flex-1">
                <div className="truncate text-xs font-medium">{t.name}</div>
                <div className="truncate font-mono text-xs text-faint">
                  {[t.cn && `CN ${t.cn}`, t.organization, t.organizationalUnit && `OU ${t.organizationalUnit}`].filter(Boolean).join(' · ') || 'subject from enrollment name'}
                  {t.sans.length > 0 && ` · +${t.sans.length} SAN${t.sans.length === 1 ? '' : 's'}`}
                </div>
              </div>
              <span className="shrink-0 font-mono text-xs text-secondary">{t.keyType}</span>
              <span className="shrink-0 font-mono text-xs text-faint">{t.days == null ? 'CA default' : `${t.days}d`}</span>
              <button type="button" onClick={() => onEdit(t)} title={`Edit "${t.name}"`} className={`shrink-0 ${btnSecondaryCls}`}>
                <Pencil className="h-3 w-3" /> Edit
              </button>
              <button type="button" onClick={() => onDelete(t)} title={`Delete "${t.name}"`} className={`shrink-0 ${btnSecondaryCls}`}>
                <Trash2 className="h-3 w-3" /> Delete
              </button>
            </div>
          ))}
        </div>
      )}
      {deleteError && <p className="mt-2 text-xs text-danger-fg">{deleteError}</p>}
    </DialogShell>
  );
}

/** Create/edit form for one enrollment template. */
function TemplateFormDialog({
  template, existingNames, onClose, onSaved,
}: {
  /** The template being edited; undefined = creating a new one. */
  template?: ClientCertTemplate;
  /** All current template names (for the uniqueness hint). */
  existingNames: string[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(template?.name ?? '');
  const [cn, setCn] = useState(template?.cn ?? '');
  const [organization, setOrganization] = useState(template?.organization ?? '');
  const [organizationalUnit, setOrganizationalUnit] = useState(template?.organizationalUnit ?? '');
  const [sans, setSans] = useState((template?.sans ?? []).join(', '));
  const [keyType, setKeyType] = useState<CaKeyType>(template?.keyType ?? 'ec-p256');
  const [days, setDays] = useState(template?.days == null ? '' : String(template.days));

  const mutation = useMutation({
    mutationFn: async () => {
      const body = {
        name: name.trim(),
        cn: cn.trim() || undefined,
        organization: organization.trim() || undefined,
        organizationalUnit: organizationalUnit.trim() || undefined,
        sans: sans.split(',').map((s) => s.trim()).filter(Boolean),
        keyType,
        days: days.trim() === '' ? null : Number(days),
      };
      if (template) return api.updateClientCertTemplate(template.id, body);
      return api.createClientCertTemplate(body);
    },
    onSuccess: onSaved,
  });

  const nameClash = template ? existingNames.includes(name.trim()) : false;

  return (
    <DialogShell
      title={template ? `Edit template "${template.name}"` : 'New enrollment template'}
      subtitle="Metadata only — enrolling with a template still goes through the plan workflow."
      icon={<KeyRound className="h-4 w-4" />}
      onClose={onClose}
      maxWidth="max-w-md"
      footer={
        <div className="flex items-center justify-end gap-2">
          {mutation.isError && (
            <span className="mr-auto text-xs text-danger-fg">{(mutation.error as Error).message}</span>
          )}
          <button type="button" onClick={onClose} className={btnSecondaryCls}>Cancel</button>
          <button
            type="button"
            onClick={() => mutation.mutate()}
            disabled={!name.trim() || nameClash || mutation.isPending}
            title={nameClash ? 'A template with this name already exists' : undefined}
            className={btnPrimaryCls}
          >
            {mutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {template ? 'Save changes' : 'Create template'}
          </button>
        </div>
      }
    >
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <label className={labelStackedCls}>
          Name *
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="office-wifi" className={nameClash ? fieldErrorCls : fieldCls} />
        </label>
        <label className={labelStackedCls}>
          CN (empty = enrollment name)
          <input value={cn} onChange={(e) => setCn(e.target.value)} placeholder="" className={fieldCls} />
        </label>
        <label className={labelStackedCls}>
          Organization (O)
          <input value={organization} onChange={(e) => setOrganization(e.target.value)} placeholder="Acme Corp" className={fieldCls} />
        </label>
        <label className={labelStackedCls}>
          Organizational unit (OU)
          <input value={organizationalUnit} onChange={(e) => setOrganizationalUnit(e.target.value)} placeholder="IT" className={fieldCls} />
        </label>
        <label className={`sm:col-span-2 ${labelStackedCls}`}>
          Extra SANs (comma-separated)
          <input value={sans} onChange={(e) => setSans(e.target.value)} placeholder="ap01.lan, ap01.example.com" className={fieldCls} />
        </label>
        <label className={labelStackedCls}>
          Key type
          <select value={keyType} onChange={(e) => setKeyType(e.target.value as CaKeyType)} className={fieldCls}>
            <option value="ec-p256">ECDSA P-256 (default)</option>
            <option value="ec-p384">ECDSA P-384</option>
            <option value="rsa-2048">RSA 2048</option>
            <option value="rsa-3072">RSA 3072</option>
            <option value="rsa-4096">RSA 4096</option>
          </select>
        </label>
        <label className={labelStackedCls}>
          Validity (days, empty = CA default)
          <input value={days} onChange={(e) => setDays(e.target.value)} inputMode="numeric" placeholder="default" className={fieldCls} />
        </label>
      </div>
    </DialogShell>
  );
}

/** Human label per inventory source behind a matched clientName. */
const CLIENT_KIND_LABEL: Record<string, string> = {
  'documented-host': 'documented', 'live-host': 'discovered', cert: 'cert',
};

/**
 * Shared "Client" column for the auth-log and slave-events tables — both are
 * RadiusAuthLogRow, so one definition serves both. Shows the inventory name
 * (from read-time enrichment) with a kind badge and a detail tooltip; the raw
 * Calling-Station-Id (client MAC) renders beneath as a faint mono line, since
 * for unknown clients the MAC is the only handle. A row with neither name nor
 * MAC renders a faint dash. Badge classes mirror the Result column's chip
 * pattern (muted/secondary tone — identity, not accept/reject).
 */
const clientColumn: DataTableColumn<RadiusAuthLogRow> = {
  key: 'clientName',
  header: 'Client',
  width: 220,
  render: (r) => (
    <span title={r.clientDetail ?? undefined}>
      {r.clientName && (
        <>
          {r.clientName}{' '}
          <span className={chipNeutralCls}>
            {CLIENT_KIND_LABEL[r.clientKind ?? ''] ?? r.clientKind ?? ''}
          </span>
        </>
      )}
      {r.callingStationId && <span className="block font-mono text-xs text-faint">{r.callingStationId}</span>}
      {!r.clientName && !r.callingStationId && <span className="text-faint">—</span>}
    </span>
  ),
  exportValue: (r) => [r.clientName, r.callingStationId].filter(Boolean).join(' / '),
};

/**
 * Split a Called-Station-Id into BSSID / SSID parts for the auth-log columns.
 * AP firmware reports it in whatever shape it likes — "BSSID:SSID" (dash or
 * colon), Cisco dot notation (00a0.57a8.1eb1), bare 12-hex, SSID-only, an IP
 * or a hostname. Only a LEADING MAC is split (anchored — no bogus mid-string
 * splits); everything else yields nulls and the NAS column falls back to the
 * raw value, so nothing a NAS reported is ever hidden. The BSSID comes back
 * in the reported shape (copy/paste-comparable against the AP config), never
 * normalized.
 */
export function parseCalledStationId(value: string | null | undefined): { bssid: string | null; ssid: string | null } {
  if (!value) return { bssid: null, ssid: null };
  const m = value.match(
    /^(?:([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|([0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}|[0-9a-fA-F]{12}(?=[:.\-\s]|$))/,
  );
  if (!m) return { bssid: null, ssid: null };
  const bssid = m[0];
  const ssid = value.slice(bssid.length).replace(/^[:-]/, '');
  return { bssid, ssid: ssid || null };
}

// BSSID / SSID / NAS-name split of Called-Station-Id — shared by the auth-log
// and slave-events tables. Unparseable shapes (SSID-only, hostname, IP) show
// a faint dash in the BSSID/SSID columns; the NAS column then renders the raw
// Called-Station-Id instead, so unresolved identifiers stay visible.
const bssidColumn: DataTableColumn<RadiusAuthLogRow> = {
  key: 'bssid',
  header: 'BSSID',
  width: 150,
  exportValue: (row) => parseCalledStationId(row.calledStationId).bssid ?? '',
  render: (row) => {
    const { bssid } = parseCalledStationId(row.calledStationId);
    return bssid
      ? <span className="font-mono text-xs text-secondary">{bssid}</span>
      : <span className="text-faint">—</span>;
  },
};

const ssidColumn: DataTableColumn<RadiusAuthLogRow> = {
  key: 'ssid',
  header: 'SSID',
  width: 130,
  exportValue: (row) => parseCalledStationId(row.calledStationId).ssid ?? '',
  render: (row) => {
    const { ssid } = parseCalledStationId(row.calledStationId);
    return ssid
      ? <span className="text-secondary">{ssid}</span>
      : <span className="text-faint">—</span>;
  },
};

const nasColumn: DataTableColumn<RadiusAuthLogRow> = {
  key: 'nasName',
  header: 'NAS name',
  width: 160,
  exportValue: (row) => row.nasName ?? row.calledStationId ?? '',
  render: (row) =>
    row.nasName ? (
      <span className="font-medium">{row.nasName}</span>
    ) : row.calledStationId ? (
      <span
        className="font-mono text-xs text-faint"
        title="Not mapped to a NAS client — add its BSSID (or name/IP) under RADIUS → NAS clients"
      >
        {row.calledStationId}
      </span>
    ) : (
      <span className="text-faint">—</span>
    ),
};

/**
 * RADIUS self-monitoring + auth log. The radiusMonitor worker probes the
 * sidecar every minute with UNM's internal probe client (any well-formed reply
 * = alive — the EAP-only site answers the PAP test with Access-Reject) and
 * audits radpostauth for failed logins, which it turns into notifications.
 * This section shows the latest probe outcome + recent auth attempts (the
 * unsuccessful-login audit trail). Read-only; requires radius:read.
 */
function RadiusStatusSection() {
  const canRead = can('radius:read');
  const { formatDateTime } = useTimeFormat();

  // Same capability gate as the other RADIUS sections.
  const pluginsQuery = useQuery({ queryKey: ['plugins'], queryFn: api.plugins, staleTime: 5 * 60_000 });
  const radiusLoaded = (pluginsQuery.data ?? []).some((p) => (p.capabilities ?? []).includes(RADIUS_CAPABILITY));

  const statusQuery = useQuery({
    queryKey: ['radiusStatus'],
    queryFn: () => api.radiusStatus(),
    enabled: canRead,
    refetchInterval: 30_000,
  });

  const [filter, setFilter] = useState<'all' | 'reject' | 'accept'>('all');
  // Page-owned filter; any change resets the table to page 1 (hook behavior).
  const extra = useMemo(() => ({ result: filter === 'all' ? '' : filter }), [filter]);

  // Server-side pagination — rows are fetched per page by the API. The endpoint
  // has no sort param (always newest first), so header sorting stays disabled.
  const table = useServerTable<{ result: string }, RadiusAuthLogRow>({
    fetcher: async (p) => {
      const res = await api.radiusAuthLog({
        result: p.result === 'reject' || p.result === 'accept' ? p.result : undefined,
        search: p.q,
        page: p.page,
        pageSize: p.pageSize,
      });
      // Paged mode always returns the envelope; guard for safety.
      return Array.isArray(res) ? { rows: res, total: res.length } : { rows: res.rows, total: res.total };
    },
    extra,
    storageKey: 'radius-auth-log',
    enabled: canRead && radiusLoaded,
  });

  // Debounce the table's built-in quick search into the committed server query (300 ms).
  const qTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  function onSearchInput(v: string) {
    if (qTimer.current) clearTimeout(qTimer.current);
    qTimer.current = setTimeout(() => table.setQ(v.trim()), 300);
  }

  if (!canRead) return null;
  if (!radiusLoaded) return null;

  const status: RadiusStatus | undefined = statusQuery.data;
  const probe = status?.probe ?? null;
  const logRows: RadiusAuthLogRow[] = table.data?.rows ?? [];

  const logColumns: DataTableColumn<RadiusAuthLogRow>[] = [
    {
      header: 'Time',
      key: 'authdate',
      width: 170,
      sortAccessor: (row) => new Date(row.authdate).getTime(),
      render: (row) => <span className="text-secondary">{formatDateTime(row.authdate)}</span>,
    },
    { header: 'User (cert CN)', key: 'username', width: 200, render: (row) => <span className="font-medium">{row.username}</span> },
    {
      header: 'Result',
      key: 'result',
      width: 110,
      render: (row) =>
        row.result === 'reject' ? (
          <span className={chipDangerCls}>rejected</span>
        ) : row.result === 'accept' ? (
          <span className={chipSuccessCls}>accepted</span>
        ) : (
          <span className="text-faint">{row.result ?? '—'}</span>
        ),
    },
    clientColumn,
    bssidColumn,
    ssidColumn,
    nasColumn,
  ];

  // Probe chip — ok is the expected steady state (Access-Reject IS healthy).
  const probeChip = !probe ? (
    <span className={chipNeutralCls}>no data yet</span>
  ) : probe.outcome === 'ok' ? (
    <span className={`inline-flex items-center gap-1 ${chipSuccessCls}`} title={probe.detail ?? undefined}>
      <Activity className="h-3 w-3" /> {probe.packetType} · {probe.latencyMs != null ? `${probe.latencyMs}ms` : ''}
    </span>
  ) : (
    <span className={`inline-flex items-center gap-1 ${chipDangerCls}`} title={probe.detail ?? undefined}>
      {probe.outcome === 'bad-auth' ? 'secret out of sync' : 'unreachable'}
    </span>
  );

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 rounded-lg border border-border p-3">
        {probeChip}
        {!status?.enabled && (
          <span className={chipWarningCls}>RADIUS disabled</span>
        )}
        <span className="text-xs text-secondary" title={probe?.detail ?? undefined}>
          {status?.enabled === false
            ? 'The RADIUS server is switched off — no probe runs while it stays off.'
            : !probe
              ? 'Waiting for the first self-monitoring probe (runs every 60s).'
              : probe.outcome === 'ok'
                ? `Sidecar alive — answered with ${probe.packetType}. The EAP-only site rejects the plain test request, which is exactly what proves it is up and loaded its config.`
                : probe.detail ?? 'Probe failing.'}
        </span>
        {probe && probe.lastProbeAt && (
          <span className="text-xs text-faint" title={probe.detail ?? undefined}>
            last probe {formatDateTime(probe.lastProbeAt)}
          </span>
        )}
        <span className="ml-auto flex items-center gap-2 text-xs text-faint">
          last 24h: <span className="font-medium text-secondary">{status?.last24h.accepts ?? 0} accepted</span> ·{' '}
          <span className={status && status.last24h.rejects > 0 ? 'font-medium text-warning-fg' : 'text-secondary'}>{status?.last24h.rejects ?? 0} rejected</span>
        </span>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-faint">
          Authentication log — one row per completed EAP-TLS attempt (accept and reject). Failed logins raise a notification; rows are kept for the
          configured retention period.
        </p>
        <div className="flex items-center gap-1">
          {(['all', 'reject', 'accept'] as const).map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => setFilter(f)}
              className={`rounded-md px-2 py-1 text-xs font-medium ${filter === f ? 'bg-primary text-white' : 'border border-border hover:bg-muted/40'}`}
            >
              {f}
            </button>
          ))}
        </div>
      </div>

      {table.isError && (
        <p className="text-sm text-danger-fg">Failed to load the auth log: {table.error?.message}</p>
      )}

      <DataTable
        columns={logColumns}
        rows={logRows}
        rowKey={(row) => String(row.id)}
        storageKey="radius-auth-log"
        isFetching={table.isFetching}
        searchPlaceholder="Search auth attempts…"
        onSearch={onSearchInput}
        externalSearch={table.q || null}
        serverPagination={{
          total: table.data?.total ?? 0,
          page: table.page,
          pageSize: table.pageSize,
          onPageChange: table.setPage,
          onPageSizeChange: table.setPageSize,
          // No sort param on this endpoint — header sorting stays disabled.
        }}
        autoRefresh={{ intervalMs: 30_000, queries: [table] }}
        emptyMessage={`No auth attempts logged yet${filter !== 'all' ? ` for this filter` : ''}.`}
      />
    </div>
  );
}

/**
 * RADIUS failover slaves — monitored from the PRIMARY. Every enabled push
 * replication target that carries the `radius` section is a potential failover
 * slave; the radiusMonitor worker polls each one's /replication/slave-status
 * every minute and stores probe outcome + 24h counters (radius_slave_monitor)
 * plus a best-effort mirror of its auth attempts (radius_slave_auth_events).
 * This panel shows that state per slave — reachability, the slave's own probe,
 * sync health, accept/reject counts — with an expandable recent-attempts table.
 * Read-only; requires radius:read + a loaded 'radius' capability.
 */
function RadiusSlavesSection() {
  const canRead = can('radius:read');
  const { formatDateTime } = useTimeFormat();

  // Same capability gate as the other RADIUS sections.
  const pluginsQuery = useQuery({ queryKey: ['plugins'], queryFn: api.plugins, staleTime: 5 * 60_000 });
  const radiusLoaded = (pluginsQuery.data ?? []).some((p) => (p.capabilities ?? []).includes(RADIUS_CAPABILITY));

  const slavesQuery = useQuery({
    queryKey: ['radiusSlaves'],
    queryFn: () => api.radiusSlaves(),
    enabled: canRead && radiusLoaded,
    refetchInterval: 30_000,
  });

  // One expanded slave at a time — its mirrored auth attempts load on demand.
  const [openTargetId, setOpenTargetId] = useState<string | null>(null);
  const openSlave = (slavesQuery.data?.slaves ?? []).find((s) => s.targetId === openTargetId) ?? null;
  const eventsQuery = useQuery({
    queryKey: ['radiusSlaveEvents', openTargetId],
    queryFn: () => api.radiusSlaveEvents(openTargetId as string, { limit: 50 }),
    enabled: canRead && radiusLoaded && openTargetId != null,
    refetchInterval: 30_000,
  });

  if (!canRead) return null;
  if (!radiusLoaded) return null;

  const slaves: RadiusSlaveStatus[] = slavesQuery.data?.slaves ?? [];

  // Sync pill — config replication health (from the target row itself).
  const syncPill = (s: RadiusSlaveStatus) => {
    if (s.lastSyncStatus === 'ok')
      return (
        <span className={chipSuccessCls} title={s.lastSyncAt ? `Last sync ${formatDateTime(s.lastSyncAt)}` : undefined}>
          synced{s.intervalMinutes != null ? ` every ${s.intervalMinutes}m` : ''}
        </span>
      );
    if (s.lastSyncStatus === 'error')
      return <span className={chipDangerCls} title={s.lastSyncAt ? `Last sync ${formatDateTime(s.lastSyncAt)}` : undefined}>sync failed</span>;
    return <span className={chipNeutralCls}>never synced</span>;
  };

  // Status chip — the monitor worker's latest poll of this slave.
  const statusChip = (m: RadiusSlaveMonitorSnapshot | null) => {
    if (!m) return <span className={chipNeutralCls}>no data yet</span>;
    if (!m.reachable)
      return (
        <span className={`inline-flex items-center gap-1 ${chipDangerCls}`} title={m.error ?? undefined}>
          <Server className="h-3 w-3" /> unreachable
        </span>
      );
    if (m.radiusEnabled === false) return <span className={chipWarningCls}>RADIUS off on slave</span>;
    if (m.probeOutcome === 'ok')
      return (
        <span className={`inline-flex items-center gap-1 ${chipSuccessCls}`} title={m.detail ?? undefined}>
          <Activity className="h-3 w-3" /> radiusd alive{m.latencyMs != null ? ` · ${m.latencyMs}ms` : ''}
        </span>
      );
    if (m.probeOutcome === 'bad-auth') return <span className={chipDangerCls} title={m.detail ?? undefined}>secret out of sync</span>;
    if (m.probeOutcome === 'timeout') return <span className={chipDangerCls} title={m.detail ?? undefined}>radiusd unreachable</span>;
    return <span className={chipNeutralCls}>no probe data</span>;
  };

  const eventColumns: DataTableColumn<RadiusAuthLogRow>[] = [
    {
      header: 'Time',
      key: 'authdate',
      width: 170,
      sortAccessor: (row) => new Date(row.authdate).getTime(),
      render: (row) => <span className="text-secondary">{formatDateTime(row.authdate)}</span>,
    },
    { header: 'User (cert CN)', key: 'username', width: 200, render: (row) => <span className="font-medium">{row.username}</span> },
    {
      header: 'Result',
      key: 'result',
      width: 110,
      render: (row) =>
        row.result === 'reject' ? (
          <span className={chipDangerCls}>rejected</span>
        ) : row.result === 'accept' ? (
          <span className={chipSuccessCls}>accepted</span>
        ) : (
          <span className="text-faint">{row.result ?? '—'}</span>
        ),
    },
    clientColumn,
    bssidColumn,
    ssidColumn,
    nasColumn,
  ];

  return (
    <div className="space-y-3">
      {slavesQuery.data && (
        <p className="text-xs text-faint">
          Polled every 60s by the monitor worker · mirror of each slave's auth log (best-effort).
        </p>
      )}

      {slaves.length === 0 ? (
        <div className="rounded-lg border border-border p-3 text-xs text-secondary">
          No failover slaves configured. A slave is a replication target on the{' '}
          <a href="/backups" className="font-medium text-primary underline-offset-2 hover:underline">Backups</a> page (push direction) whose sections include{' '}
          <code className="rounded bg-muted px-1 font-mono text-xs">radius</code> — it receives the NAS allowlist, user profiles and CA trust automatically.
        </div>
      ) : (
        <div className="space-y-2">
          {slaves.map((s) => {
            const m = s.monitor;
            const isOpen = openTargetId === s.targetId;
            return (
              <div key={s.targetId} className="rounded-lg border border-border p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-semibold">{s.name}</span>
                  <span className="font-mono text-xs text-faint" title={s.baseUrl}>
                    {s.baseUrl}
                  </span>
                  {syncPill(s)}
                  {statusChip(m)}
                  <span className="ml-auto flex items-center gap-2 text-xs text-faint">
                    last 24h: <span className="font-medium text-secondary">{m?.accepts24h ?? 0} accepted</span> ·{' '}
                    <span className={m && m.rejects24h > 0 ? 'font-medium text-warning-fg' : 'text-secondary'}>{m?.rejects24h ?? 0} rejected</span>
                  </span>
                </div>
                {m && !m.reachable && m.error && <p className="mt-1.5 text-xs text-danger-fg">{m.error}</p>}
                {m?.lastCheckAt && (
                  <p className="mt-1.5 text-xs text-faint">
                    last checked {formatDateTime(m.lastCheckAt)}
                    {m.radiusEnabled === false ? ' — RADIUS is disabled on this slave, so no probe or counters are collected there.' : ''}
                  </p>
                )}
                <button
                  type="button"
                  onClick={() => setOpenTargetId(isOpen ? null : s.targetId)}
                  className={`mt-2 ${btnSecondaryCls}`}
                >
                  {isOpen ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />} Recent attempts on this slave
                </button>
                {isOpen && (
                  <div className="mt-2">
                    <DataTable
                      columns={eventColumns}
                      rows={eventsQuery.data?.events ?? []}
                      rowKey={(row) => String(row.id)}
                      storageKey={`radius-slave-events-${s.targetId}`}
                      searchPlaceholder="Search attempts…"
                      emptyMessage="No mirrored auth attempts yet — new logins on this slave appear here within a minute."
                      isFetching={eventsQuery.isFetching}
                      autoRefresh={{ intervalMs: 30_000, queries: [eventsQuery] }}
                    />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

/**
 * RADIUS NAS clients — the allowlist of access points / gateways permitted to
 * send RADIUS requests to the unm-radius sidecar. Each row is an IP plus a
 * reference to a secret from the installed credentials providers (same pattern
 * as device plugin assignments) — no plaintext secrets in this table, and the
 * rendered raddb file resolves + decrypts them at render time.
 *
 * VISIBILITY: hidden entirely until either a RADIUS server plugin is loaded
 * (capability 'radius') or rows already exist — on instances without any of
 * that there is nothing to manage here (the EAP-TLS client-cert hint card above explains the
 * missing plugin).
 */
function RadiusNasClientsSection() {
  const queryClient = useQueryClient();
  const canRead = can('radius:read');
  const canWrite = can('radius:write');
  const { mode } = useExecutionMode();
  const [bulkNotice, setBulkNotice] = useState<string | null>(null);
  const [bulkReauth, setBulkReauth] = useState<{ ids: string[]; retry: () => Promise<void> } | null>(null);
  const [rowError, setRowError] = useState<string | null>(null);

  // Same capability gate as the EAP-TLS client-cert section — a 'radius' plugin makes this relevant.
  const pluginsQuery = useQuery({ queryKey: ['plugins'], queryFn: api.plugins, staleTime: 5 * 60_000 });
  const radiusLoaded = (pluginsQuery.data ?? []).some((p) => (p.capabilities ?? []).includes(RADIUS_CAPABILITY));

  /** Bulk removal through ONE system plan (radius.nas-client.bulk-delete). */
  async function doBulkDelete(ids: string[]) {
    if (mode === 'readonly') return; // Read-Only — safety net.
    const attempt = async () => {
      const planId = await createAndExecuteSystemPlan('radius.nas-client.bulk-delete', { ids }, mode);
      if (mode === 'plan') {
        setBulkNotice(`Removal of ${ids.length} NAS client${ids.length === 1 ? '' : 's'} saved as a plan — it was NOT executed. Open the Plans center to run it later (or schedule it).`);
        return;
      }
      await waitForPlan(planId);
      void queryClient.invalidateQueries({ queryKey: ['radiusNasClients'] });
    };
    try {
      await attempt();
    } catch (err) {
      if (isReauthError(err)) setBulkReauth({ ids, retry: () => doBulkDelete(ids) });
      else alert((err as Error).message);
    }
  }

  const clientsQuery = useQuery({
    queryKey: ['radiusNasClients'],
    queryFn: () => api.radiusNasClients(),
    enabled: canRead,
    refetchInterval: 60_000,
  });
  // All secrets (metadata only) — the picker offers every installed credential,
  // same as the device form; single-value types map directly to the shared secret.
  const secretsQuery = useQuery({
    queryKey: ['secrets'],
    queryFn: () => api.secrets(),
    enabled: canWrite && can('secrets:read'),
  });

  const [dialog, setDialog] = useState<{ mode: 'create' } | { mode: 'edit'; row: RadiusNasClient } | null>(null);

  if (!canRead) return null;
  if (!radiusLoaded && (clientsQuery.data ?? []).length === 0) return null;

  const clients = clientsQuery.data ?? [];
  const secrets: Secret[] = secretsQuery.data ?? [];

  const clientColumns: DataTableColumn<RadiusNasClient>[] = [
    { header: 'Name', key: 'name', width: 180, exportValue: (row) => row.name ?? '', render: (row) => <span className="font-medium">{row.name || <span className="text-faint">—</span>}</span> },
    { header: 'IP address', key: 'ip', width: 160, render: (row) => <span className="font-mono text-xs">{row.ip}</span> },
    { header: 'BSSID', key: 'bssid', width: 150, exportValue: (row) => row.bssid ?? '', render: (row) => row.bssid ? <span className="font-mono text-xs">{row.bssid}</span> : <span className="text-faint">—</span> },
    {
      header: 'Shared secret',
      key: 'secretLabel',
      width: 220,
      exportValue: (row) => row.secretLabel ?? '',
      render: (row) =>
        row.secretId ? (
          <span className="inline-flex items-center gap-1.5" title={row.secretType ?? undefined}>
            <KeyRound className="h-3 w-3 text-faint" />
            <span>{row.secretLabel || row.secretId}</span>
            {row.secretType && <span className={`${chipNeutralCls} font-mono`}>{row.secretType}</span>}
          </span>
        ) : (
          <span className={chipWarningCls}>no secret</span>
        ),
    },
    ...(canWrite
      ? [
          {
            header: 'Actions',
            key: 'actions',
            width: 96,
            sortable: false,
            filterable: false,
            excludeFromExport: true,
            render: (row: RadiusNasClient) => (
              <div className="flex gap-1">
                <button type="button" aria-label={`Edit NAS client ${row.name || row.ip}`} onClick={() => setDialog({ mode: 'edit', row })} title="Edit this NAS client" className={btnIconCls}>
                  <Pencil className="h-4 w-4" />
                </button>
                <RadiusDeleteButton id={row.id} label={`${row.name || row.ip}`} onError={(msg) => setRowError(msg)} />
              </div>
            ),
          },
        ]
      : []),
  ];

  return (
    <div className="space-y-3">
      {(!radiusLoaded || canWrite) && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          {!radiusLoaded && (
            <span className={chipWarningCls}>no RADIUS plugin</span>
          )}
          {canWrite && (
            <button type="button" onClick={() => setDialog({ mode: 'create' })} className={btnPrimaryCls}>
              <Plus className="h-3.5 w-3.5" /> Add NAS client
            </button>
          )}
        </div>
      )}

      <p className="text-xs text-faint">
        Access points and gateways allowed to send RADIUS requests (EAP-TLS) to the UNM RADIUS server. The shared secret is picked from your installed
        credentials — single-value secrets (API key, PSK) are used directly; for multi-field types the password/secret half applies. Changes apply live
        without a restart. A localhost entry with a stable dev secret is always present for testing.
      </p>

      {rowError && (
        <div className={`text-danger-fg ${bannerDangerCls}`}>
          <span>{rowError}</span>
          <button type="button" onClick={() => setRowError(null)} className="ml-auto shrink-0 font-medium underline-offset-2 hover:underline">Dismiss</button>
        </div>
      )}

      <DataTable
        columns={clientColumns}
        rows={clients}
        rowKey={(row) => row.id}
        storageKey="radius-nas-clients"
        searchPlaceholder="Search NAS clients…"
        emptyMessage="No NAS clients configured yet."
        isFetching={clientsQuery.isFetching}
        autoRefresh={{ intervalMs: 60_000, queries: [clientsQuery] }}
        selectable={canWrite}
        bulkActions={
          canWrite
            ? [
                {
                  label: 'Remove selected',
                  confirm: (count) => `Remove ${count} NAS client${count === 1 ? '' : 's'}? They will no longer be able to authenticate.`,
                  onClick: async (selected) => {
                    await doBulkDelete(selected.map((r) => r.id));
                  },
                },
              ]
            : undefined
        }
      />

      {bulkNotice && (
        <div className={`text-success-fg ${bannerSuccessCls}`}>
          <Check size={14} className="mt-0.5 shrink-0" />
          <span>{bulkNotice}</span>
          <button type="button" onClick={() => setBulkNotice(null)} className="ml-auto shrink-0 font-medium underline-offset-2 hover:underline">Dismiss</button>
        </div>
      )}

      {dialog && (
        <RadiusNasClientDialog
          initial={dialog.mode === 'edit' ? dialog.row : null}
          secrets={secrets}
          onClose={() => setDialog(null)}
        />
      )}

      {bulkReauth && (
        <div onClick={(e) => e.stopPropagation()}>
          <ReauthDialog
            contextLabel={`Remove ${bulkReauth.ids.length} NAS client${bulkReauth.ids.length === 1 ? '' : 's'}`}
            onClose={() => setBulkReauth(null)}
            onSuccess={async () => {
              const retry = bulkReauth.retry;
              setBulkReauth(null);
              try { await retry(); } catch { /* error already surfaced */ }
            }}
          />
        </div>
      )}
    </div>
  );
}

/** Delete with confirm — runs through a system plan (radius.nas-client.delete).
 *  Icon-only button; failures surface via `onError` (section-level banner) or the reauth dialog. */
function RadiusDeleteButton({ id, label, onError }: { id: string; label: string; onError?: (msg: string) => void }) {
  const queryClient = useQueryClient();
  const { mode } = useExecutionMode();
  const [busy, setBusy] = useState(false);
  const [reauth, setReauth] = useState(false);

  async function doDelete() {
    if (mode === 'readonly') return; // Read-Only — safety net.
    setBusy(true);
    const attempt = async () => {
      const planId = await createAndExecuteSystemPlan('radius.nas-client.delete', { id }, mode);
      if (mode !== 'plan') {
        await waitForPlan(planId);
        void queryClient.invalidateQueries({ queryKey: ['radiusNasClients'] });
      }
    };
    try {
      await attempt();
    } catch (err) {
      if (isReauthError(err)) setReauth(true);
      else onError?.((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button
        type="button"
        aria-label={`Remove NAS client ${label}`}
        onClick={() => {
          if (!window.confirm(`Remove NAS client "${label}"? It will no longer be able to authenticate.`)) return;
          void doDelete();
        }}
        disabled={busy || mode === 'readonly'}
        title={mode === 'readonly' ? 'Read-only mode — switch to Plan or Execute to make changes' : mode === 'plan' ? 'Save removal as plan (not executed)' : 'Remove this NAS client'}
        className="rounded-md p-1.5 text-secondary hover:bg-danger hover:text-danger-fg disabled:opacity-50"
      >
        {busy ? <Loader2 size={16} className="animate-spin" /> : <Trash2 className="h-4 w-4" />}
      </button>
      {reauth && (
        <div onClick={(e) => e.stopPropagation()}>
          <ReauthDialog
            contextLabel={`Remove NAS client ${label}`}
            onClose={() => setReauth(false)}
            onSuccess={async () => {
              setReauth(false);
              try { await doDelete(); } catch { /* error surfaced via onError */ }
            }}
          />
        </div>
      )}
    </>
  );
}

/** Add / edit dialog — IP + name + secret picker (same pattern as device forms).
 *  Submits through a system plan (radius.nas-client.create | .update). */
export function RadiusNasClientDialog({ initial, secrets, onClose }: { initial: RadiusNasClient | null; secrets: Secret[]; onClose: () => void }) {
  const queryClient = useQueryClient();
  const { mode } = useExecutionMode();
  const isPlanMode = mode === 'plan';
  const isReadOnly = mode === 'readonly';
  const [name, setName] = useState(initial?.name ?? '');
  const [ip, setIp] = useState(initial?.ip ?? '');
  const [bssid, setBssid] = useState(initial?.bssid ?? '');
  const [secretId, setSecretId] = useState(initial?.secretId ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [reauth, setReauth] = useState(false);

  async function submit() {
    if (isReadOnly) return; // Read-Only — safety net.
    setBusy(true);
    setError(null);
    const input: Record<string, unknown> = initial
      ? { id: initial.id, name: name.trim() || null, ip: ip.trim(), bssid: bssid.trim() || null, secretId: secretId || null }
      : { name: name.trim() || null, ip: ip.trim(), bssid: bssid.trim() || null, secretId: secretId || null };
    const attempt = async () => {
      const planId = await createAndExecuteSystemPlan(initial ? 'radius.nas-client.update' : 'radius.nas-client.create', input, mode);
      if (isPlanMode) {
        setSaved(true);
        return;
      }
      await waitForPlan(planId);
      void queryClient.invalidateQueries({ queryKey: ['radiusNasClients'] });
      onClose();
    };
    try {
      await attempt();
    } catch (err) {
      if (isReauthError(err)) setReauth(true);
      else setError((err as Error).message);
      setBusy(false);
    }
  }


  // Plan mode: the plan was saved without executing — offer to close.
  if (saved) {
    return (
      <DialogShell
        title={initial ? `Edit NAS client ${initial.name || initial.ip}` : 'Add NAS client'}
        onClose={onClose}
        maxWidth="max-w-md"
        footer={
          <button type="button" onClick={onClose} className={btnPrimaryCls}>
            Close
          </button>
        }
      >
        <SavedPlanNotice text={`NAS client change saved as a plan — it was NOT executed. Open the Plans center to run it later (or schedule it).`} />
      </DialogShell>
    );
  }

  return (
    <>
      <DialogShell
        title={initial ? `Edit NAS client ${initial.name || initial.ip}` : 'Add NAS client'}
        subtitle="Access points / gateways allowed to send RADIUS requests"
        icon={<KeyRound className="h-4 w-4 text-primary" />}
        onClose={onClose}
        maxWidth="max-w-md"
        footer={
          <div className="flex items-center justify-end gap-2">
            <button type="button" onClick={onClose} className={btnSecondaryCls}>Cancel</button>
            <button
              type="submit"
              form="nas-client-form"
              disabled={!ip.trim() || busy || isReadOnly}
              title={isReadOnly ? 'Read-only mode — switch to Plan or Execute to make changes' : undefined}
              className={btnPrimaryCls}
            >
              {busy ? <Loader2 size={14} className="animate-spin" /> : <Check className="h-3.5 w-3.5" />}
              {isPlanMode ? 'Save as plan' : busy ? 'Saving…' : initial ? 'Save changes' : 'Add client'}
            </button>
          </div>
        }
      >
        <form
          id="nas-client-form"
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
          className="space-y-3"
        >
        <label className={labelStackedCls}>
          IP address *
          <input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="192.168.1.50" className={`${fieldCls} font-mono`} />
        </label>
        <label className={labelStackedCls}>
          Name (optional)
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="office-ap-01" className={fieldCls} />
        </label>
        <label className={labelStackedCls}>
          BSSID / radio MAC (optional)
          <input value={bssid} onChange={(e) => setBssid(e.target.value)} placeholder="00-A0-57-A8-1E-B1" className={`${fieldCls} font-mono`} />
          <span className={helpCls}>
            The access point's wireless MAC. Shows the NAS name in the auth log and reject notifications when the AP identifies itself as
            BSSID:SSID (e.g. "00-A0-57-A8-1E-B1:KirgusNET") instead of its IP address.
          </span>
        </label>
        <label className={labelStackedCls}>
          Shared secret *
          <select value={secretId} onChange={(e) => setSecretId(e.target.value)} className={fieldCls}>
            <option value="">No credentials</option>
            {secrets.map((s) => (
              <option key={s.id} value={s.id}>{s.label || s.id} [{s.type}]</option>
            ))}
          </select>
        </label>
        {secrets.length === 0 && can('secrets:read') && (
          <p className="text-xs text-warning-fg">No credentials are visible to you — create one on the Secrets page first.</p>
        )}
        <p className="text-xs text-faint">
          Single-value secrets (API key, PSK) are used directly as the RADIUS shared secret; for multi-field types the password/secret half applies. The
          value is resolved from the credentials provider at render time — it never leaves UNM in plaintext here.
        </p>
        {isReadOnly && <ReadOnlyNotice />}
        {error && !reauth && <ActionError message={error} />}
      </form>
      </DialogShell>

      {reauth && (
        <div onClick={(e) => e.stopPropagation()}>
          <ReauthDialog
            contextLabel={initial ? `Edit NAS client ${initial.name || initial.ip}` : 'Add NAS client'}
            onClose={() => setReauth(false)}
            onSuccess={async () => {
              setReauth(false);
              try { await submit(); } catch { /* dialog stays open */ }
            }}
          />
        </div>
      )}
    </>
  );
}

/** Per-user RADIUS reply profiles (VLAN / static IP / session limits) — keyed by client cert serial. */
function RadiusUserProfilesSection() {
  const queryClient = useQueryClient();
  const canRead = can('radius:read');
  const canWrite = can('radius:write');
  const { mode } = useExecutionMode();
  const [bulkNotice, setBulkNotice] = useState<string | null>(null);
  const [bulkReauth, setBulkReauth] = useState<{ ids: string[]; retry: () => Promise<void> } | null>(null);
  const [rowError, setRowError] = useState<string | null>(null);

  // Same capability gate as the NAS clients section.
  const pluginsQuery = useQuery({ queryKey: ['plugins'], queryFn: api.plugins, staleTime: 5 * 60_000 });
  const radiusLoaded = (pluginsQuery.data ?? []).some((p) => (p.capabilities ?? []).includes(RADIUS_CAPABILITY));

  /** Bulk removal through ONE system plan (radius.profile.bulk-delete). */
  async function doBulkDelete(ids: string[]) {
    if (mode === 'readonly') return; // Read-Only — safety net.
    const attempt = async () => {
      const planId = await createAndExecuteSystemPlan('radius.profile.bulk-delete', { ids }, mode);
      if (mode === 'plan') {
        setBulkNotice(`Removal of ${ids.length} profile${ids.length === 1 ? '' : 's'} saved as a plan — it was NOT executed. Open the Plans center to run it later (or schedule it).`);
        return;
      }
      await waitForPlan(planId);
      void queryClient.invalidateQueries({ queryKey: ['radiusUserProfiles'] });
    };
    try {
      await attempt();
    } catch (err) {
      if (isReauthError(err)) setBulkReauth({ ids, retry: () => doBulkDelete(ids) });
      else alert((err as Error).message);
    }
  }

  const profilesQuery = useQuery({
    queryKey: ['radiusUserProfiles'],
    queryFn: () => api.radiusUserProfiles(),
    enabled: canRead,
    refetchInterval: 60_000,
  });
  // Issued EAP-TLS client certs — the serial picker offers every enrolled cert.
  const wifiCertsQuery = useQuery({
    queryKey: ['caWifiCerts'],
    queryFn: () => api.caWifiCerts(),
    enabled: canWrite,
    staleTime: 5 * 60_000,
  });

  const [dialog, setDialog] = useState<{ mode: 'create' } | { mode: 'edit'; row: RadiusUserProfile } | null>(null);

  if (!canRead) return null;
  if (!radiusLoaded && (profilesQuery.data ?? []).length === 0) return null;

  const profiles = profilesQuery.data ?? [];
  const wifiCerts: WifiClientCert[] = (wifiCertsQuery.data?.certificates ?? []).filter((c) => c.status === 'issued');

  const profileColumns: DataTableColumn<RadiusUserProfile>[] = [
    {
      header: 'Certificate',
      key: 'certName',
      width: 200,
      exportValue: (row) => row.certName ?? row.name ?? row.serial,
      render: (row) => (
        <div>
          <div className="font-medium">{row.certName || row.name || 'unknown cert'}</div>
          <div className="font-mono text-xs text-faint" title={`serial ${row.serial}`}>{row.serial.slice(0, 24)}…</div>
        </div>
      ),
    },
    {
      header: 'VLAN',
      key: 'vlanId',
      width: 90,
      render: (row) =>
        row.vlanId ? (
          <span className="rounded bg-primary/10 px-1.5 py-0.5 font-mono text-xs font-semibold text-primary">{row.vlanId}</span>
        ) : (
          <span className="text-faint">—</span>
        ),
    },
    {
      header: 'Static IP',
      key: 'framedIp',
      width: 180,
      exportValue: (row) => [row.framedIp, row.framedIpv6].filter(Boolean).join(' / '),
      render: (row) => <span className="font-mono text-xs">{[row.framedIp, row.framedIpv6].filter(Boolean).join(' / ') || <span className="text-faint">—</span>}</span>,
    },
    {
      header: 'Session limits',
      key: 'sessionTimeoutSec',
      width: 170,
      exportValue: (row) => [row.sessionTimeoutSec ? `re-auth ${Math.round(row.sessionTimeoutSec / 60)}m` : null, row.idleTimeoutSec ? `idle ${Math.round(row.idleTimeoutSec / 60)}m` : null].filter(Boolean).join(' · '),
      render: (row) => (
        <span className="text-xs">
          {row.sessionTimeoutSec ? `re-auth ${Math.round(row.sessionTimeoutSec / 60)}m` : null}
          {row.sessionTimeoutSec && row.idleTimeoutSec ? ' · ' : ''}
          {row.idleTimeoutSec ? `idle ${Math.round(row.idleTimeoutSec / 60)}m` : null}
          {!row.sessionTimeoutSec && !row.idleTimeoutSec ? <span className="text-faint">—</span> : null}
        </span>
      ),
    },
    ...(canWrite
      ? [
          {
            header: 'Actions',
            key: 'actions',
            width: 96,
            sortable: false,
            filterable: false,
            excludeFromExport: true,
            render: (row: RadiusUserProfile) => (
              <div className="flex gap-1">
                <button type="button" aria-label={`Edit profile ${row.certName || row.name || row.serial.slice(0, 16)}`} onClick={() => setDialog({ mode: 'edit', row })} title="Edit this profile" className={btnIconCls}>
                  <Pencil className="h-4 w-4" />
                </button>
                <RadiusProfileDeleteButton id={row.id} label={row.certName || row.name || row.serial.slice(0, 16)} onError={(msg) => setRowError(msg)} />
              </div>
            ),
          },
        ]
      : []),
  ];

  return (
    <div className="space-y-3">
      {(!radiusLoaded || canWrite) && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          {!radiusLoaded && (
            <span className={chipWarningCls}>no RADIUS plugin</span>
          )}
          {canWrite && (
            <button type="button" onClick={() => setDialog({ mode: 'create' })} className={btnPrimaryCls}>
              <Plus className="h-3.5 w-3.5" /> Add profile
            </button>
          )}
        </div>
      )}

      <p className="text-xs text-faint">
        Per-client RADIUS reply attributes for 802.1X / EAP-TLS sessions (WiFi and wired alike) — keyed by the client certificate's serial.
        A VLAN ID is sent as Tunnel-Type=IEEE-802 + Tunnel-Medium-Type=IEEE-802 + Tunnel-Private-Group-ID; static IPs and session limits are
        applied to that session only, on top of whatever the NAS would assign otherwise. No profile = plain access.
      </p>

      {rowError && (
        <div className={`text-danger-fg ${bannerDangerCls}`}>
          <span>{rowError}</span>
          <button type="button" onClick={() => setRowError(null)} className="ml-auto shrink-0 font-medium underline-offset-2 hover:underline">Dismiss</button>
        </div>
      )}

      <DataTable
        columns={profileColumns}
        rows={profiles}
        rowKey={(row) => row.id}
        storageKey="radius-user-profiles"
        searchPlaceholder="Search user profiles…"
        emptyMessage="No user profiles configured — all clients get plain access."
        isFetching={profilesQuery.isFetching}
        autoRefresh={{ intervalMs: 60_000, queries: [profilesQuery] }}
        selectable={canWrite}
        bulkActions={
          canWrite
            ? [
                {
                  label: 'Remove selected',
                  confirm: (count) => `Remove ${count} profile${count === 1 ? '' : 's'}? The affected clients will get plain access again.`,
                  onClick: async (selected) => {
                    await doBulkDelete(selected.map((r) => r.id));
                  },
                },
              ]
            : undefined
        }
      />

      {bulkNotice && (
        <div className={`text-success-fg ${bannerSuccessCls}`}>
          <Check size={14} className="mt-0.5 shrink-0" />
          <span>{bulkNotice}</span>
          <button type="button" onClick={() => setBulkNotice(null)} className="ml-auto shrink-0 font-medium underline-offset-2 hover:underline">Dismiss</button>
        </div>
      )}

      {dialog && (
        <RadiusUserProfileDialog
          initial={dialog.mode === 'edit' ? dialog.row : null}
          wifiCerts={wifiCerts}
          onClose={() => setDialog(null)}
        />
      )}

      {bulkReauth && (
        <div onClick={(e) => e.stopPropagation()}>
          <ReauthDialog
            contextLabel={`Remove ${bulkReauth.ids.length} RADIUS profile${bulkReauth.ids.length === 1 ? '' : 's'}`}
            onClose={() => setBulkReauth(null)}
            onSuccess={async () => {
              const retry = bulkReauth.retry;
              setBulkReauth(null);
              try { await retry(); } catch { /* error already surfaced */ }
            }}
          />
        </div>
      )}
    </div>
  );
}

/** Delete with confirm — runs through a system plan (radius.profile.delete). */
/** Delete with confirm — runs through a system plan (radius.profile.delete).
 *  Icon-only button; failures surface via `onError` (section-level banner) or the reauth dialog. */
function RadiusProfileDeleteButton({ id, label, onError }: { id: string; label: string; onError?: (msg: string) => void }) {
  const queryClient = useQueryClient();
  const { mode } = useExecutionMode();
  const [busy, setBusy] = useState(false);
  const [reauth, setReauth] = useState(false);

  async function doDelete() {
    if (mode === 'readonly') return; // Read-Only — safety net.
    setBusy(true);
    const attempt = async () => {
      const planId = await createAndExecuteSystemPlan('radius.profile.delete', { id }, mode);
      if (mode !== 'plan') {
        await waitForPlan(planId);
        void queryClient.invalidateQueries({ queryKey: ['radiusUserProfiles'] });
      }
    };
    try {
      await attempt();
    } catch (err) {
      if (isReauthError(err)) setReauth(true);
      else onError?.((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button
        type="button"
        aria-label={`Remove profile ${label}`}
        onClick={() => {
          if (!window.confirm(`Remove the RADIUS profile for "${label}"? The client will get plain access again.`)) return;
          void doDelete();
        }}
        disabled={busy || mode === 'readonly'}
        title={mode === 'readonly' ? 'Read-only mode — switch to Plan or Execute to make changes' : mode === 'plan' ? 'Save removal as plan (not executed)' : 'Remove this profile'}
        className="rounded-md p-1.5 text-secondary hover:bg-danger hover:text-danger-fg disabled:opacity-50"
      >
        {busy ? <Loader2 size={16} className="animate-spin" /> : <Trash2 className="h-4 w-4" />}
      </button>
      {reauth && (
        <div onClick={(e) => e.stopPropagation()}>
          <ReauthDialog
            contextLabel={`Remove RADIUS profile ${label}`}
            onClose={() => setReauth(false)}
            onSuccess={async () => {
              setReauth(false);
              try { await doDelete(); } catch { /* error surfaced via onError */ }
            }}
          />
        </div>
      )}
    </>
  );
}

/** Add / edit dialog — cert serial picker + VLAN / static IP / session limits.
 *  Submits through a system plan (radius.profile.create | .update). */
export function RadiusUserProfileDialog({ initial, wifiCerts, onClose }: { initial: RadiusUserProfile | null; wifiCerts: WifiClientCert[]; onClose: () => void }) {
  const queryClient = useQueryClient();
  const { mode } = useExecutionMode();
  const isPlanMode = mode === 'plan';
  const isReadOnly = mode === 'readonly';
  const [serial, setSerial] = useState(initial?.serial ?? '');
  const [vlanId, setVlanId] = useState(initial?.vlanId ? String(initial.vlanId) : '');
  const [framedIp, setFramedIp] = useState(initial?.framedIp ?? '');
  const [framedIpv6, setFramedIpv6] = useState(initial?.framedIpv6 ?? '');
  const [sessionTimeoutSec, setSessionTimeoutSec] = useState(initial?.sessionTimeoutSec ? String(initial.sessionTimeoutSec) : '');
  const [idleTimeoutSec, setIdleTimeoutSec] = useState(initial?.idleTimeoutSec ? String(initial.idleTimeoutSec) : '');
  const [replyMessage, setReplyMessage] = useState(initial?.replyMessage ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [reauth, setReauth] = useState(false);

  // The picker lists enrolled certs; a freeform serial is also accepted (e.g.
  // for certs issued by another CA that still authenticates here).
  const knownSerials = new Set(wifiCerts.map((c) => c.serial.toLowerCase()));
  const selectedCert = wifiCerts.find((c) => c.serial.toLowerCase() === serial.trim().toLowerCase());

  async function submit() {
    if (isReadOnly) return; // Read-Only — safety net.
    setBusy(true);
    setError(null);
    const body: Record<string, unknown> = {
      vlanId: vlanId ? Number(vlanId) : null,
      framedIp: framedIp.trim() || null,
      framedIpv6: framedIpv6.trim() || null,
      sessionTimeoutSec: sessionTimeoutSec ? Number(sessionTimeoutSec) : null,
      idleTimeoutSec: idleTimeoutSec ? Number(idleTimeoutSec) : null,
      replyMessage: replyMessage.trim() || null,
    };
    const input = initial
      ? { id: initial.id, ...body }
      : { serial: serial.trim().toLowerCase(), name: selectedCert?.name ?? null, ...body };
    const attempt = async () => {
      const planId = await createAndExecuteSystemPlan(initial ? 'radius.profile.update' : 'radius.profile.create', input, mode);
      if (isPlanMode) {
        setSaved(true);
        return;
      }
      await waitForPlan(planId);
      void queryClient.invalidateQueries({ queryKey: ['radiusUserProfiles'] });
      onClose();
    };
    try {
      await attempt();
    } catch (err) {
      if (isReauthError(err)) setReauth(true);
      else setError((err as Error).message);
      setBusy(false);
    }
  }


  // Plan mode: the plan was saved without executing — offer to close.
  if (saved) {
    return (
      <DialogShell
        title={initial ? `Edit profile — ${initial.certName || initial.name || initial.serial.slice(0, 16)}` : 'Add RADIUS user profile'}
        onClose={onClose}
        maxWidth="max-w-md"
        footer={
          <button type="button" onClick={onClose} className={btnPrimaryCls}>
            Close
          </button>
        }
      >
        <SavedPlanNotice text={`Profile change saved as a plan — it was NOT executed. Open the Plans center to run it later (or schedule it).`} />
      </DialogShell>
    );
  }

  return (
    <>
    <DialogShell
      title={initial ? `Edit profile — ${initial.certName || initial.name || initial.serial.slice(0, 16)}` : 'Add RADIUS user profile'}
      subtitle="Per-client reply attributes for 802.1X / EAP-TLS sessions"
      icon={<Network className="h-4 w-4 text-primary" />}
      onClose={onClose}
      maxWidth="max-w-md"
      footer={
        <div className="flex items-center justify-end gap-2">
          <button type="button" onClick={onClose} className={btnSecondaryCls}>Cancel</button>
          <button
            type="submit"
            form="radius-user-profile-form"
            disabled={!serial.trim() || busy || isReadOnly}
            title={isReadOnly ? 'Read-only mode — switch to Plan or Execute to make changes' : undefined}
            className={btnPrimaryCls}
          >
            {busy ? <Loader2 size={14} className="animate-spin" /> : <Check className="h-3.5 w-3.5" />}
            {isPlanMode ? 'Save as plan' : busy ? 'Saving…' : initial ? 'Save changes' : 'Add profile'}
          </button>
        </div>
      }
    >
      <form
        id="radius-user-profile-form"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
        className="space-y-3"
      >
        {!initial && (
          <label className={labelStackedCls}>
            Client certificate *
            {wifiCerts.length > 0 ? (
              <select value={serial} onChange={(e) => setSerial(e.target.value)} className={fieldCls}>
                <option value="">Select a certificate…</option>
                {wifiCerts.map((c) => (
                  <option key={c.serial} value={c.serial}>{c.name} — {c.cn}</option>
                ))}
              </select>
            ) : (
              <input value={serial} onChange={(e) => setSerial(e.target.value)} placeholder="cert serial (lowercase hex, no 0x prefix)" className={`${fieldCls} font-mono`} />
            )}
          </label>
        )}
        {initial && (
          <div className="rounded-md border border-border bg-transparent px-2 py-1.5 text-xs">
            <span className="font-medium">{initial.certName || initial.name}</span>{' '}
            <span className="font-mono text-faint" title={initial.serial}>{initial.serial.slice(0, 32)}…</span>
          </div>
        )}
        {wifiCerts.length > 0 && !knownSerials.has(serial.trim().toLowerCase()) && serial.trim() !== '' && (
          <p className="text-xs text-warning-fg">This serial is not an enrolled UNM EAP-TLS cert — make sure it matches the client's certificate.</p>
        )}

        <div className="grid grid-cols-2 gap-3">
          <label className={labelStackedCls}>
            VLAN ID (1–4094)
            <input value={vlanId} onChange={(e) => setVlanId(e.target.value)} placeholder="e.g. 20" inputMode="numeric" className={`${fieldCls} font-mono`} />
          </label>
          <label className={labelStackedCls}>
            Static IPv4
            <input value={framedIp} onChange={(e) => setFramedIp(e.target.value)} placeholder="192.168.50.10" className={`${fieldCls} font-mono`} />
          </label>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <label className={labelStackedCls}>
            Static IPv6
            <input value={framedIpv6} onChange={(e) => setFramedIpv6(e.target.value)} placeholder="fd00::50:10" className={`${fieldCls} font-mono`} />
          </label>
          <div className="grid grid-cols-2 gap-3">
            <label className={labelStackedCls}>
              Re-auth (sec)
              <input value={sessionTimeoutSec} onChange={(e) => setSessionTimeoutSec(e.target.value)} placeholder="86400" inputMode="numeric" className={`${fieldCls} font-mono`} />
            </label>
            <label className={labelStackedCls}>
              Idle (sec)
              <input value={idleTimeoutSec} onChange={(e) => setIdleTimeoutSec(e.target.value)} placeholder="3600" inputMode="numeric" className={`${fieldCls} font-mono`} />
            </label>
          </div>
        </div>
        <label className={labelStackedCls}>
          Reply message (optional)
          <input value={replyMessage} onChange={(e) => setReplyMessage(e.target.value)} placeholder='"IoT device — VLAN 20"' maxLength={256} className={fieldCls} />
        </label>
        <p className="text-xs text-faint">
          All fields optional — empty means the NAS default applies. The VLAN is sent as Tunnel-Type=IEEE-802 +
          Tunnel-Medium-Type=IEEE-802 + Tunnel-Private-Group-ID; re-auth adds Termination-Action=RESTART.
        </p>
        {isReadOnly && <ReadOnlyNotice />}
        {error && !reauth && <ActionError message={error} />}
      </form>
    </DialogShell>

    {reauth && (
      <div onClick={(e) => e.stopPropagation()}>
        <ReauthDialog
          contextLabel={initial ? `Edit RADIUS profile ${initial.certName || initial.name}` : 'Add RADIUS user profile'}
          onClose={() => setReauth(false)}
          onSuccess={async () => {
            setReauth(false);
            try { await submit(); } catch { /* dialog stays open */ }
          }}
        />
      </div>
    )}
    </>
  );
}

/**
 * RADIUS — the UNM authentication service (unm-radius sidecar, FreeRADIUS).
 * Serves 802.1X for WiFi EAP-TLS AND wired clients: server self-monitoring +
 * auth-fail audit trail, the NAS client allowlist, per-user reply profiles and
 * the CA-issued client certificates. Gated on radius:read (route guard); the
 * individual tabs additionally respect radius:write / ca:manage.
 *
 * Layout: shared PageTabs (same design as Flows/Mail) — one tab per view group
 * instead of one long scroll. Tab visibility mirrors each section's own gate:
 * Status/Failover slaves need a loaded 'radius' plugin; NAS clients / user
 * profiles show when the plugin is loaded OR rows already exist; the certs tab
 * always exists (WifiCertsSection falls back to a hint card without a plugin).
 */
export default function Radius() {
  const canRead = can('radius:read');
  const [tab, setTab] = useState<RadiusTab>('status');

  // Tab-visibility mirrors of the sections' own gates. The queries reuse the
  // sections' query keys (['plugins'], ['radiusNasClients'],
  // ['radiusUserProfiles']) — react-query dedupes identical keys, so these add
  // no extra network traffic beyond what the sections already fetch.
  const pluginsQuery = useQuery({ queryKey: ['plugins'], queryFn: api.plugins, staleTime: 5 * 60_000 });
  const radiusLoaded = (pluginsQuery.data ?? []).some((p) => (p.capabilities ?? []).includes(RADIUS_CAPABILITY));
  const nasClientsQuery = useQuery({ queryKey: ['radiusNasClients'], queryFn: () => api.radiusNasClients(), enabled: canRead });
  const profilesQuery = useQuery({ queryKey: ['radiusUserProfiles'], queryFn: () => api.radiusUserProfiles(), enabled: canRead });

  const tabs: Array<PageTab<RadiusTab>> = [];
  if (radiusLoaded) {
    tabs.push({ id: 'status', label: 'Status', icon: <Activity className="h-3.5 w-3.5" /> });
    tabs.push({ id: 'slaves', label: 'Failover slaves', icon: <Server className="h-3.5 w-3.5" /> });
  }
  if (radiusLoaded || (nasClientsQuery.data ?? []).length > 0) {
    tabs.push({ id: 'nas', label: 'NAS clients', icon: <Router className="h-3.5 w-3.5" />, count: (nasClientsQuery.data ?? []).length || null });
  }
  if (radiusLoaded || (profilesQuery.data ?? []).length > 0) {
    tabs.push({ id: 'profiles', label: 'User profiles', icon: <Network className="h-3.5 w-3.5" />, count: (profilesQuery.data ?? []).length || null });
  }
  tabs.push({ id: 'certs', label: 'Client certificates', icon: <KeyRound className="h-3.5 w-3.5" /> });
  // CA identity + re-bootstrap — hidden entirely without CA permissions so the
  // tab never renders an empty pane (the section also returns null in that case).
  if (can('ca:read') || can('ca:manage')) {
    tabs.push({ id: 'ca', label: 'CA', icon: <Fingerprint className="h-3.5 w-3.5" /> });
  }

  // If the active tab's gate goes away (plugin unloaded, last row deleted),
  // fall back to the first visible tab instead of rendering an empty pane.
  const activeTab = tabs.some((t) => t.id === tab) ? tab : tabs[0].id;

  return (
    <Layout title="RADIUS">
      <p className="mb-4 text-xs text-muted-foreground">
        The UNM RADIUS server authenticates 802.1X supplicants — WiFi EAP-TLS and wired clients alike — against client certificates issued by the UNM CA.
        This page covers the server's self-monitoring probe, monitoring of replicated failover slaves (their health + mirrored login attempts), the
        unsuccessful-login audit trail (failed logins raise notifications), the NAS allowlist, per-user reply profiles and the enrolled client
        certificates. Device TLS endpoints and SSH host keys live on the{' '}
        <a href="/certificates" className="font-medium text-primary underline-offset-2 hover:underline">Certificates</a> page.
      </p>
      <PageTabs tabs={tabs} value={activeTab} onChange={setTab} />
      {activeTab === 'status' && <RadiusStatusSection />}
      {activeTab === 'slaves' && <RadiusSlavesSection />}
      {activeTab === 'nas' && <RadiusNasClientsSection />}
      {activeTab === 'profiles' && <RadiusUserProfilesSection />}
      {activeTab === 'certs' && <WifiCertsSection />}
      {activeTab === 'ca' && <CaSection />}
    </Layout>
  );
}

/** Node renders certificate subject/issuer DNs multiline ("O=..\nCN=.."); join for display. */
function formatCertDn(dn: string): string {
  return dn
    .split('\n')
    .map((part) => part.trim())
    .filter(Boolean)
    .join(', ');
}

/** One CA-chain certificate (root or intermediate): subject DN, SHA-256 fingerprint, expiry. */
function CaCertCard({ label, cert }: { label: string; cert: CertIdentity | null | undefined }) {
  if (!cert) {
    return (
      <div className="rounded-md border border-border bg-card p-3">
        <div className="text-xs font-semibold text-secondary">{label}</div>
        <div className="mt-1 text-xs text-muted-foreground">
          Not available — the CA has not published this certificate yet.
        </div>
      </div>
    );
  }
  return (
    <div className="rounded-md border border-border bg-card p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold text-secondary">{label}</span>
        <span className="text-xs text-muted-foreground" title={cert.notAfter}>expires {cert.notAfter}</span>
      </div>
      <div className="mt-1.5 break-all font-mono text-xs">{formatCertDn(cert.subject)}</div>
      <div className="mt-1 break-all font-mono text-xs text-muted-foreground" title={`Serial ${cert.serial}`}>
        SHA-256 {cert.fingerprint256}
      </div>
    </div>
  );
}

/** Root-cert expiry display for an IMPORTED chain. `value` is the marker's
 *  `rootNotAfter` — an OpenSSL enddate string (e.g. "Dec 31 23:59:59 2027
 *  GMT"), NOT ISO 8601; `new Date()` parses that format. Red when expired,
 *  amber when < 30 days out, green otherwise; the raw string stays visible
 *  and unparseable values fall back to plain styling. */
function CaRootExpiry({ value }: { value: string | null | undefined }) {
  if (!value) return null;
  const when = new Date(value);
  if (Number.isNaN(when.getTime())) {
    return <span className="text-muted-foreground">Root expiry {value}</span>;
  }
  const days = Math.floor((when.getTime() - Date.now()) / 86_400_000);
  const cls =
    days < 0 ? 'font-medium text-danger-fg'
    : days < 30 ? 'font-medium text-warning-fg'
    : 'font-medium text-success-fg';
  const label =
    days < 0
      ? `Root EXPIRED ${-days} day${-days === 1 ? '' : 's'} ago`
      : `Root expires in ${days} day${days === 1 ? '' : 's'}`;
  return (
    <span className={cls} title={`openssl enddate: ${value}`}>
      {label} ({value})
    </span>
  );
}

/** Give-up horizon for the import-status watch: the CA-side retry cooldown is
 *  300 s, so 6 min covers a full retry cycle plus processing. After that the
 *  UI stops polling and tells the user where to look. */
const CA_IMPORT_POLL_GIVEUP_MS = 360_000;
/** UI polling cadence for GET /ca/import-status. The API's own watch interval
 *  is 2 s; the UI deliberately polls slower (disclosed deviation). */
const CA_IMPORT_POLL_MS = 5_000;

/**
 * CA — the certificate authority's own identity + re-bootstrap.
 *
 * Shows the live root + intermediate chain (subject, fingerprint, expiry) and lets an
 * admin rename the CA. Renaming is DESTRUCTIVE: "Re-bootstrap" regenerates the whole
 * chain under the new name (step-ca derives O= and CN= from it), re-issues every enrolled
 * client certificate from its stored key, and asks FreeRADIUS for a full restart. Gated on
 * ca:manage + require2FA (a stale 2FA surfaces the ReauthDialog and retries). Read-only
 * execution mode disables the action.
 */
export function CaSection() {
  const canRead = can('ca:read');
  const canManage = can('ca:manage');
  const { mode } = useExecutionMode();
  const isReadOnly = mode === 'readonly';
  const { formatDateTime } = useTimeFormat();

  const identityQuery = useQuery({
    queryKey: ['caIdentity'],
    queryFn: api.caIdentity,
    enabled: canRead,
  });

  // caChain secrets for the import picker (GET /secrets is auth-gated only).
  const secretsQuery = useQuery({
    queryKey: ['secrets'],
    queryFn: () => api.secrets(),
    enabled: canManage,
  });
  const caChainSecrets = (secretsQuery.data ?? []).filter((s) => s.type === 'caChain');

  // Import channel state + the durable import-mode marker (backs the
  // "imported" provenance note and the watch below).
  const importStatusQuery = useQuery({
    queryKey: ['caImportStatus'],
    queryFn: () => api.caImportStatus(),
    enabled: canRead || canManage,
  });
  // The RADIUS server TLS identity rendered onto the shared volume (self-signed
  // fallback vs CA-issued) — backs the server-identity card below.
  const serverCertQuery = useQuery({
    queryKey: ['caRadiusServerCert'],
    queryFn: () => api.caRadiusServerCertStatus(),
    enabled: canRead,
  });

  // null = "not edited yet" → show the configured name; typing seeds local state.
  const [caName, setCaName] = useState<string | null>(null);
  // Subject-DN attribute inputs follow the same seed pattern (null = not
  // edited → show the configured value from GET /ca/identity).
  const [caOrg, setCaOrg] = useState<string | null>(null);
  const [caOu, setCaOu] = useState<string | null>(null);
  const [caCountry, setCaCountry] = useState<string | null>(null);
  const [caProvince, setCaProvince] = useState<string | null>(null);
  const [caLocality, setCaLocality] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CaRebootstrapResult | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [reauth, setReauth] = useState<{ label: string; retry: () => Promise<void> } | null>(null);

  // --- Chain import (external CA) -------------------------------------------
  // The import POST blocks while the route polls the entrypoint (up to 150 s);
  // `importPolling` also drives the GET /ca/import-status watch that resolves
  // transient/queued outcomes (502/504 with requestPending, client timeout).
  const [importSecretId, setImportSecretId] = useState('');
  const [importBusy, setImportBusy] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importResult, setImportResult] = useState<CaImportResult | null>(null);
  const [importQueued, setImportQueued] = useState<string | null>(null);
  const [importCompleted, setImportCompleted] = useState<string | null>(null);
  const [importPolling, setImportPolling] = useState(false);
  const [confirmImportOpen, setConfirmImportOpen] = useState(false);
  const [confirmRemoveOpen, setConfirmRemoveOpen] = useState(false);
  const [removeBusy, setRemoveBusy] = useState(false);
  const [removeError, setRemoveError] = useState<string | null>(null);
  const [removeNote, setRemoveNote] = useState<string | null>(null);
  // --- RADIUS server TLS identity (GET/POST /ca/radius-server-cert) ----------
  // The identity FreeRADIUS presents to EAP-TLS clients + the additive issue/
  // re-issue action. No 2FA/reauth: the POST route is ca:manage-only and
  // fail-safe (a CA error writes nothing; radius keeps its current cert).
  const [serverCertBusy, setServerCertBusy] = useState(false);
  const [serverCertError, setServerCertError] = useState<string | null>(null);
  const [serverCertResult, setServerCertResult] = useState<
    (RadiusServerCertSummary & { ok: boolean }) | null
  >(null);
  // Identity customization (CN + extra SANs) — prefilled from the currently
  // rendered cert; empty fields = library defaults (unm-radius + localhost).
  // The touched flag stops the prefill from clobbering user edits on status
  // refetches.
  const [serverCertCn, setServerCertCn] = useState('');
  const [serverCertSans, setServerCertSans] = useState('');
  const [serverCertIdentityTouched, setServerCertIdentityTouched] = useState(false);
  const pollDeadlineRef = useRef(0);
  /** When the current status watch started. GET /ca/import-status data with an
   *  older dataUpdatedAt predates the import POST and can still hold the
   *  PREVIOUS import's terminal token (the server keeps the status file until
   *  the next POST removes it), so the terminal-detection effect must ignore
   *  it — otherwise a replacement import's watch is ended by stale data. */
  const watchStartedAtRef = useRef(0);

  const nameValue = caName ?? identityQuery.data?.configured.caName ?? '';
  const cfg = identityQuery.data?.configured;
  const orgValue = caOrg ?? cfg?.caOrganization ?? '';
  const ouValue = caOu ?? cfg?.caOrganizationalUnit ?? '';
  const countryValue = caCountry ?? cfg?.caCountry ?? '';
  const provinceValue = caProvince ?? cfg?.caProvince ?? '';
  const localityValue = caLocality ?? cfg?.caLocality ?? '';
  /** "O=…, C=…" summary for the confirm dialog (empty when nothing is set). */
  const attrSummary = (
    [
      ['O', orgValue],
      ['OU', ouValue],
      ['C', countryValue],
      ['ST', provinceValue],
      ['L', localityValue],
    ] as const
  )
    .map(([k, v]) => [k, v.trim()] as const)
    .filter(([, v]) => v !== '')
    .map(([k, v]) => `${k}=${v}`)
    .join(', ');

  async function doRebootstrap() {
    if (isReadOnly) return;
    const name = nameValue.trim();
    if (!name) {
      setError('CA name is required.');
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    // All five subject-DN attributes are always sent (seeded from the
    // configured values): the body is then authoritative per key, and an
    // emptied input explicitly clears that attribute.
    const fields: CaDnFields = {
      organization: orgValue.trim(),
      organizationalUnit: ouValue.trim(),
      country: countryValue.trim(),
      province: provinceValue.trim(),
      locality: localityValue.trim(),
    };
    try {
      const res = await api.caRebootstrap(name, fields);
      setResult(res);
      setConfirmOpen(false);
      void identityQuery.refetch();
    } catch (err) {
      if (isReauthError(err)) setReauth({ label: 'Re-bootstrap CA', retry: doRebootstrap });
      else if (err instanceof ApiError && err.status === 409) {
        // The CA runs an imported chain — re-bootstrap is blocked until import
        // mode is removed. Point at that path instead of the raw 409.
        setError(
          'The CA is externally managed (imported chain) — re-bootstrap is blocked. ' +
            'Remove import mode in the chain-import card below, or import a new chain to replace it.',
        );
      } else setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  /** Start/extend the import-status watch; the give-up horizon resets on each
   *  transient response so a queued import gets a full retry cycle of watching. */
  function startImportWatch() {
    const now = Date.now();
    pollDeadlineRef.current = now + CA_IMPORT_POLL_GIVEUP_MS;
    watchStartedAtRef.current = now;
    setImportPolling(true);
  }

  async function doImport() {
    if (isReadOnly || !importSecretId) return;
    setImportBusy(true);
    setImportError(null);
    setImportResult(null);
    setImportQueued(null);
    setImportCompleted(null);
    startImportWatch();
    try {
      const res = await api.caImport(importSecretId);
      // 200 — the import succeeded; the post-handling (client-cert re-issue +
      // server-cert re-issue) is isolated in the response and reported below.
      setImportPolling(false);
      setImportResult(res);
      setConfirmImportOpen(false);
      void identityQuery.refetch();
      void importStatusQuery.refetch();
    } catch (err) {
      if (isReauthError(err)) {
        setImportPolling(false);
        setReauth({ label: 'Import CA chain', retry: doImport });
      } else if (err instanceof ApiError && err.status === 400) {
        // PERMANENT validation rejection (key-mismatch-*, chain-does-not-verify,
        // root-not-a-ca, …): the entrypoint removed the request and the existing
        // CA is untouched. Show the reason verbatim; never retry.
        setImportPolling(false);
        setImportError(err.message);
      } else if (err instanceof ApiError && err.requestPending && (err.status === 502 || err.status === 504)) {
        // TRANSIENT — the request stays queued for the CA-side 300 s retry and
        // the import MAY still complete. Keep watching import-status instead of
        // presenting this as a failure.
        setImportQueued(err.message);
        startImportWatch();
      } else if (err instanceof ApiError && err.status === 502) {
        // HARD preflight failure (secrets provider unreachable) — the trigger
        // was never written; nothing is queued and the existing CA is unaffected.
        setImportPolling(false);
        setImportError(`${err.message} — the import was not queued; the existing CA is unaffected.`);
      } else if (err instanceof DOMException && (err.name === 'TimeoutError' || err.name === 'AbortError')) {
        // Client-side timeout (170 s, past the route's 150 s deadline) — the
        // request may still be queued or completing server-side; resolve via
        // import-status rather than reporting a spurious failure.
        setImportQueued(
          'The browser stopped waiting for the import response, but the request may still be queued or completing on the CA side.',
        );
        startImportWatch();
      } else {
        // 403 / 500 / 503 / anything else — surface the message as-is.
        setImportPolling(false);
        setImportError((err as Error).message);
      }
    } finally {
      setImportBusy(false);
    }
  }

  async function doRemoveImport() {
    if (isReadOnly) return;
    setRemoveBusy(true);
    setRemoveError(null);
    setRemoveNote(null);
    try {
      const res = await api.caImportRemove();
      setRemoveNote(res.note ?? 'Import mode removed — the imported chain stays active and serving.');
      setConfirmRemoveOpen(false);
      void identityQuery.refetch();
      void importStatusQuery.refetch();
    } catch (err) {
      if (isReauthError(err)) setReauth({ label: 'Remove import mode', retry: doRemoveImport });
      else setRemoveError((err as Error).message);
    } finally {
      setRemoveBusy(false);
    }
  }

  // Prefill the identity fields from the rendered server cert (CN from the
  // subject DN; extra SANs = everything beyond CN and localhost). Only while
  // untouched, so a status refetch after issuing cannot clobber edits.
  useEffect(() => {
    if (serverCertIdentityTouched) return;
    const d = serverCertQuery.data;
    if (!d || !d.present || d.parseError) return;
    const cn = /(?:^|,)\s*CN=([^,]+)/i.exec(d.subject ?? '')?.[1]?.trim() ?? '';
    setServerCertCn(cn);
    setServerCertSans((d.sanDns ?? []).filter((s: string) => s !== cn && s !== 'localhost').join(', '));
  }, [serverCertQuery.data, serverCertIdentityTouched]);

  /** Issue/re-issue the RADIUS server certificate from UNM's CA. Additive and
   *  fail-safe (the route writes nothing on CA error — a broken CA can never
   *  take RADIUS auth down); on success the status query refetches so the card
   *  flips to the CA-issued state. Not 2FA-gated (the POST route is
   *  ca:manage-only), so no ReauthDialog retry path here. */
  async function doIssueServerCert() {
    if (isReadOnly) return;
    setServerCertBusy(true);
    setServerCertError(null);
    setServerCertResult(null);
    try {
      // Empty fields = no override → no body → API/library defaults apply.
      const cn = serverCertCn.trim();
      const sans = serverCertSans.split(',').map((s: string) => s.trim()).filter(Boolean);
      const body =
        cn !== '' || sans.length > 0
          ? { ...(cn !== '' ? { cn } : {}), ...(sans.length > 0 ? { sans } : {}) }
          : undefined;
      const res = await api.caRadiusServerCertIssue(body);
      setServerCertResult(res);
      void serverCertQuery.refetch();
    } catch (err) {
      setServerCertError((err as Error).message);
    } finally {
      setServerCertBusy(false);
    }
  }

  // Watch the import channel while an import is in flight or queued: refetch
  // GET /ca/import-status until a terminal state or the give-up horizon.
  useEffect(() => {
    if (!importPolling) return;
    const id = setInterval(() => {
      if (Date.now() > pollDeadlineRef.current) {
        setImportPolling(false);
        setImportQueued(
          'The import is still queued on the CA side — it retries automatically every ~5 minutes. ' +
            'Check this tab again later, or the unm-ca container logs.',
        );
        return;
      }
      void importStatusQuery.refetch();
    }, CA_IMPORT_POLL_MS);
    return () => clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [importPolling]);

  // Terminal-state detection for the watch above (separate from the refetch
  // interval so the checks run on every status update).
  useEffect(() => {
    if (!importPolling) return;
    // Freshness gate: a completed earlier import leaves its terminal token in
    // the ['caImportStatus'] cache (the server-side status file persists until
    // the next POST removes it) and nothing refetches when a new watch starts,
    // so ignore status data that predates this watch — a replacement import
    // must never be stopped or given a terminal verdict by the previous
    // import's stale token. Fresh data (dataUpdatedAt at/after watch start)
    // flows through the checks below unchanged.
    if (importStatusQuery.dataUpdatedAt <= watchStartedAtRef.current) return;
    const state = importStatusQuery.data?.status?.state;
    if (state === 'done') {
      setImportPolling(false);
      setImportQueued(null);
      if (!importBusy) {
        // The POST never returned a summary (transient 502/504 or client
        // timeout) — report completion from the channel itself. The identity
        // grid refreshes to the imported chain; client-cert re-issue details
        // are only available when the POST returns 200.
        setImportCompleted('Chain import completed — the CA now runs the imported chain.');
        void identityQuery.refetch();
        void importStatusQuery.refetch();
      }
    } else if (state === 'failed-validation') {
      setImportPolling(false);
      setImportQueued(null);
      if (!importBusy) {
        setImportError(
          `CA chain import rejected (validation): ${importStatusQuery.data?.status?.detail || 'unknown reason'} — the existing CA is untouched.`,
        );
      }
    }
    // Everything else ('idle', 'running', 'failed' — the request stays queued
    // for the CA-side retry — and any unknown token) keeps the watch alive
    // until the give-up horizon; the UI never crashes or hangs on a state it
    // does not know (defensive-state ruling).
  }, [importPolling, importStatusQuery.data, importBusy, identityQuery, importStatusQuery]);

  if (!canRead && !canManage) return null;

  const identity = identityQuery.data?.identity;
  const provenance = identityQuery.data;
  const isImported = provenance?.source === 'imported';
  const liveStatus = importStatusQuery.data?.status;

  return (
    <section className="mb-6 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="inline-flex items-center gap-2 text-sm font-semibold">
          <Fingerprint className="h-4 w-4" /> Certificate authority
          {identityQuery.data && (
            <span
              className={
                isImported
                  ? chipPrimaryCls
                  : chipNeutralCls
              }
              title={
                isImported
                  ? 'The chain was imported from an external CA (import mode)'
                  : 'Turnkey chain generated by this CA'
              }
            >
              {isImported ? 'imported' : 'generated'}
            </span>
          )}
        </h2>
        <button
          type="button"
          onClick={() => void identityQuery.refetch()}
          title="Refresh CA identity"
          className={btnSecondaryCls}
        >
          <RefreshCw className="h-3.5 w-3.5" />
        </button>
      </div>

      {isReadOnly && <ReadOnlyNotice />}

      {identityQuery.isLoading && (
        <div className="flex items-center gap-2 py-3 text-xs text-muted-foreground">
          <Loader2 className="h-3.5 w-3.5 animate-spin" /> Loading CA identity…
        </div>
      )}
      {identityQuery.isError && (
        <div className="rounded border border-danger-border bg-danger/10 px-3 py-2 text-xs text-danger-fg">
          {(identityQuery.error as Error).message}
        </div>
      )}

      {identity && (
        <div className="grid gap-3 sm:grid-cols-2">
          <CaCertCard label="Root CA" cert={identity.root} />
          <CaCertCard label="Intermediate CA (signs client certs)" cert={identity.intermediate} />
        </div>
      )}

      {isImported && (
        <div className="space-y-2 rounded-md border border-border bg-card p-3 text-xs">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
            <span className="font-semibold text-secondary">Imported chain</span>
            {provenance?.importedAt && (
              <span className="text-muted-foreground">Imported {formatDateTime(provenance.importedAt)}</span>
            )}
            <CaRootExpiry value={provenance?.rootNotAfter} />
          </div>
          {importStatusQuery.data?.marker?.note && (
            <div className="flex items-start gap-2 text-xs text-warning-fg">
              <TriangleAlert size={13} className="mt-0.5 shrink-0" />
              <span>{importStatusQuery.data.marker.note}</span>
            </div>
          )}
          {provenance?.hasRootKey === false && (
            <div className="flex items-start gap-2 rounded border border-warning-border bg-warning px-3 py-2 text-xs text-warning-fg">
              <TriangleAlert size={14} className="mt-0.5 shrink-0" />
              <span>
                No root key collected — intermediate re-issue and disaster re-seed are disabled. Import a chain that includes the root key.
              </span>
            </div>
          )}
        </div>
      )}

      {canManage && (
        <div className="rounded-md border border-border bg-card p-3">
          <div className="text-xs font-semibold text-secondary">CA name</div>
          <p className="mt-1 text-xs text-muted-foreground">
            By default step-ca derives the certificate subjects from this name: <span className="font-mono">O=&lt;name&gt;, CN=&lt;name&gt; Root CA</span> and <span className="font-mono">CN=&lt;name&gt; Intermediate CA</span>. The optional attributes below customize the subject — Organization replaces the default O=, and empty fields omit their attribute. Renaming or changing attributes requires a re-bootstrap, which replaces the entire chain and re-issues every enrolled client certificate from its stored key.
          </p>
          <div className="mt-2">
            <label className="mb-1 block text-xs text-muted-foreground" htmlFor="ca-name-input">Name</label>
            <input
              id="ca-name-input"
              className={fieldCls}
              value={nameValue}
              onChange={(e) => setCaName(e.target.value)}
              maxLength={128}
              placeholder="UNM CA"
              autoComplete="off"
            />
          </div>
          <div className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs text-muted-foreground" htmlFor="ca-org-input">Organization (O)</label>
              <input id="ca-org-input" className={fieldCls} value={orgValue} onChange={(e) => setCaOrg(e.target.value)} maxLength={64} autoComplete="off" />
            </div>
            <div>
              <label className="mb-1 block text-xs text-muted-foreground" htmlFor="ca-ou-input">Organizational unit (OU)</label>
              <input id="ca-ou-input" className={fieldCls} value={ouValue} onChange={(e) => setCaOu(e.target.value)} maxLength={64} autoComplete="off" />
            </div>
            <div>
              <label className="mb-1 block text-xs text-muted-foreground" htmlFor="ca-country-input">Country (C)</label>
              <input id="ca-country-input" className={fieldCls} value={countryValue} onChange={(e) => setCaCountry(e.target.value)} maxLength={3} placeholder="DE" autoComplete="off" />
            </div>
            <div>
              <label className="mb-1 block text-xs text-muted-foreground" htmlFor="ca-province-input">State / province (ST)</label>
              <input id="ca-province-input" className={fieldCls} value={provinceValue} onChange={(e) => setCaProvince(e.target.value)} maxLength={64} autoComplete="off" />
            </div>
            <div>
              <label className="mb-1 block text-xs text-muted-foreground" htmlFor="ca-locality-input">Locality (L)</label>
              <input id="ca-locality-input" className={fieldCls} value={localityValue} onChange={(e) => setCaLocality(e.target.value)} maxLength={64} autoComplete="off" />
            </div>
          </div>
          <p className="mt-1 text-xs text-muted-foreground">Applied on re-bootstrap — empty omits the attribute.</p>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={isReadOnly || busy || !nameValue.trim() || isImported}
              onClick={() => setConfirmOpen(true)}
              title={isImported ? 'Blocked while the CA runs an imported chain — remove import mode first' : undefined}
              className="inline-flex items-center gap-1.5 rounded-md border border-danger-border bg-danger/10 px-3 py-1.5 text-xs font-medium text-danger-fg hover:bg-danger/20 disabled:opacity-40"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Re-bootstrap CA…
            </button>
            <span className="text-xs text-muted-foreground">
              Destructive — replaces the whole chain. Requires two-factor.
            </span>
            {isImported && (
              <span className="text-xs font-medium text-warning-fg">
                Blocked while the CA runs an imported chain — remove import mode first (chain-import card below).
              </span>
            )}
          </div>
        </div>
      )}

      {canManage && (
        <div className="space-y-2.5 rounded-md border border-border bg-card p-3">
          <div>
            <div className="text-xs font-semibold text-secondary">Import external CA chain</div>
            <p className="mt-1 text-xs text-muted-foreground">
              Replace the current chain with a chain (root + optional intermediate, optional root key) stored in a <span className="font-mono">caChain</span> secret. Every enrolled client certificate is re-issued automatically from its stored key, and the RADIUS server identity is re-issued too. If the import fails validation the existing CA keeps serving — nothing is half-applied. Requires two-factor.
            </p>
          </div>

          {isImported && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-muted/30 px-3 py-2">
              <span className="text-xs text-muted-foreground">
                Import mode is active — re-bootstrap is blocked until it is removed. The imported chain keeps serving.
              </span>
              <button
                type="button"
                disabled={isReadOnly || removeBusy}
                onClick={() => setConfirmRemoveOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-md border border-danger-border bg-danger/10 px-2.5 py-1 text-xs font-medium text-danger-fg hover:bg-danger/20 disabled:opacity-40"
              >
                {removeBusy && <Loader2 className="h-3 w-3 animate-spin" />} Remove import mode
              </button>
            </div>
          )}

          {caChainSecrets.length === 0 ? (
            <p className="text-xs text-muted-foreground">
              No <span className="font-mono">caChain</span> secrets yet — create one on the{' '}
              <a href="/secrets" className="font-medium text-primary underline-offset-2 hover:underline">
                Secrets
              </a>{' '}
              page (the caChain form is rendered automatically from the provider's discovery).
            </p>
          ) : (
            <select
              className={fieldCls}
              value={importSecretId}
              onChange={(e) => setImportSecretId(e.target.value)}
              disabled={isReadOnly || importBusy}
              aria-label="caChain secret to import"
            >
              <option value="">Select a caChain secret…</option>
              {caChainSecrets.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                  {s.username ? ` (${s.username})` : ''}
                </option>
              ))}
            </select>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={isReadOnly || importBusy || !importSecretId || caChainSecrets.length === 0}
              onClick={() => setConfirmImportOpen(true)}
              className={btnPrimaryCls}
            >
              {importBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Upload className="h-3.5 w-3.5" />}
              {importBusy ? 'Importing…' : 'Import chain…'}
            </button>
            {importBusy && (
              <span className="text-xs text-muted-foreground">
                The CA fetches, validates and seeds the chain — this can take a couple of minutes.
                {importBusy && liveStatus && liveStatus.state === 'running' && liveStatus.detail ? ` ${liveStatus.detail}` : ''}
              </span>
            )}
          </div>

          {removeNote && (
            <div className="rounded border border-success-border bg-success/5 px-3 py-2 text-xs text-success-fg">
              {removeNote}
            </div>
          )}
          {removeError && (
            <div className="rounded border border-danger-border bg-danger/10 px-3 py-2 text-xs text-danger-fg">
              {removeError}
            </div>
          )}

          {importQueued && (
            <div className="flex items-start gap-2 rounded border border-warning-border bg-warning px-3 py-2 text-xs text-warning-fg">
              {importPolling && <Loader2 className="mt-0.5 h-3.5 w-3.5 shrink-0 animate-spin" />}
              <div className="space-y-1">
                <div>{importQueued}</div>
                {importPolling && (
                  <div className="text-xs text-faint">
                    Watching import status
                    {liveStatus ? ` — ${liveStatus.state}${liveStatus.detail ? `: ${liveStatus.detail}` : ''}` : ''}
                    … the CA retries automatically every ~5 minutes; this card updates on its own.
                  </div>
                )}
              </div>
            </div>
          )}

          {importCompleted && (
            <div className="rounded border border-success-border bg-success/5 px-3 py-2 text-xs text-success-fg">
              {importCompleted}
            </div>
          )}

          {importError && (
            <div className="rounded border border-danger-border bg-danger/10 px-3 py-2 text-xs text-danger-fg">
              {importError}
            </div>
          )}

          {importResult && (
            <div className="rounded-md border border-success-border bg-success/5 p-3 text-xs">
              <div className="font-semibold">External CA chain imported.</div>
              <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs">
                <li>
                  New root fingerprint:{' '}
                  <span className="break-all font-mono">{importResult.identity.root?.fingerprint256 ?? '—'}</span>
                </li>
                <li>
                  Client certificates re-issued from stored keys:{' '}
                  {importResult.reissue ? `${importResult.reissue.reissued} re-issued, ${importResult.reissue.failed.length} failed` : 'n/a'}
                  {importResult.reissueError ? ` (${importResult.reissueError})` : ''}
                </li>
                <li>
                  RADIUS server certificate:{' '}
                  {importResult.serverCert ? `re-issued (serial ${importResult.serverCert.serial})` : 'not re-issued'}
                  {importResult.serverCertError ? ` (${importResult.serverCertError})` : ''}
                </li>
                <li>
                  FreeRADIUS full restart:{' '}
                  {importResult.restartRequested ? 'requested' : 'not requested — the bundle watch will still converge'}
                </li>
              </ul>
              {importResult.reissue && importResult.reissue.failed.length > 0 && (
                <div className="mt-1.5 text-xs text-danger-fg">
                  Failed: {importResult.reissue.failed.map((f) => `${f.name} (${f.error})`).join('; ')}
                </div>
              )}
              {importResult.note && <div className="mt-1.5 text-xs text-muted-foreground">{importResult.note}</div>}
              <div className="mt-2 text-xs text-faint">
                Devices keep their existing keys — re-download the client certificate bundle so it chains to the new CA.
              </div>
            </div>
          )}
        </div>
      )}

      {(canRead || canManage) && (
        <div className="space-y-2.5 rounded-md border border-border bg-card p-3">
          <div>
            <div className="text-xs font-semibold text-secondary">RADIUS server TLS identity</div>
            <p className={helpCls}>
              The certificate FreeRADIUS presents to EAP-TLS clients. Clients trust it only when it chains to the root they imported — the self-signed fallback (or a certificate from a previous CA generation) is rejected out of the box. Issuing is additive and fail-safe: on any CA error nothing is written and radius keeps its current certificate.
            </p>
          </div>

          {canRead && serverCertQuery.isLoading && (
            <div className="text-xs text-muted-foreground">Loading server identity…</div>
          )}
          {canRead && serverCertQuery.data && (serverCertQuery.data.selfSigned || !serverCertQuery.data.present) && (
            <div className={bannerWarningCls}>
              Serving the self-signed fallback — clients that imported the UNM root will not trust it until a CA-issued certificate is rendered.
            </div>
          )}
          {canRead && serverCertQuery.data && serverCertQuery.data.present && !serverCertQuery.data.selfSigned && !serverCertQuery.data.parseError && (
            <div className={bannerSuccessCls}>
              CA-issued — issuer <span className="font-mono">{serverCertQuery.data.issuer}</span> · serial{' '}
              <span className="font-mono">{serverCertQuery.data.serial}</span> · valid to{' '}
              {formatDateTime(serverCertQuery.data.notAfter)}
            </div>
          )}
          {canRead && serverCertQuery.data?.parseError && (
            <div className={bannerWarningCls}>
              The rendered server certificate could not be parsed — check the API logs; issuing below replaces it.
            </div>
          )}

          {canManage && (
            <>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div>
                  <label className={labelCls} htmlFor="server-cert-cn">
                    Display name (CN)
                  </label>
                  <input
                    id="server-cert-cn"
                    className={fieldCls}
                    value={serverCertCn}
                    onChange={(e) => {
                      setServerCertCn(e.target.value);
                      setServerCertIdentityTouched(true);
                    }}
                    placeholder="unm-radius"
                    spellCheck={false}
                  />
                  <p className={helpCls}>
                    Subject CN of the server certificate — what clients that name-match see. Always added to the SANs.
                  </p>
                </div>
                <div>
                  <label className={labelCls} htmlFor="server-cert-sans">
                    Extra SANs
                  </label>
                  <input
                    id="server-cert-sans"
                    className={fieldCls}
                    value={serverCertSans}
                    onChange={(e) => {
                      setServerCertSans(e.target.value);
                      setServerCertIdentityTouched(true);
                    }}
                    placeholder="radius.lan, radius-01.lan"
                    spellCheck={false}
                  />
                  <p className={helpCls}>
                    Comma-separated dNSNames added alongside the CN and localhost. Leave both fields empty for defaults.
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={isReadOnly || serverCertBusy}
                  onClick={() => void doIssueServerCert()}
                  className={btnPrimaryCls}
                >
                  {serverCertBusy ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <ShieldCheck className="h-3.5 w-3.5" />
                  )}
                  {serverCertBusy
                    ? 'Issuing…'
                    : serverCertQuery.data && serverCertQuery.data.present && !serverCertQuery.data.selfSigned
                      ? 'Re-issue from UNM CA'
                      : 'Issue from UNM CA'}
                </button>
                <span className="text-xs text-muted-foreground">
                  FreeRADIUS adopts the new certificate with a full restart (briefly interrupting EAP-TLS auth).
                </span>
              </div>
            </>
          )}

          {serverCertResult && (
            <div className={bannerSuccessCls}>
              Server certificate issued — serial <span className="font-mono">{serverCertResult.serial}</span>, issuer{' '}
              <span className="font-mono">{serverCertResult.issuer}</span>, valid to{' '}
              {formatDateTime(serverCertResult.notAfter)}.
              {serverCertResult.clamped && ' Validity was clamped to the CA chain expiry.'}
            </div>
          )}
          {serverCertError && (
            <div className={bannerDangerCls}>
              {serverCertError}
            </div>
          )}
        </div>
      )}

      {error && (
        <div className="rounded border border-danger-border bg-danger/10 px-3 py-2 text-xs text-danger-fg">{error}</div>
      )}

      {result && (
        <div className="rounded-md border border-success-border bg-success/5 p-3 text-xs">
          <div className="font-semibold">CA re-bootstrapped under “{nameValue.trim()}”.</div>
          <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs">
            <li>
              New root fingerprint:{' '}
              <span className="break-all font-mono">{result.identity.root?.fingerprint256 ?? '—'}</span>
            </li>
            <li>
              Client certificates re-issued from stored keys:{' '}
              {result.reissue ? `${result.reissue.reissued} re-issued, ${result.reissue.failed.length} failed` : 'n/a'}
              {result.reissueError ? ` (${result.reissueError})` : ''}
            </li>
            <li>
              FreeRADIUS full restart:{' '}
              {result.restartRequested ? 'requested' : 'not requested — the bundle watch will still converge'}
            </li>
          </ul>
          {result.reissue && result.reissue.failed.length > 0 && (
            <div className="mt-1.5 text-xs text-danger-fg">
              Failed: {result.reissue.failed.map((f) => `${f.name} (${f.error})`).join('; ')}
            </div>
          )}
          {result.note && <div className="mt-1.5 text-xs text-muted-foreground">{result.note}</div>}
          <div className="mt-2 text-xs text-faint">
            Devices keep their existing keys — re-download the client certificate bundle so it chains to the new CA.
          </div>
        </div>
      )}

      {confirmOpen && (
        <DialogShell
          title="Re-bootstrap the CA?"
          icon={<RefreshCw className="h-4 w-4 text-danger-fg" />}
          onClose={() => setConfirmOpen(false)}
          zIndex="z-[60]"
          maxWidth="max-w-md"
        >
          <div className="space-y-3 text-xs">
            <p className="text-secondary">
              This regenerates the <strong>entire</strong> CA (root + intermediate) under the name{' '}
              <span className="font-mono">“{nameValue.trim()}”</span>. It is destructive and not reversible:
            </p>
            {attrSummary && (
              <p className="text-secondary">
                Subject attributes: <span className="font-mono">{attrSummary}</span>
              </p>
            )}
            <ul className="list-disc space-y-1 pl-4 text-xs text-muted-foreground">
              <li>The old root + intermediate are destroyed; the old chain is no longer trusted.</li>
<li>Every enrolled client certificate is re-issued from its stored key (same key, new issuer).</li>
              <li>FreeRADIUS is fully restarted and the trust bundle is rebuilt from the new chain.</li>
              <li>Devices must re-download their certificate bundle to trust the new CA.</li>
            </ul>
            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setConfirmOpen(false)}
                disabled={busy}
                className={btnSecondaryCls}
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void doRebootstrap()}
                disabled={busy || isReadOnly}
                className="inline-flex items-center gap-1.5 rounded-md bg-danger px-3 py-1.5 text-xs font-medium text-white hover:opacity-90 disabled:opacity-40"
              >
                {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Re-bootstrap now
              </button>
            </div>
          </div>
        </DialogShell>
      )}

      {confirmImportOpen && (
        <DialogShell
          title="Import an external CA chain?"
          icon={<Upload className="h-4 w-4 text-primary" />}
          onClose={() => setConfirmImportOpen(false)}
          zIndex="z-[60]"
          maxWidth="max-w-md"
        >
          <div className="space-y-3 text-xs">
            <p className="text-secondary">
              The current chain will be <strong>replaced</strong> by the imported chain:
            </p>
            <ul className="list-disc space-y-1 pl-4 text-xs text-muted-foreground">
              <li>Every enrolled client certificate is re-issued automatically from its stored key (same key, new issuer).</li>
              <li>The RADIUS server identity is re-issued under the imported chain.</li>
              <li>If validation fails, the existing CA keeps serving — nothing is half-applied.</li>
              <li>This action requires two-factor.</li>
            </ul>
            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setConfirmImportOpen(false)}
                disabled={importBusy}
                className={btnSecondaryCls}
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void doImport()}
                disabled={importBusy || isReadOnly || !importSecretId}
                className={btnPrimaryCls}
              >
                {importBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Import now
              </button>
            </div>
          </div>
        </DialogShell>
      )}

      {confirmRemoveOpen && (
        <DialogShell
          title="Remove import mode?"
          icon={<TriangleAlert className="h-4 w-4 text-warning-fg" />}
          onClose={() => setConfirmRemoveOpen(false)}
          zIndex="z-[60]"
          maxWidth="max-w-md"
        >
          <div className="space-y-3 text-xs">
            <p className="text-secondary">
              This leaves <strong>import mode</strong> — the imported chain is <strong>not</strong> removed:
            </p>
            <ul className="list-disc space-y-1 pl-4 text-xs text-muted-foreground">
              <li>The imported chain keeps serving; nothing is regenerated.</li>
              <li>Re-bootstrap becomes available again (it would replace the chain under the configured name).</li>
              <li>The import-mode marker is deleted, so the CA is no longer tracked as externally managed.</li>
              <li>This action requires two-factor.</li>
            </ul>
            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setConfirmRemoveOpen(false)}
                disabled={removeBusy}
                className={btnSecondaryCls}
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void doRemoveImport()}
                disabled={removeBusy || isReadOnly}
                className="inline-flex items-center gap-1.5 rounded-md bg-danger px-3 py-1.5 text-xs font-medium text-white hover:opacity-90 disabled:opacity-40"
              >
                {removeBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Remove import mode
              </button>
            </div>
          </div>
        </DialogShell>
      )}

      {reauth && (
        <div onClick={(e) => e.stopPropagation()}>
          <ReauthDialog
            contextLabel={reauth.label}
            onClose={() => setReauth(null)}
            onSuccess={async () => {
              const retry = reauth.retry;
              setReauth(null);
              try {
                await retry();
              } catch {
                /* the retry surfaces its own error state */
              }
            }}
          />
        </div>
      )}
    </section>
  );
}
