import { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, ListFilter, Loader2, Pencil, Plus, Power, PowerOff, Trash2 } from 'lucide-react';
import clsx from 'clsx';
import { Layout } from '../components/Layout';
import { DataTable, DataTableColumn } from '../components/DataTable';
import { DeviceChip } from '../components/DeviceChip';
import { PageTabs } from '../components/PageTabs';
import { RuleAddressCell } from '../components/FirewallAddressCell';
import { formatBytes } from '../components/formatMetric';
import { ALL_PAGES, useServerTable } from '../components/useServerTable';
import { api, ApiError, CatalogEntry, FirewallRuleRow, FirewallSessionLiveRow, FirewallSessionsPagedResponse, Device, GatewayVerdict } from '../api/client';
import { useExecutionMode, runAction, READONLY_MESSAGE } from '../executionMode';
import { can } from '../auth/permissions';
import { RuleFormDialog, type RuleTarget } from './RuleFormDialog';
import { ReauthDialog } from '../components/ReauthDialog';

/** Canonical intent ids (plugin-sdk) for firewall rule writes. */
const INTENT_ADD = 'firewall.rule.add';
const INTENT_UPDATE = 'firewall.rule.update';
const INTENT_TOGGLE = 'firewall.rule.toggle';
const INTENT_DELETE = 'firewall.rule.delete';
const INTENT_APPLY = 'firewall.apply';

/** Kinds of rule this phase covers (NAT kinds render on the same table — their
 * write actions will come in Phase 2). */
const FILTER_KINDS: FirewallRuleRow['ruleType'][] = ['filter'];

/** Whether this rule kind is addressable via the write path (catalog-driven —
 * the write dialog only renders when the plugin advertises the action). */
function ruleKindToCanonicalTable(kind: FirewallRuleRow['ruleType']): 'filter' | 'nat' {
  return kind === 'filter' ? 'filter' : 'nat';
}

/** Small colored pill for the rule kind (filter vs. NAT kinds). */
const TYPE_STYLES: Record<FirewallRuleRow['ruleType'], string> = {
  filter: 'bg-muted text-secondary',
  dnat: 'bg-accent-indigo text-accent-indigo-fg',
  snat: 'bg-accent-teal text-accent-teal-fg',
  'one-to-one': 'bg-accent-purple text-accent-purple-fg',
  npt: 'bg-warning text-warning-fg',
};

function TypeBadge({ type }: { type: FirewallRuleRow['ruleType'] }) {
  return (
    <span className={`inline-flex rounded px-1.5 py-0.5 text-xs font-medium uppercase ${TYPE_STYLES[type] ?? 'bg-muted text-secondary'}`}>
      {type}
    </span>
  );
}

/** Verdict pill — allow green, deny red, NAT/other slate. */
const ACTION_STYLES: Record<FirewallRuleRow['action'], string> = {
  allow: 'bg-success text-success-fg',
  deny: 'bg-danger text-danger-fg',
  other: 'bg-muted text-secondary',
};

function ActionBadge({ action }: { action: FirewallRuleRow['action'] }) {
  return (
    <span className={`inline-flex rounded px-1.5 py-0.5 text-xs font-medium uppercase ${ACTION_STYLES[action] ?? ACTION_STYLES.other}`}>
      {action}
    </span>
  );
}

/**
 * Gateway/reply-to health badge — verdict on the reference's routability right
 * now. ok green, degraded amber, unavailable/empty red, unresolved red-outline
 * (the name matches nothing on the device — a dangling reference). null =
 * unset field or no gateway inventory on the device → dash. Tooltip carries
 * the verdict note + per-member breakdown.
 */
const VERDICT_STYLES: Record<GatewayVerdict['state'], string> = {
  ok: 'bg-success text-success-fg',
  degraded: 'bg-warning text-warning-fg',
  unavailable: 'bg-danger text-danger-fg',
  empty: 'bg-danger text-danger-fg',
  unresolved: 'border border-danger text-danger',
};

function VerdictBadge({ verdict }: { verdict: GatewayVerdict | null | undefined }) {
  if (!verdict) return <span className="text-faint">—</span>;
  const title = [
    verdict.note,
    ...verdict.members.map((m) => `${m.name} (tier ${m.tier}): ${m.statusTranslated || m.status || 'unknown'}`),
  ].join('\n');
  return (
    <span
      title={title}
      className={`inline-flex rounded px-1.5 py-0.5 text-xs font-medium uppercase ${VERDICT_STYLES[verdict.state] ?? 'bg-muted text-secondary'}`}
    >
      {verdict.state}
    </span>
  );
}

/** "—\" for empty/unknown values (the API stores '' for any/unknown). */
function orDash(v?: string | null): string {
  return v && v.trim() !== '' ? v : '—';
}

/** IP-family pill — v4 blue, v6 violet, both slate. */
const IP_STYLES: Record<string, string> = {
  v4: 'bg-info text-info-fg',
  v6: 'bg-accent-violet text-accent-violet-fg',
  both: 'bg-muted text-secondary',
};

function IpBadge({ version }: { version?: string }) {
  const v = (version ?? '').trim().toLowerCase();
  return (
    <span className={`inline-flex rounded px-1.5 py-0.5 text-xs font-medium ${IP_STYLES[v] ?? 'bg-muted text-secondary'}`}>
      {v || '—'}
    </span>
  );
}

/** Compact live-counter cell: packets + bytes (+ states when reported). */
function StatsCell({ row }: { row: FirewallRuleRow }) {
  const hasPackets = typeof row.packets === 'number';
  const hasBytes = typeof row.bytes === 'number';
  const hasStates = typeof row.states === 'number' && (row.states ?? 0) > 0;
  if (!hasPackets && !hasBytes && !hasStates) return <span className="text-faint">—</span>;
  return (
    <div className="flex flex-col text-xs leading-tight">
      {hasPackets && <span className="font-mono text-secondary" title="packets matched">{row.packets!.toLocaleString()} pkt</span>}
      {hasBytes && <span className="font-mono text-muted-foreground" title="bytes matched">{formatBytes(row.bytes!)}</span>}
      {hasStates && <span className="text-faint" title="active connection states">{row.states!.toLocaleString()} states</span>}
    </div>
  );
}

/** Combines an address with its port(s) for compact display ("10.0.0.5:443"). */
function addrPort(addr?: string, port?: string | null): string {
  const a = (addr ?? '').trim();
  const p = (port ?? '').trim();
  if (!a && !p) return '—';
  if (!a) return p;
  if (!p) return a;
  return `${a}:${p}`;
}

/** "42s ago" / "5m ago" relative age from an epoch-ms timestamp. */
function fmtAgo(ms: number): string {
  const s = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

/** "3d 2h" / "1h 5m" compact duration for the remaining session timeout. */
function fmtTimeoutSec(sec?: number | null): string {
  if (typeof sec !== 'number' || !Number.isFinite(sec) || sec <= 0) return '—';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m`;
  return `${Math.floor(sec)}s`;
}

/** "10.0.0.5:443" with a numeric port (session rows carry ports as numbers). */
function addrPortNum(addr?: string, port?: number | null): string {
  const a = (addr ?? '').trim();
  if (!a) return '—';
  return typeof port === 'number' && port > 0 ? `${a}:${port}` : a;
}

type FwTab = 'rules' | 'sessions';

/**
 * Firewall — rules + live sessions. Two tabs, same design language as the
 * other paginated pages: Rules is the classic client-side table (the API
 * polls plugins every 30 s and upserts rows), Sessions is a SERVER-PAGINATED
 * DataTable fed by GET /firewall-sessions — live state-table rows replicated
 * continuously from every firewall device (OPNsense pf states, RouterOS
 * /ip/firewall/connection) via POST /plugin/firewall-sessions. The API keeps
 * only each device's latest snapshot (replace-on-push), so the table always
 * shows current sessions across all firewalls; "Collected" shows how fresh
 * each device's snapshot is. Gated by `firewall:read`.
 */
export default function Firewall() {
  const queryClient = useQueryClient();
  const { mode } = useExecutionMode();
  const isPlanMode = mode === 'plan';
  const isReadOnly = mode === 'readonly';

  const [tab, setTab] = useState<FwTab>('rules');

  // --- Rules tab (client-side table over the polled inventory) -------------
  // '' = all firewalls; otherwise the selected device's id.
  const [deviceFilter, setDeviceFilter] = useState('');
  const [newRuleOpen, setNewRuleOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<FirewallRuleRow | null>(null);

  // Action feedback (row edit/toggle/delete + new/bulk) — surfaces failures
  // without leaving the table.
  const [notice, setNotice] = useState<{ kind: 'ok' | 'info' | 'error'; text: string } | null>(null);
  const [reauth, setReauth] = useState<{ label: string; retry: () => Promise<void> } | null>(null);
  // Per-row/bulk busy flags, keyed by row unique id (`rowKey`) or the bulk action id.
  const [busyKeys, setBusyKeys] = useState<Record<string, true>>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [copyPickerOpen, setCopyPickerOpen] = useState(false);
  const [copyRows, setCopyRows] = useState<FirewallRuleRow[] | null>(null);
  // Plans kicked off in Execute mode — polled until they settle so the touched
  // devices force-refresh and the table catches up.
  const [pendingPlans, setPendingPlans] = useState<Record<string, { deviceIds: string[]; names: string[] }>>({});
  const pendingRef = useRef(pendingPlans);
  useEffect(() => { pendingRef.current = pendingPlans; }, [pendingPlans]);

  function markBusy(id: string, busy: boolean) {
    setBusyKeys((prev) => {
      const next = { ...prev };
      if (busy) next[id] = true;
      else delete next[id];
      return next;
    });
  }

  function trackPlan(planId: string, deviceIds: string[], names: string[]) {
    setPendingPlans((prev) => ({ ...prev, [planId]: { deviceIds, names } }));
  }

  useEffect(() => {
    if (Object.keys(pendingPlans).length === 0) return;
    const timer = setInterval(async () => {
      for (const [planId, entry] of Object.entries(pendingRef.current)) {
        let p;
        try {
          p = await api.getPlan(planId);
        } catch { continue; } // transient API error — keep waiting
        if (!p || !['succeeded', 'failed', 'cancelled'].includes(p.status)) continue;
        setPendingPlans((prev) => {
          const next = { ...prev };
          delete next[planId];
          return next;
        });
        try { await api.refreshDevices(entry.deviceIds); } catch { /* fall back to the 30s poll */ }
        void queryClient.invalidateQueries({ queryKey: ['firewallRules'] });
        if (p.status !== 'succeeded') {
          const what = entry.names[0] ?? entry.deviceIds.join(', ');
          setNotice({ kind: 'error', text: `A plan for ${what} finished with errors — check the Plans page.` });
        }
      }
    }, 3000);
    return () => clearInterval(timer);
  }, [pendingPlans, queryClient]);

  // The API polls plugins every 30s and upserts these rows — refresh at the
  // same cadence so the view tracks live inventory.
  const firewallQuery = useQuery({
    queryKey: ['firewallRules'],
    queryFn: () => api.firewallRules(),
    refetchInterval: 30_000,
  });

  // --- Action catalogs (drives row-action affordances + the write dialogs) ---
  // One entry per unique plugin assigned to a device — the same generics
  // pattern as the DNS page. Firewall-capable plugins expose the rule actions.
  const allDevicesQuery = useQuery({ queryKey: ['devices'], queryFn: api.devices });
  // Device groups — used by the bulk-copy target picker.
  const groupsQuery = useQuery({ queryKey: ['groups'], queryFn: api.groups, enabled: can('groups:read') });
  const assignedPluginIds = useMemo(
    () => Array.from(new Set((allDevicesQuery.data ?? []).flatMap((d) => (d.plugins ?? []).map((p) => p.pluginId)))),
    [allDevicesQuery.data],
  );
  const catalogsQuery = useQuery({
    queryKey: ['pluginActionCatalogs', 'firewall', assignedPluginIds.join('|')],
    queryFn: async () => {
      const entries = await Promise.all(
        assignedPluginIds.map(async (pluginId) => [pluginId, (await api.pluginActions(pluginId)).actions] as const),
      );
      return Object.fromEntries(entries);
    },
    enabled: assignedPluginIds.length > 0,
  });

  /** True when the plugin's advertised action catalog contains `actionId`. */
  function hasAction(pluginId: string, actionId: string): boolean {
    const actions = catalogsQuery.data?.[pluginId];
    return Array.isArray(actions) && actions.some((a) => a.id === actionId);
  }

  /** True when the plugin advertises the `firewall.apply` action — i.e. a
   * staged-write vendor whose mutation must end with an apply step. */
  function isStagedVendor(pluginId: string): boolean {
    return hasAction(pluginId, INTENT_APPLY);
  }

  /** Devices that carry a firewall plugin advertising the write path — the
   * only ones a new-rule dialog can target. */
  const firewallTargets: RuleTarget[] = useMemo(
    () =>
      (allDevicesQuery.data ?? [])
        .filter((d) => (d.plugins ?? []).some((p) => hasAction(p.pluginId, INTENT_ADD)))
        .map((d) => {
          const assign = (d.plugins ?? []).find((p) => hasAction(p.pluginId, INTENT_ADD));
          return {
            id: d.id,
            name: d.name,
            pluginId: assign?.pluginId ?? '',
            pluginName: assign?.pluginName ?? undefined,
          };
        })
        .filter((t) => t.pluginId)
        .sort((a, b) => a.name.localeCompare(b.name)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [allDevicesQuery.data, catalogsQuery.data],
  );

  const addEntriesByPlugin = useMemo(() => {
    const out: Record<string, CatalogEntry> = {};
    for (const [pluginId, actions] of Object.entries(catalogsQuery.data ?? {})) {
      const entry = (actions as CatalogEntry[]).find((a) => a.id === INTENT_ADD);
      if (entry) out[pluginId] = entry;
    }
    return out;
  }, [catalogsQuery.data]);

  /** Options for the device filter — only devices that actually carry collected
   * rules (derived from the same payload, so no extra request). Filtering is
   * client-side: the page already fetches every row each cycle. */
  const ruleDevices = useMemo(() => {
    const names = new Map<string, string>();
    for (const r of firewallQuery.data ?? []) if (r.deviceName) names.set(r.deviceId, r.deviceName);
    return [...names.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  }, [firewallQuery.data]);

  const visibleRows = useMemo(
    () => (deviceFilter ? (firewallQuery.data ?? []).filter((r) => r.deviceId === deviceFilter) : firewallQuery.data),
    [firewallQuery.data, deviceFilter]
  );

  // --- Sessions tab (server-paginated live rows) ---------------------------
  const [sessionDevice, setSessionDevice] = useState('');
  const [sessionSearchDraft, setSessionSearchDraft] = useState('');

  // Options for the sessions device filter (all devices — only firewalls have rows).
  const sessionDevices = useMemo(
    () => (allDevicesQuery.data ?? []).slice().sort((a, b) => a.name.localeCompare(b.name)),
    [allDevicesQuery.data]
  );

  const extra = useMemo(() => ({ sessionDevice }), [sessionDevice]);
  const sessionsTable = useServerTable<{ sessionDevice: string }, FirewallSessionLiveRow, FirewallSessionsPagedResponse>({
    fetcher: async (p) => {
      const res = await api.firewallSessionsPaged({
        deviceId: p.sessionDevice || undefined,
        search: p.q,
        page: p.pageSize === ALL_PAGES ? undefined : p.page,
        pageSize: p.pageSize === ALL_PAGES ? undefined : p.pageSize,
        all: p.pageSize === ALL_PAGES || undefined,
        sort: p.sort?.key as 'collectedAtMs' | 'srcIp' | 'dstIp' | 'state' | undefined,
        dir: p.sort?.dir,
      });
      return { ...res, total: res.total ?? 0 };
    },
    extra,
    storageKey: 'firewall-sessions',
  });

  // Debounce the filter-bar search into the committed server query (300 ms).
  useEffect(() => {
    const t = setTimeout(() => sessionsTable.setQ(sessionSearchDraft.trim()), 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionSearchDraft]);

  // --- Rule write path (plan-based) ──────────────────────────────────────────
  /** Create a plan for ONE plugin, executing it unless Plan mode (saved, unexecuted).
   * For staged vendors the plan carries an extra `firewall.apply` step as its
   * last step (same plugin, one step per mutation step) so the rule only becomes
   * live after the operator explicitly confirms the apply. */
  async function createAndExecutePlan(
    pluginId: string,
    actionId: string,
    steps: Array<{ deviceId: string; input: Record<string, unknown> }>,
    staged: boolean,
  ): Promise<string> {
    const first = steps[0];
    const create = async () => {
      const plan = await api.createPlan({
        pluginId,
        intentActionId: actionId,
        inputs: first.input,
        devices: [{ deviceId: first.deviceId }],
      });
      const extra: Array<{ deviceId: string; actionId: string; input: Record<string, unknown> }> = [];
      for (const s of steps.slice(1)) {
        extra.push({ deviceId: s.deviceId, actionId, input: s.input });
      }
      if (staged) {
        for (const s of steps) {
          extra.push({ deviceId: s.deviceId, actionId: INTENT_APPLY, input: {} });
        }
      }
      if (extra.length > 0) {
        await api.addPlanStepsBulk(plan.id, extra);
      }
      return plan;
    };
    return runAction(create, (id) => api.executePlan(id), mode);
  }

  const rowIsBusy = (row: FirewallRuleRow) => Boolean(busyKeys[rowKey(row)]);
  function rowKey(row: FirewallRuleRow): string {
    return `${row.deviceId}|${row.pluginId}|${row.ruleType}|${row.vendorRuleId}`;
  }
  const rwBusy = (key: string) => Boolean(busyKeys[key]);

  /** True when the current row's plugin advertises the write path at all. */
  function canWriteRule(row: FirewallRuleRow): boolean {
    return can('firewall:write') && hasAction(row.pluginId, INTENT_TOGGLE) && FILTER_KINDS.includes(row.ruleType);
  }

  /** Run a plan for a single row's target device(s) and track it. Read-only/Plan
   * mode handled here (notice instead of running). */
  async function runForRows(args: {
    row: FirewallRuleRow;
    stepActionId: string;
    buildInput: () => Record<string, unknown>;
    label: string;
    busyId?: string;
    planNote: string;
  }) {
    const { row, stepActionId, buildInput, label, busyId, planNote } = args;
    const attempt = async () => {
      if (isReadOnly) { setNotice({ kind: 'info', text: READONLY_MESSAGE }); return; }
      if (!canWriteRule(row)) { setNotice({ kind: 'info', text: `No write action advertised for this rule's device.` }); return; }
      const busy = busyId ?? rowKey(row);
      markBusy(busy, true);
      try {
        const planId = await createAndExecutePlan(
          row.pluginId,
          stepActionId,
          [{ deviceId: row.deviceId, input: buildInput() }],
          isStagedVendor(row.pluginId),
        );
        if (isPlanMode) {
          setNotice({ kind: 'ok', text: `${planNote}: saved as a plan — not executed. Open the Plans center to run it later.` });
          return;
        }
        trackPlan(planId, [row.deviceId], [label]);
      } finally {
        markBusy(busy, false);
      }
    };
    try {
      await attempt();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) setReauth({ label, retry: attempt });
      else setNotice({ kind: 'error', text: `${label} failed: ${err instanceof Error ? err.message : String(err)}` });
    }
  }

  /** Row-level enable/disable — immediate toggle, idempotent by contract. */
  async function toggleRow(row: FirewallRuleRow) {
    const label = `${row.enabled ? 'Disable' : 'Enable'} ${row.description || 'rule'} ${row.vendorRuleId}`;
    await runForRows({
      row,
      stepActionId: INTENT_TOGGLE,
      buildInput: () => ({ vendorRuleId: row.vendorRuleId, enabled: !row.enabled }),
      label,
      planNote: `${row.enabled ? 'Disable' : 'Enable'} of ${row.description || 'rule'}`,
    });
  }

  /** Row-level delete — confirm first (the DataTable action cell renders a
   * window.confirm via the parent onClick handler). */
  async function deleteRow(row: FirewallRuleRow) {
    const label = `Delete rule ${row.description || row.vendorRuleId}`;
    await runForRows({
      row,
      stepActionId: INTENT_DELETE,
      buildInput: () => ({ vendorRuleId: row.vendorRuleId }),
      label,
      planNote: `Delete of ${row.description || 'rule'}`,
    });
  }

  /** Bulk disable/enable/delete — one plan per plugin, fanned out across the
   * selected rows' devices (mirrors the DNS bulk-delete pattern). */
  async function bulkOperate(rows: FirewallRuleRow[], kind: 'disable' | 'delete') {
    const attempt = async () => {
      if (isReadOnly) { setNotice({ kind: 'info', text: READONLY_MESSAGE }); return; }
      const byPlugin = new Map<string, Array<{ deviceId: string; input: Record<string, unknown> }>>();
      let stepsTotal = 0;
      for (const row of rows) {
        if (!canWriteRule(row)) continue;
        const list = byPlugin.get(row.pluginId) ?? [];
        list.push({
          deviceId: row.deviceId,
          input: kind === 'delete' ? { vendorRuleId: row.vendorRuleId } : { vendorRuleId: row.vendorRuleId, enabled: false },
        });
        byPlugin.set(row.pluginId, list);
        stepsTotal++;
      }
      if (stepsTotal === 0) {
        setNotice({ kind: 'info', text: 'No selected row supports this bulk action.' });
        return;
      }
      const created: string[] = [];
      for (const [pluginId, steps] of byPlugin.entries()) {
        const planId = await createAndExecutePlan(
          pluginId,
          kind === 'delete' ? INTENT_DELETE : INTENT_TOGGLE,
          steps,
          isStagedVendor(pluginId),
        );
        created.push(planId);
      }
      if (isPlanMode) {
        setNotice({ kind: 'ok', text: `Bulk ${kind} of ${stepsTotal} rule(s): saved as ${created.length} plan(s) — not executed.` });
        return;
      }
      const allDeviceIds = [...new Set(rows.map((r) => r.deviceId))];
      for (const planId of created) trackPlan(planId, allDeviceIds, [`Bulk ${kind} (${rows.length} rule(s))`]);
    };
    try {
      await attempt();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) setReauth({ label: 'Bulk action', retry: attempt });
      else setNotice({ kind: 'error', text: `Bulk ${kind} failed: ${err instanceof Error ? err.message : String(err)}` });
    }
  }

  /** Bulk copy — one plan per target device per source row (same rule, distinct device).
   * Rows are copied per source device (same device's rule → target device(s)). */
  /** Build the copy steps for one target device (one step per copyable row). Returns null when the target is unusable. */
  function buildCopySteps(
    rows: FirewallRuleRow[],
    target: { id: string; name: string; plugins?: Array<{ pluginId: string; pluginName?: string }> },
  ): { pluginId: string; steps: Array<{ deviceId: string; input: Record<string, unknown> }> } | null {
    const targetPlugin = (target.plugins ?? []).find((p) => hasAction(p.pluginId, INTENT_ADD));
    if (!targetPlugin) return null;
    const samePluginRows = rows.filter((r) => r.pluginId === targetPlugin.pluginId);
    if (samePluginRows.length === 0) return null;
    const steps: Array<{ deviceId: string; input: Record<string, unknown> }> = [];
    for (const row of samePluginRows) {
      if (!FILTER_KINDS.includes(row.ruleType)) continue; // NAT write path lands in Phase 2
      const body: Record<string, unknown> = {
        description: row.description || `copied ${row.vendorRuleId}`,
        enabled: row.enabled,
        action: row.action,
        scope: row.scope,
        protocol: row.protocol || undefined,
        sourceIp: row.sourceIp || undefined,
        destIp: row.destIp || undefined,
        sourcePort: row.sourcePort || undefined,
        destPort: row.destPort || undefined,
        ipVersion: row.ipVersion || undefined,
      };
      // RouterOS needs table + scope(chain) explicitly; OPNsense reads interface via scope.
      const rosTarget = targetPlugin.pluginId.includes('mikrotik');
      if (rosTarget) {
        body.table = ruleKindToCanonicalTable(row.ruleType);
        body.scope = row.scope || '';
      }
      steps.push({ deviceId: target.id, input: body });
    }
    if (steps.length === 0) return null;
    return { pluginId: targetPlugin.pluginId, steps };
  }

  /** One plan per target device per source row (same rule, distinct device). */
  async function bulkCopy(rows: FirewallRuleRow[], targetDeviceId: string) {
    const attempt = async () => {
      if (isReadOnly) { setNotice({ kind: 'info', text: READONLY_MESSAGE }); return; }
      const target = (allDevicesQuery.data ?? []).find((d) => d.id === targetDeviceId);
      if (!target) { setNotice({ kind: 'error', text: 'Target device not found.' }); return; }
      if (!can('firewall:write')) { setNotice({ kind: 'info', text: 'Missing firewall:write permission — ask the admin to grant it.' }); return; }
      const built = buildCopySteps(rows, target);
      if (!built) { setNotice({ kind: 'error', text: 'Target device has no rule-write plugin, or no selected rule copies to it (same vendor).' }); return; }
      const planId = await createAndExecutePlan(
        built.pluginId,
        INTENT_ADD,
        built.steps,
        isStagedVendor(built.pluginId),
      );
      if (isPlanMode) {
        setNotice({ kind: 'ok', text: `Copy of ${built.steps.length} rule(s) → ${target.name}: saved as a plan — not executed.` });
        return;
      }
      trackPlan(planId, [targetDeviceId], [`Copy → ${target.name}`]);
    };
    try {
      await attempt();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) setReauth({ label: 'Copy rules', retry: attempt });
      else setNotice({ kind: 'error', text: `Copy failed: ${err instanceof Error ? err.message : String(err)}` });
    }
  }

  /** Copy rules to every writable member of a device group (one plan per target device). */
  async function bulkCopyToGroup(rows: FirewallRuleRow[], groupId: string) {
    const attempt = async () => {
      if (isReadOnly) { setNotice({ kind: 'info', text: READONLY_MESSAGE }); return; }
      if (!can('firewall:write')) { setNotice({ kind: 'info', text: 'Missing firewall:write permission — ask the admin to grant it.' }); return; }
      const group = (groupsQuery.data ?? []).find((g) => g.id === groupId);
      if (!group) { setNotice({ kind: 'error', text: 'Group not found.' }); return; }
      const devices = allDevicesQuery.data ?? [];
      const members = devices.filter((d) => d.groupId === groupId);
      const plans: string[] = [];
      let copied = 0;
      const failures: string[] = [];
      for (const member of members) {
        const built = buildCopySteps(rows, member);
        if (!built) { failures.push(`${member.name}: no copyable rules (same vendor) or no rule-write plugin`); continue; }
        const planId = await createAndExecutePlan(
          built.pluginId,
          INTENT_ADD,
          built.steps,
          isStagedVendor(built.pluginId),
        );
        if (!isPlanMode) trackPlan(planId, [member.id], [`Copy → ${member.name}`]);
        plans.push(planId);
        copied += built.steps.length;
      }
      const failureNote = failures.length > 0 ? ` (${failures.length} skipped: ${failures.join('; ')})` : '';
      if (plans.length === 0) {
        setNotice({ kind: 'info', text: `Nothing copied — ${failures.length || members.length} member(s) have no copyable rules.` });
        return;
      }
      setNotice({
        kind: 'ok',
        text: isPlanMode
          ? `Copy of ${copied} rule(s) → group ${group.name}: saved as ${plans.length} plan(s) — not executed.${failureNote}`
          : `Copy of ${copied} rule(s) → group ${group.name}: ${plans.length} plan(s).${failureNote}`,
      });
    };
    try {
      await attempt();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) setReauth({ label: 'Copy rules', retry: attempt });
      else setNotice({ kind: 'error', text: `Copy failed: ${err instanceof Error ? err.message : String(err)}` });
    }
  }

  // --- Dialog-driven adds / edits ─────────────────────────────────────────────
  /** Close + notice-only on read-only; create + execute (or stage) the plan. */
  async function runAddRule(values: Record<string, unknown>, targetDeviceId: string) {
    const target = (allDevicesQuery.data ?? []).find((d) => d.id === targetDeviceId);
    if (!target) { setSubmitError('Target device not found.'); return; }
    const targetPlugin = (target.plugins ?? []).find((p) => hasAction(p.pluginId, INTENT_ADD));
    if (!targetPlugin) { setSubmitError('Target device has no rule-write plugin.'); return; }
    if (isReadOnly) {
      setNotice({ kind: 'info', text: READONLY_MESSAGE });
      setSubmitError(null);
      return;
    }
    const attempt = async () => {
      markBusy('new', true);
      setSubmitError(null);
      try {
        const planId = await createAndExecutePlan(
          targetPlugin.pluginId,
          INTENT_ADD,
          [{ deviceId: targetDeviceId, input: values }],
          isStagedVendor(targetPlugin.pluginId),
        );
        if (isPlanMode) {
          setNotice({ kind: 'ok', text: `Add rule to ${target.name}: saved as a plan — not executed. Open the Plans center to run it later.` });
        } else {
          trackPlan(planId, [targetDeviceId], [`Add rule → ${target.name}`]);
        }
        setNewRuleOpen(false);
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) { setReauth({ label: 'Add rule', retry: attempt }); return; }
        setSubmitError(err instanceof Error ? err.message : String(err));
      } finally {
        markBusy('new', false);
      }
    };
    await attempt();
  }

  async function runEditRule(values: Record<string, unknown>) {
    if (!editingRule) return;
    const row = editingRule;
    if (isReadOnly) {
      setNotice({ kind: 'info', text: READONLY_MESSAGE });
      return;
    }
    const busyKey = `edit|${row.deviceId}|${row.vendorRuleId}`;
    const label = `Edit ${row.description || 'rule'}`;
    const attempt = async () => {
      markBusy(busyKey, true);
      setSubmitError(null);
      try {
        const input = { ...values, vendorRuleId: row.vendorRuleId };
        const planId = await createAndExecutePlan(
          row.pluginId,
          INTENT_UPDATE,
          [{ deviceId: row.deviceId, input }],
          isStagedVendor(row.pluginId),
        );
        if (isPlanMode) {
          setNotice({ kind: 'ok', text: `Edit of ${row.description || 'rule'}: saved as a plan — not executed. Open the Plans center to run it later.` });
        } else {
          trackPlan(planId, [row.deviceId], [label]);
        }
        setEditingRule(null);
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) { setReauth({ label, retry: attempt }); return; }
        setSubmitError(err instanceof Error ? err.message : String(err));
      } finally {
        markBusy(busyKey, false);
      }
    };
    await attempt();
  }

  // --- Rules tab render ───────────────────────────────────────────────────────
  const ruleColumns: DataTableColumn<FirewallRuleRow>[] = [
    {
      header: 'Device',
      key: 'deviceName',
      width: 240,
      exportValue: (row) => `${row.deviceName ?? '?'} (${row.managementAddress ?? '?'})`,
      render: (row) => (
        <DeviceChip
          deviceName={row.deviceName}
          managementAddress={row.managementAddress}
          pluginName={row.pluginName}
          siteName={row.siteName}
          interfaces={[]}
        />
      ),
    },
    {
      header: 'Type',
      key: 'ruleType',
      width: 110,
      render: (row) => <TypeBadge type={row.ruleType} />,
    },
    {
      // Order within the rule set on the device — shown as 1-based for humans.
      header: '#',
      key: 'position',
      width: 60,
      sortAccessor: (row) => row.position,
      render: (row) => <span className="font-mono text-xs text-muted-foreground">{row.position + 1}</span>,
    },
    {
      // IP family the rule applies to — v4 / v6 / both.
      header: 'IP',
      key: 'ipVersion',
      width: 70,
      render: (row) => <IpBadge version={row.ipVersion} />,
    },
    {
      header: 'Protocol',
      key: 'protocol',
      width: 90,
      render: (row) => <span className="text-xs uppercase">{orDash(row.protocol)}</span>,
    },
    {
      // Resolved against the cross-device inventory — subnet chips + host count.
      header: 'Source',
      key: 'sourceIp',
      width: 230,
      exportValue: (row) => addrPort(row.sourceIp, row.sourcePort),
      render: (row) => <RuleAddressCell row={row} side="source" />,
    },
    {
      // Resolved against the cross-device inventory — subnet chips + host count.
      header: 'Destination',
      key: 'destIp',
      width: 230,
      exportValue: (row) => addrPort(row.destIp, row.destPort),
      render: (row) => <RuleAddressCell row={row} side="dest" />,
    },
    {
      header: 'Action',
      key: 'action',
      width: 100,
      render: (row) => <ActionBadge action={row.action} />,
    },
    {
      // Where the rule applies — OPNsense interface, RouterOS chain + iface lists.
      header: 'Scope',
      key: 'scope',
      width: 160,
      render: (row) => <span className="text-xs text-secondary">{orDash(row.scope)}</span>,
    },
    {
      // Per-rule policy routing — the gateway/gateway group this rule's traffic
      // is routed through (OPNsense filter rules; '—' = default/unset). The
      // routing-relevant view for debugging gateway-group application.
      header: 'Gateway',
      key: 'gateway',
      width: 130,
      render: (row) => <span className="text-xs text-secondary">{orDash(row.gateway)}</span>,
    },
    {
      // Reply-to gateway override (OPNsense filter rules; '—' = unset).
      header: 'Reply-to',
      key: 'replyTo',
      width: 130,
      render: (row) => <span className="text-xs text-secondary">{orDash(row.replyTo)}</span>,
    },
    {
      // Gateway health — verdict on the gateway/group reference above (API-
      // computed from the device's gateway inventory). '—' = unset or no
      // gateway data reported for the device.
      header: 'Gateway health',
      key: 'gatewayVerdict',
      width: 110,
      render: (row) => <VerdictBadge verdict={row.gatewayVerdict ?? null} />,
    },
    {
      // Reply-to health — same verdict join on the reply-to override.
      header: 'Reply-to health',
      key: 'replyToVerdict',
      width: 110,
      render: (row) => <VerdictBadge verdict={row.replyToVerdict ?? null} />,
    },
    {      // Hit counter — packets matched by this rule since the counters were last
      // reset (OPNsense pf rule_stats keyed by rule uuid; RouterOS inline).
      // Zero = never used → a cleanup candidate for firewall optimization, so it
      // gets an explicit warning highlight. '—' when the vendor exposes no
      // per-rule counter (NAT rules). Sortable: unreported rows sort last.
      header: 'Hits',
      key: 'hits',
      width: 90,
      sortAccessor: (row) => row.packets ?? -1,
      exportValue: (row) => row.packets ?? '',
      render: (row) => {
        if (typeof row.packets !== 'number') return <span className="text-faint">—</span>;
        return row.packets === 0 ? (
          <span
            title="Never matched since counters were last reset — candidate for removal"
            className="rounded bg-warning/20 px-1.5 py-0.5 font-mono text-xs font-semibold text-warning-fg"
          >
            0
          </span>
        ) : (
          <span className="font-mono text-secondary">{row.packets.toLocaleString()}</span>
        );
      },
    },
    {      // Live hit counters — both vendors report them now (OPNsense pf rule_stats
      // is keyed by the rule's own uuid; RouterOS carries packets/bytes inline).
      // NAT rules have no per-rule stats endpoint, so they show '—'.
      header: 'Stats',
      key: 'packets',
      width: 130,
      sortAccessor: (row) => row.packets ?? -1,
      render: (row) => <StatsCell row={row} />,
    },
    {
      // Disabled rules are dimmed row-wide instead of hidden — they still
      // matter; the pill in this cell names why a row is dimmed.
      header: 'Description',
      key: 'description',
      width: 260,
      render: (row) => (
        <span className="flex items-center gap-1.5">
          {!row.enabled && (
            <span
              title="Rule is disabled on the device — it never matches traffic"
              className="shrink-0 rounded-full bg-muted px-1.5 py-px text-[9px] font-semibold uppercase tracking-wide text-secondary"
            >
              disabled
            </span>
          )}
          {row.description && row.description.trim() !== '' ? (
            <span className="text-xs text-secondary">{row.description}</span>
          ) : row.enabled ? (
            <span className="text-faint">—</span>
          ) : null}
        </span>
      ),
    },
    {
      header: 'Actions',
      key: 'actions',
      width: 130,
      excludeFromExport: true,
      sortable: false,
      render: (row) => {
        if (!canWriteRule(row)) return null;
        const busy = busyKeys[`${row.deviceId}|${row.pluginId}|${row.ruleType}|${row.vendorRuleId}`];
        const ruleName = row.description || row.vendorRuleId;
        return (
          <span className="flex items-center gap-1">
            {busy ? (
              <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
            ) : (
              <>
                <button
                  type="button"
                  title={row.enabled ? 'Disable rule' : 'Enable rule'}
                  onClick={() => toggleRow(row)}
                  className="rounded border border-border p-1.5 text-secondary hover:bg-muted"
                >
                  {row.enabled ? <Power className="h-3.5 w-3.5" /> : <PowerOff className="h-3.5 w-3.5" />}
                </button>
                <button
                  type="button"
                  title="Edit rule"
                  onClick={() => { setEditingRule(row); setSubmitError(null); }}
                  className="rounded border border-border p-1.5 text-secondary hover:bg-muted"
                >
                  <Pencil className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  title="Delete rule"
                  onClick={() => {
                    if (window.confirm(`Delete rule "${ruleName}"?\n\nThis removes the rule from ${row.deviceName ?? 'this device'} (${row.pluginName ?? row.pluginId}).\nThis cannot be undone.`)) {
                      void deleteRow(row);
                    }
                  }}
                  className="rounded border border-border p-1.5 text-danger-fg hover:bg-danger/10"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </>
            )}
          </span>
        );
      },
    },
  ];

  const sessionColumns: DataTableColumn<FirewallSessionLiveRow>[] = [
    {
      header: 'Device',
      key: 'deviceName',
      width: 200,
      sortable: false, // the device filter select owns this axis
      exportValue: (row) => row.deviceName ?? '',
      render: (row) => (
        <DeviceChip deviceName={row.deviceName} managementAddress={null} pluginName={row.pluginName} siteName={row.siteName} interfaces={[]} />
      ),
    },
    {
      header: 'Source',
      key: 'srcIp',
      width: 190,
      exportValue: (row) => addrPortNum(row.srcIp, row.srcPort),
      render: (row) => <span className="font-mono text-xs">{addrPortNum(row.srcIp, row.srcPort)}</span>,
    },
    {
      header: 'Destination',
      key: 'dstIp',
      width: 190,
      exportValue: (row) => addrPortNum(row.dstIp, row.dstPort),
      render: (row) => <span className="font-mono text-xs">{addrPortNum(row.dstIp, row.dstPort)}</span>,
    },
    {
      header: 'Proto',
      key: 'proto',
      width: 70,
      sortable: false,
      render: (row) => <span className="text-xs uppercase">{orDash(row.proto)}</span>,
    },
    {
      // Connection state — pf (ESTABLISHED, SYN_SENT…) or RouterOS (established, time-wait…).
      header: 'State',
      key: 'state',
      width: 140,
      render: (row) => <span className="font-mono text-xs text-secondary">{orDash(row.state)}</span>,
    },
    {
      // Remaining connection timeout — OPNsense pf reports it; RouterOS does not.
      header: 'Timeout',
      key: 'timeoutSec',
      width: 90,
      sortable: false,
      render: (row) => <span className="font-mono text-xs text-muted-foreground">{fmtTimeoutSec(row.timeoutSec)}</span>,
    },
    {
      // OPNsense interface name; RouterOS connection direction (in/out).
      header: 'Iface',
      key: 'iface',
      width: 90,
      sortable: false,
      render: (row) => <span className="font-mono text-xs">{orDash(row.iface)}</span>,
    },
    {
      // Freshness — the API stamps collectedAtMs at ingest, one value per whole
      // push. Stale = that device's walk hasn't run recently (slow cadence or
      // the appliance is unreachable).
      header: 'Collected',
      key: 'collectedAtMs',
      width: 110,
      render: (row) => {
        const staleSec = Date.now() - row.collectedAtMs;
        return (
          <span className={`font-mono text-xs ${staleSec > 3_600_000 ? 'text-warning-fg' : 'text-muted-foreground'}`}>
            {fmtAgo(row.collectedAtMs)}
          </span>
        );
      },
    },
  ];

  return (
    <Layout title="Firewall">
      <PageTabs
        tabs={[
          { id: 'rules', label: 'Rules', icon: <ListFilter className="h-3.5 w-3.5" />, count: firewallQuery.data?.length ?? null, loading: firewallQuery.isLoading },
          { id: 'sessions', label: 'Sessions', icon: <Activity className="h-3.5 w-3.5" />, count: sessionsTable.data?.total ?? null, loading: sessionsTable.isFetching },
        ]}
        value={tab}
        onChange={setTab}
      />

      {tab === 'rules' && (
        <>
          {/* Header row — device filter + New rule + mode indicator. */}
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {ruleDevices.length > 0 && (
                <>
                  <label htmlFor="fw-device-filter" className="text-xs font-medium text-secondary">Firewall</label>
                  <select
                    id="fw-device-filter"
                    value={deviceFilter}
                    onChange={(e) => setDeviceFilter(e.target.value)}
                    className="w-64 rounded-md border border-border bg-background px-2 py-1.5 text-sm"
                  >
                    <option value="">All firewalls ({ruleDevices.length})</option>
                    {ruleDevices.map(([id, name]) => (
                      <option key={id} value={id}>{name}</option>
                    ))}
                  </select>
                </>
              )}
            </div>
            <div className="flex items-center gap-2">
              {can('firewall:write') && (
                <button
                  type="button"
                  onClick={() => { setNewRuleOpen(true); setSubmitError(null); }}
                  disabled={isReadOnly || firewallTargets.length === 0}
                  title={isReadOnly ? READONLY_MESSAGE : 'Add a firewall rule on one of the selected firewalls'}
                  className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-white hover:bg-primary-hover disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <Plus className="h-4 w-4" />
                  New rule
                </button>
              )}
              {mode !== 'readonly' && (
                <span className="rounded-full border border-border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-secondary">
                  {isPlanMode ? 'Plan mode — nothing executes' : 'Execute mode'}
                </span>
              )}
            </div>
          </div>

          {notice && (
            <div
              className={clsx(
                'mb-3 rounded-md px-3 py-2 text-sm',
                notice.kind === 'ok' && 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
                notice.kind === 'info' && 'bg-muted text-secondary',
                notice.kind === 'error' && 'bg-danger/10 text-danger-fg',
              )}
              role="status"
            >
              {notice.text}
            </div>
          )}

          {firewallQuery.isLoading && <p className="text-sm text-muted-foreground">Loading firewall rules...</p>}
          {firewallQuery.isError && (
            <p className="text-sm text-danger-fg">Failed to load firewall rules: {(firewallQuery.error as Error).message}</p>
          )}
          {firewallQuery.data && (
            <DataTable
              columns={ruleColumns}
              rows={visibleRows ?? []}
              rowKey={(row) => `${row.deviceId}|${row.pluginId}|${row.ruleType}|${row.vendorRuleId}`}
              // Disabled rules are dimmed instead of hidden — they still matter.
              rowClassName={(row) => (row.enabled ? undefined : 'opacity-50')}
              storageKey="firewall-rules"
              autoRefresh={{ intervalMs: 30_000, queries: [firewallQuery] }}
              searchPlaceholder="Search firewall rules…"
              emptyMessage="No firewall rules collected yet — assign an OPNsense or RouterOS plugin to a device and wait for the next poll."
              selectable={can('firewall:write')}
              bulkActions={
                can('firewall:write')
                  ? [
                      {
                        label: 'Disable selected',
                        onClick: (rows) => bulkOperate(rows, 'disable'),
                        confirm: (n) => `Disable ${n} selected rule(s)? — rows stay visible, they just stop matching traffic.`,
                      },
                      {
                        label: 'Delete selected',
                        onClick: (rows) => bulkOperate(rows, 'delete'),
                        confirm: (n) => `Delete ${n} selected rule(s)?\n\nThis removes the rules from the device(s) immediately. This cannot be undone.`,
                      },
                      {
                        label: 'Copy to…',
                        onClick: (rows) => { setCopyRows(rows); setCopyPickerOpen(true); },
                      },
                    ]
                  : undefined
              }
            />
          )}

          {/* ADD/EDIT rule dialogs */}
          {newRuleOpen && (
            <RuleFormDialog
              devices={firewallTargets}
              entriesByPlugin={addEntriesByPlugin}
              defaultDeviceId={deviceFilter || undefined}
              submitLabel={isPlanMode ? 'Save' : 'Add'}
              busy={submitError !== null ? false : busyKeys['new']}
              submitError={submitError}
              onClose={() => { setNewRuleOpen(false); setSubmitError(null); }}
              onSubmit={async (values, targetDeviceId) => {
                await runAddRule(values, targetDeviceId);
              }}
            />
          )}
          {editingRule && (
            <RuleFormDialog
              editRow={editingRule}
              updateEntry={catalogsQuery.data?.[editingRule.pluginId]?.find((a) => a.id === INTENT_UPDATE) ?? null}
              submitLabel={isPlanMode ? 'Save' : 'Save changes'}
              busy={Boolean(busyKeys[`edit|${editingRule.deviceId}|${editingRule.vendorRuleId}`])}
              submitError={submitError}
              onClose={() => { setEditingRule(null); setSubmitError(null); }}
              onSubmit={async (values) => {
                await runEditRule(values);
              }}
            />
          )}

          {/* Bulk-copy target picker — a minimal dialog (no rule form) just to
              choose the target firewall. */}
          {copyPickerOpen && (
            <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
              <div className="w-full max-w-md rounded-xl border border-border bg-background shadow-xl">
                <div className="border-b border-border px-5 py-4">
                  <h2 className="text-lg font-semibold text-heading">Copy {copyRows?.length ?? 0} rule(s) to…</h2>
                  <p className="mt-1 text-xs text-muted-foreground">
                    Same vendor only — copying {copyRows?.length ?? 0} filtered rule(s) onto another device of the same plugin.
                  </p>
                </div>
                <div className="max-h-80 overflow-y-auto px-5 py-3">
                  <div className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">Devices</div>
                  {firewallTargets
                    .filter((t) => t.id !== (copyRows?.[0]?.deviceId ?? '') && (copyRows ?? []).some((r) => r.pluginId === t.pluginId))
                    .map((t) => (
                      <button
                        key={t.id}
                        type="button"
                        onClick={async () => {
                          await bulkCopy(copyRows ?? [], t.id);
                          setCopyPickerOpen(false);
                          setCopyRows(null);
                        }}
                        className="flex w-full items-center justify-between rounded-md px-3 py-2 text-left text-sm hover:bg-muted"
                      >
                        <span className="font-medium text-heading">{t.name}</span>
                        <span className="text-xs text-muted-foreground">{t.pluginName ?? t.pluginId}</span>
                      </button>
                    ))}
                  {firewallTargets.filter((t) => t.id !== (copyRows?.[0]?.deviceId ?? '') && (copyRows ?? []).some((r) => r.pluginId === t.pluginId)).length === 0 && (
                    <p className="px-3 py-2 text-sm text-muted-foreground">No valid targets — pick a different device or vendor.</p>
                  )}

                  {(groupsQuery.data ?? []).length > 0 && (
                    <>
                      <div className="mb-2 mt-4 border-t border-border pt-3 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                        Groups
                      </div>
                      {(groupsQuery.data ?? []).map((g) => (
                          <button
                            key={g.id}
                            type="button"
                            onClick={async () => {
                              await bulkCopyToGroup(copyRows ?? [], g.id);
                              setCopyPickerOpen(false);
                              setCopyRows(null);
                            }}
                            className="flex w-full items-center justify-between rounded-md px-3 py-2 text-left text-sm hover:bg-muted"
                          >
                            <span className="font-medium text-heading">{g.name}</span>
                            <span className="text-xs text-muted-foreground">{g.memberCount} device{g.memberCount === 1 ? '' : 's'}</span>
                          </button>
                      ))}
                    </>
                  )}
                </div>
                <div className="flex justify-end gap-2 border-t border-border px-5 py-3">
                  <button onClick={() => { setCopyPickerOpen(false); setCopyRows(null); }} className="rounded-md border border-border px-3 py-1.5 text-sm font-medium text-secondary hover:bg-background">Cancel</button>
                </div>
              </div>
            </div>
          )}
        </>
      )}

      {tab === 'sessions' && (
        <>
          {/* Filter bar — device + search (debounced into the server query). */}
          <div className="mb-4 grid grid-cols-1 gap-3 rounded-md border border-border bg-card p-3 shadow-sm sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-secondary">Device</label>
              <select className="w-full rounded-md border border-border px-2.5 py-1.5 text-sm" value={sessionDevice} onChange={(e) => setSessionDevice(e.target.value)}>
                <option value="">All devices</option>
                {sessionDevices.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-secondary">Search</label>
              <input
                type="text"
                className="w-full rounded-md border border-border px-2.5 py-1.5 text-sm"
                placeholder="Source/destination IP, state or protocol…"
                value={sessionSearchDraft}
                onChange={(e) => setSessionSearchDraft(e.target.value)}
              />
            </div>
          </div>

          {sessionsTable.isError && (
            <p className="text-sm text-danger-fg">Failed to load firewall sessions: {sessionsTable.error?.message}</p>
          )}
          <DataTable
            columns={sessionColumns}
            rows={sessionsTable.data?.rows ?? []}
            rowKey={(row) => row.id}
            storageKey="firewall-sessions"
            isFetching={sessionsTable.isFetching}
            showSearch={false} // the filter bar above owns search (debounced into table.q)
            onSearch={sessionsTable.setQ}
            externalSearch={sessionsTable.q || null}
            serverPagination={{
              total: sessionsTable.data?.total ?? 0,
              page: sessionsTable.page,
              pageSize: sessionsTable.pageSize,
              onPageChange: sessionsTable.setPage,
              onPageSizeChange: sessionsTable.setPageSize,
              // Default sort is newest snapshot first (collectedAtMs desc).
              sort: sessionsTable.sort,
              onSortChange: sessionsTable.setSort,
            }}
            autoRefresh={{ intervalMs: 30_000, queries: [sessionsTable] }}
            emptyMessage="No live sessions replicated yet — assign an OPNsense or RouterOS plugin to a firewall device and wait for its first state-table walk (OPNsense: up to 15 min, RouterOS: ~5 min)."
          />
        </>
      )}

      {reauth && (
        <ReauthDialog
          contextLabel={reauth.label}
          onClose={() => setReauth(null)}
          onSuccess={async () => { await reauth.retry(); }}
        />
      )}
    </Layout>
  );
}
