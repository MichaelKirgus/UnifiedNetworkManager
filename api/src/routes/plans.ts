import { Router, Request, Response } from 'express';
import { and, asc, desc, eq, gte, inArray, like, ne } from 'drizzle-orm';
import { v4 as uuidv4 } from 'uuid';
import { pluginAxios } from '../utils/pluginHttp';
import { db, resolveActionRequiredPermission } from '../db';
import * as schema from '../db/schema';
import { requireAuth, requirePermission, require2FA } from '../auth/middleware';
import { allowedDeviceIds } from '../deviceAccess';
import { getSecret, regenerateSecret, deleteSecret } from '../secretsProvider';
import { settingsHeaders } from '../pluginSettings';
import { decryptCredentialSlots, withSlots } from '../utils/slotCredentials';
import { parseExtraCredentials } from '../types/credentialSlots';
import { enqueuePlanExecution } from '../workers/planExecutor';
import {
  SYSTEM_PLUGIN_ID,
  SYSTEM_DEVICE_ID,
  isLocalMutationAction,
  requiredDomainPermission,
} from '../plans/systemActions';
import { isCanonicalIntent, type CatalogEntry as SdkCatalogEntry } from '@unm/plugin-sdk';
import { validateInput, type InputSchema } from '../utils/inputSchema';
import { networkChecksForDevices, networkCheck, assertRolloutAllowed } from '../utils/networkCheck';
import { suggestRolloutAddresses } from '../utils/ipAllocation';
import { createPlanCore } from '../utils/createPlanCore';

const router = Router();

/**
 * Execution plans — the API-side consumer of a plugin's /plan endpoint.
 *
 * A plan is created by asking the plugin to plan an intent across selected
 * devices (POST /plans), which returns ordered steps + provisionRequests. The
 * API fulfils every provisionRequest via the secrets provider at creation time
 * (the ref→secretId map is persisted on the plan row) and persists each step.
 * Execution (POST /plans/:id/execute) enqueues the plan; workers/planExecutor
 * walks the steps in dependency order, merges per-step credentials, resolves
 * ${steps[N].result.details.*} tokens from prior results, and dispatches each
 * step to the plugin's /config endpoint.
 */

// --- Types ------------------------------------------------------------------

interface PlanRow {
  id: string;
  pluginId: string;
  intentActionId: string;
  intentInputs: string | null;
  status: string;
  provisionedSecrets: string | null;
  error: string | null;
  createdBy: string;
  executedBy: string | null;
  cancelledAt: string | null;
  createdAt: string;
  updatedAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  recentlyFinishedAt: string | null;
  retriedFrom: string | null;
  scheduledAt: string | null;
  schedulePolicy: string | null;
  preScheduleStatus: string | null;
  scheduleAttempts: number;
  /** JSON per-plan retry override ({ maxAttempts?, waitMs? }) or null = global defaults. */
  retryPolicy: string | null;
}

/**
 * Resolves user ids to display names for a batch of plan rows (createdBy +
 * executedBy). One query per list call; unknown ids (deleted users) fall back
 * to the raw id so the column never renders empty.
 */
async function resolveUsernames(rows: PlanRow[]): Promise<Map<string, string>> {
  const ids = new Set<string>();
  for (const r of rows) {
    if (r.createdBy) ids.add(r.createdBy);
    if (r.executedBy) ids.add(r.executedBy);
  }
  const map = new Map<string, string>();
  if (ids.size > 0) {
    const users = await db.query.users.findMany({ where: (u, { inArray }) => inArray(u.id, [...ids]) });
    for (const u of users) map.set(u.id, u.username);
  }
  return map;
}

/** Secret metadata shape as exposed on plan responses (never material). */
type PlanSecretMeta = { ref: string; secretId: string; label?: string | null; type?: string };

/**
 * Batch-resolves provisioned-secret metadata for many plan rows in ONE query
 * (label/type only — never material). Returns a map of planId → ordered meta.
 */
async function resolveSecretsMetadata(rows: PlanRow[]): Promise<Map<string, PlanSecretMeta[]>> {
  const byPlan = new Map<string, PlanSecretMeta[]>();
  const ids = new Set<string>();
  for (const r of rows) {
    const map = parseJson<Record<string, string>>(r.provisionedSecrets ?? '{}', {});
    for (const secretId of Object.values(map)) ids.add(secretId);
  }
  const meta = new Map<string, { label: string | null; type?: string }>();
  if (ids.size > 0) {
    const srows = await db.query.secrets.findMany({ where: (s, { inArray }) => inArray(s.id, [...ids]) });
    for (const s of srows) meta.set(s.id, { label: s.label ?? null, type: s.type });
  }
  for (const r of rows) {
    const map = parseJson<Record<string, string>>(r.provisionedSecrets ?? '{}', {});
    byPlan.set(
      r.id,
      Object.entries(map).map(([ref, secretId]) => ({ ref, secretId, label: meta.get(secretId)?.label ?? null, type: meta.get(secretId)?.type }))
    );
  }
  return byPlan;
}

interface StepRow {
  id: string;
  planId: string;
  stepIndex: number;
  deviceId: string;
  actionId: string;
  input: string | null;
  dependsOn: string | null;
  secretRefs: string | null;
  bestEffort: boolean;
  status: string;
  result: string | null;
  startedAt: string | null;
  finishedAt: string | null;
}

/**
 * The persisted catalog entry as stored on the plugin row. Looser than the
 * SDK's wire type: rows written before a field existed (or by older plugins)
 * may lack label/module/riskLevel/etc., so every field except `id` is optional.
 */
type CatalogEntry = Omit<SdkCatalogEntry, 'label' | 'module' | 'riskLevel' | 'deviceCount' | 'inputSchema'> & {
  label?: string;
  description?: string;
  module?: string;
  riskLevel?: string;
  deviceCount?: number | 'N';
  beOnly?: boolean;
  timeoutMs?: number;
  inputSchema?: InputSchema;
};

// Step editing is only possible while the plan has never run (or is waiting to
// run). A scheduled plan keeps its steps editable too — the user may still fix a
// step before its due time.
const EDITABLE_STATUSES = ['draft', 'ready', 'scheduled'];

/** Statuses from which a plan can be (re-)scheduled: never-run, scheduled (change the time), or finished. */
// 'unverified' (applied but not confirmed) is schedulable too — re-running it
// later re-applies and re-checks the outcome.
const SCHEDULABLE_STATUSES = ['draft', 'ready', 'scheduled', 'succeeded', 'failed', 'cancelled', 'skipped', 'unverified'];

function parseJson<T>(raw: string | null, fallback: T): T {
  if (!raw) return fallback;
  try {
    const parsed = JSON.parse(raw);
    return (parsed ?? fallback) as T;
  } catch {
    return fallback;
  }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function serializeStep(row: StepRow) {
  return {
    id: row.id,
    planId: row.planId,
    stepIndex: row.stepIndex,
    deviceId: row.deviceId,
    actionId: row.actionId,
    input: parseJson<Record<string, unknown>>(row.input, {}),
    dependsOn: parseJson<number[]>(row.dependsOn, []),
    secretRefs: parseJson<string[]>(row.secretRefs, []),
    bestEffort: !!row.bestEffort,
    status: row.status,
    result: row.result ? (parseJson<Record<string, unknown>>(row.result, {}) as Record<string, unknown>) : null,
    startedAt: row.startedAt,
    finishedAt: row.finishedAt,
  };
}

async function loadPlan(planId: string): Promise<PlanRow | null> {
  return (await db.query.plans.findFirst({
    where: (plans, { eq }) => eq(plans.id, planId),
  })) as PlanRow | null;
}

async function loadSteps(planId: string): Promise<StepRow[]> {
  const rows = await db.query.planSteps.findMany({
    where: (steps, { eq }) => eq(steps.planId, planId),
    orderBy: [asc(schema.planSteps.stepIndex)],
  });
  return rows as StepRow[];
}

/**
 * Serializes one plan row; `usernames` (from resolveUsernames) maps ids →
 * display names. NOTE: does NOT include `provisionedSecrets` — callers must
 * add the resolved metadata array (resolveSecretsMetadata), never the raw map.
 */
function serializePlanRow(row: PlanRow, usernames: Map<string, string>): Record<string, unknown> & { id: string; pluginId: string } {
  return {
    id: row.id,
    pluginId: row.pluginId,
    intentActionId: row.intentActionId,
    // The raw intent inputs — the payload of every execution (re-runs and
    // retries carry the same values, so this is always what will be applied).
    intentInputs: parseJson<Record<string, unknown>>(row.intentInputs ?? '{}', {}),
    status: row.status,
    error: row.error,
    createdBy: row.createdBy,
    createdByName: usernames.get(row.createdBy) ?? row.createdBy,
    executedBy: row.executedBy,
    executedByName: row.executedBy ? (usernames.get(row.executedBy) ?? row.executedBy) : null,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    startedAt: row.startedAt,
    finishedAt: row.finishedAt,
    recentlyFinishedAt: row.recentlyFinishedAt,
    retriedFrom: row.retriedFrom,
    // Scheduling state (null when the plan is not scheduled).
    scheduledAt: row.scheduledAt ?? null,
    schedulePolicy: row.schedulePolicy ?? null,
    // Per-plan retry override for failed steps — null = global defaults.
    retryPolicy: parseJson<Record<string, unknown> | null>(row.retryPolicy ?? null, null),
  };
}

async function serializePlan(planId: string, withSteps = false) {
  const row = await loadPlan(planId);
  if (!row) return null;
  const usernames = await resolveUsernames([row]);
  const secretsMeta = await resolveSecretsMetadata([row]);
  const out = serializePlanRow(row, usernames);
  // Secret metadata (label/type only — never material).
  out.provisionedSecrets = secretsMeta.get(row.id) ?? [];
  if (withSteps) {
    const steps = await loadSteps(planId);
    out.steps = steps.map(serializeStep);
  }
  return out;
}

/** Loads the plugin's persisted action catalog (empty when never discovered). */
async function loadCatalog(pluginId: string): Promise<CatalogEntry[]> {
  const row = await db.query.plugins.findFirst({
    where: (plugins, { eq }) => eq(plugins.id, pluginId),
  });
  if (!row?.actionDescriptors) return [];
  const parsed = parseJson<unknown>(row.actionDescriptors, []);
  return Array.isArray(parsed) ? (parsed as CatalogEntry[]) : [];
}

/** Resolves the assignment of `pluginId` on a device (explicit or primary). */
async function resolveAssignment(deviceId: string, pluginId: string) {
  const rows = await db.query.devicePlugins.findMany({
    where: (rows2) => eq(rows2.deviceId, deviceId),
    orderBy: [asc(schema.devicePlugins.createdAt)],
  });
  return rows.find((a) => a.pluginId === pluginId && a.isPrimary) ?? rows.find((a) => a.pluginId === pluginId) ?? null;
}

/** DFS cycle check over a stepIndex → dependsOn(stepIndex[]) graph. */
function hasCycle(depsOf: Map<number, number[]>): boolean {
  const visiting = new Set<number>();
  const done = new Set<number>();
  const visit = (node: number): boolean => {
    if (done.has(node)) return false;
    if (visiting.has(node)) return true; // cycle
    visiting.add(node);
    for (const dep of depsOf.get(node) ?? []) {
      if (visit(dep)) return true;
    }
    visiting.delete(node);
    done.add(node);
    return false;
  };
  for (const node of depsOf.keys()) {
    if (visit(node)) return true;
  }
  return false;
}

/**
 * Re-indexes steps after an add/remove/reorder and remaps every dependsOn
 * array through the old→new index map. Throws on cycles (with `.status` 400).
 */
async function reindexSteps(planId: string, orderedIds: string[]): Promise<void> {
  const steps = await loadSteps(planId);
  const byId = new Map(steps.map((s) => [s.id, s]));
  const oldToNew = new Map<number, number>();
  orderedIds.forEach((id, i) => {
    const row = byId.get(id);
    if (row) oldToNew.set(row.stepIndex, i);
  });

  // Build the remapped graph and check for cycles before writing anything.
  const depsOf = new Map<number, number[]>();
  orderedIds.forEach((id, i) => {
    const row = byId.get(id)!;
    const oldDeps = parseJson<number[]>(row.dependsOn, []);
    depsOf.set(i, oldDeps.map((d) => oldToNew.get(d)).filter((n): n is number => typeof n === 'number'));
  });

  if (hasCycle(depsOf)) {
    throw Object.assign(new Error('Dependency cycle detected in plan steps'), { status: 400 });
  }

  for (let i = 0; i < orderedIds.length; i++) {
    const id = orderedIds[i];
    await db.update(schema.planSteps)
      .set({ stepIndex: i, dependsOn: JSON.stringify(depsOf.get(i) ?? []) })
      .where(eq(schema.planSteps.id, id));
  }
}

// --- Device-level access control --------------------------------------------

/**
 * A plan is visible to a caller only when EVERY device referenced by its steps
 * lies within their scope — list and detail stay consistent, and no mutation
 * can ever touch an out-of-scope device. Unrestricted callers (devices:all or
 * no scope rules) always pass; step-less plans have nothing to touch.
 */
async function planVisibleTo(req: Request, planId: string): Promise<boolean> {
  const allowed = await allowedDeviceIds(req);
  if (allowed === null) return true;
  for (const step of await loadSteps(planId)) {
    // System steps carry the sentinel device id — they act on UNM's own
    // sidecars, not a scoped device, so they never hide a plan from a caller.
    if (step.deviceId === SYSTEM_DEVICE_ID) continue;
    if (!allowed.has(step.deviceId)) return false;
  }
  return true;
}

/** Responds 404 "Plan not found" when the plan is outside the caller's device scope. */
async function assertPlanAccess(req: Request, res: Response, planId: string): Promise<boolean> {
  if (await planVisibleTo(req, planId)) return true;
  res.status(404).json({ error: 'Plan not found' });
  return false;
}

/**
 * System plans (local RADIUS/CA mutations) re-check the action's DOMAIN
 * permission at execute/retry time — a user who had radius:write / ca:manage
 * when creating the plan must still hold it to run or retry it. Device plans
 * carry no local-mutation steps, so this is a no-op for them.
 */
async function assertSystemPlanDomainPermission(req: Request, res: Response, planId: string): Promise<boolean> {
  const permissions = req.user?.permissions ?? [];
  for (const step of await loadSteps(planId)) {
    if (!isLocalMutationAction(step.actionId)) continue;
    const perm = requiredDomainPermission(step.actionId);
    if (perm && !permissions.includes(perm)) {
      res.status(403).json({ error: `Missing required permission: ${perm}` });
      return false;
    }
  }
  return true;
}

// --- Routes -----------------------------------------------------------------

/** One preflight result as returned by a plugin's POST /preflight. */
interface PreflightResultDto {
  deviceId: string;
  values: Array<{ key: string; value: unknown; confidence: 'high' | 'medium' | 'low'; note?: string }>;
  degraded?: boolean;
  error?: string;
  /** Physical ports with trunk status (network.create) — for the dialog's port quick-selects. */
  ports?: Array<{ name: string; trunk?: boolean; pvid?: number | null; uplink?: boolean }>;
  /** Candidate interfaces for the `interface` input (NICs/bridges/bundles). */
  interfaces?: Array<{ name: string; kind?: 'physical' | 'bridge' | 'bundle' | 'vlan'; note?: string }>;
  /** Capability flags advertised by the plugin (e.g. explicit vlanPorts lists). */
  capabilities?: { vlanPorts?: boolean };
}

/** Server-side overlap check attached to each preflight result (network.create only). */
interface PreflightCheckDto {
  /** true when the live inventory already shows this network on the device. */
  deployed: boolean;
  /** Overlap warnings relevant to THIS device's live rows (name/subnet/vlan). */
  warnings: Array<{ kind: 'name' | 'subnet' | 'vlan'; message: string; networkKey: string }>;
}

// POST /plans/network-check — on-demand server-side overlap check for a rollout.
// The dialog calls this (debounced) while the user types, BEFORE any preflight
// fan-out: warnings + per-device deployed/new status + free-range suggestions,
// all computed against the live inventory in ONE query. Read-only; devices:read.
router.post(
  '/plans/network-check',
  requireAuth,
  requirePermission('devices:read'),
  async (req, res) => {
    const body = req.body ?? {};
    const inputs = isPlainObject(body.inputs) ? (body.inputs as Record<string, unknown>) : {};
    const deviceIds: string[] = Array.isArray(body.deviceIds)
      ? (body.deviceIds as unknown[]).filter((d): d is string => typeof d === 'string').slice(0, 200)
      : [];

    try {
      const result = await networkCheck(inputs, deviceIds);
      // Optional: per-device next-free host addresses inside the rollout's CIDR(s),
      // computed from the live inventory (sequential within this batch). The dialog
      // pre-fills its cidr/cidrV6 override fields with these when auto-assignment is on.
      if (body.autoAssign === true) {
        const cidrV4 = typeof inputs.cidr === 'string' && inputs.cidr.trim() ? inputs.cidr.trim() : null;
        const cidrV6 = typeof inputs.cidrV6 === 'string' && inputs.cidrV6.trim() ? inputs.cidrV6.trim() : null;
        try {
          result.ipSuggestions = await suggestRolloutAddresses(deviceIds, cidrV4, cidrV6);
        } catch {
          // Advisory — a failure here must not break the overlap check.
        }
      }
      res.status(200).json(result);
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Network check failed' });
    }
  }
);

// POST /plans/preflight — READ-ONLY best-guess resolution for a fleet intent.
// The rollout wizard calls this after the user picks scope + shared inputs:
// for every target device the API resolves the assignment's credentials (primary
// secret + bound slots, same shape as plan steps) and asks the plugin to probe
// live state and suggest per-device values (interface, L3, SSID slot, …).
// Nothing is written — a failing/degraded device still gets a result entry so
// the UI can show it and fall back to defaults.
router.post(
  '/plans/preflight',
  requireAuth,
  requirePermission('devices:read'),
  async (req, res) => {
    const body = req.body ?? {};
    const pluginId = typeof body.pluginId === 'string' ? body.pluginId : '';
    const intentActionId = typeof body.intentActionId === 'string' ? body.intentActionId : '';
    const inputs = isPlainObject(body.inputs) ? (body.inputs as Record<string, unknown>) : {};
    const deviceIds: string[] = Array.isArray(body.deviceIds)
      ? (body.deviceIds as unknown[]).filter((d): d is string => typeof d === 'string').slice(0, 200)
      : [];

    if (!pluginId || !intentActionId) {
      res.status(400).json({ error: 'pluginId and intentActionId are required' });
      return;
    }
    if (deviceIds.length === 0) {
      res.status(400).json({ error: 'At least one deviceId is required' });
      return;
    }

    const pluginRow = await db.query.plugins.findFirst({ where: (plugins, { eq }) => eq(plugins.id, pluginId) });
    if (!pluginRow) {
      res.status(404).json({ error: 'Plugin not found' });
      return;
    }
    // Alias so the async worker closure below keeps the non-undefined narrowing.
    const plugin = pluginRow;
    const allowed = await allowedDeviceIds(req);
    type PreflightEntry = PreflightResultDto & { check?: PreflightCheckDto };
    const results: PreflightEntry[] = [];

    // Resolve credentials per device (assignment + primary secret + bound slots)
    // — identical to what a plan step would carry, so resolvers see the same SSH/SNMP access.
    const targets: Array<{ deviceId: string; managementAddress: string; credentials: Record<string, unknown> }> = [];
    for (const deviceId of deviceIds) {
      if (allowed !== null && !allowed.has(deviceId)) continue; // out-of-scope → skip silently
      const device = await db.query.devices.findFirst({ where: (devices, { eq }) => eq(devices.id, deviceId) });
      if (!device) continue;
      const assignment = await resolveAssignment(deviceId, pluginId);
      if (!assignment) {
        results.push({ deviceId, values: [], degraded: true, error: `No ${plugin.name} assignment on this device` });
        continue;
      }
      let credentials: Record<string, unknown> = {};
      try {
        if (assignment.secretId) credentials = { ...(await getSecret(assignment.secretId)).fields };
        credentials = withSlots(credentials, await decryptCredentialSlots(parseExtraCredentials(assignment.extraCredentials)));
      } catch (err) {
        results.push({ deviceId, values: [], degraded: true, error: `Could not load device credentials: ${(err as Error).message}` });
        continue;
      }
      targets.push({ deviceId, managementAddress: device.managementAddress, credentials });
    }

    // Fan out with bounded concurrency (live probes are slow-ish; keep the API responsive).
    const CONCURRENCY = 5;
    let cursor = 0;
    async function worker(): Promise<void> {
      while (cursor < targets.length) {
        const t = targets[cursor++];
        try {
          // Same x-unm-settings contract as /config — resolvers need the
          // plugin's effective options for THIS device (parity fix).
          const headers = await settingsHeaders(pluginId, t.deviceId).catch(() => ({}));
          const r = await pluginAxios(plugin.endpoint).post('/preflight', {
            intentActionId, inputs, device: t,
          }, { timeout: 45_000, headers });
          const result = (r.data?.result ?? {}) as PreflightResultDto;
          results.push({
            deviceId: t.deviceId,
            values: Array.isArray(result.values) ? result.values : [],
            degraded: !!result.degraded,
            error: result.error,
            ports: Array.isArray(result.ports) ? result.ports : undefined,
            interfaces: Array.isArray(result.interfaces) ? result.interfaces : undefined,
            capabilities: isPlainObject(result.capabilities) ? (result.capabilities as { vlanPorts?: boolean }) : undefined,
          });
        } catch (err) {
          const e = err as { response?: { status?: number; data?: { error?: string } }; message?: string };
          results.push({ deviceId: t.deviceId, values: [], degraded: true, error: e.response?.data?.error ?? `Preflight failed: ${e.message ?? 'unreachable'}` });
        }
      }
    }
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, targets.length) }, worker));

    // Merge user-assigned port roles (uplink/trunk markers from device_port_roles)
    // into the live ports — a marked-uplink port counts as trunk for selection and
    // is flagged `uplink` so the dialog can offer an "Uplinks" quick-select.
    if (intentActionId === 'network.create') {
      try {
        const roleRows = await db.query.devicePortRoles.findMany({
          where: and(eq(schema.devicePortRoles.pluginId, pluginId), inArray(schema.devicePortRoles.deviceId, targets.map((t) => t.deviceId))),
        });
        if (roleRows.length > 0) {
          const byDevice = new Map<string, Map<string, string>>(); // deviceId → portName → role
          for (const r of roleRows) {
            let m = byDevice.get(r.deviceId);
            if (!m) { m = new Map(); byDevice.set(r.deviceId, m); }
            m.set(r.portName, r.role);
          }
          for (const res of results) {
            const roles = byDevice.get(res.deviceId);
            if (!roles || !res.ports) continue;
            for (const p of res.ports) {
              const role = roles.get(p.name);
              if (role === 'uplink') { p.uplink = true; p.trunk = true; }
              else if (role === 'trunk') p.trunk = true;
            }
          }
        }
      } catch {
        // Roles are advisory — never fail the preflight because of them.
      }
    }

    // Server-side overlap check (network.create only): per-device "already
    // deployed" flag + this device's live-row warnings. One inventory load for
    // the whole batch; failures degrade to no-check (advisory feature).
    if (intentActionId === 'network.create') {
      try {
        const checks = await networkChecksForDevices(inputs, targets.map((t) => t.deviceId));
        for (const r of results) {
          const c = checks[r.deviceId];
          if (c) r.check = { deployed: c.deployed, warnings: c.warnings };
        }
      } catch {
        // Check is advisory — never fail the preflight because of it.
      }
    }

    // Preserve the caller's device order.
    const byId = new Map(results.map((r) => [r.deviceId, r]));
    res.status(200).json({ results: deviceIds.map((id) => byId.get(id)).filter((r): r is PreflightResultDto => !!r) });
  }
);

/** Domain gate helper — a firewall plan needs firewall:write on top of configs:apply + 2FA. */
function requireFirewallWrite(req: Request, res: Response): boolean {
  const perms = req.user?.permissions ?? [];
  if (!perms.includes('firewall:write')) {
    res.status(403).json({ error: 'Missing required permission: firewall:write' });
    return false;
  }
  return true;
}

/**
 * Catalog-driven plugin gate (ruling C8, 2026-12-22): enforce whatever
 * permission the action DECLARES in its plugin's /discover catalog
 * (`requiredPermission`) — the API core never hardcodes vendor permissions.
 * Actions without a declaration pass (the plans baseline `configs:apply` +
 * 2FA still apply). Replaces the vendor-specific gate that Plan 4c Task 6
 * first shipped (npm:write / `npm.` prefix) per the user's layering ruling.
 */
async function requirePluginActionPermission(req: Request, res: Response, pluginId: string, actionId: string): Promise<boolean> {
  const required = await resolveActionRequiredPermission(pluginId, actionId);
  if (!required) return true;
  const perms = req.user?.permissions ?? [];
  if (perms.includes(required)) return true;
  res.status(403).json({ error: `Missing required permission: ${required}` });
  return false;
}

/** Domain gate helper — an LLM gateway plan needs llm:write on top of configs:apply + 2FA. */
export function requireLlmWrite(req: Request, res: Response): boolean {
  const perms = req.user?.permissions ?? [];
  if (!perms.includes('llm:write')) {
    res.status(403).json({ error: 'Missing required permission: llm:write' });
    return false;
  }
  return true;
}

// POST /plans — plan an intent across devices via the plugin's /plan endpoint,
// fulfil its provisionRequests (secrets are created NOW), persist everything.
// Authoring is open to any `configs:apply` holder (incl. long-lived API tokens
// — agents stage plans this way); EXECUTION stays 2FA-gated (POST /plans/:id/execute).
router.post(
  '/plans',
  requireAuth,
  requirePermission('configs:apply'),
  async (req, res) => {
    const body = req.body ?? {};
    const pluginId = typeof body.pluginId === 'string' ? body.pluginId : '';
    const intentActionId = typeof body.intentActionId === 'string' ? body.intentActionId : '';
    const inputs = isPlainObject(body.inputs) ? (body.inputs as Record<string, unknown>) : {};
    // Optional per-device input overrides for fan-out intents (deviceCount 'N') —
    // the rollout wizard's confirmed preflight values. Merged over `inputs` by
    // the plugin when building each device's step.
    const deviceInputs: Record<string, Record<string, unknown>> = {};
    if (isPlainObject(body.deviceInputs)) {
      for (const [k, v] of Object.entries(body.deviceInputs as Record<string, unknown>)) {
        if (isPlainObject(v)) deviceInputs[k] = v as Record<string, unknown>;
      }
    }
    const devicesRaw = Array.isArray(body.devices) ? body.devices : [];

    if (!pluginId || !intentActionId) {
      res.status(400).json({ error: 'pluginId and intentActionId are required' });
      return;
    }
    // Firewall plans need firewall:write on top of configs:apply (authoring).
    if (intentActionId.startsWith('firewall.') && !requireFirewallWrite(req, res)) {
      return;
    }
    // LLM gateway plans need llm:write on top of configs:apply (authoring).
    if (intentActionId.startsWith('llm.') && !requireLlmWrite(req, res)) {
      return;
    }
    // Plugin actions gate on the permission they declare in their /discover
    // catalog (ruling C8 — no vendor strings in API core).
    if (!(await requirePluginActionPermission(req, res, pluginId, intentActionId))) {
      return;
    }
    if (devicesRaw.length === 0) {
      res.status(400).json({ error: 'At least one device is required' });
      return;
    }

    // Device-level access control — a plan may only be created for the
    // caller's own devices (out-of-scope ids are indistinguishable from unknown).
    const allowed = await allowedDeviceIds(req);
    const deviceIds: string[] = [];
    for (const d of devicesRaw) {
      if (!d || typeof d.deviceId !== 'string') {
        res.status(400).json({ error: 'Each device entry must be { deviceId }' });
        return;
      }
      const device = await db.query.devices.findFirst({
        where: (devices, { eq }) => eq(devices.id, d.deviceId),
      });
      if (!device || (allowed !== null && !allowed.has(device.id))) {
        res.status(404).json({ error: `Device not found: ${d.deviceId}` });
        return;
      }
      deviceIds.push(device.id);
    }

    // Server-side rollout safety net: in "block" mode a network.create whose
    // name/subnet/VLAN collides with the live inventory is rejected BEFORE any
    // plugin call. Each device is checked with ITS OWN effective inputs (shared
    // + per-device overrides) against the FULL live inventory — a collision on
    // ANY device matters, not just the targets. Advisory by default — see the
    // `rolloutOverlapMode` system setting.
    if (intentActionId === 'network.create') {
      try {
        const perDevice = deviceIds.map((deviceId) => ({
          deviceId,
          inputs: deviceInputs[deviceId] ? { ...inputs, ...deviceInputs[deviceId] } : { ...inputs },
        }));
        const blockError = await assertRolloutAllowed(intentActionId, perDevice);
        if (blockError) {
          res.status(409).json({ error: blockError });
          return;
        }
      } catch {
        // Check is a safety net — never fail plan creation because of it.
      }
    }

    // Per-plan retry policy: the user's explicit choice wins (the plugin's own
    // suggestion and global defaults are resolved inside createPlanCore).
    const bodyRetryPolicy = isPlainObject(body.retryPolicy) ? (body.retryPolicy as Record<string, unknown>) : undefined;
    let retryPolicy: { maxAttempts?: number; waitMs?: number } | null | undefined;
    if (bodyRetryPolicy !== undefined) {
      retryPolicy = {
        ...(typeof bodyRetryPolicy['maxAttempts'] === 'number' ? { maxAttempts: Math.trunc(bodyRetryPolicy['maxAttempts']) } : {}),
        ...(typeof bodyRetryPolicy['waitMs'] === 'number' ? { waitMs: Math.round(bodyRetryPolicy['waitMs']) } : {}),
      };
    }

    // The shared core (utils/createPlanCore.ts) resolves assignments + credentials,
    // asks the plugin to build the plan, fulfils provisionRequests and persists.
    try {
      const { planId } = await createPlanCore({
        pluginId,
        intentActionId,
        inputs,
        deviceIds,
        deviceInputs,
        createdBy: req.user?.sub ?? '',
        retryPolicy,
      });
      res.status(201).json(await serializePlan(planId, true));
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to create plan' });
    }
  }
);

// POST /plans/system — create a SYSTEM plan for one local mutation (RADIUS / CA).
// Unlike POST /plans this needs NO device and NO plugin: the step is executed by
// the API's own plan executor via api/src/plans/systemActions.ts. Like POST /plans
// authoring is open to any `configs:apply` holder (incl. long-lived API tokens);
// the plan lands as 'ready' with sentinel plugin/device ids and execution goes
// through the SAME 2FA-gated POST /plans/:id/execute (plus the action's domain
// permission, re-checked there). This is what makes RADIUS/CA changes auditable,
// retryable, schedulable and automatable like every other config change.
router.post(
  '/plans/system',
  requireAuth,
  requirePermission('configs:apply'),
  async (req, res) => {
    const body = req.body ?? {};
    const intentActionId = typeof body.intentActionId === 'string' ? body.intentActionId : '';
    if (!isLocalMutationAction(intentActionId)) {
      res.status(400).json({ error: `Unknown system action "${intentActionId}"` });
      return;
    }

    // Domain gate on top of configs:apply — a RADIUS/CA plan requires the
    // matching write permission (radius:write / ca:manage).
    const domainPermission = requiredDomainPermission(intentActionId);
    if (domainPermission && !(req.user?.permissions ?? []).includes(domainPermission)) {
      res.status(403).json({ error: `Missing required permission: ${domainPermission}` });
      return;
    }

    // Step inputs — EITHER a single `inputs` object (one step) OR a `steps`
    // array of { input } objects (bulk: one step per item, same action id). The
    // bulk form is how the webapp's selection-bar actions become plans.
    const stepInputs: Array<Record<string, unknown>> = [];
    if (Array.isArray(body.steps)) {
      for (const s of body.steps as unknown[]) {
        const input = isPlainObject(s) && isPlainObject((s as Record<string, unknown>).input)
          ? ((s as Record<string, unknown>).input as Record<string, unknown>)
          : null;
        if (!input) {
          res.status(400).json({ error: 'Each step must be { input: object }' });
          return;
        }
        stepInputs.push(input);
      }
    } else if (isPlainObject(body.inputs)) {
      stepInputs.push(body.inputs as Record<string, unknown>);
    }
    if (stepInputs.length === 0) {
      res.status(400).json({ error: 'Provide "inputs" (single step) or a non-empty "steps" array' });
      return;
    }
    if (stepInputs.length > 500) {
      res.status(400).json({ error: 'At most 500 steps per system plan' });
      return;
    }

    const now = new Date().toISOString();
    const planId = uuidv4();
    await db.insert(schema.plans).values({
      id: planId,
      pluginId: SYSTEM_PLUGIN_ID,
      intentActionId,
      // For a single step the raw inputs; for bulk, the whole steps array so the
      // payload view shows every item that will be applied.
      intentInputs: JSON.stringify(stepInputs.length === 1 ? stepInputs[0] : { steps: stepInputs }),
      status: 'ready',
      provisionedSecrets: '{}',
      error: null,
      createdBy: req.user?.sub ?? '',
      executedBy: null,
      cancelledAt: null,
      createdAt: now,
      updatedAt: now,
    });
    for (let i = 0; i < stepInputs.length; i++) {
      await db.insert(schema.planSteps).values({
        id: uuidv4(),
        planId,
        stepIndex: i,
        deviceId: SYSTEM_DEVICE_ID,
        actionId: intentActionId,
        input: JSON.stringify(stepInputs[i]),
        dependsOn: '[]',
        secretRefs: '[]',
        bestEffort: false,
      });
    }

    res.status(201).json(await serializePlan(planId, true));
  }
);

// GET /plans/activity — compact feed for the top-bar plans icon. Returns
// every executing + queued (ready/draft) plan plus recently-finished ones
// (terminal status within `windowMs`, default 5 min), newest activity first,
// with step progress.
router.get('/plans/activity', requireAuth, requirePermission('plans:read'), async (req, res) => {
  const windowMs = Math.min(Math.max(Number(req.query.windowMs ?? 300_000), 10_000), 3_600_000);
  const cutoff = new Date(Date.now() - windowMs).toISOString();
  const rows = await db.query.plans.findMany({
    where: (plans, { or }) =>
      or(
        eq(plans.status, 'executing'),
        eq(plans.status, 'ready'),
        eq(plans.status, 'draft'),
        // Scheduled plans are "queued for later" — they belong in the feed too.
        eq(plans.status, 'scheduled'),
        gte(plans.recentlyFinishedAt, cutoff),
      ),
    orderBy: [desc(schema.plans.updatedAt)],
    limit: 50,
  });
  // Device-level access control — a plan is only listed when every device its
  // steps reference is within the caller's scope.
  const visibleRows = (await Promise.all(
    (rows as PlanRow[]).map(async (row) => ((await planVisibleTo(req, row.id)) ? row : null))
  )).filter((r): r is PlanRow => r !== null);
  if (visibleRows.length === 0) {
    res.status(200).json([]);
    return;
  }
  const planRows = visibleRows;
  const usernames = await resolveUsernames(planRows);
  const secretsMeta = await resolveSecretsMetadata(planRows);
  const out: unknown[] = [];
  for (const row of planRows) {
    const steps = await loadSteps(row.id);
    const done = steps.filter((s) => s.status === 'succeeded').length;
    out.push({ ...serializePlanRow(row, usernames), provisionedSecrets: secretsMeta.get(row.id) ?? [], stepCount: steps.length, stepsDone: done, deviceIds: [...new Set(steps.map((s) => s.deviceId))] });
  }
  res.status(200).json(out);
});

// GET /plans — most recent plans (no steps; use the detail route for those).
router.get('/plans', requireAuth, requirePermission('plans:read'), async (_req, res) => {
  const rows = await db.query.plans.findMany({
    orderBy: [desc(schema.plans.createdAt)],
    limit: 100,
  });
  // Device-level access control — same visibility rule as /plans/activity.
  const visibleRows = (await Promise.all(
    (rows as PlanRow[]).map(async (row) => ((await planVisibleTo(_req, row.id)) ? row : null))
  )).filter((r): r is PlanRow => r !== null);
  if (visibleRows.length === 0) {
    res.status(200).json([]);
    return;
  }
  const planRows = visibleRows;
  const usernames = await resolveUsernames(planRows);
  const secretsMeta = await resolveSecretsMetadata(planRows);
  const out: unknown[] = [];
  for (const row of planRows) {
    const steps = await loadSteps(row.id);
    const done = steps.filter((s) => s.status === 'succeeded').length;
    out.push({ ...serializePlanRow(row, usernames), provisionedSecrets: secretsMeta.get(row.id) ?? [], stepCount: steps.length, stepsDone: done, deviceIds: [...new Set(steps.map((s) => s.deviceId))] });
  }
  res.status(200).json(out);
});

// GET /plans/:id — full plan with ordered steps + provisioned secret metadata.
router.get('/plans/:id', requireAuth, requirePermission('plans:read'), async (req, res) => {
  if (!(await assertPlanAccess(req, res, String(req.params.id ?? '')))) return;
  const out = await serializePlan(String(req.params.id ?? ''), true);
  if (!out) {
    res.status(404).json({ error: 'Plan not found' });
    return;
  }
  res.status(200).json(out);
});

// PATCH /plans/:id — plan-level settings (draft/ready/scheduled only): the per-plan
// retry policy for failed steps. `retryPolicy` is a partial object { maxAttempts?,
// waitMs? } that overrides the global defaults, or null to revert to them.
router.patch(
  '/plans/:id',
  requireAuth,
  requirePermission('configs:apply'),
  async (req, res) => {
    if (!(await assertPlanAccess(req, res, String(req.params.id ?? '')))) return;
    const plan = await loadPlan(String(req.params.id ?? ''));
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    if (!EDITABLE_STATUSES.includes(plan.status)) {
      res.status(409).json({ error: `Plan is ${plan.status} — only draft/ready plans can be edited` });
      return;
    }

    const body = req.body ?? {};
    const updates: Record<string, unknown> = {};
    if (body.retryPolicy !== undefined) {
      if (body.retryPolicy === null) {
        updates.retryPolicy = null; // revert to global defaults
      } else if (isPlainObject(body.retryPolicy)) {
        const rp = body.retryPolicy as Record<string, unknown>;
        const out: Record<string, number> = {};
        if (rp['maxAttempts'] !== undefined) {
          const m = Number(rp['maxAttempts']);
          if (!Number.isFinite(m)) { res.status(400).json({ error: 'retryPolicy.maxAttempts must be a number' }); return; }
          out.maxAttempts = Math.min(Math.max(Math.trunc(m), 0), 10);
        }
        if (rp['waitMs'] !== undefined) {
          const w = Number(rp['waitMs']);
          if (!Number.isFinite(w)) { res.status(400).json({ error: 'retryPolicy.waitMs must be a number' }); return; }
          out.waitMs = Math.min(Math.max(Math.round(w), 1_000), 3_600_000);
        }
        updates.retryPolicy = JSON.stringify(out);
      } else {
        res.status(400).json({ error: 'retryPolicy must be an object { maxAttempts?, waitMs? } or null' });
        return;
      }
    }

    if (Object.keys(updates).length > 0) {
      await db.update(schema.plans)
        .set({ ...updates, updatedAt: new Date().toISOString() } as never)
        .where(eq(schema.plans.id, plan.id));
    }
    res.status(200).json((await serializePlan(plan.id, true))!);
  }
);

// PATCH /plans/:id/steps/:stepId — edit a step (draft/ready plans only).
router.patch(
  '/plans/:id/steps/:stepId',
  requireAuth,
  requirePermission('configs:apply'),
  async (req, res) => {
    if (!(await assertPlanAccess(req, res, String(req.params.id ?? '')))) return;
    const plan = await loadPlan(String(req.params.id ?? ''));
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    if (!EDITABLE_STATUSES.includes(plan.status)) {
      res.status(409).json({ error: `Plan is ${plan.status} — only draft/ready plans can be edited` });
      return;
    }
    const steps = await loadSteps(plan.id);
    const step = steps.find((s) => s.id === String(req.params.stepId ?? ''));
    if (!step) {
      res.status(404).json({ error: 'Step not found' });
      return;
    }

    const body = req.body ?? {};
    const updates: Record<string, unknown> = {};

    if (typeof body.actionId === 'string') {
      const catalog = await loadCatalog(plan.pluginId);
      const entry = catalog.find((c) => c.id === body.actionId);
      if (!entry || entry.deviceCount !== 1) {
        res.status(400).json({ error: `Unknown single-device action: ${body.actionId}` });
        return;
      }
      updates.actionId = body.actionId;
    }
    if (isPlainObject(body.input)) {
      const catalog = await loadCatalog(plan.pluginId);
      const targetActionId = typeof updates.actionId === 'string' ? updates.actionId : step.actionId;
      const entry = catalog.find((c) => c.id === targetActionId);
      if (entry?.inputSchema) {
        const issues = validateInput(entry.inputSchema, body.input as Record<string, unknown>);
        if (issues.length > 0) {
          res.status(400).json({ error: 'Invalid step input', fieldErrors: Object.fromEntries(issues.map((i) => [i.path, i.message])) });
          return;
        }
      }
      updates.input = JSON.stringify(body.input);
    }
    if (body.secretRefs !== undefined) {
      const refs: unknown[] = Array.isArray(body.secretRefs) ? body.secretRefs : [];
      if (!refs.every((r) => typeof r === 'string')) {
        res.status(400).json({ error: 'secretRefs must be an array of strings' });
        return;
      }
      const provisioned = parseJson<Record<string, string>>(plan.provisionedSecrets, {});
      for (const r of refs) {
        if (!(r in provisioned)) {
          res.status(400).json({ error: `Unknown secretRef "${r}" — not a provisioned secret on this plan` });
          return;
        }
      }
      updates.secretRefs = JSON.stringify(refs);
    }
    if (body.dependsOn !== undefined) {
      const deps: unknown[] = Array.isArray(body.dependsOn) ? body.dependsOn : [];
      if (!deps.every((d) => Number.isInteger(d))) {
        res.status(400).json({ error: 'dependsOn must be an array of step indices' });
        return;
      }
      const intDeps = deps as number[];
      for (const d of intDeps) {
        if (!steps.some((s) => s.stepIndex === d)) {
          res.status(400).json({ error: `dependsOn references unknown step index ${d}` });
          return;
        }
      }
      // Cycle check over the graph with this step's deps replaced.
      const depsOf = new Map<number, number[]>();
      for (const s of steps) {
        depsOf.set(s.stepIndex, s.id === step.id ? intDeps : parseJson<number[]>(s.dependsOn, []));
      }
      if (hasCycle(depsOf)) {
        res.status(400).json({ error: 'Dependency cycle detected in plan steps' });
        return;
      }
      updates.dependsOn = JSON.stringify(intDeps);
    }
    if (body.bestEffort !== undefined) {
      if (typeof body.bestEffort !== 'boolean') {
        res.status(400).json({ error: 'bestEffort must be a boolean' });
        return;
      }
      updates.bestEffort = body.bestEffort;
    }

    await db.update(schema.planSteps)
      .set(updates as never)
      .where(eq(schema.planSteps.id, step.id));
    res.status(200).json((await serializePlan(plan.id, true))!);
  }
);

// POST /plans/:id/steps — append a new single-device step (draft/ready only).
router.post(
  '/plans/:id/steps',
  requireAuth,
  requirePermission('configs:apply'),
  async (req, res) => {
    const plan = await loadPlan(String(req.params.id ?? ''));
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    if (!EDITABLE_STATUSES.includes(plan.status)) {
      res.status(409).json({ error: `Plan is ${plan.status} — only draft/ready plans can be edited` });
      return;
    }

    const body = req.body ?? {};
    // Device-level access control — a new step may only target the caller's devices.
    const allowed = await allowedDeviceIds(req);
    if (allowed !== null && !allowed.has(typeof body.deviceId === 'string' ? body.deviceId : '')) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }

    const deviceId = typeof body.deviceId === 'string' ? body.deviceId : '';
    const actionId = typeof body.actionId === 'string' ? body.actionId : '';
    if (!deviceId || !actionId) {
      res.status(400).json({ error: 'deviceId and actionId are required' });
      return;
    }
    const device = await db.query.devices.findFirst({ where: (d, { eq }) => eq(d.id, deviceId) });
    if (!device) {
      res.status(404).json({ error: 'Device not found' });
      return;
    }
    const assignment = await resolveAssignment(deviceId, plan.pluginId);
    if (!assignment) {
      res.status(400).json({ error: `Plugin is not assigned to device "${device.name}"` });
      return;
    }
    const catalog = await loadCatalog(plan.pluginId);
    const entry = catalog.find((c) => c.id === actionId);
    if (!entry || entry.deviceCount !== 1) {
      res.status(400).json({ error: `Unknown single-device action: ${actionId}` });
      return;
    }

    const input = isPlainObject(body.input) ? (body.input as Record<string, unknown>) : {};
    if (entry.inputSchema) {
      const issues = validateInput(entry.inputSchema, input);
      if (issues.length > 0) {
        res.status(400).json({ error: 'Invalid step input', fieldErrors: Object.fromEntries(issues.map((i) => [i.path, i.message])) });
        return;
      }
    }
    const secretRefs: unknown[] = Array.isArray(body.secretRefs) ? body.secretRefs : [];
    if (!secretRefs.every((r) => typeof r === 'string')) {
      res.status(400).json({ error: 'secretRefs must be an array of strings' });
      return;
    }
    const provisioned = parseJson<Record<string, string>>(plan.provisionedSecrets, {});
    for (const r of secretRefs) {
      if (!(r in provisioned)) {
        res.status(400).json({ error: `Unknown secretRef "${r}" — not a provisioned secret on this plan` });
        return;
      }
    }

    const steps = await loadSteps(plan.id);
    const newId = uuidv4();
    await db.insert(schema.planSteps).values({
      id: newId,
      planId: plan.id,
      stepIndex: steps.length, // temporary — reindex below
      deviceId,
      actionId,
      input: JSON.stringify(input),
      dependsOn: '[]',
      secretRefs: JSON.stringify(secretRefs),
      bestEffort: typeof body.bestEffort === 'boolean' ? body.bestEffort : false,
      status: 'pending',
      result: null,
      startedAt: null,
      finishedAt: null,
    });

    try {
      await reindexSteps(plan.id, [...steps.map((s) => s.id), newId]);
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to add step' });
      return;
    }
    res.status(201).json((await serializePlan(plan.id, true))!);
  }
);

// POST /plans/:id/steps/bulk — append MANY single-device steps in one round-trip.
// Used by the Containers page's bulk actions (stop/start/update/delete N apps or
// images): instead of N sequential add-step calls, the webapp sends every step
// at once. Each step is validated against the plan plugin's catalog inputSchema
// exactly like the single-step route; all-or-nothing (any invalid step → 400).
router.post(
  '/plans/:id/steps/bulk',
  requireAuth,
  requirePermission('configs:apply'),
  async (req, res) => {
    const plan = await loadPlan(String(req.params.id ?? ''));
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    if (!EDITABLE_STATUSES.includes(plan.status)) {
      res.status(409).json({ error: `Plan is ${plan.status} — only draft/ready plans can be edited` });
      return;
    }

    const body = req.body ?? {};
    // Device-level access control — every new step must target the caller's devices.
    const allowed = await allowedDeviceIds(req);
    if (allowed !== null) {
      for (const s of Array.isArray(body.steps) ? body.steps : []) {
        const deviceId = typeof (s as Record<string, unknown>)?.deviceId === 'string' ? ((s as Record<string, unknown>).deviceId as string) : '';
        if (!allowed.has(deviceId)) {
          res.status(404).json({ error: 'Plan not found' });
          return;
        }
      }
    }

    const stepsRaw = Array.isArray(body.steps) ? body.steps : [];
    if (stepsRaw.length === 0) {
      res.status(400).json({ error: 'At least one step is required' });
      return;
    }

    const catalog = await loadCatalog(plan.pluginId);
    // Validate every step BEFORE writing anything (all-or-nothing).
    for (let i = 0; i < stepsRaw.length; i++) {
      const s = stepsRaw[i];
      if (!s || typeof s !== 'object') {
        res.status(400).json({ error: `Step ${i} must be an object` });
        return;
      }
      const deviceId = typeof (s as Record<string, unknown>).deviceId === 'string' ? ((s as Record<string, unknown>).deviceId as string) : '';
      const actionId = typeof (s as Record<string, unknown>).actionId === 'string' ? ((s as Record<string, unknown>).actionId as string) : '';
      if (!deviceId || !actionId) {
        res.status(400).json({ error: `Step ${i}: deviceId and actionId are required` });
        return;
      }
      const device = await db.query.devices.findFirst({ where: (d, { eq }) => eq(d.id, deviceId) });
      if (!device) {
        res.status(404).json({ error: `Step ${i}: device not found: ${deviceId}` });
        return;
      }
      const assignment = await resolveAssignment(deviceId, plan.pluginId);
      if (!assignment) {
        res.status(400).json({ error: `Step ${i}: plugin is not assigned to device "${device.name}"` });
        return;
      }
      const entry = catalog.find((c) => c.id === actionId);
      if (!entry || entry.deviceCount !== 1) {
        res.status(400).json({ error: `Step ${i}: unknown single-device action: ${actionId}` });
        return;
      }
      const input = isPlainObject((s as Record<string, unknown>).input) ? ((s as Record<string, unknown>).input as Record<string, unknown>) : {};
      if (entry.inputSchema) {
        const issues = validateInput(entry.inputSchema, input);
        if (issues.length > 0) {
          res.status(400).json({ error: `Step ${i}: invalid input`, fieldErrors: Object.fromEntries(issues.map((x) => [x.path, x.message])) });
          return;
        }
      }
    }

    const steps = await loadSteps(plan.id);
    const newIds: string[] = [];
    for (const s of stepsRaw as Array<Record<string, unknown>>) {
      const id = uuidv4();
      newIds.push(id);
      await db.insert(schema.planSteps).values({
        id,
        planId: plan.id,
        stepIndex: 0, // temporary — reindex below
        deviceId: s.deviceId as string,
        actionId: s.actionId as string,
        input: JSON.stringify(isPlainObject(s.input) ? (s.input as Record<string, unknown>) : {}),
        dependsOn: '[]',
        secretRefs: '[]',
        bestEffort: typeof s.bestEffort === 'boolean' ? (s.bestEffort as boolean) : false,
        status: 'pending',
        result: null,
        startedAt: null,
        finishedAt: null,
      });
    }

    try {
      await reindexSteps(plan.id, [...steps.map((x) => x.id), ...newIds]);
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to add steps' });
      return;
    }
    res.status(201).json((await serializePlan(plan.id, true))!);
  }
);

// DELETE /plans/:id/steps/:stepId — remove a step (draft/ready only).
router.delete(
  '/plans/:id/steps/:stepId',
  requireAuth,
  requirePermission('configs:apply'),
  async (req, res) => {
    const plan = await loadPlan(String(req.params.id ?? ''));
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    if (!EDITABLE_STATUSES.includes(plan.status)) {
      res.status(409).json({ error: `Plan is ${plan.status} — only draft/ready plans can be edited` });
      return;
    }
    const steps = await loadSteps(plan.id);
    const step = steps.find((s) => s.id === String(req.params.stepId ?? ''));
    if (!step) {
      res.status(404).json({ error: 'Step not found' });
      return;
    }

    // Device-level access control — the removed step's device must be in scope.
    const allowed = await allowedDeviceIds(req);
    if (allowed !== null && !allowed.has(step.deviceId)) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }

    await db.delete(schema.planSteps).where(eq(schema.planSteps.id, step.id));
    try {
      await reindexSteps(plan.id, steps.filter((s) => s.id !== step.id).map((s) => s.id));
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to remove step' });
      return;
    }
    res.status(200).json((await serializePlan(plan.id, true))!);
  }
);

// PATCH /plans/:id/steps/reorder — move a step (draft/ready only).
router.patch(
  '/plans/:id/steps/reorder',
  requireAuth,
  requirePermission('configs:apply'),
  async (req, res) => {
    const plan = await loadPlan(String(req.params.id ?? ''));
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    if (!EDITABLE_STATUSES.includes(plan.status)) {
      res.status(409).json({ error: `Plan is ${plan.status} — only draft/ready plans can be edited` });
      return;
    }
    // Device-level access control (reorder touches every step's device).
    if (!(await assertPlanAccess(req, res, String(req.params.id ?? '')))) return;

    const body = req.body ?? {};
    const from = typeof body.from === 'number' ? body.from : -1;
    const to = typeof body.to === 'number' ? body.to : -1;
    const steps = await loadSteps(plan.id);
    if (from < 0 || from >= steps.length || to < 0 || to >= steps.length) {
      res.status(400).json({ error: `from/to must be step indices in [0, ${steps.length - 1}]` });
      return;
    }

    const ids = steps.map((s) => s.id);
    const [moved] = ids.splice(from, 1);
    ids.splice(to, 0, moved);
    try {
      await reindexSteps(plan.id, ids);
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to reorder steps' });
      return;
    }
    res.status(200).json((await serializePlan(plan.id, true))!);
  }
);

// POST /plans/:id/execute — start execution (2FA-gated like config jobs).
router.post(
  '/plans/:id/execute',
  requireAuth,
  require2FA,
  requirePermission('configs:apply'),
  async (req, res) => {
    const plan = await loadPlan(String(req.params.id ?? ''));
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    if (!EDITABLE_STATUSES.includes(plan.status)) {
      res.status(409).json({ error: `Plan is ${plan.status} — only draft/ready plans can be executed` });
      return;
    }
    // Firewall plans re-check firewall:write at execution time (authoring can
    // be done ahead of time, the mutation itself must still pass the gate).
    if (plan.intentActionId?.startsWith('firewall.') && !requireFirewallWrite(req, res)) {
      return;
    }
    // LLM gateway plans re-check llm:write at execution time (authoring can
    // be done ahead of time, the mutation itself must still pass the gate).
    if (plan.intentActionId?.startsWith('llm.') && !requireLlmWrite(req, res)) {
      return;
    }
    // Plugin actions re-check their catalog-declared permission at execution time.
    if (!(await requirePluginActionPermission(req, res, plan.pluginId, plan.intentActionId ?? ''))) {
      return;
    }
    // Device-level access control — executing applies changes to every step's device.
    if (!(await assertPlanAccess(req, res, String(req.params.id ?? '')))) return;
    // System plans additionally need the action's domain permission (radius:write / ca:manage).
    if (!(await assertSystemPlanDomainPermission(req, res, plan.id))) return;

    await enqueuePlanExecution(plan.id, req.user?.sub ?? null);
    res.status(202).json((await serializePlan(plan.id, true))!);
  }
);

// POST /plans/:id/retry — duplicate this plan and execute the copy. The new
// plan carries the SAME intent inputs, steps and provisioned secrets (no
// re-provisioning), so a retry is exactly "run it again" with full payload
// transparency on both rows (`retriedFrom` links them). 2FA-gated like execute.
router.post(
  '/plans/:id/retry',
  requireAuth,
  require2FA,
  requirePermission('configs:apply'),
  async (req, res) => {
    const plan = await loadPlan(String(req.params.id ?? ''));
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    if (plan.status === 'executing') {
      res.status(409).json({ error: 'This plan is still executing — cancel it or wait for completion before retrying' });
      return;
    }
    // Device-level access control — a retry re-applies every step's device.
    if (!(await assertPlanAccess(req, res, String(req.params.id ?? '')))) return;
    // System plans additionally need the action's domain permission (radius:write / ca:manage).
    if (!(await assertSystemPlanDomainPermission(req, res, plan.id))) return;

    const steps = await loadSteps(plan.id);
    if (steps.length === 0) {
      res.status(400).json({ error: 'Plan has no steps to retry' });
      return;
    }

    const now = new Date().toISOString();
    const userId = req.user?.sub ?? '';
    const newId = uuidv4();
    await db.insert(schema.plans).values({
      id: newId,
      pluginId: plan.pluginId,
      intentActionId: plan.intentActionId,
      // Same payload as the original — a retry re-applies exactly what was planned.
      intentInputs: plan.intentInputs ?? '{}',
      status: 'ready',
      provisionedSecrets: plan.provisionedSecrets ?? '{}',
      error: null,
      createdBy: userId,
      executedBy: null,
      cancelledAt: null,
      createdAt: now,
      updatedAt: now,
      startedAt: null,
      finishedAt: null,
      retriedFrom: plan.id,
      // A retry re-applies the SAME payload AND the same retry policy.
      retryPolicy: plan.retryPolicy ?? null,
    });
    for (const step of steps) {
      await db.insert(schema.planSteps).values({
        id: uuidv4(),
        planId: newId,
        stepIndex: step.stepIndex,
        deviceId: step.deviceId,
        actionId: step.actionId,
        input: step.input ?? '{}',
        dependsOn: step.dependsOn ?? '[]',
        secretRefs: step.secretRefs ?? '[]',
        bestEffort: !!step.bestEffort,
        status: 'pending',
        result: null,
        startedAt: null,
        finishedAt: null,
      });
    }

    // Execute the duplicate immediately (same path as a manual execute).
    await enqueuePlanExecution(newId, userId);

    res.status(201).json((await serializePlan(newId, true))!);
  }
);

// POST /plans/:id/cancel — cooperative cancel; the executor checks between steps.
router.post('/plans/:id/cancel', requireAuth, requirePermission('configs:apply'), async (req, res) => {
  const plan = await loadPlan(String(req.params.id ?? ''));
  if (!plan) {
    res.status(404).json({ error: 'Plan not found' });
    return;
  }
  if (!(await assertPlanAccess(req, res, String(req.params.id ?? '')))) return;
  if (plan.status !== 'executing') {
    res.status(409).json({ error: `Plan is ${plan.status} — only executing plans can be cancelled` });
    return;
  }
  const now = new Date().toISOString();
  await db.update(schema.plans)
    .set({ cancelledAt: now, updatedAt: now })
    .where(eq(schema.plans.id, plan.id));
  res.status(200).json((await serializePlan(plan.id, true))!);
});

// POST /plans/:id/secrets/:ref/regenerate — re-roll a provisioned secret (same id).
router.post(
  '/plans/:id/secrets/:ref/regenerate',
  requireAuth,
  requirePermission('secrets:write'),
  async (req, res) => {
    if (!(await assertPlanAccess(req, res, String(req.params.id ?? '')))) return;
    const plan = await loadPlan(String(req.params.id ?? ''));
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    const provisioned = parseJson<Record<string, string>>(plan.provisionedSecrets, {});
    const secretId = provisioned[String(req.params.ref ?? '')];
    if (!secretId) {
      res.status(404).json({ error: `No provisioned secret with ref "${String(req.params.ref ?? '')}"` });
      return;
    }
    try {
      const out = await regenerateSecret(secretId);
      res.status(200).json(out);
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 502).json({ error: e.message ?? 'Regeneration failed' });
    }
  }
);

/**
 * Validates the schedule request body and returns an absolute due instant as
 * ISO 8601 UTC — or null with a pre-built error message. Accepts either
 * `at` (absolute date-time string) or `inMinutes` (relative, >= 1). The two are
 * mutually exclusive; exactly one must be present.
 */
function parseScheduleRequest(body: Record<string, unknown>): { dueIso: string | null; error?: string } {
  const hasAt = body.at !== undefined && body.at !== null;
  const hasInMinutes = body.inMinutes !== undefined && body.inMinutes !== null;
  if (hasAt === hasInMinutes) {
    return { dueIso: null, error: 'Provide exactly one of "at" (absolute date-time) or "inMinutes" (relative)' };
  }
  let dueMs: number;
  if (hasInMinutes) {
    const mins = Number(body.inMinutes);
    if (!Number.isFinite(mins) || mins < 1 || mins > 365 * 24 * 60) {
      return { dueIso: null, error: '"inMinutes" must be a number between 1 and 525600 (one year)' };
    }
    dueMs = Date.now() + Math.round(mins * 60_000);
  } else {
    const parsed = new Date(String(body.at));
    if (Number.isNaN(parsed.getTime())) {
      return { dueIso: null, error: '"at" is not a valid date-time' };
    }
    dueMs = parsed.getTime();
  }
  // A minute of slack so "schedule for now" still works.
  if (dueMs < Date.now() - 60_000) {
    return { dueIso: null, error: 'The scheduled time is in the past — pick a future date/time' };
  }
  return { dueIso: new Date(dueMs).toISOString() };
}

// POST /plans/:id/schedule — (re-)schedule a plan. Accepts draft/ready plans and
// finished ones (succeeded/failed/cancelled/skipped) so any completed action can
// be re-run later. The due time is relative ("inMinutes") or absolute ("at"),
// plus the policy for what happens when the plugin cannot be reached at the due
// instant: 'run-asap' retries with backoff until it succeeds, 'skip' marks the
// plan skipped. Re-scheduling replaces any existing schedule (idempotent).
router.post(
  '/plans/:id/schedule',
  requireAuth,
  requirePermission('configs:apply'),
  async (req, res) => {
    if (!(await assertPlanAccess(req, res, String(req.params.id ?? '')))) return;
    const plan = await loadPlan(String(req.params.id ?? ''));
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    if (plan.status === 'executing') {
      res.status(409).json({ error: 'This plan is executing — cancel it or wait for completion before scheduling' });
      return;
    }
    if (!SCHEDULABLE_STATUSES.includes(plan.status)) {
      res.status(409).json({ error: `Plan is ${plan.status} — only saved or finished plans can be scheduled` });
      return;
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    const parsed = parseScheduleRequest(body);
    if (!parsed.dueIso) {
      res.status(400).json({ error: parsed.error });
      return;
    }
    const policy = body.policy === 'skip' ? 'skip' : 'run-asap';

    // A finished plan keeps its last run's results visible until it runs again —
    // only the status moves to 'scheduled'. preScheduleStatus remembers where an
    // unschedule should return it (a re-schedule of an already-scheduled plan
    // keeps the ORIGINAL pre-schedule status, not 'scheduled'). scheduleAttempts
    // resets on every fresh schedule.
    const now = new Date().toISOString();
    await db.update(schema.plans)
      .set({
        status: 'scheduled',
        scheduledAt: parsed.dueIso,
        schedulePolicy: policy,
        preScheduleStatus: plan.status === 'scheduled' ? (plan.preScheduleStatus ?? 'ready') : plan.status,
        scheduleAttempts: 0,
        error: null,
        updatedAt: now,
      })
      .where(eq(schema.plans.id, plan.id));

    res.status(200).json((await serializePlan(plan.id, true))!);
  }
);

// DELETE /plans/:id/schedule — remove the schedule. The plan returns to its
// pre-schedule status (draft/ready for never-run plans; succeeded/failed/etc.
// for finished ones), so a scheduled-then-unscheduled plan is exactly as it was.
router.delete(
  '/plans/:id/schedule',
  requireAuth,
  requirePermission('configs:apply'),
  async (req, res) => {
    if (!(await assertPlanAccess(req, res, String(req.params.id ?? '')))) return;
    const plan = await loadPlan(String(req.params.id ?? ''));
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    if (plan.status !== 'scheduled') {
      res.status(409).json({ error: `Plan is ${plan.status} — only scheduled plans can be unscheduled` });
      return;
    }

    const restore = SCHEDULABLE_STATUSES.includes(plan.preScheduleStatus ?? '') ? plan.preScheduleStatus! : 'ready';
    const now = new Date().toISOString();
    await db.update(schema.plans)
      .set({
        status: restore,
        scheduledAt: null,
        schedulePolicy: null,
        preScheduleStatus: null,
        scheduleAttempts: 0,
        updatedAt: now,
      })
      .where(eq(schema.plans.id, plan.id));

    res.status(200).json((await serializePlan(plan.id, true))!);
  }
);

// DELETE /plans/:id — delete a non-executing plan + its steps + provisioned secrets.
router.delete('/plans/:id', requireAuth, requirePermission('configs:apply'), async (req, res) => {
  const plan = await loadPlan(String(req.params.id ?? ''));
  if (!plan) {
    res.status(404).json({ error: 'Plan not found' });
    return;
  }
  if (!(await assertPlanAccess(req, res, String(req.params.id ?? '')))) return;
  if (plan.status === 'executing') {
    res.status(409).json({ error: 'Cancel the plan before deleting it' });
    return;
  }
  const provisioned = parseJson<Record<string, string>>(plan.provisionedSecrets ?? '{}', {});
  for (const secretId of Object.values(provisioned)) {
    // Retried plans share the original's secrets — never delete one that
    // another plan row still references.
    const others = await db.query.plans.findMany({
      where: and(ne(schema.plans.id, plan.id), like(schema.plans.provisionedSecrets, `%${secretId}%`)),
    });
    if (others.length > 0) continue;
    await deleteSecret(secretId).catch((err) => {
      // eslint-disable-next-line no-console
      console.warn(`[plans] failed to delete provisioned secret ${secretId}:`, (err as Error).message);
    });
  }
  await db.delete(schema.planSteps).where(eq(schema.planSteps.planId, plan.id));
  await db.delete(schema.plans).where(eq(schema.plans.id, plan.id));
  res.status(204).send();
});

// POST /plans/bulk-execute — start execution of MANY plans in one round-trip
// (the page's "Execute selected"). Body: { ids }. 2FA-gated like execute and
// subject to the SAME per-plan rules as POST /plans/:id/execute; plans that
// cannot be executed are reported, never fatal. Out-of-scope plans are reported
// as not found (same visibility contract as the single route).
router.post(
  '/plans/bulk-execute',
  requireAuth,
  require2FA,
  requirePermission('configs:apply'),
  async (req, res) => {
    const body = req.body ?? {};
    const ids = Array.isArray(body.ids) ? (body.ids as unknown[]).filter((x): x is string => typeof x === 'string' && !!x) : [];
    if (ids.length === 0) {
      res.status(400).json({ error: '"ids" must be a non-empty array of plan ids' });
      return;
    }
    if (ids.length > 5000) {
      res.status(400).json({ error: 'At most 5000 ids per bulk execute' });
      return;
    }

    const started: string[] = [];
    const skipped: Array<{ id: string; status: string }> = [];
    const errors: Array<{ id: string; error: string }> = [];
    for (const id of Array.from(new Set(ids))) {
      try {
        const plan = await loadPlan(id);
        if (!plan) {
          errors.push({ id, error: 'Plan not found' });
          continue;
        }
        // Device-level access control — executing applies changes to every step's device.
        if (!(await planVisibleTo(req, id))) {
          errors.push({ id, error: 'Plan not found' });
          continue;
        }
        if (!EDITABLE_STATUSES.includes(plan.status)) {
          skipped.push({ id, status: plan.status });
          continue;
        }
        // System plans additionally need the action's domain permission (radius:write / ca:manage).
        const permissions = req.user?.permissions ?? [];
        let missingPerm: string | null = null;
        for (const step of await loadSteps(id)) {
          if (!isLocalMutationAction(step.actionId)) continue;
          const perm = requiredDomainPermission(step.actionId);
          if (perm && !permissions.includes(perm)) {
            missingPerm = perm;
            break;
          }
        }
        if (missingPerm) {
          errors.push({ id, error: `Missing required permission: ${missingPerm}` });
          continue;
        }

        await enqueuePlanExecution(id, req.user?.sub ?? null);
        started.push(id);
      } catch (err) {
        const e = err as { status?: number; message?: string };
        errors.push({ id, error: e.message ?? 'Internal server error' });
      }
    }
    res.status(200).json({ started, skipped, errors });
  }
);

// POST /plans/bulk-unschedule — remove the schedule from MANY plans in one
// round-trip (the page's "Unschedule selected"). Body: { ids }. Same per-plan
// rules as DELETE /plans/:id/schedule; non-scheduled plans are reported, never
// fatal. Out-of-scope plans are reported as not found.
router.post(
  '/plans/bulk-unschedule',
  requireAuth,
  requirePermission('configs:apply'),
  async (req, res) => {
    const body = req.body ?? {};
    const ids = Array.isArray(body.ids) ? (body.ids as unknown[]).filter((x): x is string => typeof x === 'string' && !!x) : [];
    if (ids.length === 0) {
      res.status(400).json({ error: '"ids" must be a non-empty array of plan ids' });
      return;
    }
    if (ids.length > 5000) {
      res.status(400).json({ error: 'At most 5000 ids per bulk unschedule' });
      return;
    }

    const unscheduled: string[] = [];
    const skipped: Array<{ id: string; status: string }> = [];
    const errors: Array<{ id: string; error: string }> = [];
    for (const id of Array.from(new Set(ids))) {
      try {
        const plan = await loadPlan(id);
        if (!plan) {
          errors.push({ id, error: 'Plan not found' });
          continue;
        }
        if (!(await planVisibleTo(req, id))) {
          errors.push({ id, error: 'Plan not found' });
          continue;
        }
        if (plan.status !== 'scheduled') {
          skipped.push({ id, status: plan.status });
          continue;
        }

        const restore = SCHEDULABLE_STATUSES.includes(plan.preScheduleStatus ?? '') ? plan.preScheduleStatus! : 'ready';
        const now = new Date().toISOString();
        await db.update(schema.plans)
          .set({
            status: restore,
            scheduledAt: null,
            schedulePolicy: null,
            preScheduleStatus: null,
            scheduleAttempts: 0,
            updatedAt: now,
          })
          .where(eq(schema.plans.id, id));
        unscheduled.push(id);
      } catch (err) {
        const e = err as { status?: number; message?: string };
        errors.push({ id, error: e.message ?? 'Internal server error' });
      }
    }
    res.status(200).json({ unscheduled, skipped, errors });
  }
);

// POST /plans/bulk-delete — delete MANY non-executing plans (+ steps +
// provisioned secrets) in one round-trip (the page's "Delete selected"). Body:
// { ids }. Same per-plan rules as DELETE /plans/:id; executing or unknown plans
// are reported, never fatal. Out-of-scope plans are reported as not found.
router.post(
  '/plans/bulk-delete',
  requireAuth,
  requirePermission('configs:apply'),
  async (req, res) => {
    const body = req.body ?? {};
    const ids = Array.isArray(body.ids) ? (body.ids as unknown[]).filter((x): x is string => typeof x === 'string' && !!x) : [];
    if (ids.length === 0) {
      res.status(400).json({ error: '"ids" must be a non-empty array of plan ids' });
      return;
    }
    if (ids.length > 5000) {
      res.status(400).json({ error: 'At most 5000 ids per bulk delete' });
      return;
    }

    const deleted: string[] = [];
    const errors: Array<{ id: string; error: string }> = [];
    for (const id of Array.from(new Set(ids))) {
      try {
        const plan = await loadPlan(id);
        if (!plan) {
          errors.push({ id, error: 'Plan not found' });
          continue;
        }
        if (!(await planVisibleTo(req, id))) {
          errors.push({ id, error: 'Plan not found' });
          continue;
        }
        if (plan.status === 'executing') {
          errors.push({ id, error: 'Cancel the plan before deleting it' });
          continue;
        }

        const provisioned = parseJson<Record<string, string>>(plan.provisionedSecrets ?? '{}', {});
        for (const secretId of Object.values(provisioned)) {
          // Retried plans share the original's secrets — never delete one that
          // another plan row still references.
          const others = await db.query.plans.findMany({
            where: and(ne(schema.plans.id, id), like(schema.plans.provisionedSecrets, `%${secretId}%`)),
          });
          if (others.length > 0) continue;
          await deleteSecret(secretId).catch((err) => {
            // eslint-disable-next-line no-console
            console.warn(`[plans] failed to delete provisioned secret ${secretId}:`, (err as Error).message);
          });
        }
        await db.delete(schema.planSteps).where(eq(schema.planSteps.planId, id));
        await db.delete(schema.plans).where(eq(schema.plans.id, id));
        deleted.push(id);
      } catch (err) {
        const e = err as { status?: number; message?: string };
        errors.push({ id, error: e.message ?? 'Internal server error' });
      }
    }
    res.status(200).json({ deleted, errors });
  }
);

export default router;
