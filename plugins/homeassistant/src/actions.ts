/**
 * Task 5.1 — the Home Assistant action catalog: nine descriptors
 * (ha.entity.* + ha.update.*) plus the /config dispatch logic.
 *
 * The plan's catalog table is the source of truth (plan §"Action catalog",
 * task 5.1):
 *
 *   id                    risk       input                          behaviour
 *   ha.entity.list        read       {domain?, query?}              snapshot listing, cap 200
 *   ha.entity.bind        write      {entityId} (required)          bind to THIS device
 *   ha.entity.turnOn      write      {entityId?}                    POST services/<domain>/turn_on
 *   ha.entity.turnOff     write      {entityId?}                    POST services/<domain>/turn_off
 *   ha.entity.toggle      write      {entityId?}                    POST services/<domain>/toggle
 *   ha.entity.service     write      {service, entityId?, data?}    generic escape hatch
 *   ha.update.install     dangerous  {entityId?, backup?}           guarded update.install
 *   ha.update.skip        write      {entityId?}                    update.skip
 *   ha.update.clearSkipped write     {entityId?}                    update.clear_skipped
 *
 * Design notes
 * ------------
 * - The client is INJECTED (HaActionClient is structural; HaClient satisfies
 *   it), so every execute() stays free of HTTP concerns and is testable with
 *   stubs. The /config route injects the shared-pool client (getSharedClient,
 *   ruling (c)) — this module never constructs one.
 * - NO SILENT DEFAULTS: absent fields are never written. `backup` rides along
 *   only when explicitly present; `data` is merged only when explicitly
 *   present; an entityId input only overrides the binding when given.
 * - v1 ruling (a): no retryOnDispatchFailure / retryable flags anywhere —
 *   transient HA errors surface as runtime failures with clear messages, and
 *   the install settle-wait is Phase 7.
 * - Error shapes (plan constraint 5): runtime failures during execute come
 *   back as {success:false, details:{error}} — the route spreads that to
 *   result.details.error. Route-level input validation uses the {error}
 *   shape at result.error instead (shelly's contract).
 * - Verify-by-re-read for install uses the changed states Home Assistant
 *   returns WITH the service call: those ARE the post-call state, while a
 *   fresh GET would race the snapshot TTL cache (the shared client serves
 *   snapshots up to snapshotTtlMs old). The settle-wait that confirms
 *   long-running installs is Phase 7 — not this module.
 */

import {
  ActionDescriptor,
  ActionResult,
  PluginStateStore,
  createRegistry,
  isDestructiveActionId,
  validateInput,
} from '@unm/plugin-sdk';
import { HaChangedState, HaStateObject, resolveBaseUrl } from './client';
import { bindEntity, getBinding } from './bindings';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** v1 domain→service support list for the turn actions (plan table). */
const TURN_DOMAINS: readonly string[] = [
  'light',
  'switch',
  'fan',
  'input_boolean',
  'script',
  'scene',
];

/** Service-reference shape for ha.entity.service (plan table). */
const SERVICE_REF_RE = /^[a-z_]+\.[a-z_0-9]+$/;

/** Row cap for ha.entity.list output (plan table: "cap 200 rows"). */
const ENTITY_LIST_CAP = 200;

// ---------------------------------------------------------------------------
// Context + client seam
// ---------------------------------------------------------------------------

/**
 * The minimal client surface the actions need. HaClient satisfies this
 * structurally; tests inject stubs. Injected — never constructed here.
 */
export interface HaActionClient {
  getSnapshot(): Promise<HaStateObject[]>;
  getState(entityId: string): Promise<HaStateObject>;
  callService(
    domain: string,
    service: string,
    data?: Record<string, unknown>,
  ): Promise<HaChangedState[]>;
}

/** What the /config route has when it dispatches an action. */
export interface HaActionContext {
  client: HaActionClient;
  deviceId: string | null;
  managementAddress: string;
  settings: Record<string, unknown>;
  store?: PluginStateStore;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function errMessage(err: unknown): string {
  return err instanceof Error && err.message ? err.message : String(err);
}

function domainOf(entityId: string): string {
  const dot = entityId.indexOf('.');
  return dot > 0 ? entityId.slice(0, dot) : '';
}

/** The subset of update-entity attributes the install result quotes. */
function updateSnapshot(s: HaStateObject): Record<string, unknown> {
  return {
    entity_id: s.entity_id,
    state: s.state,
    installed_version: s.attributes.installed_version ?? null,
    latest_version: s.attributes.latest_version ?? null,
    in_progress: s.attributes.in_progress ?? null,
  };
}

type EntityResolution = { entityId: string } | { error: string };

/**
 * Resolves the target entity for an action: an explicit `entityId` input
 * ALWAYS overrides the device binding; otherwise the slot bound to this
 * device is used. When neither exists the error names the missing binding.
 */
async function resolveEntityId(
  ctx: HaActionContext,
  input: Record<string, unknown>,
  slot: 'control' | 'update',
  actionId: string,
): Promise<EntityResolution> {
  const explicit = typeof input.entityId === 'string' ? input.entityId.trim() : '';
  if (explicit) return { entityId: explicit };
  if (!ctx.deviceId) {
    return {
      error:
        `${actionId}: no entityId was given and the request carries no deviceId — ` +
        'pass entityId explicitly or bind an entity to the device first (ha.entity.bind).',
    };
  }
  const binding = await getBinding(ctx.deviceId, ctx.store);
  const bound = slot === 'control' ? binding.controlEntityId : binding.updateEntityId;
  if (!bound) {
    return {
      error:
        `${actionId}: no ${slot} entity is bound to this device — ` +
        'bind one with ha.entity.bind or pass entityId explicitly.',
    };
  }
  return { entityId: bound };
}

// ---------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------

const listDescriptor: ActionDescriptor<HaActionContext> = {
  id: 'ha.entity.list',
  label: 'List entities',
  description:
    'Lists candidate entities from the Home Assistant state snapshot, optionally filtered by domain prefix or a search substring. Read-only.',
  module: 'Entities',
  riskLevel: 'read',
  deviceCount: 1,
  inputSchema: {
    domain: {
      type: 'string',
      required: false,
      label: 'Domain',
      description: 'Keep only entities whose entity_id starts with "<domain>." (e.g. light).',
    },
    query: {
      type: 'string',
      required: false,
      label: 'Search',
      description: 'Case-insensitive substring matched against entity_id or friendly_name.',
    },
  },
  async execute(ctx, input) {
    const domain = typeof input.domain === 'string' ? input.domain.trim().toLowerCase() : '';
    const query = typeof input.query === 'string' ? input.query.trim().toLowerCase() : '';
    let snapshot: HaStateObject[];
    try {
      snapshot = await ctx.client.getSnapshot();
    } catch (err) {
      return {
        success: false,
        details: {
          error: `ha.entity.list: could not read the Home Assistant state snapshot — ${errMessage(err)}`,
        },
      };
    }
    const rows: Array<{ entity_id: string; state: string; friendly_name: string | null }> = [];
    for (const s of snapshot) {
      if (domain && !s.entity_id.startsWith(`${domain}.`)) continue;
      const friendly =
        s.attributes && typeof s.attributes.friendly_name === 'string'
          ? s.attributes.friendly_name
          : null;
      if (query && !`${s.entity_id} ${friendly ?? ''}`.toLowerCase().includes(query)) continue;
      rows.push({ entity_id: s.entity_id, state: s.state, friendly_name: friendly });
    }
    const entities = rows.slice(0, ENTITY_LIST_CAP);
    return {
      success: true,
      details: {
        entities,
        total: rows.length,
        truncated: rows.length > entities.length,
        cap: ENTITY_LIST_CAP,
      },
    };
  },
};

const bindDescriptor: ActionDescriptor<HaActionContext> = {
  id: 'ha.entity.bind',
  label: 'Bind entity',
  description:
    'Binds an entity to this device. update.* entities land in the update slot, everything else in the control slot. Returns the previous binding.',
  module: 'Entities',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: {
    entityId: {
      type: 'string',
      required: true,
      minLength: 1,
      label: 'Entity',
      description: 'The entity to bind (e.g. light.kueche or update.espressif_ota).',
    },
  },
  async execute(ctx, input) {
    const entityId = typeof input.entityId === 'string' ? input.entityId.trim() : '';
    if (!entityId) {
      // Route validation catches this first; direct execute() callers get a
      // clean failure instead of a silent no-op.
      return { success: false, details: { error: 'ha.entity.bind: entityId is required' } };
    }
    if (!ctx.deviceId) {
      return {
        success: false,
        details: {
          error: 'ha.entity.bind: the request carries no deviceId — a binding always targets a device.',
        },
      };
    }
    const { role, previous } = await bindEntity(ctx.deviceId, entityId, ctx.store);
    // Verify by re-reading the store row (authoritative; no HA round-trip).
    const after = await getBinding(ctx.deviceId, ctx.store);
    const verified =
      role === 'update' ? after.updateEntityId === entityId : after.controlEntityId === entityId;
    return {
      success: true,
      applied: true,
      verified,
      details: { entityId, role, previous },
    };
  },
};

interface TurnSpec {
  id: 'ha.entity.turnOn' | 'ha.entity.turnOff' | 'ha.entity.toggle';
  service: 'turn_on' | 'turn_off' | 'toggle';
  label: string;
  description: string;
}

const TURN_SPECS: TurnSpec[] = [
  {
    id: 'ha.entity.turnOn',
    service: 'turn_on',
    label: 'Turn on',
    description: 'Turns the control entity on.',
  },
  {
    id: 'ha.entity.turnOff',
    service: 'turn_off',
    label: 'Turn off',
    description: 'Turns the control entity off.',
  },
  {
    id: 'ha.entity.toggle',
    service: 'toggle',
    label: 'Toggle',
    description: 'Toggles the control entity.',
  },
];

function turnDescriptor(spec: TurnSpec): ActionDescriptor<HaActionContext> {
  return {
    id: spec.id,
    label: spec.label,
    description:
      `${spec.description} Defaults to the control entity bound to this device; an entityId input overrides it. ` +
      `Supported domains (v1): ${TURN_DOMAINS.join(', ')} — anything else belongs in ha.entity.service.`,
    module: 'Entities',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {
      entityId: {
        type: 'string',
        required: false,
        minLength: 1,
        label: 'Entity',
        description: 'Overrides the device binding for this single call.',
      },
    },
    async execute(ctx, input) {
      const resolved = await resolveEntityId(ctx, input, 'control', spec.id);
      if ('error' in resolved) return { success: false, details: { error: resolved.error } };
      const entityId = resolved.entityId;
      const domain = domainOf(entityId);
      if (!TURN_DOMAINS.includes(domain)) {
        return {
          success: false,
          details: {
            error:
              `${spec.id}: entity domain "${domain}" is not supported by the v1 turn actions ` +
              `(supported: ${TURN_DOMAINS.join(', ')}). Use ha.entity.service for other domains.`,
          },
        };
      }
      try {
        const changed = await ctx.client.callService(domain, spec.service, { entity_id: entityId });
        // Verification from the changed states HA returns WITH the call —
        // a fresh GET would race the snapshot TTL cache.
        const after = changed.find((s) => s.entity_id === entityId);
        const verified =
          spec.service === 'turn_on'
            ? after?.state === 'on'
            : spec.service === 'turn_off'
              ? after?.state === 'off'
              : after !== undefined;
        return {
          success: true,
          applied: true,
          verified,
          details: { entityId, domain, service: spec.service, state: after?.state ?? null },
        };
      } catch (err) {
        return { success: false, details: { error: errMessage(err) } };
      }
    },
  };
}

const serviceDescriptor: ActionDescriptor<HaActionContext> = {
  id: 'ha.entity.service',
  label: 'Call a service',
  description:
    'Generic escape hatch: calls an arbitrary Home Assistant service (<domain>.<service>, e.g. cover.open_cover). ' +
    'Extra service data is merged into the call body only when explicitly provided.',
  module: 'Entities',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: {
    service: {
      type: 'string',
      required: true,
      pattern: SERVICE_REF_RE.source,
      label: 'Service',
      description: 'The service to call, as <domain>.<service> (e.g. cover.open_cover).',
    },
    entityId: {
      type: 'string',
      required: false,
      minLength: 1,
      label: 'Entity',
      description: 'Sent as entity_id when given.',
    },
    data: {
      type: 'object',
      required: false,
      label: 'Service data',
      description: 'Extra fields merged into the call body (only when explicitly provided).',
    },
  },
  async execute(ctx, input) {
    const raw = typeof input.service === 'string' ? input.service.trim() : '';
    // Defensive re-check: the route validates the pattern first, but execute()
    // is also callable directly (quick actions, tests) without that layer.
    if (!SERVICE_REF_RE.test(raw)) {
      return {
        success: false,
        details: {
          error:
            `ha.entity.service: "${String(input.service ?? '')}" is not a valid service reference — ` +
            'expected <domain>.<service> (e.g. cover.open_cover).',
        },
      };
    }
    const dot = raw.indexOf('.');
    const domain = raw.slice(0, dot);
    const service = raw.slice(dot + 1);
    let data: Record<string, unknown> = {};
    if (input.data !== undefined && input.data !== null) {
      if (typeof input.data !== 'object' || Array.isArray(input.data)) {
        return { success: false, details: { error: 'ha.entity.service: "data" must be a plain object' } };
      }
      data = { ...(input.data as Record<string, unknown>) };
    }
    const entityId = typeof input.entityId === 'string' ? input.entityId.trim() : '';
    if (entityId) data.entity_id = entityId;
    try {
      const changed = await ctx.client.callService(domain, service, data);
      // HA answers the service call with the states it changed — those ARE the
      // post-call state, so verify from them rather than a fresh GET (which
      // would race the snapshot TTL cache, as in the turn/install actions). With
      // an explicit entityId target, confirm that entity is among the changed
      // states; without one, any non-empty change set is the observable effect.
      // An empty change set (a service with no state effect, or one applied
      // asynchronously) leaves verified false — an unverified success with a
      // note, never a fabricated confirmation.
      const verified = entityId
        ? changed.some((s) => s.entity_id === entityId)
        : changed.length > 0;
      const details: Record<string, unknown> = {
        service: raw,
        domain,
        entityId: entityId || null,
        changedStates: changed.length,
      };
      if (!verified) {
        details.note = entityId
          ? 'ha.entity.service: dispatched, but the target entity is not among the states the call changed — it may apply asynchronously.'
          : 'ha.entity.service: dispatched; the call returned no changed states, so the effect is unconfirmed.';
      }
      return { success: true, applied: true, verified, details };
    } catch (err) {
      return { success: false, details: { error: errMessage(err) } };
    }
  },
};

const installDescriptor: ActionDescriptor<HaActionContext> = {
  id: 'ha.update.install',
  label: 'Install update',
  description:
    'Installs the pending update on the bound update entity. Refuses while an install is in progress or when no update is available. ' +
    'The post-call state is re-read immediately; the /plan install intent appends a settle-wait that re-checks long-running installs after the device settles.',
  module: 'Updates',
  riskLevel: 'dangerous',
  deviceCount: 1,
  inputSchema: {
    entityId: {
      type: 'string',
      required: false,
      minLength: 1,
      label: 'Entity',
      description: 'Overrides the device binding for this single call.',
    },
    backup: {
      type: 'boolean',
      required: false,
      label: 'Backup',
      description: 'Sent to the entity only when explicitly provided.',
    },
  },
  async execute(ctx, input) {
    const resolved = await resolveEntityId(ctx, input, 'update', 'ha.update.install');
    if ('error' in resolved) return { success: false, details: { error: resolved.error } };
    const entityId = resolved.entityId;

    // Guard read: refuse when busy or when there is nothing to install.
    let before: HaStateObject;
    try {
      before = await ctx.client.getState(entityId);
    } catch (err) {
      return { success: false, details: { error: errMessage(err) } };
    }
    if (before.attributes.in_progress !== false) {
      return {
        success: false,
        details: {
          error:
            `ha.update.install: update entity ${entityId} is busy (in_progress=${String(before.attributes.in_progress)}) — ` +
            'refusing to dispatch the install.',
        },
      };
    }
    if (before.state !== 'on') {
      return {
        success: false,
        details: {
          error:
            `ha.update.install: no update available for ${entityId} (state is "${before.state}"; ` +
            'update entities report "on" only while an update is available) — refusing to dispatch the install.',
        },
      };
    }

    const data: Record<string, unknown> = { entity_id: entityId };
    // NO SILENT DEFAULTS: backup rides along only when explicitly present.
    if (input.backup !== undefined && input.backup !== null) data.backup = input.backup;

    try {
      const changed = await ctx.client.callService('update', 'install', data);
      // Verify-by-re-read: Home Assistant answers the service call with the
      // changed states, which ARE the post-call state. A fresh GET here would
      // race the snapshot TTL cache (the shared client serves snapshots up to
      // snapshotTtlMs old), and the settle-wait that truly confirms a
      // long-running install is Phase 7 — not this action.
      const after = changed.find((s) => s.entity_id === entityId);
      const targetVersion =
        typeof before.attributes.latest_version === 'string'
          ? before.attributes.latest_version
          : undefined;
      const verified =
        after !== undefined &&
        after.attributes.in_progress === false &&
        (targetVersion === undefined || after.attributes.installed_version === targetVersion);
      const details: Record<string, unknown> = {
        entityId,
        before: updateSnapshot(before),
        after: after ? updateSnapshot(after) : null,
        targetVersion: targetVersion ?? null,
      };
      if (!verified) {
        details.note =
          'ha.update.install: install dispatched; the post-call state does not yet confirm completion — ' +
          'the plan settle-wait re-checks after the device settles.';
      }
      return { success: true, applied: true, verified, details };
    } catch (err) {
      return { success: false, details: { error: errMessage(err) } };
    }
  },
};

interface UpdateSimpleSpec {
  id: 'ha.update.skip' | 'ha.update.clearSkipped';
  service: 'skip' | 'clear_skipped';
  label: string;
  description: string;
}

const UPDATE_SIMPLE_SPECS: UpdateSimpleSpec[] = [
  {
    id: 'ha.update.skip',
    service: 'skip',
    label: 'Skip update',
    description: 'Marks the pending update on the bound update entity as skipped.',
  },
  {
    id: 'ha.update.clearSkipped',
    service: 'clear_skipped',
    label: 'Clear skipped update',
    description: 'Clears a previously skipped update on the bound update entity.',
  },
];

function updateSimpleDescriptor(spec: UpdateSimpleSpec): ActionDescriptor<HaActionContext> {
  return {
    id: spec.id,
    label: spec.label,
    description:
      `${spec.description} Defaults to the update entity bound to this device; an entityId input overrides it.`,
    module: 'Updates',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {
      entityId: {
        type: 'string',
        required: false,
        minLength: 1,
        label: 'Entity',
        description: 'Overrides the device binding for this single call.',
      },
    },
    async execute(ctx, input) {
      const resolved = await resolveEntityId(ctx, input, 'update', spec.id);
      if ('error' in resolved) return { success: false, details: { error: resolved.error } };
      const entityId = resolved.entityId;
      try {
        const changed = await ctx.client.callService('update', spec.service, { entity_id: entityId });
        const after = changed.find((s) => s.entity_id === entityId);
        // Verification from the changed states HA returns WITH the call:
        // skip must leave a skipped_version; clear_skipped must remove it
        // (an idempotent no-op that CONFIRMS the desired state is verified).
        const verified =
          spec.service === 'skip'
            ? after !== undefined && 'skipped_version' in after.attributes
            : after !== undefined && !('skipped_version' in after.attributes);
        return {
          success: true,
          applied: true,
          verified,
          details: { entityId, service: `update.${spec.service}`, state: after?.state ?? null },
        };
      } catch (err) {
        return { success: false, details: { error: errMessage(err) } };
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/**
 * Writes promoted from `homeassistant:write` to a per-action permission by
 * the D1 audit. `ha.entity.service` is an unrestricted service escape hatch
 * (any <domain>.<service>, e.g. `update.install` or `homeassistant.restart`)
 * — it can flash firmware or restart the HA host, so it must not hide behind
 * the shared `:write` id. One-line rationale in docs/README.md.
 */
const HOMEASSISTANT_AUDIT_PROMOTED_WRITES = [
  'ha.entity.service',
] as const;

/**
 * Derives the fine-grained RBAC declarations (permission namespace
 * `homeassistant`): reads declare nothing; dangerous actions, destructive-id
 * actions and audit-promoted writes declare their own
 * `homeassistant:<actionId>`; every other write shares `homeassistant:write`.
 * Applied to the actions array before createRegistry — its `permissionPrefix`
 * option then runs the SDK validator at module import, so a declaration
 * violation fails the plugin's startup instead of drifting into the persisted
 * catalog. Final values are pinned by src/permissions.test.ts (derivation and
 * contract cannot drift).
 */
function declareHomeassistantPermissions(
  actions: ActionDescriptor<HaActionContext>[],
): ActionDescriptor<HaActionContext>[] {
  return actions.map((a) => {
    if (a.riskLevel === 'read') return a;
    const perAction =
      a.riskLevel === 'dangerous' ||
      isDestructiveActionId(a.id) ||
      (HOMEASSISTANT_AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id);
    return { ...a, requiredPermission: perAction ? `homeassistant:${a.id}` : 'homeassistant:write' };
  });
}

/**
 * The nine-action catalog, in plan-table order. Modules: Entities (list,
 * bind, turnOn, turnOff, toggle, service) + Updates (install, skip,
 * clearSkipped).
 */
export const haActions = createRegistry<HaActionContext>(declareHomeassistantPermissions([
  listDescriptor,
  bindDescriptor,
  ...TURN_SPECS.map(turnDescriptor),
  serviceDescriptor,
  installDescriptor,
  ...UPDATE_SIMPLE_SPECS.map(updateSimpleDescriptor),
]), { permissionPrefix: 'homeassistant' });

/**
 * Direct dispatch entry point: looks the action up in the registry and runs
 * it. The /config route validates input first (dispatchConfigRequest);
 * callers that skip validation get the action's own defensive checks.
 */
export async function execute(
  actionId: string,
  params: Record<string, unknown>,
  ctx: HaActionContext,
): Promise<ActionResult> {
  const action = haActions.getAction(actionId);
  if (!action) return { success: false, details: { error: `Unknown action "${actionId}"` } };
  return action.execute(ctx, params);
}

// ---------------------------------------------------------------------------
// /config dispatch
// ---------------------------------------------------------------------------

export interface ConfigRequestDeps {
  /** Declared plugin options (readSettings output). */
  settings: Record<string, unknown>;
  /**
   * Builds the client for this request. The route injects the shared pool
   * (getSharedClient); tests inject stubs. The token is a secret — never
   * log it (clientPool.ts redaction rules apply here too).
   */
  makeClient: (baseUrl: string, token: string) => HaActionClient;
  /** Optional state-store override for the bindings. */
  store?: PluginStateStore;
}

export interface ConfigRequestOutcome {
  status: number;
  body: Record<string, unknown>;
}

/**
 * The /config route logic. It lives HERE (not in src/index.ts) because
 * index.ts calls server.listen() at module scope and cannot be imported in
 * jest — the same reason monitoring.test.ts has no route tests. The shape
 * mirrors shelly's /config contract exactly:
 *
 *  - 400 for a missing actionId, a missing managementAddress, or an unknown
 *    action (route-level request errors);
 *  - 200 {success:false, result:{error}} for input-validation and
 *    credential problems (the API only marks a job failed on success:false;
 *    non-200 would read as a transport failure);
 *  - 200 {success, result:{...result}} for execution outcomes — runtime
 *    failures carry their text at result.details.error;
 *  - 200 {success:false, result:{error}} for unexpected throws.
 *
 * Accepts BOTH request shapes per docs/PLUGIN-DEVELOPMENT.md §Actions:
 * {actionId, input} and the legacy {action, payload}.
 */
export async function dispatchConfigRequest(
  body: unknown,
  deps: ConfigRequestDeps,
): Promise<ConfigRequestOutcome> {
  const b =
    body && typeof body === 'object' && !Array.isArray(body)
      ? (body as Record<string, unknown>)
      : {};
  const deviceId = typeof b.deviceId === 'string' ? b.deviceId : null;
  const managementAddress = typeof b.managementAddress === 'string' ? b.managementAddress : '';
  const actionId =
    typeof b.actionId === 'string' ? b.actionId : typeof b.action === 'string' ? b.action : undefined;
  const input =
    b.input && typeof b.input === 'object' && !Array.isArray(b.input)
      ? (b.input as Record<string, unknown>)
      : b.payload && typeof b.payload === 'object' && !Array.isArray(b.payload)
        ? (b.payload as Record<string, unknown>)
        : {};

  if (!actionId) {
    return {
      status: 400,
      body: { success: false, result: { error: 'Missing actionId (or legacy "action")' } },
    };
  }
  if (!managementAddress.trim()) {
    return { status: 400, body: { success: false, result: { error: 'Missing managementAddress' } } };
  }
  const action = haActions.getAction(actionId);
  if (!action) {
    return {
      status: 400,
      body: { success: false, result: { error: `Unknown action "${actionId}"` } },
    };
  }

  // Credentials: the API injects the device's decrypted secret into the
  // request body (same pattern as /monitoring) — for requiredSecretType
  // 'apiKeyNoSecret' the single field is `apiKey` (the HA token).
  const credentials =
    b.credentials && typeof b.credentials === 'object' && !Array.isArray(b.credentials)
      ? (b.credentials as Record<string, unknown>)
      : {};
  const token = typeof credentials.apiKey === 'string' ? credentials.apiKey.trim() : '';
  if (!token) {
    return {
      status: 200,
      body: {
        success: false,
        result: { error: 'No Home Assistant API token — bind an apiKeyNoSecret secret (field `apiKey`).' },
      },
    };
  }

  let client: HaActionClient;
  try {
    client = deps.makeClient(resolveBaseUrl(deps.settings, managementAddress), token);
  } catch (err) {
    return {
      status: 200,
      body: {
        success: false,
        result: { error: `Could not prepare the Home Assistant client — ${errMessage(err)}` },
      },
    };
  }

  // Input validation — shelly's mechanism, unchanged: the descriptor's
  // inputSchema IS the SDK validator's input.
  const issues = validateInput(action.inputSchema, input);
  if (issues.length > 0) {
    return {
      status: 200,
      body: {
        success: false,
        result: {
          error: `Invalid input for ${actionId}: ${issues.map((i) => `${i.path}: ${i.message}`).join('; ')}`,
        },
      },
    };
  }

  const ctx: HaActionContext = {
    client,
    deviceId,
    managementAddress,
    settings: deps.settings,
    store: deps.store,
  };
  try {
    const result = await action.execute(ctx, input);
    return { status: 200, body: { success: result.success, result: { ...result } } };
  } catch (err) {
    return { status: 200, body: { success: false, result: { error: errMessage(err) } } };
  }
}