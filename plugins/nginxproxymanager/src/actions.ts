/**
 * NPM action registry (Plan 4c Task 3) — proxy-host management through the
 * NPM REST API client. Serves two entry points (same contract as the other
 * plugins):
 *  - /discover → NPM_REGISTRY.listCatalog() (the catalog the API persists)
 *  - /config   → getAction(step.actionId).execute(ctx, input) runs one step
 *
 * Idempotency semantics mirror the mailcow actions: "already exists" on create
 * and "not found" on update/delete/enable/disable are reported as success with
 * applied:false (and a note), so re-running a plan never hard-fails. Writes
 * re-read state afterwards to set verified:true.
 *
 * Input validation is authoritative in /config (validateInput against
 * inputSchema); execute() re-validates the fields it actually uses so a
 * malformed step can never reach the wire with a bad scheme/port.
 */

import {
  type ActionResult,
  type ActionDescriptor,
  createRegistry,
  type InputSchema,
  REVERSEPROXY_HOST_ADD_SCHEMA,
  REVERSEPROXY_HOST_UPDATE_SCHEMA,
  REVERSEPROXY_HOST_TOGGLE_SCHEMA,
  REVERSEPROXY_HOST_DELETE_SCHEMA,
} from '@unm/plugin-sdk';
import {
  NpmNotFoundError,
  type NpmClient,
  type NpmProxyHost,
  type NpmProxyHostCreate,
  type NpmProxyHostUpdate,
} from './client/npmClient';

/** Executor context for one /config step — the client is bound from device credentials. */
export interface NpmActionContext {
  client: NpmClient;
  /** Raw credential bundle (primary secret + slots) from the request. */
  credentials?: Record<string, unknown>;
  /** Device id — for logging/audit correlation. */
  deviceId?: string | null;
  /** Per-request plugin settings (x-unm-settings via readSettings). */
  settings?: Record<string, unknown>;
}

const MODULE = 'Proxy Hosts';

// --- small input helpers (mailcow pattern) ------------------------------------

function inStr(input: Record<string, unknown>, key: string): string | undefined {
  const v = input[key];
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

function inNum(input: Record<string, unknown>, key: string): number | undefined {
  const v = input[key];
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) return Number(v);
  return undefined;
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** Normalize a domainNames input: non-empty array of non-empty strings, or undefined. */
function domainList(input: Record<string, unknown>): string[] | undefined {
  const v = input.domainNames;
  if (!Array.isArray(v) || v.length === 0) return undefined;
  const out: string[] = [];
  for (const item of v) {
    if (typeof item !== 'string' || item.trim() === '') return undefined;
    out.push(item.trim());
  }
  return out;
}

/** Find an existing host whose domain set matches (order-insensitive). */
async function findByDomains(client: NpmClient, domains: string[]): Promise<NpmProxyHost | undefined> {
  const hosts = await client.listProxyHosts();
  const target = [...domains].sort().join(',');
  return hosts.find((h) => [...(h.domain_names ?? [])].sort().join(',') === target);
}

// --- Actions ---------------------------------------------------------------------

const listAction: ActionDescriptor<NpmActionContext> = {
  id: 'npm.proxyhost.list',
  label: 'List proxy hosts',
  description: 'Lists all proxy hosts configured on the Nginx Proxy Manager instance.',
  module: MODULE,
  riskLevel: 'read' as const,
  deviceCount: 1 as const,
  inputSchema: {} as InputSchema,
  execute: async (ctx) => {
    try {
      const hosts = await ctx.client.listProxyHosts();
      return {
        success: true,
        verified: true,
        details: {
          count: hosts.length,
          hosts: hosts.map((h) => ({
            id: h.id,
            domain_names: h.domain_names,
            forward_host: h.forward_host,
            forward_port: h.forward_port,
            enabled: h.enabled,
          })),
        },
      };
    } catch (e) {
      return { success: false, error: errMsg(e) };
    }
  },
};

const hostIdSchema: InputSchema = {
  hostId: { type: 'number', required: true, label: 'Proxy host ID', description: 'The NPM proxy-host id (from list).' },
};

const enableAction: ActionDescriptor<NpmActionContext> = {
  id: 'npm.proxyhost.enable',
  label: 'Enable proxy host',
  description: 'Enables the given proxy host (POST /{hostID}/enable). Idempotent.',
  module: MODULE,
  riskLevel: 'write' as const,
  requiredPermission: 'npm:write',
  deviceCount: 1 as const,
  inputSchema: hostIdSchema,
  execute: (ctx, input) => runEnableProxyHost(ctx, input),
};

const disableAction: ActionDescriptor<NpmActionContext> = {
  id: 'npm.proxyhost.disable',
  label: 'Disable proxy host',
  description: 'Disables the given proxy host (POST /{hostID}/disable). Idempotent.',
  module: MODULE,
  riskLevel: 'write' as const,
  requiredPermission: 'npm:write',
  deviceCount: 1 as const,
  inputSchema: hostIdSchema,
  execute: (ctx, input) => runDisableProxyHost(ctx, input),
};

/** Optional passthrough fields (camelCase input → snake_case wire), present-only. */
function passthroughCreate(input: Record<string, unknown>): Partial<NpmProxyHostCreate> {
  const out: Partial<NpmProxyHostCreate> = {};
  const num = (key: string, wire: keyof NpmProxyHostCreate): void => {
    const v = inNum(input, key);
    if (v !== undefined) (out as Record<string, unknown>)[wire] = v;
  };
  const bool = (key: string, wire: keyof NpmProxyHostCreate): void => {
    const v = input[key];
    if (typeof v === 'boolean') (out as Record<string, unknown>)[wire] = v;
  };
  const str = (key: string, wire: keyof NpmProxyHostCreate): void => {
    const v = inStr(input, key);
    if (v !== undefined) (out as Record<string, unknown>)[wire] = v;
  };
  num('certificateId', 'certificate_id');
  num('accessListId', 'access_list_id');
  bool('sslForced', 'ssl_forced');
  bool('cachingEnabled', 'caching_enabled');
  bool('blockExploits', 'block_exploits');
  bool('allowWebsocketUpgrade', 'allow_websocket_upgrade');
  bool('http2Support', 'http2_support');
  bool('hstsEnabled', 'hsts_enabled');
  bool('hstsSubdomains', 'hsts_subdomains');
  bool('trustForwardedProto', 'trust_forwarded_proto');
  str('advancedConfig', 'advanced_config');
  return out;
}

/** The 11 optional passthrough fields — shared verbatim by the vendor
 *  create/update schemas and the canonical add/update catalog schemas
 *  (Task 3: reuse, do not duplicate). The camelCase→wire mapping lives in
 *  passthroughCreate() and is unchanged. */
const HOST_EXTRA_FIELDS: InputSchema = {
  certificateId: { type: 'number', label: 'Certificate ID' },
  accessListId: { type: 'number', label: 'Access list ID' },
  sslForced: { type: 'boolean', label: 'Force SSL' },
  cachingEnabled: { type: 'boolean', label: 'Caching' },
  blockExploits: { type: 'boolean', label: 'Block exploits' },
  allowWebsocketUpgrade: { type: 'boolean', label: 'Websocket upgrade' },
  http2Support: { type: 'boolean', label: 'HTTP/2' },
  hstsEnabled: { type: 'boolean', label: 'HSTS' },
  hstsSubdomains: { type: 'boolean', label: 'HSTS subdomains' },
  trustForwardedProto: { type: 'boolean', label: 'Trust forwarded proto' },
  advancedConfig: { type: 'string', label: 'Advanced config' },
};

const createSchema: InputSchema = {
  domainNames: {
    type: 'array',
    required: true,
    label: 'Domain names',
    description: 'Domains this proxy host answers for (e.g. app.example.com).',
    items: { type: 'string' },
  },
  forwardScheme: {
    type: 'string',
    required: true,
    label: 'Forward scheme',
    enum: ['http', 'https'],
  },
  forwardHost: { type: 'string', required: true, minLength: 1, label: 'Forward host', description: 'Backend hostname or IP.' },
  forwardPort: { type: 'number', required: true, min: 1, max: 65535, label: 'Forward port' },
  ...HOST_EXTRA_FIELDS,
};

const createAction: ActionDescriptor<NpmActionContext> = {
  id: 'npm.proxyhost.create',
  label: 'Create proxy host',
  description: 'Creates a new proxy host (POST /api/nginx/proxy-hosts). Idempotent on the domain set.',
  module: MODULE,
  riskLevel: 'write' as const,
  requiredPermission: 'npm:write',
  deviceCount: 1 as const,
  inputSchema: createSchema,
  execute: (ctx, input) => runCreateProxyHost(ctx, input),
};

const updateSchema: InputSchema = {
  hostId: { type: 'number', required: true, label: 'Proxy host ID' },
  domainNames: { type: 'array', label: 'Domain names', items: { type: 'string' } },
  forwardScheme: { type: 'string', label: 'Forward scheme', enum: ['http', 'https'] },
  forwardHost: { type: 'string', minLength: 1, label: 'Forward host' },
  forwardPort: { type: 'number', min: 1, max: 65535, label: 'Forward port' },
  ...HOST_EXTRA_FIELDS,
};

const updateAction: ActionDescriptor<NpmActionContext> = {
  id: 'npm.proxyhost.update',
  label: 'Update proxy host',
  description: 'Updates the given proxy host (PUT /{hostID}) — only the provided fields change.',
  module: MODULE,
  riskLevel: 'write' as const,
  requiredPermission: 'npm:write',
  deviceCount: 1 as const,
  inputSchema: updateSchema,
  execute: (ctx, input) => runUpdateProxyHost(ctx, input),
};

const deleteAction: ActionDescriptor<NpmActionContext> = {
  id: 'npm.proxyhost.delete',
  label: 'Delete proxy host',
  description: 'Deletes the given proxy host (DELETE /{hostID}). Idempotent — already-absent is a no-op.',
  module: MODULE,
  riskLevel: 'dangerous' as const,
  // Fine-grained RBAC (Task 7, D11): the dangerous delete no longer hides behind
  // the shared `npm:write` domain id. The SDK validator (validatePermissionDeclarations)
  // requires a dangerous action to declare EXACTLY `${prefix}:${actionId}` — and the
  // action id is `npm.proxyhost.delete`, so the permission id is `npm:npm.proxyhost.delete`.
  // The id is NOT renamed (persisted plans/grants reference it). Existing `npm:write`
  // holders LOSE the delete capability until re-granted (fail-closed by design).
  requiredPermission: 'npm:npm.proxyhost.delete',
  deviceCount: 1 as const,
  inputSchema: hostIdSchema,
  execute: (ctx, input) => runDeleteProxyHost(ctx, input),
};

// --- Shared executors (Task 3: single implementation, two ids) ---------------------
// Each function below IS the former vendor descriptor execute body, extracted
// verbatim (including its inNum identity coercion + 'hostId is required' guard,
// so vendor error messages are unchanged). The vendor aliases (npm.proxyhost.*)
// delegate with their raw input; the canonical reverseproxy.host.* descriptors
// delegate with the coerced numeric `hostId` and mapped `domainNames` injected
// into `input` (the file's hostId string-coercion precedent — see inNum).

async function runEnableProxyHost(ctx: NpmActionContext, input: Record<string, unknown>): Promise<ActionResult> {
  const hostId = inNum(input, 'hostId');
  if (hostId === undefined) return { success: false, error: 'hostId is required' };
  try {
    const before = await ctx.client.getProxyHost(hostId);
    if (before.enabled === true) {
      return { success: true, applied: false, verified: true, details: { hostId, note: 'already enabled' } };
    }
    await ctx.client.enableProxyHost(hostId);
    const after = await ctx.client.getProxyHost(hostId);
    return { success: true, applied: true, verified: after.enabled === true, details: { hostId } };
  } catch (e) {
    if (e instanceof NpmNotFoundError) {
      return { success: true, applied: false, details: { hostId, note: 'host not found — nothing to enable' } };
    }
    return { success: false, error: errMsg(e) };
  }
}

async function runDisableProxyHost(ctx: NpmActionContext, input: Record<string, unknown>): Promise<ActionResult> {
  const hostId = inNum(input, 'hostId');
  if (hostId === undefined) return { success: false, error: 'hostId is required' };
  try {
    const before = await ctx.client.getProxyHost(hostId);
    if (before.enabled === false) {
      return { success: true, applied: false, verified: true, details: { hostId, note: 'already disabled' } };
    }
    await ctx.client.disableProxyHost(hostId);
    const after = await ctx.client.getProxyHost(hostId);
    return { success: true, applied: true, verified: after.enabled === false, details: { hostId } };
  } catch (e) {
    if (e instanceof NpmNotFoundError) {
      return { success: true, applied: false, details: { hostId, note: 'host not found — nothing to disable' } };
    }
    return { success: false, error: errMsg(e) };
  }
}

async function runCreateProxyHost(ctx: NpmActionContext, input: Record<string, unknown>): Promise<ActionResult> {
  const domains = domainList(input);
  if (domains === undefined) return { success: false, error: 'domainNames must be a non-empty array of domains' };
  const scheme = input.forwardScheme;
  if (scheme !== 'http' && scheme !== 'https') {
    return { success: false, error: 'forwardScheme must be one of: http, https' };
  }
  const forwardHost = inStr(input, 'forwardHost');
  if (forwardHost === undefined) return { success: false, error: 'forwardHost is required' };
  const forwardPort = inNum(input, 'forwardPort');
  if (forwardPort === undefined || forwardPort < 1 || forwardPort > 65535) {
    return { success: false, error: 'forwardPort must be between 1 and 65535' };
  }
  try {
    const existing = await findByDomains(ctx.client, domains);
    if (existing) {
      return {
        success: true,
        applied: false,
        verified: true,
        details: { hostId: existing.id, note: 'proxy host with these domains already exists' },
      };
    }
    const createInput: NpmProxyHostCreate = {
      domain_names: domains,
      forward_scheme: scheme,
      forward_host: forwardHost,
      forward_port: forwardPort,
      ...passthroughCreate(input),
    };
    const created = await ctx.client.createProxyHost(createInput);
    const after = await ctx.client.getProxyHost(created.id);
    const matches = [...(after.domain_names ?? [])].sort().join(',') === [...domains].sort().join(',');
    return { success: true, applied: true, verified: matches, details: { hostId: created.id } };
  } catch (e) {
    return { success: false, error: errMsg(e) };
  }
}

async function runUpdateProxyHost(ctx: NpmActionContext, input: Record<string, unknown>): Promise<ActionResult> {
  const hostId = inNum(input, 'hostId');
  if (hostId === undefined) return { success: false, error: 'hostId is required' };
  const update: NpmProxyHostUpdate = {};
  const domains = domainList(input);
  if (input.domainNames !== undefined && domains === undefined) {
    return { success: false, error: 'domainNames must be a non-empty array of domains' };
  }
  if (domains !== undefined) update.domain_names = domains;
  if (input.forwardScheme !== undefined) {
    if (input.forwardScheme !== 'http' && input.forwardScheme !== 'https') {
      return { success: false, error: 'forwardScheme must be one of: http, https' };
    }
    update.forward_scheme = input.forwardScheme;
  }
  const forwardHost = inStr(input, 'forwardHost');
  if (forwardHost !== undefined) update.forward_host = forwardHost;
  if (input.forwardPort !== undefined) {
    const port = inNum(input, 'forwardPort');
    if (port === undefined || port < 1 || port > 65535) {
      return { success: false, error: 'forwardPort must be between 1 and 65535' };
    }
    update.forward_port = port;
  }
  // Passthrough booleans/numbers/strings (present-only).
  const passthrough = passthroughCreate(input);
  Object.assign(update, passthrough);

  try {
    await ctx.client.getProxyHost(hostId); // existence check → clean not-found handling
    if (Object.keys(update).length === 0) {
      return { success: true, applied: false, verified: true, details: { hostId, note: 'no fields to update' } };
    }
    await ctx.client.updateProxyHost(hostId, update);
    const after = await ctx.client.getProxyHost(hostId);
    const afterRec = after as unknown as Record<string, unknown>;
    const updRec = update as unknown as Record<string, unknown>;
    const mismatches = Object.keys(updRec).filter(
      (k) => JSON.stringify(afterRec[k]) !== JSON.stringify(updRec[k]),
    );
    return { success: true, applied: true, verified: mismatches.length === 0, details: { hostId, mismatches } };
  } catch (e) {
    if (e instanceof NpmNotFoundError) {
      return { success: true, applied: false, details: { hostId, note: 'host not found — nothing to update' } };
    }
    return { success: false, error: errMsg(e) };
  }
}

async function runDeleteProxyHost(ctx: NpmActionContext, input: Record<string, unknown>): Promise<ActionResult> {
  const hostId = inNum(input, 'hostId');
  if (hostId === undefined) return { success: false, error: 'hostId is required' };
  try {
    await ctx.client.deleteProxyHost(hostId);
    return { success: true, applied: true, verified: true, details: { hostId } };
  } catch (e) {
    if (e instanceof NpmNotFoundError) {
      return { success: true, applied: false, verified: true, details: { hostId, note: 'already absent' } };
    }
    return { success: false, error: errMsg(e) };
  }
}

// --- Canonical reverseproxy.host.* descriptors (reverse-proxy-hosts Task 3) ---------
// The four canonical ids the plans system (Task 5) and the webapp (Tasks 9-10)
// target. Single implementation, two ids: every execute below delegates to the
// SAME shared executors as the vendor aliases above. Canonical input contract
// (SDK REVERSEPROXY_HOST_*_SCHEMA): `domains` (not domainNames) and
// `vendorHostId` (text identity from the read model). The executors coerce
// vendorHostId → numeric hostId via the file's inNum string-coercion precedent
// and map domains → domainNames before the shared executor. Catalog schemas =
// SDK core + HOST_EXTRA_FIELDS for the field-writing actions (add/update — the
// extras reach the wire through passthroughCreate); toggle/delete stay
// core-only, mirroring the netcup-scp firewall.rule.* canonical precedent.

const canonicalAddAction: ActionDescriptor<NpmActionContext> = {
  id: 'reverseproxy.host.add',
  label: 'Add reverse proxy host',
  description:
    'Creates a proxy-host entry (canonical). enabled:false composes create→disable — an idempotent re-read disables the host when NPM ignores enabled at create.',
  module: MODULE,
  riskLevel: 'write' as const,
  requiredPermission: 'npm:write',
  deviceCount: 1 as const,
  inputSchema: { ...REVERSEPROXY_HOST_ADD_SCHEMA, ...HOST_EXTRA_FIELDS },
  execute: async (ctx, input) => {
    // Canonical {domains} → vendor {domainNames} (the shared executor's
    // domainList() reads domainNames). `enabled` never reaches the wire —
    // NpmProxyHostCreate carries no enabled field; the composition realizes it.
    const vendorInput: Record<string, unknown> = { ...input, domainNames: input.domains };
    const created = await runCreateProxyHost(ctx, vendorInput);
    if (input.enabled === false && created.success) {
      const hostId = created.details?.hostId;
      if (typeof hostId === 'number') {
        // Review Focus 5: re-read via the idempotent disable executor — if NPM
        // ignored `enabled` at create the host is still enabled and gets
        // disabled; if it is already disabled this is a no-op (applied:false,
        // verified:true), so re-running the step is safe either way.
        const disabled = await runDisableProxyHost(ctx, { ...vendorInput, hostId });
        if (!disabled.success) return disabled;
        return {
          success: true,
          applied: created.applied === true || disabled.applied === true,
          verified: created.verified === true && disabled.verified === true,
          details: { ...created.details, ...disabled.details },
        };
      }
    }
    return created;
  },
};

const canonicalUpdateAction: ActionDescriptor<NpmActionContext> = {
  id: 'reverseproxy.host.update',
  label: 'Update reverse proxy host',
  description:
    'Partial update of a proxy host (canonical) — only the provided fields change. enabled (when present) composes the enable/disable executor; the NPM PUT cannot carry it.',
  module: MODULE,
  riskLevel: 'write' as const,
  requiredPermission: 'npm:write',
  deviceCount: 1 as const,
  inputSchema: { ...REVERSEPROXY_HOST_UPDATE_SCHEMA, ...HOST_EXTRA_FIELDS },
  execute: async (ctx, input) => {
    const hostId = inNum(input, 'vendorHostId');
    if (hostId === undefined) return { success: false, error: 'vendorHostId is required' };
    const vendorInput: Record<string, unknown> = { ...input, hostId, domainNames: input.domains };
    const updated = await runUpdateProxyHost(ctx, vendorInput);
    if (!updated.success) return updated;
    if (typeof input.enabled === 'boolean') {
      // The canonical update schema carries `enabled` ("new enabled state;
      // omit to leave unchanged") — compose the idempotent enable/disable
      // executor, since NPM's PUT cannot write the enabled flag.
      const toggled = input.enabled
        ? await runEnableProxyHost(ctx, vendorInput)
        : await runDisableProxyHost(ctx, vendorInput);
      if (!toggled.success) return toggled;
      return {
        success: true,
        applied: updated.applied === true || toggled.applied === true,
        verified: updated.verified === true && toggled.verified === true,
        details: { ...updated.details, ...toggled.details },
      };
    }
    return updated;
  },
};

const canonicalToggleAction: ActionDescriptor<NpmActionContext> = {
  id: 'reverseproxy.host.toggle',
  label: 'Enable / disable reverse proxy host',
  description:
    'Ensures the proxy host is in the requested enabled state (canonical). Idempotent — the current state is a verified no-op.',
  module: MODULE,
  riskLevel: 'write' as const,
  requiredPermission: 'npm:write',
  deviceCount: 1 as const,
  inputSchema: { ...REVERSEPROXY_HOST_TOGGLE_SCHEMA },
  execute: async (ctx, input) => {
    const hostId = inNum(input, 'vendorHostId');
    if (hostId === undefined) return { success: false, error: 'vendorHostId is required' };
    if (typeof input.enabled !== 'boolean') return { success: false, error: 'enabled must be a boolean' };
    const vendorInput: Record<string, unknown> = { ...input, hostId };
    return input.enabled
      ? await runEnableProxyHost(ctx, vendorInput)
      : await runDisableProxyHost(ctx, vendorInput);
  },
};

const canonicalDeleteAction: ActionDescriptor<NpmActionContext> = {
  id: 'reverseproxy.host.delete',
  label: 'Delete reverse proxy host',
  description: 'Deletes the proxy host (canonical). Idempotent — already-absent is a verified no-op.',
  module: MODULE,
  riskLevel: 'dangerous' as const,
  // Fine-grained RBAC (Task 7): a dangerous action must declare exactly
  // `${prefix}:${actionId}` (SDK validator) → `npm:reverseproxy.host.delete`.
  requiredPermission: 'npm:reverseproxy.host.delete',
  deviceCount: 1 as const,
  inputSchema: { ...REVERSEPROXY_HOST_DELETE_SCHEMA },
  execute: async (ctx, input) => {
    const hostId = inNum(input, 'vendorHostId');
    if (hostId === undefined) return { success: false, error: 'vendorHostId is required' };
    return runDeleteProxyHost(ctx, { ...input, hostId });
  },
};

/** The NPM action registry — the single source for /discover + /config. */
export const NPM_REGISTRY = createRegistry<NpmActionContext>(
  [
    listAction,
    enableAction,
    disableAction,
    createAction,
    updateAction,
    deleteAction,
    // Canonical reverseproxy.host.* (Task 3) — the same shared executors as
    // the vendor aliases above; these are the ids the plans system and the
    // webapp target (Tasks 5, 9, 10).
    canonicalAddAction,
    canonicalUpdateAction,
    canonicalToggleAction,
    canonicalDeleteAction,
  ],
  // Fine-grained RBAC (Task 7): opt into the namespace contract — every declared
  // requiredPermission must live in the `npm:` namespace, dangerous/destructive
  // actions must declare exactly `npm:<actionId>`, and violations fail fast here
  // at module import instead of drifting into the persisted catalog.
  { permissionPrefix: 'npm' },
);