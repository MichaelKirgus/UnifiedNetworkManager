/**
 * Action registry core — canonical input validation + the registry factory
 * (previously copy-pasted into 4 plugins: opnsense, swos, lancom-sx, lancom-lcos).
 */

import { ActionResult, CatalogEntry, InputSchema, InputSchemaProperty } from './types';

export interface ValidationIssue {
  path: string;
  message: string;
}

/**
 * Validates an action's input object against its schema. Returns a list of
 * issues (empty = valid). This is the PLUGIN-side validator — it encodes the
 * superset semantics all four plugin copies agreed on (swos's minLength/
 * maxLength included). The API keeps its own lighter validator for plan-edit
 * time; authoritative validation always happens in the plugin's /config.
 */
export function validateInput(schema: InputSchema, value: Record<string, unknown>): ValidationIssue[] {
  const issues: ValidationIssue[] = [];

  for (const [name, prop] of Object.entries(schema)) {
    const v = value[name];

    if (v === undefined || v === null) {
      if (prop.required) issues.push({ path: name, message: `${name} is required` });
      continue;
    }

    switch (prop.type) {
      case 'string':
        if (typeof v !== 'string') {
          issues.push({ path: name, message: `${name} must be a string` });
          break;
        }
        if (prop.minLength !== undefined && v.length < prop.minLength) {
          issues.push({ path: name, message: `${name} must be at least ${prop.minLength} characters` });
        }
        if (prop.maxLength !== undefined && v.length > prop.maxLength) {
          issues.push({ path: name, message: `${name} must be at most ${prop.maxLength} characters` });
        }
        if (prop.pattern && !new RegExp(prop.pattern).test(v)) {
          issues.push({ path: name, message: `${name} does not match the required pattern` });
        }
        if (prop.enum && !prop.enum.includes(v as string | number)) {
          issues.push({ path: name, message: `${name} must be one of: ${prop.enum.join(', ')}` });
        }
        break;
      case 'number':
        if (typeof v !== 'number' || Number.isNaN(v)) {
          issues.push({ path: name, message: `${name} must be a number` });
          break;
        }
        if (prop.min !== undefined && v < prop.min) issues.push({ path: name, message: `${name} must be >= ${prop.min}` });
        if (prop.max !== undefined && v > prop.max) issues.push({ path: name, message: `${name} must be <= ${prop.max}` });
        break;
      case 'boolean':
        if (typeof v !== 'boolean') issues.push({ path: name, message: `${name} must be a boolean` });
        break;
      case 'array':
        if (!Array.isArray(v)) {
          issues.push({ path: name, message: `${name} must be an array` });
          break;
        }
        if (prop.items) {
          for (let i = 0; i < v.length; i++) {
            const item = v[i];
            if (prop.items.type === 'object' && prop.items.properties) {
              issues.push(
                ...validateInput(prop.items.properties, (item ?? {}) as Record<string, unknown>).map((x) => ({ ...x, path: `${name}[${i}].${x.path}` }))
              );
            } else if (typeof item === 'string' && prop.items.enum && !prop.items.enum.includes(item)) {
              issues.push({ path: `${name}[${i}]`, message: `must be one of: ${prop.items.enum.join(', ')}` });
            }
          }
        }
        break;
      case 'object':
        if (typeof v !== 'object' || Array.isArray(v)) {
          issues.push({ path: name, message: `${name} must be an object` });
          break;
        }
        if (prop.properties) {
          for (const issue of validateInput(prop.properties, v as Record<string, unknown>)) issues.push({ ...issue, path: `${name}.${issue.path}` });
        }
        break;
    }
  }

  return issues;
}

/** Convenience: true when the input passes validation. */
export function isValidInput(schema: InputSchema, value: Record<string, unknown>): boolean {
  return validateInput(schema, value).length === 0;
}

// ---------------------------------------------------------------------------
// Permission-prefix validation (additive — only runs when a plugin opts in
// via createRegistry's `permissionPrefix`; plugins without one keep the
// pre-existing behavior untouched)
// ---------------------------------------------------------------------------

/**
 * Mechanical floor of the D1 destructive tier: an action id containing any of
 * these verbs must declare its own per-action permission
 * (`${prefix}:${id}`) instead of hiding behind a shared domain id. The
 * semantic ceiling (review of genuinely destructive operations) lives in the
 * audit; this pattern is the fail-closed first line.
 */
export const DESTRUCTIVE_ID_PATTERN = /(delete|destroy|kill|wipe|purge|remove|reset|unmount|unassign|decommission|terminate|detach)/i;

/** True when the action id contains a destructive verb (case-insensitive). */
export function isDestructiveActionId(id: string): boolean {
  return DESTRUCTIVE_ID_PATTERN.test(id);
}

/**
 * Validates a plugin's permission declarations against its own namespace,
 * fail-fast at plugin startup. Active only when called with a non-empty
 * `prefix`. Throws ONE Error listing every offending action id + reason when:
 *  1. a non-empty `requiredPermission` does not start with `${prefix}:`;
 *  2. a `riskLevel: 'dangerous'` action does not declare exactly
 *     `${prefix}:${action.id}`;
 *  3. a non-read action whose id matches DESTRUCTIVE_ID_PATTERN does not
 *     declare exactly `${prefix}:${action.id}` (fail closed: an undefined
 *     riskLevel counts as non-read — false positives fail closed).
 * Rules (2)+(3) are the D1 invariant: a shared domain id (`<prefix>:write`)
 * on a dangerous or destructive action is a startup violation, not a lint.
 */
export function validatePermissionDeclarations(
  prefix: string,
  actions: Array<{ id: string; riskLevel?: string; requiredPermission?: string }>,
): void {
  if (!prefix) return;
  const expected = `${prefix}:`;
  const problems: string[] = [];

  for (const action of actions) {
    const { id, riskLevel, requiredPermission } = action;
    const declared = requiredPermission ? `'${requiredPermission}'` : 'nothing';

    if (requiredPermission && !requiredPermission.startsWith(expected)) {
      problems.push(`${id}: requiredPermission ${declared} is outside the '${expected}' namespace`);
    } else if (riskLevel === 'dangerous' && requiredPermission !== `${expected}${id}`) {
      problems.push(`${id}: riskLevel 'dangerous' must declare exactly '${expected}${id}' (got ${declared})`);
    } else if (isDestructiveActionId(id) && riskLevel !== 'read' && requiredPermission !== `${expected}${id}`) {
      problems.push(`${id}: destructive action id must declare exactly '${expected}${id}' (got ${declared})`);
    }
  }

  if (problems.length > 0) {
    throw new Error(`Permission declarations violate the '${expected}' namespace contract:\n- ${problems.join('\n- ')}`);
  }
}

// ---------------------------------------------------------------------------
// Registry factory
// ---------------------------------------------------------------------------

/**
 * A fully-described action. `Context` is the plugin-specific executor context
 * (client + credentials + runtime info) — intentionally generic so each plugin
 * keeps its own shape while sharing the registry machinery.
 */
export interface ActionDescriptor<Context = unknown> {
  id: string;
  label: string;
  description?: string;
  /** Module grouping for catalog display (e.g. "Ports", "Firewall"). */
  module: string;
  riskLevel: 'read' | 'write' | 'dangerous';
  deviceCount: 1 | 'N';
  /** Per-action timeout override (ms) for long-running ops. */
  timeoutMs?: number;
  /**
   * Permission id the API's plans gate requires for this action (declared by
   * the plugin, enforced from the persisted catalog — the API core never
   * hardcodes vendor permissions). Absent = no extra permission.
   */
  requiredPermission?: string;
  /**
   * When false, the plan executor never re-dispatches this action after a failed
   * attempt (flapping guard for power / firmware-flash / config-restore actions).
   * Absent/true = normal retry policy applies.
   */
  retryOnDispatchFailure?: boolean;
  inputSchema: InputSchema;
  execute: (ctx: Context, input: Record<string, unknown>) => Promise<ActionResult>;
}

/** The registry factory — replaces the ALL_ACTIONS/byId/getAction/listActions/listModules boilerplate. */
export interface ActionRegistry<Context = unknown> {
  /** All actions (the full catalog). */
  listActions(): ActionDescriptor<Context>[];
  getAction(id: string): ActionDescriptor<Context> | undefined;
  /** Distinct module names, for catalog grouping in the webapp. */
  listModules(): string[];
  /** The /discover `actions` array (single-device actions only). */
  listCatalog(): CatalogEntry[];
}

/**
 * Options for `createRegistry`. `permissionPrefix` is the plugin's permission
 * namespace (e.g. 'npm'): when set, `validatePermissionDeclarations` runs at
 * construction — a plugin whose actions declare permissions outside their
 * namespace, or dangerous/destructive actions sharing a domain-level id,
 * fails fast at startup instead of drifting into the persisted catalog.
 * Omitting it (or the whole opts object) leaves behavior byte-identical to
 * before — additive only.
 */
export interface RegistryOptions {
  permissionPrefix?: string;
}

export function createRegistry<Context = unknown>(actions: ActionDescriptor<Context>[], opts?: RegistryOptions): ActionRegistry<Context> {
  if (opts?.permissionPrefix) {
    validatePermissionDeclarations(opts.permissionPrefix, actions);
  }
  const byId = new Map<string, ActionDescriptor<Context>>(actions.map((a) => [a.id, a]));
  return {
    listActions: () => actions,
    getAction: (id) => byId.get(id),
    listModules: () => [...new Set(actions.map((a) => a.module))],
    listCatalog: () =>
      actions.map((a) => ({
        id: a.id,
        label: a.label,
        description: a.description,
        module: a.module,
        riskLevel: a.riskLevel,
        // Pass through verbatim — 'N' marks fan-out intents (any device count);
        // the plan API enforces exact counts only for numeric values.
        deviceCount: a.deviceCount,
        timeoutMs: a.timeoutMs,
        requiredPermission: a.requiredPermission,
        retryOnDispatchFailure: a.retryOnDispatchFailure,
        inputSchema: a.inputSchema,
      })),
  };
}
