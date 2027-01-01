/**
 * Client-side permission awareness.
 *
 * The API returns `permissions` (flat string array) with every successful
 * login; we persist it next to the access token and expose a tiny `can(perm)`
 * helper so the UI can hide/gate actions the server would reject anyway. This
 * is UX polish, NOT security — enforcement always happens server-side via
 * `requirePermission` (403).
 */

import { api } from '../api/client';

const PERMISSIONS_KEY = 'unm:permissions';
const USERNAME_KEY = 'unm:username';

/** Reads the persisted permission list for the current session. */
export function getPermissions(): string[] {
  try {
    const raw = localStorage.getItem(PERMISSIONS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as unknown[]).filter((p): p is string => typeof p === 'string') : [];
  } catch {
    return [];
  }
}

/** Persists the permission list returned by a successful login. */
export function setPermissions(permissions: string[]): void {
  try {
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(permissions));
  } catch {
    // Storage unavailable (private mode); gating degrades to "no permissions".
  }
}

/** Clears the persisted list on sign-out. */
export function clearPermissions(): void {
  try {
    localStorage.removeItem(PERMISSIONS_KEY);
  } catch {
    /* ignore */
  }
}

/** True when the current session carries the given permission. */
export function can(permission: string): boolean {
  return getPermissions().includes(permission);
}

// --- Fine-grained RBAC (Task 6) ---------------------------------------------

/**
 * The single generic gate for catalog-driven action entries: an entry with no
 * `requiredPermission` is always allowed; a declared one is allowed only when
 * the session carries it. Fully generic by design — no vendor permission
 * strings and no hardcoded permission lists belong in UI gating code.
 */
export function actionAllowed(entry: { requiredPermission?: string }): boolean {
  return !entry.requiredPermission || can(entry.requiredPermission);
}

/**
 * Re-reads `/auth/me` and writes the LIVE `effectivePermissions` into the same
 * store `getPermissions()`/`can()` read, so permission changes (role edits,
 * grant changes) take effect without a re-login. Errors are swallowed —
 * a transient 401/network blip must never break the UI; gating simply keeps
 * the last known list.
 */
export async function refreshStoredPermissions(): Promise<void> {
  try {
    const me = await api.me();
    if (Array.isArray(me?.effectivePermissions)) setPermissions(me.effectivePermissions);
  } catch {
    /* swallow — see above */
  }
}

/** One entry of the GET /permissions catalog (core or plugin-declared). */
export interface PermissionCatalogItem {
  id: string;
  description: string;
  /** Present for plugin-declared permissions (Task 6 API slice). */
  pluginName?: string;
  /** Action ids the declaring plugin associated with this permission. */
  actions?: string[];
}

/** One rendered section of the grouped permission picker. */
export interface PermissionSection {
  /** 'Core' for entries without a pluginName, otherwise the plugin name. */
  name: string;
  isCore: boolean;
  permissions: PermissionCatalogItem[];
}

/**
 * Groups a served permission catalog for the Roles/Users pickers: a "Core"
 * section FIRST (entries without `pluginName`), then one section per
 * `pluginName` in first-seen order. Sections with no entries are omitted.
 */
export function groupPermissionCatalog(permissions: PermissionCatalogItem[]): PermissionSection[] {
  const core: PermissionCatalogItem[] = [];
  const byPlugin = new Map<string, PermissionCatalogItem[]>();
  for (const p of permissions) {
    if (!p.pluginName) {
      core.push(p);
      continue;
    }
    const list = byPlugin.get(p.pluginName);
    if (list) list.push(p);
    else byPlugin.set(p.pluginName, [p]);
  }
  const sections: PermissionSection[] = [];
  if (core.length > 0) sections.push({ name: 'Core', isCore: true, permissions: core });
  for (const [name, list] of byPlugin) sections.push({ name, isCore: false, permissions: list });
  return sections;
}

/**
 * Stored (selected) permission ids that are absent from the served catalog —
 * i.e. permissions no installed plugin (or the core set) declares anymore.
 * Rendered as disabled chips so the staleness is visible, not silent.
 * Deduped, input order preserved.
 */
export function findOrphanPermissions(selected: string[], catalog: PermissionCatalogItem[]): string[] {
  const served = new Set(catalog.map((p) => p.id));
  const seen = new Set<string>();
  const out: string[] = [];
  for (const id of selected) {
    if (!served.has(id) && !seen.has(id)) {
      seen.add(id);
      out.push(id);
    }
  }
  return out;
}

/**
 * The permission set a user effectively holds: explicit grants ∪ every grant
 * of the roles they carry (same union the API computes at login). Pure —
 * takes the role list from the served catalog; unknown role names are
 * ignored. Single owner of this computation: Users.tsx and the picker
 * copy-from both call it.
 */
export function effectivePermissionIds(
  user: { roles: string[]; permissions: string[] },
  catalogRoles: { name: string; permissions: string[] }[] | undefined,
): string[] {
  const out: string[] = [...user.permissions];
  const seen = new Set(out);
  for (const role of catalogRoles ?? []) {
    if (!user.roles.includes(role.name)) continue;
    for (const p of role.permissions) {
      if (!seen.has(p)) { seen.add(p); out.push(p); }
    }
  }
  return out;
}

// --- Current-user identity -------------------------------------------------
// The signed-in username is persisted at login so pages (e.g. My Account,
// Users) know who "self" is without an extra API round-trip. Same staleness
// caveat as permissions: it only changes on re-login.

/** Reads the persisted username of the current session (null when unknown). */
export function getUsername(): string | null {
  try {
    return localStorage.getItem(USERNAME_KEY);
  } catch {
    return null;
  }
}

/** Persists the username returned by a successful login. */
export function setUsername(username: string): void {
  try {
    localStorage.setItem(USERNAME_KEY, username);
  } catch {
    /* ignore */
  }
}

/** Clears the persisted username on sign-out. */
export function clearUsername(): void {
  try {
    localStorage.removeItem(USERNAME_KEY);
  } catch {
    /* ignore */
  }
}
