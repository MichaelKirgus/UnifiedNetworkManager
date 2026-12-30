import { and, asc, eq, inArray } from 'drizzle-orm';
import { v4 as uuidv4 } from 'uuid';
import { db } from './db';
import * as schema from './db/schema';
import {
  CredentialSlotDescriptor,
  ExtraCredentials,
  parseExtraCredentials,
} from './types/credentialSlots';
import { validateExtraCredentials } from './utils/credentialBinding';

/**
 * Application ↔ plugin binding broker.
 *
 * `application_plugins` mirrors `device_plugins` but keyed to an application
 * row: which plugin (e.g. nginxproxymanager) attaches to which application and
 * which secret supplies its credentials. Each binding carries its own
 * credential source. Bindings are durable identity — they survive the
 * application going STALE (the spec's whole point), so no status gating here.
 *
 * No primary/order logic (F2 dormant): rows keep the table defaults
 * (isPrimary=false, order=0) and the broker never reads or writes them.
 *
 * Error mapping: binding-lifecycle errors are ApplicationBindingError; slot
 * validation errors surface as AssignmentError from the shared
 * utils/credentialBinding validator. Both carry `.status` for routes.
 */

type PluginRow = typeof schema.plugins.$inferSelect;
type SecretRow = typeof schema.secrets.$inferSelect;

/** Error carrying an HTTP status so routes can map it directly. */
export class ApplicationBindingError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

/** One per-application plugin binding (row shape, minus dormant isPrimary/order). */
export interface ApplicationPluginBinding {
  id: string;
  applicationId: string;
  pluginId: string;
  /** Credential source for this binding (null = no credentials). */
  secretId: string | null;
  /** Bound extra credential slots: slot name → secrets.id. */
  extraCredentials: ExtraCredentials;
  createdAt: string;
}

/** Binding enriched with plugin identity + resolved credential labels for the UI. */
export interface SerializedApplicationPluginBinding extends ApplicationPluginBinding {
  pluginName: string | null;
  secretLabel: string | null;
  /** The plugin's declared credential slots with their bound state for display. */
  slots: { name: string; secretLabel: string | null; bound: boolean }[];
}

async function assertApplication(applicationId: string): Promise<void> {
  const application = await db.query.applications.findFirst({
    where: (applications, { eq }) => eq(applications.id, applicationId),
  });
  if (!application) throw new ApplicationBindingError(404, 'Application not found');
}

async function assertPlugin(pluginId: string): Promise<void> {
  const plugin = await db.query.plugins.findFirst({
    where: (plugins, { eq }) => eq(plugins.id, pluginId),
  });
  if (!plugin) throw new ApplicationBindingError(404, 'Referenced plugin not found');
}

async function findBinding(applicationId: string, pluginId: string) {
  return db.query.applicationPlugins.findFirst({
    where: and(
      eq(schema.applicationPlugins.applicationId, applicationId),
      eq(schema.applicationPlugins.pluginId, pluginId)
    ),
  });
}

/** Maps a raw row to the public binding shape (parses extraCredentials). */
function toBinding(row: typeof schema.applicationPlugins.$inferSelect): ApplicationPluginBinding {
  return {
    id: row.id,
    applicationId: row.applicationId,
    pluginId: row.pluginId,
    secretId: row.secretId,
    extraCredentials: parseExtraCredentials(row.extraCredentials),
    createdAt: row.createdAt,
  };
}

/** Parses a plugin's declared credential slots (malformed cache → []). */
function parseSlotDescriptors(plugin: PluginRow | undefined): CredentialSlotDescriptor[] {
  if (!plugin?.credentialSlots) return [];
  try {
    const declared = JSON.parse(plugin.credentialSlots) as CredentialSlotDescriptor[];
    return Array.isArray(declared) ? declared : [];
  } catch {
    /* malformed cache — no slot chips */
    return [];
  }
}

/**
 * Pure assembly of one enriched binding view. `plugin`/`secret` may be
 * undefined (deleted plugin / unresolvable secret) — the view nulls their
 * labels. A slot chip's label resolves only against the passed `secret` row;
 * the chip's `bound` flag is the UI's source of truth.
 */
export function buildBindingView(
  binding: ApplicationPluginBinding,
  plugin: PluginRow | undefined,
  secret: SecretRow | undefined,
  slotDescriptors: CredentialSlotDescriptor[]
): SerializedApplicationPluginBinding {
  return {
    ...binding,
    pluginName: plugin?.name ?? null,
    secretLabel: secret ? (secret.label ?? null) : null,
    slots: slotDescriptors.map((slot) => {
      const boundId = binding.extraCredentials[slot.name] ?? null;
      const boundSecret = boundId !== null && boundId === secret?.id ? secret : undefined;
      return {
        name: slot.name,
        secretLabel: boundSecret ? (boundSecret.label ?? null) : null,
        bound: boundId !== null,
      };
    }),
  };
}

/** All bindings for an application, enriched for the UI. */
export async function listBindings(applicationId: string): Promise<SerializedApplicationPluginBinding[]> {
  await assertApplication(applicationId);
  const rows = await db.query.applicationPlugins.findMany({
    where: eq(schema.applicationPlugins.applicationId, applicationId),
    orderBy: [asc(schema.applicationPlugins.createdAt)],
  });
  if (rows.length === 0) return [];

  const bindings = rows.map(toBinding);
  const pluginIds = Array.from(new Set(bindings.map((b) => b.pluginId)));
  // Resolve each binding's primary secret in one query. (The brief's
  // buildBindingView signature takes a single secret, so slot chips report
  // `bound` from the slot map; a chip's label resolves only against the primary.)
  const secretIds = new Set<string>();
  for (const b of bindings) {
    if (b.secretId) secretIds.add(b.secretId);
  }

  const [plugins, secrets] = await Promise.all([
    db.query.plugins.findMany({ where: inArray(schema.plugins.id, pluginIds) }),
    secretIds.size > 0
      ? db.query.secrets.findMany({ where: inArray(schema.secrets.id, Array.from(secretIds)) })
      : [],
  ]);

  return bindings.map((b) => {
    const plugin = plugins.find((p) => p.id === b.pluginId);
    const secret = secrets.find((s) => s.id === b.secretId);
    return buildBindingView(b, plugin, secret, parseSlotDescriptors(plugin));
  });
}

/**
 * Adds a plugin binding to an application.
 * - Duplicate (application, plugin) → 409.
 * - Slot validation delegates to the shared validateExtraCredentials.
 * - No primary/order logic (F2 dormant): rows keep table defaults.
 */
export async function addBinding(
  applicationId: string,
  pluginId: string,
  input: { secretId?: string | null; extraCredentials?: Record<string, string | null> } = {}
): Promise<ApplicationPluginBinding> {
  await assertApplication(applicationId);
  await assertPlugin(pluginId);

  // '' and null are both the no-credentials sentinel (mirrors updateBinding):
  // an empty string must never reach the column or trigger a secret lookup.
  const secretId = input.secretId || null;
  if (secretId) {
    const secret = await db.query.secrets.findFirst({
      where: (secrets, { eq }) => eq(secrets.id, secretId),
    });
    if (!secret) throw new ApplicationBindingError(404, 'Referenced credentials not found');
  }

  const extraCredentials = await validateExtraCredentials(pluginId, input.extraCredentials);

  const existing = await findBinding(applicationId, pluginId);
  if (existing) throw new ApplicationBindingError(409, 'Plugin is already bound to this application');

  const now = new Date().toISOString();
  const extraJson = Object.keys(extraCredentials).length > 0 ? JSON.stringify(extraCredentials) : '{}';
  await db.insert(schema.applicationPlugins).values({
    id: uuidv4(),
    applicationId,
    pluginId,
    secretId,
    extraCredentials: extraJson,
    createdAt: now,
  });

  return toBinding((await findBinding(applicationId, pluginId))!);
}

/**
 * Updates an existing binding's credential source.
 * - `secretId` may be set to a new value or null (clear credentials).
 * - Slot validation delegates to the shared validateExtraCredentials.
 * Omitted fields are unchanged; a call with no fields is a no-op update.
 */
export async function updateBinding(
  applicationId: string,
  pluginId: string,
  input: { secretId?: string | null; extraCredentials?: Record<string, string | null> }
): Promise<ApplicationPluginBinding> {
  await assertApplication(applicationId);
  const binding = await findBinding(applicationId, pluginId);
  if (!binding) throw new ApplicationBindingError(404, 'Plugin is not bound to this application');

  // Validate secret reference when provided.
  let newSecretId: string | null | undefined;
  if (input.secretId !== undefined) {
    if (input.secretId === null || input.secretId === '') {
      newSecretId = null;
    } else {
      // Capture to a local — closure over a narrowed prop loses narrowing.
      const secretId: string = input.secretId;
      const secret = await db.query.secrets.findFirst({
        where: (secrets, { eq }) => eq(secrets.id, secretId),
      });
      if (!secret) throw new ApplicationBindingError(404, 'Referenced credentials not found');
      newSecretId = secretId;
    }
  }

  // Extra credential slots: validated against the plugin's declared slots.
  // Omitted = unchanged; provided = full replacement of the slot map.
  let newExtraJson: string | undefined;
  if (input.extraCredentials !== undefined) {
    const extra = await validateExtraCredentials(pluginId, input.extraCredentials);
    newExtraJson = Object.keys(extra).length > 0 ? JSON.stringify(extra) : '{}';
  }

  const updates: Partial<typeof schema.applicationPlugins.$inferInsert> = {};
  if (newSecretId !== undefined) updates.secretId = newSecretId;
  if (newExtraJson !== undefined) updates.extraCredentials = newExtraJson;

  if (Object.keys(updates).length > 0) {
    await db.update(schema.applicationPlugins)
      .set(updates)
      .where(eq(schema.applicationPlugins.id, binding.id));
  }

  return toBinding((await findBinding(applicationId, pluginId))!);
}

/** Removes a plugin binding from an application. */
export async function removeBinding(applicationId: string, pluginId: string): Promise<void> {
  await assertApplication(applicationId);
  const binding = await findBinding(applicationId, pluginId);
  if (!binding) throw new ApplicationBindingError(404, 'Plugin is not bound to this application');

  await db.delete(schema.applicationPlugins).where(eq(schema.applicationPlugins.id, binding.id));
}