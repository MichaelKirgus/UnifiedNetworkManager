/**
 * Shared credential-slot validation for plugin bindings.
 *
 * Extracted verbatim from devicePlugins.ts so the device assignment broker and
 * the application binding broker (applicationPlugins.ts) validate
 * extra-credentials maps against a plugin's declared slots identically.
 */
import { db } from '../db';
import {
  CredentialSlotDescriptor,
  ExtraCredentials,
  slotAcceptsType,
} from '../types/credentialSlots';

/** Error carrying an HTTP status so routes can map it directly. */
export class AssignmentError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

/**
 * Validates a proposed extra-credentials map against the plugin's declared
 * slots. Throws AssignmentError(400) on unknown slot names or secret-type
 * mismatches; returns the validated map (empty object when nothing bound).
 */
export async function validateExtraCredentials(
  pluginId: string,
  input: Record<string, string | null> | undefined
): Promise<ExtraCredentials> {
  if (!input || Object.keys(input).length === 0) return {};

  const plugin = await db.query.plugins.findFirst({
    where: (plugins, { eq }) => eq(plugins.id, pluginId),
  });
  let slots: CredentialSlotDescriptor[] = [];
  if (plugin?.credentialSlots) {
    try {
      const parsed = JSON.parse(plugin.credentialSlots);
      if (Array.isArray(parsed)) slots = parsed as CredentialSlotDescriptor[];
    } catch {
      /* malformed cache — treat as no slots */
    }
  }

  const out: ExtraCredentials = {};
  for (const [name, secretId] of Object.entries(input)) {
    if (!secretId) continue; // explicit null/empty clears the slot
    const slot = slots.find((s) => s.name === name);
    if (!slot) {
      throw new AssignmentError(400, `Plugin does not declare a credential slot named "${name}"`);
    }
    const secret = await db.query.secrets.findFirst({
      where: (secrets, { eq }) => eq(secrets.id, secretId),
    });
    if (!secret) throw new AssignmentError(404, `Referenced credentials for slot "${name}" not found`);
    if (!slotAcceptsType(slot, secret.type)) {
      const allowed = (Array.isArray(slot.secretTypes) && slot.secretTypes.length > 0 ? slot.secretTypes : [slot.secretType]).join(' | ');
      throw new AssignmentError(
        400,
        `Credential slot "${name}" requires a secret of type ${allowed}, but the selected secret is of type "${secret.type}"`
      );
    }
    out[name] = secretId;
  }
  return out;
}