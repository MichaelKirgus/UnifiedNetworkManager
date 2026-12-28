/**
 * The netcup DNS action registry — plan-gated record writes on vendor-managed
 * DNS zones (canonical `dnszone.record.*` intents), served to UNM's plans system.
 *
 * Modules:
 *   - DNS: record add / update / delete on legacy-CCP zones
 *
 * Wire format (legacy CCP `updateDnsRecords`, pinned from acme.sh + aellwein —
 * see docs/superpowers/plans/2026-12-28-dnszone-write-actions.md §1a):
 *   - add    = { id:"", deleterecord:"false", state:"yes", ... }
 *   - delete = { id:<recordId>, deleterecord:"TRUE", ... }
 *   - update = inferred (id set, deleterecord "false") — UNPROVEN on the wire;
 *     the outgoing body is pinned in unit tests and the live canary is deferred
 *     to prod deploy (user ruling Q4). All fields are STRINGS.
 *
 * Conventions:
 *   - Identity consistency: update/delete echo back EXACTLY what the read path
 *     returned for the target record (hostname form included) — the only field
 *     values that change are the ones the caller explicitly provided.
 *   - Content-addressed with vendor-id preference: `vendorRecordId` when the
 *     caller holds it; else (hostname, type[, destination/oldDestination]) —
 *     ambiguous or missing targets are REFUSED with the candidate list, never
 *     guessed.
 *   - Idempotency: add of an identical existing record → applied:false;
 *     update with no changed field → applied:false. Both verified:true.
 *   - Verification: the updateDnsRecords RESPONSE carries the updated records
 *     array — verified:true only when the target state is observed there.
 *   - netcup legacy records have NO per-record TTL (the zone TTL applies) —
 *     the action schemas omit `ttl` (the canonical superset keeps it for
 *     future vendors that support it), and execute REFUSES a provided ttl
 *     instead of silently dropping it.
 *   - One record operation per execute (user ruling Q5): multi-record changes
 *     are multiple plan steps; legacy offers no staging to promise atomicity.
 *   - Writes are refused for zones outside the configured `domains` option —
 *     the plugin never blind-writes a zone it does not ingest.
 */

import { ActionDescriptor, ActionResult, createRegistry, isTransientTransportError } from '@unm/plugin-sdk';
import type { InputSchema } from '@unm/plugin-sdk';
import type { NetcupDnsClient, RecordData, DnsRecordOp } from './client/netcupDnsClient';
import { NetcupDnsApiError } from './client/netcupDnsClient';

/** Executor context for one /config step — the client is created per dispatch. */
export interface NetcupDnsActionContext {
  client: NetcupDnsClient;
  /** Effective plugin settings (defaults ⊕ per-device overrides). */
  settings: Record<string, unknown>;
  /** Parsed `domains` option — the zones this plugin ingests (write guard). */
  domains: string[];
}

export function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * Classifies a failure into an ActionResult. NetcupDnsApiError means the API
 * ANSWERED: 'auth'/'notfound' are final, 'transient' is retryable. Anything
 * else is transport-level → retryable when the SDK says so.
 */
function failureResult(err: unknown): ActionResult {
  if (err instanceof NetcupDnsApiError) {
    return { success: false, error: err.message, ...(err.kind === 'transient' ? { retryable: true } : {}) };
  }
  return { success: false, error: errMsg(err), ...(isTransientTransportError(err) ? { retryable: true } : {}) };
}

// --- Target resolution ------------------------------------------------------------------

/** Normalized host for matching: trimmed, lowercased, trailing dot stripped. */
function normHost(h: unknown): string {
  return String(h ?? '').trim().toLowerCase().replace(/\.$/, '');
}
function normType(t: unknown): string {
  return String(t ?? '').trim().toUpperCase();
}
function optStr(v: unknown): string {
  return typeof v === 'string' ? v.trim() : '';
}

type ResolveResult = { ok: true; record: RecordData } | { ok: false; error: string };

/**
 * Locates the target record among the zone's current records. Prefers the
 * vendor id when provided; else content-addresses by (hostname, type), with
 * `disambiguator` (destination for delete, oldDestination for update)
 * narrowing same-triple candidates. Ambiguous/missing → refuse with the
 * candidate list — never guess.
 */
function resolveTarget(records: RecordData[], input: Record<string, unknown>, domain: string, disambiguator: string): ResolveResult {
  const vendorId = optStr(input['vendorRecordId']);
  if (vendorId) {
    const byId = records.filter((r) => r.id === vendorId);
    if (byId.length === 0) {
      return { ok: false, error: `No record with vendor id "${vendorId}" in zone ${domain} — the record may be gone; re-read the zone.` };
    }
    return { ok: true, record: byId[0] };
  }
  const hostname = normHost(input['hostname']);
  const type = normType(input['type']);
  let candidates = records.filter((r) => normHost(r.hostname) === hostname && normType(r.type) === type);
  if (disambiguator) {
    candidates = candidates.filter((r) => r.destination.trim() === disambiguator);
  }
  if (candidates.length === 0) {
    return { ok: false, error: `No ${type} record for "${hostname}" in zone ${domain}.` };
  }
  if (candidates.length > 1) {
    const dests = candidates.map((r) => r.destination).join(', ');
    return {
      ok: false,
      error: `${candidates.length} ${type} records for "${hostname}" in zone ${domain} (${dests}) — ambiguous; provide ${
        disambiguator === '' ? 'a destination' : 'the exact destination'
      } or vendorRecordId.`,
    };
  }
  return { ok: true, record: candidates[0] };
}

/** Login → run → logout (logout always runs, even on failure). */
async function withSession<T>(
  ctx: NetcupDnsActionContext,
  fn: (client: NetcupDnsClient, sessionId: string) => Promise<T>,
): Promise<T> {
  const sessionId = await ctx.client.login();
  try {
    return await fn(ctx.client, sessionId);
  } finally {
    await ctx.client.logout(sessionId);
  }
}

/** Shared guards: configured-zone check + the no-per-record-TTL refusal. */
function guardInput(ctx: NetcupDnsActionContext, input: Record<string, unknown>, checkTtl: boolean): string | null {
  const domain = normHost(input['domain']);
  if (!domain || !ctx.domains.includes(domain)) {
    return `Zone "${String(input['domain'] ?? '')}" is not in the plugin's configured domains (option "domains") — refusing a blind write.`;
  }
  if (checkTtl && input['ttl'] != null) {
    return 'netcup legacy records have no per-record TTL (the zone TTL applies) — omit ttl.';
  }
  return null;
}

// --- dnszone.record.add -------------------------------------------------------------------

const DNSZONE_RECORD_ADD_SCHEMA: InputSchema = {
  domain: { type: 'string', required: true, minLength: 1, maxLength: 255, description: 'Zone (apex) that owns the record — must be one of the plugin\'s configured domains.' },
  hostname: { type: 'string', required: true, minLength: 1, maxLength: 255, description: 'Record host — use the same form the zone\'s existing records use (the vendor read path returns it verbatim).' },
  type: { type: 'string', required: true, minLength: 1, maxLength: 16, description: 'Record type (A, AAAA, CNAME, MX, TXT, PTR, SPF, SRV, ...).' },
  destination: { type: 'string', required: true, minLength: 1, maxLength: 2048, description: 'Record value (rdata).' },
  priority: { type: 'number', required: false, min: 0, max: 65535, description: 'Record priority (MX/SRV). Omit for types without a priority.' },
};

const dnszoneRecordAddAction: ActionDescriptor<NetcupDnsActionContext> = {
  id: 'dnszone.record.add',
  label: 'Add DNS zone record',
  description: 'Adds one record to a netcup DNS zone (immediate — legacy CCP has no staging). Idempotent: an identical record already present is a no-op. Verified against the returned records array.',
  module: 'DNS',
  riskLevel: 'write' as const,
  deviceCount: 1 as const,
  requiredPermission: 'dnszone:write',
  inputSchema: DNSZONE_RECORD_ADD_SCHEMA,
  async execute(ctx, input) {
    const guard = guardInput(ctx, input, true);
    if (guard) return { success: false, error: guard };
    const domain = normHost(input['domain']);
    const hostname = String(input['hostname'] ?? '').trim();
    const type = normType(input['type']);
    const destination = String(input['destination'] ?? '').trim();
    const priority = input['priority'] != null ? String(Math.trunc(Number(input['priority']))) : '';
    try {
      return await withSession(ctx, async (client, sid) => {
        const records = await client.infoDnsRecords(sid, domain);
        // Idempotency: an identical record already exists → skip, never duplicate.
        const twin = records.find(
          (r) => normHost(r.hostname) === normHost(hostname) && normType(r.type) === type && r.destination.trim() === destination,
        );
        if (twin) {
          return { success: true, applied: false, verified: true, details: { skipped: 'already-exists', recordId: twin.id } };
        }
        // Wire shape pinned from acme.sh: add = id:"" + deleterecord:"false" + state:"yes".
        const op: DnsRecordOp = { id: '', hostname, type, priority, destination, deleterecord: 'false', state: 'yes' };
        const after = await client.updateDnsRecords(sid, domain, [op]);
        const written = after.find(
          (r) => normHost(r.hostname) === normHost(hostname) && normType(r.type) === type && r.destination.trim() === destination,
        );
        return {
          success: true,
          applied: true,
          verified: !!written,
          details: {
            recordId: written?.id ?? null,
            ...(written ? {} : { note: 'write answered success but the returned records do not include the new record — verify in the netcup CCP' }),
          },
        };
      });
    } catch (err) {
      return failureResult(err);
    }
  },
};

// --- dnszone.record.update ------------------------------------------------------------------

const DNSZONE_RECORD_UPDATE_SCHEMA: InputSchema = {
  domain: { type: 'string', required: true, minLength: 1, maxLength: 255, description: 'Zone that owns the record.' },
  hostname: { type: 'string', required: true, minLength: 1, maxLength: 255, description: 'Record host (as the vendor read path returns it).' },
  type: { type: 'string', required: true, minLength: 1, maxLength: 16, description: 'Record type.' },
  vendorRecordId: { type: 'string', required: false, maxLength: 64, description: 'Optional — vendor record id when known; preferred identity.' },
  oldDestination: { type: 'string', required: false, maxLength: 2048, description: 'Optional — the current value; disambiguates when several records share (hostname, type).' },
  destination: { type: 'string', required: false, minLength: 1, maxLength: 2048, description: 'New value (rdata). Omit to leave the value unchanged.' },
  priority: { type: 'number', required: false, min: 0, max: 65535, description: 'New priority. Omit to leave it unchanged.' },
};

const dnszoneRecordUpdateAction: ActionDescriptor<NetcupDnsActionContext> = {
  id: 'dnszone.record.update',
  label: 'Update DNS zone record',
  description: 'Partially updates one record in a netcup DNS zone — only destination/priority are written, and only when provided (absent-fields-not-written). hostname/type are identity (echoed from the read path; a rename is delete+add). Identity: vendorRecordId when known, else (hostname, type[, oldDestination]); ambiguous targets are refused. Verified against the returned records array.',
  module: 'DNS',
  riskLevel: 'write' as const,
  deviceCount: 1 as const,
  requiredPermission: 'dnszone:write',
  inputSchema: DNSZONE_RECORD_UPDATE_SCHEMA,
  async execute(ctx, input) {
    const guard = guardInput(ctx, input, true);
    if (guard) return { success: false, error: guard };
    const domain = normHost(input['domain']);
    try {
      return await withSession(ctx, async (client, sid) => {
        const records = await client.infoDnsRecords(sid, domain);
        const resolved = resolveTarget(records, input, domain, optStr(input['oldDestination']));
        if (!resolved.ok) return { success: false, error: resolved.error };
        const cur = resolved.record;
        // hostname/type are IDENTITY (schema-required, matched by resolveTarget)
        // — they always echo the READ form; a rename is delete+add, two steps.
        // Only destination/priority change, and ONLY when explicitly provided
        // (absent-fields-not-written).
        const newDest = optStr(input['destination']) !== '' ? optStr(input['destination']) : cur.destination;
        const newPriority = input['priority'] != null ? String(Math.trunc(Number(input['priority']))) : cur.priority;
        const changed = newDest !== cur.destination || newPriority !== cur.priority;
        if (!changed) {
          return { success: true, applied: false, verified: true, details: { skipped: 'no-changes', recordId: cur.id } };
        }
        const op: DnsRecordOp = {
          id: cur.id,
          hostname: cur.hostname,
          type: cur.type,
          priority: newPriority,
          destination: newDest,
          deleterecord: 'false',
          state: cur.state !== '' ? cur.state : 'yes',
        };
        const after = await client.updateDnsRecords(sid, domain, [op]);
        const written = after.find((r) => r.id === cur.id);
        const verified =
          !!written &&
          written.destination.trim() === newDest &&
          written.priority === newPriority;
        return {
          success: true,
          applied: true,
          verified,
          details: {
            recordId: cur.id,
            ...(verified ? {} : { note: 'write answered success but the returned record does not match — verify in the netcup CCP' }),
          },
        };
      });
    } catch (err) {
      return failureResult(err);
    }
  },
};

// --- dnszone.record.delete -------------------------------------------------------------------

const DNSZONE_RECORD_DELETE_SCHEMA: InputSchema = {
  domain: { type: 'string', required: true, minLength: 1, maxLength: 255, description: 'Zone that owns the record.' },
  hostname: { type: 'string', required: true, minLength: 1, maxLength: 255, description: 'Record host (as the vendor read path returns it).' },
  type: { type: 'string', required: true, minLength: 1, maxLength: 16, description: 'Record type.' },
  vendorRecordId: { type: 'string', required: false, maxLength: 64, description: 'Optional — vendor record id when known; preferred identity.' },
  destination: { type: 'string', required: false, maxLength: 2048, description: 'Optional — disambiguates when several records share (hostname, type).' },
};

const dnszoneRecordDeleteAction: ActionDescriptor<NetcupDnsActionContext> = {
  id: 'dnszone.record.delete',
  label: 'Delete DNS zone record',
  description: 'Deletes one record from a netcup DNS zone (immediate, DANGEROUS — public DNS). Ambiguous targets are refused with the candidate list. Verified against the returned records array (the record must be gone).',
  module: 'DNS',
  riskLevel: 'dangerous' as const,
  deviceCount: 1 as const,
  requiredPermission: 'dnszone:dnszone.record.delete',
  inputSchema: DNSZONE_RECORD_DELETE_SCHEMA,
  async execute(ctx, input) {
    const guard = guardInput(ctx, input, false);
    if (guard) return { success: false, error: guard };
    const domain = normHost(input['domain']);
    try {
      return await withSession(ctx, async (client, sid) => {
        const records = await client.infoDnsRecords(sid, domain);
        // Delete disambiguates by the CURRENT destination (delete schema field).
        const resolved = resolveTarget(records, input, domain, optStr(input['destination']));
        if (!resolved.ok) return { success: false, error: resolved.error };
        const cur = resolved.record;
        // Wire shape pinned from acme.sh: delete = id:<recordId> + deleterecord:"TRUE";
        // the other fields echo the read record verbatim (identity consistency).
        const op: DnsRecordOp = {
          id: cur.id,
          hostname: cur.hostname,
          type: cur.type,
          priority: cur.priority,
          destination: cur.destination,
          deleterecord: 'TRUE',
          state: cur.state !== '' ? cur.state : 'yes',
        };
        const after = await client.updateDnsRecords(sid, domain, [op]);
        const stillThere = after.find((r) => r.id === cur.id);
        return {
          success: true,
          applied: true,
          verified: !stillThere,
          details: {
            recordId: cur.id,
            ...(stillThere ? { note: 'delete answered success but the record still appears in the returned list — verify in the netcup CCP' } : {}),
          },
        };
      });
    } catch (err) {
      return failureResult(err);
    }
  },
};

export const registry = createRegistry<NetcupDnsActionContext>(
  [dnszoneRecordAddAction, dnszoneRecordUpdateAction, dnszoneRecordDeleteAction],
  { permissionPrefix: 'dnszone' },
);
