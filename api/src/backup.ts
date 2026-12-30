import { createHash } from 'crypto';
import fs from 'fs';
import path from 'path';
import zlib from 'zlib';
import { Readable } from 'stream';
import { and, eq, getTableColumns, getTableName, inArray, or, sql } from 'drizzle-orm';
import { getTableConfig } from 'drizzle-orm/pg-core';
import { db } from './db';
import * as schema from './db/schema';
import {
  SETTING_DESCRIPTORS,
  getEffectiveSettingValue,
  invalidateSystemSettingsCache,
  updateSetting,
} from './systemSettings';
import {
  deleteBlobViaProvider,
  openBlobFromProvider,
  resolveFileRepoProvider,
  storeBlobViaProvider,
} from './fileRepoBroker';
import { createSecret, getSecret, listSecretProviders, SECRETS_PROVIDER_UUID } from './secretsProvider';
import {
  EnvelopeSecret,
  SecretEnvelope,
  unwrapSecrets,
  wrapSecrets,
} from './secretEnvelope';

/**
 * Backup / restore service for UNM's own database.
 *
 * Archive format: a gzip-compressed JSON document
 *   { manifest: { format:'unm-backup', schemaVersion, exportedAt, instanceName,
 *                 buildTag, scope, sections:{<key>:{rowCount, tables}} },
 *     data: { <sectionKey>: { <tableName>: [rows…] } } }
 * File extension `.unmbak.gz`. Bytes live either on the local backup volume
 * (`BACKUP_DIR`, docker volume `unm-backups`) or content-addressed in a bound
 * file-repo plugin instance (see fileRepoBroker).
 *
 * TABLE DISCOVERY IS EXCLUSION-BASED — new tables need no registration here:
 * every pgTable in db/schema.ts is discovered at runtime and included in
 * backups by default. What keeps data OUT of archives are the lists below:
 *   - EXCLUDED_TABLES  : never backed up (regenerable / high-volume / instance-local)
 *   - EXCLUDED_COLUMNS : per-table columns dropped from exported rows
 *   - ROW_FILTERS      : per-table row predicates; returning true drops the row
 * Section membership is pattern-based with a SAFE FALLBACK: tables that match
 * no explicit rule land in `liveInventory` (the regenerable tier, only shipped
 * by scope "all") — so an unknown new table is still covered by full backups
 * and visible in the manifest, without ever polluting config/planned scopes.
 *
 * Restore/replication uses a SAFE MERGE: upsert on each table's primary key
 * (discovered via drizzle's getTableConfig), rows absent from the archive are
 * never deleted. `system_settings` is merged through updateSetting() so type
 * validation and onChange hooks still fire; unknown keys are skipped, not fatal.
 */

// ---------------------------------------------------------------------------
// Format constants
// ---------------------------------------------------------------------------

export const BACKUP_FORMAT = 'unm-backup';
/** Bump when the archive layout changes incompatibly — older readers refuse newer archives. */
export const BACKUP_SCHEMA_VERSION = 1;
export const BACKUP_FILE_EXT = '.unmbak.gz';
/** Where local backup bytes live (docker volume `unm-backups` in compose). */
export const BACKUP_DIR: string = process.env.BACKUP_PATH ?? '/data/backups';
const PENDING_DIR = path.join(BACKUP_DIR, '.pending');

// ---------------------------------------------------------------------------
// Sections & presets
// ---------------------------------------------------------------------------

export const SECTION_KEYS = ['identity', 'settings', 'devices', 'documented', 'plans', 'automations', 'radius', 'secrets', 'liveInventory'] as const;
export type SectionKey = (typeof SECTION_KEYS)[number];

/** Presets are just bundles of sections. `secrets` is deliberately in NO preset —
 *  it only ships when the caller opts in explicitly (it requires a passphrase). */
export const PRESETS: Record<string, readonly string[]> = {
  config: ['identity', 'settings', 'devices', 'automations'],
  planned: ['documented', 'plans'],
  all: [...SECTION_KEYS],
};

/** Sections that may cross instance boundaries via replication (no live inventory.
 *  `radius` carries the RADIUS failover state — NAS allowlist, per-user reply
 *  profiles and the revocation list; shared secrets still travel only in the
 *  explicit passphrase-encrypted envelope). */
export const PORTABLE_SECTIONS: readonly SectionKey[] = ['identity', 'settings', 'devices', 'documented', 'plans', 'automations', 'radius'];

// ---------------------------------------------------------------------------
// Exclusion lists — the ONLY place data is kept out of backups.
// ---------------------------------------------------------------------------

/** Tables that NEVER go into any backup or replication export. */
export const EXCLUDED_TABLES: ReadonlySet<string> = new Set([
  // Instance-local credentials / auth state (re-mint / re-register on target)
  'api_tokens',
  'webauthn_credentials',
  // Regenerable plugin discovery cache
  'plugins',
  // High-volume regenerable telemetry & logs
  'telemetry',
  'plugin_logs',
  'firewall_events',
  'dns_query_events',
  'host_states',
  'plugin_metrics',
  'ntp_reference_readings',
  // Ephemeral runtime state
  'share_sessions',
  'config_jobs',
  'notifications',
  // Audit ledgers / separate subsystems
  'certificate_history',
  'repo_files',
  'repo_file_uses',
  // High-volume per-instance RADIUS audit trail (each server logs its own attempts)
  'radpostauth',
  // Instance-local RADIUS credentials — machine-generated per instance; a
  // failover slave must use ITS OWN probe client + DB role, never the peer's.
  'radius_db_credentials',
  'radius_probe_client',
  // This feature's own bookkeeping (instance-local; bytes live elsewhere)
  'backups',
  'replication_targets',
]);

/** Per-table columns dropped from exported rows. Extend as instance-local cache columns appear. */
export const EXCLUDED_COLUMNS: Record<string, string[]> = {};

/** Per-table row filters — return true to drop a row from exports. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export const ROW_FILTERS: Record<string, (row: any) => boolean> = {};

// ---------------------------------------------------------------------------
// Table discovery (runtime introspection of db/schema.ts)
// ---------------------------------------------------------------------------

/** Small stable sets for the config-tier sections; everything else falls back to liveInventory. */
const IDENTITY_TABLES: ReadonlySet<string> = new Set([
  'users',
  'roles',
  'credential_policies',
  'notification_prefs',
  'user_preferences',
]);
const DEVICE_TABLES: ReadonlySet<string> = new Set([
  'sites',
  'network_layers',
  'devices',
  'device_ips',
  // NOTE: `secrets` is NOT here — it has its own section (passphrase-encrypted
  // envelope). Raw ciphertext rows are useless on another instance anyway.
  'device_plugins',
  'device_session_credentials',
  'plugin_settings',
  'device_port_roles',
  'plugin_state',
]);

/** Actions & Schedules (automation engine) — rules, their run audit trail and per-trigger state. */
const AUTOMATION_TABLES: ReadonlySet<string> = new Set([
  'automations',
  'automation_runs',
  'automation_state',
]);

/** The `secrets` section is virtual — no raw table rows, only the envelope. */
const SECRET_TABLES: ReadonlySet<string> = new Set(['secrets']);

/** RADIUS failover state (unm-radius sidecar) — portable so a slave instance
 *  can authenticate EAP-TLS clients identically to the primary. The NAS shared
 *  secrets themselves live in the `secrets` section (envelope); this section
 *  carries only the allowlist rows that REFERENCE them by id. */
const RADIUS_TABLES: ReadonlySet<string> = new Set([
  'radius_nas_clients',
  'radius_user_profiles',
  'revoked_serials',
]);

function sectionForTable(name: string): SectionKey {
  if (IDENTITY_TABLES.has(name)) return 'identity';
  if (name === 'system_settings') return 'settings';
  if (SECRET_TABLES.has(name)) return 'secrets';
  if (RADIUS_TABLES.has(name)) return 'radius';
  if (name.startsWith('documented_')) return 'documented';
  if (name === 'plans' || name === 'plan_steps') return 'plans';
  if (DEVICE_TABLES.has(name)) return 'devices';
  if (AUTOMATION_TABLES.has(name)) return 'automations';
  // Safe fallback: unknown/new tables are treated as regenerable inventory —
  // still covered by scope "all", never polluting config/planned backups.
  return 'liveInventory';
}

/** Restore priority — parents before children; unknown tables sort after all config. */
const RESTORE_ORDER: Record<string, number> = {
  sites: 0,
  network_layers: 1,
  roles: 2,
  users: 3,
  credential_policies: 4,
  // (secrets is ordered below — it imports AFTER the tables that reference it)
  devices: 6,
  device_ips: 7,
  device_plugins: 8,
  plugin_settings: 9,
  device_session_credentials: 10,
  device_port_roles: 11,
  plugin_state: 12,
  // Secrets AFTER all tables that reference them (device_plugins, plan_steps via
  // secretRefs, session credentials) — so on import the references already exist.
  secrets: 13,
  system_settings: 14,
  notification_prefs: 15,
  user_preferences: 16,
  documented_networks: 17,
  documented_hosts: 18,
  documented_host_ips: 19,
  plans: 20,
  plan_steps: 20,
  automations: 22,
  automation_runs: 23,
  automation_state: 24,
};
const RESTORE_ORDER_DEFAULT = 30;

export interface TableMeta {
  /** DB table name (=== schema export key convention). */
  name: string;
  section: SectionKey;
  /** Primary-key column names — house convention: JS key === DB column name. */
  pkColumns: string[];
  /** Natural conflict key for mergeTable (see NATURAL_CONFLICT_KEYS) — when set,
   *  upserts use ON CONFLICT on these columns instead of the surrogate PK. */
  conflictColumns?: string[];
  /** All exported column JS keys (exclusions already removed), in select order. */
  columns: string[];
  /** JS key → DB column name (they differ for e.g. isBuiltin/is_builtin). */
  columnDbNames: Record<string, string>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tableRef: any;
}

/** Tables whose rows are identified by a natural key for replication purposes.
 *  mergeTable upserts them with ON CONFLICT (natural key) instead of the surrogate PK,
 *  so a row deleted+recreated on the source (new UUID, same natural key) converges on
 *  the target — adopting the source's id — instead of violating the table's unique
 *  constraint. Only tables where that mirroring is desired may be listed here; every
 *  listed column must carry a UNIQUE constraint in the DDL. */
const NATURAL_CONFLICT_KEYS: Record<string, string[]> = {
  radius_nas_clients: ['ip'],
  radius_user_profiles: ['serial'],
};

/** The columns that identify a row for merge purposes (natural conflict key when configured, else the PK). */
function mergeKeyColumns(meta: TableMeta): string[] {
  return meta.conflictColumns ?? meta.pkColumns;
}

let discoveredTables: Map<string, TableMeta> | null = null;

/** Discovers every pgTable in the schema (exclusion-based — see file header). */
export function discoverTables(): Map<string, TableMeta> {
  if (discoveredTables) return discoveredTables;
  const out = new Map<string, TableMeta>();
  for (const value of Object.values(schema)) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const t = value as any;
    if (!t || t.constructor?.name !== 'PgTable') continue;
    let name: string;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    let columns: Record<string, any>;
    try {
      name = getTableName(t);
      columns = getTableColumns(t) as Record<string, any>;
    } catch {
      continue; // not a usable table object — skip silently
    }
    if (EXCLUDED_TABLES.has(name)) continue;
    // Primary key: composite PKs declared via the extra-config callback surface in
    // getTableConfig().primaryKeys; single-column inline `.primaryKey()` marks set
    // column.primary instead. Prefer the explicit declaration when present.
    let pkColumns: string[] = [];
    try {
      const cfg = getTableConfig(t);
      const pk = cfg.primaryKeys[0];
      if (pk && Array.isArray(pk.columns) && pk.columns.length > 0) {
        pkColumns = pk.columns.map((c) => String(c.name));
      }
    } catch {
      // Tables without an extra-config callback throw here — fall through to the inline flags.
    }
    if (pkColumns.length === 0) {
      pkColumns = Object.values(columns)
        .filter((c) => c?.primary === true)
        .map((c) => String(c.name));
    }
    if (pkColumns.length === 0) {
      console.warn(`[backup] table "${name}" has no primary key — excluded from backups`);
      continue; // can't merge safely without a conflict target
    }
    const dropped = new Set(EXCLUDED_COLUMNS[name] ?? []);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const columnNames = Object.keys(columns).filter((k) => !dropped.has(k)) as any[];
    const columnDbNames: Record<string, string> = {};
    for (const [jsKey, col] of Object.entries(columns)) columnDbNames[jsKey] = String(col.name);
    // Natural conflict key (NATURAL_CONFLICT_KEYS) — validated against the actual
    // columns; a stale entry must never break discovery, so fall back to PK merge.
    const wantedKeys = NATURAL_CONFLICT_KEYS[name];
    let conflictColumns: string[] | undefined;
    if (wantedKeys) {
      const valid = wantedKeys.filter((c) => columnNames.includes(c));
      if (valid.length === wantedKeys.length) conflictColumns = valid;
      else console.warn(`[backup] table "${name}" natural conflict key references missing columns — falling back to PK merge`);
    }
    out.set(name, { name, section: sectionForTable(name), pkColumns, conflictColumns, columns: columnNames, columnDbNames, tableRef: t });
  }
  discoveredTables = out;
  return out;
}

/** All tables belonging to a section, in deterministic restore order. */
export function tablesInSection(section: SectionKey): TableMeta[] {
  const metas = [...discoverTables().values()].filter((m) => m.section === section);
  metas.sort(
    (a, b) => (RESTORE_ORDER[a.name] ?? RESTORE_ORDER_DEFAULT) - (RESTORE_ORDER[b.name] ?? RESTORE_ORDER_DEFAULT) || a.name.localeCompare(b.name),
  );
  return metas;
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export class BackupError extends Error {
  status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

function assertKnownSections(sections: string[]): void {
  for (const s of sections) {
    if (!SECTION_KEYS.includes(s as SectionKey)) throw new BackupError(`Unknown backup section "${s}"`);
  }
}

/** 'config' | 'planned' | 'all' when the set matches a preset exactly, else 'custom'. */
export function scopeForSections(sections: string[]): string {
  for (const [preset, keys] of Object.entries(PRESETS)) {
    if (keys.length === sections.length && keys.every((k) => sections.includes(k))) return preset;
  }
  return 'custom';
}

// ---------------------------------------------------------------------------
// Archive build / parse
// ---------------------------------------------------------------------------

export interface BackupManifest {
  format: typeof BACKUP_FORMAT;
  schemaVersion: number;
  exportedAt: string;
  instanceName: string;
  buildTag: string;
  scope: string;
  /** True when the archive carries a passphrase-encrypted secrets envelope. */
  secretsEncrypted?: boolean;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  sections: Record<string, { rowCount: number; tables: Record<string, number> }>;
}

export interface BackupArchive {
  manifest: BackupManifest;
  // Table sections map table → row arrays; the virtual `secrets` section maps
  // `envelope` → [SecretEnvelope] and carries a numeric `rowCount` instead.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  data: Record<string, Record<string, any>>;
  /** Public CA chain PEM (root + intermediate, concatenated) — set when the archive includes the `radius`
   *  section and this instance has a bootstrapped CA. A RADIUS failover slave
   *  applies it to its `radiusTrustedCaPem` setting so EAP-TLS validates client
   *  certs issued by the primary's CA (the slave runs no step-ca of its own).
   *  Client certificates chain THROUGH the intermediate, so the chain must be complete. */
  caChainPem?: string | null;
  /** @deprecated Use caChainPem instead. Kept for backward compatibility with older archives. */
  caRootPem?: string | null;
}

/** Loads the rows of every requested section (exclusions applied).
 * `passphrase` is required when the `secrets` section is selected — it encrypts
 * the decrypted credential values into a portable envelope. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function buildBackup(sections: string[], passphrase?: string): Promise<Record<string, Record<string, any>>> {
  assertKnownSections(sections);
  const data: BackupArchive['data'] = {};
  for (const section of sections) {
    if (section === 'secrets') {
      // Virtual section — never raw ciphertext rows (undecryptable elsewhere).
      if (!passphrase) throw new BackupError('The "secrets" section requires a passphrase to encrypt the credentials');
      const rows = await db.select().from(schema.secrets);
      const envelopeSecrets: EnvelopeSecret[] = [];
      for (const r of rows) {
        try {
          const dec = await getSecret(r.id); // decrypted via the owning provider
          envelopeSecrets.push({
            id: r.id,
            label: r.label ?? null,
            type: r.type,
            providerId: r.providerId ?? null,
            userId: r.userId,
            expiresAt: r.expiresAt ?? null,
            interactiveLoginAllowed: r.interactiveLoginAllowed === true,
            fileAccessAllowed: r.fileAccessAllowed === true,
            createdAt: r.createdAt,
            fields: dec.fields,
          });
        } catch (err) {
          // A secret whose provider is offline/undecryptable must not block the
          // whole backup — it is skipped and reported in the manifest.
          console.warn(`[backup] skipping undecryptable secret ${r.id}: ${(err as Error).message}`);
        }
      }
      const envelope = wrapSecrets(envelopeSecrets, passphrase);
      data[section] = { envelope: [envelope], rowCount: envelopeSecrets.length };
      continue;
    }
    const byTable: Record<string, unknown[]> = {};
    let rowCount = 0;
    for (const meta of tablesInSection(section as SectionKey)) {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const rows = (await db.select().from(meta.tableRef as any)) as any[];
      const filter = ROW_FILTERS[meta.name];
      const projected = rows
        .filter((r) => !(filter && filter(r)))
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        .map((r) => {
          const out: Record<string, unknown> = {};
          for (const c of meta.columns) out[c] = r[c];
          return out;
        });
      byTable[meta.name] = projected;
      rowCount += projected.length;
    }
    data[section] = byTable;
  }
  return data;
}

/** Builds a full archive (manifest + data) for the given sections. */
/** Path of the local CA root (read-only mount of the CA volume) — public cert only. */
const LOCAL_CA_ROOT_PATH = '/data/ca/root_ca.crt';
/** Path of the local CA intermediate (read-only mount of the CA volume) — public cert only. */
const LOCAL_CA_INTERMEDIATE_PATH = '/data/ca/intermediate_ca.crt';

/** Reads the local CA chain (root + intermediate) PEM for archives that carry the `radius` section.
 *  Returns null when no CA has bootstrapped yet (fresh install) — a slave then
 *  simply has nothing to trust until the primary's next sync.
 *
 *  The chain is concatenated in order: root first, then intermediate (if present).
 *  Client certificates chain THROUGH the intermediate, so the bundle must carry it
 *  for EAP-TLS validation to succeed on a failover slave. */
function readLocalCaChainPem(): string | null {
  const parts: string[] = [];

  // Read root CA
  try {
    const root = fs.readFileSync(LOCAL_CA_ROOT_PATH, 'utf8').trim();
    if (root.includes('BEGIN CERTIFICATE')) {
      parts.push(root);
    }
  } catch {
    // No CA volume / not bootstrapped — fine
  }

  // Read intermediate CA
  try {
    const intermediate = fs.readFileSync(LOCAL_CA_INTERMEDIATE_PATH, 'utf8').trim();
    if (intermediate.includes('BEGIN CERTIFICATE')) {
      parts.push(intermediate);
    }
  } catch {
    // No intermediate yet (CA not bootstrapped or intermediate not issued) — fine
  }

  return parts.length > 0 ? parts.join('\n') : null;
}

export async function buildArchive(sections: string[], opts: { passphrase?: string } = {}): Promise<BackupArchive> {
  const [instanceName, data] = await Promise.all([getEffectiveSettingValue('instanceName'), buildBackup(sections, opts.passphrase)]);
  const manifestSections: BackupManifest['sections'] = {};
  for (const [section, byTable] of Object.entries(data)) {
    if (section === 'secrets') {
      // Virtual section — rowCount is the number of wrapped secrets.
      manifestSections[section] = { rowCount: Number((byTable as Record<string, unknown>).rowCount ?? 0), tables: {} };
      continue;
    }
    const tables: Record<string, number> = {};
    let rowCount = 0;
    for (const [table, rows] of Object.entries(byTable)) {
      tables[table] = rows.length;
      rowCount += rows.length;
    }
    manifestSections[section] = { rowCount, tables };
  }
  return {
    manifest: {
      format: BACKUP_FORMAT,
      schemaVersion: BACKUP_SCHEMA_VERSION,
      exportedAt: new Date().toISOString(),
      instanceName: typeof instanceName === 'string' ? instanceName : '',
      buildTag: process.env.UNM_BUILD_TAG ?? '',
      scope: scopeForSections(sections),
      secretsEncrypted: Boolean(data.secrets),
      sections: manifestSections,
    },
    data,
    // RADIUS failover: ship the CA trust chain (root + intermediate) alongside the radius section so
    // a slave (no local step-ca) can validate client certs issued by this CA.
    // Client certificates chain THROUGH the intermediate, so the bundle must carry it.
    ...(sections.includes('radius') ? { caChainPem: readLocalCaChainPem() } : {}),
  };
}

/** Gzips an archive and returns the bytes + content identity. */
export function gzipArchive(archive: BackupArchive): { buffer: Buffer; sha256: string; sizeBytes: number } {
  const json = JSON.stringify(archive);
  const buffer = zlib.gzipSync(Buffer.from(json, 'utf8'), { level: 6 });
  const sha256 = createHash('sha256').update(buffer).digest('hex');
  return { buffer, sha256, sizeBytes: buffer.length };
}

/** Gunzips + validates an archive. Throws BackupError on corrupt/foreign/newer archives. */
export function parseArchive(buf: Buffer): BackupArchive {
  let json: string;
  try {
    json = zlib.gunzipSync(buf).toString('utf8');
  } catch {
    throw new BackupError('Not a valid UNM backup (corrupt or not gzip-compressed)');
  }
  let doc: unknown;
  try {
    doc = JSON.parse(json);
  } catch {
    throw new BackupError('Not a valid UNM backup (malformed JSON)');
  }
  const d = doc as Partial<BackupArchive>;
  if (!d || typeof d !== 'object' || !d.manifest || typeof d.manifest !== 'object') {
    throw new BackupError('Not a valid UNM backup (missing manifest)');
  }
  if (d.manifest.format !== BACKUP_FORMAT) throw new BackupError(`Foreign archive format "${String(d.manifest.format)}"`);
  const version = Number((d.manifest as { schemaVersion?: unknown }).schemaVersion ?? 0);
  if (!Number.isFinite(version) || version > BACKUP_SCHEMA_VERSION) {
    throw new BackupError(`Backup was created by a newer UNM version (schema v${version}) — upgrade before restoring`);
  }
  if (!d.data || typeof d.data !== 'object') throw new BackupError('Not a valid UNM backup (missing data)');
  return d as BackupArchive;
}

// ---------------------------------------------------------------------------
// Local volume storage
// ---------------------------------------------------------------------------

export function localBackupPath(id: string): string {
  if (!/^[a-zA-Z0-9-]+$/.test(id)) throw new BackupError('Invalid backup id', 500);
  const resolved = path.resolve(BACKUP_DIR, `${id}${BACKUP_FILE_EXT}`);
  // Containment guard: the joined path must stay inside BACKUP_DIR. The allowlist
  // regex above already forbids separators/`..`, this makes it explicit for auditors.
  if (!resolved.startsWith(path.resolve(BACKUP_DIR) + path.sep)) throw new BackupError('Invalid backup id', 500);
  return resolved;
}

export async function storeLocalBackup(id: string, buffer: Buffer): Promise<void> {
  fs.mkdirSync(BACKUP_DIR, { recursive: true });
  await fs.promises.writeFile(localBackupPath(id), buffer);
}

/** Returns null when the file is missing (deleted out-of-band). */
export async function openLocalBackup(id: string): Promise<Buffer | null> {
  try {
    return await fs.promises.readFile(localBackupPath(id));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw err;
  }
}

export async function deleteLocalBackup(id: string): Promise<void> {
  try {
    await fs.promises.unlink(localBackupPath(id));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
  }
}

// ---------------------------------------------------------------------------
// Pending restore uploads (staged until apply or discard)
// ---------------------------------------------------------------------------

function pendingPath(pendingId: string): string {
  if (!/^[a-zA-Z0-9-]+$/.test(pendingId)) throw new BackupError('Invalid pending id', 500);
  const resolved = path.resolve(PENDING_DIR, `${pendingId}${BACKUP_FILE_EXT}`);
  // Containment guard: the joined path must stay inside PENDING_DIR (see localBackupPath).
  if (!resolved.startsWith(path.resolve(PENDING_DIR) + path.sep)) throw new BackupError('Invalid pending id', 500);
  return resolved;
}

export async function storePendingUpload(pendingId: string, buffer: Buffer): Promise<void> {
  fs.mkdirSync(PENDING_DIR, { recursive: true });
  await fs.promises.writeFile(pendingPath(pendingId), buffer);
}

/** Returns null when the staged file is missing. */
export async function openPendingUpload(pendingId: string): Promise<Buffer | null> {
  try {
    return await fs.promises.readFile(pendingPath(pendingId));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw err;
  }
}

export async function deletePendingUpload(pendingId: string): Promise<void> {
  try {
    await fs.promises.unlink(pendingPath(pendingId));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
  }
}

// ---------------------------------------------------------------------------
// File-repo destination (strict instance binding — see fileRepoBroker)
// ---------------------------------------------------------------------------

/** Structural twin of fileRepoBroker's ProviderRecord (not exported from there). */
export interface FileRepoProvider {
  id: string;
  name: string;
  endpoint: string;
  capabilities: string[];
  lastSeenAt: string | null;
}

/** Resolves the BOUND provider for a repo-backed backup. No fallback to siblings. */
export async function resolveBoundProvider(providerId: string): Promise<FileRepoProvider> {
  const provider = await resolveFileRepoProvider(providerId);
  if (!provider) {
    throw new BackupError(`File-repo instance "${providerId}" is not registered or online — its backup bytes cannot be reached`, 409);
  }
  return provider;
}

export async function storeRepoBackup(provider: FileRepoProvider, buffer: Buffer): Promise<{ sha256: string; sizeBytes: number }> {
  return storeBlobViaProvider(provider, Readable.from(buffer));
}

/** Returns null when the bound instance answers 404 (bytes gone from its volume). */
export async function openRepoBackup(provider: FileRepoProvider, sha256: string): Promise<Buffer | null> {
  const stream = await openBlobFromProvider(provider, sha256);
  if (!stream) return null;
  const chunks: Buffer[] = [];
  for await (const chunk of stream) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  return Buffer.concat(chunks);
}

export async function deleteRepoBackup(provider: FileRepoProvider, sha256: string): Promise<void> {
  await deleteBlobViaProvider(provider, sha256);
}

/**
 * Shared delete path: removes a backup's bytes, then its metadata row
 * (bytes first, row second). Repo source throws BackupError(409) via
 * resolveBoundProvider when the bound instance is gone; a repo row with no
 * providerId is a server error (500).
 */
export async function deleteBackupRow(
  row: Pick<typeof schema.backups.$inferSelect, 'id' | 'source' | 'providerId' | 'sha256'>,
): Promise<void> {
  if (row.source === 'repo') {
    if (!row.providerId) throw new BackupError('Repo backup has no bound provider', 500);
    await deleteRepoBackup(await resolveBoundProvider(row.providerId), row.sha256); // 409 when instance gone
  } else {
    await deleteLocalBackup(row.id);
  }
  await db.delete(schema.backups).where(eq(schema.backups.id, row.id));
}

// ---------------------------------------------------------------------------
// Safe merge engine (shared by restore + replication)
// ---------------------------------------------------------------------------

export interface TableMergeResult {
  table: string;
  created: number;
  updated: number;
  /** Rows skipped (e.g. unknown setting keys). */
  skipped?: number;
}

export interface SectionMergeReport {
  section: string;
  tables: TableMergeResult[];
  warnings: string[];
  /** Set when this section failed and rolled back (only with continueOnSectionError). */
  error?: string;
}

function pkKey(meta: TableMeta, row: Record<string, unknown>): string {
  return mergeKeyColumns(meta).map((c) => String(row[c] ?? '')).join('\u0001');
}

/** Existing key tuples for the given rows (single query for single-col keys, chunked OR-of-ANDs otherwise). */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function existingPkSet(tx: any, meta: TableMeta, rows: Record<string, unknown>[]): Promise<Set<string>> {
  const found = new Set<string>();
  if (rows.length === 0) return found;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const t = meta.tableRef as any;
  const keyCols = mergeKeyColumns(meta);
  if (keyCols.length === 1) {
    const col = keyCols[0];
    const values = [...new Set(rows.map((r) => r[col]))];
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    for (let i = 0; i < values.length; i += 500) {
      const chunk = values.slice(i, i + 500);
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const existing = await tx.select({ [col]: t[col] }).from(t).where(inArray(t[col], chunk as any[]));
      for (const r of existing) found.add(String(r[col]));
    }
    return found; // single-col key: the key IS the value
  }
  const selectObj = Object.fromEntries(keyCols.map((c) => [c, t[c]]));
  for (let i = 0; i < rows.length; i += 200) {
    const chunk = rows.slice(i, i + 200);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const conds: any[] = chunk.map((r) => and(...keyCols.map((c) => eq(t[c], r[c]))));
    const whereClause = conds.length === 1 ? conds[0] : or(...conds);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const existing: any[] = await tx.select(selectObj).from(t).where(whereClause);
    for (const r of existing) found.add(pkKey(meta, r));
  }
  return found;
}

/** Upserts rows on the table's merge key (natural conflict key when configured, else its PK).
 *  Returns created/updated counts. With a natural key, an existing row under a DIFFERENT
 *  surrogate id is updated in place — including adopting the source's id — so the target
 *  converges exactly on the source's rows. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function mergeTable(tx: any, meta: TableMeta, rows: Record<string, unknown>[]): Promise<TableMergeResult> {
  if (rows.length === 0) return { table: meta.name, created: 0, updated: 0 };
  const existing = await existingPkSet(tx, meta, rows);
  let created = 0;
  for (const r of rows) if (!existing.has(pkKey(meta, r))) created += 1;

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const t = meta.tableRef as any;
  // Column names come from our own schema introspection — safe to splice as identifiers.
  // The conflict-target columns are excluded from the SET clause (they already match by
  // definition of the conflict); everything else — including a surrogate PK when the
  // natural key differs — is taken from the incoming row.
  const targetCols = mergeKeyColumns(meta);
  const targetSet = new Set(targetCols);
  const setObj: Record<string, unknown> = {};
  for (const c of meta.columns) if (!targetSet.has(c)) setObj[c] = sql.raw(`excluded."${meta.columnDbNames[c]}"`);
  const target = targetCols.map((c) => t[c]);

  for (let i = 0; i < rows.length; i += 500) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    await tx.insert(t).values(rows.slice(i, i + 500)).onConflictDoUpdate({ target, set: setObj });
  }
  return { table: meta.name, created, updated: rows.length - created };
}

/** Merges system_settings through updateSetting() so validation + onChange hooks fire. */
async function mergeSettings(
  rows: Record<string, unknown>[],
  excludeKeys?: ReadonlySet<string>,
): Promise<{ result: TableMergeResult; warnings: string[] }> {
  const known = new Set(SETTING_DESCRIPTORS.map((d) => d.key));
  let created = 0;
  let updated = 0;
  let skipped = 0;
  const warnings: string[] = [];
  for (const row of rows) {
    const key = String(row['key'] ?? '');
    if (!known.has(key)) {
      skipped += 1;
      warnings.push(`Setting "${key}" no longer exists — skipped`);
      continue;
    }
    if (excludeKeys?.has(key)) {
      skipped += 1; // excluded by the replication target's policy
      continue;
    }
    try {
      await updateSetting(key, row.value ?? '');
      updated += 1;
    } catch (err) {
      skipped += 1;
      warnings.push(`Setting "${key}" rejected: ${(err as Error).message}`);
    }
  }
  invalidateSystemSettingsCache();
  return { result: { table: 'system_settings', created, updated, skipped }, warnings };
}

export interface ApplyOptions {
  /** Sections to apply (default: every section present in the archive). */
  sections?: string[];
  /** Setting keys to skip (replication exclusion policy). */
  excludeSettingKeys?: ReadonlySet<string>;
  /** Keep applying remaining sections when one fails — each failed section rolls back on its own and is reported with `error`. Default false = stop at the first failure. */
  continueOnSectionError?: boolean;
  /** Passphrase for the secrets envelope (required when the archive carries a
   *  `secrets` section that is being applied). Never stored. */
  passphrase?: string;
}

/**
 * Applies an archive with SAFE MERGE semantics — upsert by PK, absent rows
 * untouched. Each section runs in its own transaction (settings merged row-by-row
 * through updateSetting outside a tx). Throws BackupError on unknown sections;
 * per-table failures roll back only their section and re-throw after reporting.
 */
export async function applyArchive(archive: BackupArchive, opts: ApplyOptions = {}): Promise<SectionMergeReport[]> {
  const presentSections = Object.keys(archive.data);
  const wanted = (opts.sections ?? presentSections).filter((s) => presentSections.includes(s));
  assertKnownSections(wanted);

  // Warn (but proceed) on build-tag mismatch — different UNM builds may still be compatible.
  const warnings: string[] = [];
  if (archive.manifest.buildTag && process.env.UNM_BUILD_TAG && archive.manifest.buildTag !== process.env.UNM_BUILD_TAG) {
    warnings.push(`Archive was exported by build "${archive.manifest.buildTag}" (this instance runs "${process.env.UNM_BUILD_TAG}")`);
  }

  // Legacy archives (pre portable-secrets) carried raw CIPHERTEXT secret rows in
  // the devices section — undecryptable on another instance and now skipped. Tell
  // the user their credentials need a fresh backup with the secrets section.
  const legacySecretRows = Array.isArray(archive.data.devices?.secrets) ? (archive.data.devices.secrets as unknown[]).length : 0;
  if (legacySecretRows > 0 && !archive.manifest.secretsEncrypted) {
    warnings.push(`${legacySecretRows} device credential(s) in this archive are encrypted for the source instance only and were NOT imported — create a new backup with the "secrets" section to transfer credentials`);
  }

  const reports: SectionMergeReport[] = [];
  for (const section of wanted) {
    const byTable = archive.data[section] ?? {};
    if (section === 'settings') {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const rows = (byTable['system_settings'] ?? []) as any[];
      const { result, warnings: w } = await mergeSettings(rows, opts.excludeSettingKeys);
      reports.push({ section, tables: [result], warnings: [...warnings, ...w] });
      continue;
    }
    if (section === 'secrets') {
      // Virtual section — passphrase-encrypted envelope, imported via the
      // provider broker (re-encrypted under THIS instance's keys). Not a DB tx:
      // each secret is an independent provider round-trip; failures are reported
      // per-secret in `skipped` so one bad type never blocks the rest.
      const envRows = byTable['envelope'];
      if (!Array.isArray(envRows) || envRows.length === 0) {
        reports.push({ section, tables: [], warnings: ['Archive has an empty secrets envelope'] });
        continue;
      }
      try {
        if (!opts.passphrase) throw new BackupError('Applying the "secrets" section requires the backup passphrase');
        const result = await applySecrets(unwrapSecrets(envRows[0] as SecretEnvelope, opts.passphrase));
        reports.push({ section, tables: [{ table: 'secrets', created: result.imported, updated: 0, skipped: result.skipped }], warnings: result.warnings });
      } catch (err) {
        if (!opts.continueOnSectionError) throw new BackupError(`Section "${section}" failed to apply: ${(err as Error).message}`, 409);
        reports.push({ section, tables: [], warnings: [], error: (err as Error).message });
      }
      continue;
    }
    const report: SectionMergeReport = { section, tables: [], warnings: [] };
    try {
      await db.transaction(async (tx) => {
        for (const meta of tablesInSection(section as SectionKey)) {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          const rows = byTable[meta.name] ?? [];
          if (!Array.isArray(rows)) continue;
          report.tables.push(await mergeTable(tx, meta, rows));
        }
      });
      // RADIUS failover: adopt the peer's CA chain (root + intermediate) as trusted anchors so EAP-TLS
      // validates client certs issued by the primary's CA (this instance may run
      // no step-ca of its own). Client certificates chain THROUGH the intermediate,
      // so the full chain must be present. Only written when it actually changed — the PEM
      // is public, and keeping it in lockstep also follows a primary CA re-key.
      // Support both caChainPem (new) and caRootPem (deprecated, backward compat).
      const caChain = typeof archive.caChainPem === 'string' && archive.caChainPem.includes('BEGIN CERTIFICATE')
        ? archive.caChainPem
        : (typeof archive.caRootPem === 'string' && archive.caRootPem.includes('BEGIN CERTIFICATE') ? archive.caRootPem : null);
      if (section === 'radius' && caChain) {
        const current = String(await getEffectiveSettingValue('radiusTrustedCaPem') ?? '');
        if (current !== caChain) {
          await updateSetting('radiusTrustedCaPem', caChain);
          const certCount = (caChain.match(/BEGIN CERTIFICATE/g) || []).length;
          report.warnings.push(`CA chain (${certCount} cert${certCount > 1 ? 's' : ''}) adopted from the peer — RADIUS now trusts client certs issued by its CA`);
        }
      }
    } catch (err) {
      if (!opts.continueOnSectionError) throw new BackupError(`Section "${section}" failed to apply: ${(err as Error).message}`, 409);
      report.error = (err as Error).message;
    }
    reports.push(report);
  }
  return reports;
}

/**
 * Imports decrypted secrets into THIS instance via the provider broker.
 * Original ids are preserved so device/plan/session references keep working;
 * existing ids are skipped (never overwritten — safe-merge semantics). The
 * source user is mapped to a local user when present, else falls back to admin.
 */
async function applySecrets(secrets: EnvelopeSecret[]): Promise<{ imported: number; skipped: number; warnings: string[] }> {
  const providers = await listSecretProviders();
  // Map the source provider to one that EXISTS on this instance. The built-in
  // secrets-provider has a deterministic UUID (SECRETS_PROVIDER_UUID) and is
  // present in every standard deployment; multi-instance plugins advertise
  // `<uuid>:<instanceId>`. No match → omit the id so the broker falls back to
  // its default resolution (never pass an unknown provider — that would 400).
  const targetProviderId = (sourceId: string | null): string | undefined => {
    if (!sourceId) return undefined;
    const byUuid = providers.find((p) => p.id === sourceId || p.id.startsWith(`${sourceId}:`));
    return byUuid?.id ?? (sourceId === SECRETS_PROVIDER_UUID ? SECRETS_PROVIDER_UUID : undefined);
  };

  // Source user → local user map (identity section is restored before secrets).
  const localUsers = await db.select({ id: schema.users.id, username: schema.users.username }).from(schema.users);
  const adminId = localUsers.find((u) => u.username === 'admin')?.id ?? localUsers[0]?.id;
  if (!adminId) throw new BackupError('No local users exist — restore the identity section first');

  let imported = 0;
  let skipped = 0;
  const warnings: string[] = [];
  for (const s of secrets) {
    try {
      const existing = await db.select({ id: schema.secrets.id }).from(schema.secrets).where(eq(schema.secrets.id, s.id));
      if (existing.length > 0) { skipped += 1; continue; } // safe merge — never overwrite
      const userId = localUsers.find((u) => u.id === s.userId)?.id ?? adminId;
      await createSecret({
        id: s.id, // pin the original id — device/plan/session refs keep working
        type: s.type,
        providerId: targetProviderId(s.providerId),
        fields: s.fields,
        label: s.label ?? undefined,
        expiresAt: s.expiresAt ?? undefined,
        userId,
        interactiveLoginAllowed: s.interactiveLoginAllowed,
        fileAccessAllowed: s.fileAccessAllowed,
      });
      imported += 1;
    } catch (err) {
      skipped += 1;
      warnings.push(`Secret "${s.label ?? s.id}" (${s.type}) not imported: ${(err as Error).message}`);
    }
  }
  return { imported, skipped, warnings };
}

/** Rejects non-portable sections (used by the replication inbound endpoint). */
export function assertPortableSections(sections: string[]): void {
  for (const s of sections) {
    if (!PORTABLE_SECTIONS.includes(s as SectionKey)) {
      throw new BackupError(`Section "${s}" is not portable across instances (live inventory must be regenerated locally)`);
    }
  }
}
