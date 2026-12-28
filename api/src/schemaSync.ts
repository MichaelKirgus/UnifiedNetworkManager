/**
 * Additive schema sync for EXISTING deployments (runs in the API image on every boot).
 *
 * WHY THIS EXISTS
 * ---------------
 * `drizzle-kit push` cannot run unattended against a database that holds objects which are
 * deliberately NOT declared in src/db/schema.ts — raw-SQL tables such as radacct /
 * radius_monitor_state and the monthly flow-aggregation partition children. Whenever the
 * schema gains new items at the same time those "missing" objects exist, drizzle-kit's
 * rename-detection demands an interactive prompt; without a TTY it ABORTS before applying
 * anything — yet still exits 0. The result was silent no-ops on every image-tag upgrade:
 * new tables (notification_*, security_events, threat_iocs, …) never appeared in production.
 *
 * HOW THIS WORKS
 * --------------
 * Instead of asking drizzle-kit to diff the live database, we ask it for the canonical DDL
 * of the CURRENT code (`drizzle-kit generate` into a throwaway dir — no DB connection needed),
 * then apply only the ADDITIVE parts against the live schema:
 *
 *   1. tables declared in src/db/schema.ts that do not exist yet → CREATE TABLE (verbatim)
 *   2. columns of existing tables that are missing            → ALTER TABLE … ADD COLUMN IF NOT EXISTS
 *   3. indexes                                                → CREATE [UNIQUE] INDEX, only when absent (catalog pre-check),
 *      each with start/done progress logs so long builds are visible in container output
 *   4. foreign keys                                           → applied only when the constraint is absent and both tables exist
 *
 * Safety properties:
 *   - NEVER drops or alters existing tables/columns/indexes — data loss is impossible by construction.
 *   - Objects that live only in the database (radacct, flow partition children, …) are invisible
 *     to this logic, so the interactive-prompt trap cannot trigger.
 *   - Every statement is idempotent; a per-statement try/catch means one failure never blocks
 *     the rest. The caller serializes concurrent boots with an advisory lock.
 *
 * Structural changes (dropping/renaming columns or tables) are intentionally NOT applied —
 * those remain manual DDL, exactly as before.
 */

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Pool } from 'pg';

/** One parsed CREATE TABLE unit: the verbatim DDL plus its column definitions. */
export interface ParsedTable {
  name: string;
  ddl: string;
  /** Raw per-column definitions, e.g. `"ownerId" text` or `"audience" text DEFAULT '{"type":"all"}' not null`. */
  columns: string[];
}

/** One parsed index statement. */
export interface ParsedIndex {
  name: string;
  table: string;
  unique: boolean;
  ddl: string;
}

/** One parsed foreign-key constraint statement (drizzle emits these as ALTER TABLE … ADD CONSTRAINT). */
export interface ParsedForeignKey {
  constraintName: string;
  table: string;
  ddl: string;
}

export interface ParsedSchema {
  tables: ParsedTable[];
  indexes: ParsedIndex[];
  foreignKeys: ParsedForeignKey[];
}

/** Result of one additive sync pass — logged by the caller. */
export interface SyncSummary {
  createdTables: string[];
  addedColumns: Array<{ table: string; column: string }>;
  /** Indexes NEWLY CREATED in this pass (pre-existing ones are skipped via a catalog check). */
  ensuredIndexes: number;
  appliedForeignKeys: number;
  errors: string[];
}

const GENERATE_TIMEOUT_MS = 60_000;
/** Progress-tick interval for long DDL statements (cosmetic log cadence only). */
const PROGRESS_TICK_MS = 30_000;

/**
 * Logs start / completion (with duration) around one DDL statement, ticking every
 * PROGRESS_TICK_MS while it runs — so a multi-minute index build on a big table is
 * visible in the container logs instead of looking like a hung boot.
 */
async function withProgress<T>(label: string, fn: () => Promise<T>): Promise<T> {
  const startedAt = Date.now();
  console.log(`[api] schema sync: ${label}…`);
  const tick = setInterval(() => {
    console.log(`[api] schema sync: ${label} — still running (${Math.round((Date.now() - startedAt) / 1000)}s)`);
  }, PROGRESS_TICK_MS);
  tick.unref();
  try {
    const result = await fn();
    console.log(`[api] schema sync: ${label} — done in ${((Date.now() - startedAt) / 1000).toFixed(1)}s`);
    return result;
  } finally {
    clearInterval(tick);
  }
}

/**
 * Runs `drizzle-kit generate` against src/db/schema.ts into a fresh temp dir and returns the
 * generated SQL. No database connection is required — this is pure schema → DDL rendering, so
 * it always reflects the code currently running in this image.
 */
export async function generateSchemaDdl(bin: string): Promise<string> {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-schema-sync-'));
  try {
    await new Promise<void>((resolve, reject) => {
      const args = [bin, 'generate', '--name', 'sync-probe', '--dialect', 'postgresql', '--schema', './src/db/schema.ts', '--out', outDir];
      const child = spawn(process.execPath, args, { cwd: process.cwd(), stdio: ['ignore', 'pipe', 'pipe'] });
      let output = '';
      const append = (chunk: Buffer) => { output += chunk.toString('utf8'); };
      child.stdout.on('data', append);
      child.stderr.on('data', append);
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error(`drizzle-kit generate timed out after ${GENERATE_TIMEOUT_MS / 1000}s`));
      }, GENERATE_TIMEOUT_MS);
      child.on('error', (err) => { clearTimeout(timer); reject(err); });
      child.on('close', (code) => {
        clearTimeout(timer);
        if (code === 0) resolve();
        else reject(new Error(`drizzle-kit generate exited with code ${code}: ${output.slice(-500)}`));
      });
    });
    const files = fs.readdirSync(outDir).filter((f) => f.endsWith('.sql'));
    if (files.length === 0) throw new Error('drizzle-kit generate produced no SQL file');
    return fs.readFileSync(path.join(outDir, files[0]), 'utf8');
  } finally {
    try { fs.rmSync(outDir, { recursive: true, force: true }); } catch { /* best-effort cleanup */ }
  }
}

// --- DDL render cache ---------------------------------------------------------
//
// generateSchemaDdl() spawns the drizzle-kit CLI (measured: ~1.8s in the api
// image) and its output depends ONLY on what is baked into this image:
// src/db/schema.ts plus the drizzle-kit version. Steady-state boots — the
// schema changes only when the image changes — therefore re-render the same
// DDL on every restart. So: cache the rendered DDL on the persistent volume,
// keyed by a fingerprint of those two inputs, and memoize it in-process so the
// core and tier-2 sync passes share ONE render per boot.
//
// Every failure mode degrades to "render live" (the pre-cache behaviour):
// unreadable schema.ts or version, missing/corrupt cache file, unwritable
// cache dir. The cache can never make sync worse than not having it.

/** Default cache location: the persistent /data volume (survives restarts; image upgrades never touch it). */
const DEFAULT_CACHE_DIR = '/data/schema-sync';

/** Pure: sha256 over the schema source bytes and the renderer version. */
export function computeFingerprint(schemaBytes: Buffer, drizzleKitVersion: string): string {
  return createHash('sha256').update(schemaBytes).update('\u0000').update(drizzleKitVersion).digest('hex');
}

function drizzleKitVersion(): string | null {
  try {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(process.cwd(), 'node_modules', 'drizzle-kit', 'package.json'), 'utf8'),
    ) as { version?: string };
    return pkg.version ?? null;
  } catch {
    return null; // renderer version unpinnable → never cache (a stale render must never be served)
  }
}

/**
 * Fingerprint of this image's schema render, or null when the cacheable inputs
 * (src/db/schema.ts, the drizzle-kit version) cannot be read — callers then
 * skip the cache entirely and render live.
 */
export function schemaFingerprint(): string | null {
  const version = drizzleKitVersion();
  if (!version) return null;
  try {
    return computeFingerprint(fs.readFileSync(path.join(process.cwd(), 'src', 'db', 'schema.ts')), version);
  } catch {
    return null;
  }
}

function cacheDir(): string {
  return process.env.UNM_SCHEMA_SYNC_CACHE_DIR || DEFAULT_CACHE_DIR;
}

function cacheFilePath(fingerprint: string): string {
  return path.join(cacheDir(), `${fingerprint}.sql`);
}

function readCachedDdl(fingerprint: string): string | null {
  try {
    const ddl = fs.readFileSync(cacheFilePath(fingerprint), 'utf8');
    // Sanity: a rendered schema always contains table DDL. A truncated or
    // garbage file must not poison the sync — fall through to a live render.
    return /CREATE TABLE/i.test(ddl) ? ddl : null;
  } catch {
    return null;
  }
}

function writeCachedDdl(fingerprint: string, ddl: string): void {
  try {
    const file = cacheFilePath(fingerprint);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.tmp-${process.pid}`;
    fs.writeFileSync(tmp, ddl);
    fs.renameSync(tmp, file); // atomic publish; a crashed write leaves only the tmp file
  } catch (err) {
    console.warn(`[api] schema sync: DDL cache write failed (${(err as Error).message}) — continuing without cache.`);
  }
}

/** In-process memo: the core and tier-2 sync passes share ONE render per boot. */
let ddlRenderMemo: Promise<string> | null = null;

/**
 * Resolves the current schema DDL: in-process memo → on-disk cache (keyed by
 * the schema.ts fingerprint) → live drizzle-kit generate (result cached).
 * Steady-state boots skip the CLI spawn entirely.
 */
export function resolveSchemaDdl(bin: string): Promise<string> {
  if (!ddlRenderMemo) {
    ddlRenderMemo = (async () => {
      const fingerprint = schemaFingerprint();
      if (fingerprint) {
        const cached = readCachedDdl(fingerprint);
        if (cached) {
          console.log(`[api] schema sync: using cached DDL (schema.ts unchanged — ${fingerprint.slice(0, 8)}).`);
          return cached;
        }
      }
      const ddl = await generateSchemaDdl(bin);
      if (fingerprint) {
        writeCachedDdl(fingerprint, ddl);
        console.log(`[api] schema sync: rendered fresh DDL, cached as ${fingerprint.slice(0, 8)}…`);
      }
      return ddl;
    })();
    // A failed render must not poison the memo — the next pass/boot retries live.
    ddlRenderMemo.catch(() => { ddlRenderMemo = null; });
  }
  return ddlRenderMemo;
}

/** Test hook: clear the in-process memo between cases. */
export function __resetDdlMemo(): void {
  ddlRenderMemo = null;
}

/**
 * Splits drizzle-kit's generated migration SQL into table / index / foreign-key units.
 * Statement separator is the literal `--> statement-breakpoint` marker drizzle emits.
 */
export function parseMigrationSql(sql: string): ParsedSchema {
  const result: ParsedSchema = { tables: [], indexes: [], foreignKeys: [] };

  for (const raw of sql.split('--> statement-breakpoint')) {
    const stmt = raw.trim();
    if (!stmt) continue;

    const tableMatch = /^CREATE TABLE "([^"]+)" \(/.exec(stmt);
    if (tableMatch) {
      result.tables.push({ name: tableMatch[1], ddl: stmt, columns: extractColumnDefs(stmt) });
      continue;
    }

    const indexMatch = /^CREATE (UNIQUE )?INDEX "([^"]+)" ON "([^"]+)"/.exec(stmt);
    if (indexMatch) {
      result.indexes.push({ name: indexMatch[2], table: indexMatch[3], unique: Boolean(indexMatch[1]), ddl: stmt });
      continue;
    }

    const fkMatch = /^ALTER TABLE "([^"]+)" ADD CONSTRAINT "([^"]+)"/.exec(stmt);
    if (fkMatch && /FOREIGN KEY/i.test(stmt)) {
      result.foreignKeys.push({ table: fkMatch[1], constraintName: fkMatch[2], ddl: stmt });
      continue;
    }

    // Anything else (e.g. a future statement type) is intentionally ignored — additive-only.
  }

  return result;
}

/**
 * Extracts the per-column definition lines from a CREATE TABLE body. Table-level constraint
 * lines (`CONSTRAINT … UNIQUE(…)`, `PRIMARY KEY(…)`) are skipped; continuation lines (if drizzle
 * ever wraps a column) are appended to the previous column instead of starting a new one.
 */
export function extractColumnDefs(createTableSql: string): string[] {
  const open = createTableSql.indexOf('(');
  const close = createTableSql.lastIndexOf(')');
  if (open === -1 || close <= open) return [];
  const body = createTableSql.slice(open + 1, close);

  const columns: string[] = [];
  for (const rawLine of body.split('\n')) {
    const line = rawLine.trim().replace(/,$/, '');
    if (!line) continue;
    if (/^CONSTRAINT\b/i.test(line)) continue; // table-level constraint, not a column
    if (/^PRIMARY KEY\s*\(/i.test(line)) continue; // composite PK declared as table constraint
    if (columns.length > 0 && !/^"/.test(line)) {
      columns[columns.length - 1] += ` ${line}`; // continuation of the previous column def
      continue;
    }
    columns.push(line);
  }
  return columns;
}

/** Builds an idempotent ADD COLUMN statement from a raw column definition. */
export function buildAddColumn(table: string, columnDef: string): { sql: string; primaryKeyStripped: boolean } {
  let def = columnDef.trim();
  // A missing column on an EXISTING table can never be its primary key (the PK already exists);
  // strip the marker so the ADD COLUMN cannot fail on a non-empty table.
  const primaryKeyStripped = /PRIMARY KEY/i.test(def);
  if (primaryKeyStripped) def = def.replace(/\s*PRIMARY KEY\b/i, '').trim();
  return { sql: `ALTER TABLE "${table}" ADD COLUMN IF NOT EXISTS ${def}`, primaryKeyStripped };
}

/** Rewrites a CREATE [UNIQUE] INDEX statement into its idempotent form. */
export function buildIdempotentIndex(index: ParsedIndex): string {
  if (index.unique) return index.ddl.replace(/^CREATE UNIQUE INDEX/, 'CREATE UNIQUE INDEX IF NOT EXISTS');
  return index.ddl.replace(/^CREATE INDEX/, 'CREATE INDEX IF NOT EXISTS');
}

/** Lists all base + partitioned table names in the public schema. */
async function listLiveTables(pool: Pool): Promise<Set<string>> {
  const res = await pool.query(
    `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')`
  );
  return new Set(res.rows.map((r: { relname: string }) => r.relname));
}

/**
 * Lists all index names in the public schema (one catalog query — avoids re-running every
 * CREATE INDEX as a no-op). relkind 'i' = plain index, 'I' = index on a PARTITIONED table:
 * both must count as present, or partitioned-table indexes (security_events & co.) are
 * invisible to the pre-check — re-issued every boot and falsely counted as "ensured".
 */
async function listLiveIndexes(pool: Pool): Promise<Set<string>> {
  const res = await pool.query(
    `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public' AND c.relkind IN ('i', 'I')`
  );
  return new Set(res.rows.map((r: { relname: string }) => r.relname));
}

/**
 * Maps live public tables to their column sets in ONE catalog round trip.
 * Reads pg_attribute directly: the information_schema.columns view costs
 * 20-75ms PER QUERY (it re-plans a view join every time) and the sync used to
 * run one per table — ~100 queries, several seconds, on every boot. Dropped
 * columns (attisdropped) and system columns (attnum <= 0) are excluded, and
 * partition children are never matched (relname carries the parent's name).
 */
async function listAllLiveColumns(pool: Pool, tables: readonly string[]): Promise<Map<string, Set<string>>> {
  const out = new Map<string, Set<string>>();
  if (tables.length === 0) return out;
  const res = await pool.query(
    `SELECT c.relname AS table_name, a.attname AS column_name
       FROM pg_attribute a
       JOIN pg_class c ON c.oid = a.attrelid
      WHERE c.relnamespace = 'public'::regnamespace
        AND a.attnum > 0
        AND NOT a.attisdropped
        AND c.relname = ANY($1)`,
    [tables],
  );
  for (const r of res.rows as Array<{ table_name: string; column_name: string }>) {
    let set = out.get(r.table_name);
    if (!set) {
      set = new Set();
      out.set(r.table_name, set);
    }
    set.add(r.column_name);
  }
  return out;
}

/** True when a constraint with this name already exists. */
async function constraintExists(pool: Pool, name: string): Promise<boolean> {
  const res = await pool.query(`SELECT 1 FROM pg_constraint WHERE conname = $1`, [name]);
  return res.rows.length > 0;
}

/**
 * Applies all additive schema changes (missing tables/columns/indexes/FKs) to the live database.
 * Never throws for individual statement failures — they are collected in summary.errors so a
 * single broken object can never wedge API startup. Throws only when the DDL cannot be generated
 * at all or the database is unreachable (the caller treats both as non-fatal warnings).
 *
 * `ddl` may be passed in (tests); by default it is resolved from src/db/schema.ts
 * via resolveSchemaDdl (memoized in-process, cached on disk across restarts).
 */
export interface SyncOptions {
  /**
   * When set, ONLY these tables are created/altered/indexed — the tier-2
   * (telemetry) sync pass uses this so the telemetry instance never receives
   * core control-plane tables. Unset = every table (core behaviour, unchanged).
   */
  onlyTables?: ReadonlySet<string>;
}

export async function applyAdditiveSchema(pool: Pool, ddl?: string, opts: SyncOptions = {}): Promise<SyncSummary> {
  const allowed = (name: string) => opts.onlyTables === undefined || opts.onlyTables.has(name);
  const summary: SyncSummary = { createdTables: [], addedColumns: [], ensuredIndexes: 0, appliedForeignKeys: 0, errors: [] };

  const schemaDdl = ddl ?? (await resolveSchemaDdl(path.join(process.cwd(), 'node_modules', '.bin', 'drizzle-kit')));
  const schema = parseMigrationSql(schemaDdl);
  if (schema.tables.length === 0) throw new Error('generated DDL contains no tables — refusing to sync');

  const liveTables = await listLiveTables(pool);

  // 1. Missing tables → create verbatim, in generated order.
  for (const table of schema.tables) {
    if (!allowed(table.name)) continue;
    if (liveTables.has(table.name)) continue;
    try {
      await withProgress(`creating missing table "${table.name}"`, () => pool.query(table.ddl));
      liveTables.add(table.name);
      summary.createdTables.push(table.name);
    } catch (err) {
      const msg = `CREATE TABLE ${table.name} failed: ${(err as Error).message}`;
      summary.errors.push(msg);
      console.warn(`[api] schema sync: ${msg}`);
    }
  }

  // 2. Existing tables → add missing columns (idempotent, additive only).
  // Introspection is BATCHED: one pg_attribute query fetches the columns of
  // every live, allowed table (the old per-table information_schema.columns
  // lookup cost 20-75ms per query — ~100 queries per boot on the real schema).
  const introspectedTables = schema.tables
    .filter((t) => allowed(t.name) && liveTables.has(t.name))
    .map((t) => t.name);
  const liveColumnsByTable = new Map<string, Set<string>>();
  let columnIntrospectionFailed = false;
  if (introspectedTables.length > 0) {
    try {
      for (const [name, cols] of await listAllLiveColumns(pool, introspectedTables)) {
        liveColumnsByTable.set(name, cols);
      }
    } catch (err) {
      // One query covers every table, so a failure skips the whole step: an
      // empty introspection would make every column look missing and fire
      // ADD COLUMN IF NOT EXISTS across the entire schema.
      const msg = `column introspection failed: ${(err as Error).message}`;
      summary.errors.push(msg);
      console.warn(`[api] schema sync: ${msg}`);
      columnIntrospectionFailed = true;
    }
  }
  if (!columnIntrospectionFailed) {
    for (const table of schema.tables) {
      if (!allowed(table.name)) continue;
      if (!liveTables.has(table.name)) continue;
      const liveColumns = liveColumnsByTable.get(table.name) ?? new Set<string>();
      for (const columnDef of table.columns) {
        const colName = /^"([^"]+)"/.exec(columnDef)?.[1];
        if (!colName || liveColumns.has(colName)) continue;
        const { sql, primaryKeyStripped } = buildAddColumn(table.name, columnDef);
        try {
          await withProgress(`adding missing column "${table.name}.${colName}"`, () => pool.query(sql));
          summary.addedColumns.push({ table: table.name, column: colName });
          if (primaryKeyStripped) console.log(`[api] schema sync: column "${table.name}.${colName}" was created without its PRIMARY KEY marker (existing table)`);
        } catch (err) {
          const msg = `ADD COLUMN ${table.name}.${colName} failed: ${(err as Error).message}`;
          summary.errors.push(msg);
          console.warn(`[api] schema sync: ${msg}`);
        }
      }
    }
  }

  // 3. Indexes → build ONLY what is missing (one catalog query decides), each with visible
  // progress — a new index on a large table can take minutes and must not look like a hung boot.
  const liveIndexes = await listLiveIndexes(pool);
  for (const index of schema.indexes) {
    if (!allowed(index.table)) continue;
    if (!liveTables.has(index.table)) continue;
    if (liveIndexes.has(index.name)) continue; // already present — nothing to build
    try {
      await withProgress(`creating index "${index.name}" on "${index.table}"`, () => pool.query(buildIdempotentIndex(index)));
      summary.ensuredIndexes += 1;
    } catch (err) {
      const msg = `CREATE INDEX ${index.name} failed: ${(err as Error).message}`;
      summary.errors.push(msg);
      console.warn(`[api] schema sync: ${msg}`);
    }
  }

  // 4. Foreign keys → apply when absent and both tables exist (referenced table may have just been created).
  for (const fk of schema.foreignKeys) {
    if (!allowed(fk.table)) continue;
    if (!liveTables.has(fk.table)) continue;
    try {
      if (await constraintExists(pool, fk.constraintName)) continue;
      await withProgress(`applying missing foreign key "${fk.constraintName}"`, () => pool.query(fk.ddl));
      summary.appliedForeignKeys += 1;
    } catch (err) {
      const msg = `ADD CONSTRAINT ${fk.constraintName} failed: ${(err as Error).message}`;
      summary.errors.push(msg);
      console.warn(`[api] schema sync: ${msg}`);
    }
  }

  return summary;
}
