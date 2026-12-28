/**
 * DDL render cache for the additive schema sync.
 *
 * generateSchemaDdl() spawns the drizzle-kit CLI (~2s) and its output depends
 * ONLY on what is baked into the image (src/db/schema.ts + the drizzle-kit
 * version). The render is therefore cached on disk, keyed by a fingerprint of
 * those inputs, and memoized in-process so the core and tier-2 sync passes
 * share ONE render per boot. These tests pin: fingerprint purity, cache
 * hit/miss/corrupt/unwritable behaviour, the memo, and the applyAdditiveSchema
 * wiring (ddl === undefined → cached render).
 *
 * The stub bin stands in for drizzle-kit: it writes a minimal migration.sql
 * into the --out dir, so cache-miss tests need no real CLI. Cache-hit tests
 * point the bin at a nonexistent path — any spawn attempt would throw ENOENT,
 * proving the cached path never spawns.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  applyAdditiveSchema,
  computeFingerprint,
  resolveSchemaDdl,
  schemaFingerprint,
  __resetDdlMemo,
} from './schemaSync';

/** Stub drizzle-kit: counts its own invocations, emits a minimal migration. */
function stubBin(dir: string, callLog: string): string {
  const bin = path.join(dir, 'stub-drizzle-kit.js');
  fs.writeFileSync(
    bin,
    [
      "const fs = require('fs');",
      "const path = require('path');",
      `fs.appendFileSync(${JSON.stringify(callLog)}, 'spawn\\n');`,
      "const outIdx = process.argv.indexOf('--out');",
      "if (outIdx < 0) { console.error('stub: no --out'); process.exit(2); }",
      // generateSchemaDdl reads *.sql directly under the --out dir.
      "fs.writeFileSync(path.join(process.argv[outIdx + 1], '0000_stub.sql'),",
      "  'CREATE TABLE \"stubtable\" (\"id\" uuid PRIMARY KEY);\\n--> statement-breakpoint\\nCREATE INDEX \"idx_stubtable_id\" ON \"stubtable\" (\"id\");\\n');",
    ].join('\n'),
  );
  return bin;
}

const STUB_DDL_MARKER = 'CREATE TABLE "stubtable"';

describe('schema DDL render cache', () => {
  let tmpDir: string;
  let callLog: string;
  let logSpy: jest.SpyInstance;
  let warnSpy: jest.SpyInstance;

  beforeEach(() => {
    __resetDdlMemo();
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-ddlcache-'));
    callLog = path.join(tmpDir, 'calls.log');
    process.env.UNM_SCHEMA_SYNC_CACHE_DIR = path.join(tmpDir, 'cache');
    logSpy = jest.spyOn(console, 'log').mockImplementation(() => {});
    warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => {});
  });

  afterEach(() => {
    __resetDdlMemo();
    delete process.env.UNM_SCHEMA_SYNC_CACHE_DIR;
    logSpy.mockRestore();
    warnSpy.mockRestore();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const cacheFileFor = (fp: string) => path.join(process.env.UNM_SCHEMA_SYNC_CACHE_DIR!, `${fp}.sql`);

  describe('computeFingerprint (pure)', () => {
    it('is stable for identical inputs and 64-hex', () => {
      const a = computeFingerprint(Buffer.from('schema-v1'), '0.30.0');
      expect(a).toMatch(/^[0-9a-f]{64}$/);
      expect(computeFingerprint(Buffer.from('schema-v1'), '0.30.0')).toBe(a);
    });

    it('changes when the schema bytes OR the drizzle-kit version change', () => {
      const base = computeFingerprint(Buffer.from('schema-v1'), '0.30.0');
      expect(computeFingerprint(Buffer.from('schema-v2'), '0.30.0')).not.toBe(base);
      expect(computeFingerprint(Buffer.from('schema-v1'), '0.31.0')).not.toBe(base);
    });
  });

  describe('schemaFingerprint', () => {
    it('hashes the real src/db/schema.ts from the jest cwd (repo layout)', () => {
      // jest runs from api/ — schema.ts and node_modules/drizzle-kit both exist.
      expect(schemaFingerprint()).toMatch(/^[0-9a-f]{64}$/);
    });
  });

  describe('resolveSchemaDdl', () => {
    it('cache hit: pre-seeded file is returned WITHOUT spawning the bin', async () => {
      const fp = schemaFingerprint()!;
      fs.mkdirSync(process.env.UNM_SCHEMA_SYNC_CACHE_DIR!, { recursive: true });
      fs.writeFileSync(cacheFileFor(fp), 'CREATE TABLE "cached" ("id" text);');
      const ddl = await resolveSchemaDdl('/nonexistent/drizzle-kit');
      expect(ddl).toContain('CREATE TABLE "cached"');
    });

    it('cache miss: generates via bin, writes the cache, and a fresh boot reuses it from disk', async () => {
      const bin = stubBin(tmpDir, callLog);
      const fp = schemaFingerprint()!;

      const first = await resolveSchemaDdl(bin);
      expect(first).toContain(STUB_DDL_MARKER);
      expect(fs.existsSync(cacheFileFor(fp))).toBe(true);

      // Simulate a new boot: memo gone, disk cache present, bin unavailable —
      // a successful result proves it came from disk, not from a spawn.
      __resetDdlMemo();
      const second = await resolveSchemaDdl('/nonexistent/drizzle-kit');
      expect(second).toContain(STUB_DDL_MARKER);
    });

    it('in-process memo: repeated resolutions within one boot spawn the bin once', async () => {
      const bin = stubBin(tmpDir, callLog);
      await resolveSchemaDdl(bin);
      await resolveSchemaDdl(bin);
      await resolveSchemaDdl(bin);
      expect(fs.readFileSync(callLog, 'utf8').trim().split('\n')).toHaveLength(1);
    });

    it('in-process memo survives disk-cache deletion within the same boot', async () => {
      const bin = stubBin(tmpDir, callLog);
      const first = await resolveSchemaDdl(bin);
      fs.rmSync(cacheFileFor(schemaFingerprint()!));
      // Memo hit → no disk read, no spawn (bin is a nonexistent path).
      const second = await resolveSchemaDdl('/nonexistent/drizzle-kit');
      expect(second).toBe(first);
    });

    it('corrupt cache file (no CREATE TABLE) is ignored and regenerated', async () => {
      const fp = schemaFingerprint()!;
      fs.mkdirSync(process.env.UNM_SCHEMA_SYNC_CACHE_DIR!, { recursive: true });
      fs.writeFileSync(cacheFileFor(fp), 'truncated garbage, not sql');
      const bin = stubBin(tmpDir, callLog);
      const ddl = await resolveSchemaDdl(bin);
      expect(ddl).toContain(STUB_DDL_MARKER);
      // The regenerated DDL replaces the corrupt file.
      expect(fs.readFileSync(cacheFileFor(fp), 'utf8')).toContain(STUB_DDL_MARKER);
    });

    it('unwritable cache dir degrades to generate-without-cache (non-fatal)', async () => {
      const blocker = path.join(tmpDir, 'blocker');
      fs.writeFileSync(blocker, 'x'); // a FILE where a dir would be created
      process.env.UNM_SCHEMA_SYNC_CACHE_DIR = path.join(blocker, 'sub');
      const bin = stubBin(tmpDir, callLog);
      const ddl = await resolveSchemaDdl(bin);
      expect(ddl).toContain(STUB_DDL_MARKER);
      expect(warnSpy.mock.calls.map((c) => String(c[0])).join(' ')).toContain('DDL cache write failed');
    });
  });

  describe('applyAdditiveSchema wiring (ddl === undefined → cached render)', () => {
    it('renders the real schema through the cache path and caches it', async () => {
      // One real drizzle-kit spawn (~2s) — pins that applyAdditiveSchema
      // routes through resolveSchemaDdl instead of generateSchemaDdl directly.
      const executed: string[] = [];
      let attributeQueries = 0;
      const pool = {
        query: jest.fn(async (sql: string, values?: unknown[]) => {
          if (/relkind IN \('r', 'p'\)/.test(sql)) return { rows: [] };
          if (/relkind IN \('i', 'I'\)/.test(sql)) return { rows: [] };
          if (/pg_attribute/.test(sql)) { attributeQueries++; return { rows: [] }; }
          if (/FROM pg_constraint/.test(sql)) return { rows: [] };
          executed.push(sql);
          return { rows: [] };
        }),
      };

      const summary = await applyAdditiveSchema(pool as never, undefined);

      expect(summary.createdTables.length).toBeGreaterThan(0);
      expect(executed.some((sql) => sql.startsWith('CREATE TABLE "users"'))).toBe(true);
      // Freshly created tables join the introspection set (they are complete on
      // a real DB, so no ADD COLUMN fires there) — but ALL of them share ONE
      // batched catalog query, never one per table.
      expect(attributeQueries).toBe(1);
      // The render was cached for the next boot.
      expect(fs.existsSync(cacheFileFor(schemaFingerprint()!))).toBe(true);
    }, 20000);
  });
});