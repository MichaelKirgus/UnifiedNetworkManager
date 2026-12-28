/**
 * Regression guard for the security-finding suppression DDL (plan Task 3).
 * Structural by design (reads the TS source, like caChainReplication.test.ts
 * mirrors the backup path) — pins the additive bootstrap in CI so a future
 * edit cannot silently drop the suppression table or the findings stamp
 * column. Every statement must stay idempotent (IF NOT EXISTS): the bootstrap
 * runs on every API boot, and an upgraded deployment must gain both pieces
 * without operator action.
 */
import fs from 'fs';
import path from 'path';

const ROOT = path.resolve(__dirname, '../..');
const DB = fs.readFileSync(path.join(ROOT, 'api/src/db.ts'), 'utf8');

describe('security_suppressions bootstrap DDL', () => {
  it('creates the security_suppressions table idempotently with every rule column', () => {
    const start = DB.indexOf('CREATE TABLE IF NOT EXISTS security_suppressions');
    expect(start).toBeGreaterThanOrEqual(0);
    const end = DB.indexOf(');', start);
    expect(end).toBeGreaterThan(start);
    const table = DB.slice(start, end);
    for (const fragment of [
      'id TEXT PRIMARY KEY',
      'name TEXT NOT NULL',
      'enabled BOOLEAN NOT NULL DEFAULT TRUE',
      'device_id TEXT',
      'device_tag TEXT',
      'src_ip TEXT',
      'src_cidr TEXT',
      'dst_ip TEXT',
      'dst_cidr TEXT',
      'hostname TEXT',
      "kinds TEXT NOT NULL DEFAULT '[]'",
      'include_ioc_hits BOOLEAN NOT NULL DEFAULT FALSE',
      "note TEXT NOT NULL DEFAULT ''",
      'created_at TEXT NOT NULL',
      'updated_at TEXT NOT NULL',
    ]) {
      expect(table).toContain(fragment);
    }
  });

  it('indexes the enabled flag for the hot cache-load path', () => {
    expect(DB).toContain('CREATE INDEX IF NOT EXISTS security_suppressions_enabled_idx');
    expect(DB).toContain('ON security_suppressions (enabled)');
  });

  it('adds the suppressedBy stamp column to flow_security_findings idempotently', () => {
    expect(DB).toContain(
      'ALTER TABLE flow_security_findings ADD COLUMN IF NOT EXISTS "suppressedBy" TEXT',
    );
  });
});