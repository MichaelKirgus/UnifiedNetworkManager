/**
 * Structural guard: SQL aliases containing camelCase MUST be double-quoted.
 *
 * PostgreSQL folds UNQUOTED identifiers to lowercase, so `... AS lastSeenMs`
 * returns a result column named `lastseenms`. Row mappers that read
 * `r.lastSeenMs` then get undefined → Number(undefined) = NaN → JSON null,
 * and the UI renders the epoch (01.01.1970). This shipped live on
 * GET /flows/collectors/sources (every row's Last seen / Est. bytes were
 * null) and silently disabled the flow/syslog silence detectors (NaN
 * comparisons are always false). Unit tests missed it because they mock
 * pool.query and hand back camelCase keys directly — only a real Postgres
 * folds the case. Proven against the dev DB:
 *   SELECT 1 AS lastSeenMs, 2 AS "lastSeenMs"  →  lastseenms | lastSeenMs
 *
 * This scan fails the build on any SELECT template literal in api/src that
 * aliases a camelCase (mixed-case) identifier without quotes. All-caps SQL
 * keywords (AS IDENTITY etc.) and lowercase aliases are safe by definition.
 */
import fs from 'node:fs';
import path from 'node:path';

const SRC_DIR = __dirname;

function collectTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules' || entry.name === 'dist') continue;
      out.push(...collectTsFiles(full));
    } else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts')) {
      out.push(full);
    }
  }
  return out;
}

describe('SQL alias quoting (Postgres lowercases unquoted identifiers)', () => {
  it('no SELECT template literal aliases a camelCase identifier unquoted', () => {
    const violations: string[] = [];
    for (const file of collectTsFiles(SRC_DIR)) {
      const src = fs.readFileSync(file, 'utf8');
      // Template literals only — SQL in this repo lives in backtick strings.
      const templates = src.match(/`[^`]*`/g) ?? [];
      for (const tpl of templates) {
        if (!/\bSELECT\b/i.test(tpl)) continue;
        // Drop line comments so prose can't false-positive.
        const body = tpl
          .split('\n')
          .filter((l) => !l.trimStart().startsWith('//'))
          .join('\n');
        for (const m of body.matchAll(/\bAS\s+([A-Za-z_][A-Za-z0-9_]*)/g)) {
          const ident = m[1];
          const mixedCase = /[a-z]/.test(ident) && /[A-Z]/.test(ident);
          if (mixedCase) {
            violations.push(`${path.relative(SRC_DIR, file)}: AS ${ident}`);
          }
        }
      }
    }
    expect(violations).toEqual([]);
  });
});