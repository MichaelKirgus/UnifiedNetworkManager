/**
 * Archive extraction for the web-fetch plugin — robust handling of ZIP and
 * gzip files, including archives with MULTIPLE members and nested folders.
 *
 * Detection is by magic bytes (never the URL extension):
 *   - gzip (1f 8b) → peek inside: a valid tar header means "tar.gz" (MaxMind
 *     style), otherwise it is a PLAIN single-file gzip (e.g. ipinfo's
 *     `ipinfo_lite.csv.gz`) and the decompressed content is delivered as-is.
 *   - zip (PK\x03\x04) → member selection via glob.
 *
 * Member selection (`member` option):
 *   - unset  → default database filter: every *.mmdb / *.csv member. Exactly
 *     one candidate may remain — when several match, the caller must be told
 *     (502), never silently handed the first one in archive order (that is how
 *     a localized names file once became "the" GeoIP database).
 *   - set    → glob or exact name, matched against BOTH the member's full
 *     path and its basename (archives nest files in folders, e.g.
 *     `GeoLite2-Country-CSV_20261127/GeoLite2-Country-Blocks-IPv4.csv`).
 *
 * Bundling (`bundle` option, with `member`):
 *   when several members match, they are extracted and re-packed into ONE
 *   `.tar.gz` (relative folder structure preserved) so the single-file
 *   response contract of POST /fetch is kept for multi-member databases.
 *
 * Security: zip member paths are sanitized before writing (zip-slip guard —
 * absolute paths and `..` segments are rejected); only regular files are
 * written, never symlinks/hardlinks/devices.
 */

import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import zlib from 'node:zlib';
import * as tar from 'tar';
// NOTE: `import * as` is deliberate — under ESM execution (tsx, Node >= 23
// require-ESM) the package's ESM wrapper exposes named exports only, while the
// CJS build (tsc, no esModuleInterop) resolves the namespace to module.exports.
// Both modes work with a namespace import; a default import breaks under ESM.
import unzipper from 'unzipper';

export type ArchiveKind = 'tar.gz' | 'tar' | 'zip' | 'gz-single' | null;

export interface MemberSelection {
  /** Glob or exact member name (matched against full path AND basename). */
  member?: string;
  /** Re-tar all matched members into one .tar.gz (multi-member databases). */
  bundle?: boolean;
}

export interface ExtractedFile {
  /** Name relative to the extraction dir (may include folders). */
  name: string;
  /** Absolute path on disk. */
  path: string;
}

export interface ExtractResult {
  files: ExtractedFile[];
  kind: ArchiveKind;
}

// ── Magic-byte sniffing ──────────────────────────────────────────────────────

async function readHead(filePath: string, n: number): Promise<Buffer> {
  const fh = await fsp.open(filePath, 'r');
  try {
    const buf = Buffer.alloc(n);
    const { bytesRead } = await fh.read(buf, 0, n, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    await fh.close();
  }
}

/** True when `buf` (first 512 bytes of a tar stream) looks like a valid header. */
function looksLikeTarHeader(buf: Buffer): boolean {
  if (buf.length < 512) return false;
  // ustar magic — the common case (GNU/BSD/pax writers).
  if (buf.subarray(257, 262).toString('ascii') === 'ustar') return true;
  // Two leading zero blocks = empty archive.
  let allZero = true;
  for (let i = 0; i < 512; i++) if (buf[i] !== 0) { allZero = false; break; }
  if (allZero) return true;
  // Legacy header: octal size field + verified checksum.
  const sizeField = buf.subarray(124, 136).toString('ascii').replace(/\0/g, '').trim();
  if (!/^[0-7]+$/.test(sizeField)) return false;
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 0x20 : buf[i];
  const storedField = buf.subarray(148, 156).toString('ascii').replace(/\0/g, '').trim();
  if (!/^[0-7\s]+$/.test(storedField)) return false;
  return Number.parseInt(storedField, 8) === sum;
}

/** Peeks the first `n` DECOMPRESSED bytes of a gzip file (streaming, bounded). */
function peekGunzipped(filePath: string, n = 1024): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let got = 0;
    const src = fs.createReadStream(filePath);
    const gz = zlib.createGunzip();
    const done = (fn: () => void) => { src.destroy(); fn(); };
    gz.on('data', (c: Buffer) => {
      chunks.push(c);
      got += c.length;
      if (got >= n) done(() => resolve(Buffer.concat(chunks).subarray(0, n)));
    });
    gz.on('end', () => resolve(Buffer.concat(chunks)));
    gz.on('error', (e) => { src.destroy(); reject(e); });
    src.on('error', (e) => { gz.destroy(); reject(e); });
    src.pipe(gz);
  });
}

/**
 * Detects the archive kind from the file's magic bytes. Returns null for
 * plain (non-archive) files. gzip is disambiguated into 'tar.gz' vs
 * 'gz-single' by peeking at the decompressed content.
 */
export async function sniffArchive(filePath: string): Promise<ArchiveKind> {
  const head = await readHead(filePath, 8);
  if (head.length >= 2 && head[0] === 0x1f && head[1] === 0x8b) {
    try {
      const inner = await peekGunzipped(filePath);
      return looksLikeTarHeader(inner) ? 'tar.gz' : 'gz-single';
    } catch {
      // Corrupt gzip — treat as opaque; the caller serves it raw.
      return null;
    }
  }
  if (head.length >= 4 && head[0] === 0x50 && head[1] === 0x4b && (head[2] === 0x03 || head[2] === 0x05 || head[2] === 0x07)) {
    return 'zip';
  }
  // Uncompressed tar? (rare for downloads — cheap to check)
  if (head.length >= 4) {
    const first512 = await readHead(filePath, 512);
    if (looksLikeTarHeader(first512)) return 'tar';
  }
  return null;
}

// ── Glob matching (no external dependency) ───────────────────────────────────

/**
 * Converts a glob pattern to an anchored RegExp. Supports `**` (any path,
 * including `/`), `*` (within one segment), `?` and `[seq]`. Anything else is
 * matched literally. A pattern without slashes matches basenames; with
 * slashes it also matches full member paths.
 */
export function globToRegExp(glob: string): RegExp {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') { re += '.*'; i++; } else re += '[^/]*';
    } else if (c === '?') {
      re += '[^/]';
    } else if (c === '[') {
      const end = glob.indexOf(']', i + 1);
      if (end > i + 1) { re += `[${glob.slice(i + 1, end)}]`; i = end; }
      else re += '\\[';
    } else {
      re += c.replace(/[.+^${}()|\\]/g, '\\$&');
    }
  }
  return new RegExp(`^${re}$`);
}

/** True when `memberPath` or its basename matches the glob/exact pattern. */
export function memberMatches(memberPath: string, pattern: string): boolean {
  const base = memberPath.split('/').pop() ?? memberPath;
  if (memberPath === pattern || base === pattern) return true; // exact first
  try {
    const re = globToRegExp(pattern);
    return re.test(memberPath) || re.test(base);
  } catch {
    return false;
  }
}

// ── Extraction ───────────────────────────────────────────────────────────────

const DB_MEMBER_RE = /\.(mmdb|csv)$/i; // default filter when no `member` given

/** Rejects unsafe relative paths (zip-slip): absolute or `..`-climbing. */
function safeJoin(outDir: string, memberPath: string): string | null {
  if (path.isAbsolute(memberPath)) return null;
  const segs = memberPath.split('/');
  if (segs.some((s) => s === '..')) return null;
  const dest = path.join(outDir, ...segs.filter((s) => s !== ''));
  if (!dest.startsWith(outDir + path.sep)) return null;
  return dest;
}

/**
 * Extracts the selected members of an archive into `outDir` (created if
 * missing). Returns the extracted files with names RELATIVE to outDir.
 * Throws on unreadable archives or unsafe member paths.
 */
export async function extractArchive(
  filePath: string,
  outDir: string,
  sel: MemberSelection = {},
): Promise<ExtractResult> {
  const kind = await sniffArchive(filePath);
  if (!kind) return { files: [], kind: null };

  await fsp.mkdir(outDir, { recursive: true });
  const files: ExtractedFile[] = [];

  if (kind === 'gz-single') {
    // Plain gzip-wrapped single file — decompress to `basename` minus .gz.
    const base = path.basename(filePath).replace(/\.gz$/i, '') || 'extracted';
    const dest = safeJoin(outDir, base);
    if (!dest) throw new Error('unsafe member path in gzip archive');
    await fsp.mkdir(path.dirname(dest), { recursive: true });
    await new Promise<void>((resolve, reject) => {
      const out = fs.createWriteStream(dest);
      const src = fs.createReadStream(filePath).pipe(zlib.createGunzip());
      src.on('error', reject);
      out.on('finish', resolve);
      out.on('error', reject);
      src.pipe(out, { end: true });
    });
    files.push({ name: base, path: dest });
    return { files, kind };
  }

  if (kind === 'tar' || kind === 'tar.gz') {
    const wanted = new Set<string>();
    await tar.extract({
      file: filePath,
      cwd: outDir,
      filter: (memberPath) => {
        const base = memberPath.split('/').pop() ?? memberPath;
        if (base === '.' || memberPath.endsWith('/')) return false; // dirs
        let ok: boolean;
        if (sel.member) ok = memberMatches(memberPath, sel.member);
        else ok = DB_MEMBER_RE.test(base);
        if (ok) wanted.add(path.join(outDir, ...memberPath.split('/')));
        return ok;
      },
    });
    for (const p of wanted) {
      // tar may skip members whose path was unsafe — verify before reporting.
      try { await fsp.access(p); files.push({ name: path.relative(outDir, p), path: p }); } catch { /* skipped */ }
    }
    return { files, kind };
  }

  // zip
  const dir = await unzipper.Open.file(filePath);
  for (const entry of dir.files) {
    if (entry.type !== 'File') continue;
    const base = entry.path.split('/').pop() ?? entry.path;
    let ok: boolean;
    if (sel.member) ok = memberMatches(entry.path, sel.member);
    else ok = DB_MEMBER_RE.test(base);
    if (!ok) continue;
    const dest = safeJoin(outDir, entry.path);
    if (!dest) throw new Error(`unsafe zip member path: ${entry.path}`);
    await fsp.mkdir(path.dirname(dest), { recursive: true });
    // buffer() (per the local unzipper.d.ts surface) — GeoIP members are <100 MiB.
    const data = await entry.buffer();
    await fsp.writeFile(dest, data);
    files.push({ name: path.relative(outDir, dest), path: dest });
  }
  return { files, kind };
}

/** Longest common directory ancestor of absolute paths (dir itself for one path). */
function commonAncestor(paths: string[]): string {
  const segs = paths.map((p) => p.split(path.sep));
  const first = segs[0];
  let i = 0;
  while (i < Math.min(...segs.map((s) => s.length)) && segs.every((s) => s[i] === first[i])) i++;
  if (segs.every((s) => s.length <= i)) i = Math.max(0, i - 1); // prefix reached a file — step up
  return segs[0].slice(0, i).join(path.sep) || path.sep;
}

/**
 * Re-packs the extracted files into ONE .tar.gz at `destPath`, preserving
 * their structure RELATIVE TO THEIR SHARED ANCESTOR DIR (order-independent —
 * members in a common top folder keep their sibling layout without `..`
 * paths). Used for multi-member databases so the single-file response
 * contract of POST /fetch is kept.
 */
export async function bundleFiles(files: ExtractedFile[], destPath: string): Promise<void> {
  if (files.length === 0) throw new Error('bundleFiles: nothing to bundle');
  const baseDir = commonAncestor(files.map((f) => path.resolve(f.path)));
  await fsp.mkdir(path.dirname(destPath), { recursive: true });
  // Names relative to the SHARED ancestor — order-independent, no `..` paths.
  await tar.c(
    { gzip: true, file: destPath, cwd: baseDir, portable: false },
    files.map((f) => path.relative(baseDir, path.resolve(f.path))),
  );
}
