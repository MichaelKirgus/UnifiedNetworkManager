/**
 * node:test suite for src/extract.ts — magic-byte sniffing, member selection,
 * extraction (tar.gz / tar / zip / gz-single) and bundle re-packing. Fixtures
 * are built in a temp dir per run: real gzip/tar via zlib + the `tar` package,
 * ZIP archives hand-rolled (stored entries — no zip writer is a dependency).
 *
 * Run from the plugin dir:  npx tsx --test test/extract.test.ts
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { create as tarCreate, c as tarC } from 'tar';

import { extractArchive, globToRegExp, memberMatches, bundleFiles, sniffArchive } from '../src/extract';

// ── Temp workspace ───────────────────────────────────────────────────────────

let dir: string;
before(async () => {
  dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'unm-webfetch-extract-'));
});
after(async () => {
  await fsp.rm(dir, { recursive: true, force: true });
});

async function w(name: string, content: Buffer | string): Promise<string> {
  const p = path.join(dir, name);
  await fsp.mkdir(path.dirname(p), { recursive: true });
  await fsp.writeFile(p, content);
  return p;
}

/** Builds a tar (optionally gzipped) from {relativeName: content} members. */
async function makeTar(members: Record<string, string>, name: string, gzip = true): Promise<string> {
  const src = path.join(dir, `src-${name}`);
  await fsp.rm(src, { recursive: true, force: true });
  for (const [rel, content] of Object.entries(members)) {
    const p = path.join(src, rel);
    await fsp.mkdir(path.dirname(p), { recursive: true });
    await fsp.writeFile(p, content);
  }
  const out = path.join(dir, name);
  if (gzip) {
    await tarCreate({ gzip: true, file: out, cwd: src }, Object.keys(members));
  } else {
    await tarC({ file: out, cwd: src }, Object.keys(members));
  }
  return out;
}

// ── Minimal ZIP writer (stored entries only — fixtures are tiny) ────────────

function makeZip(name: string, members: Record<string, string>): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;
  for (const [entryName, content] of Object.entries(members)) {
    const data = Buffer.from(content, 'utf8');
    const nameBuf = Buffer.from(entryName, 'utf8');
    const crc = zlib.crc32(data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed
    local.writeUInt16LE(0, 6); // flags
    local.writeUInt16LE(0, 8); // method: stored
    local.writeUInt16LE(0, 10); // mod time
    local.writeUInt16LE(0x21, 12); // mod date (arbitrary valid)
    local.writeUInt32LE(crc >>> 0, 14);
    local.writeUInt32LE(data.length, 18); // comp size
    local.writeUInt32LE(data.length, 22); // uncomp size
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28); // extra len
    localParts.push(local, nameBuf, data);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4); // version made by
    central.writeUInt16LE(20, 6); // version needed
    central.writeUInt16LE(0, 8); // flags
    central.writeUInt16LE(0, 10); // method
    central.writeUInt16LE(0, 12); // time
    central.writeUInt16LE(0x21, 14); // date
    central.writeUInt32LE(crc >>> 0, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    // extra/comment lengths + disk + attrs: zero
    central.writeUInt32LE(0x20, 38); // external attrs (regular file)
    central.writeUInt32LE(offset, 42); // local header offset
    centralParts.push(central, nameBuf);

    offset += 30 + nameBuf.length + data.length;
  }
  const centralSize = centralParts.reduce((n, b) => n + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(Object.keys(members).length, 8);
  eocd.writeUInt16LE(Object.keys(members).length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(offset, 16); // central dir offset
  return Buffer.concat([...localParts, ...centralParts, eocd]);
}

// ── glob / member matching (pure) ────────────────────────────────────────────

describe('globToRegExp / memberMatches', () => {
  it('matches exact names and basenames (nested folders)', () => {
    assert.equal(memberMatches('GeoLite2-Country-CSV_20261127/Blocks-IPv4.csv', 'Blocks-IPv4.csv'), true);
    assert.equal(memberMatches('Blocks-IPv4.csv', 'Blocks-IPv4.csv'), true);
  });

  it('supports * within a segment and ** across segments', () => {
    assert.equal(memberMatches('a/b/Blocks-IPv6.csv', 'Blocks-*.csv'), true);
    assert.equal(memberMatches('a/b/Blocks-IPv6.csv', '**/*.csv'), true);
    assert.equal(memberMatches('a/b/Blocks-IPv6.txt', '**/*.csv'), false);
  });

  it('supports ? and [seq]', () => {
    assert.equal(globToRegExp('file?.csv').test('file1.csv'), true);
    assert.equal(globToRegExp('file?.csv').test('file12.csv'), false);
    assert.equal(globToRegExp('v[46].csv').test('v4.csv'), true);
    assert.equal(globToRegExp('v[46].csv').test('v9.csv'), false);
  });

  it('anchors the pattern (no substring matches)', () => {
    assert.equal(globToRegExp('*.csv').test('x/y/not-csv'), false);
    assert.equal(globToRegExp('data.csv').test('my-data.csv'), false);
  });
});

// ── sniffArchive (magic bytes) ───────────────────────────────────────────────

describe('sniffArchive', () => {
  it('returns null for plain files', async () => {
    const p = await w('plain.csv', 'a,b\n1,2\n');
    assert.equal(await sniffArchive(p), null);
  });

  it('distinguishes gz-single from tar.gz by peeking inside the gzip', async () => {
    const csv = path.join(dir, 'lite.csv');
    await fsp.writeFile(csv, 'network,country_code\n1.0.0.0/24,US\n');
    const gzSingle = await w('lite.csv.gz', zlib.gzipSync(fs.readFileSync(csv)));
    assert.equal(await sniffArchive(gzSingle), 'gz-single');

    const tgz = await makeTar({ 'db.mmdb': 'mmdb-bytes' }, 'probe.tar.gz');
    assert.equal(await sniffArchive(tgz), 'tar.gz');
  });

  it('detects zip and uncompressed tar', async () => {
    const zp = path.join(dir, 'probe.zip');
    await fsp.writeFile(zp, makeZip('probe.zip', { 'a.csv': 'x' }));
    assert.equal(await sniffArchive(zp), 'zip');

    const plainTar = await makeTar({ 'a.csv': 'x' }, 'plain.tar', false);
    assert.equal(await sniffArchive(plainTar), 'tar');
  });

  it('returns null for corrupt gzip (opaque passthrough)', async () => {
    const p = await w('corrupt.gz', Buffer.concat([Buffer.from([0x1f, 0x8b]), Buffer.from('not-gzip-data')]));
    assert.equal(await sniffArchive(p), null);
  });
});

// ── extractArchive ───────────────────────────────────────────────────────────

describe('extractArchive', () => {
  it('gz-single: decompresses to basename minus .gz, content intact', async () => {
    const csv = 'network,country_code\n192.0.2.0/24,FR\n';
    const src = await w('inner-data.csv', csv);
    const gz = await w('ipinfo_lite.csv.gz', zlib.gzipSync(fs.readFileSync(src)));

    const out = path.join(dir, 'out-gz');
    const r = await extractArchive(gz, out);
    assert.equal(r.kind, 'gz-single');
    assert.deepEqual(r.files.map((f) => f.name), ['ipinfo_lite.csv']);
    assert.equal(fs.readFileSync(r.files[0].path, 'utf8'), csv);
  });

  it('tar.gz default filter: only *.csv/*.mmdb members are extracted', async () => {
    const tgz = await makeTar({
      'GeoLite2-Country-CSV_20261127/Blocks-IPv4.csv': 'network,registered_country_geoname_id\n1.0.0.0/8,6252001\n',
      'GeoLite2-Country-CSV_20261127/Locations-en.csv': 'geoname_id,country_iso_code,country_name\n6252001,US,United States\n',
      'GeoLite2-Country-CSV_20261127/LICENSE.txt': 'License text — must be excluded by default.\n',
    }, 'bundle.tar.gz');

    const out = path.join(dir, 'out-targz');
    const r = await extractArchive(tgz, out);
    assert.equal(r.kind, 'tar.gz');
    const names = r.files.map((f) => f.name).sort();
    assert.deepEqual(names, [
      'GeoLite2-Country-CSV_20261127/Blocks-IPv4.csv',
      'GeoLite2-Country-CSV_20261127/Locations-en.csv',
    ]);
  });

  it('tar.gz with member glob: matches nested members by basename', async () => {
    const tgz = await makeTar({
      'db/Blocks-IPv4.csv': 'a',
      'db/Blocks-IPv6.csv': 'b',
      'db/Locations-en.csv': 'c',
    }, 'select.tar.gz');

    const out = path.join(dir, 'out-select');
    const r = await extractArchive(tgz, out, { member: 'Blocks-*.csv' });
    assert.deepEqual(r.files.map((f) => f.name).sort(), ['db/Blocks-IPv4.csv', 'db/Blocks-IPv6.csv']);
  });

  it('zip: extracts selected members, rejects zip-slip paths', async () => {
    const good = path.join(dir, 'good.zip');
    await fsp.writeFile(good, makeZip('good.zip', {
      'GeoIPAlias/alias.csv': 'ip,alias\n1.2.3.4,5.6.7.8\n',
      'README.txt': 'not a db member',
    }));

    const out = path.join(dir, 'out-zip');
    const r = await extractArchive(good, out);
    assert.equal(r.kind, 'zip');
    assert.deepEqual(r.files.map((f) => f.name), ['GeoIPAlias/alias.csv']);
    assert.equal(fs.readFileSync(r.files[0].path, 'utf8'), 'ip,alias\n1.2.3.4,5.6.7.8\n');

    const evil = path.join(dir, 'evil.zip');
    await fsp.writeFile(evil, makeZip('evil.zip', { '../escape.csv': 'pwned' }));
    await assert.rejects(
      () => extractArchive(evil, path.join(dir, 'out-evil')),
      /unsafe zip member path/,
    );
    assert.equal(fs.existsSync(path.join(dir, 'escape.csv')), false); // nothing escaped outDir's parent
  });

  it('plain (non-archive) file: returns empty result, kind null', async () => {
    const p = await w('raw.csv', 'a\n');
    const r = await extractArchive(p, path.join(dir, 'out-raw'));
    assert.deepEqual(r, { files: [], kind: null });
  });

  it('bundleFiles re-packs members into one tar.gz preserving relative names', async () => {
    // Extract a nested bundle, then re-bundle just the Blocks member.
    const tgz = await makeTar({
      'GeoLite2-Country-CSV_20261127/Blocks-IPv4.csv': 'network,x\n1.0.0.0/8,1\n',
      'GeoLite2-Country-CSV_20261127/Locations-en.csv': 'geoname_id,y\n1,a\n',
    }, 'rebundle-src.tar.gz');
    const out = path.join(dir, 'out-rebundle');
    const r = await extractArchive(tgz, out);

    const dest = path.join(dir, 'repacked.tar.gz');
    await bundleFiles(r.files, dest);

    // The re-packed archive must extract back to the SAME member layout
    // (shared top folder stripped, sibling structure intact).
    const out2 = path.join(dir, 'out-repacked');
    const r2 = await extractArchive(dest, out2);
    assert.equal(r2.kind, 'tar.gz');
    assert.deepEqual(
      r2.files.map((f) => f.name).sort(),
      ['Blocks-IPv4.csv', 'Locations-en.csv'],
    );
    const blocks = r2.files.find((f) => f.name === 'Blocks-IPv4.csv')!;
    assert.equal(fs.readFileSync(blocks.path, 'utf8'), 'network,x\n1.0.0.0/8,1\n');
  });

  it('bundleFiles is order-independent for mixed-depth members (no .. paths)', async () => {
    const out = path.join(dir, 'out-mixed');
    await fsp.mkdir(path.join(out, 'sub'), { recursive: true });
    await fsp.writeFile(path.join(out, 'a.csv'), 'top-level\n');
    await fsp.writeFile(path.join(out, 'sub', 'b.csv'), 'nested\n');
    const files = [
      { name: 'sub/b.csv', path: path.join(out, 'sub', 'b.csv') }, // deeper file FIRST
      { name: 'a.csv', path: path.join(out, 'a.csv') },
    ];
    const dest = path.join(dir, 'mixed.tar.gz');
    await bundleFiles(files, dest);

    const out2 = path.join(dir, 'out-mixed-repacked');
    const r2 = await extractArchive(dest, out2);
    assert.deepEqual(r2.files.map((f) => f.name).sort(), ['a.csv', 'sub/b.csv']);
  });

  it('bundleFiles throws on empty input', async () => {
    await assert.rejects(() => bundleFiles([], path.join(dir, 'empty.tar.gz')), /nothing to bundle/);
  });
});
