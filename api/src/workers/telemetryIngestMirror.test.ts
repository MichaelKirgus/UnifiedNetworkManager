/**
 * Unit tests for workers/telemetryIngestMirror.ts — the skip-if-unchanged
 * machinery behind the per-poll wholesale rewrites of device_packages and
 * device_updates (see telemetry.ts).
 */

import { fnv1a, canonicalJson, setHash, IngestMirror } from './telemetryIngestMirror';

describe('fnv1a', () => {
  it('is deterministic and 8-char hex', () => {
    expect(fnv1a('hello')).toBe(fnv1a('hello'));
    expect(fnv1a('hello')).toMatch(/^[0-9a-f]{8}$/);
  });

  it('matches the known FNV-1a 32-bit vector for the empty string', () => {
    // Offset basis 0x811c9dc5 with no input bytes.
    expect(fnv1a('')).toBe('811c9dc5');
  });

  it('differs for different inputs (including near-identical ones)', () => {
    expect(fnv1a('pkg|1.0')).not.toBe(fnv1a('pkg|1.1'));
    expect(fnv1a('abc')).not.toBe(fnv1a('abd'));
  });
});

describe('canonicalJson', () => {
  it('is key-order-insensitive for objects (nested included)', () => {
    expect(canonicalJson({ a: 1, b: { x: 2, y: [3, 4] } })).toBe(
      canonicalJson({ b: { y: [3, 4], x: 2 }, a: 1 }),
    );
  });

  it('preserves array order and primitives', () => {
    expect(canonicalJson([1, 'two', null, true])).toBe('[1,"two",null,true]');
    expect(canonicalJson(null)).toBe('null');
    expect(canonicalJson(42)).toBe('42');
    expect(canonicalJson('x')).toBe('"x"');
  });

  it('escapes keys like JSON.stringify does', () => {
    expect(canonicalJson({ 'a"b': 1 })).toBe('{"a\\"b":1}');
  });
});

describe('setHash', () => {
  it('is order-insensitive over the row set', () => {
    const a = ['row-one', 'row-two', 'row-three'];
    const b = ['row-three', 'row-one', 'row-two'];
    expect(setHash(a)).toBe(setHash(b));
  });

  it('changes when any row changes or the set size changes', () => {
    const base = ['a|1.0', 'b|2.0'];
    expect(setHash(base)).not.toBe(setHash(['a|1.1', 'b|2.0']));
    expect(setHash(base)).not.toBe(setHash(['a|1.0']));
    expect(setHash(base)).not.toBe(setHash([])); // empty ≠ non-empty (authoritative wipe)
  });

  it('is stable across key-order churn of the same content', () => {
    // Simulates a plugin re-emitting identical extras with different key orders.
    const poll1 = [`${canonicalJson({ arch: 'amd64', ver: '1' })}`];
    const poll2 = [`${canonicalJson({ ver: '1', arch: 'amd64' })}`];
    expect(setHash(poll1)).toBe(setHash(poll2));
  });
});

describe('IngestMirror', () => {
  const T0 = 1_700_000_000_000;
  const TOUCH = 3_600_000; // 1 h

  it('never skips the first poll (no previous write)', () => {
    const m = new IngestMirror();
    expect(m.checkSkip('d|p', 'abc', TOUCH, T0)).toBeNull();
  });

  it('skips identical content inside the touch window', () => {
    const m = new IngestMirror();
    m.recordWrite('d|p', 'abc', T0);
    expect(m.checkSkip('d|p', 'abc', TOUCH, T0 + 29 * 60_000)).not.toBeNull();
  });

  it('does not skip when content changed (version bump)', () => {
    const m = new IngestMirror();
    m.recordWrite('d|p', 'abc', T0);
    expect(m.checkSkip('d|p', 'def', TOUCH, T0 + 1_000)).toBeNull();
  });

  it('does not skip empty↔non-empty transitions (authoritative wipe both ways)', () => {
    const m = new IngestMirror();
    m.recordWrite('d|p', setHash(['a|1.0']), T0);
    expect(m.checkSkip('d|p', setHash([]), TOUCH, T0 + 1_000)).toBeNull(); // wipe must run
    m.recordWrite('d|p', setHash([]), T0 + 2_000);
    expect(m.checkSkip('d|p', setHash(['a|1.0']), TOUCH, T0 + 3_000)).toBeNull(); // re-appearance must run
  });

  it('re-writes untouched-but-stale rows to refresh collectedAt', () => {
    const m = new IngestMirror();
    m.recordWrite('d|p', 'abc', T0);
    expect(m.checkSkip('d|p', 'abc', TOUCH, T0 + TOUCH)).toBeNull(); // exactly at the boundary → stale
  });

  it('touchMs = 0 disables skipping entirely (legacy per-poll rewrite)', () => {
    const m = new IngestMirror();
    m.recordWrite('d|p', 'abc', T0);
    expect(m.checkSkip('d|p', 'abc', 0, T0 + 1_000)).toBeNull();
  });

  it('tracks keys independently', () => {
    const m = new IngestMirror();
    m.recordWrite('d1|p', 'abc', T0);
    expect(m.checkSkip('d2|p', 'abc', TOUCH, T0 + 1_000)).toBeNull(); // different device → first poll
    expect(m.size).toBe(1);
  });

  it('clear() forgets everything', () => {
    const m = new IngestMirror();
    m.recordWrite('d|p', 'abc', T0);
    m.clear();
    expect(m.size).toBe(0);
    expect(m.checkSkip('d|p', 'abc', TOUCH, T0 + 1_000)).toBeNull();
  });
});
