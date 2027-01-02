/**
 * Jest transform wrapper that pins ts-jest to the TypeScript 6 JS compiler API.
 *
 * Why this exists:
 *   The repo builds with TypeScript 7 (the native compiler). Its `typescript`
 *   package only exposes version info — no JavaScript compiler API — so
 *   ts-jest 29 cannot drive it ("does not expose the JavaScript compiler API
 *   required by ts-jest"). ts-jest resolves its compiler two ways:
 *     1. the `compiler` transform option (used by its ConfigSet) — pointed at
 *        `@typescript/typescript6` in jest.config.js;
 *     2. hardcoded `require("typescript")` calls inside its own dist
 *        (transpile-module.js, ts-compiler.js, ts-jest-transformer.js), which
 *        Node resolves to whichever `typescript` package sits next to ts-jest
 *        — the TS7 stub — crashing on `ModuleKind`.
 *   This wrapper seeds require.cache for those stub paths with the TS6 API
 *   before ts-jest is loaded, so path (2) gets a real compiler too.
 *
 * This plugin HAS a local node_modules/typescript (the TS7 7.1.2 stub) while
 * ts-jest resolves from packages/plugin-sdk, so the single-stub lancom-lx
 * variant failed cold-cache runs: the stub next to ts-jest was never seeded.
 * Following the plugins/fbox both-stub variant, every candidate stub path is
 * therefore seeded.
 *
 * The root `typescript` (tsc 7) used by `npm run build` is untouched: this
 * only affects what ts-jest sees inside jest workers, at runtime, in-memory.
 */
'use strict';

const path = require('path');

const ts6 = require('@typescript/typescript6');

// Every `typescript` package ts-jest might resolve to via its hardcoded
// require(): one next to this wrapper, and one next to ts-jest itself (the
// sibling workspace's copy when jest runs through NODE_PATH).
const candidates = [require.resolve('typescript')];
try {
  candidates.push(require.resolve('typescript', { paths: [path.dirname(require.resolve('ts-jest'))] }));
} catch {
  // ts-jest not resolvable from here — the candidate above still gets seeded.
}

for (const tsStub of new Set(candidates)) {
  if (!require.cache[tsStub]) {
    require.cache[tsStub] = {
      id: tsStub,
      filename: tsStub,
      loaded: true,
      exports: ts6,
      children: [],
      paths: [],
    };
  }
}

module.exports = require('ts-jest');
