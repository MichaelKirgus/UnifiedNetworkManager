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
 *        Node resolves to the root `typescript` package = the TS7 stub,
 *        crashing on `ModuleKind`.
 *   This wrapper seeds require.cache for that stub's resolved path with the
 *   TS6 API before ts-jest is loaded, so path (2) gets a real compiler too.
 *
 * The root `typescript` (tsc 7) used by `npm run build` is untouched: this
 * only affects what ts-jest sees inside jest workers, at runtime, in-memory.
 */
'use strict';

const ts6 = require('@typescript/typescript6');
const tsStub = require.resolve('typescript');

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

module.exports = require('ts-jest');
