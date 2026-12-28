/** Jest config for the ix-truenas plugin's unit tests (ts-jest, node env).
 *
 *  Mirrors opnsense/openwrt: the repo builds with TypeScript 7 (native compiler,
 *  no JS compiler API), which ts-jest cannot drive, so the transform routes through
 *  jest/ts-jest-ts6.js — a small wrapper that hands ts-jest the TypeScript 6 JS API
 *  (@typescript/typescript6) before it loads. `npm run build` keeps using the real
 *  `typescript` (tsc 7) untouched.
 *
 *  Unit tests live in test/ (state-aware TruenasClient stubs); the end-to-end
 *  smoke-test.ts at the plugin root is a standalone ts-node script, not a jest test.
 */
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/src', '<rootDir>/test'],
  testMatch: ['**/*.test.ts'],
  transform: {
    '^.+\\.tsx?$': [
      '<rootDir>/jest/ts-jest-ts6.js',
      { compiler: '@typescript/typescript6', tsconfig: { types: ['node', 'jest'] } },
    ],
  },
};