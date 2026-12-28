/** Jest config for the netcup SCP plugin's pure-logic tests (ts-jest, node env).
 *
 *  Mirrors ix-truenas/opnsense/openwrt: the repo builds with TypeScript 7 (native
 *  compiler, no JS compiler API), which ts-jest cannot drive, so the transform
 *  routes through jest/ts-jest-ts6.js — a small wrapper that hands ts-jest the
 *  TypeScript 6 JS API (@typescript/typescript6) before it loads. `npm run build`
 *  keeps using the real `typescript` (tsc 7) untouched.
 */
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/src'],
  testMatch: ['**/*.test.ts'],
  transform: {
    '^.+\\.tsx?$': [
      '<rootDir>/jest/ts-jest-ts6.js',
      { compiler: '@typescript/typescript6', tsconfig: { types: ['node', 'jest'] } },
    ],
  },
};