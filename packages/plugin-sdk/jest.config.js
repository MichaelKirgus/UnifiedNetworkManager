/** Jest config for the plugin SDK's pure-logic unit tests (ts-jest, node env). */
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/src'],
  testMatch: ['**/*.test.ts'],
  // The repo builds with TypeScript 7 (native compiler, no JS compiler API),
  // which ts-jest cannot drive. Route the transform through a small wrapper
  // that hands ts-jest the TypeScript 6 JS API (@typescript/typescript6)
  // before it loads — see jest/ts-jest-ts6.js. `npm run build` keeps using
  // the real `typescript` (tsc 7) untouched.
  //
  // TS6 does not auto-include @types packages, and the build tsconfig.json
  // must stay byte-for-byte identical for `npm run build` (tsc 7), so the
  // test-runner + node global types are fed to ts-jest here instead. This is
  // the same explicit `types` approach generic-ssh uses in its tsconfig; it
  // only affects what ts-jest type-checks, never the published build.
  transform: {
    '^.+\\.tsx?$': [
      '<rootDir>/jest/ts-jest-ts6.js',
      { compiler: '@typescript/typescript6', tsconfig: { types: ['node', 'jest'] } },
    ],
  },
};
