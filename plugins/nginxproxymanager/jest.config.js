/** Jest config for the nginxproxymanager plugin's pure-logic unit tests (ts-jest, node env). */
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/src'],
  testMatch: ['**/*.test.ts'],
  // The repo builds with TypeScript 7 (native compiler, no JS compiler API),
  // which ts-jest cannot drive. Route the transform through the small wrapper
  // (copied from packages/plugin-sdk/jest/) that hands ts-jest the TypeScript 6
  // JS API (@typescript/typescript6) before it loads — same pattern as the SDK.
  // `npm run build` keeps using the real `typescript` (tsc 7) untouched.
  transform: {
    '^.+\\.tsx?$': [
      '<rootDir>/jest/ts-jest-ts6.js',
      { compiler: '@typescript/typescript6', tsconfig: { types: ['node', 'jest'] } },
    ],
  },
};