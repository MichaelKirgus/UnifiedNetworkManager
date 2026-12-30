/** Jest config for the LANCOM LCOS plugin's pure-logic unit tests (ts-jest, node env). */
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/src', '<rootDir>/test'],
  testMatch: ['**/*.test.ts'],
  // @unm/snmp-client requires `net-snmp` at runtime; it is a pure-JS dep that
  // is not installed in this offline environment and these unit tests never
  // perform live SNMP (the router side is faked). Stub it so the package loads.
  moduleNameMapper: {
    '^net-snmp$': '<rootDir>/jest/net-snmp-stub.js',
  },
  // The repo builds with TypeScript 7 (native compiler, no JS compiler API),
  // which ts-jest cannot drive. Route the transform through a small wrapper
  // that hands ts-jest the TypeScript 6 JS API (@typescript/typescript6)
  // before it loads — see jest/ts-jest-ts6.js (copied from packages/plugin-sdk).
  // `npm run build` keeps using the real `typescript` (tsc 7) untouched.
  transform: {
    '^.+\\.tsx?$': [
      '<rootDir>/jest/ts-jest-ts6.js',
      { compiler: '@typescript/typescript6', tsconfig: { types: ['node', 'jest'] } },
    ],
  },
};