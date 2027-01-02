/** Jest config for the LANCOM SX plugin's pure-logic unit tests (ts-jest, node env). */
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/src', '<rootDir>/test'],
  testMatch: ['**/*.test.ts'],
  // The repo builds with TypeScript 7 (native compiler, no JS compiler API),
  // which ts-jest cannot drive. Route the transform through a small wrapper
  // that hands ts-jest the TypeScript 6 JS API (@typescript/typescript6)
  // before it loads — see jest/ts-jest-ts6.js. This plugin HAS a local
  // node_modules/typescript (TS7 7.1.2 stub) while ts-jest resolves from
  // packages/plugin-sdk, so the wrapper follows the plugins/fbox BOTH-STUB
  // family (fbox / mikrotik-swos / generic-ipmi / zabbix / generic-ntp) and
  // seeds both candidate stub paths (the single-stub lancom-lx variant fails
  // cold-cache runs here). `npm run build` keeps using the real `typescript`
  // (tsc 7) untouched.
  transform: {
    '^.+\\.tsx?$': [
      '<rootDir>/jest/ts-jest-ts6.js',
      { compiler: '@typescript/typescript6', tsconfig: { types: ['node', 'jest'] } },
    ],
  },
};