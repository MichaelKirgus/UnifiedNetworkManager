/** Jest config for the MikroTik SwOS plugin's pure-logic unit tests (ts-jest, node env). */
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/src', '<rootDir>/test'],
  testMatch: ['**/*.test.ts'],
  // The repo builds with TypeScript 7 (native compiler, no JS compiler API),
  // which ts-jest cannot drive. Route the transform through a small wrapper
  // that hands ts-jest the TypeScript 6 JS API (@typescript/typescript6)
  // before it loads — see jest/ts-jest-ts6.js (mirrored from plugins/icmp,
  // same as plugins/wled). `npm run build` keeps using the real `typescript`
  // (tsc 7) untouched.
  //
  // NOTE: this plugin declares no jest devDependency of its own — the suite
  // runs against a sibling workspace's installed jest (see the wave-2
  // task-4 report for the exact command). The config itself is standard.
  transform: {
    '^.+\\.tsx?$': [
      '<rootDir>/jest/ts-jest-ts6.js',
      { compiler: '@typescript/typescript6', tsconfig: { types: ['node', 'jest'] } },
    ],
  },
};
