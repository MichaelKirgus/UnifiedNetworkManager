/** Jest config — colocated unit tests in src/ + integration tests in test/. */
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/src', '<rootDir>/test'],
  testMatch: ['**/*.test.ts'],
  // The repo builds with TypeScript 7 (native compiler, no JS compiler API),
  // which ts-jest cannot drive. Route the transform through a small wrapper
  // that hands ts-jest the TypeScript 6 JS API (@typescript/typescript6)
  // before it loads — see jest/ts-jest-ts6.js. `npm run build` keeps using
  // the real `typescript` (tsc) untouched.
  transform: {
    '^.+\\.tsx?$': [
      '<rootDir>/jest/ts-jest-ts6.js',
      { compiler: '@typescript/typescript6', tsconfig: { types: ['node', 'jest'] } },
    ],
  },
};
