/** Jest config for the MikroTik RouterOS plugin's pure-logic tests (ts-jest, node env). */
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/src'],
  testMatch: ['**/*.test.ts'],
};
