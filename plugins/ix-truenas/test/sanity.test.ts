/**
 * Infrastructure guard for the plugin's jest setup (ts-jest via the TS6
 * wrapper). Also proves the @unm/plugin-sdk file: dependency resolves and its
 * dist exports load under jest — if this fails, the test runner is broken,
 * not the code under test.
 */

import { parseDiskstats, storageIoDescriptors } from '@unm/plugin-sdk';

describe('jest infrastructure', () => {
  it('runs', () => {
    expect(1 + 1).toBe(2);
  });

  it('resolves @unm/plugin-sdk dist exports', () => {
    expect(typeof parseDiskstats).toBe('function');
    expect(storageIoDescriptors()).toHaveLength(6);
  });
});