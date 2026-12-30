/**
 * resolvePluginIdentity passthrough pins (App Observability Plan 2): a
 * plugin's workloadAccess descriptor must reach the /discover payload via
 * the resolved identity — the same contract as the diagnostics descriptor
 * (advertised when declared, key OMITTED when not, so the API's
 * only-overwrite-when-present guard can never be fooled by a null value).
 */
import { resolvePluginIdentity } from './identity';

const BASE = {
  uuid: '00000000-0000-4000-8000-000000000001',
  name: 'Test Plugin',
  version: '1.0.0',
  vendors: ['generic'],
  capabilities: [],
};

describe('resolvePluginIdentity — workloadAccess passthrough', () => {
  it('passes the workloadAccess descriptor through when declared', () => {
    const id = resolvePluginIdentity({
      ...BASE,
      capabilities: ['workloadAccess'],
      workloadAccess: { resolve: true, logs: false, files: false, exec: true },
    });
    expect(id.workloadAccess).toEqual({ resolve: true, logs: false, files: false, exec: true });
  });

  it('omits the workloadAccess key when not declared', () => {
    const id = resolvePluginIdentity({ ...BASE });
    expect(id.workloadAccess).toBeUndefined();
    expect('workloadAccess' in id).toBe(false);
  });
});