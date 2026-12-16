/**
 * Wiring tests for the plan system-actions registry (api/src/plans/systemActions.ts).
 *
 * WHY: the local-mutation allowlist is the ONLY door between the generic
 * plan engine and the destructive/ca mutations — an action id that is not in
 * LOCAL_ACTION_IDS can never execute, and one whose requiredDomainPermission
 * mapping is missing/wrong would skip the ca:certs:delete gate entirely
 * (creation, execute, retry and bulk-execute all consult this map).
 */
jest.mock('../ca/mutations', () => ({
  deleteWifiCert: jest.fn(),
  enrollWifiCert: jest.fn(),
  revokeWifiCert: jest.fn(),
  revokeWifiCerts: jest.fn(),
}));
// radius/mutations pulls in ../db (ESM-only uuid under ts-jest) — the repo's
// established pattern is to mock the mutation modules at this boundary.
jest.mock('../radius/mutations', () => ({
  createNasClient: jest.fn(),
  updateNasClient: jest.fn(),
  deleteNasClient: jest.fn(),
  deleteNasClients: jest.fn(),
  createProfile: jest.fn(),
  updateProfile: jest.fn(),
  deleteProfile: jest.fn(),
  deleteProfiles: jest.fn(),
}));

import { deleteWifiCert } from '../ca/mutations';
import {
  isLocalMutationAction,
  requiredDomainPermission,
  runLocalMutationStep,
  systemPlanLabel,
} from './systemActions';

const mockDelete = deleteWifiCert as jest.Mock;

describe('ca.client-cert.delete system action', () => {
  beforeEach(() => {
    mockDelete.mockReset();
  });

  it('is registered as a local-mutation action', () => {
    expect(isLocalMutationAction('ca.client-cert.delete')).toBe(true);
  });

  it('maps to the dedicated ca:certs:delete domain permission', () => {
    // This map is the gate for plan creation, execute, retry AND bulk-execute
    // — a missing entry here would silently bypass the new permission.
    expect(requiredDomainPermission('ca.client-cert.delete')).toBe('ca:certs:delete');
  });

  it('has a human-readable plan label', () => {
    expect(systemPlanLabel('ca.client-cert.delete')).toBe('Delete EAP-TLS client certificate');
  });

  it('executes via deleteWifiCert with the trimmed serial and returns its result', async () => {
    mockDelete.mockResolvedValue({
      serial: 'ab12',
      name: 'alice-phone',
      profileDeleted: true,
      invitesRevoked: 0,
    });
    const result = await runLocalMutationStep('ca.client-cert.delete', { serial: ' AB12 ' });
    // The executor trims; deleteWifiCert owns case-normalization + validation.
    expect(mockDelete).toHaveBeenCalledWith('AB12');
    expect(result.name).toBe('alice-phone');
    expect(result.profileDeleted).toBe(true);
  });

  it('rejects a missing or blank serial before touching the mutation', async () => {
    await expect(runLocalMutationStep('ca.client-cert.delete', {})).rejects.toThrow(/"serial" is required/);
    await expect(runLocalMutationStep('ca.client-cert.delete', { serial: '   ' })).rejects.toThrow(/"serial" is required/);
    expect(mockDelete).not.toHaveBeenCalled();
  });
});