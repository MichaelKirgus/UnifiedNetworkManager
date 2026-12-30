import { describe, it, expect } from 'vitest';
import { bytesToB64u, toAuthenticationResponseJSON, toRegistrationResponseJSON } from './webauthn';

const ab = (...bytes: number[]) => new Uint8Array(bytes).buffer;

describe('bytesToB64u', () => {
  it('encodes base64url without padding', () => {
    expect(bytesToB64u(ab(1, 2, 3))).toBe('AQID');
  });
  it('maps + to - and strips padding', () => {
    // 0xFB → standard "+w==" → base64url "-w"
    expect(bytesToB64u(ab(251))).toBe('-w');
    // 0x00 0xFF 0x8A → standard "AP+K" → base64url "AP-K"
    expect(bytesToB64u(ab(0, 255, 138))).toBe('AP-K');
  });
  it('maps / to _', () => {
    // 0x00 0xFF 0xC0 → standard "AP/A" → base64url "AP_A"
    expect(bytesToB64u(ab(0, 255, 192))).toBe('AP_A');
  });
  it('empty/null → empty string', () => {
    expect(bytesToB64u(ab())).toBe('');
    expect(bytesToB64u(null)).toBe('');
  });
});

// Fake native credential whose binary fields are REAL ArrayBuffers —
// this is exactly what JSON.stringify mangles to {} today (F1).
function fakeAssertionCredential(userHandle: ArrayBuffer | null = null) {
  return {
    id: 'cred-1',
    rawId: ab(1, 2, 3),
    type: 'public-key',
    getClientExtensionResults: () => ({}),
    response: {
      clientDataJSON: ab(4, 5),
      authenticatorData: ab(6, 7),
      signature: ab(8, 9),
      userHandle,
    },
  } as unknown as PublicKeyCredential;
}

describe('toAuthenticationResponseJSON', () => {
  it('converts every binary field to a base64url STRING (F1 regression pin)', () => {
    const json = toAuthenticationResponseJSON(fakeAssertionCredential()) as any;
    expect(typeof json.rawId).toBe('string');
    expect(typeof json.response.clientDataJSON).toBe('string');
    expect(typeof json.response.authenticatorData).toBe('string');
    expect(typeof json.response.signature).toBe('string');
    expect(json.id).toBe('cred-1');
    expect(json.response.userHandle).toBeUndefined(); // omitted when null
  });
  it('keeps a present userHandle as base64url string', () => {
    const json = toAuthenticationResponseJSON(fakeAssertionCredential(ab(9))) as any;
    expect(typeof json.response.userHandle).toBe('string');
  });
  it('survives JSON round-trip as strings, never {}', () => {
    const json = toAuthenticationResponseJSON(fakeAssertionCredential());
    const round = JSON.parse(JSON.stringify(json));
    expect(round.rawId).toBe(bytesToB64u(ab(1, 2, 3)));
    expect(round.response.authenticatorData).toBe(bytesToB64u(ab(6, 7)));
  });
});

describe('toRegistrationResponseJSON', () => {
  it('converts attestation fields + transports', () => {
    const cred = {
      id: 'cred-2', rawId: ab(1), type: 'public-key',
      getClientExtensionResults: () => ({}),
      response: {
        attestationObject: ab(2), clientDataJSON: ab(3),
        getTransports: () => ['internal'],
      },
    } as unknown as PublicKeyCredential;
    const json = toRegistrationResponseJSON(cred) as any;
    expect(typeof json.response.attestationObject).toBe('string');
    expect(typeof json.response.clientDataJSON).toBe('string');
    expect(json.response.transports).toEqual(['internal']);
  });
});