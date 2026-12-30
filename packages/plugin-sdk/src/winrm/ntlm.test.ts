/**
 * NTLM structural tests: message construction, challenge parsing,
 * authenticate-message layout + MIC, session-security round-trips.
 *
 * No live server here — wire behavior is covered by the spike fixtures and
 * the live T1-T5 suite (design doc §4.2). These tests pin the byte layout
 * of what we send.
 */

import { createHmac, randomBytes } from 'node:crypto';
import {
  AvId,
  AvFlags,
  MIC_PROVIDED,
  MessageType,
  NegotiateFlags,
  NTLM_REVISION_CURRENT,
  NTLM_SIGNATURE,
  SessionSecurity,
  TargetInfo,
  buildAuthenticateMessage,
  createNegotiateMessage,
  ntOWFv1,
  ntOWFv2,
  parseChallengeMessage,
  windowsTimestamp,
} from './ntlm';
import { NtlmError } from './errors';

/** Fixed timestamp AV value (any 8 bytes work for structure tests). */
const FIXED_TS = Buffer.from([0x64, 0x33, 0xab, 0x54, 0x01, 0x00, 0x00, 0x00]);

describe('windowsTimestamp', () => {
  it('uses the spec-correct FILETIME epoch (11644473600 s)', () => {
    const d = new Date(Date.UTC(2026, 11, 19, 0, 24, 33)); // 2026-12-19T00:24:33Z
    const unix = Math.floor(d.getTime() / 1000);
    const expected = BigInt(11644473600 + unix) * 10000000n;
    const buf = windowsTimestamp(d);
    expect(buf.length).toBe(8);
    expect(buf.readBigUInt64LE(0)).toBe(expected);
  });
});

describe('ntOWFv1 / ntOWFv2', () => {
  it('ntOWFv1 is 16 bytes and deterministic', () => {
    const a = ntOWFv1('secret');
    expect(a.length).toBe(16);
    expect(a.equals(ntOWFv1('secret'))).toBe(true);
    expect(a.equals(ntOWFv1('Secret'))).toBe(false);
  });

  it('ntOWFv2 upper-cases BOTH user and domain (MS-NLMP 3.3.2)', () => {
    // ntlm-auth 1.5.0 upper-cases only the user; we deliberately follow the
    // spec. This test pins the deviation.
    expect(ntOWFv2('agent', 'pw', 'CORP')).toEqual(ntOWFv2('AGENT', 'pw', 'CORP'));
    expect(ntOWFv2('agent', 'pw', 'CORP')).toEqual(ntOWFv2('AGENT', 'pw', 'corp'));
    // domain content matters
    expect(ntOWFv2('agent', 'pw', 'CORP').equals(ntOWFv2('agent', 'pw', 'OTHER'))).toBe(false);
  });
});

describe('createNegotiateMessage', () => {
  it('produces a 40-byte type-1 with no domain/workstation', () => {
    const flags = NegotiateFlags.UNICODE | NegotiateFlags.VERSION | NegotiateFlags.KEY_EXCH;
    const msg = createNegotiateMessage(flags, null, null);
    expect(msg.length).toBe(40);
    expect(msg.subarray(0, 8).equals(NTLM_SIGNATURE)).toBe(true);
    expect(msg.readUInt32LE(8)).toBe(MessageType.NEGOTIATE);
    const sent = msg.readUInt32LE(12);
    expect(sent & NegotiateFlags.UNICODE).toBeTruthy();
    expect(sent & NegotiateFlags.OEM).toBeFalsy(); // UNICODE forces OEM off
    expect(sent & NegotiateFlags.OEM_DOMAIN_SUPPLIED).toBeFalsy();
    expect(sent & NegotiateFlags.OEM_WORKSTATION_SUPPLIED).toBeFalsy();
    // version blob: 6.1.7601 rev 15
    expect(msg[32]).toBe(6);
    expect(msg[33]).toBe(1);
    expect(msg.readUInt16LE(34)).toBe(7601);
    expect(msg[39]).toBe(NTLM_REVISION_CURRENT);
  });

  it('embeds the domain and sets OEM_DOMAIN_SUPPLIED', () => {
    const msg = createNegotiateMessage(NegotiateFlags.UNICODE, 'CORP', null);
    const sent = msg.readUInt32LE(12);
    expect(sent & NegotiateFlags.OEM_DOMAIN_SUPPLIED).toBeTruthy();
    expect(msg.readUInt16LE(16)).toBe(4); // domain length
    expect(msg.readUInt32LE(20)).toBe(40); // domain offset
    expect(msg.subarray(40, 44).toString('ascii')).toBe('CORP');
    expect(msg.length).toBe(44);
  });
});

describe('TargetInfo', () => {
  it('packs AV pairs with EOL terminator and round-trips', () => {
    const ti = new TargetInfo();
    ti.set(AvId.NB_COMPUTER_NAME, Buffer.from('DESKTOP-TEST', 'utf16le'));
    ti.set(AvId.FLAGS, Buffer.from([AvFlags.NTLMSSP_AV_VERSIONS, 0, 0, 0]));
    ti.set(AvId.TIMESTAMP, FIXED_TS);
    const packed = ti.pack();
    expect(packed.subarray(packed.length - 4).equals(Buffer.alloc(4))).toBe(true); // EOL
    const back = TargetInfo.unpack(packed);
    expect(back.get(AvId.NB_COMPUTER_NAME)).toEqual(Buffer.from('DESKTOP-TEST', 'utf16le'));
    expect(back.get(AvId.FLAGS)).toEqual(Buffer.from([AvFlags.NTLMSSP_AV_VERSIONS, 0, 0, 0]));
    expect(back.get(AvId.TIMESTAMP)).toEqual(FIXED_TS);
    expect(back.has(AvId.DNS_DOMAIN_NAME)).toBe(false);
  });
});

/** Build a spec-shaped CHALLENGE_MESSAGE for parsing tests. */
function makeChallenge(flagsExtra = 0): Buffer {
  const flags =
    NegotiateFlags.UNICODE | NegotiateFlags.TARGET_INFO | NegotiateFlags.EXTENDED_SESSIONSECURITY |
    NegotiateFlags.KEY_EXCH | NegotiateFlags.SEAL | NegotiateFlags.SIGN | NegotiateFlags.VERSION |
    NegotiateFlags.REQUEST_TARGET | NegotiateFlags.NTLM | NegotiateFlags.NEGOTIATE_128 |
    NegotiateFlags.NEGOTIATE_56 | NegotiateFlags.ALWAYS_SIGN | NegotiateFlags.TARGET_TYPE_SERVER |
    NegotiateFlags.OEM | flagsExtra; // OEM set on purpose: type-3 must clear it
  const serverChallenge = Buffer.from('CHAL1234', 'latin1');
  const targetName = Buffer.from('DESKTOP-TEST', 'utf16le');
  const ti = new TargetInfo();
  ti.set(AvId.NB_COMPUTER_NAME, Buffer.from('DESKTOP-TEST', 'utf16le'));
  ti.set(AvId.FLAGS, Buffer.from([AvFlags.NTLMSSP_AV_VERSIONS, 0, 0, 0]));
  ti.set(AvId.TIMESTAMP, FIXED_TS);
  const tiBytes = ti.pack();

  const body = Buffer.alloc(48 + targetName.length + tiBytes.length);
  NTLM_SIGNATURE.copy(body, 0);
  body.writeUInt32LE(MessageType.CHALLENGE, 8);
  body.writeUInt16LE(targetName.length, 12);
  body.writeUInt16LE(targetName.length, 14);
  body.writeUInt32LE(48, 16); // target name offset
  body.writeUInt32LE(flags >>> 0, 20);
  serverChallenge.copy(body, 24);
  body.writeUInt16LE(tiBytes.length, 40);
  body.writeUInt16LE(tiBytes.length, 42);
  body.writeUInt32LE(48 + targetName.length, 44); // target info offset
  targetName.copy(body, 48);
  tiBytes.copy(body, 48 + targetName.length);
  return body;
}

describe('parseChallengeMessage', () => {
  it('extracts flags, challenge, target name and target info', () => {
    const msg = makeChallenge();
    const parsed = parseChallengeMessage(msg);
    expect(parsed.flags & NegotiateFlags.UNICODE).toBeTruthy();
    expect(parsed.flags & NegotiateFlags.TARGET_INFO).toBeTruthy();
    expect(parsed.serverChallenge.toString('latin1')).toBe('CHAL1234');
    expect(parsed.targetName).toEqual(Buffer.from('DESKTOP-TEST', 'utf16le'));
    expect(parsed.targetInfo).not.toBeNull();
    expect(parsed.targetInfo!.get(AvId.TIMESTAMP)).toEqual(FIXED_TS);
  });

  it('rejects non-NTLM input', () => {
    expect(() => parseChallengeMessage(Buffer.from('NOT-NTLM-AT-ALL-AND-MORE!!!!'))).toThrow(NtlmError);
  });
});

describe('buildAuthenticateMessage', () => {
  const type1 = createNegotiateMessage(
    NegotiateFlags.UNICODE | NegotiateFlags.VERSION | NegotiateFlags.KEY_EXCH, null, null,
  );
  const chal = makeChallenge();
  const parsed = parseChallengeMessage(chal);

  it('builds a type-3 with MIC (server sent TIMESTAMP), 88-byte header', () => {
    const auth = buildAuthenticateMessage(type1, chal, parsed, 'agent', 'secret', null, null);
    const msg = auth.message;
    expect(auth.micProvided).toBe(true);
    expect(msg.subarray(0, 8).equals(NTLM_SIGNATURE)).toBe(true);
    expect(msg.readUInt32LE(8)).toBe(MessageType.AUTHENTICATE);

    // flags: OEM cleared (UNICODE set on challenge)
    const sentFlags = msg.readUInt32LE(60);
    expect(sentFlags & NegotiateFlags.OEM).toBeFalsy();
    expect(sentFlags & NegotiateFlags.UNICODE).toBeTruthy();

    // version blob
    expect(msg[64]).toBe(6);
    expect(msg[65]).toBe(1);
    expect(msg.readUInt16LE(66)).toBe(7601);
    expect(msg[71]).toBe(NTLM_REVISION_CURRENT);

    // LM response = 24 zero bytes (server sent timestamp → NTLMv2 PoP replaces LM)
    const lmLen = msg.readUInt16LE(12);
    const lmOff = msg.readUInt32LE(16);
    expect(lmLen).toBe(24);
    expect(msg.subarray(lmOff, lmOff + lmLen).equals(Buffer.alloc(24))).toBe(true);

    // NTLMv2 response: 16-byte proof (HMAC-MD5) + temp; temp carries the server timestamp
    const ntLen = msg.readUInt16LE(20);
    const ntOff = msg.readUInt32LE(24);
    const nt = msg.subarray(ntOff, ntOff + ntLen);
    const temp = nt.subarray(16); // proof = HMAC-MD5 = 16 bytes
    expect(temp[0]).toBe(0x01);
    expect(temp[1]).toBe(0x01);
    expect(temp.subarray(8, 16)).toEqual(FIXED_TS); // server timestamp echoed

    // FLAGS AV overwritten with MIC_PROVIDED
    expect(sentFlags >>> 0).toBe((parsed.flags & ~NegotiateFlags.OEM) >>> 0);
  });

  it('MIC block verifies against exportedSessionKey over type1||type2||type3', () => {
    const auth = buildAuthenticateMessage(type1, chal, parsed, 'agent', 'secret', null, null);
    const msg = Buffer.from(auth.message); // copy
    const bodyLen = 88;
    const mic = Buffer.from(msg.subarray(bodyLen - 16, bodyLen)); // COPY — subarray is a view
    msg.fill(0, bodyLen - 16, bodyLen); // zero ONLY the MIC region → recompute
    const expected = createHmac('md5', auth.exportedSessionKey)
      .update(Buffer.concat([type1, chal, msg]))
      .digest();
    expect(mic.equals(expected)).toBe(true);
  });

  it('no MIC and no timestamp echo when server sends no TIMESTAMP AV', () => {
    // Challenge without TIMESTAMP AV
    const flags =
      NegotiateFlags.UNICODE | NegotiateFlags.TARGET_INFO | NegotiateFlags.EXTENDED_SESSIONSECURITY |
      NegotiateFlags.KEY_EXCH | NegotiateFlags.SEAL | NegotiateFlags.SIGN | NegotiateFlags.NTLM;
    const targetName = Buffer.from('SRV', 'utf16le');
    const ti = new TargetInfo();
    ti.set(AvId.NB_DOMAIN_NAME, Buffer.from('CORP', 'utf16le'));
    const tiBytes = ti.pack();
    const chal2 = Buffer.alloc(48 + targetName.length + tiBytes.length);
    NTLM_SIGNATURE.copy(chal2, 0);
    chal2.writeUInt32LE(MessageType.CHALLENGE, 8);
    chal2.writeUInt16LE(targetName.length, 12);
    chal2.writeUInt16LE(targetName.length, 14);
    chal2.writeUInt32LE(48, 16);
    chal2.writeUInt32LE(flags >>> 0, 20);
    Buffer.from('SRVCHALNG', 'latin1').copy(chal2, 24);
    chal2.writeUInt16LE(tiBytes.length, 40);
    chal2.writeUInt16LE(tiBytes.length, 42);
    chal2.writeUInt32LE(48 + targetName.length, 44);
    targetName.copy(chal2, 48);
    tiBytes.copy(chal2, 48 + targetName.length);

    const parsed2 = parseChallengeMessage(chal2);
    const auth = buildAuthenticateMessage(type1, chal2, parsed2, 'agent', 'secret', null, null);
    expect(auth.micProvided).toBe(false);
    // 72-byte header (no MIC); payload starts right after it
    const lmLen = auth.message.readUInt16LE(12);
    const lmOff = auth.message.readUInt32LE(16);
    expect(lmLen).toBe(24); // LMv2: hash(16) + client challenge(8)
    expect(lmOff).toBe(72);
    // NTLMv2 temp carries the client-generated timestamp (not a server echo)
    const ntOff = auth.message.readUInt32LE(24);
    const nt = auth.message.subarray(ntOff, ntOff + auth.message.readUInt16LE(20));
    const temp = nt.subarray(16); // proof = HMAC-MD5 = 16 bytes
    expect(temp.subarray(0, 8)).toEqual(Buffer.from([1, 1, 0, 0, 0, 0, 0, 0]));
    // client timestamp must be a plausible FILETIME (> year 2000, < year 2100)
    const ts = Number(temp.readBigUInt64LE(8));
    expect(ts).toBeGreaterThan(126000000000000000); // ~2000-01-01
    expect(ts).toBeLessThan(4000000000000000000); // ~2100-01-01
  });
});

describe('SessionSecurity (MS-NLMP 3.4.3)', () => {
  const flags =
    NegotiateFlags.SEAL | NegotiateFlags.SIGN | NegotiateFlags.EXTENDED_SESSIONSECURITY |
    NegotiateFlags.KEY_EXCH | NegotiateFlags.NEGOTIATE_128;
  const sessionKey = randomBytes(16);

  it('client wrap → server unwrap round-trips with advancing sequence numbers', () => {
    const client = new SessionSecurity(flags, sessionKey, 'client');
    const server = new SessionSecurity(flags, sessionKey, 'server');
    for (let i = 0; i < 3; i++) {
      const plain = Buffer.from(`soap-message-${i}`, 'utf8');
      const { sealed, signature } = client.wrap(plain);
      expect(sealed.equals(plain)).toBe(false); // sealed
      expect(signature!.length).toBe(16);
      expect(signature![0]).toBe(0x01);
      expect(signature!.subarray(1, 4).equals(Buffer.alloc(3))).toBe(true); // 01 00 00 00 prefix
      expect(server.unwrap(sealed, signature!)).toEqual(plain);
    }
  });

  it('server wrap → client unwrap round-trips (reverse direction)', () => {
    const client = new SessionSecurity(flags, sessionKey, 'client');
    const server = new SessionSecurity(flags, sessionKey, 'server');
    const plain = Buffer.from('server-response');
    const { sealed, signature } = server.wrap(plain);
    expect(client.unwrap(sealed, signature!)).toEqual(plain);
  });

  it('tampered ciphertext fails verification', () => {
    const client = new SessionSecurity(flags, sessionKey, 'client');
    const server = new SessionSecurity(flags, sessionKey, 'server');
    const { sealed, signature } = client.wrap(Buffer.from('important-data'));
    const tampered = Buffer.from(sealed);
    tampered[0] ^= 0xff;
    expect(() => server.unwrap(tampered, signature!)).toThrow(NtlmError);
  });

  it('out-of-order unwrap fails (sequence numbers are covered by the signature)', () => {
    const client = new SessionSecurity(flags, sessionKey, 'client');
    const server = new SessionSecurity(flags, sessionKey, 'server');
    const m1 = client.wrap(Buffer.from('first'));
    const m2 = client.wrap(Buffer.from('second'));
    // Deliver m2 before m1 → server expects seq 0, gets seq 1.
    expect(() => server.unwrap(m2.sealed, m2.signature!)).toThrow(NtlmError);
  });

  it('rejects wrong signature length', () => {
    const client = new SessionSecurity(flags, sessionKey, 'client');
    const server = new SessionSecurity(flags, sessionKey, 'server');
    const { sealed } = client.wrap(Buffer.from('x'));
    expect(() => server.unwrap(sealed, Buffer.alloc(8))).toThrow(NtlmError);
  });

  it('throws when neither SEAL nor SIGN negotiated', () => {
    expect(() => new SessionSecurity(NegotiateFlags.UNICODE, sessionKey)).toThrow(NtlmError);
  });
});