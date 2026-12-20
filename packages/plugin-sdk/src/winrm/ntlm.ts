/**
 * NTLM client-side implementation (MS-NLMP), restricted to what the WinRM
 * plugin needs: NTLMv2 authentication + extended-session-security message
 * sealing/signing.
 *
 * Port of ntlm-auth 1.5.0 (MIT, Jordan Borean) — the library that proved the
 * wire behavior against the spike target on 2026-12-19 — plus pywinrm's
 * usage pattern. Scope reductions vs. ntlm-auth, deliberate:
 *
 *  - NTLMv2 only (compat level 3). No NTLMv1/LM: those need DES and are
 *    dead on any Windows this plugin targets.
 *  - Extended-session-security signatures only (flag 0x00080000). Every
 *    modern Windows server offers it; the legacy CRC32 signature path is
 *    not implemented.
 *  - No SPNEGO/GSS-API wrapping: the spike proved the target accepts bare
 *    NTLM tokens under the `Negotiate` scheme label (design doc §4.2).
 *  - No NT-hash passthrough (credentials are plaintext passwords here).
 *
 * One deliberate deviation from ntlm-auth: `ntOWFv2` upper-cases BOTH user
 * and domain per MS-NLMP 3.3.2 (ntlm-auth 1.5.0 upper-cases only the user —
 * harmless when the domain is empty, wrong for mixed-case domain accounts).
 */

import { createHmac, randomBytes, createHash } from 'node:crypto';
import { md4 } from './md4';
import { RC4 } from './rc4';
import { NtlmError } from './errors';

/** "NTLMSSP\0" — signature prefix of every NTLM message. */
export const NTLM_SIGNATURE = Buffer.from([0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00]);

/** NTLM message type codes (MS-NLMP 2.2.1). */
export const MessageType = { NEGOTIATE: 1, CHALLENGE: 2, AUTHENTICATE: 3 } as const;

/**
 * NegotiateFlags (MS-NLMP 2.2.2.5). Values are plain numbers; JS handles
 * 0x80000000 fine below 2^53. Use `>>> 0` when writing to a u32 field.
 */
export const NegotiateFlags = {
  NEGOTIATE_56: 0x80000000,
  KEY_EXCH: 0x40000000,
  NEGOTIATE_128: 0x20000000,
  VERSION: 0x02000000,
  TARGET_INFO: 0x00800000,
  REQUEST_NON_NT_SESSION_KEY: 0x00400000,
  IDENTITY: 0x00100000,
  EXTENDED_SESSIONSECURITY: 0x00080000,
  TARGET_TYPE_SERVER: 0x00020000,
  TARGET_TYPE_DOMAIN: 0x00010000,
  ALWAYS_SIGN: 0x00008000,
  OEM_WORKSTATION_SUPPLIED: 0x00002000,
  OEM_DOMAIN_SUPPLIED: 0x00001000,
  ANONYMOUS: 0x00000800,
  NTLM: 0x00000200,
  LM_KEY: 0x00000080,
  DATAGRAM: 0x00000040,
  SEAL: 0x00000020,
  SIGN: 0x00000010,
  REQUEST_TARGET: 0x00000004,
  OEM: 0x00000002,
  UNICODE: 0x00000001,
} as const;

/** Target-info AV IDs (MS-NLMP 2.2.2.5 / MS-NLTP). */
export const AvId = {
  MSV_AV_EOL: 0x0000,
  NB_COMPUTER_NAME: 0x0001,
  NB_DOMAIN_NAME: 0x0002,
  DNS_COMPUTER_NAME: 0x0003,
  DNS_DOMAIN_NAME: 0x0004,
  DNS_TREE_NAME: 0x0005,
  FLAGS: 0x0006,
  TIMESTAMP: 0x0007,
  SINGLE_HOST: 0x0008,
  TARGET_NAME: 0x0009,
  CHANNEL_BINDINGS: 0x000a,
} as const;

/** Target-info FLAGS AV bit values. */
export const AvFlags = {
  NTLMSSP_AV_VERSIONS: 0x0001,
  NTLMSSP_AV_WORKSTATION_ID: 0x0002,
  NTLMSSP_AV_DOMAIN_ID: 0x0004,
  NTLMSSP_AV_FULL_DNS: 0x0008,
} as const;

/** The "MIC provided" flag value written into the FLAGS AV (MS-NLMP 3.1.5.12). */
export const MIC_PROVIDED = 0x00000002;

/** Key-derivation magic constants (MS-NLMP 3.4.5.1 / ntlm-auth SignSealConstants). */
const CLIENT_SIGNING = Buffer.from(
  'session key to client-to-server signing key magic constant\x00', 'latin1');
const SERVER_SIGNING = Buffer.from(
  'session key to server-to-client signing key magic constant\x00', 'latin1');
const CLIENT_SEALING = Buffer.from(
  'session key to client-to-server sealing key magic constant\x00', 'latin1');
const SERVER_SEALING = Buffer.from(
  'session key to server-to-client sealing key magic constant\x00', 'latin1');

/** NTLM revision byte written into NEGOTIATE/CHALLENGE/AUTHENTICATE messages. */
export const NTLM_REVISION_CURRENT = 15;

const md5 = (data: Buffer): Buffer => createHash('md5').update(data).digest();
const hmacMd5 = (key: Buffer, data: Buffer): Buffer => createHmac('md5', key).update(data).digest();

/**
 * NTLMv1 password hash (NTOWFv1): MD4(UTF-16LE(password)).
 * Also the base of the NTLMv2 hash.
 */
export function ntOWFv1(password: string): Buffer {
  return md4(Buffer.from(password, 'utf16le'));
}

/**
 * NTLMv2 user hash (NTLMv2_Hash, MS-NLMP 3.3.2):
 *   HMAC_MD5(NTOWFv1, UTF-16LE(Upper(user) + Upper(domain)))
 */
export function ntOWFv2(user: string, password: string, domain?: string | null): Buffer {
  const ntHash = ntOWFv1(password);
  const ident = Buffer.from(user.toUpperCase() + (domain || '').toUpperCase(), 'utf16le');
  return hmacMd5(ntHash, ident);
}

/**
 * Windows FILETIME for "now": 100ns ticks since 1601-01-01 UTC, as 8 LE bytes.
 * Epoch difference 1601→1970 = 134774 days = 11644473600 seconds.
 *
 * NOTE: ntlm-auth 1.5.0 hardcodes 116444736000 here — 10x too large (latent
 * bug: Windows servers always send their own TIMESTAMP AV, so the client-side
 * fallback rarely runs, and servers do not validate the value; the spike VM's
 * challenge timestamp decodes to exactly "now" with the correct constant).
 * This port uses the spec-correct value.
 */
export function windowsTimestamp(date: Date = new Date()): Buffer {
  const unixSeconds = Math.floor(date.getTime() / 1000);
  const ticks = BigInt(11644473600 + unixSeconds) * 10000000n;
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64LE(ticks);
  return buf;
}

/**
 * Target-info AV pair list (MS-NLTP 2.2.2.5): `<u16 type><u16 length><value>`
 * pairs terminated by a zero AV (EOL).
 */
export class TargetInfo {
  private readonly fields = new Map<number, Buffer>();

  set(avId: number, value: Buffer): void {
    this.fields.set(avId, value);
  }

  get(avId: number): Buffer | undefined {
    return this.fields.get(avId);
  }

  has(avId: number): boolean {
    return this.fields.has(avId);
  }

  *entries(): IterableIterator<[number, Buffer]> {
    yield* this.fields.entries();
  }

  pack(): Buffer {
    const parts: Buffer[] = [];
    for (const [avId, value] of this.fields) {
      if (avId === AvId.MSV_AV_EOL) continue;
      const hdr = Buffer.alloc(4);
      hdr.writeUInt16LE(avId, 0);
      hdr.writeUInt16LE(value.length, 2);
      parts.push(hdr, value);
    }
    parts.push(Buffer.from([0x00, 0x00, 0x00, 0x00])); // EOL
    return Buffer.concat(parts);
  }

  static unpack(data: Buffer): TargetInfo {
    const ti = new TargetInfo();
    let off = 0;
    while (off + 4 <= data.length) {
      const avId = data.readUInt16LE(off);
      const len = data.readUInt16LE(off + 2);
      if (avId === AvId.MSV_AV_EOL) break;
      if (off + 4 + len > data.length) {
        throw new NtlmError(`target-info AV ${avId} runs past message end`);
      }
      ti.set(avId, data.subarray(off + 4, off + 4 + len));
      off += 4 + len;
    }
    return ti;
  }
}

/** Write the 8-byte NTLM version blob at `offset` (MS-NLMP 2.2.2.5). */
function writeVersion(buf: Buffer, offset: number, flags: number): void {
  if (flags & NegotiateFlags.VERSION) {
    // Windows 6.1 (Windows 7 / Server 2008 R2) build 7601, revision 15.
    // The build number is cosmetic for interop; ntlm-auth hardcodes it.
    buf[offset] = 6;      // major
    buf[offset + 1] = 1;  // minor
    buf.writeUInt16LE(7601, offset + 2); // build
    // bytes +4..+6: reserved (zero)
    buf[offset + 7] = NTLM_REVISION_CURRENT;
  }
  // else: all-zero version blob (already zero in an allocated buffer)
}

/**
 * Build a NEGOTIATE_MESSAGE (type 1).
 *
 * `domainName`/`workstationName` of `null` omit the field and its
 * OEM-domain/workstation-supplied flag (ntlm-auth semantics). The UNICODE
 * flag is forced on and OEM forced off, per MS-NLMP 2.2.2.5 / ntlm-auth.
 */
export function createNegotiateMessage(
  negotiateFlags: number,
  domainName: string | null,
  workstationName: string | null,
): Buffer {
  let flags = negotiateFlags;
  const domain = domainName === null ? Buffer.alloc(0) : Buffer.from(domainName, 'ascii');
  const workstation =
    workstationName === null ? Buffer.alloc(0) : Buffer.from(workstationName, 'ascii');
  if (domainName !== null) flags |= NegotiateFlags.OEM_DOMAIN_SUPPLIED;
  if (workstationName !== null) flags |= NegotiateFlags.OEM_WORKSTATION_SUPPLIED;
  flags |= NegotiateFlags.UNICODE;
  flags &= ~NegotiateFlags.OEM;

  const body = Buffer.alloc(40); // fixed header length (MS-NLMP 2.2.2.5)
  NTLM_SIGNATURE.copy(body, 0);
  body.writeUInt32LE(MessageType.NEGOTIATE, 8);
  body.writeUInt32LE(flags >>> 0, 12);
  // domain field @16: length, maxLength, offset
  body.writeUInt16LE(domain.length, 16);
  body.writeUInt16LE(domain.length, 18);
  body.writeUInt32LE(40, 20);
  // workstation field @24
  body.writeUInt16LE(workstation.length, 24);
  body.writeUInt16LE(workstation.length, 26);
  body.writeUInt32LE(40 + domain.length, 28);
  // version @32
  writeVersion(body, 32, flags);

  return Buffer.concat([body, domain, workstation]);
}

/** Parsed CHALLENGE_MESSAGE (type 2) fields the client needs. */
export interface ParsedChallenge {
  /** NegotiateFlags as offered by the server. */
  flags: number;
  /** 8-byte server challenge. */
  serverChallenge: Buffer;
  /** Target info, or null when the server sent no TARGET_INFO AV. */
  targetInfo: TargetInfo | null;
  /** Target name bytes (REQUEST_TARGET), or null. */
  targetName: Buffer | null;
}

/** Parse a CHALLENGE_MESSAGE (type 2). Throws NtlmError on bad signature/type. */
export function parseChallengeMessage(msg: Buffer): ParsedChallenge {
  if (msg.length < 32 || !msg.subarray(0, 8).equals(NTLM_SIGNATURE)) {
    throw new NtlmError('not an NTLM CHALLENGE_MESSAGE (bad signature)');
  }
  if (msg.readUInt32LE(8) !== MessageType.CHALLENGE) {
    throw new NtlmError('not an NTLM CHALLENGE_MESSAGE (bad type)');
  }
  const flags = msg.readUInt32LE(20);
  const serverChallenge = Buffer.from(msg.subarray(24, 32));

  let targetInfo: TargetInfo | null = null;
  if (flags & NegotiateFlags.TARGET_INFO) {
    const tiLen = msg.readUInt16LE(40);
    const tiOffset = msg.readUInt32LE(44);
    if (tiOffset + tiLen > msg.length) {
      throw new NtlmError('target-info field runs past message end');
    }
    targetInfo = TargetInfo.unpack(msg.subarray(tiOffset, tiOffset + tiLen));
  }

  let targetName: Buffer | null = null;
  if (flags & NegotiateFlags.REQUEST_TARGET) {
    const tnLen = msg.readUInt16LE(12);
    const tnOffset = msg.readUInt32LE(16);
    if (tnOffset + tnLen > msg.length) {
      throw new NtlmError('target-name field runs past message end');
    }
    targetName = Buffer.from(msg.subarray(tnOffset, tnOffset + tnLen));
  }

  return { flags, serverChallenge, targetInfo, targetName };
}

/** Result of building an AUTHENTICATE_MESSAGE (type 3). */
export interface AuthResult {
  /** The complete type-3 message bytes (send as base64 in Authorization). */
  message: Buffer;
  /** The exported session key (random 16 bytes with KEY_EXCH). */
  exportedSessionKey: Buffer;
  /** NegotiateFlags of the type-3 message (challenge flags, OEM cleared). */
  flags: number;
  /** Whether a MIC block was appended (server sent a timestamp AV). */
  micProvided: boolean;
}

/**
 * Build an AUTHENTICATE_MESSAGE (type 3) — NTLMv2 only.
 *
 * @param negotiateMsg  exact type-1 bytes sent earlier (needed for the MIC)
 * @param challengeMsg  exact type-2 bytes received (needed for the MIC)
 * @param parsed        parseChallengeMessage() result for the type-2 message
 */
export function buildAuthenticateMessage(
  negotiateMsg: Buffer,
  challengeMsg: Buffer,
  parsed: ParsedChallenge,
  user: string,
  password: string,
  domain: string | null,
  workstation: string | null,
): AuthResult {
  // Type-3 flags = server challenge flags; UNICODE forces OEM off (ntlm-auth).
  let flags = parsed.flags;
  const useUnicode = (flags & NegotiateFlags.UNICODE) !== 0;
  if (useUnicode) flags &= ~NegotiateFlags.OEM;
  const enc: BufferEncoding = useUnicode ? 'utf16le' : 'ascii';

  const domainBuf = Buffer.from(domain || '', enc);
  const userBuf = Buffer.from(user, enc);
  const workstationBuf = Buffer.from(workstation || '', enc);

  const clientChallenge = randomBytes(8);
  const serverChallenge = parsed.serverChallenge;

  // --- LM response: Z(24) when the server sent a timestamp AV (MS-NLMP
  // 3.1.5.12 — proof-of-possession via NTLMv2 replaces LM), else LMv2.
  let lmResponse: Buffer;
  const ntHash = ntOWFv2(user, password, domain);
  let targetInfo = parsed.targetInfo ?? new TargetInfo();
  const serverTs = targetInfo.get(AvId.TIMESTAMP);
  if (serverTs) {
    lmResponse = Buffer.alloc(24);
  } else {
    const lmHash = hmacMd5(ntHash, Buffer.concat([serverChallenge, clientChallenge]));
    lmResponse = Buffer.concat([lmHash, clientChallenge]);
  }

  // --- NTLMv2 response. MIC is provided only when the server sent its
  // timestamp (compute_response.get_nt_challenge_response, compat >= 3).
  let timestamp: Buffer;
  const micProvided = serverTs !== undefined;
  if (serverTs) {
    timestamp = serverTs;
    const flagVal = Buffer.alloc(4);
    flagVal.writeUInt32LE(MIC_PROVIDED, 0);
    targetInfo.set(AvId.FLAGS, flagVal);
  } else {
    timestamp = windowsTimestamp();
  }

  // NTLMv2 temp (MS-NLMP 2.2.2.7 + the extra trailing zero block from the
  // Microsoft computation guide, as ntlm-auth does).
  const temp = Buffer.concat([
    Buffer.from([0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]), // RespType/HiRespType + reserved
    timestamp,            // 8 bytes TimeStamp
    clientChallenge,      // 8 bytes ChallengeFromClient
    Buffer.alloc(4),      // Reserved (zero)
    targetInfo.pack(),    // blob TargetInfo
    Buffer.alloc(4),      // Reserved (zero) — present in ntlm-auth/MS guide
  ]);
  const ntProofStr = hmacMd5(ntHash, Buffer.concat([serverChallenge, temp]));
  const ntResponse = Buffer.concat([ntProofStr, temp]); // 16-byte proof (HMAC-MD5) + temp

  // --- Session base key and (KEY_EXCH) random exported session key.
  const sessionBaseKey = hmacMd5(ntHash, ntProofStr);
  let exportedSessionKey: Buffer;
  let encryptedRandomSessionKey: Buffer;
  if (flags & NegotiateFlags.KEY_EXCH) {
    exportedSessionKey = randomBytes(16);
    encryptedRandomSessionKey = new RC4(sessionBaseKey).update(exportedSessionKey);
  } else {
    exportedSessionKey = sessionBaseKey;
    encryptedRandomSessionKey = Buffer.alloc(0);
  }

  // --- Assemble. Field order: Lm, Nt, Domain, User, Workstation, EncRSK,
  // then flags(4), version(8), MIC(16). Body = 88 bytes with MIC, else 72.
  const bodyLen = micProvided ? 88 : 72;
  const header = Buffer.alloc(bodyLen);
  NTLM_SIGNATURE.copy(header, 0);
  header.writeUInt32LE(MessageType.AUTHENTICATE, 8);
  let off = 12;
  let payloadOffset = bodyLen;
  const writeField = (buf: Buffer): void => {
    header.writeUInt16LE(buf.length, off);
    header.writeUInt16LE(buf.length, off + 2);
    header.writeUInt32LE(payloadOffset, off + 4);
    off += 8;
    payloadOffset += buf.length;
  };
  writeField(lmResponse);
  writeField(ntResponse);
  writeField(domainBuf);
  writeField(userBuf);
  writeField(workstationBuf);
  writeField(encryptedRandomSessionKey);
  header.writeUInt32LE(flags >>> 0, off);
  off += 4;
  writeVersion(header, off, flags);

  const payload = Buffer.concat([
    lmResponse, ntResponse, domainBuf, userBuf, workstationBuf, encryptedRandomSessionKey,
  ]);
  const message = Buffer.concat([header, payload]);

  // --- MIC (MS-NLMP 3.1.5.12): HMAC_MD5(exportedSessionKey, type1||type2||type3)
  // over the message with a zero MIC, then patch the 16 zero bytes at bodyLen-16.
  if (micProvided) {
    const mic = hmacMd5(exportedSessionKey, Buffer.concat([negotiateMsg, challengeMsg, message]));
    mic.copy(message, bodyLen - 16);
  }

  return { message, exportedSessionKey, flags, micProvided };
}

/** Seal-key material derivation (MS-NLMP 3.4.5.1.2 / ntlm-auth get_seal_key). */
function getSealKey(flags: number, exportedSessionKey: Buffer, magic: Buffer): Buffer {
  if (flags & NegotiateFlags.EXTENDED_SESSIONSECURITY) {
    let material: Buffer;
    if (flags & NegotiateFlags.NEGOTIATE_128) material = exportedSessionKey;
    else if (flags & NegotiateFlags.NEGOTIATE_56) material = exportedSessionKey.subarray(0, 7);
    else material = exportedSessionKey.subarray(0, 5);
    return md5(Buffer.concat([material, magic]));
  }
  if (flags & NegotiateFlags.LM_KEY) {
    throw new NtlmError('NTLMv1 sealing is not supported');
  }
  return exportedSessionKey;
}

/**
 * NTLM session security context (MS-NLMP 3.4.3 / MS-WSMV message encryption).
 *
 * `wrap()` seals + signs outgoing messages; `unwrap()` verifies + unseals
 * incoming ones. Sequence numbers advance per message and MUST stay in sync
 * between peers — one instance per direction per connection.
 *
 * Faithfully reproduces ntlm-auth's quirks that interop depends on:
 *  - With KEY_EXCH, the 8-byte signature checksum is itself run through the
 *    outgoing sealing RC4 stream before being placed in the signature block.
 *  - Signature block (extended session security): `01 00 00 00` + checksum(8)
 *    + sequence-number(u32 LE).
 */
export class SessionSecurity {
  private readonly flags: number;
  private readonly outgoingSignKey: Buffer;
  private readonly incomingSignKey: Buffer;
  private readonly outgoingHandle: RC4;
  private readonly incomingHandle: RC4;
  private outgoingSeq = 0;
  private incomingSeq = 0;

  constructor(flags: number, exportedSessionKey: Buffer, source: 'client' | 'server' = 'client') {
    if (!(flags & (NegotiateFlags.SEAL | NegotiateFlags.SIGN))) {
      throw new NtlmError('no SEAL or SIGN negotiated — nothing to do');
    }
    this.flags = flags;
    this.outgoingSignKey = md5(Buffer.concat([
      exportedSessionKey,
      source === 'client' ? CLIENT_SIGNING : SERVER_SIGNING,
    ]));
    this.incomingSignKey = md5(Buffer.concat([
      exportedSessionKey,
      source === 'client' ? SERVER_SIGNING : CLIENT_SIGNING,
    ]));
    const clientSeal = getSealKey(flags, exportedSessionKey, CLIENT_SEALING);
    const serverSeal = getSealKey(flags, exportedSessionKey, SERVER_SEALING);
    this.outgoingHandle = new RC4(source === 'client' ? clientSeal : serverSeal);
    this.incomingHandle = new RC4(source === 'client' ? serverSeal : clientSeal);
  }

  /** Seal (if SEAL) and sign (if SIGN) an outgoing message. */
  wrap(message: Buffer): { sealed: Buffer; signature: Buffer | null } {
    if (this.flags & NegotiateFlags.SEAL) {
      const sealed = this.outgoingHandle.update(message);
      const signature = this.calcOutgoingSignature(message);
      return { sealed, signature };
    }
    if (this.flags & NegotiateFlags.SIGN) {
      return { sealed: message, signature: this.calcOutgoingSignature(message) };
    }
    return { sealed: message, signature: null };
  }

  /** Verify + unseal an incoming message. Throws NtlmError on mismatch. */
  unwrap(message: Buffer, signature: Buffer): Buffer {
    if (this.flags & NegotiateFlags.SEAL) {
      const plain = this.incomingHandle.update(message);
      this.verifySignature(plain, signature);
      return plain;
    }
    if (this.flags & NegotiateFlags.SIGN) {
      this.verifySignature(message, signature);
      return message;
    }
    return message;
  }

  private calcOutgoingSignature(message: Buffer): Buffer {
    const sig = this.calcSignature(message, this.outgoingSignKey, this.outgoingSeq, this.outgoingHandle);
    this.outgoingSeq++;
    return sig;
  }

  private calcSignature(
    message: Buffer,
    signingKey: Buffer,
    seqNum: number,
    sealHandle: RC4,
  ): Buffer {
    const seqBuf = Buffer.alloc(4);
    seqBuf.writeUInt32LE(seqNum >>> 0, 0);
    if (!(this.flags & NegotiateFlags.EXTENDED_SESSIONSECURITY)) {
      throw new NtlmError('legacy (non-ESS) message signing is not supported');
    }
    const checksumHmac = hmacMd5(signingKey, Buffer.concat([seqBuf, message]));
    // ntlm-auth quirk (preserved for interop): with KEY_EXCH the checksum is
    // additionally sealed by the outgoing sealing stream.
    const checksum = (this.flags & NegotiateFlags.KEY_EXCH)
      ? sealHandle.update(checksumHmac.subarray(0, 8))
      : checksumHmac.subarray(0, 8);
    return Buffer.concat([Buffer.from([0x01, 0x00, 0x00, 0x00]), checksum, seqBuf]);
  }

  private verifySignature(message: Buffer, signature: Buffer): void {
    if (signature.length !== 16) {
      throw new NtlmError(`bad signature length ${signature.length} (expected 16)`);
    }
    const actualChecksum = signature.subarray(4, 12);
    const actualSeq = signature.readUInt32LE(12);
    const expected = this.calcSignature(message, this.incomingSignKey, this.incomingSeq, this.incomingHandle);
    if (!expected.subarray(4, 12).equals(actualChecksum)) {
      throw new NtlmError('NTLM signature checksum mismatch — message tampered or desynced');
    }
    if (expected.readUInt32LE(12) !== actualSeq) {
      throw new NtlmError('NTLM signature sequence number mismatch — stream desynced');
    }
    this.incomingSeq++;
  }
}