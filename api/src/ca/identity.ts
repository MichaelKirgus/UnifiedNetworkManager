/**
 * identity — read the CA's public identity (root + intermediate subject /
 * issuer / fingerprint / validity) from the certificates mirrored into the
 * shared /data/ca volume.
 *
 * Consumed by:
 *   - GET /ca/identity (Web UI "CA" tab): show the current CA chain identity.
 *   - the re-bootstrap / re-issue flow: derive issuer strings from the ACTUAL
 *     signed certificate instead of a hardcoded literal (the old
 *     `issuer: 'UNM CA Intermediate CA'` display went stale on any rename).
 *
 * Only public certificates are read here — keys never leave the CA container.
 * Parsing uses Node's built-in crypto.X509Certificate, the same primitive
 * enroll.ts / stepCaAdmin.ts already rely on (no new dependency).
 */
import * as fs from 'fs';
import { X509Certificate } from 'crypto';

export interface CertIdentity {
  /** Node's multiline "KEY=value\nKEY=value" rendering (e.g. "O=Acme\nCN=Acme Root CA"). */
  subject: string;
  issuer: string;
  /** SHA-256 fingerprint, colon-separated uppercase hex. */
  fingerprint256: string;
  /** Node's "Mon DD HH:MM:SS YYYY GMT" rendering of notBefore / notAfter. */
  notBefore: string;
  notAfter: string;
  /** Certificate serial number, hex. */
  serial: string;
}

export interface CaIdentity {
  root: CertIdentity | null;
  intermediate: CertIdentity | null;
}

/**
 * Parse a single PEM certificate into its identity fields. Throws if the input
 * is not a valid certificate — callers that must degrade gracefully (the
 * identity endpoint, before the CA has bootstrapped) catch and surface null.
 */
export function parseCertIdentity(pem: string): CertIdentity {
  const c = new X509Certificate(pem);
  return {
    subject: c.subject,
    issuer: c.issuer,
    fingerprint256: c.fingerprint256,
    notBefore: c.validFrom,
    notAfter: c.validTo,
    serial: c.serialNumber,
  };
}

/** One-line, human-readable form of a certificate subject/issuer ("O=…, CN=…"). */
export function formatSubjectDn(subject: string): string {
  return subject
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .join(', ');
}

/**
 * The issuer DN of a certificate, rendered single-line. For a signed leaf this
 * IS the signer's (intermediate's) subject — the ground-truth issuer, used to
 * avoid hardcoded issuer literals that go stale on a CA rename.
 */
export function deriveIssuerDn(certPem: string): string {
  return formatSubjectDn(new X509Certificate(certPem).issuer);
}

function readIdentityOrNull(pemPath: string): CertIdentity | null {
  try {
    return parseCertIdentity(fs.readFileSync(pemPath, 'utf8'));
  } catch {
    // Missing / unreadable / not-yet-bootstrapped — the caller reports null
    // rather than failing the whole request.
    return null;
  }
}

/**
 * Read the mirrored root + intermediate certificates and return their
 * identities. Either may be null (CA not bootstrapped yet, or the intermediate
 * mirror has not landed). Paths are injectable for tests.
 */
export function readCaIdentity(
  rootPath: string = '/data/ca/root_ca.crt',
  intermediatePath: string = '/data/ca/intermediate_ca.crt',
): CaIdentity {
  return {
    root: readIdentityOrNull(rootPath),
    intermediate: readIdentityOrNull(intermediatePath),
  };
}