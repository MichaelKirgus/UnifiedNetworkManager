/**
 * reissue — re-sign existing EAP-TLS client certificates from their STORED
 * private keys under the CA's current issuer.
 *
 * This is the "replace all certs" half of CA re-bootstrap: when the root +
 * intermediate are regenerated under a new name, every enrolled client cert
 * must be re-issued — same key, same subject/SAN, NEW issuer — so devices keep
 * working after re-downloading their bundle. No device re-keys, no re-enroll.
 *
 * It mirrors enroll.ts's sign flow but reuses the stored key instead of
 * keygen (enrollEapTlsClient generates a fresh key internally, so it cannot be
 * reused here). The issuer recorded on the row is parsed from the freshly
 * signed leaf (leaf.issuer IS the intermediate subject) — never a hardcoded
 * literal, so it stays correct across any CA rename.
 *
 * Private keys are decrypted in-process only and never logged or returned;
 * CA HTTP errors ("CA /…") are the only messages safe to surface (they embed
 * no key material), matching mutations.ts's discipline.
 */

import * as crypto from 'crypto';
import { eq } from 'drizzle-orm';
import { db } from '../db';
import { caCertificates, wifiClientCerts } from '../db/schema';
import { decryptKeyPem } from './keyVault';
import { buildEapTlsCsr } from './eapCsr';
import { loadAdminJwk, mintAdminToken } from './adminKey';
import { CA_BASE, getCaStatus, signCsr } from './stepCaAdmin';
import { ADMIN_PROVISIONER_NAME } from './stepCaConfig';
import { deriveIssuerDn } from './identity';
import { registerLeaf } from './registry';
import { getEffectiveValues } from '../systemSettings';

/** Safety margin so a re-issued leaf never expires in its issuer's window. */
const CHAIN_MARGIN_MS = 7 * 86_400_000; // keep in sync with enroll.ts

export interface ReissueResult {
  serial: string;
  notBefore: string;
  notAfter: string;
  /** Full bundle (leaf + intermediates) for the client download route. */
  chainPem: string;
  /** One-line DN of the actual signer (the current intermediate). */
  issuerDn: string;
}

/**
 * Re-sign ONE client cert from an existing PKCS#8 private key: same CN/SAN/key,
 * fresh leaf under the current CA. Throws on CA failure. The key is used
 * in-process only.
 */
export async function reissueEapTlsFromKey(
  keyPem: string,
  opts: {
    cn: string;
    organization?: string;
    organizationalUnit?: string;
    sans: string[];
    days?: number;
  },
): Promise<ReissueResult> {
  const privateKey = crypto.createPrivateKey(keyPem);
  const cn = opts.cn;
  // The CN is always part of the SAN set (supplicants match on dNSNames) —
  // identical set-matching to enroll.ts (token sans MUST equal CSR dNSNames).
  const sans = [...new Set([cn, ...(opts.sans ?? [])])];

  // Validity + chain guard — mirrors enroll.ts so a re-issued leaf never
  // outlives the (new) CA chain.
  const v = await getEffectiveValues();
  const defaultDays = Number(v.caWifiCertDefaultDays ?? 1095);
  const maxDays = Number(v.caWifiCertMaxDays ?? 3650);
  let days = opts.days !== undefined ? Math.floor(Number(opts.days)) : defaultDays;
  if (!Number.isFinite(days) || days < 1) days = defaultDays;
  if (days > maxDays) days = maxDays;

  const status = await getCaStatus();
  try {
    const rootEnd = Date.parse(status.rootNotAfter);
    const interEnd = status.intermediateNotAfter ? Date.parse(status.intermediateNotAfter) : Number.POSITIVE_INFINITY;
    if (Number.isFinite(rootEnd)) {
      const maxChainDays = Math.floor((Math.min(rootEnd, interEnd) - Date.now() - CHAIN_MARGIN_MS) / 86_400_000);
      if (days > maxChainDays) days = maxChainDays;
    }
  } catch {
    /* status parse failure is non-fatal — skip clamping */
  }
  if (days < 1) {
    throw new Error('The CA chain expires too soon to re-issue client certificates — renew or re-bootstrap the CA first');
  }

  // CSR from the EXISTING key (no keygen), then the OTT + sign, exactly as
  // enroll.ts does — the only difference is where the key comes from.
  const { csrPem } = buildEapTlsCsr(privateKey, {
    cn,
    organization: opts.organization && opts.organization.trim() !== '' ? opts.organization.trim() : undefined,
    organizationalUnit: opts.organizationalUnit && opts.organizationalUnit.trim() !== '' ? opts.organizationalUnit.trim() : undefined,
    sanDns: sans,
  });

  const adminJwk = loadAdminJwk();
  const { token } = mintAdminToken(adminJwk.privateKeyPem, {
    aud: `${CA_BASE}/1.0/sign`,
    provisionerName: ADMIN_PROVISIONER_NAME,
    sub: cn,
    sans,
  });

  const nowIso = new Date().toISOString();
  const notAfterIso = new Date(Date.now() + days * 86_400_000).toISOString();
  const res = await signCsr(csrPem, token, nowIso, notAfterIso);

  const leaf = new crypto.X509Certificate(res.crt);
  const chainParts: string[] = [];
  for (const pem of res.certChain ?? [res.crt, res.ca]) {
    if (pem && !chainParts.includes(pem)) chainParts.push(pem.trimEnd());
  }

  return {
    serial: leaf.serialNumber,
    notBefore: new Date(leaf.validFrom).toISOString(),
    notAfter: new Date(leaf.validTo).toISOString(),
    chainPem: `${chainParts.join('\n')}\n`,
    issuerDn: deriveIssuerDn(res.crt), // ground truth — the actual signer
  };
}

export interface ReissueSummary {
  reissued: number;
  failed: { name: string; error: string }[];
}

/**
 * Re-issue every currently-issued WiFi client cert under the current CA.
 *
 * Each row is independent: a failure leaves that row untouched (still valid
 * under the previous issuer) and is reported, so a partial failure never
 * corrupts state or strands a client. After a successful re-sign the row points
 * at the new serial/issuer/chain, the new leaf is mirrored into the registry,
 * and the OLD serial's registry row is removed (the CA that issued it is gone,
 * so it can never be revoked or validated again).
 */
export async function reissueIssuedWifiCerts(): Promise<ReissueSummary> {
  const rows = await db.query.wifiClientCerts.findMany();
  const issued = rows.filter((r) => r.status === 'issued');

  const failed: { name: string; error: string }[] = [];
  let reissued = 0;

  for (const row of issued) {
    const oldSerial = row.serial;
    try {
      const keyPem = decryptKeyPem(row.keyEncrypted);
      let sans: string[] = [];
      try {
        sans = JSON.parse(row.sansJson || '[]') as string[];
      } catch {
        sans = [];
      }

      const result = await reissueEapTlsFromKey(keyPem, {
        cn: row.cn,
        organization: row.organization,
        organizationalUnit: row.organizationalUnit,
        sans,
      });

      await db
        .update(wifiClientCerts)
        .set({
          serial: result.serial,
          issuer: result.issuerDn,
          notBefore: result.notBefore,
          notAfter: result.notAfter,
          certPem: result.chainPem,
          status: 'issued',
        })
        .where(eq(wifiClientCerts.id, row.id));

      await registerLeaf({
        serial: result.serial,
        sans: [row.cn],
        issuer: result.issuerDn,
        notBefore: result.notBefore,
        notAfter: result.notAfter,
        subject: row.cn,
        source: 'plugin',
        kind: 'wifi',
      });

      // Drop the stale registry mirror of the previous leaf — its issuer no
      // longer exists, so it can never be revoked or validated again.
      if (oldSerial && oldSerial !== result.serial) {
        await db.delete(caCertificates).where(eq(caCertificates.serial, oldSerial));
      }

      reissued++;
    } catch (err) {
      const e = err as { message?: string };
      // Only CA HTTP errors are safe to surface verbatim (no embedded key
      // material); everything else is reported generically.
      const msg = e.message ?? '';
      const detail = /^CA \//.test(msg) ? msg : 're-sign failed';
      failed.push({ name: row.name, error: detail });
    }
  }

  return { reissued, failed };
}