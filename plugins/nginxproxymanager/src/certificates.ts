import crypto from 'node:crypto';
import { parseCertificate, validateChain, type CertificateInfo, type CertificateRow, type RawCertificate } from '@unm/plugin-sdk';
import type { NpmCertificate } from './client/npmClient';

const DAY_MS = 86_400_000;

function daysUntil(iso: string | undefined, now: Date): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return null;
  return Math.floor((t - now.getTime()) / DAY_MS);
}

function fingerprintOf(raw: Buffer): string {
  return `SHA256:${crypto.createHash('sha256').update(raw).digest('base64').replace(/=+$/, '')}`;
}

/** Map NPM certificate records to UNM certificate rows (observe mode: pinning false). */
export function mapNpmCertificates(certs: NpmCertificate[], opts: { host: string; now?: Date }): CertificateRow[] {
  const now = opts.now ?? new Date();
  const rows: CertificateRow[] = [];
  for (const c of certs) {
    if (typeof c?.id !== 'number' || !Number.isFinite(c.id)) continue;
    const leafPem = typeof c.meta?.certificate === 'string' ? c.meta.certificate.trim() : '';
    const interPem = typeof c.meta?.intermediate_certificate === 'string' ? c.meta.intermediate_certificate.trim() : '';
    let cert: CertificateInfo | null = null;
    let chain: CertificateInfo[] = [];
    let valid: boolean | null = null;
    let invalidReason: string | null = null;
    let fingerprint: string | undefined;
    let daysToExpiry: number | null = null;
    let chainDaysToExpiry: number | null = null;
    if (leafPem) {
      try {
        const leaf = parseCertificate(leafPem);
        const leafRaw: RawCertificate = { ...leaf, _raw: new crypto.X509Certificate(leafPem).raw };
        const chainRaw: RawCertificate[] = [leafRaw];
        const chainInfos: CertificateInfo[] = [leaf];
        if (interPem) {
          const inter = parseCertificate(interPem);
          chainInfos.push(inter);
          chainRaw.push({ ...inter, _raw: new crypto.X509Certificate(interPem).raw });
        }
        cert = leaf;
        chain = chainInfos;
        fingerprint = fingerprintOf(leafRaw._raw!);
        const verdict = validateChain(leafRaw, chainRaw, c.domain_names?.[0] ?? leaf.commonName ?? '', now);
        valid = verdict.valid;
        invalidReason = verdict.reason;
        daysToExpiry = daysUntil(leaf.notAfter, now);
        const chainDays = chainInfos.map((ci) => daysUntil(ci.notAfter, now)).filter((d): d is number => d !== null);
        chainDaysToExpiry = chainDays.length > 0 ? Math.min(...chainDays) : null;
      } catch {
        // Unparseable PEM → degraded expiry-only row; never drop the batch.
        cert = null; chain = []; valid = null; invalidReason = null; fingerprint = undefined;
        daysToExpiry = daysUntil(c.expires_on, now);
      }
    } else {
      daysToExpiry = daysUntil(c.expires_on, now);
    }
    const meta: Record<string, unknown> = {};
    if (typeof c.provider === 'string' && c.provider) meta['provider'] = c.provider;
    if (typeof c.nice_name === 'string' && c.nice_name) meta['nice_name'] = c.nice_name;
    rows.push({
      name: `cert:${c.id}`,
      type: 'https',
      host: opts.host,
      port: 443,
      ...(fingerprint !== undefined ? { fingerprint } : {}),
      cert, chain, valid, invalidReason, daysToExpiry, chainDaysToExpiry,
      pinning: false,
      ...(Object.keys(meta).length > 0 ? { meta } : {}),
    });
  }
  return rows;
}