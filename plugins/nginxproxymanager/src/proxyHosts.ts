import type { NpmProxyHost } from './client/npmClient';

/**
 * One reverse-proxy host row in the `reverseProxyHosts` inventory metric —
 * the flat shape the API read model (plan Task 6) ingests. Mirrors the
 * vendor-agnostic reverseproxy.host row contract: `vendorHostId` is the
 * TEXT identity (String of the vendor's numeric id), never a number.
 */
export interface ReverseProxyHostMetricRow {
  vendorHostId: string; // String(host.id) — TEXT identity
  domains: string[];
  forwardScheme: string;
  forwardHost: string;
  forwardPort: number;
  enabled: boolean;
  certificateName: string; // '' when no certificate_id or cert not in list
  meta: { nginx_online?: boolean } | null;
}

/**
 * Map NPM proxy-host records to reverse-proxy host metric rows.
 *
 * Defensive by construction (the wire is a third-party API): rows without a
 * finite numeric id are skipped rather than poisoning the batch; domain_names
 * coerces a bare string to a one-element list; `enabled` is pessimistic
 * (absent → true, only an explicit false disables); certificateName resolves
 * through the optional certsById map (cert id → nice_name) and degrades to ''
 * when the map is absent (non-inventory polls, cert-fetch failures) or the
 * cert is not in the list; meta keeps only a boolean nginx_online.
 *
 * `opts.host` is accepted for call-site symmetry with mapNpmCertificates;
 * the row shape carries no host field (the metric is emitted per-device).
 */
export function mapNpmProxyHosts(
  hosts: NpmProxyHost[],
  opts: { host: string; certsById?: Map<number, string> },
): ReverseProxyHostMetricRow[] {
  const { certsById } = opts;
  const rows: ReverseProxyHostMetricRow[] = [];
  for (const h of hosts) {
    if (typeof h?.id !== 'number' || !Number.isFinite(h.id)) continue;
    const domains: string[] = Array.isArray(h.domain_names)
      ? [...h.domain_names]
      : h.domain_names
        ? [String(h.domain_names)]
        : [];
    rows.push({
      vendorHostId: String(h.id),
      domains,
      forwardScheme: h.forward_scheme,
      forwardHost: h.forward_host,
      forwardPort: h.forward_port,
      enabled: h.enabled !== false,
      certificateName: h.certificate_id != null ? (certsById?.get(h.certificate_id) ?? '') : '',
      meta:
        typeof h.meta?.nginx_online === 'boolean'
          ? { nginx_online: h.meta.nginx_online }
          : null,
    });
  }
  return rows;
}