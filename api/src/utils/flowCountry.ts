/**
 * Country attribution for INTERNAL flow endpoints.
 *
 * Internet-facing endpoints get their country from GeoIP at rollup time
 * (utils/geoIp.ts). Internal/LAN endpoints are never GeoIP-resolvable, so they
 * receive an explicit attribution instead, in priority order:
 *
 *   1. The device's site country — a flow endpoint attributed to a device whose
 *      assigned site has a country set is marked with that country.
 *   2. The `localTrafficCountry` setting — one default country for all remaining
 *      internal traffic (devices without a site, sites without a country,
 *      discovered hosts). Empty = leave unattributed.
 *
 * Attribution happens once at rollup time and is stored on the flow row
 * ("srcCountryCode" / "dstCountryCode"); workers/flows.ts backfills rows that
 * predate this feature (backfillInternalCountries there). Stored values are
 * fill-gap only — later site/settings changes never rewrite history, same
 * semantics as GeoIP.
 */

/**
 * Resolve the stored country for an internal-classified endpoint.
 * @param deviceId  device attribution from classifyIp(), or null
 * @param deviceSiteCountry deviceId → its site's ISO-3166 alpha-2 code (only
 *                          devices whose assigned site has a non-empty country)
 * @param localDefault  value of the `localTrafficCountry` setting ('' = none)
 */
export function resolveInternalCountry(
  deviceId: string | null,
  deviceSiteCountry: ReadonlyMap<string, string>,
  localDefault: string | null | undefined,
): string | null {
  if (deviceId) {
    const siteCountry = deviceSiteCountry.get(deviceId);
    if (siteCountry) return siteCountry;
  }
  const fallback = localDefault?.trim();
  return fallback || null;
}
