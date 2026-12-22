/**
 * Shared `{ip}`/`{port}` placeholder substitution (app-metrics-support Task 1).
 *
 * Extracted from applications/health.ts's private copy so the health and
 * metric engines use one implementation. The signature takes plain arrays
 * (not HealthTarget) so applications/metrics.ts can use it without importing
 * health types. Returns null when a REFERENCED placeholder has no target
 * value; a template without placeholders is returned unchanged.
 */
export function substitutePlaceholders(
  template: string,
  ips: string[],
  ports: string[],
): string | null {
  let out = template;
  if (out.includes('{ip}')) {
    const ip = ips[0];
    if (!ip) return null;
    out = out.split('{ip}').join(ip);
  }
  if (out.includes('{port}')) {
    const port = ports[0];
    if (!port) return null;
    out = out.split('{port}').join(port);
  }
  return out;
}