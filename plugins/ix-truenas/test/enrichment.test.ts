/** Unit tests for the SSH-enrichment port sourcing (enrichment.ts): the
 *  `EXPOSE|` lines of the combined docker-inspect command, the compose-config
 *  fallback (declared ports/expose), and the union helper used by the row
 *  builder. Pure functions — fixtures in, expected lists out. No SSH, no API. */
import { parseDockerInspect, exposedPortsFromComposeService, unionExposedPorts } from '../src/enrichment';

// parseDockerInspect keys off a 64-hex container id header — fixtures need one.
const ID64 = 'a'.repeat(64);

describe('parseDockerInspect EXPOSE lines', () => {
  it('collects exposed ports from EXPOSE| lines', () => {
    const out = parseDockerInspect(
      `${ID64}|/web|running|2026-12-01T00:00:00Z\nEXPOSE|80/tcp\nEXPOSE|443/tcp\nEXPOSE|53/udp\n`,
    );
    expect(out[0].exposedPorts).toEqual([53, 80, 443]);
  });

  it('ignores malformed and ranged EXPOSE payloads', () => {
    const out = parseDockerInspect(`${ID64}|/web|running|2026-12-01T00:00:00Z\nEXPOSE|junk\nEXPOSE|80-90/tcp\n`);
    expect(out[0].exposedPorts).toEqual([]);
  });

  it('containers without EXPOSE lines get an empty list', () => {
    const out = parseDockerInspect(`${ID64}|/web|running|2026-12-01T00:00:00Z\n`);
    expect(out[0].exposedPorts).toEqual([]);
  });
});

describe('compose ports fallback', () => {
  it('extracts container-side ports from ports + expose (short syntax)', () => {
    expect(
      exposedPortsFromComposeService({ ports: ['8080:80', '9000/udp', 3000], expose: ['5000'] }),
    ).toEqual([80, 3000, 5000, 9000]);
  });

  it('reads long-syntax mappings via target', () => {
    expect(exposedPortsFromComposeService({ ports: [{ target: 8080, published: 9090, protocol: 'tcp' }] })).toEqual([8080]);
  });

  it('skips range mappings and junk', () => {
    expect(exposedPortsFromComposeService({ ports: ['8080-8090:80-90', 'junk'] })).toEqual([]);
  });
});

describe('unionExposedPorts', () => {
  it('unions, dedupes and sorts', () => {
    expect(unionExposedPorts([[80], [53, 80], undefined, [443]])).toEqual([53, 80, 443]);
  });
});
