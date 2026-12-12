/**
 * Regression guard for the intermediate-CA delivery chain (2026-12: every
 * EAP-TLS client was rejected with "unable to get local issuer certificate"
 * because the trust bundle carried the ROOT only, while every client cert
 * chains through the UNM intermediate and a leaf-only supplicant does not
 * send it mid-handshake). The fix spans two shell entrypoints:
 *   1. ca/entrypoint.sh mirrors intermediate_ca.crt into the shared /data/ca
 *      — at boot AND after every renewal, so the shared volume converges with
 *      /pki without a restart (keys never leave /pki — certificate only),
 *   2. radius/entrypoint.sh folds that intermediate into ca/bundle.pem and
 *      watches its mtime, so a renewal hot-applies via the SIGHUP path.
 * Structural by design (reads the shell sources, like renderedFileModes.test.ts
 * mirrors the entrypoint's chmod block) — the live behaviour is verified on
 * the dev stack, but this pins the delivery chain in CI so a future edit
 * cannot silently drop a link.
 */
import fs from 'fs';
import path from 'path';

const ROOT = path.resolve(__dirname, '../../..');
const MIRROR = 'cp "$PKI_DIR/intermediate_ca.crt" "$CFG_DIR/intermediate_ca.crt"';
const BUNDLE_LINE = 'if [ -f "$CA_CFG/intermediate_ca.crt" ]; then cat "$CA_CFG/intermediate_ca.crt" >> "$bundle_tmp"; fi';
const WATCH_LINE = '[ -f "$CA_CFG/intermediate_ca.crt" ] && out="$out $(stat -c %Y "$CA_CFG/intermediate_ca.crt")"';

describe('intermediate CA delivery chain', () => {
  const caEntry = fs.readFileSync(path.join(ROOT, 'ca/entrypoint.sh'), 'utf8');
  const radiusEntry = fs.readFileSync(path.join(ROOT, 'radius/entrypoint.sh'), 'utf8');

  it('ca entrypoint mirrors the intermediate cert into the shared volume', () => {
    expect(caEntry).toContain(MIRROR);
  });

  it('ca entrypoint re-mirrors after a renewal (rotation converges without restart)', () => {
    // Everything from the renew_intermediate definition onward must contain the
    // mirror again — the boot copy precedes the function, so this pins the
    // renewal path specifically.
    const renewSection = caEntry.slice(caEntry.indexOf('renew_intermediate() {'));
    expect(renewSection).toContain(MIRROR);
  });

  it('ca entrypoint never mirrors intermediate key material out of /pki', () => {
    expect(caEntry).not.toMatch(/cp[^\n]*intermediate_ca_key[^\n]*\$CFG_DIR/);
  });

  it('radius entrypoint folds the intermediate into the bundle', () => {
    expect(radiusEntry).toContain(BUNDLE_LINE);
  });

  it('radius entrypoint keeps bundle order root → intermediate → trusted roots', () => {
    const iRoot = radiusEntry.indexOf('cat "$CA_CFG/root_ca.crt" >> "$bundle_tmp"');
    const iInter = radiusEntry.indexOf(BUNDLE_LINE);
    const iTrusted = radiusEntry.indexOf('cat "$CFG/trusted-ca.pem" >> "$bundle_tmp"');
    expect(iRoot).toBeGreaterThan(-1);
    expect(iInter).toBeGreaterThan(iRoot);
    expect(iTrusted).toBeGreaterThan(iInter);
  });

  it('radius entrypoint watches the intermediate mtime (renewal hot-applies)', () => {
    expect(radiusEntry).toContain(WATCH_LINE);
  });
});