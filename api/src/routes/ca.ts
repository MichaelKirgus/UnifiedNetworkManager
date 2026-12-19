import { Router, Request, Response } from 'express';
import * as fs from 'fs';
import * as crypto from 'crypto';
import { db, pgErrorCode } from '../db';
import { caCertificates, clientCertTemplates, wifiClientCerts } from '../db/schema';
import { eq } from 'drizzle-orm';
import { requireAuth, requirePermission, require2FA } from '../auth/middleware';
import { getCaStatus, revokeCertificate } from '../ca/stepCaAdmin';
import { renewApiMtls } from '../ca/apiMtls';
import {
  buildRebootstrapRequestPayload,
  parseRebootstrapBody,
  resolveRebootstrapDnFields,
} from '../ca/dnSpec';
import { decryptKeyPem } from '../ca/keyVault';
import { buildWifiP12 } from '../ca/p12Vault';
import { listCaAudit, recordCaAudit } from '../ca/audit';
import { pemToDer, pemToPkcs7 } from '../ca/rootFormats';
import { recordRevokedSerial } from '../ca/mutations';
import { readCaIdentity } from '../ca/identity';
import { reissueIssuedWifiCerts, type ReissueSummary } from '../ca/reissue';
import { issueRadiusServerCert, getRadiusServerCertStatus } from '../ca/serverCert';
import { parseServerCertIssueBody, currentServerCertIdentity } from '../ca/serverCertIdentity';
import { getEffectiveValues, updateSetting } from '../systemSettings';
import {
  buildImportTriggerPayload,
  parseImportStatus,
  readImportMarker,
  importTriggerPath,
  importStatusPath,
  importMarkerPath,
  IMPORT_POLL_INTERVAL_MS,
  IMPORT_POLL_DEADLINE_MS,
  type ImportStatus,
} from '../ca/chainImport';
import { getSecretFields, resolveSecretsProvider } from '../secretsProvider';
import {
  buildMobileconfig,
  detectSsidGroups,
  MobileconfigError,
} from '../wlan/mobileconfig';

/**
 * Certificate Authority management (the unm-ca service — step-ca).
 *
 *   GET  /ca/status      -> CA version + root fingerprint/expiry (public CA endpoints)
 *   GET  /ca/certificates-> issued leaves tracked in the ca_certificates registry
 *   POST /ca/revoke      -> passive revocation by serial (step-ca DB + local registry)
 *   POST /ca/renew       -> force a fresh leaf for ONE UNM identity ('api' | 'mcp')
 *
 * RADIUS server TLS identity (replaces the container's self-signed server.crt):
 *
 *   GET  /ca/radius-server-cert -> status of the cert the API rendered (CA-issued vs fallback)
 *   POST /ca/radius-server-cert -> issue/re-issue it from UNM's CA onto the shared volume
 *
 * WiFi (EAP-TLS) client certificates — long-lived certs for 802.1X supplicants:
 *
 *   GET  /ca/wifi-certs              -> list enrolled WiFi client certs (no keys)
 *   GET  /ca/wifi-certs/:serial/download -> install bundle: PEM (default) or P12 (?format=p12)
 *   GET  /ca/root-bundle             -> the CA root PEM for client trust stores
 *   POST /ca/renew-intermediate      -> trigger an intermediate renewal in the CA container
 *
 * Client-cert templates (reusable enrollment presets — pure metadata, NOT plan-gated):
 *
 *   GET    /ca/client-cert-templates        -> list all templates
 *   POST   /ca/client-cert-templates        -> create one
 *   PATCH  /ca/client-cert-templates/:id    -> update fields (partial ok)
 *   DELETE /ca/client-cert-templates/:id    -> remove one
 *
 * Enrolling and revoking WiFi certs is PLAN-GATED (no direct mutation routes):
 * the webapp creates system plans via POST /plans/system with intentActionId
 * ca.client-cert.enroll / ca.client-cert.revoke / ca.client-cert.bulk-revoke, executed
 * through the 2FA-gated plan workflow. The executor runs the shared functions in
 * api/src/ca/mutations.ts locally — every cert change is auditable, retryable,
 * schedulable and automatable.
 *
 * Reading requires `ca:read`; downloading/renewing (and creating/executing the
 * WiFi-cert plans) require `ca:manage`. The CA's signing keys live on a volume
 * only the CA container mounts — these routes never touch them; they read public
 * endpoints and UNM's own registry. WiFi private keys are stored AES-256-GCM
 * encrypted (keyVault) and decrypted ONLY for the download route.
 */

/**
 * Settle delay before re-signing after the CA restarts (chain import or
 * re-bootstrap): step-ca re-bootstraps on restart and then rejects management
 * OTTs whose `iat` precedes its bootstrap time. UNM admin tokens are minted
 * with `iat = now - 5s` (clock-skew margin, adminKey.ts), so a re-sign within
 * ~5s of the restart fails with 401 "token issued before the bootstrap of
 * certificate authority". 7s (5s skew + 2s margin) lets the first re-sign land
 * after the new bootstrap; later re-sign calls take seconds anyway.
 * Prod incident 2026-12-16: the re-bootstrap path lacked this wait, its
 * server-cert re-issuance 401'd ~3s after the swap, and RADIUS kept serving
 * the self-signed fallback that clients importing the new root did not trust.
 */
const CA_RESTART_SETTLE_MS = 7_000;

const ROOT_PEM_PATH = '/data/ca/root_ca.crt';

const router = Router();

// GET /ca/status - CA health + identity (root fingerprint/expiry, version).
router.get(
  '/ca/status',
  requireAuth,
  requirePermission('ca:read'),
  async (_req, res: Response) => {
    try {
      const status = await getCaStatus();
      res.status(200).json({ status });
    } catch (err) {
      // CA container down / not yet bootstrapped — report as unavailable rather
      // than a 500 so the UI can show a "CA offline" state.
      const e = err as { message?: string };
      res.status(503).json({ error: `Certificate authority unavailable: ${e.message ?? 'unknown error'}` });
    }
  }
);

// GET /ca/identity - the CA's current public identity (root + intermediate
// subject / issuer / fingerprint / validity) plus the configured CA name/org.
// Backs the "CA" tab in the RADIUS page; reads the mirrored public certs only.
// When the chain was imported (import-mode marker present), the response also
// reports the marker's provenance fields; with no marker (turnkey default) the
// extra fields are null / source 'generated'.
router.get(
  '/ca/identity',
  requireAuth,
  requirePermission('ca:read'),
  async (_req, res: Response) => {
    try {
      const identity = readCaIdentity();
      const values = await getEffectiveValues();
      const marker = readImportMarker();
      res.status(200).json({
        identity,
        configured: {
          caName: String(values.caName ?? 'UNM CA'),
          caOrganization: String(values.caOrganization ?? ''),
          caOrganizationalUnit: String(values.caOrganizationalUnit ?? ''),
          caCountry: String(values.caCountry ?? ''),
          caProvince: String(values.caProvince ?? ''),
          caLocality: String(values.caLocality ?? ''),
        },
        source: marker ? 'imported' : 'generated',
        importedAt: marker?.importedAt ?? null,
        rootFingerprint: marker?.rootFingerprint ?? null,
        rootNotAfter: marker?.rootNotAfter ?? null,
        hasRootKey: marker?.hasRootKey ?? null,
      });
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: e.message ?? 'Failed to read CA identity' });
    }
  }
);

// GET /ca/certificates - issued leaves from the local registry (see schema.ts).
router.get(
  '/ca/certificates',
  requireAuth,
  requirePermission('ca:read'),
  async (_req, res: Response) => {
    try {
      const rows = await db.query.caCertificates.findMany();
      res.status(200).json({ certificates: rows });
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to list CA certificates' });
    }
  }
);

// POST /ca/revoke - passively revoke a leaf by serial (hex, no 0x prefix).
router.post(
  '/ca/revoke',
  requireAuth,
  requirePermission('ca:manage'),
  async (req, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const serial = typeof body.serial === 'string' ? body.serial.trim() : '';
    if (!/^[0-9a-fA-F]{1,64}$/.test(serial)) {
      res.status(400).json({ error: '"serial" must be a hex string (the certificate serial number)' });
      return;
    }

    // 1. Ask step-ca to mark it revoked in its own DB (authoritative for the CA).
    let caResult: { status: number; body: unknown } | null = null;
    try {
      caResult = await revokeCertificate(serial);
    } catch (err) {
      const e = err as { message?: string };
      res.status(502).json({ error: `CA unreachable — revocation NOT applied: ${e.message ?? 'unknown error'}` });
      return;
    }

    // 2. Mirror the state in UNM's registry (drives UI badges + notifications).
    const rows = await db.query.caCertificates.findMany({ where: eq(caCertificates.serial, serial) });
    for (const row of rows) {
      if (row.status !== 'revoked') {
        await db.update(caCertificates).set({ status: 'revoked', revokedAt: new Date().toISOString() }).where(eq(caCertificates.id, row.id));
      }
    }

    // 3. Per-auth enforcement for WiFi EAP-TLS clients (FreeRADIUS revocation check).
    const subject = rows[0]?.subject ?? '';
    await recordRevokedSerial(serial, subject);

    res.status(200).json({ serial, caStatus: caResult.status, caResponse: caResult.body });
  }
);

// POST /ca/renew - force a FRESH leaf for one of UNM's own non-plugin mTLS
// identities. Body: { subject: 'api' | 'mcp' }. Plugins are renewed through
// POST /plugins/:id/tls/renew (they run their own enrollment). The old leaf
// stays valid until its expiry — this is rotation, not revocation. Gated on
// ca:manage like revocation.
router.post(
  '/ca/renew',
  requireAuth,
  requirePermission('ca:manage'),
  async (req, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const subject = typeof body.subject === 'string' ? body.subject.trim() : '';
    if (!['api', 'mcp'].includes(subject)) {
      res.status(400).json({ error: '"subject" must be "api" or "mcp" (plugins use POST /plugins/:id/tls/renew)' });
      return;
    }

    try {
      if (subject === 'api') {
        const result = await renewApiMtls();
        res.status(result.ok ? 200 : 502).json({ subject, ...result });
        return;
      }

      // mcp: broker through the MCP server's own /tls/renew (it owns its ACME
      // account + dispatcher rebuild). Reached over plain HTTP — it's a local
      // compose service and this is an operational action.
      const debugKey = process.env.MCP_DEBUG_KEY ?? '';
      if (!debugKey) {
        res.status(503).json({ error: 'MCP_DEBUG_KEY not configured on the API — cannot reach the MCP renew endpoint' });
        return;
      }
      const mcpBase = (process.env.UNM_MCP_URL ?? 'http://mcp:3901').replace(/\/+$/, '');
      const r = await fetch(`${mcpBase}/tls/renew`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${debugKey}` },
        signal: AbortSignal.timeout(60_000),
      });
      const data = (await r.json().catch(() => ({}))) as Record<string, unknown>;
      res.status(r.ok ? 200 : 502).json({ subject, ...(data as object) });
    } catch (err) {
      const e = err as { message?: string };
      console.warn(`[ca] renew for "${subject}" failed:`, e.message);
      res.status(502).json({ error: `Re-enrollment of "${subject}" failed: ${e.message ?? 'unknown error'}` });
    }
  }
);

// NOTE: there is deliberately NO direct POST /ca/enroll route. Enrolling a WiFi
// (EAP-TLS) client certificate is plan-gated like every other RADIUS/CA mutation:
// the webapp creates a system plan via POST /plans/system with intentActionId
// ca.client-cert.enroll and executes it through the 2FA-gated plan workflow. The
// executor runs enrollWifiCert() from api/src/ca/mutations.ts locally; the new
// serial lands in the step result (steps[0].result.serial) for the UI to pick up
// and offer the install download.

// GET /ca/wifi-certs - list enrolled WiFi client certs (metadata only — the
// private key is NEVER returned here; use the download route for that).
router.get(
  '/ca/wifi-certs',
  requireAuth,
  requirePermission('ca:read'),
  async (_req, res: Response) => {
    try {
      const rows = await db.query.wifiClientCerts.findMany();
      const certificates = rows.map((r) => ({
        name: r.name,
        cn: r.cn,
        organization: r.organization,
        organizationalUnit: r.organizationalUnit,
        sans: JSON.parse(r.sansJson || '[]') as string[],
        keyType: r.keyType,
        serial: r.serial,
        issuer: r.issuer,
        notBefore: r.notBefore,
        notAfter: r.notAfter,
        status: r.status,
        revokedAt: r.revokedAt,
        createdAt: r.createdAt,
      }));
      res.status(200).json({ certificates });
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: e.message ?? 'Failed to list WiFi client certificates' });
    }
  }
);

// NOTE: there is deliberately NO direct revoke route (single or bulk) for WiFi
// client certs. Revocation is plan-gated like every other RADIUS/CA mutation:
// the webapp creates a system plan via POST /plans/system with intentActionId
// ca.client-cert.revoke (one serial per step input) or ca.client-cert.bulk-revoke
// ({ serials } in one step), executed through the 2FA-gated plan workflow. The
// executor runs revokeWifiCert()/revokeWifiCerts() from api/src/ca/mutations.ts
// locally; per-serial outcomes land in each step's result.

// GET /ca/wifi-certs/:serial/download - the full install bundle for a supplicant.
// Default (or ?format=pem): cert chain + private key as one PEM file.
// ?format=p12: PKCS#12 (.p12) — what Windows/Android/iOS/macOS import dialogs
// expect; JSON response { p12Base64, password }. The password is the cert's
// STABLE vault password (api/src/ca/p12Vault.ts): generated + encrypted at the
// first .p12 download and reused afterwards, so re-downloads keep working
// (the old flow generated a fresh random password per download, returned it
// once, and lost it). Revoked certs → 409 (the key is still stored but must
// not be handed out). The decrypted key never touches logs.
router.get(
  '/ca/wifi-certs/:serial/download',
  requireAuth,
  requirePermission('ca:manage'),
  async (req, res: Response) => {
    const serial = String(req.params.serial ?? '').trim();
    if (!/^[0-9a-fA-F]{1,64}$/.test(serial)) {
      res.status(400).json({ error: 'serial must be a hex string' });
      return;
    }

    const format = String(req.query.format ?? 'pem').toLowerCase();
    if (format !== 'pem' && format !== 'p12') {
      res.status(400).json({ error: '"format" must be "pem" or "p12"' });
      return;
    }

    const rows = await db.query.wifiClientCerts.findMany({ where: eq(wifiClientCerts.serial, serial) });
    if (rows.length === 0) {
      res.status(404).json({ error: `No WiFi client certificate with serial ${serial}` });
      return;
    }
    const row = rows[0];
    if (row.status === 'revoked') {
      res.status(409).json({ error: 'This certificate has been revoked — download is disabled' });
      return;
    }

    if (format === 'p12') {
      // buildWifiP12 decrypts the key and reuses the cert's stable vault
      // password (generating + encrypting + storing one on first download).
      try {
        const bundle = await buildWifiP12({
          id: row.id,
          name: row.name,
          certPem: row.certPem,
          keyEncrypted: row.keyEncrypted,
          p12PasswordEncrypted: row.p12PasswordEncrypted,
        });
        res.status(200).json({ format: 'p12', p12Base64: bundle.p12Base64, password: bundle.password });
      } catch (err) {
        const e = err as { message?: string };
        console.warn('[ca] P12 build failed:', e.message);
        res.status(500).json({ error: `Failed to build the PKCS#12 bundle: ${e.message ?? 'unknown error'}` });
      }
      return;
    }

    let keyPem: string;
    try {
      keyPem = decryptKeyPem(row.keyEncrypted);
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: `Failed to decrypt the stored private key: ${e.message ?? 'unknown error'}` });
      return;
    }

    const bundle = `${row.certPem.replace(/\n+$/, '')}\n${keyPem.replace(/\n+$/, '')}\n`;
    res.setHeader('Content-Type', 'application/x-pem-file');
    res.setHeader('Content-Disposition', `attachment; filename="${row.cn}-eaptls.pem"`);
    res.status(200).send(bundle);
  }
);

// POST /ca/wifi-certs/:serial/mobileconfig - generate an Apple .mobileconfig
// enrollment profile for the WiFi client certificate with this serial (Task 6,
// plan 2026-12-18-wifi-mobileconfig). Mirrors the download route's gates above
// (hex serial → 400, unknown serial → 404, revoked → 409), but the body
// carries ONLY the selected SSID rawNames ({ ssids: string[] }) — secrets are
// never accepted in the body (ruling C4); PSK/PEAP credentials are resolved
// server-side from the Task-4 wlanSsidCredentials bindings at build time. The
// profile embeds the client key + PKCS#12 identity by design, hence ca:manage,
// the attachment headers, no caching, and a dedicated audit row (identifiers
// only — never secret material). Typed assembler errors map to explicit 4xx
// (ruling C1): ssid-secret-not-found → 404; ssid-secret-not-configured /
// ssid-secret-type-mismatch / radius-trust-unresolvable → 409 — never a 500,
// never a half-profile. Non-MobileconfigError infra errors propagate unchanged.
export async function wifiCertMobileconfigHandler(
  req: Request,
  res: Response,
): Promise<void> {
  const serial = String(req.params.serial ?? '').trim();
  if (!/^[0-9a-fA-F]{1,64}$/.test(serial)) {
    res.status(400).json({ error: 'serial must be a hex string' });
    return;
  }

  // Body: { ssids: string[] } — the selected broadcast rawNames (from
  // GET /wlan/mobileconfig-options). Secret-shaped extra fields are ignored,
  // never read (ruling C4). Missing/empty/non-string ssids → 400.
  const rawBody = req.body as { ssids?: unknown } | null | undefined;
  const rawSsids: unknown = rawBody?.ssids;
  if (
    !Array.isArray(rawSsids) ||
    rawSsids.length === 0 ||
    !rawSsids.every((s) => typeof s === 'string' && s.trim() !== '')
  ) {
    res
      .status(400)
      .json({ error: 'body must carry a non-empty "ssids" array of SSID names' });
    return;
  }
  const selectedRawNames = rawSsids as string[];
  const selectedSet = new Set(selectedRawNames);

  try {
    const rows = await db.query.wifiClientCerts.findMany({
      where: eq(wifiClientCerts.serial, serial),
    });
    if (rows.length === 0) {
      res
        .status(404)
        .json({ error: `No WiFi client certificate with serial ${serial}` });
      return;
    }
    const row = rows[0];
    if (row.status === 'revoked') {
      res.status(409).json({
        error: 'This certificate has been revoked — profile generation is disabled',
      });
      return;
    }

    // Global detection (no deviceId in the body — wifiClientCerts is not
    // per-device; ruling P4 groups by broadcast rawName across the registry).
    const groups = await detectSsidGroups();
    const selectedGroups = groups.filter((g) => selectedSet.has(g.rawName));
    if (selectedGroups.length === 0) {
      res
        .status(400)
        .json({ error: 'None of the selected SSIDs exist in the registry' });
      return;
    }

    // C9: the wifiClientCerts row IS the vault cert row — buildMobileconfig
    // takes P12VaultCertRow & { serial, cn }. `status` is the only column on
    // the registry row that the vault row does not carry, so drop it and pass
    // the rest through. buildMobileconfig runs the PKCS#12 build internally —
    // no separate buildWifiP12 call here.
    const { status: _status, ...vaultCert } = row;
    const result = await buildMobileconfig({
      cert: vaultCert,
      groups: selectedGroups,
    });

    // Dedicated audit event (C5) — identifiers only, never secret material.
    await recordCaAudit({
      actor: req.user?.sub ?? 'unknown',
      action: 'mobileconfig-generate',
      targetType: 'wifi-cert',
      targetId: serial,
      detail: { cn: row.cn, ssids: selectedRawNames },
      ip: req.ip || null,
      userAgent: req.get('user-agent') ?? null,
    });

    res.setHeader('Content-Type', 'application/x-apple-asax-mobileconfig');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="${row.cn}-wifi.mobileconfig"`,
    );
    res.setHeader('Cache-Control', 'no-cache');
    res.status(200).send(result.plistXml);
  } catch (err) {
    if (err instanceof MobileconfigError) {
      // Ruling C1: typed assembler errors are explicit 4xx — never a 500 and
      // never a half-profile. The body carries the kind identifier + message
      // only — never secret material.
      const status = err.kind === 'ssid-secret-not-found' ? 404 : 409;
      res.status(status).json({ error: err.message, kind: err.kind });
      return;
    }
    throw err;
  }
}

router.post(
  '/ca/wifi-certs/:serial/mobileconfig',
  requireAuth,
  requirePermission('ca:manage'),
  wifiCertMobileconfigHandler,
);

// GET /ca/wifi-certs/:serial/password - reveal the stored P12 import password.
// Security-sensitive on purpose: a SEPARATE permission (ca:passwords:read —
// deliberately NOT part of ca:manage, so a role can manage certs without
// bulk-revealing passwords), a FRESH 2FA challenge (same middleware the token
// endpoints use) and an audit row per reveal. 404 unknown serial, 409 revoked
// or not-yet-downloaded (the password is created at the first .p12 download),
// 500 only on a decrypt failure.
router.get(
  '/ca/wifi-certs/:serial/password',
  requireAuth,
  requirePermission('ca:passwords:read'),
  require2FA,
  async (req, res: Response) => {
    const serial = String(req.params.serial ?? '').trim();
    if (!/^[0-9a-fA-F]{1,64}$/.test(serial)) {
      res.status(400).json({ error: 'serial must be a hex string' });
      return;
    }

    try {
      const rows = await db.query.wifiClientCerts.findMany({ where: eq(wifiClientCerts.serial, serial) });
      if (rows.length === 0) {
        res.status(404).json({ error: `No WiFi client certificate with serial ${serial}` });
        return;
      }
      const row = rows[0];
      if (row.status === 'revoked') {
        res.status(409).json({ error: 'This certificate has been revoked — password reveal is disabled' });
        return;
      }
      if (!row.p12PasswordEncrypted) {
        res.status(409).json({ error: 'No P12 import password stored yet — it is created at the first .p12 download' });
        return;
      }

      let password: string;
      try {
        password = decryptKeyPem(row.p12PasswordEncrypted);
      } catch {
        res.status(500).json({ error: 'Failed to decrypt the stored P12 password' });
        return;
      }

      // Best-effort audit — recordCaAudit never throws.
      await recordCaAudit({
        actor: req.user?.sub ?? 'unknown',
        action: 'password-reveal',
        targetType: 'wifi-cert',
        targetId: serial,
        detail: { cn: row.cn },
        ip: req.ip || null,
        userAgent: req.get('user-agent') ?? null,
      });

      res.status(200).json({ serial, cn: row.cn, password });
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: e.message ?? 'Failed to reveal the P12 password' });
    }
  }
);

// GET /ca/audit?limit=&offset= - the CA security audit trail (newest first):
// password reveals, invite lifecycle, portal redemptions. ca:read-gated;
// paging is clamped server-side (limit 1..200, offset >= 0).
router.get(
  '/ca/audit',
  requireAuth,
  requirePermission('ca:read'),
  async (req, res: Response) => {
    try {
      const limit = Number(req.query.limit ?? 50);
      const offset = Number(req.query.offset ?? 0);
      const entries = await listCaAudit({
        limit: Number.isFinite(limit) ? limit : 50,
        offset: Number.isFinite(offset) ? offset : 0,
      });
      res.status(200).json({ entries });
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: e.message ?? 'Failed to list the CA audit trail' });
    }
  }
);

// GET /ca/root-bundle?format=... - the CA root certificate for client trust
// stores / RADIUS servers. format=pem (default): PEM text; format=cer: DER
// binary (.cer — what the Windows certificate import dialog expects);
// format=p7b: PKCS#7 DER (.p7b — RADIUS server trust stores / mobile config
// profiles). 400 unknown format, 503 root file unreadable, 500 conversion
// failure.
router.get(
  '/ca/root-bundle',
  requireAuth,
  requirePermission('ca:read'),
  async (req, res: Response) => {
    const format = String(req.query.format ?? 'pem').toLowerCase();
    if (format !== 'pem' && format !== 'cer' && format !== 'p7b') {
      res.status(400).json({ error: '"format" must be "pem", "cer" or "p7b"' });
      return;
    }

    let pem: string;
    try {
      pem = fs.readFileSync(ROOT_PEM_PATH, 'utf8');
    } catch (err) {
      const e = err as { message?: string };
      res.status(503).json({ error: `Root certificate not available: ${e.message ?? 'unknown error'}` });
      return;
    }

    if (format === 'pem') {
      res.setHeader('Content-Type', 'application/x-pem-file');
      res.setHeader('Content-Disposition', 'attachment; filename="unm-ca-root.pem"');
      res.status(200).send(pem);
      return;
    }

    try {
      if (format === 'cer') {
        const der = await pemToDer(pem);
        res.setHeader('Content-Type', 'application/x-x509-ca-cert');
        res.setHeader('Content-Disposition', 'attachment; filename="unm-ca-root.cer"');
        res.status(200).send(der);
      } else {
        const p7b = await pemToPkcs7(pem);
        res.setHeader('Content-Type', 'application/x-pkcs7-certificates');
        res.setHeader('Content-Disposition', 'attachment; filename="unm-ca-root.p7b"');
        res.status(200).send(p7b);
      }
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: `Failed to convert the root certificate: ${e.message ?? 'unknown error'}` });
    }
  }
);

/**
 * Client-cert template CRUD — reusable enrollment presets for EAP-TLS client
 * certificates. Templates are pure metadata: creating/updating/deleting them
 * never touches the CA and is NOT plan-gated (no cert changes, no 2FA needed).
 * USING a template (enrollment) goes through POST /plans/system with
 * ca.client-cert.enroll like every other cert mutation.
 *
 *   GET    /ca/client-cert-templates        -> list all templates
 *   POST   /ca/client-cert-templates        -> create one (201)
 *   PATCH  /ca/client-cert-templates/:id    -> update fields (partial ok)
 *   DELETE /ca/client-cert-templates/:id    -> remove (204)
 */

const TEMPLATE_KEY_TYPES = ['ec-p256', 'ec-p384', 'rsa-2048', 'rsa-3072', 'rsa-4096'];
const TEMPLATE_NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;

/** Validates one template payload (create or partial update). Returns the normalized fields. */
function validateTemplateInput(body: Record<string, unknown>, partial: boolean): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!partial || body.name !== undefined) {
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    if (name.length < 1 || name.length > 64) throw Object.assign(new Error('"name" must be 1–64 characters'), { status: 400 });
    out.name = name;
  }
  for (const field of ['cn', 'organization', 'organizationalUnit'] as const) {
    if (body[field] === undefined) continue;
    if (typeof body[field] !== 'string' || body[field].trim().length > 64) {
      throw Object.assign(new Error(`"${field}" must be a string of at most 64 characters`), { status: 400 });
    }
    out[field] = (body[field] as string).trim();
  }
  if (body.sans !== undefined) {
    if (!Array.isArray(body.sans)) throw Object.assign(new Error('"sans" must be an array of DNS names'), { status: 400 });
    for (const s of body.sans as unknown[]) {
      if (typeof s !== 'string' || !TEMPLATE_NAME_RE.test(s)) {
        throw Object.assign(new Error(`each SAN must be 1–64 chars of [A-Za-z0-9._-] (got ${JSON.stringify(s)})`), { status: 400 });
      }
    }
    out.sansJson = JSON.stringify(Array.from(new Set(body.sans as string[])));
  }
  if (body.keyType !== undefined) {
    if (!TEMPLATE_KEY_TYPES.includes(String(body.keyType))) {
      throw Object.assign(new Error(`"keyType" must be one of ${TEMPLATE_KEY_TYPES.join(', ')}`), { status: 400 });
    }
    out.keyType = String(body.keyType);
  }
  if (body.days !== undefined) {
    if (body.days === null || body.days === '') {
      out.days = null; // explicit "use the CA default"
    } else {
      const d = Number(body.days);
      if (!Number.isInteger(d) || d < 1 || d > 3650) throw Object.assign(new Error('"days" must be an integer between 1 and 3650 (or null for the CA default)'), { status: 400 });
      out.days = d;
    }
  }
  if (!partial && !out.name) throw Object.assign(new Error('"name" is required'), { status: 400 });
  return out;
}

function serializeTemplate(r: (typeof clientCertTemplates.$inferSelect)): Record<string, unknown> {
  return {
    id: r.id,
    name: r.name,
    cn: r.cn,
    organization: r.organization,
    organizationalUnit: r.organizationalUnit,
    sans: JSON.parse(r.sansJson || '[]') as string[],
    keyType: r.keyType,
    days: r.days,
    createdAt: r.createdAt,
    updatedAt: r.updatedAt,
  };
}

// GET /ca/client-cert-templates - list all enrollment presets.
router.get(
  '/ca/client-cert-templates',
  requireAuth,
  requirePermission('ca:read'),
  async (_req, res: Response) => {
    try {
      const rows = await db.query.clientCertTemplates.findMany();
      res.status(200).json({ templates: rows.map(serializeTemplate) });
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: e.message ?? 'Failed to list client-cert templates' });
    }
  }
);

// POST /ca/client-cert-templates - create one enrollment preset.
router.post(
  '/ca/client-cert-templates',
  requireAuth,
  requirePermission('ca:manage'),
  async (req, res: Response) => {
    try {
      const fields = validateTemplateInput((req.body ?? {}) as Record<string, unknown>, false);
      if (!fields.keyType) fields.keyType = 'ec-p256'; // default key type
      if (fields.days === undefined) fields.days = null; // CA default validity
      const now = new Date().toISOString();
      const id = crypto.randomUUID();
      try {
        await db.insert(clientCertTemplates).values({
          id,
          name: String(fields.name),
          cn: typeof fields.cn === 'string' ? fields.cn : '',
          organization: typeof fields.organization === 'string' ? fields.organization : '',
          organizationalUnit: typeof fields.organizationalUnit === 'string' ? fields.organizationalUnit : '',
          sansJson: typeof fields.sansJson === 'string' ? fields.sansJson : '[]',
          keyType: String(fields.keyType),
          days: typeof fields.days === 'number' ? fields.days : null,
          createdAt: now,
          updatedAt: now,
        });
      } catch (e) {
        if (pgErrorCode(e) === '23505') {
          res.status(409).json({ error: `A client-cert template named "${String(fields.name)}" already exists` });
          return;
        }
        throw e;
      }
      const row = (await db.query.clientCertTemplates.findFirst({ where: eq(clientCertTemplates.id, id) }))!;
      res.status(201).json(serializeTemplate(row));
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to create client-cert template' });
    }
  }
);

// PATCH /ca/client-cert-templates/:id - update one preset (partial ok).
router.patch(
  '/ca/client-cert-templates/:id',
  requireAuth,
  requirePermission('ca:manage'),
  async (req, res: Response) => {
    const id = String(req.params.id ?? '');
    try {
      const fields = validateTemplateInput((req.body ?? {}) as Record<string, unknown>, true);
      if (Object.keys(fields).length === 0) throw Object.assign(new Error('No valid fields to update'), { status: 400 });
      const existing = await db.query.clientCertTemplates.findFirst({ where: eq(clientCertTemplates.id, id) });
      if (!existing) {
        res.status(404).json({ error: `No client-cert template with id ${id}` });
        return;
      }
      // Name uniqueness across OTHER rows (23505 would also fire for self-equal).
      if (fields.name && fields.name !== existing.name) {
        const clash = await db.query.clientCertTemplates.findFirst({ where: eq(clientCertTemplates.name, String(fields.name)) });
        if (clash && clash.id !== id) {
          res.status(409).json({ error: `A client-cert template named "${String(fields.name)}" already exists` });
          return;
        }
      }
      const set: Record<string, unknown> = { ...fields, updatedAt: new Date().toISOString() };
      await db.update(clientCertTemplates)
        .set(set as Partial<typeof clientCertTemplates.$inferInsert>)
        .where(eq(clientCertTemplates.id, id));
      const row = (await db.query.clientCertTemplates.findFirst({ where: eq(clientCertTemplates.id, id) }))!;
      res.status(200).json(serializeTemplate(row));
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to update client-cert template' });
    }
  }
);

// DELETE /ca/client-cert-templates/:id - remove one preset (204).
router.delete(
  '/ca/client-cert-templates/:id',
  requireAuth,
  requirePermission('ca:manage'),
  async (req, res: Response) => {
    const id = String(req.params.id ?? '');
    try {
      const result = await db.delete(clientCertTemplates).where(eq(clientCertTemplates.id, id)).returning({ id: clientCertTemplates.id });
      if (result.length === 0) {
        res.status(404).json({ error: `No client-cert template with id ${id}` });
        return;
      }
      res.status(204).send();
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: e.message ?? 'Failed to delete client-cert template' });
    }
  }
);

// POST /ca/renew-intermediate - ask the CA container to renew its intermediate
// cert NOW (same key, new validity window clamped to the root expiry − 7d). The
// entrypoint's watch loop picks up the trigger file and does the work; we poll
// getCaStatus() for the new notAfter. This is the manual counterpart of the
// automatic <90-day renewal — use it after a root rekey or to force rotation.
router.post(
  '/ca/renew-intermediate',
  requireAuth,
  requirePermission('ca:manage'),
  async (_req, res: Response) => {
    const triggerPath = '/data/ca/renew-trigger';
    try {
      fs.writeFileSync(triggerPath, new Date().toISOString(), 'utf8');
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: `Could not write the renewal trigger file: ${e.message ?? 'unknown error'}` });
      return;
    }

    // Poll for the CA to report a NEW intermediate expiry (the entrypoint SIGHUPs
    // step-ca after replacing the cert, so /1.0/intermediates.pem updates fast).
    const before = await getCaStatus().catch(() => null);
    const deadline = Date.now() + 90_000;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 2_000));
      try {
        const status = await getCaStatus();
        if (status.intermediateNotAfter && before?.intermediateNotAfter && status.intermediateNotAfter !== before.intermediateNotAfter) {
          res.status(200).json({ renewed: true, intermediateNotAfter: status.intermediateNotAfter });
          return;
        }
      } catch {
        /* CA briefly unreachable during reload — keep polling */
      }
    }

    // No change within the window. The trigger file may still be pending (the
    // entrypoint retries on a cooldown) or the renewal failed — surface both.
    res.status(504).json({
      error: 'The CA did not report a renewed intermediate within 90s — check the unm-ca container logs',
      triggerPending: fs.existsSync(triggerPath),
    });
  }
);

// POST /ca/rebootstrap — regenerate the ENTIRE CA chain (root + intermediate)
// under a new name. DESTRUCTIVE and not reversible: the CA container's
// entrypoint stops step-ca, wipes /pki and the issuance DB, re-initializes
// under <caName>, re-mirrors the public certs and restarts step-ca. The API
// then re-issues every enrolled client cert from its STORED key (same key and
// subject, NEW issuer — devices keep working after re-downloading the bundle)
// and asks FreeRADIUS for a FULL restart (SIGHUP alone does not rebuild the
// EAP-TLS trust context). The /data/ca trigger + status files are the only
// channel — the API never mounts /pki.
//
// The unm-admin JWK provisioner is stateless and admin-jwk.pem / ca.json live
// OUTSIDE /pki, so admin signing (and thus re-issuance) survives the wipe.
//
// GUARD: when the chain was imported (import-mode marker present) the CA is
// externally managed — re-bootstrapping would silently discard it, so this
// route answers 409 and points at POST /ca/import/remove instead. With no
// marker (turnkey default) the guard is inert and behavior is unchanged.
router.post(
  '/ca/rebootstrap',
  requireAuth,
  requirePermission('ca:manage'),
  require2FA,
  async (req, res: Response) => {
    const importMarker = readImportMarker();
    if (importMarker) {
      res.status(409).json({
        error: 'The CA is externally managed (imported chain). Re-import a new chain, or remove import mode first (POST /ca/import/remove).',
      });
      return;
    }
    const body = (req.body ?? {}) as Record<string, unknown>;
    // Shared wire-contract parsing (api/src/ca/dnSpec.ts — unit-tested):
    // caName 1-128 chars; the five optional subject-DN fields use the same
    // character rules (no quotes/dollar/backtick/backslash/control chars).
    const parsed = parseRebootstrapBody(body);
    if (parsed.errors.length > 0) {
      res.status(400).json({ error: parsed.errors.join('; ') });
      return;
    }
    const caName = parsed.caName;

    // Resolve the DN fields PER KEY against the effective settings: values
    // the body specified win (empty string = explicit clear), omitted keys
    // inherit — so an old client that sends no field keys cannot wipe
    // env-configured attributes (plan review-focus 1). Persist all six so
    // the settings UI reflects the CA's real identity.
    const effective = await getEffectiveValues();
    const fields = resolveRebootstrapDnFields(parsed.fields, effective);
    try {
      await updateSetting('caName', caName);
      await updateSetting('caOrganization', fields.organization);
      await updateSetting('caOrganizationalUnit', fields.organizationalUnit);
      await updateSetting('caCountry', fields.country);
      await updateSetting('caProvince', fields.province);
      await updateSetting('caLocality', fields.locality);
    } catch {
      /* non-fatal — the trigger file carries the values regardless */
    }

    const requestPath = '/data/ca/rebootstrap-request';
    const statusPath = '/data/ca/rebootstrap-status';
    try {
      fs.rmSync(statusPath, { force: true });
      // Line 1 = caName (the entrypoint's `head -1` contract), then five
      // key=value lines — dnSpec.buildRebootstrapRequestPayload, whose
      // format the entrypoint parser mirrors (round-trip tests pin both).
      fs.writeFileSync(requestPath, buildRebootstrapRequestPayload(caName, fields), 'utf8');
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: `Could not write the re-bootstrap trigger file: ${e.message ?? 'unknown error'}` });
      return;
    }

    // Poll for the entrypoint's status. Wipe + re-init + step-ca restart is
    // normally ~10-20s; 150s is a generous ceiling.
    const deadline = Date.now() + 150_000;
    let status = '';
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 2_000));
      try {
        status = fs.readFileSync(statusPath, 'utf8').trim();
      } catch {
        status = '';
      }
      if (status.startsWith('done')) break;
      if (status.startsWith('failed')) {
        await recordCaAudit({
          actor: req.user?.sub ?? 'unknown',
          action: 'ca-rebootstrap',
          targetType: 'ca',
          targetId: caName,
          detail: { ok: false, status },
          ip: req.ip || null,
          userAgent: req.get('user-agent') ?? null,
        });
        res.status(502).json({
          error: `CA re-bootstrap failed: ${status.replace(/^failed\s*/, '') || 'unknown error'} — check the unm-ca container logs`,
        });
        return;
      }
    }
    if (!status.startsWith('done')) {
      res.status(504).json({
        error: 'The CA did not report re-bootstrap completion within 150s — check the unm-ca container logs',
        requestPending: fs.existsSync(requestPath),
      });
      return;
    }

    // The new CA is live. Settle wait before re-signing — same window as the
    // chain-import path (CA_RESTART_SETTLE_MS, full rationale at its
    // declaration): step-ca rejects admin OTTs whose `iat` precedes its new
    // bootstrap, so without the wait the first re-sign 401s (prod incident
    // 2026-12-16: the server-cert re-issuance failed and RADIUS kept serving
    // the self-signed fallback clients did not trust).
    await new Promise((resolve) => setTimeout(resolve, CA_RESTART_SETTLE_MS));

    // Re-issue every enrolled client cert from its stored key (per-row
    // isolation: a failure leaves that row valid under the old issuer and is
    // reported, never silently dropped).
    let reissue: ReissueSummary | null = null;
    let reissueError = '';
    try {
      reissue = await reissueIssuedWifiCerts();
    } catch (err) {
      reissueError = (err as { message?: string }).message ?? 're-issuance failed';
    }

    // Re-issue the RADIUS *server* identity under the new CA too, so clients that
    // trust the new root validate the server out of the box. restart:false — the
    // restart marker written below makes FreeRADIUS adopt both the new trust
    // bundle and the new server cert in one fresh full load. Isolated: a failure
    // here leaves the previous server cert in place and is reported, never fatal.
    // The deployed identity (CN/SANs) is preserved so a customized server name
    // survives the CA swap instead of reverting to the unm-radius defaults.
    let serverCert: Awaited<ReturnType<typeof issueRadiusServerCert>> | null = null;
    let serverCertError = '';
    try {
      serverCert = await issueRadiusServerCert({ restart: false, ...currentServerCertIdentity() });
    } catch (err) {
      serverCertError = (err as { message?: string }).message ?? 'server-cert re-issuance failed';
    }

    // Ask FreeRADIUS for a FULL restart via the sanctioned marker on the shared
    // /data/radius volume. The trust bundle rebuilt from the new root +
    // intermediate only lands in a fresh SSL context on a full restart.
    let restartRequested = false;
    try {
      fs.writeFileSync('/data/radius/.unm-restart-radius', `ca-rebootstrap ${new Date().toISOString()}`, 'utf8');
      restartRequested = true;
    } catch {
      /* radius config volume not writable here — the radius entrypoint's own
         CA-cert mtime watch still rebuilds the bundle; restart is belt-and-braces. */
    }

    await recordCaAudit({
      actor: req.user?.sub ?? 'unknown',
      action: 'ca-rebootstrap',
      targetType: 'ca',
      targetId: caName,
      detail: {
        ok: true,
        reissued: reissue?.reissued ?? 0,
        failed: reissue?.failed.length ?? 0,
        serverCert: serverCert?.serial ?? null,
        serverCertError: serverCertError || null,
      },
      ip: req.ip || null,
      userAgent: req.get('user-agent') ?? null,
    });

    const identity = readCaIdentity(); // new root + intermediate (mirrored to /data/ca)
    res.status(200).json({
      ok: true,
      identity,
      reissue,
      reissueError: reissueError || undefined,
      serverCert,
      serverCertError: serverCertError || undefined,
      restartRequested,
      note:
        reissue && reissue.failed.length > 0
          ? 'Some client certs could not be re-issued — they remain valid under the previous CA. Re-run re-bootstrap or re-enroll them.'
          : undefined,
    });
  },
);

// POST /ca/import — adopt an EXTERNAL CA chain (root + optional intermediate,
// optional root key) from a `caChain` secret in the secrets provider. The API
// writes a one-line JSON trigger to the shared /data/ca volume (same file
// channel as re-bootstrap; the API never mounts /pki and NO key material ever
// touches the shared volume — trigger/status/marker carry ids, endpoint and
// public metadata only). The CA entrypoint pulls the chain, validates it
// end-to-end, seeds /pki and writes import-status + the durable import-mode
// marker. Fail-safe: a failed or invalid import leaves the existing CA
// serving — nothing is half-applied.
//
// Transient `failed …` keeps the request queued for the CA-side 300s retry;
// this route's 150s poll deadline is intentionally shorter, so a timeout with
// the request still pending is EXPECTED — report requestPending and let the
// CA side finish on its own.
router.post(
  '/ca/import',
  requireAuth,
  requirePermission('ca:manage'),
  require2FA,
  async (req, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const secretId = typeof body.secretId === 'string' ? body.secretId.trim() : '';
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(secretId)) {
      res.status(400).json({ error: 'secretId is required and must be a UUID of a caChain secret' });
      return;
    }

    // Pre-flight: the secret must exist and be a caChain. Provider-side 4xx
    // (e.g. unknown id) passes through; anything else is an unreachable
    // provider.
    try {
      const secret = await getSecretFields(secretId);
      if (secret.type !== 'caChain') {
        res.status(400).json({ error: `secret ${secretId} is not a caChain chain (type: ${secret.type})` });
        return;
      }
    } catch (err) {
      const e = err as { status?: number; message?: string };
      if (e.status && e.status >= 400 && e.status < 500) {
        res.status(e.status).json({ error: e.message ?? 'secret not available' });
        return;
      }
      res.status(502).json({ error: 'secrets provider unavailable' });
      return;
    }

    // The endpoint the CA container will pull the chain from.
    let providerEndpoint = '';
    try {
      const provider = await resolveSecretsProvider();
      providerEndpoint = provider.endpoint;
    } catch {
      res.status(502).json({ error: 'secrets provider unavailable' });
      return;
    }

    // Write the trigger (remove any stale status first so the poll below
    // cannot observe the PREVIOUS import's outcome).
    const triggerPath = importTriggerPath();
    const statusPath = importStatusPath();
    try {
      fs.rmSync(statusPath, { force: true });
      fs.writeFileSync(
        triggerPath,
        buildImportTriggerPayload({
          secretId,
          providerEndpoint,
          requestedBy: req.user?.sub ?? 'unknown',
        }),
        'utf8'
      );
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: `Could not write the chain-import trigger file: ${e.message ?? 'unknown error'}` });
      return;
    }

    // Poll for the entrypoint's status. Fetch + validate + seed is normally
    // quick; IMPORT_POLL_DEADLINE_MS is a generous ceiling.
    const deadline = Date.now() + IMPORT_POLL_DEADLINE_MS;
    let status = parseImportStatus('');
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, IMPORT_POLL_INTERVAL_MS));
      try {
        status = parseImportStatus(fs.readFileSync(statusPath, 'utf8'));
      } catch {
        status = parseImportStatus('');
      }
      if (status.state === 'done') break;
      if (status.state === 'failed-validation') {
        // Permanent — the entrypoint removed the request. The existing CA is
        // untouched (validation rejects the whole import, never half-applies).
        await recordCaAudit({
          actor: req.user?.sub ?? 'unknown',
          action: 'ca-import',
          targetType: 'ca',
          targetId: secretId,
          detail: { ok: false, status: `failed-validation ${status.detail}`.trim() },
          ip: req.ip || null,
          userAgent: req.get('user-agent') ?? null,
        });
        res.status(400).json({
          error: `CA chain import rejected (validation): ${status.detail || 'unknown reason'} — the existing CA is untouched`,
        });
        return;
      }
      if (status.state === 'failed') {
        // Transient — the request stays queued for the CA-side retry.
        await recordCaAudit({
          actor: req.user?.sub ?? 'unknown',
          action: 'ca-import',
          targetType: 'ca',
          targetId: secretId,
          detail: { ok: false, status: `failed ${status.detail}`.trim(), requestPending: true },
          ip: req.ip || null,
          userAgent: req.get('user-agent') ?? null,
        });
        res.status(502).json({
          error: `CA chain import failed: ${status.detail || 'unknown error'} — the request stays queued for the CA-side retry; check the unm-ca container logs`,
          requestPending: true,
        });
        return;
      }
    }
    if (status.state !== 'done') {
      // Timeout — with the request still queued this is expected while the
      // CA-side retry cooldown runs; the import finishes on its own.
      await recordCaAudit({
        actor: req.user?.sub ?? 'unknown',
        action: 'ca-import',
        targetType: 'ca',
        targetId: secretId,
        detail: { ok: false, timedOut: true, requestPending: true },
        ip: req.ip || null,
        userAgent: req.get('user-agent') ?? null,
      });
      res.status(504).json({
        error: `The CA did not report chain-import completion within ${Math.round(IMPORT_POLL_DEADLINE_MS / 1000)}s — the request stays queued for the CA-side retry; check the unm-ca container logs`,
        requestPending: true,
      });
      return;
    }

    // The imported chain is live. Same post-handling as re-bootstrap: re-issue
    // every enrolled client cert from its stored key, re-issue the RADIUS
    // server identity, ask FreeRADIUS for a full restart. Each step isolated —
    // a failure is reported, never fatal (the import itself succeeded).
    //
    // Settle wait before re-signing (shared constant + full rationale at its
    // declaration): the import restarted step-ca, so the first re-sign must
    // wait out the admin-token `iat` skew window or it 401s.
    await new Promise((resolve) => setTimeout(resolve, CA_RESTART_SETTLE_MS));
    let reissue: ReissueSummary | null = null;
    let reissueError = '';
    try {
      reissue = await reissueIssuedWifiCerts();
    } catch (err) {
      reissueError = (err as { message?: string }).message ?? 're-issuance failed';
    }

    let serverCert: Awaited<ReturnType<typeof issueRadiusServerCert>> | null = null;
    let serverCertError = '';
    try {
      // Preserve the deployed identity (CN/SANs) across the chain swap.
      serverCert = await issueRadiusServerCert({ restart: false, ...currentServerCertIdentity() });
    } catch (err) {
      serverCertError = (err as { message?: string }).message ?? 'server-cert re-issuance failed';
    }

    let restartRequested = false;
    try {
      fs.writeFileSync('/data/radius/.unm-restart-radius', `ca-import ${new Date().toISOString()}`, 'utf8');
      restartRequested = true;
    } catch {
      /* radius config volume not writable here — the radius entrypoint's own
         CA-cert mtime watch still rebuilds the bundle; restart is belt-and-braces. */
    }

    const marker = readImportMarker();
    await recordCaAudit({
      actor: req.user?.sub ?? 'unknown',
      action: 'ca-import',
      targetType: 'ca',
      targetId: secretId,
      detail: {
        ok: true,
        reissued: reissue?.reissued ?? 0,
        failed: reissue?.failed.length ?? 0,
        serverCert: serverCert?.serial ?? null,
        serverCertError: serverCertError || null,
        rootFingerprint: marker?.rootFingerprint ?? null,
      },
      ip: req.ip || null,
      userAgent: req.get('user-agent') ?? null,
    });

    const identity = readCaIdentity(); // new root + intermediate (mirrored to /data/ca)
    const notes: string[] = [];
    if (marker?.note) notes.push(marker.note); // e.g. 'WARNING root expired'
    if (reissue && reissue.failed.length > 0) {
      notes.push('Some client certs could not be re-issued — they remain valid under the previous CA. Re-import a new chain or re-enroll them.');
    }
    res.status(200).json({
      ok: true,
      identity,
      reissue,
      reissueError: reissueError || undefined,
      serverCert,
      serverCertError: serverCertError || undefined,
      restartRequested,
      note: notes.length > 0 ? notes.join(' ') : undefined,
    });
  },
);

// GET /ca/import-status — current import status + the durable import-mode
// marker. `status.state` is 'idle' when no import has run (or the status file
// is absent); `marker` is non-null only while the CA is externally managed.
router.get(
  '/ca/import-status',
  requireAuth,
  requirePermission('ca:read'),
  async (_req, res: Response) => {
    let status: ImportStatus = { state: 'idle', detail: '' };
    try {
      status = parseImportStatus(fs.readFileSync(importStatusPath(), 'utf8'));
    } catch {
      status = { state: 'idle', detail: '' };
    }
    res.status(200).json({ status, marker: readImportMarker() });
  },
);

// POST /ca/import/remove — leave import mode: remove the durable marker so
// the CA is no longer "externally managed" (re-bootstrap becomes available
// again). The imported chain STAYS ACTIVE and keeps serving — regenerating it
// is the existing rebootstrap's job, not this route's.
router.post(
  '/ca/import/remove',
  requireAuth,
  requirePermission('ca:manage'),
  require2FA,
  async (req, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    if (body.confirm !== true) {
      res.status(400).json({ error: 'confirm must be true to remove import mode' });
      return;
    }
    const marker = readImportMarker();
    if (!marker) {
      res.status(409).json({ error: 'The CA is not in import mode — there is no import marker to remove' });
      return;
    }
    try {
      fs.rmSync(importMarkerPath(), { force: true });
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: `Could not remove the import-mode marker: ${e.message ?? 'unknown error'}` });
      return;
    }
    await recordCaAudit({
      actor: req.user?.sub ?? 'unknown',
      action: 'ca-import-remove',
      targetType: 'ca',
      targetId: marker.secretId,
      detail: { ok: true, importedAt: marker.importedAt },
      ip: req.ip || null,
      userAgent: req.get('user-agent') ?? null,
    });
    res.status(200).json({
      ok: true,
      note: 'Import mode removed — the imported chain stays active and serving. Run a re-bootstrap to regenerate the CA under a new name.',
    });
  },
);

// GET /ca/radius-server-cert — status of the RADIUS server TLS identity the API
// rendered onto the shared volume. `selfSigned: true` (or present:false) means no
// CA-issued cert has been rendered yet — the radius container is on its fallback.
router.get(
  '/ca/radius-server-cert',
  requireAuth,
  requirePermission('ca:read'),
  async (_req, res: Response) => {
    res.status(200).json(getRadiusServerCertStatus());
  },
);

// POST /ca/radius-server-cert — issue/re-issue the RADIUS server certificate from
// UNM's CA, replacing the container's self-signed server.crt. Renders it onto the
// shared volume + writes the restart marker so FreeRADIUS adopts it. ADDITIVE and
// fail-safe: on any CA error nothing is written and radius keeps its fallback — a
// broken CA can never take RADIUS auth down.
router.post(
  '/ca/radius-server-cert',
  requireAuth,
  requirePermission('ca:manage'),
  async (req, res: Response) => {
    // Optional identity customization: cn (subject CN, default unm-radius) and
    // extra sans beyond CN+localhost. Bad input is a 400 (client error), never
    // a 502 — nothing is written in either case.
    const parsed = parseServerCertIssueBody(req.body);
    if (parsed.errors.length > 0) {
      res.status(400).json({ error: parsed.errors.join('; ') });
      return;
    }
    try {
      const summary = await issueRadiusServerCert({
        ...(parsed.cn !== null ? { cn: parsed.cn } : {}),
        ...(parsed.sans.length > 0 ? { sans: parsed.sans } : {}),
      });
      await recordCaAudit({
        actor: req.user?.sub ?? 'unknown',
        action: 'ca-radius-server-cert',
        targetType: 'ca',
        targetId: summary.subject,
        detail: { serial: summary.serial, issuer: summary.issuer, notAfter: summary.notAfter },
        ip: req.ip || null,
        userAgent: req.get('user-agent') ?? null,
      });
      res.status(200).json({ ok: true, ...summary });
    } catch (err) {
      res.status(502).json({ error: `Could not issue the RADIUS server certificate: ${(err as Error).message}` });
    }
  },
);

export default router;
