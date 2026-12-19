/**
 * SSID registry detection for Apple .mobileconfig enrollment profiles
 * (Task 2 — plan 2026-12-18-wifi-mobileconfig).
 *
 * detectSsidGroups reads the canonical WLAN registry (`wlanSsids`, phase 0)
 * and collapses it into one {@link SsidGroup} per unique over-air SSID
 * (`rawName` — the broadcast SSID verbatim, case-sensitive; NEVER the
 * logical-network `name`). Task 3's buildMobileconfig consumes the groups;
 * Task 5 consumes `SsidGroup.type` and must NOT re-derive it (Ruling P1).
 *
 * ── Pinned vocabulary (WLC01 captures, LCOS 10.94 — read, not guessed) ─────
 * Values below are the STORED wlanSsids shapes (what parseWlcLogicalNetworks
 * + mapSsid write), verified by running the plugin's parser logic over
 * plugins/lancom-lcos/test/fixtures/wlc/. See task-2-report.md.
 *
 *   security      ∈ {'open', 'wep', 'psk', 'enterprise', null}
 *                 — securityFrom(): 802.11i-WPA-802.1x → 'enterprise',
 *                   802.11i-WPA-PSK → 'psk', Open/Enhanced-Open[-Transitional]
 *                   → 'open', WEP/Shared-Key → 'wep', unknown/empty → null.
 *   wpaVersions   lowercase subsets of ['wpa2', 'wpa3'] — wpaVersionsFrom()
 *                 (device mixed-mode label 'WPA2/3' → ['wpa2', 'wpa3']).
 *   hidden        ∈ {'yes', 'no', null} — INVERTED from the device's
 *                 SSID-Broadcast column (Broadcast=No ⇒ hidden 'yes').
 *   radiusProfile device RADIUS-Server-Profiles name (e.g. 'RADIUS_UNM_HQ')
 *                 or null.
 *
 * ── Classification rules (spec §"Network-type detection") ───────────────────
 *   1. any member security === 'psk'            → 'psk'
 *   2. else any member radiusProfile != null    → 'eap-tls' when
 *      isUnmRadiusProfile() says the profile is UNM's own RADIUS,
 *      else 'eap-peap' (safe default)
 *   3. else                                     → 'open'
 *
 *   Rule 1 deviates from the spec's literal "radiusProfile != null → EAP"
 *   gate on purpose: the WLC01 capture shows the fleet's WPA2-PSK networks
 *   (PRINTING_24GHZ / IOT_24GHZ / STREAMING_5GHZ — encryption profile
 *   802.11i-WPA-PSK, Key masked '*') carrying an inert RADIUS-Profile=
 *   RADIUS_HQ entry. LCOS consults RADIUS only for 802.1X networks, so on a
 *   PSK network the entry is vestigial; classifying by radiusProfile alone
 *   would enroll those networks as broken PEAP profiles. Security mode wins.
 *   Fixture groups are RADIUS-uniform and security-uniform per rawName
 *   (verified in network-profiles.txt); mixed groups would take the psk →
 *   tls → peap precedence above — revisit if a mixed fleet ever appears.
 *
 *   encryptionType: union of members' wpaVersions — WPA3 present → 'WPA3',
 *   else WPA2 → 'WPA2', else 'None'. 'Any' stays in the vocabulary for
 *   operator overrides (Task 6 UI) — detection never emits it. Note the
 *   Enhanced-Open-Transitional quirk: security 'open' rows still carry
 *   wpaVersions ['wpa2'] (device WPA-Version column), so e.g. GUEST_5GHZ
 *   gets 'WPA2' — the network does offer WPA2 to its 802.1X clients.
 *
 *   Known out-of-vocabulary edges (no such rows in the WLC01 capture, plan
 *   rule binds): security 'wep' with no RADIUS profile → 'open'/'None';
 *   security 'enterprise' with a dangling encryption ref (radiusProfile
 *   null) → 'open'. Neither produces a correct Apple profile, but neither
 *   exists in the fleet and the plan defines no better mapping.
 */

import * as crypto from 'crypto';

import { v5 as uuidv5 } from 'uuid';
import { asc, eq } from 'drizzle-orm';

import { buildWifiP12, type P12VaultCertRow } from '../ca/p12Vault';
import { getRadiusServerCertStatus } from '../ca/serverCert';
import { getCaBundlePem } from '../ca/stepCaAdmin';
import { db } from '../db';
import * as schema from '../db/schema';
import { toPlistXml, type PlistValue } from './plist';

/** Over-air network type detected for one SSID group (spec §Goal 1-4). */
export type SsidNetworkType = 'eap-tls' | 'eap-peap' | 'psk' | 'open';

/**
 * One unique over-air SSID (rawName) with its detected enrollment shape.
 * `radiusProfile` mirrors the stored value faithfully (diagnostics — a PSK
 * network may carry a vestigial entry); `type` is authoritative for
 * generation (Ruling P1: consumers never re-derive it).
 */
export interface SsidGroup {
  /** The over-air SSID (SSID_STR), exact case — grouping key. */
  rawName: string;
  type: SsidNetworkType;
  /** Apple EncryptionType vocabulary; detection emits WPA2/WPA3/None only. */
  encryptionType: 'None' | 'WPA2' | 'WPA3' | 'Any';
  /** wlanSsids.hidden is TEXT — normalized ('Yes'/'true'/'1' → true). */
  hidden: boolean;
  radiusProfile: string | null;
  /** The logical-network `name`s collapsed into this SSID (diagnostics). */
  memberLogicalNetworks: string[];
}

/**
 * RADIUS-Server-Profiles names that refer to UNM's OWN RADIUS (the
 * unm-radius sidecar, FreeRADIUS — renderEapConf()).
 *
 * Mapping provenance: UNM's config provides no authoritative marker for the
 * WLC-side profile name (searched api/src/radius/*, api/src/ca/serverCert*.ts
 * — the only UNM-RADIUS identity is the sidecar server-cert CN 'unm-radius',
 * which is not a WLC profile name). The name is therefore pinned from the
 * committed WLC01 capture: radius-server-profiles.txt row RADIUS_UNM_HQ
 * (10.37.1.31) is UNM's RADIUS; the capture's other profiles (RADIUS_HQ
 * 10.25.0.15, RADIUS_HQ_RALF 10.28.0.15, RADIUS_INTERN 192.168.3.33,
 * RADIUS_TEST 192.168.9.60) are external. Extend this list when UNM adds
 * more RADIUS profiles; unknown names stay external → eap-peap (safe
 * default), per spec open question #7. Exact, case-sensitive match — device
 * profile names are stored verbatim (nullIfEmpty, no normalization).
 */
const UNM_RADIUS_PROFILES: readonly string[] = ['RADIUS_UNM_HQ'];

/** true = UNM's own RADIUS → eap-tls; false/unknown/external → eap-peap. */
export function isUnmRadiusProfile(radiusProfile: string | null): boolean {
  if (radiusProfile === null) return false;
  return UNM_RADIUS_PROFILES.includes(radiusProfile);
}

/** Structural subset of a wlanSsids row that detection needs (DB rows satisfy it). */
interface SsidRegistryRow {
  name: string;
  rawName: string | null;
  hidden: string | null;
  security: string | null;
  wpaVersions: string[] | null;
  radiusProfile: string | null;
}

/**
 * hidden TEXT → bool. The plugin stores 'yes'/'no'/null (inverted from the
 * device's SSID-Broadcast); 'Yes'/'true'/'1' are accepted too so the
 * normalization is robust to the column's free-text shape. Anything else
 * (null, 'no', '') → false.
 */
function normalizeHidden(value: string | null): boolean {
  if (value === null) return false;
  const v = value.trim().toLowerCase();
  return v === 'yes' || v === 'true' || v === '1';
}

/**
 * Classify one rawName group (pure — rows in, group out; unit-tested through
 * detectSsidGroups with a mocked db, house style cf. import.test.ts).
 * `rows` must be non-empty and share `rawName`.
 */
function classifySsidGroup(rawName: string, rows: SsidRegistryRow[]): SsidGroup {
  // hidden: any member hidden ⇒ group hidden (active probing joins both
  // broadcast and hidden members, so the union is the joinable choice).
  const hidden = rows.some((r) => normalizeHidden(r.hidden));

  // radiusProfile: faithful mirror — first non-null in row order (the query
  // orders by name, so deterministic; fixture groups are RADIUS-uniform).
  let radiusProfile: string | null = null;
  const radiusProfiles: string[] = [];
  for (const r of rows) {
    if (r.radiusProfile !== null && r.radiusProfile !== '') {
      radiusProfiles.push(r.radiusProfile);
    }
  }
  if (radiusProfiles.length > 0) radiusProfile = radiusProfiles[0]!;

  // Type: PSK security wins over a vestigial RADIUS entry (header rule 1);
  // otherwise a RADIUS profile means EAP — UNM's own → TLS, else PEAP.
  let type: SsidNetworkType;
  if (rows.some((r) => r.security === 'psk')) {
    type = 'psk';
  } else if (radiusProfiles.length > 0) {
    type = radiusProfiles.some((p) => isUnmRadiusProfile(p)) ? 'eap-tls' : 'eap-peap';
  } else {
    type = 'open';
  }

  // encryptionType: union across members; WPA3 present → WPA3, else WPA2,
  // else None. Values are lowercased defensively (stored vocabulary is
  // already lowercase — wpaVersionsFrom()).
  const versions = new Set<string>();
  for (const r of rows) {
    for (const v of r.wpaVersions ?? []) versions.add(v.toLowerCase());
  }
  const encryptionType: SsidGroup['encryptionType'] = versions.has('wpa3')
    ? 'WPA3'
    : versions.has('wpa2')
      ? 'WPA2'
      : 'None';

  return {
    rawName,
    type,
    encryptionType,
    hidden,
    radiusProfile,
    memberLogicalNetworks: rows.map((r) => r.name),
  };
}

/**
 * Detect enrollment groups from the SSID registry: query wlanSsids (all
 * devices, or one when `opts.deviceId` is given), skip rows without a
 * broadcast identity (null/empty rawName), group the rest by rawName (exact
 * case — WLC01 carries both `KirgusNET` and `KIRGUSNET` with different
 * RADIUS backends) and classify each group.
 *
 * Order is deterministic: rows come ordered by (deviceId, name), groups in
 * first-seen rawName order. `enabled` is deliberately NOT filtered — the
 * brief's rules skip only null/empty rawName, and SsidGroup carries no
 * enabled flag; presentation-level filtering belongs to the options route
 * (Task 6). Note: Ruling P4 — grouping is global by rawName (assumes SSID
 * names unique across devices; true for the single-WLC fleet).
 */
export async function detectSsidGroups(opts: { deviceId?: string } = {}): Promise<SsidGroup[]> {
  const rows = await db.query.wlanSsids.findMany({
    where: opts.deviceId === undefined ? undefined : eq(schema.wlanSsids.deviceId, opts.deviceId),
    orderBy: [asc(schema.wlanSsids.deviceId), asc(schema.wlanSsids.name)],
  });

  const byRawName = new Map<string, SsidRegistryRow[]>();
  for (const r of rows) {
    // SSID_STR = rawName verbatim; a row without one can never become a
    // Wi-Fi payload → skip (never guess from `name` — that's the logical key).
    const rawName = r.rawName;
    if (rawName === null || rawName === '') continue;
    const members = byRawName.get(rawName);
    if (members === undefined) byRawName.set(rawName, [r]);
    else members.push(r);
  }

  const groups: SsidGroup[] = [];
  for (const [rawName, members] of byRawName) {
    groups.push(classifySsidGroup(rawName, members));
  }
  return groups;
}

// ---------------------------------------------------------------------------
// Task 3 — EAP-TLS .mobileconfig assembler
// ---------------------------------------------------------------------------
//
// Composes the Apple Configuration Profile (.mobileconfig) that enrolls a
// device for UNM's EAP-TLS Wi-Fi:
//
//   - one com.apple.wifi.managed payload per selected SSID group. SSID_STR is
//     the registry rawName VERBATIM (exact case — devices match the SSID
//     string bit-for-bit; never the logical-network name).
//   - one com.apple.security.pkcs12 identity payload built by the p12 vault
//     (client cert + key), referenced by the Wi-Fi payloads.
//   - one com.apple.security.root payload per CA certificate in the bundle
//     GET /ca/root-bundle serves, referenced by EAPClientConfiguration as
//     trust anchors (suppresses the device trust dialog).
//
// SECURITY: Apple's format requires the profile to embed the client private
// key (inside the PKCS#12) and its password in the clear — the returned
// document is therefore as secret as the vault material itself. This module
// NEVER logs any of it (no console.*, no logger): the plistXml is the ONLY
// carrier. Callers must treat it like any other secret (permission gate,
// audited download, attachment disposition — Task 4).
//
// DETERMINISM: every PayloadUUID/PayloadIdentifier is a uuidv5 over the fixed
// namespace below, seeded with the client-cert serial plus a payload-kind
// string (SSID rawName for Wi-Fi payloads; the anchor cert's DER SHA-256 for
// CA anchors — content addressing, so bundle reordering can never silently
// re-point references). Re-issuing a profile for the same device reproduces
// byte-identical UUIDs, so the device UPDATES its existing payloads instead
// of stacking duplicates.
//
// SCOPE: EAP-TLS only (Task 3). Any other SsidGroup.type throws BEFORE any
// side effect — Task 5 adds the peap/psk/open branches.

/** Fixed uuidv5 namespace for every payload UUID UNM emits. Reverse-DNS under
 *  the RFC 4122 DNS namespace; computed once, stable across processes. */
const MOBILECONFIG_NAMESPACE = uuidv5('com.unifiednetworkmanager.mobileconfig', uuidv5.DNS);

/** Mirrors serverCert.ts's DEFAULT_ORGANIZATION (module-private there). */
const PAYLOAD_ORGANIZATION = 'UnifiedNetworkManager';

export interface MobileconfigInput {
  /** Client cert row whose PKCS#12 becomes the EAP-TLS identity. */
  cert: P12VaultCertRow & { serial: string; cn: string };
  /** Selected SSID groups (from detectSsidGroups). Task 3: eap-tls only. */
  groups: SsidGroup[];
  /** TLSTrustedServerNames override; else derived from the RADIUS server cert. */
  trustedServerNames?: string[];
  /** CA bundle PEM override; else getCaBundlePem() — the /ca/root-bundle material. */
  caBundlePem?: string;
}

export interface MobileconfigResult {
  /** The complete .mobileconfig document (XML declaration + plist body). */
  plistXml: string;
}

/** Deterministic payload UUID — the same seed always yields the same UUID
 *  (the update-not-stack mechanism for re-issued profiles). */
function mobileconfigUuid(seed: string): string {
  return uuidv5(seed, MOBILECONFIG_NAMESPACE);
}

/** Reverse-DNS PayloadIdentifier carrying the deterministic UUID. */
function mobileconfigIdentifier(kind: string, uuid: string): string {
  return `com.unifiednetworkmanager.mobileconfig.${kind}.${uuid}`;
}

/**
 * First CN= RDN of an X509 subject. Node renders subjects as newline-
 * separated RDNs ("CN=unm-radius\nO=UnifiedNetworkManager"); RDN values may
 * contain escaped commas, so never split on ','.
 */
function subjectCommonName(subject: string): string | undefined {
  for (const rdn of subject.split('\n')) {
    const trimmed = rdn.trim();
    if (trimmed.startsWith('CN=')) {
      const cn = trimmed.slice(3).trim();
      if (cn.length > 0) return cn;
    }
  }
  return undefined;
}

/** One CA certificate rendered as a com.apple.security.root payload. */
interface CaAnchor {
  /** PayloadUUID — what EAPClientConfiguration references. */
  uuid: string;
  /** PayloadDisplayName — the CA's CN (generic fallback when absent). */
  displayName: string;
  /** Base64 DER — the payload's <data> content. */
  derBase64: string;
}

const PEM_CERTIFICATE_RE = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

/**
 * One com.apple.security.root payload per certificate in the PEM bundle, in
 * bundle order, deduplicated by DER SHA-256 (a bundle may repeat a cert, and
 * duplicate PayloadUUIDs within one profile would be invalid). Content-
 * addressed: the UUID seed includes the DER hash, so chain reordering can
 * never silently re-point references.
 */
function buildCaAnchors(serial: string, bundlePem: string): CaAnchor[] {
  const anchors: CaAnchor[] = [];
  const seen = new Set<string>();
  for (const match of bundlePem.matchAll(PEM_CERTIFICATE_RE)) {
    const cert = new crypto.X509Certificate(match[0]);
    const der = Buffer.from(cert.raw);
    const fingerprint = crypto.createHash('sha256').update(der).digest('hex');
    if (seen.has(fingerprint)) continue;
    seen.add(fingerprint);
    anchors.push({
      uuid: mobileconfigUuid(`${serial}|anchor|${fingerprint}`),
      displayName: subjectCommonName(cert.subject) ?? 'UNM CA',
      derBase64: der.toString('base64'),
    });
  }
  return anchors;
}

/**
 * TLSTrustedServerNames source: the caller override, else the RADIUS server
 * cert's SAN dNSNames (subject CN as fallback), guarded on .present and
 * .parseError. Undefined when nothing trustworthy is available — the payload
 * then omits the key (the device falls back to anchor-only validation) rather
 * than emit a half-derived trust list.
 */
function resolveTrustedServerNames(override: string[] | undefined): string[] | undefined {
  if (override !== undefined) return override;
  const status = getRadiusServerCertStatus();
  if (!status.present || status.parseError) return undefined;
  if (status.sanDns !== undefined && status.sanDns.length > 0) return [...status.sanDns];
  if (status.subject !== undefined) {
    const cn = subjectCommonName(status.subject);
    if (cn !== undefined) return [cn];
  }
  return undefined;
}

/** Shared state every Wi-Fi payload of one build composes against. */
interface WifiPayloadContext {
  serial: string;
  trustedServerNames: string[] | undefined;
  /** Anchor payload UUIDs, in bundle order. */
  anchorUuids: string[];
  /** The identity (pkcs12) payload UUID. */
  identityUuid: string;
}

/**
 * The EAPClientConfiguration dict for one Wi-Fi payload. Task 3 emits EAP-TLS
 * only (AcceptEAPTypes [13]); TLSMinimumVersion "1.2" matches FreeRADIUS's
 * ecdh_curve="" policy in renderEapConf() — never undercut. Task 5 adds the
 * peap/psk/open branches beside this one.
 */
function buildEapClientConfiguration(ctx: WifiPayloadContext): { [key: string]: PlistValue } {
  return {
    AcceptEAPTypes: [13], // 13 = EAP-TLS
    ...(ctx.trustedServerNames !== undefined
      ? { TLSTrustedServerNames: ctx.trustedServerNames }
      : {}),
    PayloadCertificateAnchorUUID: ctx.anchorUuids,
    TLSMinimumVersion: '1.2',
  };
}

/** One com.apple.wifi.managed payload; SSID_STR = rawName verbatim (exact case). */
function buildWifiPayload(
  group: SsidGroup,
  ctx: WifiPayloadContext,
): { [key: string]: PlistValue } {
  const uuid = mobileconfigUuid(`${ctx.serial}|${group.rawName}|wifi`);
  return {
    PayloadType: 'com.apple.wifi.managed',
    PayloadIdentifier: mobileconfigIdentifier('wifi', uuid),
    PayloadUUID: uuid,
    PayloadDisplayName: group.rawName,
    PayloadOrganization: PAYLOAD_ORGANIZATION,
    PayloadVersion: 1,
    SSID_STR: group.rawName,
    HIDDEN_NETWORK: group.hidden,
    AutoJoin: true,
    EncryptionType: group.encryptionType,
    EAPClientConfiguration: buildEapClientConfiguration(ctx),
    // Wi-Fi payload → identity payload (the client cert EAP-TLS authenticates with).
    PayloadCertificateUUID: ctx.identityUuid,
  };
}

/** The com.apple.security.pkcs12 identity payload — private key + password,
 *  secret material by Apple design (see the module security note above). */
function buildIdentityPayload(
  ctx: WifiPayloadContext,
  p12: { p12Base64: string; password: string },
  cn: string,
): { [key: string]: PlistValue } {
  return {
    PayloadType: 'com.apple.security.pkcs12',
    PayloadIdentifier: mobileconfigIdentifier('identity', ctx.identityUuid),
    PayloadUUID: ctx.identityUuid,
    PayloadDisplayName: `EAP-TLS identity (${cn})`,
    PayloadOrganization: PAYLOAD_ORGANIZATION,
    PayloadVersion: 1,
    PayloadContent: { __plistData: p12.p12Base64 },
    Password: p12.password,
    AllowAllAppsAccess: false,
  };
}

/** One com.apple.security.root payload per CA anchor. */
function buildRootPayload(anchor: CaAnchor): { [key: string]: PlistValue } {
  return {
    PayloadType: 'com.apple.security.root',
    PayloadIdentifier: mobileconfigIdentifier('root', anchor.uuid),
    PayloadUUID: anchor.uuid,
    PayloadDisplayName: anchor.displayName,
    PayloadOrganization: PAYLOAD_ORGANIZATION,
    PayloadVersion: 1,
    PayloadContent: { __plistData: anchor.derBase64 },
  };
}

/**
 * Assemble the EAP-TLS .mobileconfig enrollment profile (Task 3 of the WiFi
 * mobileconfig plan). EAP-TLS only: any other group type throws before any
 * side effect — notably before buildWifiP12, which can persist a generated
 * vault password on first use.
 */
export async function buildMobileconfig(input: MobileconfigInput): Promise<MobileconfigResult> {
  for (const group of input.groups) {
    if (group.type !== 'eap-tls') {
      throw new Error(
        `SSID type '${group.type}' is not supported by the assembler yet — PEAP/PSK/Open arrive in Task 5`,
      );
    }
  }

  const trustedServerNames = resolveTrustedServerNames(input.trustedServerNames);
  const bundlePem = input.caBundlePem ?? (await getCaBundlePem());
  const anchors = buildCaAnchors(input.cert.serial, bundlePem);

  // Identity build can persist the vault password (a DB write) — kept after
  // the validation/parsing above so those failures cause no side effect.
  const p12 = await buildWifiP12(input.cert);

  const ctx: WifiPayloadContext = {
    serial: input.cert.serial,
    trustedServerNames,
    anchorUuids: anchors.map((anchor) => anchor.uuid),
    identityUuid: mobileconfigUuid(`${input.cert.serial}|identity`),
  };

  const profileUuid = mobileconfigUuid(`${input.cert.serial}|profile`);
  const payloads: PlistValue[] = [
    ...input.groups.map((group) => buildWifiPayload(group, ctx)),
    buildIdentityPayload(ctx, p12, input.cert.cn),
    ...anchors.map(buildRootPayload),
  ];

  const profile: { [key: string]: PlistValue } = {
    PayloadVersion: 1,
    PayloadType: 'Configuration',
    PayloadIdentifier: mobileconfigIdentifier('profile', profileUuid),
    PayloadUUID: profileUuid,
    PayloadDisplayName: 'UNM Wi-Fi (EAP-TLS)',
    PayloadOrganization: PAYLOAD_ORGANIZATION,
    PayloadContent: payloads,
  };

  return { plistXml: toPlistXml(profile) };
}
