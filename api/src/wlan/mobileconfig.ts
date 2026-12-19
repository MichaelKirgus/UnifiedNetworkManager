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
 * ── Pinned vocabulary (ExampleWLC captures, LCOS 10.94 — read, not guessed) ─────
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
 *   gate on purpose: the ExampleWLC capture shows the fleet's WPA2-PSK networks
 *   (EXAMPLE_LAN_A_24GHZ / EXAMPLE_LAN_B_24GHZ / EXAMPLE_LAN_C_5GHZ — encryption profile
 *   802.11i-WPA-PSK, Key masked '*') carrying an inert RADIUS-Profile=
 *   RADIUS_EXTERNAL_1 entry. LCOS consults RADIUS only for 802.1X networks, so on a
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
 *   wpaVersions ['wpa2'] (device WPA-Version column), so e.g. EXAMPLE_LAN_G_5GHZ
 *   gets 'WPA2' — the network does offer WPA2 to its 802.1X clients.
 *
 *   Known out-of-vocabulary edges (no such rows in the ExampleWLC capture, plan
 *   rule binds): security 'wep' with no RADIUS profile → 'open'/'None';
 *   security 'enterprise' with a dangling encryption ref (radiusProfile
 *   null) → 'open'. Neither produces a correct Apple profile, but neither
 *   exists in the fleet and the plan defines no better mapping.
 */

import * as crypto from 'crypto';

import { v5 as uuidv5 } from 'uuid';
import { asc, eq, inArray } from 'drizzle-orm';

import { buildWifiP12, type P12VaultCertRow } from '../ca/p12Vault';
import { getRadiusServerCertStatus } from '../ca/serverCert';
import { getCaBundlePem } from '../ca/stepCaAdmin';
import { db } from '../db';
import * as schema from '../db/schema';
import { getSecretFresh, type DecryptedSecret } from '../secretsProvider';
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
 * committed ExampleWLC capture: radius-server-profiles.txt row RADIUS_UNM_HQ
 * (10.99.0.3) is UNM's RADIUS; the capture's other profiles (RADIUS_EXTERNAL_1
 * 10.99.0.4, RADIUS_EXTERNAL_2 10.99.0.5, RADIUS_EXTERNAL_3 192.168.99.1,
 * RADIUS_EXTERNAL_4 192.168.99.2) are external. Extend this list when UNM adds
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
 * case — ExampleWLC carries both `ExampleNet` and `EXAMPLENET` with different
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
// Tasks 3+5 — .mobileconfig Wi-Fi assembler (EAP-TLS / EAP-PEAP / PSK / open)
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
// SCOPE: all four SsidGroup.type values (Task 5) — eap-tls (identity +
// anchors), eap-peap (optional bound credentials), psk (bound password),
// open (EncryptionType None). Every typed configuration error precedes every
// side effect (notably buildWifiP12, which can persist a vault password).

/** Fixed uuidv5 namespace for every payload UUID UNM emits. Reverse-DNS under
 *  the RFC 4122 DNS namespace; computed once, stable across processes. */
const MOBILECONFIG_NAMESPACE = uuidv5('com.unifiednetworkmanager.mobileconfig', uuidv5.DNS);

/** Mirrors serverCert.ts's DEFAULT_ORGANIZATION (module-private there). */
const PAYLOAD_ORGANIZATION = 'UnifiedNetworkManager';

export interface MobileconfigInput {
  /** Client cert row whose PKCS#12 becomes the EAP-TLS identity; its serial
   *  also seeds the deterministic payload UUIDs of every branch. */
  cert: P12VaultCertRow & { serial: string; cn: string };
  /** Selected SSID groups (from detectSsidGroups). All four types (Task 5);
   *  psk/eap-peap groups consume wlanSsidCredentials bindings (Task 4). */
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

/**
 * Typed assembler-error discriminators (Task 5). The Task 6 route maps each
 * kind to an HTTP status; nothing else about the message is load-bearing.
 * Messages carry identifiers only — never secret material (module security
 * note above).
 */
export type MobileconfigErrorKind =
  | 'ssid-secret-not-configured'
  | 'ssid-secret-not-found'
  | 'ssid-secret-type-mismatch'
  | 'radius-trust-unresolvable';

/**
 * Typed .mobileconfig assembler error (Task 5). Extends Error so existing
 * `instanceof Error` handling keeps working; `kind` is the stable
 * discriminator for callers.
 */
export class MobileconfigError extends Error {
  readonly kind: MobileconfigErrorKind;

  constructor(kind: MobileconfigErrorKind, message: string) {
    super(message);
    this.name = 'MobileconfigError';
    this.kind = kind;
  }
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
 * .parseError.
 *
 * R1 (Task 3 review carry item): when nothing is derivable this is a typed
 * HARD FAIL, not a silent omission — an anchor-only EAP configuration fails
 * at join time on the device with no generation-time signal, so the throw
 * (which precedes every side effect) turns it into an actionable error.
 * Applies to BOTH EAP paths (eap-tls and eap-peap); psk/open groups never
 * consult it.
 */
function resolveTrustedServerNames(override: string[] | undefined): string[] {
  if (override !== undefined) return override;
  const status = getRadiusServerCertStatus();
  if (status.present && !status.parseError) {
    if (status.sanDns !== undefined && status.sanDns.length > 0) return [...status.sanDns];
    if (status.subject !== undefined) {
      const cn = subjectCommonName(status.subject);
      if (cn !== undefined) return [cn];
    }
  }
  throw new MobileconfigError(
    'radius-trust-unresolvable',
    'TLSTrustedServerNames is not derivable: the RADIUS server cert is absent or unparseable and carries no SAN dNSNames or subject CN — supply trustedServerNames explicitly',
  );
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
 * Secret types the (unmodified — design §Secrets) secrets-provider plugin
 * carries Wi-Fi credentials under, keyed by Task 4's binding credentialType.
 * The plugin has no Wi-Fi-specific type: PSK rides the generic
 * single-field/password type ('apiKeyNoSecret', field `apiKey`), PEAP rides
 * 'usernamePassword'. Task 4's route validates secret EXISTENCE only, so the
 * type↔credentialType consistency check happens here, at assembly time.
 */
const CREDENTIAL_SECRET_TYPES: { psk: string; peap: string } = {
  psk: 'apiKeyNoSecret',
  peap: 'usernamePassword',
};

/**
 * The credential resolved for one SSID group. Secret values never leave this
 * module except inside the composed plist (see the module security note).
 */
interface ResolvedSsidCredential {
  /** psk: the pre-shared key (the payload's Password). */
  psk?: string;
  /** eap-peap: zero-touch EAP credentials (Apple UserName/UserPassword
   *  subkeys of EAPClientConfiguration). */
  username?: string;
  password?: string;
}

/**
 * Resolve the Wi-Fi credentials for the selected groups.
 *
 * Bindings live in wlanSsidCredentials (Task 4; ssidKey = wlanSsids.rawName —
 * the same key detection groups by). The query is scoped to the selected
 * groups' rawNames, and only rows whose ssidKey matches a selected group are
 * consumed, so orphan bindings (Task 4 M2: ssidKeys with no wlanSsids row)
 * are never picked up even if a store surfaces them.
 *
 * Every secret is fetched with getSecretFresh — never the cached path — since
 * a stale credential must not be tolerated at configuration-apply time.
 * Failures are typed and message-safe (identifiers only, never values):
 *   - psk group with no binding        → ssid-secret-not-configured
 *   - bound secretId no longer resolves → ssid-secret-not-found (plugin 404)
 *   - secret type/shape unfit for the binding → ssid-secret-type-mismatch
 * eap-peap with no binding is LEGAL: credentials are omitted and the device
 * prompts at join time. Provider INFRASTRUCTURE failures (502/503/…)
 * propagate unchanged — they must not masquerade as configuration errors.
 */
async function resolveSsidCredentials(
  groups: SsidGroup[],
): Promise<Map<string, ResolvedSsidCredential>> {
  const resolved = new Map<string, ResolvedSsidCredential>();

  const needed = groups.filter((g) => g.type === 'psk' || g.type === 'eap-peap');
  if (needed.length === 0) return resolved;

  const bindings = await db.query.wlanSsidCredentials.findMany({
    where: inArray(schema.wlanSsidCredentials.ssidKey, needed.map((g) => g.rawName)),
  });

  const bySsidKey = new Map<string, (typeof bindings)[number]>();
  for (const binding of bindings) bySsidKey.set(binding.ssidKey, binding);

  for (const group of needed) {
    const credentialType: 'psk' | 'peap' = group.type === 'psk' ? 'psk' : 'peap';
    const binding = bySsidKey.get(group.rawName);

    if (binding === undefined) {
      if (credentialType === 'psk') {
        throw new MobileconfigError(
          'ssid-secret-not-configured',
          `SSID '${group.rawName}' is a PSK network but has no wlanSsidCredentials binding — bind a PSK secret (credentialType 'psk') before generating`,
        );
      }
      continue; // PEAP without a binding: the device prompts at join time.
    }

    if (binding.credentialType !== credentialType) {
      throw new MobileconfigError(
        'ssid-secret-type-mismatch',
        `SSID '${group.rawName}' binding credentialType '${binding.credentialType}' does not match the network type '${credentialType}'`,
      );
    }

    const secret = await getSecretFresh(binding.secretId).catch((err: unknown) => {
      // The plugin signals a dangling secretId with 404 ('Secret not
      // found'); callProvider rethrows the upstream status on the error.
      if ((err as { status?: number }).status === 404) {
        throw new MobileconfigError(
          'ssid-secret-not-found',
          `SSID '${group.rawName}' is bound to secret '${binding.secretId}', which no longer resolves`,
        );
      }
      throw err;
    });

    const expectedType = CREDENTIAL_SECRET_TYPES[credentialType];
    if (secret.type !== expectedType) {
      throw new MobileconfigError(
        'ssid-secret-type-mismatch',
        `SSID '${group.rawName}' is bound to a '${secret.type}' secret; credentialType '${credentialType}' requires '${expectedType}'`,
      );
    }

    if (credentialType === 'psk') {
      const apiKey = secret.fields['apiKey'];
      if (typeof apiKey !== 'string' || apiKey.length === 0) {
        throw new MobileconfigError(
          'ssid-secret-type-mismatch',
          `SSID '${group.rawName}' secret '${binding.secretId}' (${expectedType}) is missing its apiKey field`,
        );
      }
      resolved.set(group.rawName, { psk: apiKey });
    } else {
      const { username, password } = secret.fields;
      if (typeof username !== 'string' || typeof password !== 'string') {
        throw new MobileconfigError(
          'ssid-secret-type-mismatch',
          `SSID '${group.rawName}' secret '${binding.secretId}' (${expectedType}) is missing its username/password fields`,
        );
      }
      resolved.set(group.rawName, { username, password });
    }
  }

  return resolved;
}

/**
 * The EAPClientConfiguration dict for one EAP-PEAP Wi-Fi payload (Task 5).
 *
 * AcceptEAPTypes [25] = EAP-PEAP. UserName/UserPassword are Apple's subkeys
 * for zero-touch credentials (com.apple.wifi.managed schema — verified),
 * present only when a usernamePassword secret is bound; without a binding
 * they are omitted and the device prompts at join time. No
 * TLSMinimumVersion: that pin exists for UNM's OWN FreeRADIUS
 * (renderEapConf's ecdh_curve policy); PEAP targets external RADIUS backends
 * whose TLS policy UNM does not control (the plan's peap key list omits it).
 */
function buildPeapEapConfiguration(
  ctx: WifiPayloadContext,
  credential: ResolvedSsidCredential | undefined,
): { [key: string]: PlistValue } {
  return {
    AcceptEAPTypes: [25], // 25 = EAP-PEAP
    ...(ctx.trustedServerNames !== undefined
      ? { TLSTrustedServerNames: ctx.trustedServerNames }
      : {}),
    ...(credential?.username !== undefined ? { UserName: credential.username } : {}),
    ...(credential?.password !== undefined ? { UserPassword: credential.password } : {}),
    PayloadCertificateAnchorUUID: ctx.anchorUuids,
  };
}

/**
 * The EAPClientConfiguration dict for one EAP-TLS Wi-Fi payload — exactly
 * what Task 3 emitted (byte-identical key set). TLSMinimumVersion "1.2"
 * matches FreeRADIUS's ecdh_curve="" policy in renderEapConf() — never
 * undercut.
 */
function buildTlsEapConfiguration(ctx: WifiPayloadContext): { [key: string]: PlistValue } {
  return {
    AcceptEAPTypes: [13], // 13 = EAP-TLS
    ...(ctx.trustedServerNames !== undefined
      ? { TLSTrustedServerNames: ctx.trustedServerNames }
      : {}),
    PayloadCertificateAnchorUUID: ctx.anchorUuids,
    TLSMinimumVersion: '1.2',
  };
}

/**
 * One com.apple.wifi.managed payload; SSID_STR = rawName verbatim (exact
 * case). Branches on SsidGroup.type (Task 2's classification — consumed,
 * never re-derived, Ruling P1):
 *
 *   eap-tls  → EAPClientConfiguration + identity payload reference (Task 3,
 *              byte-identical output)
 *   eap-peap → EAPClientConfiguration with optional bound credentials; no
 *              client identity (PEAP authenticates with username/password)
 *   psk      → Password from the bound secret; no EAP, no identity
 *   open     → EncryptionType None (terminal per the plan rule — even when
 *              transitional wpaVersions leaked a WPA2 encryptionType); no
 *              password, no EAP, no identity
 */
function buildWifiPayload(
  group: SsidGroup,
  ctx: WifiPayloadContext,
  credential: ResolvedSsidCredential | undefined,
): { [key: string]: PlistValue } {
  const uuid = mobileconfigUuid(`${ctx.serial}|${group.rawName}|wifi`);
  const base: { [key: string]: PlistValue } = {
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
  };

  switch (group.type) {
    case 'eap-tls':
      return {
        ...base,
        EAPClientConfiguration: buildTlsEapConfiguration(ctx),
        // Wi-Fi payload → identity payload (the client cert EAP-TLS authenticates with).
        PayloadCertificateUUID: ctx.identityUuid,
      };
    case 'eap-peap':
      return {
        ...base,
        EAPClientConfiguration: buildPeapEapConfiguration(ctx, credential),
      };
    case 'psk': {
      const psk = credential?.psk;
      if (psk === undefined) {
        // Unreachable: resolveSsidCredentials throws
        // ssid-secret-not-configured for a psk group without a binding.
        // Defensive — never emit a profile with an empty Password.
        throw new MobileconfigError(
          'ssid-secret-not-configured',
          `SSID '${group.rawName}' reached assembly without a resolved PSK credential`,
        );
      }
      return { ...base, Password: psk };
    }
    case 'open':
      // Open is terminal (plan rule): EncryptionType None regardless of any
      // transitional wpaVersions the detection union may carry (the
      // Enhanced-Open-Transitional quirk — see the module header).
      return { ...base, EncryptionType: 'None' };
  }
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
 * Assemble the .mobileconfig Wi-Fi enrollment profile (Tasks 3+5 of the WiFi
 * mobileconfig plan). Handles all four SsidGroup.type values (Task 2's
 * classification — consumed, never re-derived).
 *
 * Ordering — every typed error precedes every side effect, notably
 * buildWifiP12 (which can persist a generated vault password on first use):
 *   1. credential resolution (bindings + getSecretFresh)
 *   2. R1 trust derivation (both EAP paths; hard fail when nothing is derivable)
 *   3. CA bundle fetch (only when an EAP group needs anchors)
 *   4. identity build (only when an eap-tls group needs one)
 */
export async function buildMobileconfig(input: MobileconfigInput): Promise<MobileconfigResult> {
  const hasTls = input.groups.some((g) => g.type === 'eap-tls');
  const hasEap = input.groups.some((g) => g.type === 'eap-tls' || g.type === 'eap-peap');

  // 1. Credentials first: typed configuration errors (not-configured /
  //    not-found / type-mismatch) must precede every side effect.
  const credentials = await resolveSsidCredentials(input.groups);

  // 2. R1: the trust list is a hard fail when nothing is derivable — but
  //    only EAP groups consult it at all.
  const trustedServerNames = hasEap
    ? resolveTrustedServerNames(input.trustedServerNames)
    : undefined;

  // 3. Anchors matter only for EAP trust validation; psk/open never fetch the
  //    CA bundle and emit no root payloads.
  const anchors: CaAnchor[] = hasEap
    ? buildCaAnchors(input.cert.serial, input.caBundlePem ?? (await getCaBundlePem()))
    : [];

  // 4. Identity only for eap-tls; buildWifiP12 can persist the vault password.
  const p12 = hasTls ? await buildWifiP12(input.cert) : null;

  const ctx: WifiPayloadContext = {
    serial: input.cert.serial,
    trustedServerNames,
    anchorUuids: anchors.map((anchor) => anchor.uuid),
    identityUuid: mobileconfigUuid(`${input.cert.serial}|identity`),
  };

  const profileUuid = mobileconfigUuid(`${input.cert.serial}|profile`);
  const payloads: PlistValue[] = [
    ...input.groups.map((group) => buildWifiPayload(group, ctx, credentials.get(group.rawName))),
    ...(p12 !== null ? [buildIdentityPayload(ctx, p12, input.cert.cn)] : []),
    ...anchors.map(buildRootPayload),
  ];

  // Pure EAP-TLS profiles keep Task 3's display name byte-for-byte; anything
  // mixed (or non-TLS) gets the generic name.
  const pureTls = hasTls && input.groups.every((g) => g.type === 'eap-tls');

  const profile: { [key: string]: PlistValue } = {
    PayloadVersion: 1,
    PayloadType: 'Configuration',
    PayloadIdentifier: mobileconfigIdentifier('profile', profileUuid),
    PayloadUUID: profileUuid,
    PayloadDisplayName: pureTls ? 'UNM Wi-Fi (EAP-TLS)' : 'UNM Wi-Fi',
    PayloadOrganization: PAYLOAD_ORGANIZATION,
    PayloadContent: payloads,
  };

  return { plistXml: toPlistXml(profile) };
}
