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

import { asc, eq } from 'drizzle-orm';

import { db } from '../db';
import * as schema from '../db/schema';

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
