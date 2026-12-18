# WiFi Enrollment: Apple .mobileconfig Generation — Design (v2)

> **Status:** Active — scope expanded per user direction (2026-12-18): *"support all wifi
> network commonly used, EAP, but also PSK (if this network types exist)."* Supersedes the
> parked EAP-TLS-only draft. SSID/network settings are now sourced from the merged
> WLAN/SSID registry (`2026-12-18-wlan-ssid-surface-design.md`), resolving that spec's
> open question #1 (SSID source → registry-backed).

## Goal

Generate Apple configuration profiles (`.mobileconfig`) that enroll iPad/iPhone fleets with
Wi-Fi settings for **all common network types**, sourced from the SSID registry:

1. **EAP-TLS** — client identity (PKCS#12 from the CA enrollment pipeline) + trust anchor +
   trusted server names. Fully automated (UNM issues the client cert). Target: the KirgusNET
   family (RADIUS_UNM_HQ, UNM's own RADIUS).
2. **EAP-PEAP** — enterprise PEAP/MSCHAPv2. Credentials: prompt-at-join (default) or
   embedded. Target: KIRGUSNET (external RADIUS).
3. **PSK (WPA2/WPA3-Personal)** — pre-shared key. UNM does **not** store the PSK (the device
   masks it), so the **operator supplies the key at generation time**.
4. **Open** — no encryption (rare).

The device connects automatically after install — no manual certificate import, no per-network
typing for EAP-TLS.

## Network-type detection (from the SSID registry)

Source: `wlanSsids` (phase 0, merged). Group rows by **`rawName`** — the broadcast SSID
verbatim (the over-air SSID, e.g. `KirgusNET`). Note the trap: the `name` column is the
**logical-network key** (`INTRANET_24GHZ`), *not* the over-air SSID; `rawName` is the SSID
(`lancomMapper.ts:43,150`). Multiple logical networks sharing one SSID (KirgusNET =
INTRANET_24GHZ + INTRANET_5GHZ_WPA2) collapse into **one** Wi-Fi payload.

Per SSID group:

- **`radiusProfile != null`** → 802.1X / EAP network.
  - radiusProfile is **UNM's own RADIUS** → **EAP-TLS** (identity + anchors + trusted names).
    UNM knows its own RADIUS config (EAP-TLS via `renderEapConf()`); the radiusProfile-name →
    UNM-RADIUS mapping is configurable (or assume the single UNM RADIUS).
  - radiusProfile is **external** → **EAP-PEAP** (the KIRGUSNET default) or an
    operator-chosen method; credentials prompt-at-join (default) or embedded.
- **`radiusProfile == null`**:
  - `security` / Encryption-Profile mode indicates PSK (e.g. `802.11i-WPA-PSK`) → **PSK**
    network → `EncryptionType` + `Password` (operator-supplied).
  - otherwise → **open** → `EncryptionType None`.
- **EncryptionType** (WPA2/WPA3/Any) from `wpaVersions`/`security`; iOS 16+ semantics
  (`WPA2` joins WPA2-or-WPA3; `WPA3` = WPA3-only). The exact `security`/`wpaVersions`
  vocabulary is pinned from the committed fixtures at implementation time.

The UI surfaces each discovered SSID with its **detected type**; the operator confirms or
overrides the selection and supplies any required secret (PSK key, PEAP credentials) before
generation.

## What already exists (reuse, do not rebuild)

| Piece | Location | Notes |
|---|---|---|
| SSID registry | `api/src/wlan/` (phase 0, merged) | `wlanSsids`: rawName/hidden/security/wpaVersions/radiusProfile |
| EAP-TLS enrollment | `api/src/ca/enroll.ts` | keygen → CSR (SAN/keyUsage/EKU) → step-ca OTT provisioner → sign; validity clamped to chain − 7 d |
| PKCS#12 builder | `api/src/ca/pkcs12.ts` | `openssl pkcs12 -export`, AES-256-CBC + SHA-256 MAC, 16-char password |
| P12 password vault | `api/src/ca/p12Vault.ts` | stable per-cert password, encrypted at rest |
| Private-key vault | `api/src/ca/keyVault.ts` | AES-256-GCM `iv‖tag‖ct` PKCS#8 |
| Root/intermediate bundle | `GET /ca/root-bundle`, `GET /ca/identity` | trust-anchor material |
| RADIUS server-cert identity | `api/src/ca/serverCert.ts` / `serverCertIdentity.ts` | `getRadiusServerCertStatus()` → CN + SANs for `TLSTrustedServerNames` |
| Download routes | `GET /ca/wifi-certs/:serial/download` (`?format=p12`), `.../password` | permission-gated + audited; mobileconfig rides the same rails |
| Invite portal | `docs/superpowers/plans/2026-12-06-wifi-cert-invites.md` | public tokenized mount pattern (`api/src/index.ts` before OpenApi validator) |
| Webapp downloads | `webapp/src/api/client.ts` (~:6588/:6601) | PEM + P12 download wiring |

**No plist/profile code exists anywhere in the repo** (0 matches for `mobileconfig`/`plist`).
The whole new-work surface is a profile *assembler* + route + UI button.

## Apple profile structure (verified vs Apple Configuration Profile Reference + apple/device-management yaml)

One `Configuration` payload whose `PayloadContent` is an array of:

1. **Wi-Fi payload** — one per unique SSID (`PayloadType: com.apple.wifi.managed`;
   `multiple: true`):
   - `SSID_STR` (= registry `rawName`), `HIDDEN_NETWORK` (bool), `AutoJoin` (bool)
   - `EncryptionType`: `None` / `WPA2` / `WPA3` / `Any` (iOS 16+ semantics)
   - For **PSK**: `Password` (operator-supplied PSK — in the clear inside the profile)
   - For **EAP**: `EAPClientConfiguration` dict (+ `PayloadCertificateUUID` for TLS):
     - `AcceptEAPTypes`: `[13]` (EAP-TLS) or `[25]` (PEAPv0/v1)
     - `TLSTrustedServerNames: [<radius server CNs>]` (wildcards OK) — from UNM's RADIUS
       server-cert CN/SANs (`getRadiusServerCertStatus()`)
     - `PayloadCertificateAnchorUUID: [<CA cert payload UUIDs>]` — suppresses the trust dialog
     - `TLSCertificateIsRequired`, `TLSMinimumVersion: "1.2"` (align with FreeRADIUS policy)
     - For **PEAP**: optional `UserName`/`UserPassword` (omit → device prompts at join);
       optional `OuterIdentity`
   - For **open**: `EncryptionType None`, no password/EAP block
2. **Identity payload** (EAP-TLS only) — `PayloadType: com.apple.security.pkcs12`:
   - `PayloadContent`: base64 of the P12 (line length 52 per Apple spec)
   - `Password`: the vault password — **Apple stores this in the clear inside the profile**
   - `AllowAllAppsAccess: false`
3. **CA cert payload(s)** (EAP / enterprise) — `PayloadType: com.apple.security.root`
   (alias of `com.apple.security.pkcs1`):
   - base64 DER of intermediate (+ root), UUIDs referenced from `PayloadCertificateAnchorUUID`

UUIDs must be stable per (cert serial, SSID) so re-issuing a profile for the same device
*updates* the existing payloads instead of stacking duplicates.

## PSK secret handling (new — key constraint)

- UNM **never stores the PSK**: the device masks `Key` as `*` (CAPTURE-NOTES:161-167) and the
  mapper strips every `pass/psk/secret/key` vendor field (`SECRET_WORDS`, `lancomMapper.ts:95`).
- Therefore a PSK profile requires the **operator to supply the PSK at generation time** (UI
  form field). v1: one-shot (not stored — least secret surface); optional: stored encrypted in
  `keyVault` (AES-256-GCM) for regeneration.
- The PSK is embedded in the profile in the clear (same as the P12 password) → same security
  rails.

## Security properties (must hold)

- The profile **embeds the private key, the P12 password, and any PSK in the clear** (Apple
  spec) → it is as secret as the P12 itself: same permission gate, same audit treatment, no
  logging of content, attachment disposition only.
- P12 crypto: UNM builds AES-256-CBC/SHA-256 — verify importability on the target
  iOS/iPadOS versions in a test matrix before fleet rollout; document fallback if any target
  OS rejects modern P12 ciphers.
- EAP-TLS server-side: P-384 client certs require the FreeRADIUS `ecdh_curve = ""` policy
  (already pinned in `renderEapConf()`); profile TLS bounds must not undercut it.
- PSK / PEAP credentials: never logged; PSK not persisted unless explicitly vault-stored;
  PEAP credentials default to prompt (not embedded).
- Re-issue/rotation: new cert → new profile; old profile's identity becomes invalid at
  revocation (CRL/OCSP path unchanged).

## New work

1. **Assembler** (`api/src/wlan/mobileconfig.ts` — consumes the SSID registry + CA artifacts):
   - Input: cert serial (or invite token) + SSID selection (from the registry) + per-network
     secrets (PSK key, PEAP credentials) + EAP-method overrides.
   - Network-type detection from `wlanSsids` (grouped by `rawName`).
   - Output: plist XML (hand-rolled or minimal dep — decide at implementation;
     `python -c "import plistlib"`-equivalent validation in tests).
   - Optional SMIME signing of the profile — **v2**, not v1.
2. **Route**: `GET /ca/wifi-certs/:serial/mobileconfig` (+ invite-portal variant). Permission:
   reuse/extend the wifi-certs download permission set; dedicated audit event.
   `Content-Disposition: attachment`, no caching. PSK/PEAP secrets arrive in the request body
   (never in the URL or logs).
3. **Webapp**: "Enrollment profile (.mobileconfig)" button next to the existing P12 download;
   a dialog lists discovered SSIDs (from the registry) with their detected type; the operator
   confirms the selection and enters any PSK/PEAP secrets.
4. **Distribution reality** (set expectations in UI/docs): iOS/iPadOS installs a
   `.mobileconfig` via email/AirDrop/FileSharing/Settings download → user taps Install, or via
   MDM/Apple Configurator for true zero-touch. v1 = assisted enrollment per device.

## Open questions (resolved + remaining)

1. ~~SSID source~~ → **Resolved: registry-backed** (`wlanSsids` grouped by `rawName`); phase 0
   has merged.
2. ~~Multiple SSIDs per profile~~ → **Yes** (array of Wi-Fi payloads; `multiple: true`).
3. Profile signing (SMIME) — v2.
4. Android equivalent (EAP-SIM/enterprise Wi-Fi config) — explicitly out of scope for v1.
5. **PSK storage**: v1 one-shot (operator types it each time) vs vault-stored encrypted?
   Recommend one-shot for v1.
6. **PEAP credentials**: prompt-at-join (default, recommended) vs embedded per-user?
7. **radiusProfile → UNM-RADIUS mapping**: how does the generator know which RADIUS profiles
   are UNM's own (→ EAP-TLS auto) vs external (→ PEAP)? A configurable list, or
   operator-confirmed at generation time?

## Test pins (for when this is implemented)

- Assembler output parses as a valid plist; UUID wiring is consistent
  (`PayloadCertificateUUID` ↔ identity payload; `PayloadCertificateAnchorUUID` ↔ CA payloads).
- Network-type detection: each type (TLS / PEAP / PSK / open) produces the correct payload
  shape from fixture SSID rows.
- PSK: the generated profile carries the operator-supplied `Password`; the UNM DB and logs
  never contain the PSK.
- Round-trip: generated P12 (from vault) imports into a test keystore/OpenSSL and the embedded
  cert matches the DB row.
- Route authz: missing permission → 401/403; successful download writes an audit row; secrets
  never appear in URLs or logs.
- Regression: existing P12/PEM download routes unchanged.