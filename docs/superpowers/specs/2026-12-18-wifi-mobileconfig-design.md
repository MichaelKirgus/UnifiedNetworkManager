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
   trusted server names. Fully automated (UNM issues the client cert). Target: the ExampleNet
   family (RADIUS_UNM_HQ, UNM's own RADIUS).
2. **EAP-PEAP** — enterprise PEAP/MSCHAPv2. Credentials stored via the plugin secrets system
   (embedded in the profile when bound, otherwise prompt-at-join). Target: EXAMPLENET (external RADIUS).
3. **PSK (WPA2/WPA3-Personal)** — pre-shared key. The WLC masks the PSK (devices never expose
   it), so UNM stores it as an **operator-created secret via the plugin secrets system**, bound to
   the SSID and resolved server-side at generation.
4. **Open** — no encryption (rare).

The device connects automatically after install — no manual certificate import, no per-network
typing for EAP-TLS.

## Network-type detection (from the SSID registry)

Source: `wlanSsids` (phase 0, merged). Group rows by **`rawName`** — the broadcast SSID
verbatim (the over-air SSID, e.g. `ExampleNet`). Note the trap: the `name` column is the
**logical-network key** (`EXAMPLE_NET_24GHZ`), *not* the over-air SSID; `rawName` is the SSID
(`lancomMapper.ts:43,150`). Multiple logical networks sharing one SSID (ExampleNet =
EXAMPLE_NET_24GHZ + EXAMPLE_NET_5GHZ_WPA2) collapse into **one** Wi-Fi payload.

Per SSID group:

- **`security` indicates PSK** (Encryption-Profile mode `802.11i-WPA-PSK`) → **PSK** network →
  `EncryptionType` + `Password` (from the SSID's bound plugin secret). **PSK security wins over a
  non-null `radiusProfile`** — the ExampleWLC capture shows the fleet's WPA2-PSK networks
  (ExampleNet_Printing/IoT/Streaming) carry an inert `RADIUS-Profile` entry, and LCOS consults
  RADIUS only for 802.1X networks, so keying on `radiusProfile != null` would enroll them as
  broken PEAP profiles (pinned by Task 2's fixture-derived tests).
- **else `security` indicates enterprise/802.1X** → EAP network.
  - radiusProfile is **UNM's own RADIUS** → **EAP-TLS** (identity + anchors + trusted names).
    UNM knows its own RADIUS config (EAP-TLS via `renderEapConf()`); the radiusProfile-name →
    UNM-RADIUS mapping is the `isUnmRadiusProfile()` helper (plan Task 2): UNM's own RADIUS (e.g.
    `RADIUS_UNM_HQ`) → EAP-TLS; external/unknown → EAP-PEAP (safe default).
  - radiusProfile is **external** → **EAP-PEAP** (the EXAMPLENET default) or an
    operator-chosen method; credentials come from the bound plugin secret (embedded when bound,
    else prompt-at-join).
- **else** (`security` is open) → **open** → `EncryptionType None` (open is terminal; any `radiusProfile` is inert).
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
   - For **PSK**: `Password` (the SSID's bound plugin secret — in the clear inside the profile)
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

## PSK / PEAP secret handling (owner decision 2026-12-18: plugin secrets system)

- UNM **never ingests the PSK from the WLC**: the device masks `Key` as `*` (CAPTURE-NOTES:161-167) and the mapper strips every `pass/psk/secret/key` vendor field (`SECRET_WORDS`, `lancomMapper.ts:95`).
- PSK (and PEAP username/password) are stored as **secrets via the existing plugin secrets system** (`POST /secrets`; the secrets-provider plugin owns the crypto). The operator creates them; they are **never auto-filled** and never sent in a GET query string. Existing secret types are reused (`usernamePassword` for PEAP; a single-field/password type for PSK) — the provider plugin is **not** modified.
- The SSID→secret binding is a new `wlanSsidCredentials` table (`ssidKey` → `secretId` + `credentialType`), following the RADIUS-NAS `secretId` pattern (validated at write → 404 if the secret is absent; unbound = unconfigured; decrypted only at use time).
- The generator resolves bound secrets **server-side** via `getSecretFresh(id)`. Secrets **never ride in request bodies, URLs, or logs** — generation is a POST carrying only the selected SSID `rawName`s.
- The PSK / PEAP secret is embedded in the profile in the clear (same as the P12 password) → same security rails (permission gate, audit, attachment disposition, no content logging).

## Security properties (must hold)

- The profile **embeds the private key, the P12 password, and any PSK in the clear** (Apple
  spec) → it is as secret as the P12 itself: same permission gate, same audit treatment, no
  logging of content, attachment disposition only.
- P12 crypto: UNM builds AES-256-CBC/SHA-256 — verify importability on the target
  iOS/iPadOS versions in a test matrix before fleet rollout; document fallback if any target
  OS rejects modern P12 ciphers.
- EAP-TLS server-side: P-384 client certs require the FreeRADIUS `ecdh_curve = ""` policy
  (already pinned in `renderEapConf()`); profile TLS bounds must not undercut it.
- PSK / PEAP credentials: never logged; stored ONLY in the plugin secrets system (encrypted
  there, never plaintext in a UNM table); PEAP embedded only when a secret is bound (else
  prompt-at-join).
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
2. **Routes**: `POST /ca/wifi-certs/:serial/mobileconfig` (generation; the body carries only the
   selected SSID `rawName`s — **no secrets**) + `GET /wlan/mobileconfig-options` (discovery: each
   discovered SSID with its detected type + whether a credential is bound). Permissions:
   `ca:manage` for generation (same gate as the P12 download) + `wifi:read` for options;
   dedicated audit event. `Content-Disposition: attachment`, no caching. PSK/PEAP secrets are
   resolved **server-side** from `wlanSsidCredentials` bindings — never in a request body, URL, or log.
3. **Webapp**: "Enrollment profile (.mobileconfig)" button next to the existing P12 download;
   a dialog lists discovered SSIDs (from the registry) with their detected type **and whether a
   credential is bound**; the operator confirms the selection. PSK/PEAP secrets are created
   beforehand in the Secrets UI (the dialog shows the bound-credential state + a link to create
   one) — they are **not typed into this dialog**.
4. **Distribution reality** (set expectations in UI/docs): iOS/iPadOS installs a
   `.mobileconfig` via email/AirDrop/FileSharing/Settings download → user taps Install, or via
   MDM/Apple Configurator for true zero-touch. v1 = assisted enrollment per device.

## Open questions (resolved + remaining)

1. ~~SSID source~~ → **Resolved: registry-backed** (`wlanSsids` grouped by `rawName`); phase 0
   has merged.
2. ~~Multiple SSIDs per profile~~ → **Yes** (array of Wi-Fi payloads; `multiple: true`).
3. Profile signing (SMIME) — v2.
4. Android equivalent (EAP-SIM/enterprise Wi-Fi config) — explicitly out of scope for v1.
5. ~~PSK storage~~ → **Resolved: plugin secrets system** (owner decision 2026-12-18): the PSK is
   stored via `POST /secrets`, bound through `wlanSsidCredentials`, resolved server-side at
   generation. Not one-shot, not keyVault.
6. ~~PEAP credentials~~ → **Resolved**: stored via the plugin secrets system (`usernamePassword`
   type); embedded in the profile when a secret is bound, prompt-at-join when not.
7. ~~radiusProfile → UNM-RADIUS mapping~~ → **Resolved (plan Task 2)**: an `isUnmRadiusProfile()`
   helper — UNM's own RADIUS (e.g. `RADIUS_UNM_HQ`) → EAP-TLS; external/unknown → EAP-PEAP (safe
   default); the mapping decision is documented in code and pinned with a test.

## Test pins (for when this is implemented)

- Assembler output parses as a valid plist; UUID wiring is consistent
  (`PayloadCertificateUUID` ↔ identity payload; `PayloadCertificateAnchorUUID` ↔ CA payloads).
- Network-type detection: each type (TLS / PEAP / PSK / open) produces the correct payload
  shape from fixture SSID rows.
- PSK: the generated profile carries the bound secret's resolved `Password`; the plaintext PSK
  never appears in UNM wlan tables or logs (it lives only encrypted in the secrets store).
- Round-trip: generated P12 (from vault) imports into a test keystore/OpenSSL and the embedded
  cert matches the DB row.
- Route authz: missing permission → 401/403; successful download writes an audit row; secrets
  never appear in URLs or logs.
- Regression: existing P12/PEM download routes unchanged.