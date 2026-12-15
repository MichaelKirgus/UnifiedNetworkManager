# RADIUS EAP-TLS crypto policy — curves, TLS versions, PQ readiness

The API renders the FreeRADIUS `eap` module's `tls { … }` block on every
config change (`renderEapConf()` in `api/src/radius/radiusConfig.ts`).
Beyond the certificate paths, it pins three directives that look optional but
are load-bearing. This doc explains what each does, what breaks without it,
and how the post-quantum angle fits in.

## The pinned directives

```text
ecdh_curve = ""
tls_min_version = "1.2"
tls_max_version = "1.3"
```

> **Applying these requires a full FreeRADIUS restart, not a config reload.**
> All three are burned into the TLS `SSL_CTX` when radiusd starts (or when the
> `eap` module is instantiated). A `SIGHUP` hot reload re-reads the file but
> does **not** rebuild the `SSL_CTX`, so `ecdh_curve` / `tls_*_version` changes
> are silently ignored until the next full start. Verified on the dev stack:
> with the knobs set, a HUP reload still failed P-384 clients, while a fresh
> full load recovered them. The entrypoint's `restart_radiusd` does this —
> trigger it with the `/data/radius/.unm-restart-radius` marker file, or simply
> restart the container. A normal release recreates the container, so this only
> bites for hot, config-only changes to a running radius.

### `ecdh_curve = ""` — do not remove, do not "simplify" to a list

FreeRADIUS 3.2.x ships a **compiled-in default of `prime256v1`** for this
setting (`CONF_PARSER` default in `src/main/tls.c`). Omitting the directive —
which is what UNM did originally — silently pins the TLS *supported-group
list* to P-256 only. OpenSSL then rejects any EC client certificate whose
curve is not in that list, at `CertificateVerify`:

```
rlm_eap: ERROR: (TLS) TLS - Alert write:fatal:illegal parameter
SSLalert: error:0A00017A:SSL routines::wrong curve
```

This is exactly the failure mode that made every **P-384 EAP-TLS enrollment**
(`ec-p384` key type) fail against production while P-256 and RSA clients were
unaffected — the server never even got to chain verification.

Two traps worth knowing (both verified in freeradius v3.2.x source):

- **`group_list` alone does NOT work.** FreeRADIUS applies `group_list`
  (~line 4648 of `src/main/tls.c`) and *then* applies `ecdh_curve`
  (~line 4802) — the `prime256v1` default therefore overrides any
  `group_list` you set. Only `ecdh_curve` (set explicitly, or set to `""`)
  controls the final list.
- **`""` is the stock template's own value**, not a hack:
  `raddb/mods-available/eap` in 3.2.x ships `ecdh_curve = ""` with the
  comment *"an empty string, in which case OpenSSL will choose the 'best'
  curve for the situation."* That means OpenSSL's default group list —
  P-256/P-384/P-521, X25519, and (on OpenSSL 3.5) the hybrid
  **X25519MLKEM768** group used for post-quantum key exchange.

### `tls_min_version = "1.2"` / `tls_max_version = "1.3"`

FreeRADIUS 3.2.x **defaults `tls_max_version` to 1.2 unless explicitly set**
(`src/main/tls.c`: *"yes, we only use TLS 1.3 if it's EXPLICITLY ENABLED"*).
Without the directive, a supplicant that offers TLS 1.3 in its ClientHello
gets downgraded to 1.2 — and, more importantly, **post-quantum hybrid key
exchange is TLS 1.3-only**, so a 1.2 cap makes PQ unreachable no matter what
the group list says.

EAP-TLS is one of the methods FreeRADIUS supports over TLS 1.3: `rlm_eap_tls`
passes `allow_tls13 = true` (*"EAP-TLS always requires a client certificate,
and allows for TLS 1.3 if permitted"*), and the stock template confirms
*"we only support TLS 1.3 for EAP-TLS, TTLS, and PEAP"* (EAP-FAST/TEAP are
capped to 1.2 internally — UNM does not use those methods).

Client support for EAP-TLS 1.3 (as of December 2026):

| Supplicant | EAP-TLS 1.3 | Notes |
|---|---|---|
| Windows 11 22H2+ | **on by default** | Microsoft: EAP-TLS uses TLS 1.3 since 22H2; Eap CSP `AllowTLS1_3` defaults to 1 |
| Current iOS | on | Negotiates TLS 1.3 (and PQ groups) for Wi-Fi logins |
| wpa_supplicant 2.10+ | **opt-in** | `phase1="tls_disable_tlsv1_3=0"` (labelled experimental); interop tested per RFC 9427 |
| Android (AOSP wpa_supplicant) | off by default | Follows the wpa_supplicant default |

FreeRADIUS's stock template still *recommends* `tls_max_version = "1.2"`
because "most EAP supplicants WILL NOT DO TLS 1.3 PROPERLY" — that warning
predates the current generation of supplicants above. **Rollback:** if a
supplicant misbehaves over 1.3, set `tls_max_version = "1.2"` in
`renderEapConf()` — everything else (including the P-384 fix) keeps working.

## Post-quantum readiness — what is and isn't possible today

- **PQ hybrid key exchange (X25519MLKEM768): supported by the stack.**
  Verified against the radius image's OpenSSL 3.5.10: a TLS 1.3 handshake
  with `-groups X25519MLKEM768` negotiates successfully. It becomes usable
  end-to-end once (a) the group list is unpinned (this fix), (b) TLS 1.3 is
  allowed for EAP-TLS (this fix), and (c) the client offers the group —
  Windows 11 needs `Enable-TlsEccCurve -Name "x25519_mlkem768" -Position 0`
  on older builds; current iOS/Windows offer it already. Existing RSA/EC
  certificates are unaffected — PQ KX is orthogonal to certificate type.
- **PQ certificates (ML-DSA): not supportable yet — client-side, not UNM.**
  No mainstream supplicant can authenticate with an ML-DSA client certificate
  (device testing in the SecureW2 RadSec/PQ report, Dec 2026: Windows 11,
  iPhone and Android all failed with ML-DSA certs while classical certs
  worked), `draft-ietf-emu-pqc-eap-tls` is still in progress, and UNM's
  enrollment key types (`ec-p256`/`ec-p384`/`rsa-*`) intentionally have no
  PQ type yet. Revisit when `draft-ietf-emu-pqc-eap-tls` ships and a
  supplicant supports it.

## Verifying after a change

```bash
# 1. Config parses and radiusd comes up (inside the radius container):
radiusd --test || docker logs <radius-container> --tail 20   # "Ready to process requests"

# 2. The rendered block contains the pins:
docker exec <radius-container> grep -A2 'ecdh_curve' /etc/freeradius/3.0/mods-enabled/eap.conf

# 3. Group-list behaviour (from any host with openssl 3.5+):
openssl s_server -accept 4490 -groups X25519MLKEM768 ...   # name accepted?
# a TLS 1.2 client cert on P-384 must now complete CertificateVerify

# 4. Full EAP-TLS path (dev): eapol_test with an ec-p384 client cert against
#    the stack — see scripts/e2e-ca-wifi.ts for enrollment + the triage
#    playbook in the unm-dev-stack skill.
```

**Verified end-to-end on the dev stack (2026-12-13, freeradius 3.2.7 +
OpenSSL 3.5.10):** an `eapol_test` client run against the live radius instance
*after a full restart* (see the restart note above):

| Client cert | TLS offered | Result |
|---|---|---|
| `ec-p384` (secp384r1) | 1.2 | **SUCCESS** — was `illegal parameter` / `wrong curve` before the fix |
| `ec-p384` (secp384r1) | 1.3 | **SUCCESS** |
| `ec-p256` | 1.2 | SUCCESS (no regression) |
| `rsa-2048` | 1.2 | SUCCESS (no regression) |

Baseline with the pre-fix config and the same harness: the `ec-p384` client
failed with `fatal: illegal parameter`, reproducing the production Surface
failure exactly.

## Customizing the CA subject

By default UNM generates a turnkey CA: step-ca derives every certificate
subject from the CA name alone — root `O=<name>, CN=<name> Root CA`,
intermediate `CN=<name> Intermediate CA`. Five optional attributes
customize the root + intermediate subjects:

| Attribute | Setting | Env var | Max length |
|---|---|---|---|
| Organization (O=) | `caOrganization` | `UNM_CA_ORGANIZATION` | 64 |
| Organizational unit (OU=) | `caOrganizationalUnit` | `UNM_CA_ORGANIZATIONAL_UNIT` | 64 |
| Country (C=) | `caCountry` | `UNM_CA_COUNTRY` | 3 |
| State/province (ST=) | `caProvince` | `UNM_CA_PROVINCE` | 64 |
| Locality (L=) | `caLocality` | `UNM_CA_LOCALITY` | 64 |

All default to empty (= attribute omitted). They are settable in the CA tab
of the RADIUS settings (applied on re-bootstrap) or via system settings /
environment variables. Enrolled client certificates are unaffected — they
keep their own subject attributes; only the CA's issuer identity changes.

**Where the fields apply:**

- **Fresh generation** — the first boot (empty `/pki`) uses the resolved
  fields; when any field is non-empty the CA is generated via
  `step certificate create --template` (multi-RDN subjects), otherwise the
  stock `step ca init` path runs unchanged.
- **Re-bootstrap** — `POST /ca/rebootstrap` accepts the five fields
  (`organization`, `organizationalUnit`, `country`, `province`, `locality`)
  next to `caName`. Per-key semantics: a specified value wins (empty string
  = explicit clear), an omitted key inherits the current setting — so an old
  client sending only `caName` cannot wipe env-configured attributes.
- **Renewal preserves the live DN automatically** — the scheduled
  intermediate renewal re-signs the existing subject verbatim (read from
  the live certificate, not from settings), so attributes never drift on
  renewal.

**Resolution precedence** (generation / re-bootstrap): re-bootstrap request
fields > persisted spec > environment variables > native default. The
resolved spec is persisted at generation time to
`/data/ca/ca-dn-spec.json` (public metadata — no key material), so custom
subjects survive container rebuilds and `/pki` wipes.

**Turnkey guarantee:** with no import and no custom fields set, behavior is
identical to before this feature — stock generation path, default subjects
(`O=<name>, CN=<name> Root CA`).

## References

- FreeRADIUS v3.2.x: `src/main/tls.c` (`ecdh_curve`/`group_list`/`tls_*_version`
  `CONF_PARSER` defaults and application order), `raddb/mods-available/eap`
  (stock recommendations), `src/modules/rlm_eap/types/rlm_eap_tls/`
  (`allow_tls13 = true`).
- RFC 9190 — EAP-TLS 1.3; RFC 9427 — TLS-based EAP types over TLS 1.3
  (interop-tested with wpa_supplicant 2.10, Windows 11, FreeRADIUS).
- SecureW2, *PQC for Cloud RADIUS: ML-KEM and ML-DSA across RadSec* (Dec 9, 2026).
- OpenSSL 3.5 `ssl/t1_lib.c` — `tls1_check_group_id()` (the TLS 1.2
  own-group check that produces `wrong curve`).
- Related: [RADIUS-FAILOVER.md](RADIUS-FAILOVER.md) (redundant RADIUS slaves
  replicate this config automatically).