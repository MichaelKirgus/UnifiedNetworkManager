# Configurable CA + re-bootstrap (Phase 1) · CA-issued server cert (Phase 2)

**Date:** 2026-12-13
**Branch:** `feat/configurable-ca` (worktree `unm-ca-wt`, base `c837470`)
**Status:** design approved in chat — implementing
**Related (separate branches):** curve/TLS fix `560b757`; server-cert persistence (`unm-sc-wt`)

## Goal

Make the UNM CA identity (root + intermediate subject names) fully configurable from the
Web UI — the operator names the CA freely (e.g. a company name) — and re-bootstrap the whole
PKI on change: regenerate root + intermediate under the new name, re-issue every enrolled
client certificate, rebuild the RADIUS trust bundle, and do a proper **full** freeradius
restart. No backward-compatibility burden (single enrolled client; clean-slate acceptable).

**Phase 2 (follow-on, planned in detail after Phase 1):** make the RADIUS *server*
certificate CA-issued instead of self-signed so clients validate the server through the same
trusted CA root — the smoothest EAP-TLS experience (one root to trust, no pinning).

## Verified facts (grounding — do not re-derive)

1. **CA name origin:** `ca/entrypoint.sh:56-59` — `step ca init --pki --name "UNM CA"
   --dns unm-ca,localhost`. First-boot only (guarded by `/pki` completeness, lines 36-66).
   step-ca derives `O=<name>`, `CN=<name> Root CA`, `CN=<name> Intermediate CA`. No setting
   exists today.
2. **Server cert is self-signed** (`radius/entrypoint.sh:88-92`, `openssl req -x509
   -newkey rsa:2048`, persisted under `/var/lib/unm-radius`) — **not** in the CA chain; a CA
   rename does not touch it. Phase 1 scope = root + intermediate + client leaves.
3. **Client certs are re-issuable from stored keys:** `keyVault.decryptKeyPem`
   (`api/src/ca/keyVault.ts:63`), CSR builder `eapCsr.ts`, signing via `stepCaAdmin.ts`
   (`/1.0/sign` one-time-token flow, line 191). Enrollment stores `keyEncrypted`
   (`mutations.ts:108`).
4. **step-ca is supervised by the entrypoint** (`ca/entrypoint.sh:259` `step-ca "$CA_JSON"
   … &`, PID in `$STEPCA_PID`) with a 2s watch loop (ca.json mtime → SIGHUP; renew-trigger;
   expiry). SIGHUP "rebuilds the whole authority from disk" (verified — lines 22-23,
   244-254). The intermediate-renewal path (generate → chain-verify → atomic replace →
   re-mirror → SIGHUP) is the proven pattern to mirror.
5. **Volume layout:** api mounts `/data/ca` (rw) + `/data/radius` (rw); unm-radius mounts
   `/data/ca:ro` + `/data/radius`; unm-ca owns `/pki` + `/data/ca`. The API **cannot** see
   `/pki` → cross-container coordination is file-based: `/data/ca/rebootstrap-request.json`
   (API→CA), `/data/ca/rebootstrap-result.json` (CA→API), and
   `/data/radius/.unm-restart-radius` (the restart marker the radiusMonitor worker already
   uses).
6. **Trust-bundle convergence:** the radius entrypoint mirrors `/data/ca/{root,intermediate}
   _ca.crt` into the raddb and rebuilds `ca/bundle.pem` on mtime change (`signature()`
   watches both — `radius/entrypoint.sh:230-231`). A full restart (marker) is still required
   for EAP-TLS (SSL_CTX burn-in), as proven by the curve fix.
7. **Hardcoded issuer display:** `api/src/ca/mutations.ts:104,136` + `Radius.tsx` store /
   display `issuer: 'UNM CA Intermediate CA'` — must become derived or it goes stale.

## Architecture / flow

```
[Web UI: RADIUS → "CA" tab]
   name + org fields, "Re-bootstrap" (hard confirm)
        |  POST /v1/ca/rebootstrap {name, org}
        v
[API orchestration — api/src/ca/rebootstrap.ts]
   1. write /data/ca/rebootstrap-request.json {requestId,name,org}
   2. poll /data/ca/rebootstrap-result.json (timeout ~120s)
        |                          ^
        v                          | write result {requestId,status,fingerprint}
[CA entrypoint watcher — ca/entrypoint.sh]
   on request: step ca init --pki --name "<name>" (fresh PKI in STEPPATH)
             -> chain-verify -> backup /pki -> swap 4 files -> re-mirror -> SIGHUP step-ca
             -> write rebootstrap-result.json (ok|error)
        |
        v  (on ok)
[API]
   3. re-issue every enrolled wifi client cert from its stored key (reissue.ts)
   4. write /data/radius/.unm-restart-radius  -> freeradius FULL restart
   5. persist caName/caOrg settings; return fingerprint + reissued count
```

## Key design decisions

- **DB preserved, not wiped.** Re-bootstrap replaces the four PKI files + SIGHUPs;
  `/data/ca/db` (step-ca issuance state, admin/JWK provisioning) is left intact. Old records
  become harmless orphans; re-issuance keeps working. (Wiping the db risks the admin key —
  rejected.) *Verify in dev that SIGHUP reloads the new intermediate **key**; if not,
  escalate to an in-handler full step-ca restart.*
- **Validate-before-swap.** New PKI is generated in STEPPATH and chain-validated
  (`openssl verify`) **before** touching `/pki`; the old `/pki` is backed up to `/tmp` and
  restored on any failure. A failed re-bootstrap leaves the running CA untouched.
- **Re-issue, don't re-enroll.** Client certs are re-signed from their stored private keys
  (same key, same subject/SAN, new issuer) — devices only re-download + reinstall; no fresh
  keygen/CSR on the device.
- **Issuer is derived, never hardcoded.** After re-issue, `issuer` comes from the actual
  signed leaf (or `<org>, <name> Intermediate CA` from the applied name) — fixes
  `mutations.ts` + `Radius.tsx`.
- **Full restart via the existing marker.** `.unm-restart-radius` (not SIGHUP) for
  freeradius — SSL_CTX/EAP-TLS needs a fresh load (curve-fix lesson).

## Task breakdown (TDD — failing test first per task, then code, gates green)

### Task 1 — CA identity settings + `GET /v1/ca/identity`
- `api/src/systemSettings.ts`: add `caName`, `caOrg` string settings (default `"UNM CA"`),
  following the `caLeafDefaultDays` pattern.
- `api/src/ca/identity.ts` (new): parse `/data/ca/root_ca.crt` + `intermediate_ca.crt` with
  `node:crypto` `X509Certificate` → subject, issuer, serial, validFrom/To, SHA256 fingerprint.
- `api/src/routes/ca.ts`: `GET /v1/ca/identity` → `{ root:{subject,fingerprint,notAfter},
  intermediate:{subject,issuer,notAfter}, configured:{caName,caOrg} }`.
- **Acceptance:** endpoint reflects the live mirrored chain + configured names.
- **Tests:** identity parsing (fixture certs); settings defaults/validation.

### Task 2 — Client cert re-issuance (`reissue.ts`)
- `api/src/ca/reissue.ts` (new): for a `wifiClientCerts` row — `decryptKeyPem` → rebuild CSR
  (`eapCsr.ts`, same CN/SAN/key) → sign via `stepCaAdmin` `/1.0/sign` → verify the leaf chains
  to the current CA → update row (`certPem`, serial, validity, `issuer` from the new leaf) +
  `registerLeaf` + regenerate the p12 bundle (`p12Vault`).
- **Acceptance:** re-issued leaf has the same public key + subject/SAN, new issuer, chains to
  the CA; download bundle regenerates.
- **Tests:** enroll → re-issue → verify (chain, key equality, issuer); per-row failure isolation.

### Task 3 — Re-bootstrap orchestration (API)
- `api/src/ca/rebootstrap.ts` (new) + `api/src/routes/ca.ts`: `POST /v1/ca/rebootstrap
  {name,org}` (validate → write request → poll result → on ok run Task 2 for every issued
  wifi cert → write restart marker → persist settings → return summary);
  `GET /v1/ca/rebootstrap/status`.
- **Acceptance:** happy path re-issues + restarts + persists; error/timeout returns failure
  with no partial state.
- **Tests:** orchestration against a mocked request/result file handshake; marker written
  only on ok.

### Task 4 — CA entrypoint re-bootstrap executor
- `ca/entrypoint.sh`: watch `$CFG_DIR/rebootstrap-request.json` in the existing loop →
  `rebootstrap_ca()`: read name/org → `step ca init --pki --name "<name>"` into a clean
  STEPPATH → chain-verify → backup `/pki` → swap the four files → re-mirror root+intermediate
  → SIGHUP (or restart) step-ca → write `rebootstrap-result.json`. Also honor `caName`/`caOrg`
  for the **first-boot** bootstrap (read `$CFG_DIR/ca-identity.json` the API renders, default
  `"UNM CA"`).
- **Acceptance (dev VM):** a triggered re-bootstrap yields a new-name CA, step-ca healthy, a
  test sign chains to the new root; failure restores the old `/pki`.
- **Tests:** dev-VM integration (assert via `step certificate inspect` + health + test sign).

### Task 5 — Radius restart + bundle convergence
- API writes `.unm-restart-radius` after re-issue; confirm the radius sidecar rebuilds
  `bundle.pem` from the new mirrored certs and the full restart serves EAP-TLS against
  re-issued clients.
- **Acceptance (dev VM):** `eapol_test` authenticates with a re-issued client cert against
  the restarted radius.
- **Tests:** dev-VM eapol integration.

### Task 6 — Web UI "CA" tab
- `webapp/.../Radius.tsx`: new tab — current-identity card (root/intermediate subject +
  fingerprint + expiry), name/org form, **Re-bootstrap** with a hard confirmation (counts
  affected clients), progress + result (new fingerprint, reissued count, re-download links).
- webapp API client: `getCaIdentity()`, `rebootstrapCa()`, status polling.
- **Acceptance:** operator can rename the CA end-to-end from the UI.

### Task 7 — De-hardcode issuer + docs
- `api/src/ca/mutations.ts:104,136` + `Radius.tsx`: issuer derived from the applied CA.
- `docs/RADIUS-CA.md` (new) or extend the RADIUS docs: re-bootstrap procedure, what changes,
  client re-install steps, fail-safe notes.
- **Acceptance:** no stale `UNM CA Intermediate CA` literals; docs accurate.

## Risks & mitigations
- **SIGHUP may not reload the new intermediate key** → verify in dev; fallback = in-handler
  full step-ca restart (update `$STEPCA_PID` before the watch loop re-checks it).
- **Mid-swap failure** → validate-before-swap + `/tmp` backup + restore; `result=error`
  leaves the old CA serving.
- **Key handling during re-issue** → decrypted keys stay in memory (never on disk/logs);
  follow `pkcs12.ts`'s "must not linger" discipline.
- **Partial re-issuance** (one client fails) → per-row isolation; report counts; failed rows
  stay `issued` under the old issuer (flagged for retry) rather than corrupting state.
- **Concurrent re-bootstrap / API restart mid-flow** → `requestId` guards; the result file is
  the source of truth; a restarted API re-reads it.

## Verification (dev VM, before prod)
1. Trigger a re-bootstrap with a new name → confirm new root/intermediate DNs + fingerprint
   (`step certificate inspect`).
2. step-ca health + a test leaf signs + chains to the new root.
3. Re-issue the enrolled client → `eapol_test` authenticates against the restarted radius.
4. Failure injection (bad name / kill mid-swap) → old CA still serves, `result=error`.
5. Full gates: `tsc --noEmit`, `jest src/ca src/radius`, webapp build.

## Phase 2 — CA-issued RADIUS server cert (sketch; detailed plan after Phase 1)
Goal: replace the self-signed server cert so clients trust the server via the CA root
(smoothest EAP-TLS — no pinning). Open design questions to resolve: issuance path (radius
entrypoint generates key+CSR → API/CA signs → installs, vs. API issues + distributes);
**server-cert SAN** must match what supplicants validate (radius hostname/IP) — decide the
CN/SAN set; transition from the existing self-signed cert; include the server-cert re-issue
in re-bootstrap. Client side: trust the UNM root once → server and client both validate.