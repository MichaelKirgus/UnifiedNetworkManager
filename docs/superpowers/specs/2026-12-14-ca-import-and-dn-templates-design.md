# Configurable CA — External Chain Import & DN Templates

**Status:** DRAFT for review (pre-implementation — no code yet)
**Date:** 2026-12-14
**Scope:** `api/src/ca/`, `ca/entrypoint.sh`, `plugins/secrets-provider/`, webapp CA tab, `openapi/`
**Builds on:** configurable CA (PR #241), CA-issued RADIUS server cert (`8cd1eb5`, branch `feat/radius-server-cert-ca`)

---

## 1. Summary

Two opt-in extensions to the configurable CA. Neither changes the default behaviour:

1. **External CA chain import** — an admin supplies an existing root + intermediate
   chain *and its private keys*; UNM issues client/server certs from it and can
   **re-issue / rotate the intermediate** itself.
2. **DN template system** — reusable, named Distinguished-Name field sets, **chosen
   per client at enrollment** (with optional per-client override), applied to issued
   certs; plus custom DN fields for a UNM-*generated* CA.

**Governing principle (hard requirement):** UNM stays a **turnkey, self-managing CA by
default**. Everything below is opt-in admin configuration; a fresh install with no
import and no templates behaves exactly as it does today.

---

## 2. Current state (grounding)

| Fact | Where |
|---|---|
| CA identity is name-only (`CertIdentity` = `{ name }`, `UNM_CA_NAME`) | `api/src/ca/identity.ts` |
| Bootstrap generates root+intermediate via `step ca init --pki` | `ca/entrypoint.sh:62` |
| Bootstrap **reuses** a complete PKI if the 3 files exist in `/pki` | `ca/entrypoint.sh:36-72` |
| Keys in `/pki` are **unencrypted PEM** ("decrypts nothing today") | `ca/entrypoint.sh:31` |
| Root key persisted to `/pki` specifically to enable intermediate renewal | `ca/entrypoint.sh:74-82` |
| Renewal re-signs the intermediate with the root key, keeps subject+key | `ca/entrypoint.sh:144+` |
| All issued certs (client EAP + RADIUS server) share one CSR builder | `api/src/ca/eapCsr.ts` (`buildName` 62-69, `buildEapTlsCsr` 86-89) |
| Issued subject RDNs are O→OU→CN; **O/OU already optional, CN last** | `api/src/ca/eapCsr.ts:62-69` |
| secrets-provider is a **core platform service** (not an optional plugin) | `docker-compose.yml`, `docs/RADIUS-FAILOVER.md:64` |
| Provider owns encryption at rest (AES-256-GCM, `MASTER_KEY`); API is a pure broker | `plugins/secrets-provider/src/crypto.ts`, `api/src/secretsProvider.ts` |

---

## 3. Feature 1 — External CA chain import

### 3.1 Requirements
- Admin imports an existing **root + intermediate** (certs) **and private keys**:
  - **intermediate key — required** (it is what signs leaves),
  - **root key — collected** so UNM can re-issue / rotate the intermediate,
  - (a chain where the *root* signs leaves directly is handled by the same fields —
    "the issuer's cert + key, plus the chain above it").
- UNM issues client/server certs from the imported chain; the chain presented to
  clients is the imported root + intermediate.
- **Fail-safe:** never half-apply; a bad import can never take RADIUS auth down.

### 3.2 Storage — secrets-provider
- New secret type **`caChain`** added to the built-in secrets-provider plugin.
  Fields (all PEM/text, no values in this doc): root certificate, intermediate
  certificate, intermediate private key, root private key (optional), label.
- Encrypted at rest by the provider's existing AES-256-GCM / `MASTER_KEY`. The API
  stores ciphertext only and never sees plaintext (unchanged contract).
- Rides an **already-running platform service** — import introduces no *new* service
  dependency for a standard install.

### 3.3 Key transfer — CA pulls (decision: option a)
- The import trigger dropped into `/data/ca` carries the **secret id, not key
  material**.
- The **CA container pulls + decrypts** the chain from the secrets-provider at import
  time and writes it straight into `/pki`. Keys therefore **never land on a shared
  volume** (`/data/ca` is mounted read-only by the radius sidecar).
- Cost (accepted): the CA container needs secrets-provider access. Import is opt-in,
  so turnkey mode never calls it.

### 3.4 Validation (fail-safe, before trusting anything)
- Intermediate cert is a real CA: `BasicConstraints CA:TRUE` + `keyCertSign`.
- Intermediate **key ↔ cert** match (public key / modulus).
- Root **key ↔ cert** match.
- Intermediate **verifies against the root** (`openssl verify -CAfile root intermediate`).
- Keys parse (PEM, RSA or EC).
- **Any mismatch rejects the whole import** — no partial state, no regeneration.

### 3.5 Seeding & bootstrap
- Write `root_ca.crt`, `intermediate_ca.crt`, `intermediate_ca_key` (+ `root_ca_key`)
  into `/pki` → the existing bootstrap **reuses** it (`ca/entrypoint.sh:36-72`) →
  step-ca serves the imported chain. No step-ca fork.
- **Durable, keyless marker** in `/data/ca` records `mode=import` + the secret id. If
  `/pki` is ever incomplete, bootstrap **re-seeds from the secret** (via the marker)
  instead of regenerating a fresh CA (which would orphan every enrolled client).

### 3.6 Renewal / re-issuance
- The existing renewal re-signs the intermediate with the root key → **works on an
  imported chain** because the root key is collected. Subject + key are preserved.
- **Caveat:** the imported **root's expiry is fixed.** UNM renews the *intermediate* to
  outlive the root, but cannot extend an external root without changing the trust
  anchor. Root expiry is surfaced prominently + warned.

### 3.7 Failure modes
- **secrets-provider down:** live CA + WiFi auth **unaffected** (signing runs from
  `/pki`, never calls the provider). Only *new import*, *rotation*, and *disaster
  re-seed* defer until it returns.
- **Double-failure** (`/pki` lost **and** provider down): re-seed is blocked until the
  provider returns. Mitigations: `/pki` is a persistent volume; the durable marker;
  and verifying UNM backup covers the CA chain so recovery does not hinge on the
  provider alone.

### 3.8 Mode switching
- The CA source is either **generate** (turnkey) or **import** (custom). Switching is
  **destructive** (new CA identity → clients must re-enroll / re-trust), so it is a
  guarded, re-bootstrap-style confirmation flow.

---

## 4. Feature 2 — DN template system

### 4.1 Template pool
- **Multiple named templates.** Each template = a set of **optional** DN fields:
  `organization`, `organizationalUnit`, `country`, `state`, `locality`,
  `emailAddress`.
- Created / edited / deleted in the CA tab (webapp).

### 4.2 Per-client selection at enrollment (decision)
- When a client cert / wifi-cert invite is created, the admin **chooses a template**
  (or none).
- Issued subject = **template fields + per-client override + CN (+ SAN)**.
- **No template → basic CN-only cert** (already the natural fallback: `buildName`
  emits only CN when O/OU are omitted).

### 4.3 Per-client override
- **Field-level:** override individual DN fields for one client while keeping the rest
  from the chosen template.

### 4.4 CA-certificate DN (the "both" half)
- Custom DN fields for the CA's own root/intermediate subject are configured in the CA
  tab (a one-time CA setting, distinct from the per-client template pool).
- `step ca init` derives the subject from `--name` only (it has no org/country/state
  flags — this is why `caOrg` was dropped). So a **generated** CA with custom DN is
  built with **openssl → seeded into `/pki`** — the *same mechanism as import*.
- **Turnkey (no custom CA DN) → `step ca init`, name-only, unchanged.**

### 4.5 Implementation hook — `eapCsr.ts`
- Extend `buildName` / `buildEapTlsCsr` to accept the full DN set. New RDN OIDs:
  country `2.5.4.6`, state `2.5.4.8`, locality `2.5.4.7`, email
  `1.2.840.113549.1.9.1` (alongside existing O `2.5.4.10`, OU `2.5.4.11`, CN
  `2.5.4.3`). RDN ordering follows the vendor convention (C→ST→L→O→OU→CN).
- `enroll.ts` (clients) and `serverCert.ts` (RADIUS server) pass the template +
  override fields plus each cert's own CN/SAN.

---

## 5. Convergence (why this is one feature, not two)

- **One `/pki` seeding mechanism**, three sources:
  1. turnkey `step ca init` (name-only),
  2. openssl-generated with a custom CA DN template,
  3. imported external chain.
- **One CSR builder** (`eapCsr.ts`) for every issued cert — templates feed client,
  server, and CA DNs from a single place.
- **One DN field structure** shared by templates, the CA subject, and issued certs.

---

## 6. Turnkey preservation

Default install (no import, no templates, no custom CA DN):
- CA generated by `step ca init`, name-only subject.
- Issued certs are basic CN-only.
- **Zero secrets-provider dependency** in the CA path.
Identical to today's behaviour.

---

## 7. Security considerations

- Imported private keys are encrypted at rest (secrets-provider) and pulled **directly
  into `/pki`** by the CA container — never written to a shared volume.
- The **root key is the most guarded** material in the system (it can re-sign the
  intermediate); it is optional and clearly labelled in the import UI.
- Validation (§3.4) rejects malformed / mismatched / non-CA imports atomically.
- The secrets-provider dependency exists **only in import mode** and is **off the auth
  hot path** (signing runs from `/pki`).

---

## 8. Open items / to verify during planning

- Exact `step ca init` flags in 0.30.2 (confirm no subject-DN options exist).
- That step-ca accepts an **openssl-seeded** CA at startup (structure says yes; prove
  on the dev VM before committing to the generated-with-custom-DN path).
- Enrollment ↔ template-selection UX (how the invite/cert-creation flow surfaces the
  template dropdown + override fields).
- Backup coverage of the CA chain / `/pki` (so recovery does not hinge solely on the
  secrets-provider).
- `caChain` secret-type field schema + the `SecretType` addition in
  `packages/plugin-sdk`.
- Interaction with `/ca/rebootstrap` (re-bootstrap must not silently destroy an
  imported chain — it should re-seed or refuse).

---

## 9. Phasing / delivery

Designed as one system, deliverable as **two PRs on one architecture**:
- **PR A — import** (§3): `caChain` secret type, CA-pull seeding, validation, durable
  marker, CA-tab import UI.
- **PR B — DN templates** (§4): template pool, per-client selection + override,
  `eapCsr.ts` extension, custom-CA-DN openssl path.

Order (A→B or B→A) is the user's call. Each PR keeps the turnkey default intact and
ships with tests + OpenAPI spec entries (validator 404s undocumented routes).