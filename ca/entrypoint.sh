#!/bin/bash
# UNM CA service supervisor (runs as `step` user inside smallstep/step-ca image).
#
# Responsibilities:
#   1. First boot: generate the PKI (root + intermediate) non-interactively via
#      `step ca init --pki` and move it to /pki (the CA-only volume). The root
#      key is copied into /pki as well — step-ca keeps it in its EPHEMERAL home
#      dir (/home/step/secrets), which dies with the container, so without this
#      copy a recreated container could never renew the intermediate again.
#      When custom subject attributes are configured (DN-spec helpers below),
#      generation goes through `step certificate create --template` instead and
#      the resolved set is persisted to /data/ca/ca-dn-spec.json.
#   2. Ensure a default ca.json exists in the shared config volume (/data/ca) so
#      step-ca can start even before the UNM API renders its first one. The API
#      re-renders this file from global settings on boot and after every change;
#      we watch its mtime and SIGHUP step-ca to hot-apply (verified: step-ca
#      reloads provisioners/claims/policy/tls on SIGHUP without dropping state).
#   3. Intermediate renewal (chain-integrity guard): the intermediate is renewed
#      with its EXISTING key when it expires within 90 days, or immediately when
#      the UNM API drops a renew-trigger file into /data/ca (POST /v1/ca/
#      renew-intermediate). The new cert keeps EVERY subject RDN verbatim (the
#      inspect-JSON subject is mapped back into the certificate template — an
#      unmappable key or multi-valued CN aborts rather than drops RDNs) + key
#      and gets CA:TRUE pathlen:0 + CertSign/CRLSign critical — verified live
#      against step 0.30.2.
#      Its validity is clamped to the ROOT's expiry minus a 7-day margin, so the
#      chain can never break because the intermediate outlives its root. After an
#      atomic replace we SIGHUP step-ca (verified: SIGHUP rebuilds the whole
#      authority from disk — ca/signal.go + authority.go).
#   4. Forward SIGTERM/SIGINT to step-ca for graceful shutdown.
set -eo pipefail

export STEPPATH=/home/step
PKI_DIR=/pki
CFG_DIR=/data/ca
CA_JSON="$CFG_DIR/ca.json"
BOOTSTRAP_PW="$PKI_DIR/.bootstrap-password"   # CA-only volume; decrypts nothing today (keys are unencrypted) but mirrors the official image's runtime contract

log() { echo "[unm-ca] $*"; }

# --- CA subject-DN spec (custom root/intermediate certificate subjects) --------
# By default step-ca derives every certificate subject from the CA name alone
# ("O=<name>, CN=<name> Root CA" / "O=<name>, CN=<name> Intermediate CA"). Five
# optional attributes (O / OU / C / ST / L) can override that. The resolved set
# comes from, in precedence order chosen by the caller: the re-bootstrap request
# file, the persisted spec below, or the UNM_CA_* deployment env. The resolved
# set is persisted to $DN_SPEC at generation time so a custom DN survives /pki
# wipes and container recreation. PUBLIC metadata only — no key material ever
# lands in the shared config volume.
DN_SPEC="$CFG_DIR/ca-dn-spec.json"

# dn_request_field <key> — value of `key=...` from the re-bootstrap request
# file's lines 2+ ONLY (line 1 is the caName verbatim — a name that looks like
# `organization=...` must not double-parse). Values may contain '=' (split on
# the FIRST one); CR stripped; empty string when the key is absent.
dn_request_field() {
  local v
  v=$(tail -n +2 "$REBOOTSTRAP_REQUEST" 2>/dev/null | grep -m1 "^$1=" || true)
  v=${v#*=}
  printf '%s' "$v" | tr -d '\r'
}

# dn_fields_from_request — sets RB_ORG / RB_OU / RB_COUNTRY / RB_PROVINCE /
# RB_LOCALITY + RB_FIELDS_PRESENT (1 when ANY of the five keys appears in lines
# 2+, even with empty values). The API writes the fully resolved set, so an
# all-empty set is an authoritative explicit clear and must NOT fall back to a
# stale spec. rc=1 when the request file is absent.
dn_fields_from_request() {
  RB_ORG=""; RB_OU=""; RB_COUNTRY=""; RB_PROVINCE=""; RB_LOCALITY=""; RB_FIELDS_PRESENT=0
  [ -f "$REBOOTSTRAP_REQUEST" ] || return 1
  RB_ORG=$(dn_request_field organization)
  RB_OU=$(dn_request_field organizationalUnit)
  RB_COUNTRY=$(dn_request_field country)
  RB_PROVINCE=$(dn_request_field province)
  RB_LOCALITY=$(dn_request_field locality)
  if tail -n +2 "$REBOOTSTRAP_REQUEST" 2>/dev/null | grep -qE '^(organization|organizationalUnit|country|province|locality)='; then
    RB_FIELDS_PRESENT=1
  fi
  return 0
}

# dn_fields_from_spec — same globals from $DN_SPEC via jq. rc=1 when absent or
# unparseable (callers fall through to the next source).
dn_fields_from_spec() {
  [ -f "$DN_SPEC" ] || return 1
  jq -e '.fields' "$DN_SPEC" >/dev/null 2>&1 || return 1
  RB_ORG=$(jq -r '.fields.organization // ""' "$DN_SPEC") || return 1
  RB_OU=$(jq -r '.fields.organizationalUnit // ""' "$DN_SPEC") || return 1
  RB_COUNTRY=$(jq -r '.fields.country // ""' "$DN_SPEC") || return 1
  RB_PROVINCE=$(jq -r '.fields.province // ""' "$DN_SPEC") || return 1
  RB_LOCALITY=$(jq -r '.fields.locality // ""' "$DN_SPEC") || return 1
  return 0
}

# dn_fields_from_env — same globals from the UNM_CA_* deployment env vars.
dn_fields_from_env() {
  RB_ORG="${UNM_CA_ORGANIZATION:-}"
  RB_OU="${UNM_CA_ORGANIZATIONAL_UNIT:-}"
  RB_COUNTRY="${UNM_CA_COUNTRY:-}"
  RB_PROVINCE="${UNM_CA_PROVINCE:-}"
  RB_LOCALITY="${UNM_CA_LOCALITY:-}"
  return 0
}

# resolve_dn_fields <source…> — first source that yields wins; sets
# DN_FIELDS_ACTIVE=1 when the winner carries any non-empty value (⇒ template
# generation) and 0 otherwise (⇒ the stock `step ca init` path — byte-compatible
# with pre-feature behaviour). Source precedence is the caller's choice
# (first boot: `spec env`; re-bootstrap: `request spec env`). The request
# source wins on KEY PRESENCE even when every value is empty — an explicit
# clear-all must not resurrect a stale spec. Globals are reset on entry.
resolve_dn_fields() {
  local src
  DN_FIELDS_ACTIVE=0
  RB_ORG=""; RB_OU=""; RB_COUNTRY=""; RB_PROVINCE=""; RB_LOCALITY=""; RB_FIELDS_PRESENT=0
  for src in "$@"; do
    case "$src" in
      request) dn_fields_from_request || continue ;;
      spec)    dn_fields_from_spec    || continue ;;
      env)     dn_fields_from_env ;;
      *)       continue ;;
    esac
    if [ "$src" = "request" ] && [ "$RB_FIELDS_PRESENT" = "1" ]; then
      break
    fi
    if [ -n "$RB_ORG$RB_OU$RB_COUNTRY$RB_PROVINCE$RB_LOCALITY" ]; then
      break
    fi
  done
  if [ -n "$RB_ORG$RB_OU$RB_COUNTRY$RB_PROVINCE$RB_LOCALITY" ]; then
    DN_FIELDS_ACTIVE=1
  fi
  return 0
}

# write_dn_spec <name> — atomically persist the resolved DN set (the globals of
# the last resolve_dn_fields call) to $DN_SPEC. Non-fatal on failure: the CA is
# already generated; a missing spec only means a later /pki wipe regenerates
# name-only (the caller logs a WARN).
write_dn_spec() {
  local name="$1" tmp="$DN_SPEC.tmp"
  if ! jq -n --arg name "$name" \
      --arg org "$RB_ORG" --arg ou "$RB_OU" --arg country "$RB_COUNTRY" \
      --arg province "$RB_PROVINCE" --arg locality "$RB_LOCALITY" \
      --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '
    {
      name: $name,
      fields: {
        organization: $org,
        organizationalUnit: $ou,
        country: $country,
        province: $province,
        locality: $locality
      },
      updatedAt: $now
    }' > "$tmp"; then
    log "ERROR: could not write the DN spec ($DN_SPEC)"
    rm -f "$tmp"
    return 1
  fi
  mv -f "$tmp" "$DN_SPEC"
}

# build_dn_template <root|intermediate> <name> <out-file> — the
# step-certificate template JSON for one CA cert. Subject = the non-empty DN
# fields (each an array) + SCALAR commonName, in the CANONICAL RDN order
# C→ST→L→O→OU→CN: RDNs render in template key order, and generation AND
# renewal pin this same order so renewed subjects stay byte-identical.
# basicConstraints isCA with maxPathLen 1 (root) / 0 (intermediate); keyUsage
# certSign+crlSign. Template key casing is camelCase and commonName must be a
# string — step rejects an array commonName at signing time (probe-verified).
build_dn_template() {
  local kind="$1" name="$2" out="$3" cn mpl
  if [ "$kind" = "root" ]; then cn="$name Root CA"; mpl=1; else cn="$name Intermediate CA"; mpl=0; fi
  jq -n \
    --arg cn "$cn" --arg org "$RB_ORG" --arg ou "$RB_OU" --arg country "$RB_COUNTRY" \
    --arg province "$RB_PROVINCE" --arg locality "$RB_LOCALITY" --argjson mpl "$mpl" '
    {
      subject: (
        (if $country != "" then { country: [$country] } else {} end)
        + (if $province != "" then { province: [$province] } else {} end)
        + (if $locality != "" then { locality: [$locality] } else {} end)
        + (if $org != "" then { organization: [$org] } else {} end)
        + (if $ou != "" then { organizationalUnit: [$ou] } else {} end)
        + { commonName: $cn }
      ),
      basicConstraints: { isCA: true, maxPathLen: $mpl },
      keyUsage: ["certSign", "crlSign"]
    }' > "$out"
}

# generate_ca_template <name> <workdir> — generate root + intermediate via
# `step certificate create --template` (multi-RDN subjects), chain-verify and
# subject-assert them, and leave root_ca.crt / root_ca_key / intermediate_ca.crt
# / intermediate_ca_key in <workdir>. Validity is pinned to 87600h (10 years) =
# the native `step ca init` default — `create` does NOT inherit it. rc≠0 on any
# failure; callers swap into /pki only on success (validate-before-swap).
generate_ca_template() {
  local name="$1" work="$2"
  rm -rf "$work"
  mkdir -p "$work"
  chmod 700 "$work"
  local root_cn="$name Root CA" int_cn="$name Intermediate CA"
  if ! build_dn_template root "$name" "$work/root.tpl"; then
    log "ERROR: could not build the root DN template"
    return 1
  fi
  if ! build_dn_template intermediate "$name" "$work/intermediate.tpl"; then
    log "ERROR: could not build the intermediate DN template"
    return 1
  fi
  # Root: self-signed, key encrypted with the bootstrap password. The
  # positional CN is IGNORED when the template supplies commonName (the
  # template wins) — passed consistent for the CLI contract anyway.
  if ! step certificate create "$root_cn" "$work/root_ca.crt" "$work/root_ca_key" \
      --template "$work/root.tpl" --password-file "$BOOTSTRAP_PW" \
      --not-after 87600h </dev/null >"$work/root-create.log" 2>&1; then
    log "ERROR: template root creation failed:"
    tail -3 "$work/root-create.log" >&2 || true
    return 1
  fi
  # Intermediate: signed by the new root. The root SIGNING key's password is a
  # SEPARATE flag (--ca-password-file) — omitting it makes step try to prompt
  # on a tty and fail in a non-interactive container.
  if ! step certificate create "$int_cn" "$work/intermediate_ca.crt" "$work/intermediate_ca_key" \
      --template "$work/intermediate.tpl" --password-file "$BOOTSTRAP_PW" \
      --ca "$work/root_ca.crt" --ca-key "$work/root_ca_key" --ca-password-file "$BOOTSTRAP_PW" \
      --not-after 87600h </dev/null >"$work/int-create.log" 2>&1; then
    log "ERROR: template intermediate creation failed:"
    tail -3 "$work/int-create.log" >&2 || true
    return 1
  fi
  # Chain guard: never adopt a PKI whose intermediate does not chain to the root.
  if ! openssl verify -CAfile "$work/root_ca.crt" "$work/intermediate_ca.crt" >/dev/null; then
    log "ERROR: generated intermediate does NOT chain to the generated root"
    return 1
  fi
  # Subject guard: every requested RDN must be present, nothing extra.
  local kind actual expect
  for kind in root intermediate; do
    if [ "$kind" = "root" ]; then expect="$root_cn|$RB_ORG|$RB_OU|$RB_COUNTRY|$RB_PROVINCE|$RB_LOCALITY"
    else expect="$int_cn|$RB_ORG|$RB_OU|$RB_COUNTRY|$RB_PROVINCE|$RB_LOCALITY"; fi
    actual=$(step certificate inspect --format json "$work/${kind}_ca.crt" 2>/dev/null \
      | jq -r '[.subject.common_name[0]? // "", .subject.organization[0]? // "", .subject.organizational_unit[0]? // "", .subject.country[0]? // "", .subject.province[0]? // "", .subject.locality[0]? // ""] | join("|")') || actual="<inspect-failed>"
    if [ "$actual" != "$expect" ]; then
      log "ERROR: generated $kind subject mismatch — got '$actual', want '$expect'"
      return 1
    fi
  done
  return 0
}

# --- 0. External chain import (pull → validate → seed → marker) ---------------
# An admin can import an EXTERNAL CA chain (root + optional intermediate, with
# private keys) stored as a `caChain` secret in the secrets-provider plugin.
# The UNM API (POST /ca/import) validates the secret and drops a KEYLESS
# request file ($IMPORT_REQUEST) into the shared volume; this container pulls
# the chain over HTTP, validates it atomically (all-or-nothing, BEFORE
# anything in /pki is touched), seeds it into step-ca's /pki, and writes a
# durable KEYLESS marker ($IMPORT_MARKER) so recreated containers re-seed
# instead of generating a fresh CA (which would orphan every enrolled client
# and break the trust anchor).
# Key material NEVER touches a shared volume: the request/status/marker files
# carry only ids + public metadata; PEMs live only in /pki (CA-only volume),
# in the pull scratch dir (mode 700, shredded after every attempt), and in the
# provider's encrypted store.
# PLACEMENT NOTE: the path constants and functions live up here — not next to
# the rebootstrap ones further down — because the boot gate in section 1
# consumes IMPORT_MARKER / reseed_imported_ca() before that point, and sh
# executes top to bottom. The watch-loop hook and the rebootstrap guard sit
# with the machinery they extend.
# Status file vocabulary (single source of truth for API + webapp polling):
#   running | done | failed <detail> (transient; request kept for retry)
#   | failed-validation <detail> (permanent; request removed)   absent = idle
IMPORT_REQUEST="$CFG_DIR/import-request"
IMPORT_STATUS="$CFG_DIR/import-status"
IMPORT_MARKER="$CFG_DIR/import-mode"

IMPORT_COOLDOWN=300        # seconds between retry attempts after a transient failure
IMPORT_LAST_FAIL=0
IMPORT_TMPDIR=""           # active pull scratch dir (mode 700), shredded on cleanup
IMPORT_SECRET_ID=""        # request context handed to seed_imported_chain for the marker
IMPORT_PROVIDER_ENDPOINT=""
IMPORT_ROOT_EXPIRED=0      # set by validate_ca_chain — warning only, recorded in the marker note

import_cleanup_tmpdir() {
  # Shred the scratch dir (key material!) — best effort; the rm fallback
  # covers images whose busybox lacks the shred applet.
  if [ -n "$IMPORT_TMPDIR" ] && [ -d "$IMPORT_TMPDIR" ]; then
    find "$IMPORT_TMPDIR" -type f -exec shred -u {} + 2>/dev/null \
      || rm -rf "$IMPORT_TMPDIR" 2>/dev/null || true
    rm -rf "$IMPORT_TMPDIR" 2>/dev/null || true
  fi
  IMPORT_TMPDIR=""
}
trap import_cleanup_tmpdir EXIT

fetch_ca_chain_secret() {
  # Pull GET /secrets/<id> from the secrets-provider plugin and write each
  # present, non-empty PEM field to its own file in <tmpdir>. Response shape
  # (plugin GET /secrets/:id): { type, fields: { rootCert, intermediateCert,
  # intermediateKey, rootKey } }.
  # Returns: 0 ok · 1 TRANSIENT (curl error, timeout, 5xx, unreadable JSON)
  #        · 2 PERMANENT (type mismatch, missing rootCert, intermediateCert
  #          without intermediateKey or vice-versa, no signing key at all:
  #          neither the intermediate pair nor rootKey).
  # Reason: fixed vocabulary (never field contents), written to
  # <tmpdir>/reason + stderr — never into the status file verbatim.
  # PLUGIN_API_KEY unset (dev without the var): the plugin skips its check,
  # so the pull still works — no special-casing.
  local secret_id="$1" endpoint="$2" tmpdir="$3"
  local rc=0 reason="" field fname
  if ! curl -fsS --max-time 15 -H "x-plugin-api-key: $PLUGIN_API_KEY" \
       "$endpoint/secrets/$secret_id" -o "$tmpdir/secret.json" 2>/dev/null; then
    rc=1
    reason="provider-unreachable"
  elif [ ! -s "$tmpdir/secret.json" ] || ! jq empty "$tmpdir/secret.json" 2>/dev/null; then
    rc=1
    reason="unreadable-response"
  elif [ "$(jq -r '.type // empty' "$tmpdir/secret.json" 2>/dev/null)" != "caChain" ]; then
    rc=2
    reason="wrong-secret-type"
  else
    # Extract each field (jq -r turns the JSON-escaped PEM into real newlines).
    for field in rootCert intermediateCert intermediateKey rootKey; do
      case "$field" in
        rootCert)         fname="root_ca.crt" ;;
        intermediateCert) fname="intermediate_ca.crt" ;;
        intermediateKey)  fname="intermediate_ca_key" ;;
        rootKey)          fname="root_ca_key" ;;
      esac
      jq -r --arg f "$field" '(.fields[$f] // "") | select(length > 0)' "$tmpdir/secret.json" > "$tmpdir/$fname.part" 2>/dev/null || true
      if [ -s "$tmpdir/$fname.part" ]; then
        mv "$tmpdir/$fname.part" "$tmpdir/$fname"
      else
        rm -f "$tmpdir/$fname.part"
      fi
    done
    # Structural validation — permanent failures (a retry cannot fix them).
    if [ ! -s "$tmpdir/root_ca.crt" ]; then
      rc=2
      reason="missing-root-cert"
    elif { [ -s "$tmpdir/intermediate_ca.crt" ] && [ ! -s "$tmpdir/intermediate_ca_key" ]; } \
      || { [ ! -s "$tmpdir/intermediate_ca.crt" ] && [ -s "$tmpdir/intermediate_ca_key" ]; }; then
      rc=2
      reason="incomplete-intermediate-pair"
    elif [ ! -s "$tmpdir/intermediate_ca_key" ] && [ ! -s "$tmpdir/root_ca_key" ]; then
      rc=2
      reason="no-signing-key"
    fi
  fi
  if [ "$rc" != "0" ]; then
    printf '%s\n' "$reason" > "$tmpdir/reason" 2>/dev/null || true
    echo "fetch_ca_chain_secret: $reason (secret $secret_id)" >&2
  fi
  return "$rc"
}

validate_ca_chain() {
  # All-or-nothing openssl checks on the pulled material. NOTHING in /pki is
  # touched until this returns 0 (fail-safe: an invalid import leaves the
  # existing CA serving — spec §3.4). Reason vocabulary (fixed, no PEM):
  #   not-a-certificate, not-a-private-key, root-not-a-ca,
  #   intermediate-not-a-ca, key-mismatch-root, key-mismatch-intermediate,
  #   chain-does-not-verify
  # Expiry is warning-only: an expired root does NOT block import (the trust
  # anchor cannot be extended; spec §3.4) — it is recorded in the marker note.
  local tmpdir="$1"
  local rc=0 reason="" f kh ch
  IMPORT_ROOT_EXPIRED=0
  # 1. Parse every cert and key present.
  for f in "$tmpdir/root_ca.crt" "$tmpdir/intermediate_ca.crt"; do
    [ -s "$f" ] || continue
    if ! openssl x509 -inform PEM -in "$f" -noout </dev/null 2>/dev/null; then
      rc=1; reason="not-a-certificate"; break
    fi
  done
  if [ "$rc" = "0" ]; then
    for f in "$tmpdir/intermediate_ca_key" "$tmpdir/root_ca_key"; do
      [ -s "$f" ] || continue
      if ! openssl pkey -inform PEM -in "$f" -pubout </dev/null >/dev/null 2>&1; then
        rc=1; reason="not-a-private-key"; break
      fi
    done
  fi
  # 2. CA constraint on root (and intermediate when present).
  if [ "$rc" = "0" ] && ! openssl x509 -in "$tmpdir/root_ca.crt" -noout -text 2>/dev/null | grep -q 'CA:TRUE'; then
    rc=1; reason="root-not-a-ca"
  fi
  if [ "$rc" = "0" ] && [ -s "$tmpdir/intermediate_ca.crt" ] \
     && ! openssl x509 -in "$tmpdir/intermediate_ca.crt" -noout -text 2>/dev/null | grep -q 'CA:TRUE'; then
    rc=1; reason="intermediate-not-a-ca"
  fi
  # 3. key↔cert match for each pair present (pubkey digests must be equal).
  if [ "$rc" = "0" ] && [ -s "$tmpdir/root_ca_key" ]; then
    kh=$(openssl pkey -in "$tmpdir/root_ca_key" -pubout 2>/dev/null </dev/null | openssl dgst -sha256 2>/dev/null | awk '{print $NF}') || kh=""
    ch=$(openssl x509 -in "$tmpdir/root_ca.crt" -noout -pubkey 2>/dev/null | openssl dgst -sha256 2>/dev/null | awk '{print $NF}') || ch=""
    if [ -z "$kh" ] || [ "$kh" != "$ch" ]; then
      rc=1; reason="key-mismatch-root"
    fi
  fi
  if [ "$rc" = "0" ] && [ -s "$tmpdir/intermediate_ca_key" ]; then
    kh=$(openssl pkey -in "$tmpdir/intermediate_ca_key" -pubout 2>/dev/null </dev/null | openssl dgst -sha256 2>/dev/null | awk '{print $NF}') || kh=""
    ch=$(openssl x509 -in "$tmpdir/intermediate_ca.crt" -noout -pubkey 2>/dev/null | openssl dgst -sha256 2>/dev/null | awk '{print $NF}') || ch=""
    if [ -z "$kh" ] || [ "$kh" != "$ch" ]; then
      rc=1; reason="key-mismatch-intermediate"
    fi
  fi
  # 4. Chain: the intermediate must verify against the root (skipped in
  #    single-root mode — no intermediate present).
  if [ "$rc" = "0" ] && [ -s "$tmpdir/intermediate_ca.crt" ]; then
    if ! openssl verify -CAfile "$tmpdir/root_ca.crt" "$tmpdir/intermediate_ca.crt" </dev/null >/dev/null 2>&1; then
      rc=1; reason="chain-does-not-verify"
    fi
  fi
  # 5. Expiry metadata — warnings only, recorded into the marker note.
  if [ "$rc" = "0" ] && ! openssl x509 -in "$tmpdir/root_ca.crt" -noout -checkend 0 </dev/null >/dev/null 2>&1; then
    IMPORT_ROOT_EXPIRED=1
    log "WARN: imported root certificate is EXPIRED — importing anyway (the trust anchor cannot be extended); recorded in the marker note"
  fi
  if [ "$rc" != "0" ]; then
    printf '%s\n' "$reason" > "$tmpdir/reason" 2>/dev/null || true
    echo "validate_ca_chain: $reason" >&2
  fi
  return "$rc"
}

seed_imported_chain() {
  # The destructive part — mirrors rebootstrap_ca() exactly: stop step-ca →
  # wipe (rebootstrap's wipe set) → seed /pki → re-mirror public certs →
  # write the KEYLESS marker → restart step-ca + health-wait. Requires the
  # validated material in <tmpdir> and the request context in
  # IMPORT_SECRET_ID / IMPORT_PROVIDER_ENDPOINT (set by the callers).
  # Returns 0/1 (fixed-vocabulary reasons: seed-write-failed,
  # step-ca-restart-failed).
  local tmpdir="$1"
  local rc=0 reason="" stopped=0 seed_ok=1 fp notafter has_rk note i h
  # 1. Stop step-ca (graceful, then force) so it lets go of /pki + the DB.
  #    No-op during boot re-seed (step-ca is not up yet) — section 5's
  #    start_stepca covers that path.
  if [ -n "${STEPCA_PID:-}" ] && kill -0 "$STEPCA_PID" 2>/dev/null; then
    stopped=1
    kill -TERM "$STEPCA_PID" 2>/dev/null || true
    i=0
    while kill -0 "$STEPCA_PID" 2>/dev/null && [ "$i" -lt 20 ]; do sleep 0.5; i=$((i+1)); done
    kill -KILL "$STEPCA_PID" 2>/dev/null || true
    wait "$STEPCA_PID" 2>/dev/null || true
  fi
  # 2. Wipe — EXACTLY rebootstrap's wipe set. admin-jwk.pem, ca.json and
  #    everything else outside those stay (the unm-admin JWK provisioner is
  #    stateless and must survive).
  rm -f "$PKI_DIR/root_ca.crt" "$PKI_DIR/intermediate_ca.crt" "$PKI_DIR/intermediate_ca_key" "$PKI_DIR/root_ca_key" "$BOOTSTRAP_PW"
  if [ -d "$CFG_DIR/db" ]; then
    find "$CFG_DIR/db" -mindepth 1 -exec rm -rf {} + 2>/dev/null || true
  fi
  rm -f "$STEPPATH/certs/root_ca.crt" "$STEPPATH/certs/intermediate_ca.crt" "$STEPPATH/secrets/root_ca_key" "$STEPPATH/secrets/intermediate_ca_key" 2>/dev/null || true
  # The bootstrap password is wiped with the rest — regenerate it exactly like
  # rebootstrap does (imported keys are unencrypted; step-ca's runtime
  # contract still expects the file).
  mkdir -p /tmp/unm-ca-bootstrap
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$BOOTSTRAP_PW"
  chmod 600 "$BOOTSTRAP_PW"
  # 3. Seed /pki from the validated scratch dir.
  cp "$tmpdir/root_ca.crt" "$PKI_DIR/root_ca.crt" 2>/dev/null || seed_ok=0
  if [ -s "$tmpdir/intermediate_ca.crt" ]; then
    # Two-level chain: the intermediate signs everything; the root (and its
    # key when provided) stay in /pki for future intermediate renewal.
    cp "$tmpdir/intermediate_ca.crt" "$PKI_DIR/intermediate_ca.crt" 2>/dev/null || seed_ok=0
    cp "$tmpdir/intermediate_ca_key" "$PKI_DIR/intermediate_ca_key" 2>/dev/null || seed_ok=0
  else
    # Single-root mode (no intermediate fields): the root cert/key fill the
    # intermediate slots so step-ca serves the root directly — same ca.json
    # fields, per spec §3.4. (fetch guarantees root_ca_key exists here.)
    cp "$tmpdir/root_ca.crt" "$PKI_DIR/intermediate_ca.crt" 2>/dev/null || seed_ok=0
    cp "$tmpdir/root_ca_key" "$PKI_DIR/intermediate_ca_key" 2>/dev/null || seed_ok=0
  fi
  if [ -s "$tmpdir/root_ca_key" ]; then
    cp "$tmpdir/root_ca_key" "$PKI_DIR/root_ca_key" 2>/dev/null || seed_ok=0
  fi
  if [ "$seed_ok" != "1" ]; then
    rc=1; reason="seed-write-failed"
  else
    chmod 600 "$PKI_DIR/intermediate_ca_key" 2>/dev/null || true
    [ -f "$PKI_DIR/root_ca_key" ] && chmod 600 "$PKI_DIR/root_ca_key" 2>/dev/null || true
    chmod 644 "$PKI_DIR/root_ca.crt" "$PKI_DIR/intermediate_ca.crt" 2>/dev/null || true
    # 4. Re-mirror the PUBLIC certs into the shared volume (boot logic — the
    #    API and the radius sidecar consume these; certificate only, never
    #    keys).
    cp "$PKI_DIR/root_ca.crt" "$CFG_DIR/root_ca.crt" 2>/dev/null || true
    chmod 644 "$CFG_DIR/root_ca.crt" 2>/dev/null || true
    cp "$PKI_DIR/intermediate_ca.crt" "$CFG_DIR/intermediate_ca.crt" 2>/dev/null || true
    chmod 644 "$CFG_DIR/intermediate_ca.crt" 2>/dev/null || true
    # 5. Write the durable KEYLESS marker (ids + public metadata only).
    fp=$(openssl x509 -in "$PKI_DIR/root_ca.crt" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2) || fp="?"
    notafter=$(openssl x509 -in "$PKI_DIR/root_ca.crt" -noout -enddate 2>/dev/null | cut -d= -f2) || notafter="?"
    if [ -f "$PKI_DIR/root_ca_key" ]; then has_rk=true; else has_rk=false; fi
    note=""
    [ "$IMPORT_ROOT_EXPIRED" = "1" ] && note=',"note":"WARNING root expired"'
    if printf '{"secretId":"%s","providerEndpoint":"%s","importedAt":"%s","rootFingerprint":"%s","rootNotAfter":"%s","hasRootKey":%s%s}\n' \
        "$IMPORT_SECRET_ID" "$IMPORT_PROVIDER_ENDPOINT" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$fp" "$notafter" "$has_rk" "$note" \
        > "$IMPORT_MARKER" 2>/dev/null; then
      :
    else
      rc=1; reason="seed-write-failed"
    fi
  fi
  # 6. Restart step-ca on the seeded chain (rebootstrap's wait/health idiom).
  #    Skipped during boot re-seed — section 5's start_stepca covers that
  #    path (step-ca was never running).
  if [ "$stopped" = "1" ] && [ "$rc" = "0" ]; then
    start_stepca
    sleep 1
    h=0
    while [ "$h" -lt 30 ]; do
      if step ca health --ca-url https://localhost:9000 --root "$PKI_DIR/root_ca.crt" 2>/dev/null | grep -q '^ok'; then
        break
      fi
      sleep 1
      h=$((h+1))
    done
    if [ "$h" -ge 30 ] || ! kill -0 "$STEPCA_PID" 2>/dev/null; then
      rc=1; reason="step-ca-restart-failed"
    fi
  fi
  if [ "$rc" != "0" ]; then
    printf '%s\n' "$reason" > "$tmpdir/reason" 2>/dev/null || true
    echo "seed_imported_chain: $reason" >&2
    # Best effort: bring step-ca back up so the container keeps running and
    # the transient retry (request kept) can re-seed — same idiom as
    # rebootstrap's failure path.
    if [ "$stopped" = "1" ] && ! kill -0 "$STEPCA_PID" 2>/dev/null; then
      start_stepca
    fi
  else
    log "seeded imported chain into $PKI_DIR (root fingerprint: $fp, hasRootKey: $has_rk)"
  fi
  return "$rc"
}

import_chain() {
  # Orchestrator — called from the watch loop when the UNM API drops
  # $IMPORT_REQUEST: parse → fetch → validate → seed, writing the status file
  # throughout. Request removal rule: removed on `done` and on any
  # `failed-validation`; KEPT on transient `failed` (the watch loop retries
  # after IMPORT_COOLDOWN — the renewal cooldown pattern).
  local tmpdir="" secret_id="" endpoint="" requested_by="" rc=0 stage="" reason=""
  if [ ! -f "$IMPORT_REQUEST" ] || ! jq empty "$IMPORT_REQUEST" 2>/dev/null; then
    log "ERROR: import request missing or corrupt — rejecting"
    echo "failed-validation corrupt-request" > "$IMPORT_STATUS" 2>/dev/null || true
    rm -f "$IMPORT_REQUEST"
    return 1
  fi
  secret_id=$(jq -r '.secretId // empty' "$IMPORT_REQUEST" 2>/dev/null) || secret_id=""
  endpoint=$(jq -r '.providerEndpoint // empty' "$IMPORT_REQUEST" 2>/dev/null) || endpoint=""
  requested_by=$(jq -r '.requestedBy // empty' "$IMPORT_REQUEST" 2>/dev/null) || requested_by=""
  if [ -z "$secret_id" ] || [ -z "$endpoint" ]; then
    log "ERROR: import request missing secretId/providerEndpoint — rejecting"
    echo "failed-validation corrupt-request" > "$IMPORT_STATUS" 2>/dev/null || true
    rm -f "$IMPORT_REQUEST"
    return 1
  fi
  echo "running" > "$IMPORT_STATUS" 2>/dev/null || true
  log "chain import requested — secret $secret_id from $endpoint${requested_by:+ (by $requested_by)}"
  tmpdir=$(mktemp -d) || tmpdir=""
  if [ -z "$tmpdir" ] || [ ! -d "$tmpdir" ]; then
    log "ERROR: could not create the import scratch dir"
    echo "failed seed-write-failed" > "$IMPORT_STATUS" 2>/dev/null || true
    IMPORT_LAST_FAIL=$(date +%s)
    return 1
  fi
  chmod 700 "$tmpdir"
  IMPORT_TMPDIR="$tmpdir"
  IMPORT_SECRET_ID="$secret_id"
  IMPORT_PROVIDER_ENDPOINT="$endpoint"
  IMPORT_ROOT_EXPIRED=0
  stage="fetch"
  fetch_ca_chain_secret "$secret_id" "$endpoint" "$tmpdir" || rc=$?
  if [ "$rc" = "0" ]; then
    stage="validate"
    validate_ca_chain "$tmpdir" || rc=$?
  fi
  if [ "$rc" = "0" ]; then
    stage="seed"
    seed_imported_chain "$tmpdir" || rc=$?
  fi
  reason=$(cat "$tmpdir/reason" 2>/dev/null) || reason=""
  import_cleanup_tmpdir
  if [ "$rc" = "0" ]; then
    # Expired roots do NOT block import (spec §3.4) — the warning rides in
    # the status detail AND the marker note (note written by seed).
    if [ "$IMPORT_ROOT_EXPIRED" = "1" ]; then
      echo "done WARNING root expired" > "$IMPORT_STATUS" 2>/dev/null || true
    else
      echo "done" > "$IMPORT_STATUS" 2>/dev/null || true
    fi
    rm -f "$IMPORT_REQUEST"
    log "chain import complete — root fingerprint: $(openssl x509 -in "$PKI_DIR/root_ca.crt" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)"
    return 0
  fi
  [ -n "$reason" ] || reason="$stage-failed"
  if [ "$stage" = "validate" ] || { [ "$stage" = "fetch" ] && [ "$rc" = "2" ]; }; then
    # Permanent — a retry cannot fix it; the admin must correct the secret.
    echo "failed-validation $reason" > "$IMPORT_STATUS" 2>/dev/null || true
    rm -f "$IMPORT_REQUEST"
    log "ERROR: chain import rejected permanently ($reason)"
    return 1
  fi
  # Transient (provider unreachable/unreadable, or seed trouble) — keep the
  # request; the watch loop retries after the cooldown.
  echo "failed $reason" > "$IMPORT_STATUS" 2>/dev/null || true
  IMPORT_LAST_FAIL=$(date +%s)
  log "ERROR: chain import failed transiently ($reason) — request kept, retrying after cooldown"
  return 1
}

reseed_imported_ca() {
  # Boot-time re-seed (marker present, /pki incomplete): pull the chain named
  # in the marker, validate, seed. Retried 30 × 2 s — the secrets provider
  # may still be booting alongside this container. Returns non-zero only
  # when EVERY attempt failed; the caller then FATALs rather than generating
  # a fresh CA (never fall through to `step ca init`).
  local secret_id="" endpoint="" attempt=0 tmpdir="" rc=0 reason=""
  secret_id=$(jq -r '.secretId // empty' "$IMPORT_MARKER" 2>/dev/null) || secret_id=""
  endpoint=$(jq -r '.providerEndpoint // empty' "$IMPORT_MARKER" 2>/dev/null) || endpoint=""
  if [ -z "$secret_id" ] || [ -z "$endpoint" ]; then
    log "ERROR: import marker is missing secretId/providerEndpoint — cannot re-seed"
    return 1
  fi
  IMPORT_SECRET_ID="$secret_id"
  IMPORT_PROVIDER_ENDPOINT="$endpoint"
  while [ "$attempt" -lt 30 ]; do
    attempt=$((attempt + 1))
    tmpdir=$(mktemp -d) || tmpdir=""
    if [ -z "$tmpdir" ] || [ ! -d "$tmpdir" ]; then
      log "WARN: re-seed attempt $attempt/30 — could not create scratch dir"
      sleep 2
      continue
    fi
    chmod 700 "$tmpdir"
    IMPORT_TMPDIR="$tmpdir"
    IMPORT_ROOT_EXPIRED=0
    rc=0
    fetch_ca_chain_secret "$secret_id" "$endpoint" "$tmpdir" || rc=$?
    if [ "$rc" = "0" ]; then
      validate_ca_chain "$tmpdir" || rc=$?
    fi
    if [ "$rc" = "0" ]; then
      seed_imported_chain "$tmpdir" || rc=$?
    fi
    reason=$(cat "$tmpdir/reason" 2>/dev/null) || reason=""
    import_cleanup_tmpdir
    if [ "$rc" = "0" ]; then
      log "re-seeded imported chain from secret $secret_id (attempt $attempt/30)"
      return 0
    fi
    log "WARN: re-seed attempt $attempt/30 failed (${reason:-rc=$rc}) — retrying in 2s"
    sleep 2
  done
  return 1
}

# --- 1. PKI bootstrap ---------------------------------------------------------
need_pki=0
for f in root_ca.crt intermediate_ca.crt intermediate_ca_key; do
  [ -f "$PKI_DIR/$f" ] || need_pki=1
done
# --- Imported-CA boot gate (runs BEFORE the generation path) ------------------
# When the durable import marker exists, this CA is externally managed: a
# complete /pki is reused as-is, and a partial/missing /pki is RE-SEEDED from
# the secret the marker names (reseed_imported_ca retries 30 × 2 s — the
# provider may still be booting alongside this container). The container NEVER
# falls through to `step ca init` in this mode: generating a fresh CA would
# orphan every enrolled client and break the trust anchor. Persistent failure
# is FATAL — the container exits non-zero instead.
if [ "$need_pki" = "1" ] && [ -f "$IMPORT_MARKER" ]; then
  log "imported-CA marker present but $PKI_DIR incomplete — re-seeding from the external chain"
  # A partial state is treated as corrupt: wipe the partial files (same set
  # the generation path below wipes), then re-seed from the secret.
  rm -f "$PKI_DIR/root_ca.crt" "$PKI_DIR/intermediate_ca.crt" "$PKI_DIR/intermediate_ca_key"
  if ! reseed_imported_ca; then
    echo 'FATAL: imported-CA marker present but re-seed failed — refusing to generate a fresh CA' >&2
    exit 1
  fi
  need_pki=0
fi
if [ "$need_pki" = "1" ]; then
  log "no complete PKI in $PKI_DIR — generating (root + intermediate)…"
  # A partial state is treated as corrupt: regenerate everything so the chain
  # always matches. Wipe only our three files, never the config volume.
  rm -f "$PKI_DIR/root_ca.crt" "$PKI_DIR/intermediate_ca.crt" "$PKI_DIR/intermediate_ca_key"
  mkdir -p /tmp/unm-ca-bootstrap
  if [ ! -f "$BOOTSTRAP_PW" ]; then
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$BOOTSTRAP_PW"
    chmod 600 "$BOOTSTRAP_PW"
  fi
  # DN fields: the persisted spec wins (it survives a /pki wipe — /data/ca is a
  # separate volume — so a wiped-and-regenerated CA keeps its custom DN), then
  # the deployment env. No request source on this path: a pending re-bootstrap
  # request is handled by the main loop AFTER generation.
  resolve_dn_fields spec env
  if [ "$DN_FIELDS_ACTIVE" = "1" ]; then
    log "custom CA subject DN active — generating root + intermediate via template…"
    # Nothing to protect: /pki was just wiped, and the new PKI is generated,
    # chain-verified and subject-asserted in a scratch dir before anything lands
    # here. A failure is FATAL — silently falling back to the stock name-only
    # CA would ignore the admin's configuration; a crash loop with a clear log
    # line is the honest signal.
    if ! generate_ca_template "${UNM_CA_NAME:-UNM CA}" /tmp/unm-ca-bootstrap; then
      log "FATAL: template CA generation failed — refusing to fall back to a name-only CA. Fix the UNM_CA_* configuration and restart."
      exit 1
    fi
    cp /tmp/unm-ca-bootstrap/root_ca.crt "$PKI_DIR/"
    cp /tmp/unm-ca-bootstrap/root_ca_key "$PKI_DIR/"
    cp /tmp/unm-ca-bootstrap/intermediate_ca.crt "$PKI_DIR/"
    cp /tmp/unm-ca-bootstrap/intermediate_ca_key "$PKI_DIR/"
    # Native parity: the stock path's `cp` preserves step-ca's 600 modes, so
    # every /pki file (certs AND keys) is 0600 — only the /data/ca mirrors are
    # world-readable for the API.
    chmod 600 "$PKI_DIR/root_ca.crt" "$PKI_DIR/root_ca_key" "$PKI_DIR/intermediate_ca.crt" "$PKI_DIR/intermediate_ca_key"
    rm -rf /tmp/unm-ca-bootstrap
    write_dn_spec "${UNM_CA_NAME:-UNM CA}" || log "WARN: DN spec not persisted — a later /pki wipe would regenerate a name-only CA"
  else
    # --pki = keys + certs only, no ca.json (we own that file). Non-interactive:
    # the password file suppresses the tty prompt. NOTE: step-ca 0.30.x has NO
    # duration flags on `step ca init` — its defaults are root AND intermediate
    # 10 years each (verified live), which matches UNM's long-lived client-cert
    # model. If a future step version changes those defaults, pin them here and
    # re-verify the chain guard in api/src/ca/enroll.ts still holds.
    # The CA name drives both certificate subjects (step-ca derives
    # "O=<name>, CN=<name> Root CA" / "CN=<name> Intermediate CA"). UNM_CA_NAME lets
    # a deployment pre-seed the name at first boot (the system setting of the same
    # name feeds the Web UI); it defaults to "UNM CA". Renaming an EXISTING CA is a
    # separate, destructive operation: the CA tab's re-bootstrap carries the name in
    # its trigger file — not this first-boot path.
    step ca init --pki \
      --name "${UNM_CA_NAME:-UNM CA}" \
      --dns unm-ca,localhost \
      --password-file "$BOOTSTRAP_PW" >/dev/null
    cp "$STEPPATH/certs/root_ca.crt" "$PKI_DIR/"
    cp "$STEPPATH/certs/intermediate_ca.crt" "$PKI_DIR/"
    cp "$STEPPATH/secrets/intermediate_ca_key" "$PKI_DIR/"
    # Stock path: clear any stale spec — a leftover would resurrect a custom DN
    # on a later wipe-and-regenerate even though the admin cleared the fields.
    rm -f "$DN_SPEC"
  fi
  log "PKI ready (root fingerprint: $(openssl x509 -in "$PKI_DIR/root_ca.crt" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2))"
else
  log "existing PKI found in $PKI_DIR — reusing"
fi

# Persist the ROOT KEY into /pki. step-ca keeps it only in its ephemeral home
# dir (/home/step/secrets/root_ca_key) — lost on container recreation, which
# would make intermediate renewal impossible (renewal signs with the root key).
# Idempotent: re-copied on every boot so a volume restored from backup without
# the key self-heals. The key is encrypted with $BOOTSTRAP_PW (also in /pki),
# and /pki is mounted on this container ONLY — nothing else ever sees it.
if [ -f "$STEPPATH/secrets/root_ca_key" ]; then
  cp "$STEPPATH/secrets/root_ca_key" "$PKI_DIR/root_ca_key"
  chmod 600 "$PKI_DIR/root_ca_key"
fi

# The UNM API (uid/gid 1001) renders ca.json into this shared volume, so its top
# dir must be group-writable for gid 1001. Fresh volumes get that from the image
# build; volumes created by OLDER images were step-owned 755 and need a one-time
# root fixup (this container runs as `step` and cannot chgrp to a foreign group):
#   docker run --rm -v <ca-cfg-volume>:/mnt alpine sh -c 'chgrp 1001 /mnt && chmod 2775 /mnt'
if [ "$(stat -c %G "$CFG_DIR" 2>/dev/null)" != "1001" ]; then
  log "WARN: $CFG_DIR is not group-owned by gid 1001 — the API cannot write ca.json. Fix once (as root): chgrp 1001 + chmod 2775 on the volume's top dir."
fi

# The PUBLIC root cert is mirrored into the shared config volume so the UNM API
# (which mounts /data/ca but never /pki) can use it as its TLS trust anchor and
# surface the fingerprint/expiry. Only the certificate — no keys ever leave /pki.
cp "$PKI_DIR/root_ca.crt" "$CFG_DIR/root_ca.crt"
# The UNM API runs unprivileged (uid 1001); make this PUBLIC cert world-readable
# so it can read its mTLS trust anchor regardless of who created the file.
chmod 644 "$CFG_DIR/root_ca.crt"
# The PUBLIC intermediate cert is mirrored the same way: every UNM-issued WiFi
# client cert chains THROUGH it, and a leaf-only EAP-TLS supplicant does not
# send it mid-handshake — without it in the RADIUS trust bundle the chain
# cannot build ("unable to get local issuer certificate" → every client
# rejected at the TLS layer). Certificate only, never the key. Re-copied on
# every boot AND after every renewal below, so the shared volume always
# converges with /pki (the radius sidecar's mtime watch hot-applies it).
cp "$PKI_DIR/intermediate_ca.crt" "$CFG_DIR/intermediate_ca.crt"
chmod 644 "$CFG_DIR/intermediate_ca.crt"

# --- 2. Default ca.json (only if the API has not rendered one yet) ------------
if [ ! -f "$CA_JSON" ]; then
  log "no ca.json yet — writing defaults (the UNM API overwrites this from global settings)"
  cat > "$CA_JSON" <<'JSON'
{
  "root": "/pki/root_ca.crt",
  "crt": "/pki/intermediate_ca.crt",
  "key": "/pki/intermediate_ca_key",
  "address": ":9000",
  "dnsNames": ["unm-ca", "localhost"],
  "logger": { "format": "text" },
  "db": { "type": "badgerv2", "dataSource": "/data/ca/db" },
  "authority": {
    "claims": {
      "minTLSCertDuration": "168h",
      "maxTLSCertDuration": "8760h",
      "defaultTLSCertDuration": "2160h"
    },
    "policy": {
      "x509": {
        "allow": { "dns": ["unm-ca", "localhost"] },
        "allowWildcardNames": false
      }
    },
    "provisioners": [
      { "type": "ACME", "name": "acme", "challenges": ["http-01"] }
    ]
  },
  "tls": { "minVersion": 1.2, "maxVersion": 1.3 }
}
JSON
fi

# --- 3. Intermediate renewal (chain-integrity guard) --------------------------
# The intermediate is renewed with its EXISTING key when it expires within 90
# days, or immediately when the UNM API drops $RENEW_TRIGGER into /data/ca
# (POST /v1/ca/renew-intermediate). Verified live against step 0.30.2:
#   - `openssl req -new -key <encrypted> -passin file:` builds a CSR from the
#     existing key with NO tty prompt and no decrypted temp key on disk;
#   - `step certificate sign` (arg order: csr crt key) is non-interactive with
#     --password-file, but IGNORES CSR extensions — so a JSON template forces
#     CA:TRUE pathlen:0 + CertSign/CRLSign critical (the leaf defaults would
#     produce a broken intermediate);
#   - the renewed cert keeps subject + key and chains to the same root.
RENEW_TRIGGER="$CFG_DIR/renew-trigger"
RENEW_WORK=/tmp/unm-ca-renew
RENEW_COOLDOWN=300        # seconds between retry attempts after a failure
RENEW_LAST_FAIL=0

renew_intermediate() {
  local reason="$1"
  log "renewing intermediate CA (reason: $reason)…"
  if [ ! -f "$PKI_DIR/root_ca_key" ]; then
    log "ERROR: no root key in $PKI_DIR — cannot renew the intermediate. Restore /pki from backup or re-bootstrap."
    RENEW_LAST_FAIL=$(date +%s)
    return 1
  fi
  mkdir -p "$RENEW_WORK"

  # Subject of the current intermediate — ALL RDNs preserved verbatim so every
  # already-issued leaf keeps validating against the renewed cert. Parsed from
  # the inspect JSON with jq (selects the subject object exactly — no ambiguity
  # with the identically-shaped issuer block that plagued the old sed approach)
  # and mapped snake_case → camelCase template keys, emitted in the CANONICAL
  # RDN order C→ST→L→O→OU→CN (see build_dn_template) so the renewed subject is
  # byte-identical to the generated one. Guards: an unmappable subject key or a
  # multi-valued CN aborts the renewal rather than silently dropping RDNs (a
  # dropped RDN breaks chain validation for every leaf issued before it).
  local subj_json unknown cn_count subject_tpl
  subj_json=$(step certificate inspect --format json "$PKI_DIR/intermediate_ca.crt" 2>/dev/null \
    | jq -c '.subject' 2>/dev/null) || subj_json=""
  if [ -z "$subj_json" ] || [ "$subj_json" = "null" ]; then
    log "ERROR: could not read the intermediate subject — aborting renewal"
    RENEW_LAST_FAIL=$(date +%s)
    return 1
  fi
  # NOTE: the entrypoint runs under /bin/sh (busybox ash on Alpine — the image
  # has no bash), so NO bash-only syntax here: no herestrings, no [[ ]].
  unknown=$(printf '%s' "$subj_json" | jq -r '[keys_unsorted[] | select(IN("common_name","country","locality","province","organization","organizational_unit","street_address") | not)] | join(",")') || unknown="parse-failed"
  if [ -n "$unknown" ]; then
    log "ERROR: intermediate subject carries unmappable RDN key(s) '$unknown' — aborting renewal (refusing to drop RDNs)"
    RENEW_LAST_FAIL=$(date +%s)
    return 1
  fi
  cn_count=$(printf '%s' "$subj_json" | jq -r '.common_name | if type == "array" then length else 1 end') || cn_count=99
  if [ "$cn_count" -gt 1 ]; then
    log "ERROR: intermediate subject has $cn_count commonName values — aborting renewal (ambiguous)"
    RENEW_LAST_FAIL=$(date +%s)
    return 1
  fi
  # Template subject: camelCase keys, arrays for the multi-valued RDNs, SCALAR
  # commonName (step rejects an array commonName at signing time — probe-verified).
  subject_tpl=$(printf '%s' "$subj_json" | jq -c '
      (if .country then { country: .country } else {} end)
      + (if .province then { province: .province } else {} end)
      + (if .locality then { locality: .locality } else {} end)
      + (if .organization then { organization: .organization } else {} end)
      + (if .organizational_unit then { organizationalUnit: .organizational_unit } else {} end)
      + (if .street_address then { streetAddress: .street_address } else {} end)
      + { commonName: (.common_name | if type == "array" then .[0] else . end) }
    ') || {
    log "ERROR: subject mapping failed — aborting renewal"
    RENEW_LAST_FAIL=$(date +%s)
    return 1
  }

  # CHAIN GUARD: the renewed intermediate must never outlive its root. Clamp
  # the requested 10-year window to (root expiry − 7 days). Without this, a
  # future step version with different defaults could hand us an intermediate
  # that expires AFTER the root — breaking every leaf in the fleet.
  local root_end conv epoch now target hours
  root_end=$(step certificate inspect --format json "$PKI_DIR/root_ca.crt" \
    | sed -n '/"validity"/,/^  }/p' | sed -n 's/.*"end": *"\([^"]*\)".*/\1/p')
  conv=${root_end/T/ }; conv=${conv%Z}
  epoch=$(date -u -d "$conv" +%s) || { log "ERROR: cannot parse root expiry '$root_end'"; RENEW_LAST_FAIL=$(date +%s); return 1; }
  now=$(date +%s)
  target=$((now + 10 * 365 * 24 * 3600))
  if [ $((epoch - 7 * 86400)) -lt "$target" ]; then target=$((epoch - 7 * 86400)); fi
  hours=$(( (target - now) / 3600 ))
  if [ "$hours" -le 24 ]; then
    log "ERROR: the ROOT CA expires within a day — renewing the intermediate cannot keep the chain valid. Rotate the root PKI."
    RENEW_LAST_FAIL=$(date +%s)
    return 1
  fi

  # CSR from the EXISTING (encrypted) key — no tty, no decrypted temp file.
  # The CSR subject is a formality: `step certificate sign` IGNORES CSR
  # extensions AND the CSR subject — the JSON template below is authoritative.
  if ! openssl req -new -key "$PKI_DIR/intermediate_ca_key" -passin "file:$BOOTSTRAP_PW" \
      -subj "/CN=intermediate-renewal" -out "$RENEW_WORK/renew.csr" </dev/null; then
    log "ERROR: CSR generation failed — aborting renewal"
    RENEW_LAST_FAIL=$(date +%s)
    return 1
  fi

  # step sign IGNORES CSR extensions (applies its leaf template), so force the
  # intermediate's CA extensions via a JSON certificate template. The subject
  # MUST be in the template too — without it step signs an EMPTY subject, which
  # would break every already-issued leaf (verified live). $subject_tpl is
  # properly escaped JSON (jq-built) in the canonical RDN order — the renewed
  # subject is byte-identical to the generated one.
  cat > "$RENEW_WORK/ca.tpl" <<TPL
{
  "subject": $subject_tpl,
  "basicConstraints": { "isCA": true, "maxPathLen": 0 },
  "keyUsage": ["certSign", "crlSign"]
}
TPL

  if ! step certificate sign --template "$RENEW_WORK/ca.tpl" \
      "$RENEW_WORK/renew.csr" "$PKI_DIR/root_ca.crt" "$PKI_DIR/root_ca_key" \
      --not-after "${hours}h" --password-file "$BOOTSTRAP_PW" </dev/null \
      > "$RENEW_WORK/new_intermediate.crt"; then
    log "ERROR: signing the renewed intermediate failed — aborting renewal"
    RENEW_LAST_FAIL=$(date +%s)
    return 1
  fi

  # Never install a cert that does not chain to our root.
  if ! openssl verify -CAfile "$PKI_DIR/root_ca.crt" "$RENEW_WORK/new_intermediate.crt" >/dev/null; then
    log "ERROR: renewed intermediate does NOT chain to the root — refusing to replace"
    RENEW_LAST_FAIL=$(date +%s)
    return 1
  fi

  # Atomic replace (same filesystem), then SIGHUP so step-ca re-reads its cert.
  mv "$RENEW_WORK/new_intermediate.crt" "$PKI_DIR/intermediate_ca.crt"
  chmod 600 "$PKI_DIR/intermediate_ca.crt"
  # Re-mirror the renewed PUBLIC cert into the shared volume so consumers (the
  # RADIUS trust bundle) converge on the new intermediate immediately — the
  # sidecar's mtime watch rebuilds bundle.pem without a restart.
  cp "$PKI_DIR/intermediate_ca.crt" "$CFG_DIR/intermediate_ca.crt"
  chmod 644 "$CFG_DIR/intermediate_ca.crt"
  rm -f "$RENEW_TRIGGER"
  log "intermediate renewed — now valid until $(openssl x509 -in "$PKI_DIR/intermediate_ca.crt" -noout -enddate | cut -d= -f2)"
  kill -HUP "$STEPCA_PID" 2>/dev/null || true
  return 0
}

# --- 4. step-ca lifecycle + re-bootstrap --------------------------------------
# (Re)start step-ca in the background and record its PID. Used for the initial
# start AND to bring step-ca back up after a re-bootstrap wipe.
start_stepca() {
  step-ca "$CA_JSON" --password-file "$BOOTSTRAP_PW" &
  STEPCA_PID=$!
  log "step-ca started (pid $STEPCA_PID)"
}

# Re-bootstrap: regenerate the ENTIRE CA (root + intermediate) under a new name
# when the UNM API drops $REBOOTSTRAP_REQUEST into /data/ca (POST /ca/rebootstrap).
# DESTRUCTIVE. step-ca is stopped FIRST so it releases /pki and the Badger DB
# before they are wiped; admin-jwk.pem and ca.json live in /data/ca OUTSIDE /pki
# and survive, and the unm-admin JWK provisioner is stateless — so the UNM API
# can re-issue every client cert against the new CA the moment this is done.
# The request file may carry up to five `key=value` DN-field lines after the
# name (see dn_fields_from_request); the resolved set decides between template
# generation (custom subject DN, validate-before-swap) and the stock
# `step ca init` path (turnkey default).
REBOOTSTRAP_REQUEST="$CFG_DIR/rebootstrap-request"
REBOOTSTRAP_STATUS="$CFG_DIR/rebootstrap-status"

rebootstrap_ca() {
  local name="$1"
  # Defense-in-depth: re-bootstrap is REFUSED while the CA is externally
  # managed (imported-CA marker present). The API also refuses with 409
  # (Task 4); this guard catches a trigger file dropped straight on the
  # volume. The imported chain keeps serving — nothing is wiped.
  if [ -f "$IMPORT_MARKER" ]; then
    log "ERROR: re-bootstrap refused — imported-CA marker present (external chain); remove import mode first"
    echo "failed rebootstrap-refused-imported-ca" > "$REBOOTSTRAP_STATUS" 2>/dev/null || true
    rm -f "$REBOOTSTRAP_REQUEST"
    return 1
  fi
  if [ -z "$name" ]; then
    log "ERROR: re-bootstrap requested with an empty CA name — ignoring"
    echo "failed empty-name" > "$REBOOTSTRAP_STATUS" 2>/dev/null || true
    rm -f "$REBOOTSTRAP_REQUEST"
    return 1
  fi
  log "RE-BOOTSTRAP requested — regenerating the CA under name '$name'…"
  echo "running" > "$REBOOTSTRAP_STATUS" 2>/dev/null || true

  # 0. Resolve the DN fields. The request is authoritative when it carries any
  #    field key (the API writes the fully resolved set — an all-empty set is
  #    an explicit clear, not "inherit"); otherwise the persisted spec / env
  #    decide, so a legacy name-only request cannot wipe a custom DN.
  dn_fields_from_request || true
  resolve_dn_fields request spec env
  if [ "$DN_FIELDS_ACTIVE" = "1" ]; then
    log "custom CA subject DN active — regenerating via template (validate-before-swap)"
  fi

  # 1. Stop step-ca (graceful, then force) so it lets go of /pki + the DB.
  if [ -n "${STEPCA_PID:-}" ] && kill -0 "$STEPCA_PID" 2>/dev/null; then
    kill -TERM "$STEPCA_PID" 2>/dev/null || true
    local i=0
    while kill -0 "$STEPCA_PID" 2>/dev/null && [ "$i" -lt 20 ]; do sleep 0.5; i=$((i+1)); done
    kill -KILL "$STEPCA_PID" 2>/dev/null || true
    wait "$STEPCA_PID" 2>/dev/null || true
  fi

  # 2. Wipe the issuance DB (contents only — keep the dir + its permissions)
  #    and step's ephemeral-home certs/keys so init regenerates. /pki differs
  #    by path: the NATIVE path wipes it up front (stock behaviour); the
  #    TEMPLATE path keeps the old chain in place until the new one has been
  #    generated AND validated — validate-before-swap, so any failure leaves a
  #    working CA behind.
  if [ "$DN_FIELDS_ACTIVE" != "1" ]; then
    rm -f "$PKI_DIR/root_ca.crt" "$PKI_DIR/intermediate_ca.crt" "$PKI_DIR/intermediate_ca_key" "$PKI_DIR/root_ca_key" "$BOOTSTRAP_PW"
  fi
  if [ -d "$CFG_DIR/db" ]; then
    find "$CFG_DIR/db" -mindepth 1 -exec rm -rf {} + 2>/dev/null || true
  fi
  rm -f "$STEPPATH/certs/root_ca.crt" "$STEPPATH/certs/intermediate_ca.crt" "$STEPPATH/secrets/root_ca_key" "$STEPPATH/secrets/intermediate_ca_key" 2>/dev/null || true

  # 3. Regenerate under the new name (same non-interactive contract as first
  #    boot: --pki = keys + certs only, password file suppresses the tty prompt).
  mkdir -p /tmp/unm-ca-bootstrap
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$BOOTSTRAP_PW"
  chmod 600 "$BOOTSTRAP_PW"
  if [ "$DN_FIELDS_ACTIVE" = "1" ]; then
    # TEMPLATE PATH — validate-before-swap. The new PKI is generated in a
    # scratch dir INSIDE /pki (same filesystem ⇒ atomic mv; mode 700) and only
    # swapped in after chain + subject validation passed (inside
    # generate_ca_template). The old chain stays untouched until then.
    local work="$PKI_DIR/.rebootstrap-work" prev="$PKI_DIR/.pki-prev" f
    if generate_ca_template "$name" "$work"; then
      # Back up the old chain, then move the new one in.
      rm -rf "$prev"; mkdir -p "$prev"; chmod 700 "$prev"
      for f in root_ca.crt intermediate_ca.crt intermediate_ca_key root_ca_key; do
        if [ -f "$PKI_DIR/$f" ]; then mv "$PKI_DIR/$f" "$prev/$f"; fi
      done
      for f in root_ca.crt root_ca_key intermediate_ca.crt intermediate_ca_key; do
        if [ -f "$work/$f" ]; then mv "$work/$f" "$PKI_DIR/$f"; fi
      done
      # Native parity: every /pki file is 0600 (the stock path's cp preserves
      # step-ca's modes); the /data/ca mirrors below stay world-readable.
      chmod 600 "$PKI_DIR/root_ca_key" "$PKI_DIR/intermediate_ca_key"
      chmod 600 "$PKI_DIR/root_ca.crt" "$PKI_DIR/intermediate_ca.crt"
      # Old key material + scratch leftovers: shred, never plain rm.
      find "$prev" -type f -exec shred -u {} + 2>/dev/null || true
      rm -rf "$prev"
      find "$work" -type f -exec shred -u {} + 2>/dev/null || true
      rm -rf "$work"
      write_dn_spec "$name" || log "WARN: DN spec not persisted — a later /pki wipe would regenerate a name-only CA"
    else
      log "ERROR: template CA generation failed during re-bootstrap — the existing chain is kept"
      echo "failed template-generation" > "$REBOOTSTRAP_STATUS"
      rm -f "$REBOOTSTRAP_REQUEST"
      find "$work" -type f -exec shred -u {} + 2>/dev/null || true
      rm -rf "$work"
      start_stepca
      return 1
    fi
  else
    # NATIVE PATH — stock behaviour, verbatim.
    if ! step ca init --pki --name "$name" --dns unm-ca,localhost --password-file "$BOOTSTRAP_PW" >/dev/null 2>&1; then
      log "ERROR: 'step ca init' failed during re-bootstrap — the CA could not be regenerated"
      echo "failed step-ca-init" > "$REBOOTSTRAP_STATUS"
      rm -f "$REBOOTSTRAP_REQUEST"
      start_stepca
      return 1
    fi
    cp "$STEPPATH/certs/root_ca.crt" "$PKI_DIR/"
    cp "$STEPPATH/certs/intermediate_ca.crt" "$PKI_DIR/"
    cp "$STEPPATH/secrets/intermediate_ca_key" "$PKI_DIR/"
    if [ -f "$STEPPATH/secrets/root_ca_key" ]; then
      cp "$STEPPATH/secrets/root_ca_key" "$PKI_DIR/"
      chmod 600 "$PKI_DIR/root_ca_key"
    fi
    # Stock path: clear any stale spec — a leftover would resurrect a custom
    # DN on a later wipe-and-regenerate even though the admin cleared fields.
    rm -f "$DN_SPEC"
  fi

  # 4. Re-mirror the PUBLIC certs into the shared volume (root + intermediate)
  #    so the UNM API + the RADIUS trust bundle converge on the new chain.
  cp "$PKI_DIR/root_ca.crt" "$CFG_DIR/root_ca.crt"
  chmod 644 "$CFG_DIR/root_ca.crt"
  cp "$PKI_DIR/intermediate_ca.crt" "$CFG_DIR/intermediate_ca.crt"
  chmod 644 "$CFG_DIR/intermediate_ca.crt"

  # 5. Bring step-ca back up on the new authority, then health-check it before
  #    reporting done (the API re-issues client certs immediately after).
  start_stepca
  sleep 1
  local h=0
  while [ "$h" -lt 30 ]; do
    if step ca health --ca-url https://localhost:9000 --root "$PKI_DIR/root_ca.crt" 2>/dev/null | grep -q '^ok'; then
      break
    fi
    sleep 1
    h=$((h+1))
  done

  rm -f "$REBOOTSTRAP_REQUEST"
  echo "done" > "$REBOOTSTRAP_STATUS"
  log "RE-BOOTSTRAP complete — new root fingerprint: $(openssl x509 -in "$PKI_DIR/root_ca.crt" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 2>/dev/null || echo '?')"
  return 0
}

# --- 5. Run step-ca + config/renewal watch ------------------------------------
start_stepca

shutdown() {
  log "shutting down — forwarding SIGTERM to step-ca ($STEPCA_PID)"
  kill -TERM "$STEPCA_PID" 2>/dev/null || true
  wait "$STEPCA_PID" 2>/dev/null || true
  exit 0
}
trap shutdown TERM INT

LAST_MTIME=$(stat -c %Y "$CA_JSON")
while kill -0 "$STEPCA_PID" 2>/dev/null; do
  sleep 2

  # External chain import check. Runs BEFORE the re-bootstrap check — a
  # pending import replaces the whole chain, and re-bootstrap is refused
  # outright once the imported-CA marker exists (guard in rebootstrap_ca),
  # so the import must not be overtaken. import_chain restarts step-ca and
  # updates STEPCA_PID, so the loop condition stays true across the wipe
  # (same idiom as the re-bootstrap branch below). Cooldown mirrors the
  # renewal check: a transient failure stamps IMPORT_LAST_FAIL inside
  # import_chain and KEEPS the request for retry; done / failed-validation
  # remove it.
  if [ -f "$IMPORT_REQUEST" ]; then
    NOW=$(date +%s)
    if [ $((NOW - IMPORT_LAST_FAIL)) -ge "$IMPORT_COOLDOWN" ]; then
      import_chain || true
      continue
    fi
  fi

  # Re-bootstrap check (destructive CA regeneration under a new name). Runs
  # BEFORE the renewal check — a re-bootstrap replaces the whole chain, so the
  # renewal is moot this iteration. rebootstrap_ca restarts step-ca and updates
  # STEPCA_PID, so the loop condition below stays true across the wipe.
  if [ -f "$REBOOTSTRAP_REQUEST" ]; then
    RB_NAME=$(head -1 "$REBOOTSTRAP_REQUEST" 2>/dev/null | tr -d '\r' || true)
    rebootstrap_ca "$RB_NAME" || true
    continue
  fi

  MTIME=$(stat -c %Y "$CA_JSON" 2>/dev/null) || continue
  if [ "$MTIME" != "$LAST_MTIME" ]; then
    LAST_MTIME=$MTIME
    log "ca.json changed — SIGHUP step-ca to reload"
    kill -HUP "$STEPCA_PID"
  fi

  # Renewal check (cheap): manual trigger file, or intermediate expires <90d.
  # A failed attempt sets RENEW_LAST_FAIL; the cooldown prevents a hot retry
  # loop while the failure persists (the trigger file stays until success).
  NOW=$(date +%s)
  if [ $((NOW - RENEW_LAST_FAIL)) -ge "$RENEW_COOLDOWN" ]; then
    if [ -f "$RENEW_TRIGGER" ]; then
      renew_intermediate "manual trigger from the UNM API" || true
    elif ! openssl x509 -in "$PKI_DIR/intermediate_ca.crt" -noout -checkend $((90 * 86400)) >/dev/null 2>&1; then
      renew_intermediate "intermediate expires within 90 days" || true
    fi
  fi
done
