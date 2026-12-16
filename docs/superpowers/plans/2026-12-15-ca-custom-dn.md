# Customizable CA Subject DN — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:test-driven-development for every code task. Steps use checkbox (`- [ ]`) syntax for tracking. Execution mode: **native** (this session, per user directive 2026-12-15: "Start with the full implementation … If you are ready and all test are green, commit, push, the PR").

**Goal:** Let admins customize the CA's own root + intermediate certificate subject (organization, organizational unit, country, state/province, locality) beyond the existing `caName`, with the DN preserved across intermediate renewal and re-bootstrap — while a default install with no customization behaves exactly as today.

**Architecture:** Five new string settings (`caOrganization`, `caOrganizationalUnit`, `caCountry`, `caProvince`, `caLocality`) follow the `caName` descriptor pattern. The API validates + persists them and extends the re-bootstrap trigger file (line 1 = name, lines 2+ = `key=value`). The CA entrypoint gains a persisted DN spec (`/data/ca/ca-dn-spec.json`, public metadata only), a `step certificate create --template` generation path, validate-before-swap re-bootstrap, and a renewal path that rebuilds the subject from the live certificate via `step certificate inspect --format json` + jq mapping (probe-proven contract, see Global Constraints). Webapp: five inputs in the CA tab beside the CA name; OpenAPI + docs updated.

**Tech Stack:** TypeScript (Express API, jest), React + react-query (webapp, vitest), bash + jq 1.8.1 (CA entrypoint), step-ca/step CLI 0.30.2, docker compose (devvm second-stack E2E).

**Spec:** `docs/superpowers/specs/2026-12-14-ca-import-and-dn-templates-design.md` — §4.4 (custom DN fields for the CA's own root/intermediate subject) and §9 PR-B (custom-fields half; the per-client template pool stays out of scope and remains an §8 open item).

## Global Constraints

- **Turnkey guarantee (user, verbatim):** "we do not break anything if an admin does not want to use this customization feature" — fresh install, no import, no fields ⇒ the native `step ca init --pki --name "${UNM_CA_NAME:-UNM CA}"` path runs unchanged: same subjects, same validity, same extensions, same key algorithm.
- **Key safety:** private keys never leave the CA container; `/data/ca` carries only keyless files (request/status/marker/**spec**). The DN spec holds public DN metadata only. The API never mounts `/pki`; identity reads mirrored public certs only.
- **Field validation mirrors `caName`:** reject `/[\x22\x24\x5C\x60\x00-\x1F\x7F]/` (double quote, `$`, backslash, backtick, control chars, DEL). maxLengths: organization 64, organizationalUnit 64, country 3, province 64, locality 64. Empty string = unset/omit.
- **step 0.30.2 template facts (probed 2026-12-15, `smallstep/step-ca:0.30.2`):** usable subject keys = `commonName` (**scalar string** — arrays fail: `nameAlias.commonName of type string`), `country`, `province`, `locality`, `organization`, `organizationalUnit`, `streetAddress` (**arrays**). Rejected: `postalCode`, `domainComponent`, `userId`, `emailAddress` (interactive TTY hang), `serialNumber` (array → unmarshal error). `--template` is incompatible with `--profile`; signing a child needs `--ca.crt --ca-key --ca-password-file`; `--not-after 87600h` matches the native ~10y validity.
- **Renewal contract (probe-proven):** rebuild the subject from `step certificate inspect --format json` `.subject` by mapping snake_case → camelCase (`common_name`→`commonName` **unwrapped to `[0]` scalar**, `country`/`locality`/`province`/`organization`/`organizational_unit`→`organizationalUnit`/`street_address`→`streetAddress` arrays); unknown subject keys or multi-valued `common_name` ⇒ **abort renewal** (log ERROR, fail, never issue a mismatched subject). CSR subject is a formality — the template subject wins (proven).
- **Regeneration precedence:** request field lines (present ⇒ authoritative, empty = clear) > `/data/ca/ca-dn-spec.json` `.fields` > `UNM_CA_*` env > native. Renewal source of truth = the **live certificate**, never the spec.
- **Validate-before-swap (re-bootstrap with fields):** generate into a scratch dir (mode 700, shredded after), verify chain + expected subjects, back up old `/pki` contents, swap, restore backup on any failure. Never fall through to `step ca init` when fields are active.
- **Trigger format v2:** line 1 = plain caName (old entrypoints read `head -1` — backward compatible); lines 2+ = `organization=…`, `organizationalUnit=…`, `country=…`, `province=…`, `locality=…` in that canonical order (new API always writes all five; old API writes none ⇒ entrypoint inherits from spec). Values may contain `=` (split on first `=` only); never newlines (control chars rejected).
- **Git hygiene (user):** stage files explicitly by path — never `git add -A`; commit per task; push + PR only when everything is green (pre-authorized). PR via GitHub REST (`gh` auth is broken here); token via env only.
- Repo facts: entrypoint is `#!/bin/bash` (bash 5.x in image), jq 1.8.1 present in CA image; api tests = jest (`npm test` in `api/`), webapp = vitest (`npm test` in `webapp/`) + `tsc && vite build`; devvm second stack uses project-isolated names so image tags/volumes never collide with the live `unifiednetworkmanager` project.

## Review Focus

1. **Env-only configuration + UI re-bootstrap wipes attributes.** Admin sets `UNM_CA_ORGANIZATION` in `.env` (CA container sees it, API container historically did not) → CA tab dialog pre-fills empty → re-bootstrap sends empty fields → customization destroyed. *Pinned by:* Task 4 (api-service env passthrough) + Task 3 inheritance test (body without field keys ⇒ inherit) + Task 9 Stack-B env flow.
2. **Renewal of a cert whose subject carries an unsupported RDN type** (e.g. `serialNumber` on an imported chain) must abort cleanly with a log line — never issue a subject-mismatched cert. *Pinned by:* Task 7 harness jq-fixture asserts (guard expression vs fixtures) + Task 8 guard code.
3. **`/pki` volume loss with `/data/ca` intact** (container recreation, restore-from-backup) must regenerate the custom DN from the persisted spec, not fall back to native. *Pinned by:* Task 9 Stack-B wipe-and-restart check.
4. **Old API (name-only request) against new entrypoint** must keep the custom attributes (spec inheritance) — rolling upgrades must not silently strip DNs. *Pinned by:* Task 9 legacy-request check.
5. **Template path diverges from native** in validity, extensions, or key algorithm → subtle chain/RADIUS breakage for everyone. *Pinned by:* Task 7 live-baseline capture + Task 9 Stack A/B parity asserts (pathlen, ECDSA P-256, extension set, validity ±60 s).

---

### Task 1: Settings descriptors

**Files:**
- Modify: `api/src/systemSettings.ts` (Certificate Authority category, directly after the `caName` descriptor ~line 1735)
- Test: `api/src/systemSettings.caDn.test.ts` (create; follow the pattern of `api/src/systemSettings.trustedCaPem.test.ts`)

**Interfaces:**
- Produces: setting keys `caOrganization`, `caOrganizationalUnit`, `caCountry`, `caProvince`, `caLocality` (type `string`, `category: 'Certificate Authority'`, `default: ''`, envVars `UNM_CA_ORGANIZATION`, `UNM_CA_ORGANIZATIONAL_UNIT`, `UNM_CA_COUNTRY`, `UNM_CA_PROVINCE`, `UNM_CA_LOCALITY`, maxLengths 64/64/3/64/64, each with `validate` rejecting the forbidden-character class and over-length values). Labels: "CA organization (O)", "CA organizational unit (OU)", "CA country (C)", "CA state/province (ST)", "CA locality (L)". No `onChange` hook (like `caName` — fields apply only at generation/re-bootstrap). Help text per field: one sentence + "applied on re-bootstrap; empty = omit".

- [ ] **Step 1: Write the failing test** — for each of the 5 keys: descriptor exists, category/default/envVar/maxLength exact; `validate('')` passes; `validate('Kirgus Bande')` passes; `validate('a"b')`, `validate('a$b')`, `validate('a\\b')`, `validate('a`b')`, `validate('a\u0001b')` throw; country `validate('DEU')` passes / `validate('DEUT')` throws. Plus: no existing descriptor changed (count/keys snapshot of the CA category).
- [ ] **Step 2: Run** `cd api && npx jest systemSettings.caDn` — expect FAIL (descriptors missing).
- [ ] **Step 3: Implement** the 5 descriptors. If the test needs the descriptor registry and it is not exported, export it additively (do not restructure).
- [ ] **Step 4: Run** test → PASS; then `npx jest systemSettings` (all settings tests) → PASS.
- [ ] **Step 5: Commit** `git add api/src/systemSettings.ts api/src/systemSettings.caDn.test.ts && git commit -m "feat(settings): add CA subject DN field settings"`

### Task 2: DN field module (`dnSpec.ts`)

**Files:**
- Create: `api/src/ca/dnSpec.ts`
- Test: `api/src/ca/dnSpec.test.ts`

**Interfaces:**
- Consumes: nothing (pure module — no imports outside TypeScript stdlib; mirrors `chainImport.ts`'s pure-helper style).
- Produces:
  ```ts
  export interface CaDnFields { organization: string; organizationalUnit: string; country: string; province: string; locality: string; }
  export const CA_DN_FIELD_KEYS = ['organization','organizationalUnit','country','province','locality'] as const;
  export const CA_DN_FIELD_MAX_LENGTHS: Record<keyof CaDnFields, number>; // 64/64/3/64/64
  export const CA_DN_FORBIDDEN_RE: RegExp; // /[\x22\x24\x5C\x60\x00-\x1F\x7F]/
  export function validateCaDnFieldValue(key: keyof CaDnFields, value: string): string | null; // null = ok
  export function parseRebootstrapBody(body: Record<string, unknown>): { caName: string; fields: CaDnFields | null; errors: string[] };
  // fields === null ⇔ body carried NONE of the five setting-derived keys (caOrganization etc.) ⇒ inherit effective settings.
  // Any present key (even '') ⇒ fields object; missing individual keys default ''. Non-string field value ⇒ error.
  // caName rules unchanged from the current inline route logic (required, 1–128, forbidden chars).
  export function buildRebootstrapRequestPayload(caName: string, fields: CaDnFields): string;
  // line 1 = caName, then the five `key=value` lines in CA_DN_FIELD_KEYS order, '\n'-joined, NO trailing newline.
  export function parseRebootstrapRequestPayload(text: string): { caName: string; fields: CaDnFields | null };
  // Mirror of the entrypoint parser: caName = first line (CR stripped); a field line = one starting `key=`;
  // value = everything after the FIRST '='; lines without any of the five keys ignored; fields=null when no field lines.
  ```

- [ ] **Step 1: Write the failing test** — validation: empty ok; each forbidden class rejected; per-key maxLength boundary (country `'DEU'` ok / `'DEUT'` error; org 64 ok / 65 error). `parseRebootstrapBody`: `{}` → error (caName); `{caName:'X'}` → fields null; `{caName:'X', caOrganization:'O', caCountry:'DE'}` → fields `{organization:'O', organizationalUnit:'', country:'DE', province:'', locality:''}`; `{caName:'X', caOrganization:5}` → error; forbidden char in any field → error naming the field. `buildRebootstrapRequestPayload`: exact string for known input (golden: `"My CA\norganization=Kirgus Bande\norganizationalUnit=\ncountry=DE\nprovince=Bayern\nlocality=Kaiserslautern"`); value containing `=` preserved (`organization=A=B`). Round-trip: `parseRebootstrapRequestPayload(build(...))` deep-equals inputs (incl. `=`-containing and empty-field cases); name-only text → fields null; CRLF text → CR stripped.
- [ ] **Step 2: Run** `npx jest dnSpec` → FAIL.
- [ ] **Step 3: Implement** `dnSpec.ts`.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `git add api/src/ca/dnSpec.ts api/src/ca/dnSpec.test.ts && git commit -m "feat(ca): DN field validation + rebootstrap request payload module"`

### Task 3: Route wiring (identity + rebootstrap)

**Files:**
- Modify: `api/src/routes/ca.ts` — `GET /ca/identity` (~line 110-120) and `POST /ca/rebootstrap` (~line 738-879)
- Test: `api/src/routes/ca.rebootstrap.test.ts` (create; follow `api/src/routes/diagnostics.permissions.test.ts` mock style — inspect it FIRST; if its auth-mock scaffolding does not transfer cleanly, fall back to covering the identity-route extension only and record the deviation in the PR — entrypoint-side behavior is pinned by Task 9 E2E either way)

**Interfaces:**
- Consumes: `dnSpec.ts` exports (Task 2); `getEffectiveValues`, `updateSetting` (existing).
- Produces:
  - `GET /ca/identity` response `configured` = `{ caName, caOrganization, caOrganizationalUnit, caCountry, caProvince, caLocality }` (each `String(values.<key> ?? '')`).
  - `POST /ca/rebootstrap` accepts optional body fields `caOrganization`, `caOrganizationalUnit`, `caCountry`, `caProvince`, `caLocality` (strings). Flow: `parseRebootstrapBody` → 400 `{error: errors.join('; ')}` on any error (trigger NOT written); fields null ⇒ inherit from current effective values; persist via `updateSetting` for caName + all five fields (same error handling as today's caName persistence); write trigger with `buildRebootstrapRequestPayload(caName, fields)`; polling/reissue/response unchanged.

- [ ] **Step 1: Write the failing test** — (a) body without field keys → trigger payload contains the five lines seeded from effective values; (b) body with all five → payload carries them and `updateSetting` called for each + caName; (c) forbidden char → 400, no trigger write, no updateSetting; (d) `GET /ca/identity` → `configured` has all six keys.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** route changes (import from `../ca/dnSpec`).
- [ ] **Step 4: Run** → PASS; run `npx jest ca` (all CA-related API tests) → PASS.
- [ ] **Step 5: Commit** `git add api/src/routes/ca.ts api/src/routes/ca.rebootstrap.test.ts && git commit -m "feat(api): carry CA DN fields through identity and rebootstrap routes"`

### Task 4: Compose env passthrough

**Files:**
- Modify: `docker-compose.yml` (unm-ca service env after `UNM_CA_NAME` ~line 49; api service environment block) and `docker-compose.dev.yml` (unm-ca ~line 106; api env block ~line 168+)

**Interfaces:**
- Produces: both compose files pass `UNM_CA_ORGANIZATION`, `UNM_CA_ORGANIZATIONAL_UNIT`, `UNM_CA_COUNTRY`, `UNM_CA_PROVINCE`, `UNM_CA_LOCALITY` (as `${VAR:-}`) to `unm-ca`, AND `UNM_CA_NAME` + the same five to `api` (fixes the existing env-gap class: the API's `configured.*` / settings env defaults then reflect `.env`, so the CA-tab dialog pre-fills correctly and re-bootstrap cannot wipe env-configured attributes — Review Focus 1).

- [ ] **Step 1: Edit** both files, mirroring the existing `- UNM_CA_NAME=${UNM_CA_NAME:-}` style + a one-line comment ("CA subject DN customization — see docs/RADIUS-EAP-TLS.md").
- [ ] **Step 2: Verify** YAML parses: `python3 -c "import yaml,sys; [yaml.safe_load(open(f)) for f in ['docker-compose.yml','docker-compose.dev.yml']]; print('YAML_OK')"`.
- [ ] **Step 3: Commit** `git add docker-compose.yml docker-compose.dev.yml && git commit -m "chore(compose): pass CA subject DN env vars to unm-ca and api"`

### Task 5: Webapp — CA tab inputs

**Files:**
- Modify: `webapp/src/api/client.ts` (`CaIdentityResponse.configured` ~line 3003-3012; `caRebootstrap` ~line 3063-3064)
- Modify: `webapp/src/pages/Radius.tsx` (CA card name-input area ~line 2840-2870; `doRebootstrap` ~line 2578-2606; confirm dialog ~line 3056-3096)

**Interfaces:**
- Consumes: extended `configured` from Task 3.
- Produces:
  ```ts
  export interface CaDnFields { organization: string; organizationalUnit: string; country: string; province: string; locality: string; }
  // client.ts: configured: { caName: string } & CaDnFields
  // caRebootstrap: (caName: string, fields: CaDnFields) => POST /ca/rebootstrap {caName, ...fields}
  ```
  Radius.tsx: five labeled inputs (labels exactly "Organization (O)", "Organizational unit (OU)", "Country (C)", "State / province (ST)", "Locality (L)") in a grid under the CA-name input; per-field `useState<string | null>(null)` seeding pattern identical to `caName` (null = not edited → show `identityQuery.data?.configured.<key> ?? ''`); a hint line "Applied on re-bootstrap — empty omits the attribute."; `doRebootstrap` collects all five trimmed and passes them; confirm dialog gains one line listing non-empty attributes (e.g. `Subject attributes: O=Kirgus Bande, C=DE`) when any are set.

- [ ] **Step 1: Implement** client.ts + Radius.tsx changes.
- [ ] **Step 2: Verify** `cd webapp && npx tsc --noEmit` → clean; `npx vitest run` → all existing tests PASS.
- [ ] **Step 3: Commit** `git add webapp/src/api/client.ts webapp/src/pages/Radius.tsx && git commit -m "feat(webapp): CA subject attribute inputs in the CA tab"`

### Task 6: OpenAPI + product docs

**Files:**
- Modify: `openapi/unified-network-manager.openapi.yaml` (`GET /ca/identity` response `configured` ~line 11155-11160; `POST /ca/rebootstrap` requestBody ~line 11192-11210 + its 400 description)
- Modify: `docs/RADIUS-EAP-TLS.md` (new section "Customizing the CA subject"); `docs/DEPLOYMENT.md` **iff** it documents `UNM_CA_NAME` (grep first)

**Interfaces:**
- OpenAPI: `configured` gains the five string properties (descriptions "…system setting; empty = attribute omitted"); rebootstrap requestBody gains the five optional string properties (maxLength 64/64/3/64/64, forbidden-character note) and `required: [caName]` stays; 400 description updated to mention field validation.
- Docs section content: what the five fields do; where they apply (fresh generation + re-bootstrap; renewal preserves the live DN automatically); env vars ↔ settings table; precedence (request > spec > env > native); turnkey guarantee; `/data/ca/ca-dn-spec.json` is public metadata; legacy-API compatibility note.

- [ ] **Step 1: Edit** OpenAPI; run the spec test (`ls api/src | grep -i openapi` → run it, e.g. `npx jest openapi`) → PASS.
- [ ] **Step 2: Edit** docs; grep-verify every env var name matches the descriptors.
- [ ] **Step 3: Commit** `git add openapi/unified-network-manager.openapi.yaml docs/RADIUS-EAP-TLS.md [docs/DEPLOYMENT.md] && git commit -m "docs(ca): CA subject customization — OpenAPI + RADIUS-EAP-TLS"`

### Task 7: Second-stack harness + live-baseline capture (read-only)

**Files:**
- Create (scratch, NOT committed): `/opt/data/profiles/unm-dev/cache/scratch/ca-dn-harness.sh` (+ fixture files), scp'd to devvm `/tmp/`

**Interfaces:**
- Consumes: devvm docker; worktree code via `docker compose -p ca-dn-a|ca-dn-b -f docker-compose.dev.yml build/up` (project-isolated tags `ca-dn-a-unm-ca` etc. — never touches the live `unifiednetworkmanager` project).
- Produces harness checks:
  - **jq-fixture asserts (inside the CA image, jq 1.8.1):** the renewal guard/mapping jq expressions from Task 8 against fixtures — clean 6-RDN subject → mapping output has scalar `commonName` + array RDNs; `serialNumber`/`distinguished_id` fixture → guard non-empty (abort); multi-CN fixture → abort signal. (Pins Review Focus 2.)
  - **Stack A (native):** bootstrap from empty volumes, no `UNM_CA_*` env → log shows the native `step ca init` path; NO `ca-dn-spec.json`; root+intermediate subjects `CN=UNM CA Root CA`/`O=UNM CA` (+ `CN=UNM CA Intermediate CA`); healthcheck ok; **parity vs live baseline**: captured NOW (read-only `docker exec` inspect of the live devvm stack) — root pathlen, extension sets, key algorithm (ECDSA P-256), validity span ±60 s. Renewal: `docker exec unm-ca touch /data/ca/renew-trigger` → notAfter changes, subject byte-identical, `openssl verify` under root ok.
  - **Stack B (custom):** `.env` with `UNM_CA_NAME=Kirgus Bande CA` + `UNM_CA_ORGANIZATION=Kirgus Bande`, `UNM_CA_ORGANIZATIONAL_UNIT=IT`, `UNM_CA_COUNTRY=DE`, `UNM_CA_PROVINCE=Bayern`, `UNM_CA_LOCALITY=Kaiserslautern` → template path; subjects `C=DE, ST=Bayern, L=Kaiserslautern, O=Kirgus Bande, OU=IT, CN=…Root CA` / `…Intermediate CA`; pathlen 1/0; spec file exists with the five fields; validity/key parity vs Stack A; renewal → subject byte-identical; **wipe test**: `rm /pki/{root_ca.crt,intermediate_ca.crt,intermediate_ca_key,root_ca_key,.bootstrap-password}` + `docker restart` → custom subjects return (spec wins, Review Focus 3); **legacy request**: `printf 'Kirgus Bande CA v2\n' > /data/ca/rebootstrap-request` → status done, CN changes, attributes preserved (Review Focus 4); **field-change request**: name + `organization=New Org` lines → `O=New Org` + spec updated.
  - **Teardown:** `docker compose -p ca-dn-X down -v --rmi local`, remove `.env` copies, assert zero residue (`docker ps -a`, `docker volume ls`, `docker images` filters empty).

- [ ] **Step 1:** Capture the live baseline (read-only inspect of devvm `unifiednetworkmanager-unm-ca-1`).
- [ ] **Step 2:** Write the harness script; dry-run its Stack A portion against **current-code** images later (after Task 8) — the harness itself is validated by Stack A passing on unchanged native behavior.
- [ ] **Step 3:** (No commit — scratch artifact; results recorded in the PR description.)

### Task 8: CA entrypoint — template generation, spec persistence, DN-preserving renewal

**Files:**
- Modify: `ca/entrypoint.sh` (generation path ~468-520; `renew_intermediate()` ~620-690; `rebootstrap_ca()` ~710-792; new DN-spec helpers near the rebootstrap section)

**Interfaces:**
- Consumes: trigger format v2 (Task 2 golden string); env vars (Task 4).
- Produces (bash):
  ```bash
  DN_SPEC="$CFG_DIR/ca-dn-spec.json"
  # spec shape: {"name":"…","fields":{"organization":"…","organizationalUnit":"…","country":"…","province":"…","locality":"…"},"updatedAt":"…"}
  dn_fields_from_request   # sets RB_ORG/RB_OU/RB_COUNTRY/RB_PROVINCE/RB_LOCALITY + RB_FIELDS_PRESENT; field lines read from `tail -n +2 "$REBOOTSTRAP_REQUEST"` ONLY (line 1 = caName verbatim; a caName that looks like `organization=...` must not double-parse); grep -m1 "^key=", value=${line#*=}, CR stripped
  dn_fields_from_spec      # same globals from $DN_SPEC via jq -r; rc=1 when absent/unparseable
  dn_fields_from_env       # same globals from UNM_CA_* env
  resolve_dn_fields <source…>  # first source yielding any non-empty field wins; sets DN_FIELDS_ACTIVE
  write_dn_spec <name>     # jq -n --arg … atomic write (tmp+mv), fields from globals
  build_dn_template <kind:root|intermediate> <name>   # jq: subject = non-empty fields (arrays) + commonName "<name> Root CA"|"<name> Intermediate CA"; basicConstraints isCA true maxPathLen 1|0; keyUsage [certSign,crlSign]
  generate_ca_template <name> <workdir>  # step certificate create root (→ workdir), then intermediate signed by it (--ca/--ca-key/--ca-password-file); openssl verify chain; inspect-subject assert; rc≠0 on any failure
  ```
  - **First boot (`need_pki` branch):** resolve spec → env; if active: `generate_ca_template` directly into `/pki` (nothing to protect), `write_dn_spec`, then the EXISTING mirror/perm code continues unchanged; else the native `step ca init` path verbatim.
  - **`renew_intermediate()`:** keep root-expiry guard + hours clamp + `openssl verify` + atomic mv + mirror + HUP. Replace sed O/CN extraction with: inspect JSON → unknown-key guard (`select(IN("common_name","country","locality","province","organization","organizational_unit","street_address") | not)`) → abort on non-empty; multi-CN guard (`.subject.common_name | length > 1`) → abort; mapping jq (probe4-proven: scalar `commonName` via `[0]`, arrays elsewhere, `street_address`→`streetAddress`); CSR `-subj "/CN=intermediate-renewal"` formality.
  - **`rebootstrap_ca()`:** parse name (arg, unchanged) + `dn_fields_from_request`; resolve request → spec → env. Fields active ⇒ **validate-before-swap**: stop step-ca (existing code), wipe DB + STEPPATH certs (existing), `generate_ca_template` into `$PKI_DIR/.rebootstrap-work` (mode 700; shred+rm after), on success back up existing `/pki` certs+keys into `$PKI_DIR/.pki-prev`, move new in (chmod 600/644 as today), `write_dn_spec`, mirror public certs (existing step 4), remove backup (shred — key material), `start_stepca` + health loop (existing step 5); on failure: restore backup if present, status `failed <detail>`, remove request, `start_stepca`, return 1. Fields inactive ⇒ existing native path verbatim.

- [ ] **Step 1:** Implement the helpers + generation branch + renewal mapping + rebootstrap branch (TDD proxy = Task 7 harness; `bash -n ca/entrypoint.sh` after every edit; if the repo CI runs shellcheck, run it via `docker run --rm -v $PWD:/mnt koalaman/shellcheck:stable ca/entrypoint.sh` on devvm).
- [ ] **Step 2:** Re-run Stack A (native unchanged — proves the turnkey guarantee) and Stack B (all custom checks) — both green.
- [ ] **Step 3: Commit** `git add ca/entrypoint.sh && git commit -m "feat(ca): template-based CA generation with DN spec persistence and DN-preserving renewal"`

### Task 9: Second-stack full run (regression + custom)

- [ ] **Step 1:** Stack A from scratch (fresh volumes): all native checks + baseline parity + renewal green.
- [ ] **Step 2:** Stack B from scratch: all custom checks (bootstrap subjects, spec, parity, renewal, wipe-regeneration, legacy request, field-change request) green.
- [ ] **Step 3:** Teardown + zero-residue assertion. Any red ⇒ stop, `skill_view(superpowers:systematic-debugging)`, Phase 1 before any fix.

### Task 10: Full validation

- [ ] **Step 1:** `cd api && npx tsc --noEmit && npx jest --passWithNoTests` → ALL PASS (full suite; report any pre-existing red by name).
- [ ] **Step 2:** `cd webapp && npx vitest run && npm run build` → ALL PASS.
- [ ] **Step 3:** `git status` clean; `git log --oneline origin/main..HEAD` shows only this feature's commits; no stray files staged.

### Task 11: Ship (pre-authorized: "commit, push, the PR" when green)

- [ ] **Step 1:** Push with retries (egress flaps): `git push -u origin feat/ca-custom-dn` (retry loop; plain retry on hang).
- [ ] **Step 2:** PR via GitHub REST (token from `/opt/data/.env` via env var only; split-string auth-scheme literal per the sanitizer quirk; retry loop): base `main`, title `feat(ca): customizable CA subject DN with DN-preserving renewal + re-bootstrap`, body: summary, probe evidence (Task/plan references), test matrix (jest/vitest counts), second-stack results (A native parity, B custom + wipe + legacy), docs list, scope note (per-client DN template pool remains a spec §8 open item), no breaking changes / turnkey preserved.
- [ ] **Step 3:** Verify PR state via `GET /pulls/<n>` (state=open, head ref, files count sane); report URL to user.
- [ ] **Step 4:** Cleanup: devvm `/tmp/dn-probe*.sh`, `/tmp/probe-dn*`; keep the hermes01 worktree until merge.

---

## Self-review notes (run per writing-plans)

- Spec coverage: §4.4 → Tasks 1-6 (settings, API, UI, docs); renewal/re-bootstrap preservation → Tasks 2-3, 8; turnkey guarantee → Tasks 7-9 (Stack A); trigger compatibility → Task 2 golden + Task 9 legacy check. Out of scope (stated in PR): per-client template pool (§4.1-4.3), enrollment UX (§8 open items).
- Type consistency: `CaDnFields` identical in dnSpec.ts / client.ts; setting keys ↔ request keys ↔ spec keys ↔ env vars mapped 1:1 in Task 1/2 tables; jq mapping keys pinned by Task 7 fixtures.
- Proportion: plan ≈ 1.6× spec length; code blocks limited to interfaces + golden values + probe-proven algorithms (the decisions an implementer cannot make alone).