# NPM Certificate Ingest — Implementation Plan

> **Execution status (2026-12-27):** All 7 tasks implemented, per-task reviewed and approved (zero Critical findings); final whole-branch review verdict: **ready to merge** (0 Critical / 0 Important / 4 Minor — Minors disclosed in the final report). The TDD checkboxes below were left unticked in this copy by the executor; the authoritative execution record is the SDD ledger `.superpowers/sdd/2026-12-27-npm-cert-ingest/progress.md` (worktree-local, git-ignored). Work is uncommitted, pending explicit user authorization.

**Goal:** Make the nginxproxymanager plugin report every certificate NPM manages (Let's Encrypt + custom) into UNM's generic Certificates page: full X.509 data (serial, SANs, subject/issuer DN, validity windows, signature algorithm), chain verdict, fingerprint audit trail, and expiry notifications — plus NPM metadata (`provider`, `nice_name`) behind an opt-in "Details" column that is hidden by default.

**Architecture:** The plugin's `/monitoring` handler gains certificate collection, gated on inventory-due polls (opnsense `wantsInventory` precedent). Certificates are parsed client-side from NPM's list API (`meta.certificate` leaf PEM + optional `meta.intermediate_certificate`) via the plugin SDK's `parseCertificate`/`validateChain` — one API call, no SNI probing of NPM's :443, works for certs not attached to any proxy host. Rows emit under the existing descriptor-free `certificates` inventory metric key; the telemetry worker upserts `certificates` + `certificate_history`; `GET /certificates` + the webapp page render. NPM certs are app-managed (LE re-keys ~every 60 days — routine; UNM never connects to the proxied domains), so they ingest in **observe mode**: fingerprint + history recorded, `trustedFingerprint` never seeded, no "key changed" criticals.

**Tech Stack:** TypeScript (Node 22), Express API + drizzle-orm/Postgres, React webapp (DataTable), plugin SDK workspace package, jest (plugin + SDK + API), vitest (webapp), openssl (test fixture generation).

**Spec:**
- Design record: `unm-plugin-development` skill → `references/npm-cert-ingest.md` (verified against NPM `develop` swagger + backend source, 2026-12-27).
- NPM wire shape (verified): `GET /api/nginx/certificates` (read scope `certificates.view`) returns per cert: `id` (number, stable across renewals AND `domain_names` edits), `provider` (`letsencrypt`|`custom`), `nice_name`, `domain_names[]`, `expires_on` (ISO), `meta.certificate` (leaf PEM), `meta.intermediate_certificate` (optional PEM), `meta.key_type`. Server-side `omissions()` strips `meta.certificate_key` + `meta.dns_provider_credentials` — private keys never cross the API. List failure/odd shapes must never wipe rows (ingest omits-key semantics).

**User decisions (2026-12-27, verbatim):**
1. **"Option B"** — additive per-row observe/no-TOFU flag for app-managed certs: expiry alerts + fingerprint history + renewal audit keep working; no false "key changed — strict pinning refuses" criticals on LE renewals.
2. **"Phase-2 NPM metadata (provider/nice_name) is in scope."**
3. **"Extend the column in certificates to optional show serila et cetera. This column can be hiddedn default."** → one hidden-by-default "Details" column (serial, SANs, provider, nice_name, subject, not-before, signature algorithm).

**Global Constraints:**
- SDK changes are **additive only** (new optional fields; no signature changes/removals — other plugins compile against the same dist).
- **No new npm dependencies** anywhere.
- **Never log** vendor `meta` blobs or certificate material; never request or store private keys (`certificates.manage` write scope is out — read-only `certificates.view` suffices; NPM strips keys server-side anyway).
- Certificate collection runs **only on inventory-due polls** (never on 30 s metric polls). List-call failure → **omit the `certificates` key entirely** (rows survive); present-but-empty list → authoritative wipe (existing ingest semantics — keep).
- Test runners: plugin/SDK/API jest; API jest `--maxWorkers=2`, webapp vitest `--maxWorkers=1` (8 GiB container cgroup).
- OpenAPI parity gate: `node validate-openapi.cjs` (repo root) must pass before any API commit (CI enforces it).
- Git hygiene (house rules): stage files **explicitly by path** (never `git add -A`); **commits and pushes only on explicit user authorization** — every "Commit" step below is a proposal awaiting the user's go-ahead.
- Migrations: this repo ships **no migration files**. Schema change = edit `api/src/db/schema.ts`; applied via `drizzle-kit push` (fresh boots: `api/src/schemaBootstrap.ts`; dev stack: host-side push — see `unm-dev-stack` skill).
- Work on a **new branch/worktree off `origin/main`** (per `superpowers:using-git-worktrees`). Never switch branches or clean in `/opt/data/UnifiedNetworkManager` — another session has unrelated dirty files there (`feat/gateway-groups-health`).

**Review focus (input classes most likely to break this feature):**
1. LE renewal (fingerprint change on an observe row) must NOT fire "Certificate changed" critical and must NOT set `trustedFingerprint` — pinned by Task 2 tests.
2. Cert-list call failure → key omitted, rows survive; empty list → rows wiped — pinned by Task 6 tests.
3. Missing/corrupt `meta.certificate` PEM → degraded expiry-only row (from `expires_on`), never drops the batch — pinned by Task 5 tests.
4. Non-object or oversized (`>8 KiB`) `meta` from a buggy plugin → stored as `NULL`, ingest never crashes — pinned by Task 2 tests.
5. Observe rows must still write `certificate_history` (renewal audit) and still fire expiry notifications (those key on `daysToExpiry`, not trust) — pinned by Task 2 tests + unchanged code paths.

---

## File Structure

| File | Action | Responsibility |
|---|---|---|
| `packages/plugin-sdk/src/certificates.ts` | Modify | `CertificateRow` += `pinning?: boolean`, `meta?: Record<string, unknown>` |
| `packages/plugin-sdk/src/certificates.test.ts` | Create | Additive-shape proof + JSON round-trip |
| `api/src/db/schema.ts` | Modify | `certificates.meta` nullable text column |
| `api/src/workers/telemetry.ts` | Modify | Observe-mode trust branch + meta passthrough in certificates ingest |
| `api/src/workers/telemetry.certificates.test.ts` | Create | Ingest tests (observe / pin / meta / history / notifications) |
| `api/src/routes/networks.ts` | Modify | `GET /certificates` returns parsed `meta` (mtls rows: `null`) |
| `openapi/unified-network-manager.openapi.yaml` | Modify | `CertificateRow` component += `meta` |
| `webapp/src/api/client.ts` | Modify | `CertificateRow` type += `meta` |
| `webapp/src/pages/Certificates.tsx` | Modify | Hidden-by-default "Details" column + intro text |
| `webapp/src/pages/Certificates.test.tsx` | Create | Cell-helper units + hidden-by-default render |
| `plugins/nginxproxymanager/src/client/npmClient.ts` | Modify | `NpmCertificate` wire type + `listCertificates()` |
| `plugins/nginxproxymanager/src/certificates.ts` | Create | NPM cert → `CertificateRow` mapper |
| `plugins/nginxproxymanager/src/certificates.test.ts` | Create | Mapper unit tests (openssl fixtures) |
| `plugins/nginxproxymanager/test-fixtures/{ca,leaf,selfsigned}.pem` | Create | Generated test certs (PEM only — no keys committed) |
| `plugins/nginxproxymanager/src/index.ts` | Modify | `/monitoring` certificate collection (inventory-gated, best-effort) |
| `plugins/nginxproxymanager/src/index.test.ts` | Modify | Wiring tests (present / absent / empty / failure) |
| `plugins/nginxproxymanager/src/pluginMeta.ts` | Modify | Version `0.1.0` → `0.2.0` |
| `plugins/nginxproxymanager/docs/README.md` | Modify | "Certificates" section |

---

## Task 1: SDK — observe flag + vendor meta on `CertificateRow`

**Files:**
- Modify: `packages/plugin-sdk/src/certificates.ts` (`CertificateRow` interface, ~line 106)
- Test: `packages/plugin-sdk/src/certificates.test.ts` (create)

**Interfaces (produced):**
```ts
// packages/plugin-sdk/src/certificates.ts — CertificateRow, two new OPTIONAL fields:
  /** false = observe-only: fingerprint + history are recorded, but the API never
   *  seeds or holds trustedFingerprint (app-managed certs re-key on renewal and
   *  UNM never connects to them). Absent or true = normal TOFU pinning. */
  pinning?: boolean;
  /** Vendor-supplied metadata for the Certificates page (e.g. NPM provider /
   *  nice_name). Stored as JSON by ingest; null when absent. Never key material. */
  meta?: Record<string, unknown>;
```

**Steps:**

- [ ] **Step 1: Write the failing test** — `packages/plugin-sdk/src/certificates.test.ts`:
```ts
/**
 * CertificateRow additive-contract tests — the observe flag (pinning) and
 * vendor meta must be optional, JSON-round-trippable, and must not break
 * existing row construction (other plugins compile against this dist).
 */
import type { CertificateRow } from './certificates';

const baseRow: CertificateRow = {
  name: 'https:443', type: 'https', host: 'fw.example.com', port: 443,
  cert: null, chain: [], valid: null, invalidReason: null,
  daysToExpiry: null, chainDaysToExpiry: null,
};

describe('CertificateRow observe flag + meta (additive)', () => {
  it('constructs with the new optional fields', () => {
    const row: CertificateRow = { ...baseRow, name: 'cert:7', pinning: false, meta: { provider: 'letsencrypt', nice_name: 'app' } };
    expect(row.pinning).toBe(false);
    expect(row.meta).toEqual({ provider: 'letsencrypt', nice_name: 'app' });
  });

  it('omitting the new fields still compiles (additive contract)', () => {
    expect(baseRow.pinning).toBeUndefined();
    expect(baseRow.meta).toBeUndefined();
  });

  it('survives JSON round-trip (plugin → API wire contract)', () => {
    const row: CertificateRow = { ...baseRow, pinning: false, meta: { provider: 'custom', nice_name: 'x' } };
    expect(JSON.parse(JSON.stringify(row))).toEqual(row);
  });
});
```

- [ ] **Step 2: Run test to verify it fails** — `cd packages/plugin-sdk && npx jest src/certificates.test.ts` → expected FAIL (ts-jest: `pinning`/`meta` do not exist on `CertificateRow`).

- [ ] **Step 3: Implement** — add the two fields + doc comments to `CertificateRow` exactly as shown under **Interfaces** above. No other changes to the SDK.

- [ ] **Step 4: Run test + build** — `npx jest src/certificates.test.ts` → PASS; then `npm test` (full SDK suite, no regressions) and `npm run build` (**mandatory** — plugins consume `dist/`, stale dist breaks Task 5/6 compilation).

- [ ] **Step 5: Commit (awaiting user authorization)** — `git add packages/plugin-sdk/src/certificates.ts packages/plugin-sdk/src/certificates.test.ts` → `feat(sdk): CertificateRow observe flag (pinning) + vendor meta`

---

## Task 2: API — `meta` column + observe-mode ingest

**Files:**
- Modify: `api/src/db/schema.ts` — `certificates` pgTable (~lines 1937–2010)
- Modify: `api/src/workers/telemetry.ts` — certificates ingest block (~lines 1716–1925)
- Test: `api/src/workers/telemetry.certificates.test.ts` (create)

**Interfaces (produced):**
- DB: `certificates.meta` — nullable `text`, JSON object string or `NULL`.
- Wire: ingest reads `r['pinning'] === false` → observe mode; `r['meta']` plain object serializing ≤ 8192 chars → stored, else `NULL`.
- Unchanged on purpose: history loop (keys on fingerprint), change-detection loop (skips when `trustedFingerprint` is null), expiry loop (keys on `daysToExpiry`), stale-wipe (per-poll authoritative delete when key present).

**Steps:**

- [ ] **Step 1: Write the failing tests** — `api/src/workers/telemetry.certificates.test.ts`, harness modeled on `api/src/workers/telemetry.statusHardening.test.ts` (same repo, read it first): `jest.mock('uuid', ...)`, `jest.mock('../db', () => ({ pool: { query: jest.fn() }, db, dbTelemetry: db }))` with `db.query.certificates.findMany` (prior rows), `db.query.devices.findFirst`, `db.insert` (chainable stub capturing `.values()` args for `schema.certificates` and `schema.certificateHistory`), `db.select`/`db.delete` stubs; mock `../notifications` (capture `emitNotification`), `../utils/pluginHttp` (`pluginAxios` returns the plugin `/monitoring` response), `../secretsProvider`, `../pluginSettings`. Drive the poll with the device in an inventory-due state (first poll for a fresh device is inventory-due; the worker sends `collectInventory` in the plugin request body — assert it). Test cases:

  1. **observe row never holds trust:** row `{ name: 'cert:7', type: 'https', host: 'npm.example.com', port: 443, fingerprint: 'SHA256:aaa', pinning: false, daysToExpiry: 60 }` → captured `certificates` values row has `fingerprint: 'SHA256:aaa'` and `trustedFingerprint: null`. Poll again with `fingerprint: 'SHA256:bbb'` (simulating an LE renewal) → `trustedFingerprint` still `null`, and `emitNotification` was **never** called with a title matching `/Certificate changed/`.
  2. **observe rows still write history:** both polls' fingerprints appear in captured `certificateHistory` insert values (renewal audit survives observe mode).
  3. **pin rows keep TOFU semantics:** row without `pinning` → first poll seeds `trustedFingerprint === fingerprint`; second poll with a changed fingerprint keeps the OLD `trustedFingerprint` and fires the `/Certificate changed/` notification (regression guard for the existing contract).
  4. **expiry notifications fire for observe rows:** observe row with `daysToExpiry: -1` → `emitNotification` called with title matching `/Certificate expired/` (proves the notification path is trust-independent).
  5. **meta round-trip:** row `meta: { provider: 'letsencrypt', nice_name: 'app' }` → captured values row `meta === '{"provider":"letsencrypt","nice_name":"app"}'`.
  6. **meta hardening:** `meta` values `['a']` (array), `'str'`, `null`, and an object whose `JSON.stringify` exceeds 8192 chars → all stored as `null`; ingest does not throw.

- [ ] **Step 2: Run tests to verify they fail** — `cd api && npx jest src/workers/telemetry.certificates.test.ts --maxWorkers=2` → expected FAIL (`trustedFingerprint` gets seeded for observe rows; `meta` not captured).

- [ ] **Step 3: Schema column** — in `api/src/db/schema.ts` `certificates` table, next to `serialNumber`/`chain`:
```ts
// Vendor-supplied metadata (JSON object; NULL when absent) — e.g. NPM
// provider/nice_name. Written verbatim by ingest (object, ≤8 KiB); never key material.
meta: text('meta'),
```

- [ ] **Step 4: Ingest changes** — in `api/src/workers/telemetry.ts` certificates block:
  - Before `values.push({...})` (~line 1750), add:
```ts
// Observe-only rows (app-managed certs, e.g. Nginx Proxy Manager): the
// fingerprint is stored for display + history, but trust is NEVER seeded —
// a renewal re-key is routine and UNM never connects to these certs.
const observeOnly = r['pinning'] === false;
let meta: string | null = null;
const metaRaw = r['meta'];
if (metaRaw && typeof metaRaw === 'object' && !Array.isArray(metaRaw)) {
  const serialized = JSON.stringify(metaRaw);
  if (serialized.length <= 8192) meta = serialized;
}
```
  - Trust lifecycle (~line 1745) becomes:
```ts
let trustedFingerprint: string | null = null;
if (observeOnly) {
  trustedFingerprint = null; // observe rows never hold trust
} else if (fingerprint) {
  trustedFingerprint = prev?.trustedFingerprint ?? fingerprint;
} else if (prev?.trustedFingerprint) {
  trustedFingerprint = prev.trustedFingerprint;
}
```
  - In the `values.push({...})` object add `meta,` (next to `serialNumber`). If the `values` array has an explicit element type, add `meta: string | null;` there too.
  - In the `db.insert(schema.certificates)...onConflictDoUpdate` `set` clause (~line 1790) add `meta: sql`excluded."meta"`,` (next to `serialNumber`).
  - **No changes** to the history loop, change-detection loop, expiry loop, or stale-wipe.

- [ ] **Step 5: Run tests to verify they pass** — `npx jest src/workers/telemetry.certificates.test.ts --maxWorkers=2` → PASS. Then `npx jest src/workers --maxWorkers=2` (no regressions in sibling worker tests).

- [ ] **Step 6: Apply column to dev DB** — dev stack running: `cd api && npx drizzle-kit push` (per `unm-dev-stack` skill). Fresh boots pick it up via `schemaBootstrap.ts` automatically.

- [ ] **Step 7: Commit (awaiting user authorization)** — `git add api/src/db/schema.ts api/src/workers/telemetry.ts api/src/workers/telemetry.certificates.test.ts` → `feat(api): certificates observe-mode ingest + vendor meta column`

---

## Task 3: API — route mapping + OpenAPI

**Files:**
- Modify: `api/src/routes/networks.ts` — `GET /certificates` device-row mapping (~line 1064, the `rows.map((r) => { ... return { ...r, sanNames, chain, fingerprintMismatch, ... } })`) and `mapCaLeafToCertRow` (~line 940)
- Modify: `openapi/unified-network-manager.openapi.yaml` — `CertificateRow` component (near the `serialNumber` property, ~line 16344)

**Rationale for no route unit test:** the repo has no `networks.test.ts` and no existing `/certificates` route-test harness; the change is a two-line boundary parse whose stored-shape contract is already pinned by Task 2's ingest tests. Verification = OpenAPI gate + `tsc` + dev-stack check (Task 7). (If the implementer finds a route harness worth reusing, adding one is welcome but not required.)

**Steps:**

- [ ] **Step 1: Route mapping** — in the device-row `rows.map` callback, before the `return`, add the boundary-narrowed parse (house rule: JSON columns narrow at the boundary):
```ts
// meta is a JSON object column or NULL — narrow at the boundary.
const meta = r.meta ? safeParseJson<unknown>(r.meta) : null;
```
and in the returned object add:
```ts
meta: meta && typeof meta === 'object' && !Array.isArray(meta) ? (meta as Record<string, unknown>) : null,
```
(`safeParseJson<T>(raw: string): T` is defined at `networks.ts:2732`.) In `mapCaLeafToCertRow` add `meta: null,` (mTLS/CA rows carry no vendor metadata).

- [ ] **Step 2: OpenAPI** — add to the `CertificateRow` component properties (do NOT add to `required`):
```yaml
        meta:
          type: ['object', 'null']
          additionalProperties: true
          description: 'Vendor-supplied metadata for display (e.g. NPM provider/nice_name); null when the reporting plugin sent none. Never key material.'
```

- [ ] **Step 3: Verify** — `node validate-openapi.cjs` (repo root) → must pass (CI parity gate); `cd api && npx tsc --noEmit` → clean.

- [ ] **Step 4: Commit (awaiting user authorization)** — `git add api/src/routes/networks.ts openapi/unified-network-manager.openapi.yaml` → `feat(api): expose certificates meta on GET /certificates`

---

## Task 4: Webapp — hidden-by-default "Details" column

**Files:**
- Modify: `webapp/src/api/client.ts` — `CertificateRow` type (~line 1175)
- Modify: `webapp/src/pages/Certificates.tsx` — columns array (~line 259), intro text (~line 371)
- Test: `webapp/src/pages/Certificates.test.tsx` (create; harness per an existing page test — read `webapp/src/pages/Devices.test.tsx` first for the api/query mocking pattern)

**Interfaces (produced):**
```ts
// client.ts — CertificateRow +=
  /** Vendor metadata from the reporting plugin (e.g. NPM provider/nice_name); null when absent. */
  meta?: Record<string, unknown> | null;

// Certificates.tsx — exported pure helpers (tested directly):
export function certDetailsLines(row: CertificateRow): Array<[string, string]>;
export function certDetailsExport(row: CertificateRow): string;
```

**Steps:**

- [ ] **Step 1: Write the failing tests** — `Certificates.test.tsx`:
  - `certDetailsLines`: NPM fixture row (`serialNumber: 'AB:CD'`, `sanNames: ['a.example.com','b.example.com','c.example.com','d.example.com']`, `meta: { provider: 'letsencrypt', nice_name: 'app' }`, `subject`, `notBefore`, `signatureAlgorithm`) → lines include `['Serial','AB:CD']`, SANs line `'a.example.com, b.example.com, c.example.com +1 more'`, `['Provider','letsencrypt']`, `['Nice name','app']`. SSH fixture row (no meta, no serial) → no `Provider`/`Serial` lines. Empty row → `[]`.
  - `certDetailsExport`: `Serial=AB:CD; Provider=letsencrypt` style join (`; `-separated `k=v`).
  - Component render: mock the page's query to resolve one fixture row (follow `Devices.test.tsx` harness) → `'Details'` header is **absent** from the document by default (DataTable `hiddenByDefault` + untouched prefs).

- [ ] **Step 2: Run tests to verify they fail** — `cd webapp && npx vitest run src/pages/Certificates.test.tsx --maxWorkers=1` → expected FAIL (helpers don't exist).

- [ ] **Step 3: Implement** —
  - `client.ts`: add `meta?: Record<string, unknown> | null;` + doc comment to `CertificateRow`.
  - `Certificates.tsx`: add module-level helpers:
```tsx
export function certDetailsLines(row: CertificateRow): Array<[string, string]> {
  const meta = row.meta && typeof row.meta === 'object' && !Array.isArray(row.meta) ? row.meta : {};
  const lines: Array<[string, string]> = [];
  if (row.serialNumber) lines.push(['Serial', row.serialNumber]);
  if (row.sanNames && row.sanNames.length > 0) {
    lines.push(['SANs', row.sanNames.slice(0, 3).join(', ') + (row.sanNames.length > 3 ? ` +${row.sanNames.length - 3} more` : '')]);
  }
  if (typeof meta['provider'] === 'string' && meta['provider']) lines.push(['Provider', meta['provider']]);
  if (typeof meta['nice_name'] === 'string' && meta['nice_name']) lines.push(['Nice name', meta['nice_name']]);
  if (row.subject) lines.push(['Subject', row.subject]);
  if (row.notBefore) lines.push(['Not before', row.notBefore]);
  if (row.signatureAlgorithm) lines.push(['Signature', row.signatureAlgorithm]);
  return lines;
}

export function certDetailsExport(row: CertificateRow): string {
  return certDetailsLines(row).map(([k, v]) => `${k}=${v}`).join('; ');
}
```
  - New column — insert after the **Fingerprint** column, before **Collected** (match the file's existing `DataTableColumn` shape: `header`/`key`/`width`/`exportValue`/`render`):
```tsx
{
  header: 'Details',
  key: 'details',
  width: 240,
  hiddenByDefault: true,
  exportValue: certDetailsExport,
  render: (row) => {
    const lines = certDetailsLines(row);
    if (lines.length === 0) return <span className="text-muted-foreground">{orDash('—')}</span>;
    return (
      <div className="flex flex-col gap-0.5 text-xs">
        {lines.map(([k, v]) => (
          <div key={k} className="truncate" title={v}>
            <span className="text-muted-foreground">{k}:</span> <span className="font-mono">{v}</span>
          </div>
        ))}
      </div>
    );
  },
},
```
(Use the file's existing empty-cell convention — check how other columns render `orDash` and match it exactly.)
  - Intro text (~line 371): after "…collected per inventory poll." append: "Application-managed certificates (e.g. Nginx Proxy Manager) ingest in observe mode — expiry + fingerprint audit without pinning alerts."

- [ ] **Step 4: Run tests to verify they pass** — `npx vitest run src/pages/Certificates.test.tsx --maxWorkers=1` → PASS; then the webapp typecheck/build step used by CI.

- [ ] **Step 5: Commit (awaiting user authorization)** — `git add webapp/src/api/client.ts webapp/src/pages/Certificates.tsx webapp/src/pages/Certificates.test.tsx` → `feat(webapp): certificates Details column (hidden by default) + NPM meta`

---

## Task 5: Plugin — NPM client method + certificate mapper

**Files:**
- Modify: `plugins/nginxproxymanager/src/client/npmClient.ts` (interface `NpmClient` ~line 25 + implementation)
- Create: `plugins/nginxproxymanager/src/certificates.ts`
- Test: `plugins/nginxproxymanager/src/certificates.test.ts`
- Create: `plugins/nginxproxymanager/test-fixtures/{ca,leaf,selfsigned}.pem`

**Interfaces (produced):**
```ts
// npmClient.ts
export interface NpmCertificateMeta {
  certificate?: string;                  // leaf PEM
  intermediate_certificate?: string;     // optional PEM
  key_type?: string;
  dns_challenge?: string;
  letsencrypt_certificate?: Record<string, unknown>;
  propagation_seconds?: number;
}
export interface NpmCertificate {
  id: number;
  created_on?: string;
  modified_on?: string;
  owner_user_id?: number;
  provider?: string;                     // 'letsencrypt' | 'custom'
  nice_name?: string;
  domain_names?: string[];
  expires_on?: string;                   // ISO
  meta?: NpmCertificateMeta;
}
// NpmClient interface += 
listCertificates(): Promise<NpmCertificate[]>;
// Non-array 200 body → throw NpmClientError('unexpected certificate list response shape')
// (a 200 with an odd shape must NOT masquerade as "0 certs" — that would wipe rows).

// certificates.ts
export function mapNpmCertificates(certs: NpmCertificate[], opts: { host: string; now?: Date }): CertificateRow[];
```

**Verified SDK facts the mapper relies on** (`packages/plugin-sdk/src/certificates.ts`):
- `parseCertificate(input: Buffer | string): CertificateInfo` — throws on unparseable input.
- `RawCertificate = CertificateInfo & { _raw?: Buffer }`; `validateChain(leaf: RawCertificate, chain: RawCertificate[], probedHost: string, now: Date = new Date()): { valid: boolean; reason: string | null }` — real signature verification; SAN-match against `probedHost` was intentionally removed upstream (pass the primary domain; it is informational).
- Fingerprint convention (line ~506): `` `SHA256:${crypto.createHash('sha256').update(leafRaw).digest('base64').replace(/=+$/, '')}` ``.
- `daysUntil` is SDK-internal — the mapper implements its own (integer days, floor).

**Steps:**

- [ ] **Step 1: Generate test fixtures** (exact commands; commit PEMs only, delete keys/CSRs):
```bash
cd plugins/nginxproxymanager && mkdir -p test-fixtures
openssl req -x509 -newkey rsa:2048 -nodes -keyout test-fixtures/ca.key -out test-fixtures/ca.pem -days 3650 -subj "/CN=UNM Test Intermediate CA"
openssl req -newkey rsa:2048 -nodes -keyout test-fixtures/leaf.key -out test-fixtures/leaf.csr -subj "/CN=app.example.com"
printf "subjectAltName=DNS:app.example.com,DNS:www.app.example.com\n" > test-fixtures/leaf.ext
openssl x509 -req -in test-fixtures/leaf.csr -CA test-fixtures/ca.pem -CAkey test-fixtures/ca.key -CAcreateserial -out test-fixtures/leaf.pem -days 825 -extfile test-fixtures/leaf.ext
openssl req -x509 -newkey rsa:2048 -nodes -keyout test-fixtures/self.key -out test-fixtures/selfsigned.pem -days 825 -subj "/CN=custom.example.com" -addext "subjectAltName=DNS:custom.example.com"
rm test-fixtures/*.key test-fixtures/*.csr test-fixtures/*.srl test-fixtures/leaf.ext
```

- [ ] **Step 2: Write the failing mapper tests** — `src/certificates.test.ts` (fixtures via `fs.readFileSync(path.join(__dirname, '../test-fixtures/…'))`):
  1. **LE-style, healthy:** `{ id: 7, provider: 'letsencrypt', nice_name: 'app.example.com', domain_names: ['app.example.com','www.app.example.com'], expires_on: <leaf notAfter>, meta: { certificate: leafPem, intermediate_certificate: caPem } }` → row `name: 'cert:7'`, `type: 'https'`, `host: opts.host`, `port: 443`, `pinning: false`, `cert.commonName: 'app.example.com'`, `chain.length: 2`, `valid: true`, `invalidReason: null`, fingerprint independently recomputed in-test (`crypto.X509Certificate(leafPem).raw` → sha256 → base64, no `=` padding, `SHA256:` prefix), `daysToExpiry >= 800`, `meta: { provider: 'letsencrypt', nice_name: 'app.example.com' }`.
  2. **Expired (renewal audit):** same cert, `now: new Date(Date.parse(leafNotAfter) + 86_400_000)` → `valid: false`, `invalidReason` matches `/expired/`, `daysToExpiry < 0`.
  3. **Custom self-signed:** `{ id: 8, provider: 'custom', nice_name: 'x', meta: { certificate: selfsignedPem } }` (no intermediate) → `chain.length: 1`, `valid: true` (self-signed terminal), `cert.selfSigned: true`, `meta: { provider: 'custom', nice_name: 'x' }`.
  4. **Missing PEM → degraded row:** `{ id: 9, provider: 'custom', expires_on: <ISO ~30 days out> }` → `cert: null`, `chain: []`, `valid: null`, no `fingerprint` key, `daysToExpiry` ≈ 30 (from `expires_on`), `chainDaysToExpiry: null`.
  5. **Corrupt PEM:** `meta.certificate: 'not a cert'` → same degraded shape as 4; with no `expires_on` → `daysToExpiry: null`. Batch of [good, corrupt, good] → 3 rows out (batch never drops).
  6. **Empty list** → `[]`. **Non-finite/missing `id`** → row skipped.
  7. **No vendor meta keys present** (`provider`/`nice_name` absent) → row has no `meta` key (undefined, not `{}`).

- [ ] **Step 3: Run tests to verify they fail** — `cd plugins/nginxproxymanager && npx jest src/certificates.test.ts` → FAIL (module doesn't exist).

- [ ] **Step 4: Implement** —
  - `npmClient.ts`: add `NpmCertificateMeta`/`NpmCertificate` types + `listCertificates()` to the `NpmClient` interface and implementation — mirror `listProxyHosts`' request helper, auth-refresh, and `NpmAuthError`/`NpmClientError` mapping exactly; path `GET /api/nginx/certificates`; non-array 200 body → `NpmClientError`. Never reference `meta.certificate_key` or `meta.dns_provider_credentials` (NPM strips them server-side; the plugin must not even name them in parsing).
  - `src/certificates.ts`:
```ts
import crypto from 'node:crypto';
import { parseCertificate, validateChain, type CertificateInfo, type CertificateRow, type RawCertificate } from '@unm/plugin-sdk';
import type { NpmCertificate } from './client/npmClient';

const DAY_MS = 86_400_000;

function daysUntil(iso: string | undefined, now: Date): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return null;
  return Math.floor((t - now.getTime()) / DAY_MS);
}

function fingerprintOf(raw: Buffer): string {
  return `SHA256:${crypto.createHash('sha256').update(raw).digest('base64').replace(/=+$/, '')}`;
}

/** Map NPM certificate records to UNM certificate rows (observe mode: pinning false). */
export function mapNpmCertificates(certs: NpmCertificate[], opts: { host: string; now?: Date }): CertificateRow[] {
  const now = opts.now ?? new Date();
  const rows: CertificateRow[] = [];
  for (const c of certs) {
    if (typeof c?.id !== 'number' || !Number.isFinite(c.id)) continue;
    const leafPem = typeof c.meta?.certificate === 'string' ? c.meta.certificate.trim() : '';
    const interPem = typeof c.meta?.intermediate_certificate === 'string' ? c.meta.intermediate_certificate.trim() : '';
    let cert: CertificateInfo | null = null;
    let chain: CertificateInfo[] = [];
    let valid: boolean | null = null;
    let invalidReason: string | null = null;
    let fingerprint: string | undefined;
    let daysToExpiry: number | null = null;
    let chainDaysToExpiry: number | null = null;
    if (leafPem) {
      try {
        const leaf = parseCertificate(leafPem);
        const leafRaw: RawCertificate = { ...leaf, _raw: new crypto.X509Certificate(leafPem).raw };
        const chainRaw: RawCertificate[] = [leafRaw];
        const chainInfos: CertificateInfo[] = [leaf];
        if (interPem) {
          const inter = parseCertificate(interPem);
          chainInfos.push(inter);
          chainRaw.push({ ...inter, _raw: new crypto.X509Certificate(interPem).raw });
        }
        cert = leaf;
        chain = chainInfos;
        fingerprint = fingerprintOf(leafRaw._raw!);
        const verdict = validateChain(leafRaw, chainRaw, c.domain_names?.[0] ?? leaf.commonName ?? '', now);
        valid = verdict.valid;
        invalidReason = verdict.reason;
        daysToExpiry = daysUntil(leaf.notAfter, now);
        const chainDays = chainInfos.map((ci) => daysUntil(ci.notAfter, now)).filter((d): d is number => d !== null);
        chainDaysToExpiry = chainDays.length > 0 ? Math.min(...chainDays) : null;
      } catch {
        // Unparseable PEM → degraded expiry-only row; never drop the batch.
        cert = null; chain = []; valid = null; invalidReason = null; fingerprint = undefined;
        daysToExpiry = daysUntil(c.expires_on, now);
      }
    } else {
      daysToExpiry = daysUntil(c.expires_on, now);
    }
    const meta: Record<string, unknown> = {};
    if (typeof c.provider === 'string' && c.provider) meta['provider'] = c.provider;
    if (typeof c.nice_name === 'string' && c.nice_name) meta['nice_name'] = c.nice_name;
    rows.push({
      name: `cert:${c.id}`,
      type: 'https',
      host: opts.host,
      port: 443,
      ...(fingerprint !== undefined ? { fingerprint } : {}),
      cert, chain, valid, invalidReason, daysToExpiry, chainDaysToExpiry,
      pinning: false,
      ...(Object.keys(meta).length > 0 ? { meta } : {}),
    });
  }
  return rows;
}
```
  Note: emitted rows carry plain `CertificateInfo` (no `_raw`) — `_raw` is internal to validation only.

- [ ] **Step 5: Run tests to verify they pass** — `npx jest src/certificates.test.ts` → PASS; `npm run build` → clean.

- [ ] **Step 6: Commit (awaiting user authorization)** — `git add plugins/nginxproxymanager/src/client/npmClient.ts plugins/nginxproxymanager/src/certificates.ts plugins/nginxproxymanager/src/certificates.test.ts plugins/nginxproxymanager/test-fixtures/` → `feat(nginxproxymanager): certificate mapper + NPM cert list client`

---

## Task 6: Plugin — `/monitoring` wiring + wiring tests + docs + version

**Files:**
- Modify: `plugins/nginxproxymanager/src/index.ts` — `handleMonitoring` (~lines 189–260; after the proxy-hosts fetch succeeds)
- Modify: `plugins/nginxproxymanager/src/index.test.ts` — extend the existing `startMockNpm` RouteHandler with `GET /api/nginx/certificates`
- Modify: `plugins/nginxproxymanager/src/pluginMeta.ts` — `NGINXPROXYMANAGER_PLUGIN_VERSION` `0.1.0` → `0.2.0`
- Modify: `plugins/nginxproxymanager/docs/README.md` — new "Certificates" section

**Steps:**

- [ ] **Step 1: Write the failing wiring tests** — extend `index.test.ts`'s mock NPM handler: `GET /api/nginx/certificates` returns a fixture array built from `test-fixtures/leaf.pem` + `ca.pem` (one `letsencrypt` cert id 7 with `meta.certificate`/`meta.intermediate_certificate`, one `custom` cert id 8 with `expires_on` but no `meta.certificate`). The existing `requests` capture asserts the path was hit. Tests (POST `/monitoring` against the plugin app with `managementAddress` = mock baseUrl + credentials, following the existing test bodies):
  1. `collectInventory: true` → response `metrics['certificates']` length 2; `cert:7` row has `pinning: false`, a `SHA256:` fingerprint, `cert.commonName === 'app.example.com'`, `meta.provider === 'letsencrypt'`; `cert:8` degraded (`cert: null`, `daysToExpiry` from `expires_on`); `metrics['npm.proxyHostCount']` still present.
  2. `collectInventory: false` → **no** `certificates` key in `metrics` (and the mock's requests show `GET /api/nginx/certificates` was NOT called).
  3. Cert endpoint returns 500 → poll still healthy; `metrics['npm.proxyHostCount']` present; **no** `certificates` key (best-effort — a cert failure must never fail the poll or wipe rows).
  4. Cert endpoint returns `[]` → `metrics['certificates']` is `[]` (authoritative wipe semantics preserved).

- [ ] **Step 2: Run tests to verify they fail** — `npx jest src/index.test.ts` → FAIL (no `certificates` key emitted).

- [ ] **Step 3: Implement wiring** — in `handleMonitoring`, after the proxy-hosts fetch succeeds (opnsense `wantsInventory` hint semantics: `collectInventory !== false` — the API sends the hint on inventory-due polls only):
```ts
// Certificates: inventory-gated (PEMs are KB/cert — never on 30 s metric
// polls). Best-effort: a certificate-list failure must NOT fail the poll and
// must NOT wipe existing rows — omit the key entirely.
if (body['collectInventory'] !== false) {
  try {
    const certs = await withTransportFallback(candidates, (baseUrl) =>
      buildNpmClient(baseUrl, creds, timeoutMs).listCertificates());
    metrics['certificates'] = mapNpmCertificates(certs, { host: address });
  } catch (err) {
    logger.debug({ err }, 'certificate collection skipped (best-effort)');
  }
}
```
(match the actual variable names in `handleMonitoring` for the credentials object, timeout, and management address; import `mapNpmCertificates` from `./certificates`.)

- [ ] **Step 4: Version + docs** — bump `NGINXPROXYMANAGER_PLUGIN_VERSION` to `0.2.0`. Add a "Certificates" section to `docs/README.md`: what is collected (every NPM-managed cert, LE + custom), when (inventory-due polls only), observe mode (no pinning alerts; fingerprint history + expiry notifications active), the `provider`/`nice_name` metadata + hidden Details column, and the wire source (`GET /api/nginx/certificates`, `certificates.view` scope only).

- [ ] **Step 5: Run tests to verify they pass** — `npx jest src/index.test.ts` → PASS; `npm test` (full plugin suite) + `npm run build` → green.

- [ ] **Step 6: Commit (awaiting user authorization)** — `git add plugins/nginxproxymanager/src/index.ts plugins/nginxproxymanager/src/index.test.ts plugins/nginxproxymanager/src/pluginMeta.ts plugins/nginxproxymanager/docs/README.md` → `feat(nginxproxymanager): inventory-gated certificate collection, docs, v0.2.0`

---

## Task 7: Verification gates + ship-time notes

- [ ] **Step 1: Full gate sweep** (from repo root, in the feature worktree):
  - SDK: `cd packages/plugin-sdk && npm test && npm run build`
  - Plugin: `cd plugins/nginxproxymanager && npm test && npm run build`
  - API: `cd api && npx tsc --noEmit && npx jest --maxWorkers=2` (repo standard gates per `unm-dev-stack`)
  - OpenAPI parity: `node validate-openapi.cjs`
  - Webapp: `cd webapp && npx vitest run --maxWorkers=1` (+ typecheck/build step used by CI)
- [ ] **Step 2: Dev-stack end-to-end** — deploy the stack (`unm-dev-stack` skill); confirm: `certificates.meta` column exists after push; a registered NPM device (if one exists in the fleet) shows `cert:<id>` rows on the Certificates page within one inventory window (~15 min); Details column hidden by default and toggleable via the column picker; forcing a fingerprint change on an observe row produces NO "Certificate changed" notification; expiry notification still fires for an expired observe row.
- [ ] **Step 3: Update the design record** — patch `unm-plugin-development` skill → `references/npm-cert-ingest.md` with the shipped specifics: flag name `pinning?: false`, DB column `certificates.meta` (nullable text, 8 KiB cap), Details column (hidden by default), row naming `cert:<npmId>`, plugin v0.2.0, and the decision that `listCertificates` non-array 200 throws (never wipes).
- [ ] **Step 4: Final commit (awaiting user authorization)** — include this plan file if not yet committed; push only on explicit instruction.

---

## Execution approach

Recommended: **subagent-driven development** (Tasks 1–7 are strictly sequential with pinned interfaces; a fresh implementer per task with the plan + skill references, reviewed between tasks). Alternative: native session execution task-by-task. Decide before starting.