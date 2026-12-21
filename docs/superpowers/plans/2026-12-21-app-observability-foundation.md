# App Observability — Foundation (Identity + Catalog) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give UNM workloads stable first-class identity — an `applications` table auto-seeded from container/VM inventory and matched against a user-editable app-profile catalog — exposed through a read API and an Applications page.

**Architecture:** New core tables (`app_profiles`, `applications`, `application_plugins`) follow the repo's `text`-column Drizzle convention and are auto-created by the runtime additive sync. A leader-elected `appAutoSeed` worker reads the ephemeral `containers`/`vms` inventory, matches images to catalog profiles, and upserts durable `applications` rows (marking absent ones `STALE`, never delete-on-absent). Pure decision logic (image matching, row building, sync computation) is extracted and unit-tested; DB I/O and route handlers stay thin.

**Tech Stack:** TypeScript, Express (route modules), Drizzle ORM (Postgres), jest (API pure-logic + handler-seam tests), React + @tanstack/react-query + vitest/@testing-library (webapp).

**Spec:** `docs/superpowers/specs/2026-12-21-app-observability-design.md` (decisions D1, D2, §6.1 data model, §12 v1-identity limitation).

## Global Constraints

- **Schema convention:** UNM Drizzle schema uses `text` columns for ids, ISO-8601 timestamps, JSON (`'{}'`/`'[]'`), and arrays — **not** `uuid`/`jsonb`/`timestamptz` (858 `text(` vs 3 `jsonb(`, 0 `uuid(` in `api/src/db/schema.ts`). New tables follow this.
- **No migration files:** new tables in `api/src/db/schema.ts` are auto-created by the runtime additive sync (`schemaSync.generateSchemaDdl` → `drizzle-kit generate` → idempotent apply on next boot). Do not hand-write SQL migrations for these tables.
- **Test doctrine (repo):** no supertest/HTTP layer. Pure logic is pinned by jest unit tests; route handlers are tested via the exported handler seam with fake `req`/`res` (pattern: `api/src/routes/flows.ipHistory.test.ts`). Webapp uses vitest + @testing-library. Typecheck with `tsc`.
- **Commands:** API tests `cd api && npx jest <path>`; API typecheck `cd api && npx tsc --noEmit`; webapp tests `cd webapp && npx vitest run <path>`; webapp typecheck `cd webapp && npx tsc --noEmit`.
- **Git:** stage files **explicitly by path** (never `git add -A`). Commit steps below are part of this plan's authorized execution (TDD cadence). **Do not `git push`** — pushing requires separate explicit authorization.
- **Scope boundary:** this plan is Plan 1 (identity + catalog). It does **not** implement workload-access routes, collectors, log ingestion, or vendor plugins (Plans 2–4). Health/status stays `UNKNOWN` here.

## Review Focus

Input classes the spec implies that no single task's happy-path test would otherwise catch — each is pinned by a named test in the owning task:

1. **Tagged / digested images** (`nextcloud:28`, `postgres@sha256:…`) must still match — pinned by `matchProfile strips tag and digest` (Task 1).
2. **Registry-prefixed images** (`jc21/nginx-proxy-manager`) must match on repo basename — pinned by `matches a registry-prefixed image by basename` (Task 1).
3. **Container rename / host move** creates a new application and marks the old `STALE` (v1 locator limitation, spec §12) — pinned by `marks an absent application stale` (Task 3).
4. **A stale application reappearing** (same locator) must clear `staleSince` — pinned by `clears staleSince when a stale app reappears` (Task 3).
5. **Re-seeding builtin profiles must not clobber user edits** — pinned by `missingBuiltinProfiles only reports absent ids` (Task 1).

---

### Task 1: App-profile catalog — table, builtin presets, image matching

**Files:**
- Modify: `api/src/db/schema.ts` (add `appProfiles` table near the other inventory tables, ~line 2400)
- Create: `api/src/applications/presets.ts`
- Create: `api/src/applications/catalog.ts`
- Test: `api/src/applications/catalog.test.ts`

**Interfaces:**
- Produces:
  - `interface AppProfile { id: string; name: string; kind: 'container'|'vm'|'service'; imageMatchers: string[]; healthChecks: unknown[]; logSources: unknown[]; metrics: unknown[]; credentialSchema: unknown[]; builtin: boolean }`
  - `const BUILTIN_PROFILES: AppProfile[]`
  - `function normalizeImageRef(image: string): string`
  - `function matchProfile(image: string, profiles: AppProfile[]): AppProfile | null`
  - `function missingBuiltinProfiles(existingIds: Set<string>, builtin: AppProfile[]): AppProfile[]`

- [ ] **Step 1: Write the failing tests** in `api/src/applications/catalog.test.ts`

```ts
import { BUILTIN_PROFILES } from './presets';
import { matchProfile, normalizeImageRef, missingBuiltinProfiles } from './catalog';

describe('normalizeImageRef', () => {
  it('lowercases and strips tag + digest', () => {
    expect(normalizeImageRef('NextCloud:28.0@sha256:deadbeef')).toBe('nextcloud');
    expect(normalizeImageRef('jc21/nginx-proxy-manager:latest')).toBe('jc21/nginx-proxy-manager');
  });
});

describe('matchProfile', () => {
  const profiles = BUILTIN_PROFILES;
  it('matches a bare official image with a tag', () => {
    expect(matchProfile('nextcloud:28', profiles)?.id).toBe('nextcloud');
  });
  it('strips tag and digest before matching', () => {
    expect(matchProfile('postgres@sha256:abc123', profiles)?.id).toBe('postgres');
  });
  it('matches a registry-prefixed image by basename', () => {
    expect(matchProfile('jc21/nginx-proxy-manager:latest', profiles)?.id).toBe('nginxproxymanager');
  });
  it('returns null for an unmatched image', () => {
    expect(matchProfile('myrandom/image:1', profiles)).toBeNull();
  });
});

describe('BUILTIN_PROFILES', () => {
  it('has unique ids and valid anchored matchers', () => {
    const ids = BUILTIN_PROFILES.map((p) => p.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const p of BUILTIN_PROFILES) {
      expect(p.imageMatchers.length).toBeGreaterThan(0);
      for (const m of p.imageMatchers) expect(() => new RegExp(m)).not.toThrow();
      expect(['container', 'vm', 'service']).toContain(p.kind);
      expect(p.builtin).toBe(true);
    }
  });
});

describe('missingBuiltinProfiles', () => {
  it('only reports absent ids', () => {
    const missing = missingBuiltinProfiles(new Set(['nextcloud']), BUILTIN_PROFILES);
    expect(missing.some((p) => p.id === 'nextcloud')).toBe(false);
    expect(missing.length).toBe(BUILTIN_PROFILES.length - 1);
  });
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/applications/catalog.test.ts`
Expected: FAIL — cannot find module `./presets` / `./catalog`.

- [ ] **Step 3: Add the `appProfiles` table** to `api/src/db/schema.ts`

Follow the `text`-column convention (see Global Constraints). Columns per spec §6.1: `id` (text PK), `name` (text notNull), `kind` (text notNull default `'container'`), `imageMatchers`/`healthChecks`/`logSources`/`metrics`/`credentialSchema` (text default `'[]'`), `builtin` (boolean default `false`), `extra` (text default `'{}'`), `createdAt`/`updatedAt` (text). No composite PK needed.

- [ ] **Step 4: Implement `presets.ts` and `catalog.ts`**

`presets.ts`: export `BUILTIN_PROFILES` with ~10 official-image presets — `nextcloud` (`^nextcloud$`), `postgres` (`^postgres$`), `mysql` (`^mysql$`), `mariadb` (`^mariadb$`), `redis` (`^redis$`), `nginx` (`^nginx$`), `apache` (`^httpd$`), `nginxproxymanager` (`^nginxproxymanager$|^jc21/nginx-proxy-manager$|^nginx-proxy-manager$`), `traefik` (`^traefik$`), `minio` (`^minio/minio$|^minio$`). Each: `builtin: true`, `kind: 'container'`, empty capability arrays for now (collectors land in Plan 2).

`catalog.ts`:
- `normalizeImageRef`: `image.toLowerCase().split('@')[0].split(':')[0]`.
- `matchProfile`: for each profile in order, test each matcher regex against **both** the normalized ref and its basename (`ref.split('/').pop()`); return the first profile whose matcher matches, else `null`.
- `missingBuiltinProfiles`: `builtin.filter(p => !existingIds.has(p.id))`.

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd api && npx jest src/applications/catalog.test.ts`
Expected: PASS (all suites).

- [ ] **Step 6: Typecheck + commit**

```bash
cd api && npx tsc --noEmit
git add api/src/db/schema.ts api/src/applications/presets.ts api/src/applications/catalog.ts api/src/applications/catalog.test.ts
git commit -m "feat(apps): app-profile catalog table, builtin presets, image matching"
```

---

### Task 2: `applications` + `application_plugins` tables, row building & serialization

**Files:**
- Modify: `api/src/db/schema.ts` (add `applications`, `applicationPlugins` near Task 1's table)
- Create: `api/src/applications/rows.ts`
- Test: `api/src/applications/rows.test.ts`

**Interfaces:**
- Consumes: `AppProfile` (Task 1).
- Produces:
  - `interface ApplicationRow { id; name; profileId; sourceKind; sourceDeviceId; sourcePluginId; sourceLocator; image; status; healthReasons; lastSeenAt; staleSince; extra; createdAt; updatedAt }` (all `string | null` per text convention)
  - `function buildApplicationRow(input: { workload: { sourceKind: string; sourceDeviceId: string; sourcePluginId: string; sourceLocator: string; image: string | null }; profile: AppProfile | null; now: string; existing?: { id: string; status: string; staleSince: string | null } | null }): ApplicationRow`
  - `interface SerializedApplication { id; name; profileId: string | null; profileName: string | null; deviceName: string | null; sourceKind; status; image: string | null; lastSeenAt: string | null; staleSince: string | null }`
  - `function serializeApplication(row: ApplicationRow, opts: { deviceName?: string | null; profileName?: string | null }): SerializedApplication`

- [ ] **Step 1: Write the failing tests** in `api/src/applications/rows.test.ts`

```ts
import { buildApplicationRow, serializeApplication } from './rows';
import { BUILTIN_PROFILES } from './presets';

const nextcloud = BUILTIN_PROFILES.find((p) => p.id === 'nextcloud')!;
const workload = { sourceKind: 'container', sourceDeviceId: 'dev1', sourcePluginId: 'ix-truenas', sourceLocator: 'nextcloud-main', image: 'nextcloud:28' };

describe('buildApplicationRow', () => {
  it('builds a new row with generated id, UNKNOWN status, no staleSince', () => {
    const row = buildApplicationRow({ workload, profile: nextcloud, now: '2026-12-21T00:00:00.000Z' });
    expect(row.id).toMatch(/[0-9a-f-]{36}/);
    expect(row.status).toBe('UNKNOWN');
    expect(row.staleSince).toBeNull();
    expect(row.lastSeenAt).toBe('2026-12-21T00:00:00.000Z');
    expect(row.profileId).toBe('nextcloud');
    expect(row.image).toBe('nextcloud:28');
    expect(row.sourceLocator).toBe('nextcloud-main');
  });

  it('clears staleSince and revives status when a stale app reappears', () => {
    const row = buildApplicationRow({
      workload, profile: nextcloud, now: '2026-12-21T00:00:00.000Z',
      existing: { id: 'existing-id', status: 'STALE', staleSince: '2026-12-20T00:00:00.000Z' },
    });
    expect(row.id).toBe('existing-id');
    expect(row.staleSince).toBeNull();
    expect(row.status).toBe('UNKNOWN');
  });
});

describe('serializeApplication', () => {
  it('joins device + profile names for the API', () => {
    const row = buildApplicationRow({ workload, profile: nextcloud, now: '2026-12-21T00:00:00.000Z' });
    const s = serializeApplication(row, { deviceName: 'KIRGUSBANDE', profileName: 'Nextcloud' });
    expect(s.deviceName).toBe('KIRGUSBANDE');
    expect(s.profileName).toBe('Nextcloud');
    expect(s.status).toBe('UNKNOWN');
  });
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/applications/rows.test.ts`
Expected: FAIL — cannot find module `./rows`.

- [ ] **Step 3: Add the two tables** to `api/src/db/schema.ts`

`applications`: columns per spec §6.1 (`id` text PK, `name`, `profileId` → `app_profiles.id` nullable, `sourceKind`, `sourceDeviceId` → `devices.id` nullable, `sourcePluginId`, `sourceLocator`, `image`, `status` default `'UNKNOWN'`, `healthReasons` text default `'[]'`, `lastSeenAt`, `staleSince`, `extra` text default `'{}'`, `createdAt`, `updatedAt`). Composite unique on `(sourceDeviceId, sourcePluginId, sourceLocator)` + indexes on `sourceDeviceId`, `profileId`, `status` (third-arg callback, mirroring `containers`' `(table) => ({...})` shape).

`applicationPlugins`: mirrors `device_plugins` (`id` text PK, `applicationId` → `applications.id` notNull `onDelete: 'cascade'`, `pluginId`, `secretId`, `extraCredentials` text default `'{}'`, `isPrimary` boolean default `false`, `order` integer default `0`, `createdAt`). Unique on `(applicationId, pluginId)`.

- [ ] **Step 4: Implement `rows.ts`**

`buildApplicationRow`: generate `id` via `crypto.randomUUID()` (or reuse `existing.id` when present); normalize via Task 1 helpers; set `status` `'UNKNOWN'`, `staleSince` `null`, `lastSeenAt`/`updatedAt` = `now`, `createdAt` = `existing?.createdAt ?? now`; `profileId` = `profile?.id ?? null`. `serializeApplication`: map the row + join names.

- [ ] **Step 5: Run tests to verify they pass**

Run: `cd api && npx jest src/applications/rows.test.ts`
Expected: PASS.

- [ ] **Step 6: Typecheck + commit**

```bash
cd api && npx tsc --noEmit
git add api/src/db/schema.ts api/src/applications/rows.ts api/src/applications/rows.test.ts
git commit -m "feat(apps): applications + application_plugins tables, row building"
```

---

### Task 3: `appAutoSeed` worker — sync computation + DB I/O + registration

**Files:**
- Create: `api/src/workers/appAutoSeed.ts`
- Test: `api/src/workers/appAutoSeed.test.ts`
- Modify: `api/src/index.ts` (worker import ~line 59-80 block + startup call)

**Interfaces:**
- Consumes: `matchProfile` + `BUILTIN_PROFILES` (Task 1), `buildApplicationRow` + `ApplicationRow` (Task 2), Drizzle `db`/`schema`, `devices` names.
- Produces:
  - `interface SeenWorkload { sourceKind: string; sourceDeviceId: string; sourcePluginId: string; sourceLocator: string; image: string | null; profileId: string | null }`
  - `interface ExistingApplication { id: string; sourceDeviceId: string; sourcePluginId: string; sourceLocator: string; status: string; staleSince: string | null }`
  - `function computeApplicationSync(input: { seen: SeenWorkload[]; existing: ExistingApplication[]; now: string }): { upserts: ApplicationRow[]; staleIds: string[] }`
  - `function startAppAutoSeedWorker(): () => void` (returns stop fn; mirrors `startTelemetryWorker`)

- [ ] **Step 1: Write the failing tests** in `api/src/workers/appAutoSeed.test.ts` (pure `computeApplicationSync` only)

```ts
import { computeApplicationSync, type SeenWorkload, type ExistingApplication } from './appAutoSeed';

const seen: SeenWorkload[] = [
  { sourceKind: 'container', sourceDeviceId: 'd1', sourcePluginId: 'ix-truenas', sourceLocator: 'nextcloud', image: 'nextcloud:28', profileId: 'nextcloud' },
];
const NOW = '2026-12-21T00:00:00.000Z';

describe('computeApplicationSync', () => {
  it('inserts a seen workload with no existing application', () => {
    const { upserts, staleIds } = computeApplicationSync({ seen, existing: [], now: NOW });
    expect(upserts).toHaveLength(1);
    expect(upserts[0].sourceLocator).toBe('nextcloud');
    expect(staleIds).toEqual([]);
  });

  it('updates lastSeenAt for an existing application', () => {
    const existing: ExistingApplication[] = [{ id: 'a1', sourceDeviceId: 'd1', sourcePluginId: 'ix-truenas', sourceLocator: 'nextcloud', status: 'UNKNOWN', staleSince: null }];
    const { upserts } = computeApplicationSync({ seen, existing, now: NOW });
    expect(upserts[0].id).toBe('a1');
    expect(upserts[0].lastSeenAt).toBe(NOW);
  });

  it('marks an absent application stale', () => {
    const existing: ExistingApplication[] = [{ id: 'a1', sourceDeviceId: 'd1', sourcePluginId: 'ix-truenas', sourceLocator: 'gone', status: 'UNKNOWN', staleSince: null }];
    const { upserts, staleIds } = computeApplicationSync({ seen, existing, now: NOW });
    expect(upserts).toHaveLength(0);
    expect(staleIds).toEqual(['a1']);
  });

  it('clears staleSince when a stale app reappears', () => {
    const existing: ExistingApplication[] = [{ id: 'a1', sourceDeviceId: 'd1', sourcePluginId: 'ix-truenas', sourceLocator: 'nextcloud', status: 'STALE', staleSince: '2026-12-20T00:00:00.000Z' }];
    const { upserts } = computeApplicationSync({ seen, existing, now: NOW });
    expect(upserts[0].staleSince).toBeNull();
    expect(upserts[0].status).toBe('UNKNOWN');
  });
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/workers/appAutoSeed.test.ts`
Expected: FAIL — cannot find module `./appAutoSeed`.

- [ ] **Step 3: Implement `computeApplicationSync`** (pure)

Match `seen` ↔ `existing` on `(sourceDeviceId, sourcePluginId, sourceLocator)`. For each seen: build a row via Task 2 `buildApplicationRow` (passing `existing` when matched, so `id`/`staleSince` revive correctly) → push to `upserts`. For each existing **not** matched by any seen workload → push its `id` to `staleIds`. Return `{ upserts, staleIds }`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd api && npx jest src/workers/appAutoSeed.test.ts`
Expected: PASS.

- [ ] **Step 5: Implement the worker body + registration** (thin DB I/O)

`startAppAutoSeedWorker()`: leader-elected interval (mirror `startTelemetryWorker`'s scheduling/leader pattern in `api/src/workers/telemetry.ts:3583`). Each tick: (a) seed builtin profiles via `missingBuiltinProfiles` + insert; (b) load `containers` + `vms` rows and `applications`; (c) match images (`matchProfile`) to build `SeenWorkload[]` (skip unmatched images in v1); (d) `computeApplicationSync`; (e) upsert `upserts` (on-conflict on the unique locator key), set `status='STALE'`+`staleSince` for `staleIds`. Return a stop function. Register the import + `startAppAutoSeedWorker()` call in `api/src/index.ts` alongside the other `start*Worker()` calls.

- [ ] **Step 6: Typecheck + commit**

```bash
cd api && npx tsc --noEmit
git add api/src/workers/appAutoSeed.ts api/src/workers/appAutoSeed.test.ts api/src/index.ts
git commit -m "feat(apps): appAutoSeed worker — sync inventory containers/vms into applications"
```

---

### Task 4: Read API — `GET /applications`, `GET /applications/:id`, `GET /app-profiles`

**Files:**
- Create: `api/src/routes/applications.ts`
- Test: `api/src/routes/applications.test.ts`
- Modify: `api/src/index.ts` (register router with the other `app.use` imports ~line 10-19)

**Interfaces:**
- Consumes: `serializeApplication` (Task 2), `BUILTIN_PROFILES` + `app_profiles` table (Task 1), Drizzle `db`/`schema`.
- Produces: exported handler seams `listApplications(req, res)`, `getApplication(req, res)`, `listAppProfiles(req, res)`; a router mounted at `/applications` and `/app-profiles`.

- [ ] **Step 1: Write the failing tests** in `api/src/routes/applications.test.ts`

Follow the handler-seam pattern from `api/src/routes/flows.ipHistory.test.ts` (exported handler called directly with fake `req`/`res`; mock the db module). Assert:

```ts
// listApplications: 200 + serialized array (device/profile names joined)
// getApplication:   200 + serialized object for a known id
// getApplication:   404 for an unknown id
// listAppProfiles:  200 + array including builtin presets
```

Write concrete `it(...)` blocks with a fake `res` capturing `status()`/`json()`, mocking the db query to return fixture rows (prod-shaped: one `applications` row + a `devices`/`app_profiles` name). Mirror the exact mocking style of `flows.ipHistory.test.ts`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/routes/applications.test.ts`
Expected: FAIL — cannot find module `./applications`.

- [ ] **Step 3: Implement `routes/applications.ts`**

`router.get('/', requireAuth, requirePermission('apps:read'), listApplications)` — query `applications` joined to `devices.name` + `app_profiles.name`, `serializeApplication` each, `res.json`. `router.get('/:id', …, getApplication)` — single row or `res.status(404)`. `router.get('/app-profiles', …, listAppProfiles)` — merge `BUILTIN_PROFILES` with `app_profiles` rows, `res.json`. Export the three handlers for the seam tests. Mount in `api/src/index.ts`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd api && npx jest src/routes/applications.test.ts`
Expected: PASS.

- [ ] **Step 5: Typecheck + commit**

```bash
cd api && npx tsc --noEmit
git add api/src/routes/applications.ts api/src/routes/applications.test.ts api/src/index.ts
git commit -m "feat(apps): read API for applications + app-profiles"
```

---

### Task 5: Permissions + nav + route wiring

**Files:**
- Modify: `api/src/auth/permissions.ts` (add `apps:read`, `apps:write`, `applogs:read` near line 74)
- Modify: `webapp/src/components/navItems.ts` (add to `NAV_ITEMS` near the Containers/VMs entries ~line 117-121)
- Modify: `webapp/src/App.tsx` (add `PAGE_PERMISSIONS` entry ~line 117 + `<Route>` ~line 248)
- Test: `webapp/src/components/navItems.applications.test.ts`

**Interfaces:**
- Consumes: `Applications` page (Task 6 — wire the route to a lazily-imported component; if Task 6 lands after, import a placeholder and update in Task 6).
- Produces: permission keys `apps:read`/`apps:write`/`applogs:read`; nav item `{ to: '/applications', label: 'Applications', …, requiresPermission: 'apps:read' }`; route `/applications`.

- [ ] **Step 1: Write the failing test** in `webapp/src/components/navItems.applications.test.ts`

```ts
import { NAV_ITEMS } from './navItems';
it('exposes an Applications nav item gated on apps:read', () => {
  const item = NAV_ITEMS.find((n) => n.to === '/applications');
  expect(item).toBeDefined();
  expect(item!.requiresPermission).toBe('apps:read');
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/components/navItems.applications.test.ts`
Expected: FAIL — no `/applications` nav item.

- [ ] **Step 3: Wire permissions + nav + route**

`permissions.ts`: add the three keys with one-line descriptions (mirror the `containers:read` entry style). `navItems.ts`: add the Applications item (pick an unused lucide icon, e.g. `AppWindow`, and add it to the import). `App.tsx`: add `{ path: '/applications', permission: 'apps:read' }` to `PAGE_PERMISSIONS` and `<Route path="/applications" element={<Page permission="apps:read"><Applications /></Page>} />` with the page import.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd webapp && npx vitest run src/components/navItems.applications.test.ts`
Expected: PASS.

- [ ] **Step 5: Typecheck + commit**

```bash
cd api && npx tsc --noEmit && cd ../webapp && npx tsc --noEmit
git add api/src/auth/permissions.ts webapp/src/components/navItems.ts webapp/src/components/navItems.applications.test.ts webapp/src/App.tsx
git commit -m "feat(apps): apps permissions, Applications nav item + route"
```

---

### Task 6: Applications list page (webapp)

**Files:**
- Create: `webapp/src/pages/Applications.tsx`
- Create: `webapp/src/pages/Applications.test.tsx`
- Modify: `webapp/src/api/client.ts` (add `fetchApplications` + types)

**Interfaces:**
- Consumes: `GET /applications` (Task 4), `SerializedApplication` shape (Task 2), `DataTable`/`Layout`/`DeviceChip` components, `api` client.
- Produces: `Applications` page component (default export); `api.fetchApplications(): Promise<SerializedApplication[]>` + `SerializedApplication` type.

- [ ] **Step 1: Write the failing test** in `webapp/src/pages/Applications.test.tsx` (vitest + @testing-library, mirror an existing component test such as `datatable-empty-state.component.test.tsx`)

Mock `api.fetchApplications` to resolve one fixture row; render `<Applications />`; assert the row's `name`, `profileName`, `deviceName`, and `status` appear in the table.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/pages/Applications.test.tsx`
Expected: FAIL — `fetchApplications` / `Applications` not defined.

- [ ] **Step 3: Implement the client method + page**

`client.ts`: add `SerializedApplication` type + `fetchApplications()` hitting `/applications`. `Applications.tsx`: react-query `useQuery(['applications'], api.fetchApplications)`; render a `DataTable` with columns name / profile / device / kind / status / lastSeen (reuse `formatMetric`/`DeviceChip` helpers as in `Containers.tsx`). Keep it list-only — no detail/health views (those land in Plan 2).

- [ ] **Step 4: Run test to verify it passes**

Run: `cd webapp && npx vitest run src/pages/Applications.test.tsx`
Expected: PASS.

- [ ] **Step 5: Typecheck + build + commit**

```bash
cd webapp && npx tsc --noEmit && npx vite build
git add webapp/src/pages/Applications.tsx webapp/src/pages/Applications.test.tsx webapp/src/api/client.ts
git commit -m "feat(apps): Applications list page"
```

---

## Self-Review Notes (author)

- **Spec coverage:** Plan 1 implements spec §6.1 core tables (D1/D2), §9 `appAutoSeed`, §11 read API + nav/page, §12 v1-identity limitation (locator = container name). Workload-access (§8), collectors (§9 `appObservability`), tier-2 logs (§6.2), vendor plugins (§10), detection (§9 logRules) are explicitly deferred to Plans 2–4 and listed as out of scope in Global Constraints.
- **Type consistency:** `AppProfile` (Task 1) → `matchProfile` (Task 1) → `buildApplicationRow`/`ApplicationRow` (Task 2) → `computeApplicationSync`/`SeenWorkload`/`ExistingApplication` (Task 3) → `serializeApplication` (Task 2/4) → `SerializedApplication` (Task 4/6). Names match across tasks.
- **Review Focus:** all five lines are pinned by a named test (Task 1 ×2, Task 3 ×2, Task 1 ×1).
- **Open dependency:** Task 5 imports the `Applications` page before Task 6 creates it — if executed out of order, use a placeholder import and fix in Task 6 (noted in Task 5 Interfaces).