# Application Health Usability Implementation Plan

Spec: `docs/superpowers/specs/2026-12-27-app-health-usability-design.md`
Branch: `feat/app-health-usability` (worktree `/opt/data/UnifiedNetworkManager-wt/app-health-usability`, off `origin/main` @ `4057819f`).

## Global Constraints

- **TDD, RED-first, per task.** Write the failing test, watch it fail, implement, watch it pass. One commit per task; stage files **explicitly by path** (never `git add -A`). Commits happen only on explicit user authorization.
- **Test runners** (8 GiB cgroup — default parallelism OOM-kills): api `cd api && npx jest --maxWorkers=2`; webapp `cd webapp && npx vitest run --maxWorkers=1`; SDK/ix-truenas per their `package.json` test script. `npm run validate:openapi` before any push touching response shapes (CI parity gate, `plugin-tests.yml`).
- **No DB migration, no new workers/leader keys/settings/env knobs.** `containers.extra` is JSON text; new keys are additive. `applications.extra` stays unused (A serializes from a live join).
- **No vendor-specific logic in core.** B's producer changes live in `packages/plugin-sdk` + `plugins/ix-truenas`; core only folds (`parseContainerExtra`).
- **Profile rules:** verified-or-downgrade, never declare an unverified endpoint; new profile ids only (insert-if-absent propagation); anchored matchers; negative tests pin non-collisions.
- **Docs ship in the same commit as code** (`APPS-METRICS.md` in Task 9; `containers.extra` contract comment in `api/src/db/schema.ts` in Task 2 or 3 — whichever lands second owns it).
- Health semantics stay: hard fail → `UNHEALTHY`; unrunnable → `UNKNOWN`; `{ip}`=`ips[0]`, `{port}`=`ports[0]`. The fold in Task 1 changes *which* ports array feeds `{port}` — nothing else.

## File Structure

| Task | Files |
|---|---|
| 0 docs | `docs/superpowers/specs/2026-12-27-app-health-usability-design.md`, `docs/superpowers/plans/2026-12-27-app-health-usability.md` |
| 1 core fold | `api/src/workers/appObservability.ts`, `api/src/workers/appObservability.test.ts` |
| 2 SDK | `packages/plugin-sdk/src/containerRows.ts`, `packages/plugin-sdk/src/containerRows.test.ts` |
| 3 ix-truenas | `plugins/ix-truenas/src/enrichment.ts`, `plugins/ix-truenas/src/index.ts`, `plugins/ix-truenas/test/enrichment.test.ts` (new), `api/src/db/schema.ts` (extra-contract comment) |
| 4 API+OpenAPI | `api/src/applications/rows.ts`, `api/src/routes/applications.ts`, `api/src/routes/applications.test.ts`, `openapi/unified-network-manager.openapi.yaml` |
| 5 webapp | `webapp/src/api/client.ts`, `webapp/src/pages/Applications.tsx`, `webapp/src/pages/Applications.test.tsx`, `webapp/src/pages/ApplicationDetail.tsx`, `webapp/src/pages/ApplicationDetail.test.tsx` |
| 6 state gate | `api/src/workers/appObservability.ts`, `api/src/workers/appObservability.test.ts` |
| 7 member seeding | `api/src/workers/appAutoSeed.ts`, `api/src/workers/appAutoSeed.test.ts` |
| 8 member targeting | `api/src/workers/appObservability.ts`, `api/src/workers/appObservability.test.ts` |
| 9 profiles | `api/src/applications/presets.ts`, `api/src/applications/presets.test.ts`, `docs/APPS-METRICS.md` |
| 10 battery | — (verification only) |

## Review Focus (pinned to owning tasks)

- **Fold semantics** (Task 1): published-wins is the only behavior change for existing rows; exposed-fallback is additive. Check the metrics worker inherits it via the shared import and nothing else moved.
- **`exposedPorts` shape** (Tasks 2-3): `number[]`, sorted, deduped, **always present** in `extra` (contract for UI + Task 8). Ranges/malformed skipped, never guessed.
- **Join nullability** (Task 4): apps with `sourceDeviceId: null` (VM/manual) or no container row must degrade to `[]`/`null`, never throw.
- **State gate edges** (Task 6): every non-`RUNNING` state (including `UNKNOWN` default) skips; STALE apps untouched; `healthWriteNeeded` still dedupes skip deltas.
- **Member cap constant** (Task 7): `MULTI_SERVICE_SEED_MAX_MEMBERS = 4` — flagged decision; review the rationale comment.
- **Member fallback** (Task 8): any missing piece (no member ip, no match, single member) → app-level target, exactly as before.
- **Matcher collisions** (Task 9): `mysql:9.3.0` DB backends must not match `zabbixproxy`; `zabbix-server-pgsql` still matches `zabbixserver` (first-match-wins order untouched).

---

### Task 0: Docs — spec + plan

**Files:**
- Add: `docs/superpowers/specs/2026-12-27-app-health-usability-design.md`
- Add: `docs/superpowers/plans/2026-12-27-app-health-usability.md`

- [x] **Step 1:** Review both docs against the spec's Flagged decisions; adjust defaults if the user rules differently.
- [x] **Step 2 (on approval):** `git add docs/superpowers/specs/2026-12-27-app-health-usability-design.md docs/superpowers/plans/2026-12-27-app-health-usability.md && git commit -m "docs(apps): health-usability design spec + implementation plan"`

---

### Task 1: Core — `parseContainerExtraRaw` + exposed-ports fold (B)

**Files:**
- Modify: `api/src/workers/appObservability.ts` (`parseContainerExtra` :78-94)
- Test: `api/src/workers/appObservability.test.ts`

**Interfaces:**
- Consumes: nothing (first task; pure functions).
- Produces: `ContainerExtraTarget { ips: string[]; ports: string[]; exposedPorts: string[] }`; `parseContainerExtraRaw(raw): ContainerExtraTarget` (all three lists, stringified, defensive); `parseContainerExtra(raw): HealthTarget` unchanged signature, now folds `ports = published.length ? published : exposedPorts`. `appMetricCollect.ts` inherits the fold via its existing import — verify, don't touch. Tasks 4/8 consume `parseContainerExtraRaw`.

- [x] **Step 1: Write the failing tests** — append to `appObservability.test.ts`:

```ts
describe('parseContainerExtra exposedPorts fold', () => {
  it('falls back to exposedPorts when no published ports exist', () => {
    const extra = JSON.stringify({ ips: ['10.0.0.5'], ports: [], exposedPorts: [5432, 8080] });
    expect(parseContainerExtra(extra)).toEqual({ ips: ['10.0.0.5'], ports: ['5432', '8080'] });
  });

  it('published ports win over exposedPorts', () => {
    const extra = JSON.stringify({ ips: ['10.0.0.5'], ports: [8080], exposedPorts: [80] });
    expect(parseContainerExtra(extra).ports).toEqual(['8080']);
  });

  it('raw parse keeps the three lists separate', () => {
    const extra = JSON.stringify({ ips: ['10.0.0.5'], ports: [], exposedPorts: [443] });
    expect(parseContainerExtraRaw(extra)).toEqual({
      ips: ['10.0.0.5'], ports: [], exposedPorts: ['443'],
    });
  });

  it('exposedPorts entries follow ports parity: numbers stringified, strings kept, rest dropped', () => {
    const extra = JSON.stringify({ ips: [], ports: [], exposedPorts: [80, 'x', null] });
    expect(parseContainerExtraRaw(extra).exposedPorts).toEqual(['80', 'x']);
  });

  it('malformed or missing extra degrades to empty lists', () => {
    expect(parseContainerExtraRaw('{oops')).toEqual({ ips: [], ports: [], exposedPorts: [] });
    expect(parseContainerExtraRaw(undefined)).toEqual({ ips: [], ports: [], exposedPorts: [] });
  });
});
```

- [x] **Step 2: Run → RED.** `cd api && npx jest --maxWorkers=2 appObservability`
- [x] **Step 3: Implement.** Split the existing parse into `parseContainerExtraRaw` (add `exposedPorts` handling mirroring `ports`: numbers → `String(n)`, drop non-strings, sort order = inventory order preserved) and make `parseContainerExtra` the fold wrapper:

```ts
export function parseContainerExtra(raw: string | null | undefined): HealthTarget {
  const { ips, ports, exposedPorts } = parseContainerExtraRaw(raw);
  return { ips, ports: ports.length > 0 ? ports : exposedPorts };
}
```

Keep the fold comment explicit about the vantage caveat (published host port vs container IP is phase C's problem; the fold only fills the empty case).

- [x] **Step 4: Run → GREEN**, then full `npx jest --maxWorkers=2`. Existing parse tests must pass unchanged (no `exposedPorts` key → `[]` → fold = published = today's behavior).
- [x] **Step 5 (on approval):** `git add api/src/workers/appObservability.ts api/src/workers/appObservability.test.ts && git commit -m "feat(apps): fold exposedPorts into health/metric target resolution"`

---

### Task 2: plugin-SDK — extract `Config.ExposedPorts` into container rows (B)

**Files:**
- Modify: `packages/plugin-sdk/src/containerRows.ts` (`DockerContainerRaw` Config typing, `serviceDetail` :278, `buildContainerRows` extra assembly)
- Test: `packages/plugin-sdk/src/containerRows.test.ts`

**Interfaces:**
- Consumes: nothing (independent of Task 1; `extra` keys are additive).
- Produces: `exposedPortsOf(c: DockerContainerRaw): number[]` (exported, pure); `ContainerServiceDetail.exposedPorts: number[]`; `extra.exposedPorts: number[]` (app-level union, sorted, deduped, always present). generic-ssh rows start carrying real values (inspect payload already has `Config.ExposedPorts`); docker-plugin rows (Engine-API list, no `Config`) get `[]`. Task 8 consumes per-service `exposedPorts`.

- [x] **Step 1: Write the failing tests** — append to `containerRows.test.ts` (follow the existing raw-fixture pattern of the net-detail tests):

```ts
describe('exposedPorts extraction', () => {
  const inspectRaw = (exposed: Record<string, unknown>) => ({
    Names: ['/web'], State: 'running', Config: { ExposedPorts: exposed },
  });

  it('extracts container ports from Config.ExposedPorts keys', () => {
    const rows = buildContainerRows([inspectRaw({ '80/tcp': {}, '443/tcp': {}, '53/udp': {} })]);
    expect(rows[0].extra).toMatchObject({ exposedPorts: [53, 80, 443] });
  });

  it('serviceDetail carries per-container exposedPorts', () => {
    expect(serviceDetail(inspectRaw({ '8080/tcp': {} })).exposedPorts).toEqual([8080]);
  });

  it('list data without Config yields empty exposedPorts', () => {
    const rows = buildContainerRows([{ Names: ['/x'], State: 'running' }]);
    expect(rows[0].extra).toMatchObject({ exposedPorts: [] });
  });

  it('skips range and malformed keys', () => {
    const rows = buildContainerRows([inspectRaw({ '8000-8010/tcp': {}, 'abc': {}, '80/tcp': {} })]);
    expect(rows[0].extra).toMatchObject({ exposedPorts: [80] });
  });
});
```

- [x] **Step 2: Run → RED** (SDK package test script).
- [x] **Step 3: Implement.** Type `Config?: { Labels?: Record<string, string>; ExposedPorts?: Record<string, unknown> }`. Add:

```ts
/** Container-side listen ports from the image EXPOSE (`Config.ExposedPorts`
 *  keys like "80/tcp"). Ranges and malformed keys are skipped, never guessed.
 *  Absent on Engine-API list payloads (no Config) → []. */
export function exposedPortsOf(c: DockerContainerRaw): number[] {
  const keys = Object.keys(c.Config?.ExposedPorts ?? {});
  const out = new Set<number>();
  for (const k of keys) {
    const port = k.split('/')[0];
    if (!port || port.includes('-')) continue;
    const n = Number(port);
    if (Number.isInteger(n) && n > 0 && n <= 65535) out.add(n);
  }
  return [...out].sort((a, b) => a - b);
}
```

Wire into `serviceDetail` (`exposedPorts: exposedPortsOf(c)`) and `buildContainerRows` (union across members → `extra.exposedPorts`, sorted/deduped, always present). Update the `extra` contract docblock.

- [x] **Step 4: Run → GREEN** + typecheck the SDK package.
- [x] **Step 5 (on approval):** `git add packages/plugin-sdk/src/containerRows.ts packages/plugin-sdk/src/containerRows.test.ts && git commit -m "feat(plugin-sdk): extract Config.ExposedPorts into container rows"`

---

### Task 3: ix-truenas — EXPOSE via SSH inspect + compose fallback (B)

**Files:**
- Modify: `plugins/ix-truenas/src/enrichment.ts` (`buildDockerInspectCommand` :121-210, `DockerContainerInfo`, `parseDockerInspect`, `ServiceNetDetail`/`serviceNetDetails` :40-120)
- Modify: `plugins/ix-truenas/src/index.ts` (`buildContainerRows` :1588-1800 — app-level + per-service `exposedPorts`, `used_ports` container side)
- Add: `plugins/ix-truenas/test/enrichment.test.ts`
- Modify: `api/src/db/schema.ts` (`containers.extra` contract comment — add `exposedPorts`; this task owns the doc update since it lands last of the producers)

**Interfaces:**
- Consumes: nothing from Tasks 1-2 (parallel-safe); produces the `extra.exposedPorts` data Tasks 1/4/8 fold/display/target on.
- Produces: `DockerContainerInfo.exposedPorts: number[]`; `ServiceNetDetail.exposedPorts: number[]`; `exposedPortsFromComposeService(svc): number[]` (exported, pure); `unionExposedPorts(lists): number[]` (exported, pure); per-service `containers[].exposedPorts` when non-empty; app-level `extra.exposedPorts` always present.

- [x] **Step 1: Write the failing tests** — new `plugins/ix-truenas/test/enrichment.test.ts` (export the helpers under test from `enrichment.ts` if not already exported; `parseDockerInspect` is already consumed cross-module by `index.ts`):

```ts
import { parseDockerInspect, exposedPortsFromComposeService, unionExposedPorts } from '../src/enrichment';

// parseDockerInspect keys off a 64-hex container id header — fixtures need one.
const ID64 = 'a'.repeat(64);

describe('parseDockerInspect EXPOSE lines', () => {
  it('collects exposed ports from EXPOSE| lines', () => {
    const out = parseDockerInspect(
      `${ID64}|/web|running|2026-12-01T00:00:00Z\nEXPOSE|80/tcp\nEXPOSE|443/tcp\nEXPOSE|53/udp\n`,
    );
    expect(out[0].exposedPorts).toEqual([53, 80, 443]);
  });

  it('ignores malformed and ranged EXPOSE payloads', () => {
    const out = parseDockerInspect(`${ID64}|/web|running|2026-12-01T00:00:00Z\nEXPOSE|junk\nEXPOSE|80-90/tcp\n`);
    expect(out[0].exposedPorts).toEqual([]);
  });

  it('containers without EXPOSE lines get an empty list', () => {
    const out = parseDockerInspect(`${ID64}|/web|running|2026-12-01T00:00:00Z\n`);
    expect(out[0].exposedPorts).toEqual([]);
  });
});

describe('compose ports fallback', () => {
  it('extracts container-side ports from ports + expose (short syntax)', () => {
    expect(
      exposedPortsFromComposeService({ ports: ['8080:80', '9000/udp', 3000], expose: ['5000'] }),
    ).toEqual([80, 3000, 5000, 9000]);
  });

  it('reads long-syntax mappings via target', () => {
    expect(exposedPortsFromComposeService({ ports: [{ target: 8080, published: 9090, protocol: 'tcp' }] })).toEqual([8080]);
  });

  it('skips range mappings and junk', () => {
    expect(exposedPortsFromComposeService({ ports: ['8080-8090:80-90', 'junk'] })).toEqual([]);
  });
});

describe('unionExposedPorts', () => {
  it('unions, dedupes and sorts', () => {
    expect(unionExposedPorts([[80], [53, 80], undefined, [443]])).toEqual([53, 80, 443]);
  });
});
```

- [x] **Step 2: Run → RED** (`cd plugins/ix-truenas && npx jest` per its package script).
- [x] **Step 3: Implement.**
  - Inspect template: append `{{range $p, $c := .Config.ExposedPorts}}\nEXPOSE|{{$p}}{{end}}` to the `buildDockerInspectCommand` format string (same line style as the `NET|` range).
  - `parseDockerInspect`: handle `EXPOSE|` lines → `cur.exposedPorts` (parse `port/proto`, skip ranges/malformed, sort+dedupe at end of record).
  - `exposedPortsFromComposeService(svc)`: for each `ports` entry — take the segment after the last `:` when present (`"8080:80"` → 80; short `"9000"` → 9000; numbers as-is), strip `/proto`, skip entries containing `-` (ranges) or non-integer results; same for `expose` entries; sort+dedupe.
  - `serviceNetDetails`: populate `ServiceNetDetail.exposedPorts`.
  - `unionExposedPorts(lists)`: flatten, drop non-finite/≤0, dedupe, sort.
  - `index.ts buildContainerRows`: per-service entry gains `exposedPorts` when non-empty (`unionExposedPorts([info?.exposedPorts, svc?.exposedPorts])`); app-level `extra.exposedPorts = unionExposedPorts([...perContainer, ...perService, ...usedPortsContainerSide])` — always present. Extend the `used_ports` parse to also capture the container side of `"host:container"` strings (`/^(\d+)(?::(\d+))?/`, group 2 feeds the union).
  - `api/src/db/schema.ts`: extend the `containers.extra` contract comment with `exposedPorts` (container-side EXPOSE ports; `[]` when the source cannot know; distinct from published `ports`).
- [x] **Step 4: Run → GREEN** + plugin typecheck.
- [x] **Step 5 (on approval):** `git add plugins/ix-truenas/src/enrichment.ts plugins/ix-truenas/src/index.ts plugins/ix-truenas/test/enrichment.test.ts api/src/db/schema.ts && git commit -m "feat(ix-truenas): source exposed ports from inspect EXPOSE and compose config"`

---

### Task 4: API — serialize target fields + OpenAPI (A)

**Files:**
- Modify: `api/src/applications/rows.ts` (`SerializedApplication` :81-95, `serializeApplication` :120-138)
- Modify: `api/src/routes/applications.ts` (`nameMaps` :28-40, `serializeWith` :42-48, `listApplications`/`getApplication` :50-67)
- Modify: `api/src/routes/applications.test.ts`
- Modify: `openapi/unified-network-manager.openapi.yaml` (`Application` schema :20449-20489)

**Interfaces:**
- Consumes: `parseContainerExtraRaw` (Task 1) for defensive extra parsing.
- Produces: `SerializedApplication.ips/ports/exposedPorts: string[]` + `containerState: string | null`; `serializeApplication` opts gain `{ ips?, ports?, exposedPorts?, containerState? }` (defaulted — other callers keep compiling). Tasks 5 (webapp mirror) consumes the shape.

- [x] **Step 1: Write the failing tests** — extend the `applications read routes` describe in `routes/applications.test.ts` (follow the existing fixture/harness pattern):

```ts
it('listApplications includes live inventory target fields', async () => {
  // fixture: app with sourceDeviceId/sourcePluginId/sourceLocator set, plus a
  // containers row (deviceId, pluginId, name matching) with extra
  // { ips: ['10.0.0.5'], ports: [], exposedPorts: [8080] }, state 'RUNNING'
  expect(body[0]).toMatchObject({
    ips: ['10.0.0.5'], ports: [], exposedPorts: ['8080'], containerState: 'RUNNING',
  });
});

it('apps without a matching container row degrade to empty arrays and null state', async () => {
  // fixture: app with sourceDeviceId null (or no containers row)
  expect(body[0]).toMatchObject({ ips: [], ports: [], exposedPorts: [], containerState: null });
});

it('getApplication carries the same target fields', async () => { /* detail route parity */ });
```

- [x] **Step 2: Run → RED.**
- [x] **Step 3: Implement.**
  - `rows.ts`: add the four fields to `SerializedApplication`; opts gain the four values; output `ips: opts.ips ?? []` etc., `containerState: opts.containerState ?? null`. Doc-comment: raw (unfolded) arrays; the health engine folds `ports[0] ?? exposedPorts[0]` for `{port}`.
  - `routes/applications.ts`: extend `nameMaps()` with a third parallel query `db.query.containers.findMany()` → `containerTargets: Map<string, { ips: string[]; ports: string[]; exposedPorts: string[]; containerState: string | null }>` keyed `${c.deviceId}\u0000${c.pluginId}\u0000${c.name}` (same key convention as the workers), values via `parseContainerExtraRaw(c.extra)` + `c.state`. `serializeWith` looks up by `(row.sourceDeviceId, row.sourcePluginId, row.sourceLocator)` and passes the fields. Import `parseContainerExtraRaw` from `'../workers/appObservability'` (precedent: `appMetricCollect.ts` imports from the same module).
  - Check other `serializeApplication` callers (grep) — they keep defaults; only list/detail pass targets.
  - OpenAPI: `Application` schema gains `ips`/`ports`/`exposedPorts` (`{"type":"array","items":{"type":"string"}}`, added to `required`) and `containerState` (`{"type":"string","nullable":true}`, house style, not required).
- [x] **Step 4: Run → GREEN** + `npm run validate:openapi` + full api jest `--maxWorkers=2`.
- [x] **Step 5 (on approval):** `git add api/src/applications/rows.ts api/src/routes/applications.ts api/src/routes/applications.test.ts openapi/unified-network-manager.openapi.yaml && git commit -m "feat(apps): serialize container target fields on application endpoints"`

---

### Task 5: Webapp — Endpoint column + reason tooltip + Probe target block (A)

**Files:**
- Modify: `webapp/src/api/client.ts` (`SerializedApplication` mirror :3065-3083)
- Modify: `webapp/src/pages/Applications.tsx` (columns :22+)
- Modify: `webapp/src/pages/Applications.test.tsx`
- Modify: `webapp/src/pages/ApplicationDetail.tsx` (Health section :283-305)
- Modify: `webapp/src/pages/ApplicationDetail.test.tsx`

**Interfaces:**
- Consumes: Task 4's serialized shape (mirror rule: field-for-field parity).
- Produces: UI only. Endpoint display rule: `ips[0]` + `:` + (`ports[0] ?? exposedPorts[0]`); `—` when no ips.

- [x] **Step 1: Write the failing tests** (follow each page's existing fixture/mock pattern):
  - `Applications.test.tsx`: renders `10.0.0.5:8080` in the Endpoint cell when `ips: ['10.0.0.5'], ports: [], exposedPorts: ['8080']`; renders `—` when `ips: []`; the Status cell carries a `title` containing the health-reason message.
  - `ApplicationDetail.test.tsx`: `data-testid="app-target-section"` renders the resolved target line + the three lists; when `ports: []` and `exposedPorts: [5432]` it shows the EXPOSE-fallback note ("no host publishing — probing the container port"); `containerState: 'STOPPED'` renders the state chip.
- [x] **Step 2: Run → RED** (`cd webapp && npx vitest run src/pages/Applications.test.tsx src/pages/ApplicationDetail.test.tsx --maxWorkers=1`).
- [x] **Step 3: Implement.**
  - `client.ts`: mirror the four fields (parity comment).
  - `Applications.tsx`: insert the **Endpoint** column after Device (`DataTableColumn<SerializedApplication>[]`); mono text; `title` tooltip = full ip list + `published: … / exposed: …` breakdown; Status cell gains `title={app.healthReasons.map(r => r.message).join('\n')}` when non-empty.
  - `ApplicationDetail.tsx`: **Probe target** block at the top of the Health section — state chip (when non-null), target line `ips[0]:port`, lists (IPs / published / exposed), EXPOSE-fallback note when `ports.length === 0 && exposedPorts.length > 0`, and `—`/hint when the app has no inventory match.
- [x] **Step 4: Run → GREEN** + webapp typecheck.
- [x] **Step 5 (on approval):** `git add webapp/src/api/client.ts webapp/src/pages/Applications.tsx webapp/src/pages/Applications.test.tsx webapp/src/pages/ApplicationDetail.tsx webapp/src/pages/ApplicationDetail.test.tsx && git commit -m "feat(webapp): endpoint column and probe-target block on application pages"`

---

### Task 6: D1 — state gate in health evaluation

**Files:**
- Modify: `api/src/workers/appObservability.ts` (`HealthContainerInput`, `selectHealthCandidates`, `runAppHealthCycle`)
- Test: `api/src/workers/appObservability.test.ts`

**Interfaces:**
- Consumes: nothing new (container rows already carry `state`; the selector's `findMany` returns full rows).
- Produces: `HealthContainerInput.state: string`; `HealthSkipDelta { id: string; status: 'UNKNOWN'; reasons: HealthReason[] }`; `selectHealthCandidates` returns `HealthSelection { candidates: HealthCandidate[]; skipped: HealthSkipDelta[] }`. Task 8 builds on this signature.

- [x] **Step 1: Write the failing tests** (update existing selector tests for the new return shape + `state` field as part of RED):

```ts
it('stopped containers produce skip deltas naming the state', () => {
  const sel = selectHealthCandidates({
    apps: [{ id: 'a1', profileId: 'p1', staleSince: null }],
    profiles: [{ id: 'p1', healthChecks: JSON.stringify([{ type: 'tcp', port: 80 }]) }],
    containers: [{ deviceId: 'd1', pluginId: 'pl', name: 'web', extra: '{}', state: 'STOPPED' }],
  });
  expect(sel.candidates).toEqual([]);
  expect(sel.skipped).toEqual([{
    id: 'a1', status: 'UNKNOWN',
    reasons: [{ severity: 'warning', message: 'container state STOPPED — health checks skipped' }],
  }]);
});

it.each(['RESTARTING', 'PAUSED', 'ERROR', 'UNKNOWN'])('state %s also skips', (state) => { /* same shape */ });

it('running containers remain candidates (unchanged behavior)', () => { /* existing fixture + state: 'RUNNING' */ });

it('STALE apps are still excluded entirely (no skip delta)', () => { /* staleSince set → neither list */ });
```

Plus a worker-level test: skip deltas flow through `healthWriteNeeded` (an app flipping HEALTHY → stopped container gets exactly one UNKNOWN write; a second cycle with unchanged state writes nothing).

- [x] **Step 2: Run → RED.**
- [x] **Step 3: Implement.** Add `state: string` to `HealthContainerInput`. In `selectHealthCandidates`, for each app that passes the existing gates (not STALE, profile with ≥1 check, container row found): `row.state === 'RUNNING'` → candidate (as today); otherwise → skip delta with message `` `container state ${row.state} — health checks skipped` `` (warning). Return `{ candidates, skipped }`. In `runAppHealthCycle`, merge `skipped` into the delta list before the write loop — `healthWriteNeeded`/write path untouched. No status-domain change (spec §4).
- [x] **Step 4: Run → GREEN** + full api jest `--maxWorkers=2`.
- [x] **Step 5 (on approval):** `git add api/src/workers/appObservability.ts api/src/workers/appObservability.test.ts && git commit -m "feat(apps): skip health checks for non-running containers"`

---

### Task 7: D2a — seed multi-service workloads from member images

**Files:**
- Modify: `api/src/workers/appAutoSeed.ts` (seed loop :165-208)
- Test: `api/src/workers/appAutoSeed.test.ts`

**Interfaces:**
- Consumes: `matchProfile` (catalog), member images already in `extra.containers[]` (ix-truenas :1695-1709 / SDK `serviceDetail`).
- Produces: `memberImageRefs(extraRaw): string[]` (exported, pure); `MULTI_SERVICE_SEED_MAX_MEMBERS = 4` (exported const). `SeenWorkload.image` may now be a member ref for image-null rows.

- [x] **Step 1: Write the failing tests:**

```ts
it('memberImageRefs reads member images in order, skipping blanks', () => {
  const extra = JSON.stringify({ containers: [{ image: 'postgres:16' }, { image: '' }, { image: 'docker.litellm.ai/berriai/litellm:l' }] });
  expect(memberImageRefs(extra)).toEqual(['postgres:16', 'docker.litellm.ai/berriai/litellm:l']);
});

it('memberImageRefs tolerates malformed extra', () => {
  expect(memberImageRefs('{oops')).toEqual([]);
  expect(memberImageRefs(undefined)).toEqual([]);
});

// cycle-level (follow the existing appAutoSeed harness):
it('seeds image-null rows from the first matching member', async () => {
  // container row: name 'litellm01', image null, extra.containers =
  // [{ image: 'docker.litellm.ai/berriai/litellm:latest' }, { image: 'postgres:16' }]
  // → app seeded with profileId 'litellm', image 'docker.litellm.ai/berriai/litellm:latest'
});

it('does not seed rows above the member cap', async () => {
  // 5 members, first matches a profile → not seeded (MULTI_SERVICE_SEED_MAX_MEMBERS = 4)
});

it('rows with an image set keep the direct path (member fallback never runs)', async () => { /* unchanged */ });
```

- [x] **Step 2: Run → RED.**
- [x] **Step 3: Implement.** In the seed loop, replace `if (!c.image) continue;` with the member fallback (spec §5 D2a):

```ts
let image = c.image;
let profile = image ? matchProfile(image, profiles) : null;
if (!profile) {
  const members = memberImageRefs(c.extra);
  if (members.length > 0 && members.length <= MULTI_SERVICE_SEED_MAX_MEMBERS) {
    for (const ref of members) {
      const p = matchProfile(ref, profiles);
      if (p) { profile = p; image = ref; break; } // first matched member wins
    }
  }
}
if (!profile) continue;
```

`memberImageRefs`: defensive JSON parse → `containers[]` → `image` strings (non-empty, in order). Comment the cap rationale: large stacks (37-service platform stacks) seeded under one member's profile are noise; they need per-service applications (follow-up).
- [x] **Step 4: Run → GREEN** + full api jest `--maxWorkers=2`.
- [x] **Step 5 (on approval):** `git add api/src/workers/appAutoSeed.ts api/src/workers/appAutoSeed.test.ts && git commit -m "feat(apps): seed multi-service workloads from member images"`

---

### Task 8: D2b — member-aware health targeting

**Files:**
- Modify: `api/src/workers/appObservability.ts` (`HealthProfileInput`, `selectHealthCandidates`)
- Test: `api/src/workers/appObservability.test.ts`

**Interfaces:**
- Consumes: Task 6's `HealthSelection`; `matchProfile` from `applications/catalog`; per-service `exposedPorts` (Tasks 2-3) when present.
- Produces: `HealthProfileInput.imageMatchers: string`; candidate `target` overridden to the matched member on multi-member rows.

- [x] **Step 1: Write the failing tests:**

```ts
it('targets the profile-matched member on multi-member rows', () => {
  const extra = JSON.stringify({
    ips: ['10.35.2.1', '10.35.2.2'], ports: [], exposedPorts: [4000, 5432],
    containers: [
      { service: 'litellm', image: 'docker.litellm.ai/berriai/litellm:latest', ip: '10.35.2.1', exposedPorts: [4000] },
      { service: 'postgres', image: 'postgres:16', ip: '10.35.2.2', exposedPorts: [5432] },
    ],
  });
  const sel = selectHealthCandidates({
    apps: [{ id: 'a1', profileId: 'litellm', staleSince: null }],
    profiles: [{
      id: 'litellm',
      healthChecks: JSON.stringify([{ type: 'http', url: 'http://{ip}:{port}/health/liveness', expectStatus: 200 }]),
      imageMatchers: JSON.stringify(['^litellm$']),
    }],
    containers: [{ deviceId: 'd1', pluginId: 'pl', name: 'litellm01', extra, state: 'RUNNING' }],
  });
  expect(sel.candidates[0].target).toEqual({ ips: ['10.35.2.1'], ports: ['4000'] });
});

it('falls back to the app-level target when no member matches the profile', () => { /* member images match nothing → app target unchanged */ });
it('falls back when the matched member has no ip', () => { /* member without ip → app-level */ });
it('single-member rows keep the app-level target', () => { /* containers.length === 1 → unchanged */ });
it('member exposedPorts win over the app-level fold when present', () => { /* member.exposedPorts: [] → app-level ports */ });
```

- [x] **Step 2: Run → RED.**
- [x] **Step 3: Implement.** Add `imageMatchers: string` to `HealthProfileInput` (the selector's `appProfiles.findMany` already returns the column; parse defensively `JSON.parse → string[]`, `[]` on malformed). In `selectHealthCandidates`, for RUNNING candidates whose container row parses to `containers.length > 1`: find the first member with a string `image` that `matchProfile(member.image, [profile])` matches **and** a string `ip` → `target = { ips: [member.ip], ports: member.exposedPorts?.length ? member.exposedPorts.map(String) : appTarget.ports }`. Any miss → app-level target (unchanged). Import `matchProfile` from `'../applications/catalog'`.
- [x] **Step 4: Run → GREEN** + full api jest `--maxWorkers=2`.
- [x] **Step 5 (on approval):** `git add api/src/workers/appObservability.ts api/src/workers/appObservability.test.ts && git commit -m "feat(apps): member-aware health targeting on multi-service rows"`

---

### Task 9: D3 — zabbix proxy/agent profiles + docs

**Files:**
- Modify: `api/src/applications/presets.ts` (after the zabbixweb profile)
- Modify: `api/src/applications/presets.test.ts`
- Modify: `docs/APPS-METRICS.md` (profile table)

**Interfaces:**
- Consumes: nothing (pure catalog additions). New ids propagate to installs via `missingBuiltinProfiles` (insert-if-absent).
- Produces: `zabbixproxy` (tcp 10051), `zabbixagent` (tcp 10050).

- [x] **Step 0: Verify endpoints first** (profile recipe, verified-or-downgrade): fetch the Docker Hub image configs for `zabbix/zabbix-proxy-mysql:alpine-7.4.11` and `zabbix/zabbix-agent2:alpine-7.4.11` (layer-2: `Config.ExposedPorts`), and cite the Zabbix docs defaults (layer-4: proxy listens on 10051, agent `ListenPort` 10050). Live-probe evidence already recorded in the spec (10.26.1.2:10051, 10.26.1.3:10050, 10.26.1.18:10050 OPEN, 2026-12-27). If registry config contradicts the docs, downgrade per the ledger rule and record it.
- [x] **Step 1: Write the failing tests** — new describe in `presets.test.ts`:

```ts
describe('zabbix proxy/agent profiles', () => {
  it('match production proxy/agent images by basename', () => {
    expect(matchProfile('zabbix/zabbix-proxy-mysql:alpine-7.4.11', BUILTIN_PROFILES)?.id).toBe('zabbixproxy');
    expect(matchProfile('zabbix/zabbix-agent2:alpine-7.4.1', BUILTIN_PROFILES)?.id).toBe('zabbixagent');
    expect(matchProfile('zabbix/zabbix-agent:alpine-7.4.11', BUILTIN_PROFILES)?.id).toBe('zabbixagent');
  });

  it('never shadow the mysql DB backends or the server/web profiles', () => {
    expect(matchProfile('mysql:9.3.0', BUILTIN_PROFILES)?.id).not.toBe('zabbixproxy');
    expect(matchProfile('zabbix/zabbix-server-pgsql:7.4.11-alpine', BUILTIN_PROFILES)?.id).toBe('zabbixserver');
    expect(matchProfile('zabbix/zabbix-web-nginx-pgsql:7.4.11-alpine', BUILTIN_PROFILES)?.id).toBe('zabbixweb');
  });

  it('ship tcp-only checks with literal documented ports', () => {
    expect(BUILTIN_PROFILES.find((p) => p.id === 'zabbixproxy')?.healthChecks)
      .toEqual([{ type: 'tcp', port: 10051 }]);
    expect(BUILTIN_PROFILES.find((p) => p.id === 'zabbixagent')?.healthChecks)
      .toEqual([{ type: 'tcp', port: 10050 }]);
  });
});
```

(The builtin invariant test — every profile ≥1 check — already covers the rest.)

- [x] **Step 2: Run → RED.**
- [x] **Step 3: Implement.** Add the two profiles with verification comments (source + date per house style):

```ts
  // Zabbix proxy: listens for server/agent connections on TCP 10051 by
  // default (Zabbix proxy docs); no unauthenticated HTTP surface — TCP-only
  // (same reasoning as zabbixserver). Live-verified 2026-12-27:
  // 10.26.1.2:10051 open (zabbix04-proxy01, prod fleet).
  profile('zabbixproxy', 'Zabbix Proxy',
    ['^zabbix-proxy-mysql$', '^zabbix-proxy-pgsql$', '^zabbix-proxy-sqlite3$'],
    [{ type: 'tcp', port: 10051 }]),
  // Zabbix agent / agent2: default ListenPort 10050 (Zabbix agent docs).
  // Live-verified 2026-12-27: 10.26.1.3:10050 + 10.26.1.18:10050 open (prod).
  profile('zabbixagent', 'Zabbix Agent', ['^zabbix-agent2$', '^zabbix-agent$'],
    [{ type: 'tcp', port: 10050 }]),
```

Add the two `APPS-METRICS.md` table rows (health-only; ports + verification note; "metrics graduate later" per the zabbixserver precedent).
- [x] **Step 4: Run → GREEN** + full api jest `--maxWorkers=2`.
- [x] **Step 5 (on approval):** `git add api/src/applications/presets.ts api/src/applications/presets.test.ts docs/APPS-METRICS.md && git commit -m "feat(apps): zabbix proxy/agent health profiles"`

---

### Task 10: Full battery + prod verification checklist

- [ ] **Step 1:** `cd api && npx jest --maxWorkers=2` (full suite).
- [ ] **Step 2:** SDK + ix-truenas package test scripts; `cd webapp && npx vitest run --maxWorkers=1` (full suite).
- [ ] **Step 3:** `npm run validate:openapi`; typecheck each touched package.
- [ ] **Step 4:** Review the diff against the spec's Flagged decisions; confirm no stray files staged (explicit paths only; `git status` clean of extras).
- [ ] **Step 5 (post-deploy, separate authorization):** prod verification checklist —
  - `{port}` apps flip `UNKNOWN → HEALTHY` where the service is actually up (easyreservation ×18 first);
  - stopped workloads (tor relays, zabbix04-proxy09) show `UNKNOWN` + "container state STOPPED — health checks skipped";
  - `litellm01` + ~25 zabbix proxies + ~10 agents appear in the Applications list with Endpoint cells;
  - ApplicationDetail shows the Probe target block with published/exposed breakdown;
  - `containers.extra.exposedPorts` present on ix-truenas + generic-ssh rows (`get_containers`);
  - workers stay healthy (0 beat errors) after a few cycles.

## Out of Scope

Phase C (`managementAddress` + `portMappings` reachable-endpoint model — user-deferred); per-service applications; metrics-worker state gate + member targeting; docker-plugin `exposedPorts` (Engine-API list lacks `Config`); digest-only image resolution; further profiles (mailcow, immich, tor relays, backup sidecars); Containers-page display of `exposedPorts`; MCP `apps:read` scope for the agent token. All tracked in the spec's Follow-ups.