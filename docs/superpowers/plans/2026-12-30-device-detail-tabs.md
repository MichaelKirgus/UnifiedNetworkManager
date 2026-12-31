# Device Detail Page — Tab Restructure + Config Page Merge Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restructure the device detail page into five `PageTabs` tabs (Overview / Metrics / Diagnostics / Logs / Config) and retire the standalone `/devices/:deviceId/config` page by merging its content into the Config tab, with the old URL redirecting to the new tab.

**Architecture:** Single-page restructure in `webapp/src/`. `DeviceDetail.tsx` gains a URL-driven `PageTabs` bar (`?tab=` via `useSearchParams`, Devices-page precedent) and wraps its existing sections in tab conditionals; page chrome (header, banners, back link, dialogs) stays outside the conditional. `DeviceConfig.tsx`'s body is extracted verbatim into a new `DeviceConfigPanel.tsx` component rendered by the Config tab; the standalone page file is deleted and its route becomes a `<Navigate>` redirect (Groups-merge precedent). Frontend-only: no API, OpenAPI, permission-catalog, or nav changes.

**Tech Stack:** React + TypeScript + Vite + Tailwind, `@tanstack/react-query`, react-router-dom (`useSearchParams`, `Navigate`, `useParams`), vitest + @testing-library.

**Spec:** No separate spec doc (small change, design approved in chat 2026-12-30 — approach A: merge Config into DeviceDetail as a tab). Decisions recorded under **Design decisions** below.

## Design decisions

- **Tabs:** `PageTabs` from `webapp/src/components/PageTabs.tsx` (house pattern). Tab ids: `'overview' | 'metrics' | 'diagnostics' | 'logs' | 'config'`, labels "Overview", "Metrics", "Diagnostics", "Logs", "Config" (no icons, no count badges in v1).
- **URL-driven tab state** (Devices.tsx precedent, NOT Storage's local useState): the retired config URL must deep-link to `?tab=config`, so tab state lives in `useSearchParams`. Default tab `'overview'` = param absent; `setTab` sets/deletes the param with `{ replace: true }` and preserves other params (`new URLSearchParams(searchParams)`). A `?tab=` value that is not in the *gated* tab list falls back to `'overview'` (Devices.tsx fallback pattern) — validity re-evaluates each render, so a `?tab=config` deep link lands on Config once `hasDeviceConfig` resolves true, and stays on Overview if the device has no config-capable plugin.
- **Tab gating (capability/permission-gated, hidden when unavailable — mirrors today's section render conditions):**
  - Overview, Metrics: always.
  - Diagnostics: `diagnosticsPlugin !== null` (today's `{diagnosticsPlugin && <DeviceDiagnosticsSection …/>}` condition).
  - Logs: `can('logs:read')` (today's section condition).
  - Config: `hasDeviceConfig` (existing memo in DeviceDetail; today's Config-button condition).
- **Tab contents (existing markup moved, not rewritten):**
  - Overview = Identity card + Plugins card + IP-addresses card (today's order minus Diagnostics).
  - Metrics = the monitoring loading/error lines + per-plugin `snapshots.map` sections.
  - Diagnostics = `<DeviceDiagnosticsSection …/>` (unchanged props).
  - Logs = the logs section (TimeRangeFilter + level select + DataTable) — `storageKey="device-detail-logs"` stays **byte-identical** (saved column prefs are keyed on it).
  - Config = `<DeviceConfigPanel device={device} plugins={pluginsQuery.data ?? []} />`.
- **Panel extraction:** new `webapp/src/components/DeviceConfigPanel.tsx` — `DeviceConfig.tsx` lines 33–560 moved essentially verbatim (configAssignments derivation, defaultPluginId, selectedPluginId state, `['deviceState', deviceId, activePluginId]` + `['pluginActions', …]` queries, ActionDialog/BulkActionDialog, NavLock effect, StateSectionCard/TableSection/SwitchSection/EnclosureSection/StateItemRow/ActionButton/humanize/formatField helpers). Only the page shell is dropped: `Layout`, the "Back to" `Link`, the `!device` loading return, and the header actions — the plugin selector + Refresh move into a small toolbar row (flex, gap-2, right-aligned) at the top of the panel content. Rationale for keeping them in-panel instead of the PageTabs `actions` slot: both controls are bound to the panel's internal `stateQuery`/`selectedPluginId`; the actions slot is for page-level actions (Dhcp/Mail precedent lifts page-level buttons, not panel-bound query controls).
- **DeviceDetail header:** the Config `Link` button (Settings2 icon) is removed — the tab bar replaces it. All other header actions stay (StatusBadge/disabled chip, Shell, Files, Refresh now, polling toggle, Clone, Delete). The `Settings2` import becomes dead and is removed in the same change.
- **Error banners, back-link row, and all five dialogs** (add plugin, add IP, settings, console, file browser) stay outside the tab conditional — page-level chrome survives switches. The panel's own dialogs live inside the panel; they are modal overlays that swallow clicks, so tabs can't be switched mid-action.
- **Query behavior unchanged:** monitoring/telemetry/logs queries keep their current `enabled` gating (always-on per permissions, not per tab) — minimizing behavior change in a restructure; deviceState/pluginActions fetch only while the Config tab is mounted (a win, no wiring needed).
- **Route retirement (four touchpoints, audited):**
  - `navItems.ts`: no entry for the config page (it was never in the sidebar) — verify with grep, no change expected.
  - `PAGE_PERMISSIONS` in App.tsx: config route uses an inline `permission="devices:read"` on its `<Route>`, not a PAGE_PERMISSIONS entry — verify with grep, no change expected.
  - App.tsx `<Route>`: `/devices/:deviceId/config` element becomes `<DeviceConfigRedirect />` (new exported component in App.tsx: `useParams` + `<Navigate to={`/devices/${deviceId}?tab=config`} replace />`, no `Page` wrapper — Groups precedent uses a bare Navigate; the target route carries the guard).
  - Page component: `DeviceConfig.tsx` deleted after extraction; `DeviceConfigPanel.tsx` replaces it.
  - **Permission edge case: none** — both the old config route and the detail route require `devices:read`, so no user can be locked out by the host route guard. State this in the PR description.
- **Devices.tsx row button:** `navigate(`/devices/${row.id}/config`)` → `navigate(`/devices/${row.id}?tab=config`)`; button `title` "Open config page" → "Open configuration"; `aria-label` unchanged.
- **Redirect testability:** `DeviceConfigRedirect` is a named export of App.tsx so a tiny test can render it in a MemoryRouter + Routes harness without rendering the App shell.
- **Execution-mode toggle follows the Config tab:** `Layout.tsx` gates the top-bar Read-Only/Plan/Execute toggle (and the page-level read-only banner) to plan-workflow pages via `isPlanActionPath`, which today recognizes the old config page by its `/config` URL suffix. After the merge the Config tab lives at `/devices/:id?tab=config`, so that suffix check stops matching and the toggle would render **disabled** on the Config tab — a regression vs. the old page, and the retired URL's last live reference (Task 3's dead-code grep for the literal `deviceId/config` misses it, because that regex matches any path segment). Fix (Task 3, Step 4): recognize `/devices/:id` plus `tab=config` in the search string instead, and make `Layout` react to `location.search` via `useLocation` so the toggle flips as tabs switch. `ActionDialog`'s dialog-level readonly banner is untouched; Layout always renders inside the app `BrowserRouter` and the page tests mock it, so no test renders the real shell.
- **Non-goals:** no new empty states, no icon/badge additions, no re-fetch-gating changes for logs, no DeviceConfigPanel unit-test file (the panel has no tests today; host-page tab tests cover the merge — panel-internal logic like bulk selection is out of scope for this restructure).

## Global Constraints

- **No commit, no push without explicit user authorization** (house rule — commits and pushes are separate authorizations). When authorized: stage by explicit path only, never `git add -A`.
- Work in a **git worktree** off `origin/main` (the shared checkout `/opt/data/UnifiedNetworkManager` is on another session's branch `feat/gateway-groups-health` with dirty files — never switch branches there). Egress to GitHub is intermittent — retry-loop fetches; never trust a single attempt.
- webapp install: `npm install --legacy-peer-deps --no-audit --no-fund` (plain `npm ci` ERESOLVEs); `npm install` rewrites `package-lock.json` — restore it (`git checkout -- package-lock.json`) before any staging.
- Full vitest suite runs with `--maxWorkers=1` (8 GiB container; default workers OOM-kill randomly). Known flake-prone files time out under load and are never regressions — re-run failed files in isolation, then re-run the suite sequentially.
- Gate verdicts come from fresh runs on the current tree with real exit codes — never piped through head/tail/grep, never copied from an earlier run. `npm run build` (the tsc gate) runs separately from vitest — vitest does NOT typecheck; run the build before declaring done. The terminal guard may refuse a one-shot `vite build` as a "long-lived server" — rerun it backgrounded with output to a log file and poll.
- Frontend-only change: no OpenAPI spec, no `api/src` changes, no permission-catalog changes, no navItems changes.
- No new styling: `PageTabs` is the shared component; panel toolbar reuses existing class strings from the moved code; no hardcoded colors; 12px (`text-xs`) floor for any text.
- Detail-page tests need a real `MemoryRouter` + `Routes` wrapper (the page calls `useNavigate()` unconditionally and reads `useParams`); the first `await screen.findBy*` must target data-dependent content (a row/cell value), never unconditional chrome; every test file needs explicit `afterEach(cleanup)` (no global auto-cleanup in this repo).

## Review Focus

1. **Old bookmark `/devices/<id>/config` must land on the Config tab, not 404** — the redirect must interpolate `deviceId` and carry `?tab=config`. → Pinned by the redirect test in `webapp/src/App.test.tsx` (Task 3).
2. **`?tab=config` deep link on a device with no `deviceState`-capable plugin must fall back to Overview — no dead/empty tab** — tab validity is derived from the gated tab list, and `hasDeviceConfig` resolves asynchronously. → Pinned by DeviceDetail test "falls back to Overview" (Task 1/2).
3. **Tab content exclusivity — no cross-tab bleed** (e.g. the metric grid or the logs table must never render while another tab is active; the old single-scroll layout must be fully gone). → Pinned by the exclusivity assertions in the DeviceDetail switch tests (Task 1/2).
4. **Gated tabs never render for unauthorized users** — Logs tab without `logs:read`; Config tab without a `deviceState`-capable plugin. → Pinned by the permission-seeded and capability-variant DeviceDetail tests (Task 1/2).
5. **Saved table prefs survive the restructure** — the logs DataTable's `storageKey="device-detail-logs"` must be byte-identical (changing it silently discards users' column layouts). → Structural: the prop is not touched; verified by diff review in Task 3's gate step (not DOM-observable).
6. **The execution-mode toggle works on the Config tab** — the top-bar Read-Only/Plan/Execute toggle must be enabled while the Config tab is active (its actions flow through the plan workflow) and disabled on the other tabs, and the retired `/config` regex must not linger in `Layout.tsx`. → Pinned by the Task 3 Step 4 change, the dead-code gate, and the dev-server eyeball.

---

### Task 1: Worktree + failing DeviceDetail tab tests (RED)

**Files:**
- Create: `webapp/src/pages/DeviceDetail.test.tsx` (in the worktree)
- Test: same file

**Interfaces:**
- Consumes: nothing (first task).
- Produces: `DeviceDetail.test.tsx` with fixtures + `renderPage(initialEntries?)` harness + nine tests describing the tab contract. Task 2 makes them pass.

**Context the implementer needs:**
- Worktree: `git -C /opt/data/UnifiedNetworkManager fetch origin` (retry-looped), then `git -C /opt/data/UnifiedNetworkManager worktree add /opt/data/worktrees/device-detail-tabs -b feat/device-detail-tabs origin/main`.
- Install: `cd /opt/data/worktrees/device-detail-tabs/webapp && npm install --legacy-peer-deps --no-audit --no-fund`, then `git checkout -- package-lock.json`.
- Test scaffolding follows the `webapp/src/pages/Storage.test.tsx` / `Containers.test.tsx` precedent (the tab-split test precedents): `// @vitest-environment jsdom` docblock; `vi.mock('../components/Layout')` rendering a bare fragment (NOTE: this drops the Layout `title`/`actions` — assert against children content, not the header); partial `vi.mock('../api/client')` spreading `importActual` and keeping the REAL `ApiError`; `afterEach(cleanup)`; `QueryClientProvider` with a fresh client per render (`retry: false`).
- The mock's method list comes from grepping, never presuming: `grep -oE 'api\.[a-zA-Z]+' src/pages/DeviceDetail.tsx | sort -u` (expected today: devices, plugins, secrets, monitoring, deviceTelemetry, logs, pluginMetrics, deleteDevice, updateDevice, cloneDevice, refreshDevices, addDevicePlugin, removeDevicePlugin, setPrimaryPlugin, addDeviceIp, removeDeviceIp) — plus `deviceState`, `pluginActions` once Task 2's panel exists (the panel is inside the same module graph, so declare them in Task 2's pass run; declaring them early is harmless).
- Fixture shapes follow the interfaces in `webapp/src/api/client.ts` (grep `MetricDescriptor`, `StateSection`, `StateItem`, the `api.devices()` row type, `DeviceAddress`) — do not guess fields.
- Fixture uniqueness rule: every string asserted in one region must be unique across all regions the page can render (a marker that appears in two tabs makes `getByText` ambiguous and fails RED for the wrong reason).
- Permissions: seed the real key before render — `localStorage.setItem('unm:permissions', JSON.stringify(['logs:read']))` — and `localStorage.removeItem('unm:permissions')` in `afterEach` (Files.test.tsx precedent; `can()` re-reads localStorage on every call). Default (unseeded) renders exercise the no-logs:read path.

- [ ] **Step 1: Create the worktree, install webapp deps, copy this plan in**

Run the commands above. Then copy this plan file into the worktree — it lives untracked in the shared checkout and a fresh `origin/main` worktree does NOT contain it, so Task 4's `git add` of the plan path would fail without this:
`cp /opt/data/UnifiedNetworkManager/docs/superpowers/plans/2026-12-30-device-detail-tabs.md /opt/data/worktrees/device-detail-tabs/docs/superpowers/plans/`
Expected: worktree on branch `feat/device-detail-tabs`; `node_modules` present; `package-lock.json` restored (clean `git status` for it); plan file present in the worktree.

- [ ] **Step 2: Write the test file — fixtures and harness**

Fixtures (concrete values; adapt field names to the api/client interfaces, keep the VALUES):
- `deviceRow`: `{ id: 'dev-1', name: 'core-sw-01', vendor: 'Mikrotik', model: 'CCR2004', enabled: true, ips: [{ id: 'ip-1', address: '10.36.3.1', isPrimary: true }, { id: 'ip-2', address: '10.99.0.1', isPrimary: false }], plugins: [ { id: 'asg-1', pluginId: 'routeros', pluginName: 'RouterOS', isPrimary: true, pluginOnline: true, pluginCapabilities: ['deviceState'], … }, { id: 'asg-2', pluginId: 'snmp', pluginName: 'SNMP', isPrimary: false, pluginOnline: false, pluginCapabilities: ['diagnostics'], … } ] }` (fill remaining assignment fields — effectiveCapabilities, credentialSlots, secretLabel — per the interface; capability chips must include `deviceState` on the routeros assignment for `hasDeviceConfig`).
- `pluginsCatalog`: routeros plugin with `capabilities: ['deviceState']`; snmp plugin with `capabilities: ['diagnostics']`.
- `monitoringResp`: `{ health: 'ok', healthReasons: [], snapshots: [{ pluginId: 'routeros', health: 'ok', collectedAt: '2026-12-30T10:00:00Z', metrics: { 'system.cpuLoad': 0.42 }, metricDescriptors: [{ key: 'system.cpuLoad', group: 'System', label: 'CPU load', visualization: 'gauge', … }] }] }` — label `'CPU load'` is the Metrics-tab marker, unique to that region.
- `telemetryResp`: `{ history: [] }`; `logsResp`: `{ rows: [], total: 0 }`.
- `stateResp`: `{ state: { sections: [{ id: 'ports', label: 'Ports', kind: 'table', items: [{ key: 'ether1', title: 'ether1', fields: { speed: '1G' }, status: 'up', actions: [] }] }] } }` — `'Ports'`/`'ether1'` are the Config-tab markers.
- `actionsResp`: `{ actions: [] }`.
- Marker map (assert these per tab): Overview → `'Firmware version'`, `'IP addresses'`, `'10.99.0.1'`; Metrics → `'CPU load'`; Diagnostics → the DeviceDiagnosticsSection's own section-title string (read the component's heading text and use it verbatim); Logs → the `'Logs'` section heading; Config → `'ether1'`.

Harness:

```tsx
function renderPage(initialEntries: string[] = ['/devices/dev-1']) {
  return render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={initialEntries}>
        <Routes><Route path="/devices/:deviceId" element={<DeviceDetail />} /></Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}
```

- [ ] **Step 3: Write the nine tests**

1. `'renders Overview by default with identity, plugins and IPs'` — first `await screen.findByText('10.99.0.1')` (data-dependent wait); then `getByRole('tab', { name: 'Overview' })` has `aria-selected="true"`; `'Firmware version'` and `'IP addresses'` present; Metrics marker `'CPU load'` absent; no `getByRole('tab', { name: /Logs/ })` (unseeded permissions).
2. `'switches to Metrics and shows the metric grid, hiding Overview content'` — click tab Metrics; `await findByText('CPU load')`; `'Firmware version'` and `'10.99.0.1'` gone (exclusivity).
3. `'shows the Config tab for a config-capable device and renders device-state sections'` — click tab Config; `await findByText('ether1')`; `'Firmware version'` gone.
4. `'hides the Config tab when no assigned plugin has deviceState'` — render a variant device whose assignments carry no `deviceState` capability (override EVERY inherited field that could carry it — spread-variant fixtures inherit the base's capabilities otherwise); `queryByRole('tab', { name: /Config/ })` is null.
5. `'shows the Logs tab when logs:read is present and hides it without'` — seed `localStorage` with `['logs:read']` before render: tab present; unseeded render in the same test (or a second render after `removeItem`): tab absent.
6. `'deep link ?tab=config opens the Config tab'` — `renderPage(['/devices/dev-1?tab=config'])`; `await findByText('ether1')`; Config tab `aria-selected="true"`.
7. `'falls back to Overview for ?tab=config when the device has no config capability'` — no-deviceState variant + `?tab=config`; Overview marker `'Firmware version'` present after the data lands; no Config tab.
8. `'chrome survives tab switches'` — `'Back to devices'` link present; switch to Metrics; still present; switch back to Overview; Overview content restored (`'Firmware version'` again).
9. `'keeps the logs storageKey byte-identical'` — with `logs:read` seeded and on the Logs tab, assert the DataTable renders (search placeholder present). The storageKey itself is structural — this test pins that the logs table still mounts inside the tab.

Assertion mechanics per house rules: tab buttons via `getByRole('tab', …)` + `aria-selected`; repeated values via `getAllByText`; locale-formatted numbers never hardcoded — fixture values stay under 1000 where a number is asserted.

- [ ] **Step 4: Run the tests to verify they fail (RED)**

Run: `cd /opt/data/worktrees/device-detail-tabs/webapp && npx vitest run src/pages/DeviceDetail.test.tsx`
Expected: FAIL — the page renders one long scroll with no `role="tablist"`; every tab assertion fails (tests 1–9 fail for the missing tab bar, which is the correct RED reason). If a failure is a fixture/type error instead, fix the fixture against the api/client interfaces and re-run until the failure reason is "no tabs".

- [ ] **Step 5: Record the RED state**

Note the failing test count + one representative failure message in the batch record. Do NOT commit (no authorization).

---

### Task 2: Extract DeviceConfigPanel + wire the tabs (GREEN)

**Files:**
- Create: `webapp/src/components/DeviceConfigPanel.tsx`
- Modify: `webapp/src/pages/DeviceDetail.tsx`
- Test: `webapp/src/pages/DeviceDetail.test.tsx` (from Task 1 — made green; add `deviceState`/`pluginActions` to the api mock if not already declared)

**Interfaces:**
- Consumes: Task 1's test file (the contract); `PageTabs` (`webapp/src/components/PageTabs.tsx` — `tabs`, `value`, `onChange`, optional `actions`); existing `hasDeviceConfig`/`diagnosticsPlugin` memos and `can()` in DeviceDetail.
- Produces: `DeviceConfigPanel` default export — `function DeviceConfigPanel({ device, plugins }: { device: <devices-row type from api/client>; plugins: Plugin[] })` (no other exports needed; Task 3 does not import it). `DetailTab` type stays local to DeviceDetail.

- [ ] **Step 1: Create `DeviceConfigPanel.tsx`**

Move `DeviceConfig.tsx`'s content (lines 33–560 on origin/main) essentially verbatim:
- Props `{ device, plugins }` replace the internal `devicesQuery`/`pluginsQuery` (DeviceDetail already holds both; pass them in — no duplicate queries, no prop drilling beyond these two).
- Keep: `configAssignments` memo (derives from `device.plugins` + `plugins`), `defaultPluginId`, `selectedPluginId`/`activePluginId`, `stateQuery` (`['deviceState', device.id, activePluginId]`, refetchInterval 30_000), `actionsQuery` (`['pluginActions', activePluginId]`, gated `can('plugins:read')`), `canApply = can('configs:apply')`, dialog + bulkDialog state, the NavLock effect (useNavLock has a no-op default context — safe without a provider), all section-card helpers and `ActionButton`/`humanize`/`formatField`.
- Drop: `Layout`, the back `Link`, the `!device` loading return, `useParams`.
- Add a toolbar row at the top of the content: plugin `<select>` (rendered only when `configAssignments.length > 1`, same markup/className as the old header select) + Refresh button (same markup as the old header button, `stateQuery.refetch()`), right-aligned (`flex items-center justify-end gap-2`).
- Keep the empty/error/loading states ("No assigned plugin supports live device configuration…", error banner, "Loading device state…") inside the panel.
- Quick syntax gate: `npx esbuild src/components/DeviceConfigPanel.tsx --loader:.tsx=tsx --jsx=automatic --outfile=/dev/null`.

- [ ] **Step 2: Wire tabs into `DeviceDetail.tsx`**

- Add imports: `PageTabs`, `useSearchParams`, `DeviceConfigPanel`; add `DetailTab` type; remove the Config `Link` button block and the `Settings2` import (grep `Settings2` after the edit — it must have zero hits in the file; `tsc` does NOT catch unused imports here).
- Tab state (Devices.tsx pattern):

```tsx
const [searchParams, setSearchParams] = useSearchParams();
const tabParam = searchParams.get('tab');
const detailTabs: PageTab<DetailTab>[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'metrics', label: 'Metrics' },
  ...(diagnosticsPlugin ? [{ id: 'diagnostics' as const, label: 'Diagnostics' }] : []),
  ...(can('logs:read') ? [{ id: 'logs' as const, label: 'Logs' }] : []),
  ...(hasDeviceConfig ? [{ id: 'config' as const, label: 'Config' }] : []),
];
const tab: DetailTab = detailTabs.some((t) => t.id === tabParam) ? (tabParam as DetailTab) : 'overview';
const setTab = (next: DetailTab) => {
  const p = new URLSearchParams(searchParams);
  if (next === 'overview') p.delete('tab'); else p.set('tab', next);
  setSearchParams(p, { replace: true });
};
```

(`PageTab` type import from PageTabs; keep the `diagnosticsPlugin`/`hasDeviceConfig` memos — they now gate tabs instead of a button.)
- Render `<PageTabs tabs={detailTabs} value={tab} onChange={setTab} />` after the back-link row + error banners, before the tab content. No `actions` slot.
- Wrap sections: `{tab === 'overview' && …}` around Identity + Plugins + IP-addresses cards (in that order); `{tab === 'metrics' && …}` around the monitoring loading/error + snapshots map; `{tab === 'diagnostics' && diagnosticsPlugin && <DeviceDiagnosticsSection … />}` (props unchanged); `{tab === 'logs' && can('logs:read') && …}` around the logs section (storageKey untouched); `{tab === 'config' && hasDeviceConfig && device && <DeviceConfigPanel device={device} plugins={pluginsQuery.data ?? []} />}`.
- Error banners, back-link row, and all dialogs stay outside the conditional (do not move them).

- [ ] **Step 3: Run the new tests to verify they pass (GREEN)**

Run: `cd /opt/data/worktrees/device-detail-tabs/webapp && npx vitest run src/pages/DeviceDetail.test.tsx`
Expected: all nine tests PASS. If a Metrics-tab marker fails, check what `MetricView` actually renders for the fixture descriptor and adjust the marker to a string MetricView really renders (keep uniqueness); if Config-tab assertions race, the panel's `stateQuery` needs the mocked `deviceState` declared in the api mock — add it and re-run.

- [ ] **Step 4: Typecheck gate**

Run: `cd /opt/data/worktrees/device-detail-tabs/webapp && npx tsc --noEmit` (or `npm run build` — if the terminal guard refuses `vite build` as long-lived, rerun backgrounded with output to a log file and poll it).
Expected: exit code 0, no errors. Fix any TS18048-style narrowing gaps per house rules (guard the derived variable, not the source).

- [ ] **Step 5: Record the GREEN state**

Note the passing count in the batch record. Do NOT commit.

---

### Task 3: Route retirement — redirect, Devices button, page deletion, full gates

**Files:**
- Modify: `webapp/src/App.tsx` (route element + new exported `DeviceConfigRedirect`; remove the `DeviceConfig` import)
- Modify: `webapp/src/pages/Devices.tsx` (row config-button navigation target + title)
- Modify: `webapp/src/components/Layout.tsx` (execution-mode toggle gating — recognize the Config tab instead of the retired `/config` URL)
- Delete: `webapp/src/pages/DeviceConfig.tsx`
- Create: `webapp/src/App.test.tsx` (redirect test)

**Interfaces:**
- Consumes: Task 2's tabbed DeviceDetail (the redirect target `?tab=config` must resolve to the Config tab).
- Produces: `DeviceConfigRedirect` — named export of `webapp/src/App.tsx`, `function DeviceConfigRedirect(): ReactElement` (uses `useParams<{ deviceId: string }>()`, renders `<Navigate to={`/devices/${deviceId}?tab=config`} replace />`).

- [ ] **Step 1: Add the redirect + swap the route in App.tsx**

Define and export `DeviceConfigRedirect` at module level in App.tsx; replace the `/devices/:deviceId/config` route element with `<DeviceConfigRedirect />` (keep the path; drop the `<Page permission>` wrapper — a bare Navigate is the Groups precedent, and the target route carries the `devices:read` guard). Remove the now-unused `DeviceConfig` import (grep `DeviceConfig` in App.tsx after the edit — only `DeviceConfigRedirect` hits may remain; `tsc` will not flag the unused page import).

- [ ] **Step 2: Write the redirect test**

Create `webapp/src/App.test.tsx` (`// @vitest-environment jsdom`, `afterEach(cleanup)`): render a harness with `MemoryRouter initialEntries={['/devices/dev-1/config']}` and two routes — the config path mounting `<DeviceConfigRedirect />`, and `/devices/:deviceId` mounting a `LocationDisplay` (`useLocation().pathname + search` in a `data-testid="loc"` div). Assert the loc text is `/devices/dev-1?tab=config`.

Run: `cd /opt/data/worktrees/device-detail-tabs/webapp && npx vitest run src/App.test.tsx` — Expected: PASS.

- [ ] **Step 3: Update the Devices.tsx row button**

Change `navigate(`/devices/${row.id}/config`)` → `navigate(`/devices/${row.id}?tab=config`)` and `title="Open config page"` → `title="Open configuration"` (aria-label unchanged). Run the existing Devices tests: `npx vitest run src/pages/Devices.test.tsx` — Expected: PASS (no existing assertion pins the config navigation — verified: zero "config" hits in Devices.test.tsx).

- [ ] **Step 4: Fix the toggle gating in `Layout.tsx`, delete DeviceConfig.tsx, run the dead-code gate**

The Config tab is now the config surface, but `isPlanActionPath` in `webapp/src/components/Layout.tsx` still recognizes the retired `/devices/:id/config` URL by its `/config` suffix — so the top-bar Read-Only/Plan/Execute toggle (and the page-level read-only banner) would render disabled on the Config tab. Fix it first:
- Import `useLocation` from `react-router-dom`; in `Layout` read `const location = useLocation();` and replace both `window.location.pathname` reads with `location.pathname` + `location.search`.
- Change `isPlanActionPath(pathname)` to `isPlanActionPath(pathname, search)`: keep the `PLAN_ACTION_PATHS` prefix check, then replace the `/config`-suffix regex with a check that the pathname is `/devices/:id` AND the search string carries `tab=config`.
- Add `location.pathname` and `location.search` to the `setApplicable` effect's dep array so the toggle re-evaluates on tab switches; `readOnlyBanner` reads the same two values.
- Syntax gate: `npx esbuild src/components/Layout.tsx --loader:.tsx=tsx --jsx=automatic --outfile=/dev/null`. No new unit test — the page tests mock `Layout`, and the behavior is verified in the dev-server eyeball below.

Then `rm webapp/src/pages/DeviceConfig.tsx`, then the dead-code gate (tsc does NOT catch unused imports — grep explicitly):
- `grep -rn "pages/DeviceConfig'" webapp/src` → zero hits.
- `grep -rn "DeviceConfig\b" webapp/src --include=*.tsx --include=*.ts | grep -v DeviceConfigPanel | grep -v DeviceConfigRedirect` → zero hits (panel/redirect names are expected survivors).
- `grep -n "Settings2" webapp/src/pages/DeviceDetail.tsx` → zero hits (Task 2 removal).
- `grep -rn "deviceId/config" webapp/src` → only the redirect route + any redirect-target references.
- `grep -n "config" webapp/src/components/Layout.tsx` → the only hit is the new `tab=config` check from Step 4; the old `/config`-suffix regex must be gone.
- Also verify the audited non-entries: `grep -n "config" webapp/src/components/navItems.ts` shows no config PAGE entry, and PAGE_PERMISSIONS has no `/devices/:deviceId/config` line (both verified on origin/main; re-confirm in the worktree).

- [ ] **Step 5: Full gates**

- `cd /opt/data/worktrees/device-detail-tabs/webapp && npx vitest run --maxWorkers=1` → full suite passes (flake protocol: re-run timed-out untouched files in isolation, then re-run the suite sequentially; record the run).
- Typecheck/build gate fresh on this tree (background + log-poll if the guard refuses): exit code 0.
- `git status` in the worktree: only the intended files changed/created/deleted; `package-lock.json` clean.

- [ ] **Step 6: Eyeball the dev server (optional but recommended)**

`npm run dev` in the worktree webapp (backgrounded), then check in a browser: device detail renders the tab bar; each tab switches; `/devices/dev-1/config` redirects to the Config tab; a device without a config-capable plugin shows no Config tab; the Read-Only/Plan/Execute toggle is enabled while the Config tab is active and disabled on the other tabs. Note the observation in the batch record (no screenshot required).

---

### Task 4: Commit (ONLY after explicit user authorization)

**Files:** all changes from Tasks 1–3.

- [ ] **Step 1: Wait for authorization**

Do not run any git commit/push until the user explicitly authorizes it (house rule — commit and push are separate authorizations).

- [ ] **Step 2: Stage by explicit path and commit**

```bash
cd /opt/data/worktrees/device-detail-tabs
git add webapp/src/pages/DeviceDetail.tsx webapp/src/pages/DeviceDetail.test.tsx \
        webapp/src/components/DeviceConfigPanel.tsx webapp/src/components/Layout.tsx \
        webapp/src/App.tsx webapp/src/App.test.tsx \
        webapp/src/pages/Devices.tsx webapp/src/pages/DeviceConfig.tsx \
        docs/superpowers/plans/2026-12-30-device-detail-tabs.md
git status --short   # verify exactly these paths; package-lock.json must NOT be staged
git commit -m "feat(webapp): device detail tabs — merge Config page into ?tab=config

DeviceDetail restructured into PageTabs (Overview/Metrics/Diagnostics/Logs/Config),
URL-driven via ?tab=. DeviceConfig page extracted to DeviceConfigPanel and merged
as the Config tab; /devices/:deviceId/config redirects to the new tab. The
execution-mode toggle in Layout now follows ?tab=config instead of the retired
/config URL. No permission, API, or nav changes."
```

- [ ] **Step 3: Push only on separate authorization**

`git push -u origin feat/device-detail-tabs` (retry-looped; capture the exit code immediately — never trust a piped push). Open a PR only when asked; the PR description should state: four-touchpoint audit result, the no-permission-edge-case note (both routes were `devices:read`), and the gate numbers from a FRESH run on the final tree (never copied from an earlier batch record).

---

## Self-review notes (plan author)

- Spec coverage: tab restructure (Tasks 1–2), config merge + panel (Task 2), route retirement + redirect (Task 3), execution-mode toggle migration (Task 3 Step 4), Devices button (Task 3), dead-code gates (Task 3), tests for every Review Focus line except #5 and #6, which are structural/gate-verified (stated).
- Plan-file location: the plan is untracked in the shared checkout; Task 1 Step 1 copies it into the worktree so Task 4 can stage and commit it from there.
- Type consistency: `DeviceConfigPanel({ device, plugins })` matches Task 2's render call; `DeviceConfigRedirect` export matches Task 3's route + test; tab ids identical in Task 1 tests and Task 2 wiring.
- The plan deliberately keeps `DeviceConfig.tsx` deletable only in Task 3 — Task 2 leaves it in place (unused by DeviceDetail but still routed) so every intermediate tree compiles and the old URL keeps working until the redirect lands.
