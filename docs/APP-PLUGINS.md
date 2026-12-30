# Application plugins — building vendor adapters for self-hosted apps

This guide is for building a UNM plugin that manages a **specific application** — an
LDAP/HTTP-management-API-driven self-hosted service like Nginx Proxy Manager, LiteLLM,
Mailcow or Home Assistant. It complements [PLUGIN-DEVELOPMENT.md](PLUGIN-DEVELOPMENT.md)
(the general plugin contract: port model, `/discover`, `/monitoring`, plans) — read that
first, then come back for the app-specific parts and a copy-paste template.

> **First, check whether you need a plugin at all.** UNM's [app-profile catalog](APPS-METRICS.md)
> gives dockerized apps out-of-the-box health, logs and metrics **declaratively** — no code,
> no image modification. An application plugin is only justified when the declarative engine
> cannot express what you need. See [Graduation triggers](#graduation-triggers--when-to-build-one) below.

---

## What an application plugin is

A device-scoped vendor adapter: a small Node.js/TypeScript HTTP service that

- is assigned to a **device** (the Docker host running the app) via `device_plugins`,
- holds the app's credentials as the device's **bound primary secret** (`requiredSecretType`),
- collects app-specific telemetry (`/monitoring`), and
- exposes **actions** (read + write) that ride UNM's canonical write path
  (plan → 2FA → permission gate → dispatch).

Reference implementations, in order of usefulness:

| Plugin | Why study it |
|---|---|
| `plugins/nginxproxymanager/` | The full pattern: token-auth client (`POST /api/tokens`, 401-refresh), five write actions each declaring `requiredPermission: 'npm:write'`, quick actions, 2FA ruling (C4), mock-server tests. |
| `plugins/litellm/` | Management-API-only discipline (never talk to upstream backends), `apiKeyNoSecret` credential, monitoring + planning capabilities, plan-mapped write intents (`llm.*`). |
| `plugins/_template/` | The bare scaffold — start from it, not from scratch. |

## The declarative alternative (read this first)

App health, logs and metrics for popular self-hosted apps ship as **declarations in the
app-profile catalog** (`api/src/applications/presets.ts`) — http/exec metric declarations,
log collection, health checks — collected by the app-observability workers with **zero
vendor code in core**. The support matrix, required app config and per-app caveats live in
[APPS-METRICS.md](APPS-METRICS.md).

Reach for a plugin only when the declarative path hits one of its structural limits:

| Limit | Why a plugin is the answer |
|---|---|
| The useful surface is **auth-gated** | http declarations cannot authenticate (no token/cookie support). NPM's API needs JWT; ES 8+ needs security off for declarative collection; Vaultwarden's admin API needs a session token. |
| You need **write actions** | Declarative collection is read-only by design. Mutations ride the plan/2FA workflow with `requiredPermission` — plugin territory. |
| You need **rich monitoring** | The declarative metric model is one value per field. Label-bearing series (traefik request counters), per-entity tables (per-queue RabbitMQ stats), or multi-step probes need a plugin client. |
| The app has **no usable unauthenticated surface** | Some apps only expose management APIs (LiteLLM) — nothing declarative can be collected. |

## Graduation triggers — when to build one

Recorded in the [app-observability design §10](superpowers/specs/2026-12-21-app-observability-design.md):

- **PostgreSQL rich monitoring** — the builtin tier-2 exec declaration covers simple DB
  stats (`pg_stat_database`); a real PG-client plugin is justified only when per-table
  sizes, replication lag, bloat or slow queries are actually demanded.
- **Nextcloud deep management** — occ-based user/share management only when demanded;
  no metrics ship yet (the profile's `status.php` health probe is the natural declarative
  target if ever needed).
- **Nginx Proxy Manager metrics** — never a catalog declaration (JWT auth defeats http
  decls); graduates as a **read action on the `nginxproxymanager` plugin** when demanded.
- **Vaultwarden metrics** — health-only today (`/alive`); a Tier-3 sidecar SQL exporter or
  an admin-API plugin action are the documented options.

## Credentials: device-scoped and per-application bindings

Proven model (all shipped app plugins): credentials live on the **device** as its bound
primary secret; `dispatchPluginAction` resolves them from the `device_plugins` assignment.

### Per-application bindings

The `application_plugins` table (`api/src/db/schema.ts`) is a served flow, not a declared
seam. A **binding** attaches one app-plugin (e.g. `nginxproxymanager`) to one
**application** row and carries its own credential source: a primary secret plus named
credential slots validated against the plugin's declared `credentialSlots` (the same
shared validator the device-assignment flow uses, `api/src/utils/credentialBinding.ts`).
Bindings are durable identity — they survive the application going `STALE`, a duplicate
`(application, plugin)` pair is rejected (409), and `isPrimary`/`order` stay dormant
(schema defaults; the broker never reads or writes them).

Manage bindings on the Application Detail page or via REST
(`api/src/routes/applications.ts`): `GET /applications/:id/plugins` (`apps:read`) lists
them enriched with plugin/secret labels and per-slot bound state; `POST`/`PATCH`/`DELETE`
`/applications/:id/plugins[/:pluginId]` (`apps:write` — the permission's first real
consumer) add, re-point or remove one.

**App-scoped dispatch** (`dispatchPluginActionForApplication`,
`api/src/utils/pluginDispatch.ts`): the ad-hoc execute route
(`POST /plugins/:id/actions/execute`) accepts exactly one of `deviceId` or
`applicationId`. With `applicationId`, credentials come **exclusively** from the
`(application, plugin)` binding — fresh-decrypted at dispatch time, never from the
device's assignment secret. A missing binding is an explicit error naming the plugin
(no silent fallback: on a multi-instance host that could authenticate against the WRONG
instance). The plugin's `/config` body additionally carries an `application` context
(SDK `ApplicationRef`: `id`, `name`, `locator`, `ips`, `ports`); `ips`/`ports` come from
the containers-inventory join on the app's locator, and a missing inventory row yields
empty arrays (dispatch still proceeds). Plugin settings stay device-scoped.

**Plugin-author guidance:**

- A single-device **read** action becomes app-readable with no plugin change: callers
  pass `applicationId` on the execute route (the route only runs catalog actions rated
  `read` — writes still ride the plan/2FA path).
- Consume `body.application` (`ips`/`ports`) for instance-targeted endpoint derivation,
  falling back to `managementAddress` when the context or its `ips` are absent. The
  `nginxproxymanager` pilot does exactly this (`urlCandidatesForApplication`,
  `plugins/nginxproxymanager/src/connection.ts`): the instance address is preferred with
  the settings' port/transport semantics applied; bare IPv6 literals get brackets.
- **Write** actions remain device-scoped until the follow-up plan (plan/2FA write
  targeting): app-scoped dispatch covers single-device read actions on the ad-hoc route
  only.

## Plugin-declared permissions

Write actions declare `requiredPermission: '<domain>:write'` **in the plugin's own action
catalog** — the API core stays vendor-agnostic (ruling C8): the plans gate (authoring +
execute) enforces whatever the persisted catalog declares. New declarations flow into the
role picker and the built-in admin role/user **immediately when the plugin (re)registers**
(discovery-time resync); the API-startup backfill is the safety net, and an already-signed
session JWT picks the permission up at its next refresh/re-login.

## Template

There is deliberately **no `_app-template` scaffold directory**: the compose-sync gate and
the docker-publish workflow only exclude `_template` by name, so a second scaffold folder
would demand a compose service and a CI image build it doesn't need. Copy `plugins/_template/`
(and the closest reference plugin above) instead, then apply these app-plugin deltas:

### 1. Identity & capabilities (`src/index.ts`)

```ts
const identity = resolvePluginIdentity({
  uuid: crypto.randomUUID(),        // generate ONE, never change it
  name: 'My App',                   // matches the vendor name shown in UNM
  version: '0.1.0',
  vendors: ['my-app'],              // must match deviceModels[].vendor
  capabilities: ['monitoring', 'configuration', 'planning'], // SDK vocabulary — check
});                                  // packages/plugin-sdk/src/types.ts before adding
```

Capability vocabulary is SDK-authoritative — `monitoring`, `inventory`, `configuration`,
`planning`, `quickActions` (see `packages/plugin-sdk/src/types.ts`). Never invent names.

### 2. Device support metadata (`src/deviceSupport.ts`)

```ts
export const MY_APP_DEVICE_SUPPORT: DeviceSupport = {
  license: { name: 'EUPL-1.2', url: 'https://eupl.eu/1.2/en/', file: 'LICENSE.md' },
  helpUrl: 'https://my-app.example.com/docs/',   // the APP's docs, not UNM's
  docPath: 'docs/README.md',                     // this plugin's own docs (required)
  defaultCapabilities: [
    { name: 'monitoring', label: 'App health + key metrics' },
    { name: 'configuration', label: 'Read/write actions' },
  ],
};
```

### 3. Discovery — declare the secret type

```ts
discovery: {
  requiredSecretType: 'usernamePassword',  // or 'apiKey' / 'apiKeyNoSecret' / null
  metrics: METRIC_DESCRIPTORS,
  options: PLUGIN_OPTIONS,
  actions: listCatalog(),                  // when implementing /config + a registry
  deviceSupport: MY_APP_DEVICE_SUPPORT,
  iconUrl: '/icons/my-app.svg',
}
```

`usernamePassword` = the app's login credentials; `apiKey` = a single token stored as the
password (LiteLLM's admin key pattern — see `plugins/litellm/src/constants.ts`).

### 4. Vendor client (`src/client.ts`)

- Typed request helpers per API surface; **per-request timeout ≤ 9 s** (the API polls
  `/monitoring` with a hard 10 s budget).
- Batch round-trips where the API allows it; cache the client **per endpoint+credentials
  at module level** (a per-request client defeats `TtlCache` and re-authenticates every poll).
- Token auth (NPM pattern): exchange the secret once, refresh on a single mid-call 401 —
  never a retry storm.

### 5. Actions (`src/actions/`)

- `createRegistry` descriptors with JSON-Schema `inputSchema`; declare `requiredPermission`
  on every mutation.
- Quick actions (UI-facing): separate read-only from dangerous; the risk label gates the
  confirm dialog.
- Write actions map to **canonical intents** (SDK) so the plan workflow, 2FA and the API
  gate work unchanged — never invent a bespoke write route.

### 6. Wire-up (before any push)

1. `docker-compose.dev.yml`: add the `<name>-plugin` service block (clone a reference;
   take the next free host port — verify against `origin/main`).
2. `node scripts/generate-registry-compose.cjs` regenerates `docker-compose.yml`.
3. `node scripts/check-compose-sync.cjs` must exit 0 — the CI gate fails on any plugin
   directory without a matching service in **both** compose files (and vice versa).

## Testing

- **Unit**: per-source jest suites (the TS7 inline-config runner pattern used by every
  plugin) against a **mock vendor server** (`test/mock-<vendor>.js`) that asserts wire
  formats against the app's real API docs — not against your implementation's assumptions.
- **Smoke**: `smoke-test.ts` against a real instance (see `plugins/opnsense/smoke-test.ts`
  for the shape; `DEVELOPMENT.md` § Build & test workflow).
- **Contract**: the `packages/plugin-test-kit` suite (`test/config.mjs` expectations) —
  identity/discovery/monitoring conformance.
- Write actions need a **state-aware mock** (NPM's `test/mock-npm.js` tracks proxy-host
  state across calls) — a stateless mock cannot prove the write path.

## Pointers

- General contract: [PLUGIN-DEVELOPMENT.md](PLUGIN-DEVELOPMENT.md)
- Declarative app observability + support matrix: [APPS-METRICS.md](APPS-METRICS.md)
- Plugin catalog: [PLUGINS.md](PLUGINS.md)
- SDK types (capabilities, discovery, actions): `packages/plugin-sdk/src/types.ts`