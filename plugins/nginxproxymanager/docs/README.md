# Nginx Proxy Manager plugin

UnifiedNetworkManager vendor plugin for [Nginx Proxy Manager](https://nginxproxymanager.com) — proxy-host management through the NPM REST API (the same endpoints the NPM web UI uses). Ships with Plan 4c (2026-12-22).

## Capabilities

| Action | Risk | Input | Notes |
|---|---|---|---|
| `npm.proxyhost.list` | read | — | Lists all proxy hosts (id, domains, forward target, enabled). |
| `npm.proxyhost.enable` | write | `hostId` | `POST /{hostID}/enable`. Idempotent — already-enabled is a no-op. |
| `npm.proxyhost.disable` | write | `hostId` | `POST /{hostID}/disable`. Idempotent — already-disabled is a no-op. |
| `npm.proxyhost.create` | write | `domainNames[]`, `forwardScheme` (http\|https), `forwardHost`, `forwardPort` + optional passthroughs | `POST /api/nginx/proxy-hosts`. Idempotent on the domain set — an existing host with the same domains is reported `applied:false, verified:true`. |
| `npm.proxyhost.update` | write | `hostId` + any subset of the create fields | `PUT /{hostID}` — only the provided fields change; verified by re-read comparison. Missing host → idempotent no-op. |
| `npm.proxyhost.delete` | dangerous | `hostId` | `DELETE /{hostID}`. Already-absent is a verified no-op. |

All actions are single-device (`deviceCount: 1`) and fan out to one step per device in a plan batch (the mailcow contract). Writes re-read state afterwards to set `verified:true`; "already exists" / "not found" outcomes are success-with-`applied:false` so re-running a plan never hard-fails.

### Optional passthrough fields (create/update)

`certificateId`, `accessListId`, `sslForced`, `cachingEnabled`, `blockExploits`, `allowWebsocketUpgrade`, `http2Support`, `hstsEnabled`, `hstsSubdomains`, `trustForwardedProto`, `advancedConfig` — mapped to the NPM wire fields (`certificate_id`, …), present-only.

### Canonical intents — `reverseproxy.host.*`

Write intents for reverse-proxy host management — the cross-vendor abstraction behind UNM's Reverse Proxy page (Nginx Proxy Manager first). They ride the same canonical-intent machinery as the firewall-rule and llm intents: one id everywhere, flat superset schemas, and identity supplied by the read model (per-row buttons on the page) — never free-text id fields. All four actions are single-device (`deviceCount: 1`); `vendorHostId` is TEXT — the vendor's host id exactly as the read model emits it (NPM's numeric id rendered as a string), mapped onto the native id inside `execute`. The full field contract lives in `docs/INTENTS.md` (§ Reverse Proxy Hosts); the table below mirrors it.

| Intent id | Risk | Permission | Vendor action backing |
|---|---|---|---|
| `reverseproxy.host.add` | write | `npm:write` | `npm.proxyhost.create` |
| `reverseproxy.host.update` | write | `npm:write` | `npm.proxyhost.update` |
| `reverseproxy.host.toggle` | write | `npm:write` | `npm.proxyhost.enable` / `npm.proxyhost.disable` |
| `reverseproxy.host.delete` | **dangerous** | `npm:reverseproxy.host.delete` | `npm.proxyhost.delete` |

Permissions are plugin-prefixed per the house pattern; the dangerous delete declares its own `${prefix}:${actionId}` grant and never shares the domain-level `npm:write` (same fail-closed re-grant rule as the vendor `npm.proxyhost.delete` — see the permission-gate section below).

**The Reverse Proxy webapp page gates on canonical ids only** — it never issues vendor strings. The `npm.proxyhost.*` vendor actions above remain in the plugin's own catalog (direct/API use and as the execution backing); the page's per-row actions resolve exclusively through the four `reverseproxy.host.*` ids, and rows from a plugin whose catalog lacks them render without action buttons.

### Inventory metric — `reverseProxyHosts`

`collectInventory` and every `/monitoring` poll emit the `reverseProxyHosts` metric (src/index.ts — emitted EVERY poll; the host list is fetched unconditionally and the rows are light, so unlike `certificates` there is no inventory gate). Row shape (`ReverseProxyHostMetricRow`, src/proxyHosts.ts): `vendorHostId` (`String(host.id)` — TEXT identity, never a number), `domains[]`, `forwardScheme`, `forwardHost`, `forwardPort`, `enabled` (pessimistic: absent → true), `certificateName` (cert id → nice_name; degrades to `''` when the cert map is unavailable — non-inventory polls or cert-fetch failures), and `meta` (`{ nginx_online }` boolean or null). Rows without a finite numeric id are skipped rather than poisoning the batch. The API read model ingests these rows into the `reverseProxyHosts` table — `GET /reverse-proxy-hosts` (api `routes/reverseProxy.ts`) is fed from it, ordered by device then `vendorHostId`.

### Plan refresh tail

Plan execution ends with a refresh tail so a mutation never looks like a no-op inside the inventory window: `appendSettleAndRefresh(plan, WRITE_ACTION_IDS, 0)` (src/plan.ts) appends a best-effort `unm.wait` + `unm.inventory.refresh` step per device after any applied proxy-host write — the same SDK mechanism the homeassistant plugin uses (precedent). `waitMs: 0` because NPM writes are synchronous; reads (`npm.proxyhost.list`) are not write actions and get no tail. After a plan executes, `collectedAt` and the `reverseProxyHosts` rows refresh via that tail.

## Credentials (device-scoped — Plan 4c ruling C1)

The NPM login is the **device's bound primary secret** (`requiredSecretType: usernamePassword`): username = email identity, password = NPM password. The plugin exchanges them for a JWT via `POST /api/tokens` and refreshes once on a mid-call 401 (never a retry storm).

**Rationale:** the spec-literal `application_plugins` per-app credential table exists in the schema but has zero consumers; every proven action path today (`dispatchPluginAction`) resolves credentials from the device's `device_plugins` assignment. Device-scoped credentials are the REVERSIBLE choice — the plugin client is credential-source-agnostic, so a future per-app binding flow can feed the same slots with zero plugin rework.

**2FA (ruling C4):** an NPM account with TOTP enforced answers the token request with `requires_2fa`. The TOTP challenge flow is deliberately NOT implemented — the plugin surfaces a critical/unusable state pointing operators at a dedicated non-2FA API account (NPM supports per-user API logins).

## API permission gate

Proxy-host mutations are plan-workflow writes gated by permissions the plugin declares
**in its own action catalog**. The API core is vendor-agnostic: the plans gate
(authoring + execute) enforces whatever permission the persisted catalog declares — no
vendor strings in API core (ruling C8). Declared permissions flow into the role picker
alongside core permissions and into the built-in admin role/user **immediately when the
plugin (re)registers with new declarations** (discovery-time resync; the API-startup
backfill remains the safety net — an already-signed session JWT picks the permission up
at its next refresh/re-login). Reads ride the plugin catalog — no separate `npm:read`
in v1.

**Fine-grained RBAC migration (Task 7, D11):** the registry now opts into the
namespace contract (`createRegistry(..., { permissionPrefix: 'npm' })` — the SDK
validator enforces it at module import). The four non-delete writes
(`npm.proxyhost.enable/disable/create/update`) keep `requiredPermission: 'npm:write'`.
The dangerous `npm.proxyhost.delete` **migrates from `npm:write` to its own
per-action permission `npm:npm.proxyhost.delete`** — the SDK validator requires a
dangerous action to declare exactly `${prefix}:${actionId}`, and the action id is
`npm.proxyhost.delete`, hence the (deliberately un-renamed — persisted plans/grants
reference it) `npm:npm.proxyhost.delete` id shape.

**D11 re-grant note (fail-closed by design):** existing holders of `npm:write`
**LOSE the delete capability** after this migration until `npm:npm.proxyhost.delete`
is explicitly granted to their role. This is intentional: the dangerous action no
longer hides behind the shared domain id. Operators must re-grant delete per role
(the permission appears in the role picker as soon as the plugin re-registers).

**Page read permission (`reverseproxy:read`):** viewing the Reverse Proxy page is
gated by the core page permission `reverseproxy:read` — "View the Reverse Proxy
page (reverse-proxy host entries across devices)" (`docs/PERMISSIONS.md`),
enforced at `GET /reverse-proxy-hosts` in api `routes/reverseProxy.ts`. It is
orthogonal to the plugin-catalog permissions above: the page reads the host list
through the core read model behind `reverseproxy:read`, while every mutation on
the page flows through the canonical `reverseproxy.host.*` ids and their
`npm:*` grants. A role can therefore see the page without being able to mutate
hosts, and vice versa.

## Monitoring / health

`POST /monitoring` performs the token-auth probe (the auth request IS the reachability check) and emits `npm.proxyHostCount` on every poll:

- `npm.proxyHostCount` (number) — proxy hosts configured on the instance.

Every `/monitoring` poll also carries the `reverseProxyHosts` inventory metric (emitted unconditionally — no inventory gate; see the Inventory metric section above), and inventory-due polls add `certificates` (see Certificates below).

The canonical `system.swVersion` metric is NOT emitted: NPM's API exposes no version endpoint without an authenticated call, and the health probe already performs authentication. Auth failure → critical with a credential message; 2FA challenge → critical with the ruling-C4 guidance; every transport candidate dead → critical (no hang).

## Certificates

On **inventory-due polls only** (`collectInventory` hint from the API — never on 30 s metric polls), the plugin collects every certificate NPM manages — Let's Encrypt and custom uploads alike — via `GET /api/nginx/certificates` (read-only; the `certificates.view` scope is all it needs) and emits them as `metrics['certificates']` rows.

- **Observe mode:** rows carry `pinning: false` — UNM records fingerprint history and runs expiry notifications, but never seeds or holds a trusted fingerprint (app-managed certs re-key on renewal and UNM never connects to them). No pinning alerts.
- **Metadata:** each row carries the NPM `provider` (`letsencrypt`/`custom`) and `nice_name` in its `meta`, surfaced on the Certificates page behind a hidden Details column.
- **Degraded rows:** a cert whose PEM is missing or unparseable still yields an expiry-only row from `expires_on` — the batch is never dropped.
- **Best-effort:** a certificate-list failure skips collection (the `certificates` key is omitted — existing rows are never wiped); an empty list `[]` IS emitted (authoritative wipe).

## Endpoint options

| Option | Default | Notes |
|---|---|---|
| `transport` | `auto` | `auto` prefers HTTPS (accepting self-signed certs — common on NPM) and falls back to HTTP. |
| `httpsPort` | `443` | Used when the management address carries no explicit port. |
| `httpPort` | `81` | NPM's default web port. |
| `timeoutMs` | `15000` | Per-request timeout (clamped 2000–60000). |
| `logToApi` | `false` | Forward plugin logs to the UNM API log stream. |

A full URL (`http://…`/`https://…`) in the management address passes through as-is; bracketed IPv6 addresses are not parsed — use a full URL for those.

## Wire source

Pinned against the NPM `develop` OpenAPI spec (fetched 2026-12-22, cached in the session scratch): `POST /api/tokens` (`{identity, secret}` → `{token, expires}` | `{requires_2fa, challenge_token}`), `GET|POST /api/nginx/proxy-hosts`, `GET|PUT|DELETE /api/nginx/proxy-hosts/{hostID}`, `POST …/{hostID}/enable|disable` (scope `proxy_hosts.manage`). Create requires `domain_names`, `forward_scheme` (http|https), `forward_host`, `forward_port`.

## Layering rule — canonical intents promoted (0.3.0)

The layering rule that shaped 4c still holds: new management surfaces ship as
vendor-specific plugins, and canonical intent schemas exist only for
abstractions that span vendors (firewall, DNS, mail, …). The reverse-proxy-hosts
feature promoted this plugin's first family: the Reverse Proxy page is a
cross-vendor read-model surface (NPM is the first backend, not necessarily the
last), so `reverseproxy.host.add/update/toggle/delete` now exist as canonical
ids (see the Capabilities subsection above), with the `npm.proxyhost.*` vendor
actions retained as the plugin-catalog execution backing. The promotion follows
the firewall-rule/llm precedent: one id everywhere, flat superset schemas,
identity from the read model — and the vendor extras (certificates, access
lists, forced SSL, …) ride the same canonical action ids via the plugin's own
`inputSchema`, never enumerated in the canonical superset.
