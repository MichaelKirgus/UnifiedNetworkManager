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

## Monitoring / health

`POST /monitoring` performs the token-auth probe (the auth request IS the reachability check) and emits one metric:

- `npm.proxyHostCount` (number) — proxy hosts configured on the instance.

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

## Why no canonical intents (layering rule)

New management surfaces ship as vendor-specific plugins; canonical intent schemas exist only for abstractions that span vendors (firewall, DNS, mail, …). NPM proxy hosts have no cross-vendor equivalent in the catalog today, so `npm.proxyhost.*` actions live in this plugin's own catalog — promoted to canonical intents only when a second vendor surface justifies the abstraction.
