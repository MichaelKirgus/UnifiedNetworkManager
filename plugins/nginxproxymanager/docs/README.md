# Nginx Proxy Manager plugin

UnifiedNetworkManager vendor plugin for [Nginx Proxy Manager](https://nginxproxymanager.com) — proxy-host management through the NPM REST API.

**Status: scaffold (Plan 4c Task 1).** The full documentation (credential slots, action catalog, wire-pin source, the device-scoped-credentials rationale and the no-canonical-intent rationale) lands in Plan 4c Task 7.

## Capabilities (planned)

- `npm.proxyhost.list` — list proxy hosts (read).
- `npm.proxyhost.enable` / `npm.proxyhost.disable` — toggle a proxy host (write).
- `npm.proxyhost.create` / `npm.proxyhost.update` / `npm.proxyhost.delete` — proxy-host CRUD (write / dangerous), served to the plans system (plan → 2FA → `npm:write`).

## Credentials

Device-scoped (Plan 4c ruling C1): the NPM login (email identity + password, `POST /api/tokens`) is the device's bound primary secret (`usernamePassword`). The plugin never uses host credentials.