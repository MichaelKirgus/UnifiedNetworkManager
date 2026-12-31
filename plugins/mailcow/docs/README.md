# Mailcow Plugin — Documentation

Plugin for the Unified Network Manager (UNM). Manages [mailcow](https://docs.mailcow.email/)
(mailcow-dockerized) mail servers over their REST API: domain, mailbox and alias inventory
plus full CRUD actions, security checks (fail2ban, DKIM, rspamd, login activity), the
netfilter jail log as firewall events, and stack updates — detection of newer releases plus
one-click/automated application through mailcow's own `update.sh`.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Monitoring | — | System version + service health of the mailcow stack. |
| Inventory | — | Domains, mailboxes, aliases with their key attributes for UNM's inventory views. |
| Configuration actions | — | 10 catalog actions: create/update/delete domains, mailboxes and aliases, plus the stack update (`mailcow.stack.update`). |
| Planning / rollouts | — | Multi-device intents for fleet mail configuration. |
| Security checks | — | fail2ban ban state (rate limiting), per-domain DKIM presence/strength (email auth), rspamd spam-filter state (reject/soft-reject tallies + version) and SASL login activity by source IP — an external IP authenticating as ≥3 distinct users raises a credential-stuffing warning. Findings surface in the cross-device Security page. |
| Firewall events | — | The netfilter jail log (`get/logs/netfilter`) is classified (brute-force pre-ban warnings, failed mail auth, non-SMTP port scans) and pushed to UNM's shared firewall-events table with a time cursor + deterministic dedupe key; rows appear on the Firewall Events page. Toggle: `netfilterLogEnabled` option. |
| Stack updates | — | Detects a newer stable mailcow-dockerized release (GitHub release feed, cached 6 h) and applies it through mailcow's own `update.sh` over SSH. Feeds the Updates page and the `updateAvailable` automation trigger — see [Stack updates](#stack-updates). |

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the `mailcow:`
namespace (`createRegistry(..., { permissionPrefix: 'mailcow' })` — the SDK validator
enforces the shape at module import, fail-fast). Declarations are derived by
`declareMailcowPermissions()` in `src/actions.ts` (documented helper applied to the
actions array before `createRegistry`); `src/permissions.test.ts` pins the final registry
values as shape tests, so derivation and contract cannot drift.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `mailcow:<actionId>` (exactly, unique) | 4 |
| Audit-promoted writes (D1) | `mailcow:<actionId>` | 0 |
| Every other write | `mailcow:write` | 6 |
| Reads | — (none) | 0 |

**Per-action ids (4).** Dangerous (4): `mail.domain.delete`, `mail.mailbox.delete`,
`mail.alias.delete`, `mailcow.stack.update` (the last one's double prefix —
`mailcow:mailcow.stack.update` — is deliberate: the permission id is
`<prefix>:<actionId>` and the action id already carries the `mailcow.` vendor
segment; renaming it would orphan persisted grants).

**Audit-promoted writes (0)** — the D1 rule of thumb (irreversible data loss /
irrecoverable replacement / forced workload termination / security-boundary change
⇒ per-action; reversible, additive, availability-only ⇒ `:write`) promoted NOTHING:
every write action is additive CRUD config (create domain/mailbox/alias) or a
reversible field edit (update domain/mailbox/alias), and each entity's destructive
operation already sits behind a `dangerous` `*.delete` action with its own
per-action permission.

**Borderline keeps at `mailcow:write`** (audited, deliberately NOT promoted):
- `mail.mailbox.update` — can reset a mailbox password and toggle `forceTfa`: a
  per-account credential change, but reversible (the old password is simply
  replaced, no data or policy surface is destroyed) and scoped to one mailbox —
  it does not change the server's auth policy or credential scope.
- `mail.domain.update` — can flip `backupMx` (relay-domain flag) and `active`:
  reversible mail-routing/availability config, no data loss, no security boundary.
- `mail.alias.update` — reversible routing config (goto/active/sender flags).
- `mail.domain.create` / `mail.mailbox.create` / `mail.alias.create` — purely
  additive; the destructive half is the separately-gated `*.delete`.

## Stack updates

### Detection

Every monitoring poll compares the running version (mailcow API
`get/status/version`) against the latest stable [mailcow-dockerized release](https://github.com/mailcow/mailcow-dockerized/releases)
(`releases/latest`, fetched through UNM's web-fetch broker — the plugin never talks
to the internet directly). The feed result is cached for 6 hours, so polling is cheap.
When a newer release exists, an **Updates** row appears with an *Apply* action wired to
`mailcow.stack.update`, which makes the row available to ITTT automations via the
`updateAvailable` trigger (`resolveFromTrigger: 'update'`).

Detection is stable/master-only: revision suffixes (`2026-11` → `2026-11b`) are handled
(correctly ordered), pre-release tags are ignored. A feed outage never wipes a stored row —
the `updates` metric is simply omitted for that poll.

### Applying (`mailcow.stack.update`)

The action runs mailcow's **own `update.sh`** on the host, detached over SSH:

- **Credentials** — an optional `ssh` credential slot bound to the device (username/password
  or SSH key). It must be a **root** login — `update.sh` refuses to run otherwise. The
  primary mailcow API key is never used for SSH.
- **Script path** — the `updateScriptPath` option wins if set (e.g.
  `/opt/mailcow-dockerized/update.sh`). If empty, the plugin auto-detects the path once per
  host (well-known install dirs first, then a bounded `find`) and caches the result in the
  plugin state store; a cached path that no longer exists is re-detected once.
- **Pre-flight** — one SSH round trip verifies: root, script + `mailcow.conf` present, no
  other `update.sh` running, and a clean git work tree. Any failure aborts before anything
  is touched.
- **Execution** — `./update.sh -f` (non-interactive) launched via `nohup` so an SSH dropout
  cannot kill the update mid-way; the plugin polls for completion (state + log tail) and a
  double-launch is rejected. The host does **not** reboot — mail containers are recreated,
  so mail is briefly down.
- **Verification** — after the run, the API version is re-read and compared; the action
  result carries old/new version plus the last lines of the update log.

The action is `dangerous` and `retryOnDispatchFailure: false` — UNM will never blindly
re-dispatch it. The plugin ships a ready-made ITTT template, **Auto-update mailcow stack
(nightly)** (ITTT → templates): it fires on the update row, defers to a 02:00 daily window
and applies via `mailcow.stack.update`. For a manual gate, use the built-in
*Notify on firmware update* template or a custom rule with the `updateAvailable` trigger.

## Credential slots

1. **Primary** — `apiKeyNoSecret` secret type: a mailcow API key (Setup → API) with the username it belongs to; no password component.
2. **`ssh`** (optional) — `usernamePassword` or `sshKeyPair`: a **root** login for the mail host, used only by `mailcow.stack.update` to run `update.sh`. Monitoring, inventory and CRUD actions work without it.

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
