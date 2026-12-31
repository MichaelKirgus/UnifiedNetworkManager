# Zabbix Plugin — Documentation

Plugin for the Unified Network Manager (UNM). Integrates UNM with a [Zabbix](https://www.zabbix.com/documentation)
server: it pulls fleet metrics from Zabbix over JSON-RPC and syncs host inventory into Zabbix,
so both systems stay consistent without manual import/export.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Monitoring | — | Fleet metrics pulled from the Zabbix server (JSON-RPC) at poll cadence. |
| Inventory sync | — | Host inventory written into Zabbix host groups, keeping UNM and Zabbix in step. |

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the `zabbix:`
namespace (`createRegistry(..., { permissionPrefix: 'zabbix' })` — the SDK validator
enforces the shape at module import, fail-fast). Declarations are derived by
`declareZabbixPermissions()` in `src/actions.ts` (documented helper applied to the
actions array before `createRegistry`); `src/permissions.test.ts` pins the final registry
values as shape tests, so derivation and contract cannot drift.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `zabbix:<actionId>` (exactly, unique) | 0 |
| Destructive-id writes (`isDestructiveActionId`) | `zabbix:<actionId>` | 0 |
| Audit-promoted writes (D1) | `zabbix:<actionId>` | 0 |
| Every other write | `zabbix:write` | 2 |
| Reads | — (none) | 0 |

The registry holds exactly two actions — `zabbix.host.sync` and `zabbix.host.create`
(the Devices-page "Sync inventory" quick action is a UI shortcut that runs
`zabbix.host.sync` through the standard plan workflow, not a third action). No action
id matches `DESTRUCTIVE_ID_PATTERN` and none is `riskLevel: 'dangerous'`, so both
writes share the `zabbix:write` domain id. This plugin has no read actions —
monitoring is served by the `/monitoring` poll endpoint (health + host/problem
tables), not by catalog actions.

**Audit-promoted writes (0)** — `ZABBIX_AUDIT_PROMOTED_WRITES` in `src/actions.ts` is
EMPTY by audit outcome. The mechanism is kept (mirroring `plugins/docker`) so a future
promotion is a one-line list edit plus a README rationale.

**Borderline keeps at `zabbix:write`** (audited, deliberately NOT promoted):

- `zabbix.host.sync` — reconcile/mirror of UNM inventory into Zabbix: creates and
  updates are derived from UNM state (re-runnable, no data destroyed); the only
  destructive branch (orphan deletion) is opt-in via the `deleteOrphans` option
  (default OFF), scoped by the `unm-managed` marker tag to hosts THIS sync created
  or claimed, and retired hosts default to disabled rather than deleted — no
  irreversible data loss, no replacement of running software, no workload
  termination, no security-boundary change. Same reversible-operational class as
  docker's `containers.start`/`stop` keeps.
- `zabbix.host.create` — purely additive: registers one new host via `host.create`,
  idempotent (an existing technical name is a reported no-op), replaces nothing;
  matches docker's `containers.run-image` / ix-truenas's `containers.install` keep.

## Credential slots

1. **Primary** — `apiKeyNoSecret`: a Zabbix **API token** (preferred), or a `usernamePassword` user login as an alternative. The account needs read access to the relevant host groups; write scope is needed for inventory sync.

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
