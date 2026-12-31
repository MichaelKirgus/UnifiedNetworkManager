# Docker Plugin — Documentation

Plugin for the Unified Network Manager (UNM). Manages [Docker Engine](https://docs.docker.com/engine/)
hosts over the Engine API (TCP, TLS or local socket), exposing containers as a first-class
inventory and offering lifecycle actions. An optional SSH slot unlocks an interactive console.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Monitoring | — | Container states, per-container CPU/memory from the Engine API; self-metrics for poll health. |
| Inventory | — | `containers[]` metric: image, state, ports, labels, restart policy. |
| Configuration actions | — | 16 catalog actions: container start/stop/restart/delete (+ per-container variants), deploy-compose, run-image, change image (`containers.image.set`), images pull/update/prune/delete, logs read. |
| Planning / rollouts | — | Multi-device intents for fleet-wide container operations. |
| Device state (Config page) | — | Live `GET /state` document with context-aware actions. |
| Probe | — | Pre-flight reachability check used by the device form. |

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the `docker:`
namespace (`createRegistry(..., { permissionPrefix: 'docker' })` — the SDK validator
enforces the shape at module import, fail-fast). Declarations are derived by
`declareDockerPermissions()` in `src/actions.ts` (documented helper applied to the
actions array before `createRegistry`); `src/permissions.test.ts` pins the final registry
values as shape tests, so derivation and contract cannot drift.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `docker:<actionId>` (exactly, unique) | 4 |
| Audit-promoted writes (D1) | `docker:<actionId>` | 3 |
| Every other write | `docker:write` | 8 |
| Reads | — (none) | 1 |

**Per-action ids (7).** Dangerous (4): `containers.delete`, `containers.delete-one`,
`images.delete`, `images.prune`.

**Audit-promoted writes (3)** — promoted from `docker:write` per the D1 rule of
thumb (irreversible data loss / irrecoverable replacement / forced workload
termination / security-boundary change ⇒ per-action; reversible, additive,
availability-only ⇒ `:write`), one-line rationale each:

- `images.update` — re-pulls image refs and restarts every running container using them: irrecoverable software replacement.
- `containers.deploy-compose` — `docker compose up -d` over an existing project name recreates the running containers with new config/images: irrecoverable replacement of running config.
- `containers.image.set` — points containers at a different image and RECREATES each matched container via the Engine API: same irrecoverable-replacement class as `images.update` (canonical fleet intent).

**Borderline keeps at `docker:write`** (audited, deliberately NOT promoted):
`containers.start` / `containers.stop` / `containers.restart` (+ their `-one`
variants — graceful, availability-only, recoverable via start; same class as
ix-truenas's `containers.stop`/`containers.restart` keeps); `images.pull`
(additive); `containers.run-image` (additive — creates a new container, replaces
nothing; matches ix-truenas's `containers.install` keep).

## Credential slots

1. **Primary** — none required: plain TCP or local-socket transport needs no secret (transport + port configured as options). For `socket` transport on a host where UNM runs in containers, the plugin process is privilege-dropped to uid 1001 — set `UNM_DOCKER_GID` to the host's docker group gid so it can read `/var/run/docker.sock` (without it every call fails with EACCES).
2. **Optional — `dockerTls` slot.** Docker TLS client certificates (CA + cert + key) for the tls transport / auto fallback. Unbound = plain TCP only.
3. **Optional — `ssh` slot.** Username/password or key pair; needed by `containers.deploy-compose` (runs `docker compose up -d` on the box — the Engine API has no classic compose endpoint) and unlocks the interactive SSH console.

## Options

- `transport` / `port` / `localSocketPath` — how to reach the daemon.
- `version` — Engine API version pin (default: latest supported).

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
