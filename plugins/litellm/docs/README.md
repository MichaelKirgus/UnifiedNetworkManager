# LiteLLM Plugin — Documentation

UNM plugin for [LiteLLM](https://docs.litellm.ai/): monitors a proxy's health,
model deployments, virtual keys, model groups, token usage and recent request
logs, and offers plan-executed write actions (block/unblock a deployment, run
a proxy-originated connection test).

The plugin talks to the LiteLLM proxy over its **management API** only — never
to the proxy's upstream backends directly (fleet security rule). One UNM device
per proxy instance.

## Requirements

- A LiteLLM proxy reachable from the UNM API/plugin container (management API
  on the proxy host, default port 4000).
- A LiteLLM **admin-class API key** for that proxy (see Credentials below).

## Credentials — the LiteLLM admin key

Generate a key with admin-class permissions and store it as the device's
primary secret:

1. In the LiteLLM UI (or with the proxy's master key): **Internal Users &
   Roles → Keys → Create New Key** — or `POST /key/generate`.
2. Give the new key admin-class rights: role `proxy_admin` (or `master`), and
   model access covering all models (e.g. `all-channel-models` / open wildcard)
   so monitoring can list every deployment and key.
3. In UNM, bind the key to the device as the `apiKey` secret
   (`requiredSecretType: apiKeyNoSecret`). The API decrypts it and injects it
   into every call the plugin makes.

> The key is stored encrypted at rest and is only sent to your own proxy
> instance. Key hashes may appear in monitoring rows (they are identifiers,
> not secrets) — the key VALUE is never emitted.

## Configuration options

| Option | Default | Description |
| --- | --- | --- |
| `transport` | `http` | Scheme used when deriving the proxy URL from the device management address (`http` or `https`). |
| `apiPort` | `4000` | Port of the LiteLLM proxy management API on the device. |

There is no URL-override option: the proxy always lives on the device's
management address. A device whose management address is `litellm.lan` with
`apiPort` 4000 resolves to `http://litellm.lan:4000`.

## Device onboarding

1. **Create the UNM device** with `managementAddress` = your LiteLLM proxy host
   (e.g. `litellm.lan`).
2. **Bind the admin key** (Credentials above) so the plugin can authenticate.
3. Monitoring then populates the device's tables on UNM's cadence.

## Capabilities

| Capability | What it gives you |
| --- | --- |
| `monitoring` | Proxy health, deployments, keys and model groups on the device's monitoring tables. |
| `planning` | Plan execution for the write actions below (canonical `llm.*` intents). |

Phase 1 deliberately does NOT advertise `inventory` (cross-device ingestion is
phase-2 work), `quickActions` (the LLM page provides per-row buttons),
`updates` (the proxy exposes no version endpoint) or `configuration`.

## What it monitors

- **`llm.proxyHealth`** — liveness/readiness, DB connectivity, cache
  reachability, healthy/unhealthy deployment counts, deployment warnings. The
  device's health verdict is derived from this (unreachable proxy → unhealthy
  verdict; the endpoint itself always answers 200).
- **`llm.deployments`** — one row per model deployment (model info merged with
  per-deployment health), including the blocked flag.
- **`llm.keys`** — one row per virtual key: alias, model count, blocked state,
  expiry, spend. Status is DERIVED (`blocked`/`expires` decide — the live API
  carries no `status` field). The plugin requests `/key/list` with
  `return_full_object=true`: the default payload nests bare token strings,
  which are never emitted — a proxy ignoring the flag surfaces a loud warning
  instead of silently reporting zero keys.
- **`llm.modelGroups`** — one row per model group: providers, routing mode,
  rate limits.
- **`llm.requests24h`**, **`llm.tokensToday`**, **`llm.errorsToday`**,
  **`llm.spendToday`**, **`llm.activeKeys`** — headline gauges (marked
  `summary: true`) rendered inline in the device overview's **Metrics**
  column. Request count is the proxy's exact total for the 24 h window; the
  today-totals come from the proxy's own per-key daily aggregation.
- **`llm.usage`** — one row per model group: sampled requests, prompt /
  completion / total tokens, spend and last-used time across the recent 24 h
  window (`/spend/logs/v2`, one page of 25 rows per poll — a sample of the
  window, not its full log). This answers "how many tokens flow through the
  proxy, and to which backend group".
- **`llm.recentRequests`** — the newest spend-log rows (the proxy's own Logs
  data): time, model, status, tokens, spend, duration, key alias and a
  truncated error snippet — the "litellm log" surface, so errors visible in
  the proxy UI are visible in UNM too.

**Privacy:** every emitted row field goes through an explicit allowlist —
`api_key` hashes, token material and request metadata never reach the metrics
store. Key hashes in the proxy's own responses are identifiers, not secrets,
but they are still never emitted.

**Degradation:** the usage reads are independent of the core health reads —
a key without `/spend/logs/v2` permission (or a proxy too old for the v2
endpoint) degrades to a `warning` verdict with the usage tables omitted, while
health/deployments/keys keep reporting.

## Actions & risk levels

Phase-1 write actions ride the canonical `llm.*` intents through UNM's plan
workflow (risk-gated confirm → plan → execute, verified by deterministic
re-read):

| Intent | Risk | Description |
| --- | --- | --- |
| `llm.deployment.toggle` | write | Block/unblock a deployment (`/model/block` / `/model/unblock`). Blocking removes the deployment from router selection. |
| `llm.test_connection` | write | Proxy-originated backend connectivity test (`/health/test_connection`) for a model. |

Deployment CRUD, fallback chains and key management are phase-2 scope.

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the
`litellm:` namespace (`createRegistry(..., { permissionPrefix: 'litellm' })` —
the SDK validator enforces the shape at module import, fail-fast).
Declarations are derived by `declareLitellmPermissions()` in `src/actions.ts`
(documented helper applied to the actions array before `createRegistry`);
`src/permissions.test.ts` pins the final registry values as shape tests, so
derivation and contract cannot drift.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `litellm:<actionId>` (exactly, unique) | 0 |
| Audit-promoted writes (D1) | `litellm:<actionId>` | 0 |
| Every other write | `litellm:write` | 2 |
| Reads | — (none) | 0 |

**Audit-promoted writes (0).** Both catalog writes were audited against the D1
rule of thumb (irreversible data loss / irrecoverable replacement / forced
workload termination / security-boundary change ⇒ per-action; reversible,
additive, availability-only ⇒ `:write`) and NONE was promoted — the promotion
list `LITELLM_AUDIT_PROMOTED_WRITES` in `src/actions.ts` is empty but the
mechanism is kept for future writes.

**Borderline keeps at `litellm:write`** (audited, deliberately NOT promoted):

- `llm.deployment.toggle` — blocks/unblocks a deployment via
  `/model/block` | `/model/unblock`: a reversible availability/config toggle
  (the inverse call restores the prior state; verify-by-re-read confirms
  convergence). No data loss, no software replacement, no auth/key/credential
  or channel change — the deployment stays configured, only its `blocked`
  flag flips. Same class as docker's `containers.stop`/`restart` keeps
  (availability-only, recoverable).
- `llm.test_connection` — probes a model via `POST /health/test_connection`:
  mutates no state at all. It is `riskLevel: write` only because the probe
  consumes tokens/quota on the proxy (a real spend side effect, but
  recoverable/irreversible in neither the data nor the security sense — no
  D1 box hit). Quota consumption is the reason it is not a read; it is not
  the reason it stays on the shared `:write` id.

Note: the API core additionally hardcodes a generic `llm:write` gate for
`llm.*` actions (api/src/routes/plans.ts) — that composes ON TOP of these
catalog declarations; the plugin-side declarations above are the fine-grained
layer this migration adds.

## Health & metrics

`POST /monitoring` **always answers HTTP 200** — the verdict is carried in the
health field, never a 5xx:

- `ok` — proxy reachable, admin key valid.
- `critical` — proxy unreachable or the key was rejected (401/403).

## Troubleshooting

- **health `critical` + 401/403** — the key is missing, revoked, or lacks
  admin-class rights. Recreate it (Keys → Create New Key, role `proxy_admin`)
  and rebind.
- **Wrong proxy URL** — fix `managementAddress` / `transport` / `apiPort` so
  the derived URL matches how the proxy is exposed.
- **Empty deployment rows** — the key's model access may be scoped; grant it
  access to all models.
- **Empty token usage / recent requests** — the key may lack spend-log read
  permission (`/spend/logs/v2` returns 403), or the proxy predates the v2
  endpoint; the device verdict then carries a `warning` naming the failed
  read. The tables are a 25-row sample of the last 24 h — a quiet proxy shows
  zero rows legitimately.

## Development

See [docs/PLUGIN-DEVELOPMENT.md](../../../docs/PLUGIN-DEVELOPMENT.md) for the SDK
surface, discovery contract and local dev loop.
