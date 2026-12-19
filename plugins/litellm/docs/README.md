# LiteLLM Plugin — Documentation

UNM plugin for [LiteLLM](https://docs.litellm.ai/): monitors a proxy's health,
model deployments, virtual keys and model groups, and offers plan-executed
write actions (block/unblock a deployment, run a proxy-originated connection
test).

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
  expiry, spend.
- **`llm.modelGroups`** — one row per model group: providers, routing mode,
  rate limits.

## Actions & risk levels

Phase-1 write actions ride the canonical `llm.*` intents through UNM's plan
workflow (risk-gated confirm → plan → execute, verified by deterministic
re-read):

| Intent | Risk | Description |
| --- | --- | --- |
| `llm.deployment.toggle` | write | Block/unblock a deployment (`/model/block` / `/model/unblock`). Blocking removes the deployment from router selection. |
| `llm.test_connection` | write | Proxy-originated backend connectivity test (`/health/test_connection`) for a model. |

Deployment CRUD, fallback chains and key management are phase-2 scope.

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

## Development

See [docs/PLUGIN-DEVELOPMENT.md](../../../docs/PLUGIN-DEVELOPMENT.md) for the SDK
surface, discovery contract and local dev loop.
