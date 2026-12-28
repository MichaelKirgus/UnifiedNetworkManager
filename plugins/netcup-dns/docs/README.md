# Netcup DNS Plugin (legacy CCP API)

Ingestion **and plan-gated record writes** for netcup DNS zones, via the legacy
CCP web-service API (`https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON`).

- **0.1.0** — monitoring: zones and records surface as device metrics
  (`netcup.dns.zones`, `netcup.dns.records`).
- **0.2.0** — record writes: canonical `dnszone.record.add/update/delete`
  catalog actions (add/update = `write`, delete = `dangerous` with a dedicated
  permission). SOA/DNSSEC editing (`updateDnsZone`) remains a future phase —
  its param shape is not verifiable from the pinned sources.

## What it ingests

| Metric | Shape | Notes |
|---|---|---|
| `netcup.dns.zones` | table: domain, serial, ttl, refresh, retry, expire, dnssec | one row per configured domain |
| `netcup.dns.records` | table: domain, id, hostname, type, priority, destination, state | all record types (A, AAAA, CNAME, MX, TXT, …) |

## Setup

1. **Create a netcup API key**: CCP → Master Data → API → generate a key
   (API-KEY + API-PASSWORT). Note your customer number (Kundennummer).
2. **Add the device** in UNM (Plugins page → netcup DNS):
   - Management address: `ccp.netcup.net` (a bare host is fine — the plugin
     appends the endpoint path; a full URL also works).
   - Secret: bind an **`apiKey`**-type secret — API Key = netcup API-KEY,
     API Secret = netcup API-PASSWORT (both encrypted at rest).
3. **Set the options** (device settings):
   - `domains` — comma-separated FQDNs to ingest, e.g. `example.org,example.de`.
     The legacy API **cannot enumerate zones**, so domains must be listed.
   - `customerNumber` — your netcup customer number.
   - `collectIntervalSec` — default **900** (15 min). See the politeness
     contract below.
   - `baseUrl` — optional override of the CCP endpoint (usually leave the default).

## Politeness contract

The telemetry worker beats `/monitoring` every ~30 s, but netcup is only hit
when the in-plugin TTL cache expires (`collectIntervalSec`, default 15 min):

- **TTL cache** — zone data is near-static inventory; a cache hit costs zero
  netcup requests.
- **Serial change token** — `infoDnsZone` returns the SOA serial netcup bumps
  on every record change. Serial unchanged → cached records are reused (no
  `infoDnsRecords` call).
- **Steady state** for 2 domains: `login` + 2×`infoDnsZone` + `logout` =
  **5 calls per 15 min ≈ one call every ~3 minutes**.
- **Failure policy** — transient netcup failure serves the last-good snapshot
  (health stays green; a netcup hiccup must not flip the device critical).
  Auth failure → critical even with a snapshot (the secret needs attention).
  A domain netcup answers `5028` (not in this account) is skipped, the rest
  keep ingesting.

## Legacy CCP wire format

Session model: `login` mints an `apisessionid`; every call carries it; `logout`
releases it (fresh session per poll — no state outlives a collection).
Fixtures are pinned from two independent battle-tested sources (acme.sh and the
aellwein Go client, which agree exactly) — see
`src/client/netcupDnsClient.ts` and its tests.

| Call | `param` | `responsedata` |
|---|---|---|
| `login` | customernumber, apikey, apipassword | `{apisessionid}` |
| `logout` | + apisessionid | — |
| `infoDnsZone` | + domainname | `{name, ttl, serial, refresh, retry, expire, dnssecstatus}` |
| `infoDnsRecords` | + domainname | `{dnsrecords: [{id, hostname, type, priority, destination, deleterecord, state}]}` |
| `updateDnsRecords` | + domainname, dnsrecordset | `{dnsrecords: [...]}` — the updated records (the action verifies against them) |

Every response envelope: `{serverrequestid, clientrequestid, action, status,
statuscode, shortmessage, longmessage, responsedata?}`. Statuscode `5028` =
domain/zone not found.

## Record writes (0.2.0)

Three catalog actions, executed as plan steps (standard plan → 2FA → execute →
audit trail):

| Intent | Risk | Permission |
|---|---|---|
| `dnszone.record.add` | write | `dnszone:write` |
| `dnszone.record.update` | write | `dnszone:write` |
| `dnszone.record.delete` | **dangerous** | `dnszone:dnszone.record.delete` |

Semantics:

- **Wire shape** (legacy `updateDnsRecords`, one record per step):
  add = `{id:"", deleterecord:"false", state:"yes"}`;
  delete = `{id:<recordId>, deleterecord:"TRUE"}`;
  update = `{id:<recordId>, deleterecord:"false"}` with only the changed
  fields. The update-in-place shape is inferred from the pinned sources — the
  outgoing body is pinned in unit tests; the live canary runs at prod deploy.
- **Identity** — `vendorRecordId` when the caller holds it, else
  (hostname, type[, destination/oldDestination]). Ambiguous or missing targets
  are refused with the candidate list — never guessed. hostname/type always
  echo the READ form (identity consistency); a rename is delete+add.
- **Absent fields are not written** — update touches only destination/priority
  when explicitly provided; no silent defaults.
- **Idempotent** — add of an identical record, or update with no changed field,
  is a verified no-op (no write call).
- **Verified** — the response's updated-records array is compared against the
  target state; `verified:true` only when observed.
- **Guarded** — writes are refused for zones outside the configured `domains`
  option; a provided per-record `ttl` is refused (netcup legacy has none — the
  zone TTL applies).
- **Politeness** — one record op per plan step; netcup is hit once per step
  (login + infoDnsRecords + updateDnsRecords + logout), never batched beyond
  what the plan asked for.

## Future phases

- **SOA / DNSSEC editing** (`updateDnsZone`) — param shape not verifiable from
  the pinned sources; deferred until it can be pinned.
