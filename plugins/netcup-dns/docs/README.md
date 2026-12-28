# Netcup DNS Plugin (legacy CCP API)

Read-only ingestion of netcup DNS zones and records into UnifiedNetworkManager,
via the legacy CCP web-service API
(`https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON`).

Phase 1 is **monitoring only**: zones and records surface as device metrics
(`netcup.dns.zones`, `netcup.dns.records`) rendered by the generic device page.
No record *writes* — that surface (plan-gated, dangerous, per-action permissions)
is a deliberate future phase.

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

Every response envelope: `{serverrequestid, clientrequestid, action, status,
statuscode, shortmessage, longmessage, responsedata?}`. Statuscode `5028` =
domain/zone not found.

## Future phases (not in 0.1.0)

- **Write actions** (`updateDnsZone` / `updateDnsRecords`) — plan-gated,
  `dangerous` risk level, per-action permission ids, automation-template
  eligible. Shapes already captured from the same sources.
- **Dedicated zones view** — the existing DNS page is internal-only
  (hostname → device); a vendor zones view following the `Vms.tsx` pattern is
  tracked as separate webapp follow-up work.
