# OPNsense Plugin Diagnostics — Design

**Date:** 2026-12-12
**Status:** Approved in chat 2026-12-12 ("API ~23 + newer. Later we need some wireguard diagnostic capabilities. Please start implementing with the plugin.")
**Scope:** `plugins/opnsense` only — no core/API/webapp/SDK/test-kit changes.

## Problem

The network-diagnostics capability (API broker PR #227, web UI PR #230, both merged) is
currently served only by the generic-ssh plugin. The user needs to troubleshoot an OPNsense
appliance through UNM: device-originated ping / port-check / traceroute / dns-check /
route-lookup / packet capture.

## Approach (approved)

Serve the `diagnostics` capability from the opnsense plugin using the appliance's own REST
API — no SSH slot. The plugin already authenticates via API key/secret with certificate
pinning; all six test types have native firmware endpoints (verified against opnsense/core
master + 26.7.7 sources, 2026-12-12):

| Type | Endpoint | Shape |
|---|---|---|
| ping | `/api/diagnostics/ping/*` | job API (set→start→poll→stop→remove); stats: send/received/loss/min/avg/max/std-dev |
| port-check | `/api/diagnostics/portprobe/set` | synchronous (`nc -z`); **TCP only** |
| traceroute | `/api/diagnostics/traceroute/set` | synchronous; fixed ~20 s script, no maxHops/timeout control |
| dns-check | `/api/diagnostics/dns_diagnostics/set` | synchronous (drill/host); custom server supported |
| route-lookup | `diagnostics/interface` `search_arp` / `search_ndp` (already in plugin) | ARP/NDP entries only; `route: null` (no kernel-route API) |
| capture | `/api/diagnostics/packet_capture/*` | job API; download = zip of per-interface pcaps; structured filter fields |

**Firmware floor:** ~23.x (user-confirmed). Older firmware (missing endpoints) surfaces
typed errors, never crashes.

The SSH alternative was considered and rejected: REST covers all six types natively, and
SSH would require a slot + packages on the box — contradicting the plugin's REST-first
direction (FRR monitoring precedent).

## Documented limitations (honest, not faked)

- **port-check:** TCP only — UDP requests get a 400 before any device call. `latencyMs`
  is always `null` (`nc -z` reports no timing). Device-side probe timeout fixed at 10 s.
- **traceroute:** `maxHops`/`timeoutMs` are accepted but not device-controllable (fixed
  script behaviour: ~20 s, default hop limit). Documented, not enforced.
- **capture:** an explicit interface is required (OPNsense model field). The SDK's
  free-form `filter` string is translated from a tcpdump subset (`host`, `port`,
  `tcp|udp|icmp|icmp6`, `ip|ip6|arp`, `not`, joined by `and`/`&&`); anything else gets a
  400 listing the supported grammar.
- **capture truncated semantics (R-T4b, ruled 2026-12-12):** `summary.truncated` is true
  only when (a) the byte cap bites — the pcap exceeds `maxBytes` (the full capture is
  still returned), or (b) the duration budget stopped the job before natural completion.
  A capture that ran to its configured packet count (firmware `tcpdump -c` exit) is
  complete as configured and is NOT flagged truncated — this is the shipped generic-ssh
  semantics (PR #227/#230) the web UI is built against; flagging count-cap completion
  would degenerate the flag on OPNsense, where count-limited capture is the normal
  completion path. OpenAPI's "terminated the capture early" wording is read as
  "before the requested capture completed" — no spec change needed.
- **route-lookup:** ARP/NDP entries only; `route: null` (OPNsense has no kernel-route
  query API; `routes/routes` is a staged-config surface, not a lookup).

## Module design

New `plugins/opnsense/src/diagnostics/` module:

- `filter.ts` — tcpdump-subset → OPNsense capture fields translator (pure)
- `zip.ts` — minimal zip reader, stored + deflate via node:zlib (pure; no new deps)
- `pcapSummary.ts` — minimal pcap parser for top-talkers/protocols (pure)
- `jobs.ts` — shared job lifecycle (create/start/stop/remove/search + deadline polling)
- `probes.ts` — the five non-capture runners
- `capture.ts` — capture runner (job + filter + zip download + summary + cleanup-always)
- `routes.ts` — `POST /diagnostics/<type>` ×6, mirroring generic-ssh HTTP semantics:
  400 `{error}` before device call; ran-and-failed → 200 with `error` in the typed
  result; transport/auth/pinning failure → 502 `{error}`.

Manifest: capability `diagnostics` + descriptor `{types: [all six]}` (no limits block —
pure defaults, mirroring generic-ssh), version 0.11.0 → 0.12.0. `deviceSupport.ts` label
line. Co-located jest tests with the fake-axios pattern (`frrRest.test.ts`).

The API broker and web UI light up automatically once the capability is advertised —
zero changes outside `plugins/opnsense`.

## Future work (out of scope)

- **WireGuard diagnostics** (user, 2026-12-12: "Later we need some wireguard diagnostic
  capabilities") — e.g. handshake freshness, endpoint reachability, transfer counters.
  These go beyond the six SDK test types; needs a design discussion (new SDK type vs
  plugin-local surface). The plugin already has `client/wireguard.ts` +
  `actions/wireguard.ts` to build on.