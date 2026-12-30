# Security Notification Hostnames — Design

**Date:** 2026-12-28 · **Status:** approved in conversation (user: "This should cover all security notification families. The design looks good.")

## Problem

Security notification messages show bare IPs. Internal sources sometimes carry a hostname (flow_agg's `srcHostname`, fed by the `hosts` table and — for internet-class endpoints — rDNS), but:

1. `dstHostname` is stored in `flow_agg_5m` yet **never queried or displayed** by any detector — external destinations always print raw.
2. A brand-new destination's notification fires at detection time, usually **before** the rDNS backfill has resolved that IP — reading the stored column alone would not fix the reported case.
3. `documented_hosts` (curated names) is not consulted anywhere in this path.
4. The Notifications UI renders only title/message — `context` is not displayed — so names must go into the message text, with `context` carrying them for automation templates.

## Design

One shared emit-time enrichment seam, `api/src/utils/notificationHostnames.ts`:

- `resolveNotificationHostnames(ips, opts?)` → `Map<ip, {hostname, source}>`, sources in preference order:
  1. **documented_hosts** (curated: `dnsNames[0]`, fallback `friendlyName`) via `documented_host_ips.address` — one indexed SQL read;
  2. **hosts** (live inventory, newest `lastSeenAt` wins) — one indexed SQL read;
  3. **reverse DNS** via the existing `resolveHostnames` pipeline (cache-first, `rdnsEnabled`-gated, bounded budget, negative caching) for the remainder.
- Best-effort everywhere: each stage is individually try/caught; a failing stage degrades to fewer names, never to a thrown error; the notification/beat contract ("never break the beat") is preserved.
- `enrichNotificationNames(context, srcIp, dstIp, extraIps?)` merges results into a finding's `context` (`srcHostname`/`dstHostname` + `*HostnameSource`, overwriting flow-seeded values only when a name actually resolved) and returns display labels (`srcLabel` subject-style `hostname ?? ip`, `dstLabel` `ip (hostname)`).
- Label formatters `formatIpLabel` / `formatSubjectLabel` / `formatClientLabel` are pure and unit-tested.

Wiring (all four security families share `upsertFinding`/`flow_security_findings`):

| Family | Sites | Change |
|---|---|---|
| flowSecurity | 4 detectors + `notifyFinding` | detectors add `MAX("dstHostname")` to their agg queries as a seed; enrich before `upsertFinding`; detail/title use labels; `egress-baseline`/`beacon` titles gain the dst label |
| threatIntel | `matchFlows`, `matchFirewallEvents`, `matchDnsQueries`, `notifyIocHit` | enrich `[srcIp, dstIp, ...iocHitIps]`; ioc-hit list entries carry `hostname`; firewall detail sides become labels; dns-ioc enriches the client |
| dnsSecurity | DGA + tunnel findings | enrich `clientIp`; titles/detail use the client label (hostname clients pass through) |
| logRules | `handleHit` | enrich when the parsed line carries an IP; detail gains ` — from/to <ip (hostname)>` suffixes only when a name resolved |

`upsertFinding` refreshes `detail`/`context` on conflict, so ongoing findings stay name-current; dedupe keys and occurrence semantics are unchanged. No new settings (`rdnsEnabled` gates the rDNS stage; inventory reads are local and always on). No OpenAPI surface changes.

## Message formats (pinned)

- new-destination detail: `First observed traffic from {srcLabel} to internet destination {dstLabel}{ (CC)} — {bytes} in the triggering window.`
- port-scan detail: `{srcLabel} contacted {n} distinct destinations …` (unchanged shape)
- egress-baseline detail: `{srcLabel} sent {bytes} to {dstLabel}{ (CC)} over the last {h} h — …`; title `Unusual egress volume from {srcLabel} to {dstLabel}`
- beacon detail: `{srcLabel} contacted {dstLabel} in {n} of the last {h} h …`; title `Possible beaconing from {srcLabel} to {dstLabel}`
- ioc-hit (flow) detail: `Traffic from {srcLabel} to threat-intel listed destination {dstLabel} — …`; title `Threat-intel hit: {ip (hostname), …}`
- ioc-hit (firewall) detail: `Firewall event ({action}) involving threat-intel listed IP(s) {labels} — {src (host)} → {dst (host)}.`
- dns-ioc-hit / dga / dns-tunnel / log-rule: client-label upgrades as above; log-rule suffixes only when a name resolved.

Where no name resolves, every position falls back to the bare IP — never `undefined`/`null` text.