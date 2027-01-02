# Gigaset DECT Plugin

Monitoring for Gigaset Nx70 DECT systems (N530, N610, N670, N770, N870) via
SNMP. The plugin polls the vendor's ein2MIB enterprise tree
(`1.3.6.1.4.1.32775`) and reports per-base-station DECT statistics with
counter rates and a health verdict.

Phase 1 scope: monitoring only. SIP account registration state and device
configuration are planned for phase 2 — neither is on the SNMP surface.

## Device setup

1. **Enable SNMP** in the device's web UI (Settings → System; firmware
   ≥ 2.36): set a **manager address** (the UNM host). SNMP stays disabled
   while the manager address is `0.0.0.0`. SNMPv3 with a USM user — default
   username `admin`, security level **authPriv**, auth **SHA**, privacy
   **AES-128** (the device's documented profile; DES is rejected by the
   transport on Node ≥ 17 anyway). Agent port 161/UDP.
2. **UNM device** — add the base station with its IP as the management
   address. Singlecell N610: the appliance itself. Multicell (e.g. N870):
   the hub — the plugin reports one row per managed base station.
3. **Secret** — type `snmp`, version `v3`:

   | field | value |
   |---|---|
   | version | `v3` |
   | username | the SNMP user (default `admin`) |
   | securityLevel | `authPriv` |
   | authProtocol | `SHA` |
   | authPassword | the USM auth password |
   | privProtocol | `AES` (AES-128-CFB on the wire) |
   | privPassword | the USM privacy password |

## Metrics

`dect.baseStations` — one row per base station, keyed by BS MAC
(N610 singlecell: exactly one row; multicell: one row per managed base):

| column | meaning |
|---|---|
| mac / name / rpn | BS identity (MAC, display name, RPN number) |
| cluster / syncLevel | DECT cluster + sync level |
| since / until | statistics window (device-reported) |
| conn | connection setups (counter) |
| hoIn / hoOut | handovers in / out (counter) |
| callDrop | calls dropped (counter) |
| syncLoss | DECT-over-air sync losses (counter) |
| busy | busy / max connections (counter) |
| dpcOff | LAN/TCP-IP drops (counter) |
| callSetupRate / callDropRate / lanDropRate / syncLossRate | per-second rates — `null` until the second poll; reset on counter decrease or statistics-window change |

`system.description` / `system.objectId` / `system.name` / `system.uptime` —
SNMPv2-MIB system group. `dect.baseCount` — headline base-station count
(summary metric).

## Health verdicts

| condition | health |
|---|---|
| ≥1 BS row, no counter movement since last poll | ok |
| dpcOff / syncLoss / callDrop deltas > 0 since last poll | warning (one reason per affected counter) |
| no base-station rows (statistics subtree empty) | critical — "no base-station statistics reported" |
| device not answering / auth failure | critical |
| statistics table empty AND sysObjectID outside the Gigaset enterprise tree | critical — "not a Gigaset DECT device" (agent description appended) |

## Plugin options (per device)

| option | default | range | meaning |
|---|---|---|---|
| snmpPort | 161 | 1–65535 | agent UDP port |
| timeoutMs | 5000 | 1000–9000 | per-request SNMP timeout |
| retries | 2 | 0–10 | request retries |
| logToApi | true | — | ship structured logs to UNM |

## Development

```bash
npm install --legacy-peer-deps
npm run build                    # tsc → dist/
npm test                         # jest unit suites
npx ts-node smoke-test.ts        # end-to-end verdicts vs the kit SNMP mock
node ../../packages/plugin-test-kit/bin/run.mjs gigaset-dect   # contract kit (repo root)
```

## Notes

- Implements ein2MIB rev 2017-06-28. The parser maps by column number, so
  firmware serving additional columns slots in without redesign.
- Row identity: the bsMAC table index when the wire format carries one (raw
  octet arcs, length-prefixed, or ASCII hex), else the bsMAC column value
  (12-char ASCII hex, raw octets). Live Nx70 firmware (verified against a
  production system) serves the generic Net-SNMP sysObjectID and column OIDs
  **without** index arcs — the statistics table is the authoritative identity
  signal; an unbranded agent serving the ein2MIB tree is accepted.
- SNMP traps (trBsOnlineState / trBsSyncState) are not collected — polling
  catches offline/sync-loss within one poll cycle.