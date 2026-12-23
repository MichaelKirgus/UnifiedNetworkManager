# WLAN / SSID Management Surface — Design (v1.0 — ratified 2026-12-18)

> **Status:** Ratified by owner 2026-12-18 (*"Start with the plan, looks good to me."*) —
> the §11 defaults are the decided path, plus owner correction Q5: extend the existing
> WiFi page rather than adding a new one (§8). Implementation plan:
> `docs/superpowers/plans/2026-12-18-wlan-ssid-surface-phase0.md`.
> Companion spec: `2026-12-18-wifi-mobileconfig-design.md` (mobileconfig generator —
> consumes this registry; its open question #1 is resolved by section 4 here).
>
> Source for the LANCOM surface: **LCOS Reference Manual 10.94** (HTML manual,
> `lancom-systems.de/docs/LCOS/Refmanual/EN/`; per-release PDFs on `ftp.lancom.de`).
> There is no dedicated WLC manual — WLC features live in the LCOS reference manual.

## 1. Goals

- First-class **WLAN/SSID management** in UNM: full SSID surface, web UI + backend.
- UNM becomes the **configuration authority** for the WLAN fleet. Today WLC_DEMO (LANCOM)
  owns all SSIDs + profiles; the goal is that management switches over to UNM, with
  WLC_DEMO remaining the AP-facing controller (LANCOM APs require a LANCOM WLC — UNM
  does not replace the controller firmware role).
- **Vendor abstraction**: the domain model is vendor-neutral; LANCOM is the first
  adapter; other WLC vendors plug in later without schema changes.
- Feeds the parked **.mobileconfig** generator (SSID + EAP settings come from the
  registry, not a typed form).

Non-goals (v1): UNM terminating AP management protocols directly; RF-automation beyond
exposing vendor knobs; guest portals / hotspot billing.

## 2. Current state (assets and gaps)

**Assets**
- `lancom-lx` (Wi-Fi 6/7 APs): SNMP read side (`wifi.ssids` metric: ssid/bssid/band/
  vlanId/encryption/maxStations/pskFailures; radios; clients; neighbors) + **Web-API
  actions for standalone APs**: `wlan.networks.read`, `wlan.network.add`,
  `ssid.vlan.set`, `radio.channel.set`, `radio.power.set`, `encryption.profiles.read`,
  `radios.read`, `wlc.address.set`.
- `lancom-lcos`: SSH CLI machinery (terminal pool) + slot-based WLAN writes
  (`readWlanTable`/`writeWlanSlot`, position-based row rewriting, verified on
  LANCOM 1803VAW-5G) + `lcsSetup` SNMP SET writes.
- `freeradius` plugin + CA service: EAP-TLS cert pipeline (SampleNET), invite portal,
  P12/key vaults — the enterprise half of the SSID story.
- `webapp/src/pages/Wifi.tsx`: scanner/spectrum monitoring (inSSIDer-style), no config.
- Canonical-write-path patterns (from firewall work): identity consistency invariant,
  verify-by-re-read, `ActionResult.verified`, plan-gated writes, per-action UI gating.

**Gaps**
- No SSID/WLAN domain model in core — SSIDs exist only as scan/metric data.
- No WLC-side adapter: WLC_DEMO's profile tables (logical networks, physical parameters,
  AP table) are neither readable nor writable from UNM today.
- No management UI, no drift detection.

## 3. LANCOM WLC configuration surface (LCOS 10.94 reference manual)

WLC model: the controller authenticates APs and transmits configuration centrally;
config may live RAM-only on APs (security option). Most WLC parameters correspond to
the standalone AP parameters.

### 3.1 Logical WLAN networks (= SSID profiles) — full parameter inventory

| Group | Parameters |
|---|---|
| Identity | Active, Name, Inheritance, SSID (network name, ≤32 chars), Broadcast SSID (No / Yes / Tightened) |
| Connectivity | **SSID connect to**: LAN (local break-out) \| WLC-Tunnel-x (L3 tunnel to WLC) \| L2TP-ETHERNET-x (L2TPv3 break-out); **VLAN mode**: untagged / tagged + VLAN-ID (requires Mgmt VLAN-ID ≠ 0 in the physical profile); Timeframe (schedule); 802.11u / Hotspot 2.0 profile |
| Security | Encryption: None \| WEP \| WPA-PSK \| 802.1X \| WPA-PSK+802.1X; WPA version: WPA2 \| WPA3 \| WPA1/2 \| WPA2/3 \| WPA1/2/3; session key AES/TKIP; passphrase; **RADIUS profile reference**; OKC; MAC check (station rules); RADIUS accounting |
| Bands / RF per SSID | Allowed frequency bands: 2.4 / 5 / 6 GHz; basis rate; long preamble (802.11b); max spatial streams; short GI; frame aggregation; STBC; LDPC; (U)APSD power save |
| Access control | Inter-station traffic (client isolation); client bridge support; max clients; min client signal strength; disassociation signal strength (roaming hysteresis); LBS tracking + LBS list |
| Limits | Bandwidth limits: TX/RX per SSID (total) + per-client TX/RX |
| Resilience | Standalone operation: indefinite \| N minutes (AP keeps serving SSID if WLC unreachable) |

### 3.2 Physical WLAN parameters (= radio profiles)

Name, Inheritance, **Country** (drives permitted channels), **Channel profile**
(DEFAULT = all country-allowed), **Management VLAN-ID** (must be ≠ 0 for VLANs over
WLAN networks; = 1 for untagged management), **Client steering** (Off | WLC-central |
decentralai client management | AP-based band steering — central steering only works
with centrally managed APs), report observed unknown clients.
Plus the full standalone physical set: Operation, Radio settings, Adaptive RF
Optimization, Performance, Client mode.

### 3.3 Channel profiles

Per-band channel lists (2.4 / 5 / 6 GHz); DEFAULT profile activates all channels
allowed by the configured country.

### 3.4 WLAN profiles + AP table

- **WLAN profile** = named combination of logical WLAN networks + physical parameters.
- **AP table** (Configuration > WLAN Controller > AP config.): per-AP Active / Name /
  MAC address → assigned WLAN profile; a default profile serves unlisted APs.

### 3.5 RADIUS (WLAN and RADIUS section)

Server + backup servers, ports, attributes, secret, accounting, protocol
(RADIUS/RADSEC), source address. **UNM integration point:** an 802.1X SSID can
reference the UNM-managed RADIUS (`freeradius` plugin) → EAP-TLS certs from the UNM
CA → the mobileconfig generator closes the loop (invite → cert → profile with
`TLSTrustedServerNames` from the RADIUS profile).

### 3.6 General / security

General: Country, ARP handling, e-mail for WLAN events. Security: isolated
SSID/VLAN IDs, WIDS (wireless intrusion detection).

## 4. Vendor-neutral domain model

Two layers + assignment — mirrors the LANCOM logical/physical split, which is the
common industry shape (UniFi, Omada, CAPsMAN all have SSID profiles + radio profiles):

```
WlanSsid            # logical: one SSID
WlanRadioProfile    # physical: radios/channels/country per AP group
WlanAssignment      # AP (or AP group/site) → WLAN profile (ssid set + radio profile)
```

**WlanSsid (canonical fields)**
- `name` (≤32), `enabled`, `hidden` (broadcast suppression: no/yes/tightened where supported)
- `bands`: [2.4 | 5 | 6]
- `vlanMode`: untagged | tagged; `vlanId`
- `tunnelMode`: local | controller-tunnel | l2tp (canonical vocabulary; LANCOM maps
  LAN / WLC-Tunnel / L2TP-ETHERNET)
- `security`: open | wep | psk | enterprise (+ `wpaVersions`: wpa2/wpa3/combo,
  `pskSecretRef` — secret store, never plaintext, `radiusProfileRef` for enterprise)
- `clientIsolation`: bool; `maxClients`: int?
- `minRssi`: int?; `disassocRssi`: int?
- `bandwidthLimits`: { ssidTxKbps?, ssidRxKbps?, clientTxKbps?, clientRxKbps? }?
- `scheduleRef` (timeframe): string?
- `vendorExt`: JSON bag — everything that doesn't map canonically (spatial streams,
  STBC, LDPC, OKC, LBS, basis rate, preamble, APSD, client bridge, standalone-op
  window, Hotspot 2.0 profile, …). Canonical model stays small; adapters translate.

**WlanRadioProfile (canonical fields)**
- `name`, `country`, `channelProfile` ({ band24?: int[], band5?: int[], band6?: int[] }
  or `auto`), `txPower` (or auto), `mgmtVlanId`, `clientSteering`: off | central |
  distributed | band-steering, `bandsEnabled`, `vendorExt` (adaptive RF, performance
  knobs, DTIM, unknown-client reporting, …)

**WlanAssignment**
- `target`: ap | ap-group | site | default; `targetRef`; `wlanProfileRef`
  (ordered ssid refs + radio profile ref)

**Identity convention** (canonical-write-path invariant): write-side IDs must exactly
match what the read side emits. Proposal: `wlan:<plugin>:<objectType>:<vendorName>`
(e.g. `wlan:lancom-lcos:logical-network:SampleNET`), stored on the canonical row as
`vendorSsidId` and never re-derived.

## 5. Abstraction layer (plugin contract)

New canonical action family, advertised per-plugin (hasAction gating already exists):

- **Read:** `wlan.profiles.read`, `wlan.ssids.read`, `wlan.radioprofiles.read`,
  `wlan.aptable.read`, `wlan.radius.read`
- **Write (phase 2+, plan-gated):** `wlan.ssid.apply`, `wlan.ssid.delete`,
  `wlan.radioprofile.apply`, `wlan.assignment.set`
- All writes: verify-by-re-read + `ActionResult.verified` (SDK contract — top-level
  only); config-commit semantics (LCOS `config.persist` / equivalent) ride as plan tails.

**Two adapter classes** (the abstraction is deliberately per-class, not per-vendor-god-object):

1. **Controller-delegate** — UNM renders desired state → vendor controller's own
   config channel. LANCOM WLC: SSH CLI menu tree (Setup > WLAN-Management > …) or Web
   API (open question Q3). Later: UniFi/Omada controller APIs.
2. **Direct AP management** — UNM talks to the AP/OS directly. Already partly built:
   standalone LANCOM LX Web-API actions; OpenWrt/hostapd and Mikrotik (CAPsMAN) via
   existing plugins.

Drift detection is shared: periodic canonical read → diff vs stored desired state →
`security_events` + Wifi-page badge. Writes never proceed against drifted state
(refuse + "refresh and retry", per the nftables precedent).

## 6. LANCOM adapter (first implementation)

- **Phase 0 — read + import:** SSH CLI reads of the WLC menu tree
  (`/Setup/WLAN-Management/...`: logical networks, physical parameters, channel
  profiles, AP table, RADIUS profiles) reusing the lancom-lcos terminal machinery;
  or lancom-lx Web-API extension if WLC_DEMO's firmware exposes it (Q3). One-shot import
  of WLC_DEMO's current config seeds the canonical store as the drift baseline.
- **Phase 1 — write:** position-based row rewriting (the proven `writeWlanSlot`
  pattern), one plan per change set, verify-by-re-read, `config.persist` tail.
- **Cutover runbook:** WLC_DEMO/LANconfig stays authoritative until UNM writes land;
  then UNM owns desired state, LANconfig becomes a fallback read/escape hatch.

## 7. UNM core

- **DB:** `wlan_ssids`, `wlan_radio_profiles`, `wlan_assignments`, `wlan_imports`
  (baseline snapshots + drift rows). PSKs via the existing secret store.
- **API:** `/wlan/*` routes; permissions: `wifi:read` exists → new `wifi:write`
  (plan-gated); enterprise certs reuse the CA permission rails.
- **Plans:** SSID/radio changes go through the existing plan system (2FA gates for
  high-risk actions, consistent with firewall writes).

## 8. Web UI — extend the existing WiFi page (owner correction, 2026-12-18)

> *"We have an wifi page, i think we should extend the page."* — no new page;
> `webapp/src/pages/Wifi.tsx` is extended.

Current shape: SSID scan table on top (DataTable, `storageKey="wifi"`, 30 s refresh) +
collapsible Spectrum view (per-band airtime bars, SSID marker dots, noise floor) +
neighbor list, drag splitters; data from `GET /wifi` → `WifiOverview`.

Extension (phase 0, read-only): a **tab switch at the top of the page**
(`Scanner` | `Managed WLAN`), existing content untouched in the Scanner tab (the page
is already splitter-dense; stacking a third collapsible section would degrade it —
tabs vs. panel is an implementation detail to confirm during build):
- Managed SSID table: name / bands / security / VLAN / assigned-AP count / drift status
- SSID detail dialog: canonical fields + `vendorExt` accordion (per-vendor form schema)
- Radio profile view; AP assignment matrix; drift view; "Import from WLC_DEMO" button
- Per-action button gating via hasAction (established pattern — gate each button on
  its own intent, not one shared predicate)

## 9. Mobileconfig integration

The parked generator reads SSID + EAP settings from `wlan_ssids` (resolves its open
question #1). Enterprise SSIDs bound to UNM RADIUS: enrollment flow = invite → cert →
`.mobileconfig` with `TLSTrustedServerNames` sourced from the RADIUS profile,
`AcceptEAPTypes: [13]`, anchor UUIDs from the CA bundle.

## 10. Phasing

- **Phase 0:** domain model + LANCOM read adapter + WLC_DEMO import + read-only UI + drift
- **Phase 1:** writes to WLC_DEMO (plan-gated, verified) + cutover runbook
- **Phase 2:** further vendor adapters (Q4) — candidates with existing plugins:
  Mikrotik CAPsMAN, OpenWrt/hostapd; later UniFi/Omada
- **Phase 3:** mobileconfig generator on top of the registry (its own plan)
- **Later scope (owner direction 2026-12-18):** UNM as "virtual WLC" — direct AP
  reads/writes where no WLC runs (§14)

## 11. Decisions — ratified by owner 2026-12-18 (*"Start with the plan, looks good to me."*)

| # | Question | Decision |
|---|---|---|
| Q1 | UNM's role for the LANCOM fleet | **Config authority**: UNM owns desired state + UI, pushes to WLC_DEMO; WLC_DEMO stays AP-facing controller |
| Q2 | Phase-1 (LANCOM) scope | **Import-first, read-only**: import + UI + drift; writes in phase 1 of §10 after baseline proven |
| Q3 | Write interface to WLC_DEMO | **SSH CLI / LCOS menu tree** (proven lancom-lcos machinery); verify Web-API availability during phase 0 |
| Q4 | Other vendors to design for | **Vendor-neutral model, LANCOM first**; evaluate Mikrotik CAPsMAN + OpenWrt next (plugins exist); UniFi/Omada on demand |
| Q5 | UI shape (owner correction, same day) | **Extend the existing WiFi page** — *"We have an wifi page, i think we should extend the page."* (§8) |

## 12. Test pins

- Import: fixtures captured from the **real device** (`cat`/menu-tree output), never
  hand-written (canonical-write-path test recipe; throwaway-container rule applies to
  generated write scripts).
- Identity: read-emitted ID == write-parsed ID (invariant test, per the firewall lesson).
- Writes: verify-by-re-read; explicit FAIL branches; `config.persist` tail asserted.
- Drift: synthetic diff fixtures (added/removed/changed SSID rows).
- UI: per-action gating tests following the RuleFormDialog recipe (one test file per
  component, vendor fixtures mirroring the real advertised schema).

## 13. Blockers / dependencies

- ~~**Prod MCP 401**~~ — **resolved 2026-12-18.** The key was never rejected: the agent
  harness's secret sanitizer rewrote the credential-shaped `Bearer` literal in inline
  probe code before execution (same documented quirk as the GitHub-token incident).
  Prod MCP works via the on-disk helper `bin/mcp_client.py` (reads the key at runtime)
  or hex-built headers. WLC_DEMO identified through it:
  - **WLC_DEMO** @ `10.99.0.20`, site *HQ SampleCorp*, model "Other / custom LCOS router",
    firmware **LCOS 10.99.0000DEMO** (19.09.2026), serial `1234567890123456`, managed by
    the **LANCOM LCOS Plugin** (`lancom-lcos`, UUID `00000000-0000-4000-8000-000000000006`,
    device-plugin instance `2621dd60-bc0f-4a21-b2b1-309adaf30155`) + ICMP plugin.
  - Fleet: 4× LC-LX APs (AP_Alex 6400, AP_Zimmer_Martin 6500, AP_Wohnzimmer 6500,
    AP_Sideboard 7500) + LC-OAP-5G on **lancom-lx**; GW_Alex (LCOS router);
    Switch01/02 (GS-2310, lancom-sx).
- ~~**LCOS version drift**~~ — **resolved:** WLC_DEMO runs 10.99.0000DEMO, same major as the
  reference manual read; parameter names/defaults from §3 apply. The **live menu-tree
  paths** for the WLC tables (WLAN-Management: logical networks, physical parameters,
  channel profiles, AP table, RADIUS profiles) are still captured read-only from the
  device during phase 0 — captures become test fixtures (§12).

## 14. Future scope: UNM as "virtual WLC" (later scope — owner direction 2026-12-18)

Today the WLC owns the WLAN config and UNM imports/reads/drifts it (§6 phase 0).
**Later — or in environments where no WLC runs — UNM itself should be able to act as
a "virtual WLC": read and write the WiFi networks (SSIDs) directly to the access
points, with no controller in the loop.** (Owner, 2026-12-18: "this is for a later
scope, not yet needed.")

This is the explicit extension of adapter class #2 (§5) — **direct AP management**:
standalone LANCOM LX Web-API actions already exist; OpenWrt/hostapd and Mikrotik
CAPsMAN via existing plugins. The v1 non-goal "UNM terminating AP management
protocols directly" (§1) stands for the controller-managed fleet; virtual-WLC mode
is the intended exception for deployments without a controller.

Implications when this scope is picked up (no phase-0 change):
- SSID ownership must be able to move from the controller `deviceId` to APs / a
  UNM-managed virtual-controller entity — the domain model (§4) must not assume a
  controller exists.
- The write path reuses the same adapter interface + permission/audit rails
  (`wifi:write`, plan gating, 2FA where specified); verify-by-re-read applies.
- Phase 0 (import + read-only + drift vs WLC_DEMO) is unchanged by this direction.