# WLC_DEMO WLAN config captures — fixture notes

Authoritative table-path and column reference for Task 2 parsers
(`wlan.wlc.read` action + fixtures). Fixtures in this directory are
byte-faithful `dir -a` device output (console chrome stripped: `root@…`
prompt lines, `> cd`, `> dir -a`, bare `MORE [Q(uit)]>` markers); content
from the OID banner `[1.3.6.1.4.1.2356.11][…]` onward is verbatim.

## Capture metadata

| field | value |
|---|---|
| device | WLC_DEMO (10.99.0.20, FQDN `wlc-demo.management.example.internal`, serial 1234567890123456) |
| firmware | 10.99.0000DEMO (19.09.2026), LCOS 10.94 |
| captured | 2026-12-18 |
| method | owner-assisted read-only console paste (`cd`/`dir -a`/`ls` only — no `set` commands) |
| route | original console-WS route unreachable from agent container; owner ran the read-only command list on the webapp console and pasted output (see task-1-delta.md) |

Provenance note: 7 of 8 tables came from the owner-paste files
(`cache/scratch/wlc-capture/owner-paste/r2-*.txt`). The Network-Profiles
capture arrived as a chat paste attachment of the same session (2026-12-18
14:42) instead of a separate owner-paste file; its content was verified
consistent with the same session's other captures (the Radioprofiles block
in that same attachment is byte-identical to `r2-radioprofiles.txt`).
All owner-paste table bodies were cross-checked byte-identical against the
raw pasted attachments before fixture extraction.

## cliTableRows relative paths (relative to /Setup)

Matching the `IP-Router/Firewall/Rules` convention used by
`cliTableRows()` in `plugins/lancom-lcos/src/actions/gapReads.ts`:

| table | cliTableRows path | fixture file | OID |
|---|---|---|---|
| Network-Profiles (SSID profiles) | `WLAN-Management/AP-Configuration/Network-Profiles` | `network-profiles.txt` | `[1.3.6.1.4.1.2356.11][2.37.1.32]` |
| Radioprofiles | `WLAN-Management/AP-Configuration/Radioprofiles` | `radioprofiles.txt` | `…[2.37.1.33]` |
| Channel-Profiles | `WLAN-Management/AP-Configuration/Channel-Profiles` | `channel-profiles.txt` | `…[2.37.1.30]` |
| Commonprofiles (= WLAN profiles) | `WLAN-Management/AP-Configuration/Commonprofiles` | `commonprofiles.txt` | `…[2.37.1.3]` |
| Accesspoints (AP table) | `WLAN-Management/AP-Configuration/Accesspoints` | `accesspoints.txt` | `…[2.37.1.4]` |
| Encryption-Profiles (security) | `WLAN-Management/AP-Configuration/Encryption-Profiles` | `encryption-profiles.txt` | `…[2.37.1.34]` |
| Config-Assignment-Groups | `WLAN-Management/AP-Configuration/Config-Assignment-Groups` | `config-assignment-groups.txt` | `…[2.37.1.18]` |
| RADIUS-Server-Profiles | `WLAN-Management/RADIUS-Server-Profiles` | `radius-server-profiles.txt` | `…[2.37.35]` |

Discovery (`ls` listings of /Setup, /Setup/WLAN-Management,
/Setup/WLAN-Management/AP-Configuration) is recorded in the capture session
notes, not committed as a fixture. On this build the WLAN subtree is
`WLAN-Management` (not `WLAN`); `ls` is an alias of `dir`.

## Family mapping (manual family → device table)

- Network-Profiles = logical WLAN networks (SSID profiles)
- Radioprofiles = physical WLAN parameters (radio profiles)
- **Commonprofiles = WLAN profiles** — confirmed via the Accesspoints
  `Profile` column referencing Commonprofiles names
- Accesspoints = AP table
- RADIUS-Server-Profiles = RADIUS profiles (lives one level up, at
  `WLAN-Management/`, not under `AP-Configuration/`)
- **Encryption-Profiles = security as a SEPARATE table**, referenced by name
  from `Network-Profiles.Encryption-Profile`

## Row counts

| table | rows |
|---|---|
| network-profiles.txt | 12 |
| radioprofiles.txt | 1 (PHY_WIFI6) |
| channel-profiles.txt | 2 (DEFAULT, WIFI_OPTIMAL_CH) |
| commonprofiles.txt | 5 |
| accesspoints.txt | 5 |
| encryption-profiles.txt | 13 |
| radius-server-profiles.txt | 5 |
| config-assignment-groups.txt | 0 (valid empty-table fixture; ran twice, both runs identical — one file kept) |

## Column order (transcribed exactly from each fixture's header line)

Fixtures keep the device's column-name header line, the `[N]` index line and
the `=---` separator; `[N]` numbering is the device's internal column id and
is NOT contiguous/ordered on screen (e.g. RADIUS-Server-Profiles displays
`Access-Secret` as `[9]` and `Account-Secret` as `[4]`). Parsers should key
off the header line position/name, not the `[N]` id.

### network-profiles.txt — 46 columns
Name, SSID, Operating, VLAN-Mode, VLAN-Id, Encryption-Profile, Key,
Radio-Band, Continuation-Time, Min-Tx-Rate, Max-Tx-Rate, Basic-Rate,
11b-Preamble, MAC-Filter, Cl.-Brg.-Support, Max-Stations, SSID-Broadcast,
Min-HT-MCS, Max-HT-MCS, Short-Guard-Interval, Max-Spatial-Streams,
Send-Aggregates, RADIUS-Accounting, Connect-SSID-to, Inter-Station-Traffic,
RADIUS-Profile, STBC-activated, LDPC-activated, Min-Client-Strength,
Min-Client-Disassoc-Strength, IEEE802.11u-Network-Profile, APSD, Tx-Limit,
Rx-Limit, Per-Client-Tx-Limit, Per-Client-Rx-Limit, LBS-Tracking,
LBS-Tracking-List, 11ac-Beamforming, Convert-to-Unicast,
Transmit-only-Unicasts, Continuation-Time-use-default, Timeframe,
Radio-Resource-Mgmt, MLO-Mode, Management-Rate

### radioprofiles.txt — 26 columns
Name, Country, Channel-Profile, 2.4GHz-Mode, 5GHz-Mode, 6GHz-Mode, Subbands,
Subbands-6GHz, QoS, DTIM-Period, Background-Scan, Antenna-Gain,
Tx-Power-Reduction, Rx-Packet-Sens.-Reduction,
Activate-VLAN-Module-of-managed-APs, Mgmt-VLAN-Mode, Mgmt-VLAN-Id,
Indoor-Only-Operation, Report-seen-clients, Client-Steering, Preferred-Band,
Proberequest-Ageout-Seconds, Adaptive-RF-Optimization, Module-1-Target-EIRP,
Module-2-Target-EIRP, Module-3-Target-EIRP

### channel-profiles.txt — 4 columns
Name, 2.4GHz-Channels, 5Ghz-Channels, 6Ghz-Channels
(note: device spells the 5 GHz column `5Ghz`, not `5GHz`)

### commonprofiles.txt — 14 columns
Name, Networks, AP-Parameters, Controller, IEEE802.11u-General,
Configuration-Delay, LED-Profile, LBS-General-Profile,
Wireless-ePaper-Profile, Wireless-IDS-Profile, Event-Timeout, NTP-Profile,
Link-Aggregation-Profile, L2TPv3-Profile

### accesspoints.txt — 46 columns
MAC-Address, Name, Location, Operating, Groups, Profile,
Control-Connection-Encryption, WLAN-Module-1, Module-1-Max.-Channel-Bandwidth,
Antenna-Mask, Module-1-Channel-List, Module-1-Ant-Gain-Mode,
Module-1-Ant-Gain, Module-1-TX-Reduct,
Module-1-Rx-Packet-Sens.-Reduction, Module-1-Target-EIRP, WLAN-Module-2,
Module-2-Max.-Channel-Bandwidth, Module-2-Channel-List,
Module-2-Ant-Gain-Mode, Module-2-Ant-Gain, Module-2-TX-Reduct,
Module-2-Rx-Packet-Sens.-Reduction, Module-2-Target-EIRP, WLAN-Module-3,
Module-3-Max.-Channel-Bandwidth, Module-3-Channel-List,
Module-3-Ant-Gain-Mode, Module-3-Ant-Gain, Module-3-TX-Reduct,
Module-3-Rx-Packet-Sens.-Reduction, Module-3-Target-EIRP, IP-Address,
Netmask, Gateway, AP-Intranet, Manage-Firmware,
Manage-Firmware-Additional-Information, Client-Steering-Profile,
LBS-Device-Location-Profile, Wireless-ePaper-Channel, iBeacon-Profile,
iBeacon-Channel, Minor, iBeacon-Transmit-Power, SNMP-Comment

### encryption-profiles.txt — 11 columns
Name, Encryption, WPA1-Session-Keytypes, WPA2-3-Session-Keytypes, WPA-Version,
OKC, WPA2-Key-Management, Prot.-Mgmt-Frames, WPA-802.1X-Security-Level,
Prot.-Beacons, Group-Mgmt-Cipher

### radius-server-profiles.txt — 12 columns
Name, Access-IP, Access-Port, Access-Secret, Access-Loopback,
Access-Protocol, Account-IP, Account-Port, Account-Secret, Account-Loopback,
Account-Protocol, Backup

### config-assignment-groups.txt — 7 columns
Name, Profile, Client-Steering-Profile, iBeacon-Profile, AP-Intranet,
IPv4-Reference-Pool-Start, IPv4-Reference-Pool-End

## Cross-references (name-based, verified against fixture data)

- `Commonprofiles.Networks` → Network-Profiles names (comma-separated list)
- `Commonprofiles.AP-Parameters` → Radioprofiles
- `Accesspoints.Profile` → Commonprofiles
- `Accesspoints.Groups` → Config-Assignment-Groups (value `default` when
  unassigned)
- `Network-Profiles.Encryption-Profile` → Encryption-Profiles
- `Network-Profiles.RADIUS-Profile` → RADIUS-Server-Profiles
- `Network-Profiles.IEEE802.11u-Network-Profile` → IEEE802.11u profiles
  (table not captured in this pass)

## Quirks

- `ls` is an alias of `dir` on this build.
- Pager `MORE [Q(uit)]>` advances with ENTER (Space does NOT on LCOS 10.x).
- The device masks secrets in `dir -a` output: Network-Profiles `Key` shows
  `*` (PSK profiles) or empty (802.1X/open profiles); RADIUS-Server-Profiles
  `Access-Secret`/`Account-Secret` show `*`. Fixtures are faithful to what
  the CLI returns — no live secrets present, no redaction was needed.
  (Encryption-Profiles rows matching `psk` in a case-insensitive sweep are
  the `802.11i-WPA-PSK` encryption-MODE value in the `Encryption` column,
  not a passphrase.)
- Rows are single-line at the owner console width (no wrapping observed);
  wide tables (Accesspoints 46 cols, Network-Profiles 46 cols) produce very
  long lines — do not reflow.
- Config-Assignment-Groups was captured twice (identical, empty) — kept as
  one fixture.
- **SSID names are case-sensitive in prod**: both `SampleNET` and `SAMPLENET`
  exist (differ only in case; different RADIUS backends — see
  network-profiles.txt rows CORPNETS_24GHZ/CORPNETS_5GHZ_WPA2 vs
  CORPNETS_5GHZ_WPA3/CORPNETS_6GHZ).
- Accesspoints `Location` carries the owner's home addresses — owner aware,
  pasted raw, fixtures keep as-is.
- Empty table (0 rows) still prints header + `[N]` index + separator lines —
  parsers must treat that shape as "valid, empty", not "capture failed".