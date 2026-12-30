# Generic Windows Plugin — Design (first draft)

Date: 2026-12-18 · Status: DRAFT 2 — transport decided (WinRM), SDK placement decided; spike target Win 11 pending setup · Plugin name: `generic-windows` (suggested)

## 1. Intent

Manage Windows machines (VMs first) through UNM the same way generic-ssh manages Linux boxes:
monitoring, inventory, Windows Update install + reboot, firewall configuration, services,
diagnostics — without installing any third-party agent on the target. The target only needs
Windows' built-in remote management (WinRM) enabled once (`Enable-PSRemoting`), exactly like
generic-ssh targets need an SSH server (which most Linux targets have preinstalled).

## 2. Goals / Non-goals

**Goals**
- Feature parity with generic-ssh where the Windows platform has an equivalent (matrix in §5).
- Agent-less: no third-party software on the target; built-in Windows features only
  (WinRM service, PowerShell 5.1, CIM/WMI classes, NetSecurity module, WUA COM API, pktmon).
- Everything read-only by default; every write goes through the plan workflow (2FA + audit),
  following the canonical write-path contract (`firewall.rule.*` intent schemas).
- Secure channel: WinRM over HTTPS (5986) with certificate pinning, NTLM/Basic auth over TLS;
  Kerberos as a later option.

**Non-goals (initially)**
- Raw WMI/DCOM protocol implementation (see approaches — rejected as primary transport).
- Windows Containers management (niche; revisit if asked).
- Domain/Kerberos auth (local admin + NTLM only for now — user decision 2026-12-18).
- WireGuard actions (Linux-oriented; N/A).
- AD/DC management, WSUS administration, Intune.
- Hypervisor-level operations (VM snapshots via Proxmox/Hyper-V API — separate integration,
  different plugin; noted because `snapshot.*` parity would live there, not here).
- File-integrity monitoring (no built-in Windows FIM; `security.rebaseline` parity deferred).

**Anti-goals**
- Requiring PSWindowsUpdate / winget / any PSGallery module on the target (not built-in).
- Plain-HTTP (5985) as the default; cleartext WinRM is only an explicit opt-in.

## 3. Approaches (transport)

Three agent-less channels were considered:

### A. WinRM / PowerShell Remoting — RECOMMENDED
WS-Management SOAP over HTTP(S) (5985/5986); PowerShell remoting rides on it. Microsoft's
official remote-management protocol — every Windows management tool (Ansible `winrm`,
Terraform, SCOM, DSC, `Invoke-Command`) uses it. Built into every supported Windows; enabled
with one command. Auth: Negotiate/NTLM, Basic, Kerberos, CredSSP; TLS on 5986.
- Pros: stable documented protocol (MS-WinRM + MS-PSRP); one protocol covers commands,
  event logs, and (later) interactive sessions; cmdlet surface gives access to literally
  everything in §5; works over routed networks (single TCP port).
- Cons: one-time enablement on the target; Node client ecosystem immature (see §4.2).

### B. Raw WMI over DCOM/RPC — rejected as primary
Truly always-on (no enablement), but: DCOM+RPC+authentication stack is complex to implement
correctly; the 2023 DCOM hardening changes broke most third-party clients; dynamic RPC ports
are firewall-hostile; no viable Node client exists; UNM would own a protocol no one else
maintains. WMI *classes* are still used — queried through WinRM/PowerShell (`Get-CimInstance`),
which gives the same data without the DCOM pain.

### C. OpenSSH Server on Windows — viable fallback, not primary
Windows ships an optional OpenSSH Server feature; reusing the proven ssh2 transport would be
fast. But: it is an extra feature install (vs WinRM being the native management plane), it
does not give a Windows-native data model (everything becomes shell-scraping), and the user's
explicit steer was WMI/WinRM-style agent-less management. Keep as plan B if the WinRM spike
fails.

**Decision (2026-12-18, user): approach A — WinRM.** Spike target: a Windows 11 test machine
being set up (client SKU, likely workgroup — no GPO, manual `winrm set` only: the worst-case
config; if it works there, it works anywhere). Approach C stays the documented fallback if
the spike fails.

## 4. Architecture

### 4.1 Plugin shape
Copy generic-ssh's module layout (closest relative; one wire protocol per plugin — this is a
NEW plugin, not an extension of generic-ssh):

```
plugins/generic-windows/
  src/
    client/winrmClient.ts    # thin wrapper over @unm/plugin-sdk/winrm (pool config, script runner)
    winrmScripts.ts          # bundled collector/action PowerShell scripts (JSON-in/out)
    monitoring.ts            # metric emission (descriptor + per-poll filter, both paths)
    updates.ts               # WUA search → UpdateRow[] (kind 'os-package')
    firewallRules.ts         # firewallRules metric + canonical firewall.rule.* actions
    firewallEvents.ts        # event-log polling → Firewall Events push pipeline
    security.ts              # read-only security checks
    diagnostics/             # ping/port-check/traceroute/DNS/route/capture via WinRM
    actions/                 # system, services, routes, updates-apply, reboot, ...
    plan.ts                  # multi-device intents + settle-wait tails
    deviceSupport.ts         # license (EUPL-1.2), docPath, defaultCapabilities
    index.ts                 # routes: /discover /monitoring /config /plan /diagnostics ...
  test/
    mock-winrm.js            # SOAP-speaking stub server (command-regex → scripted output)
    *.test.ts                # per-source jest suites
  docs/README.md             # full docs (not the stub)
```

New `PLUGIN_UUID` (crypto.randomUUID), EUPL-1.2 + LICENSE.md, Dockerfile per the scaffold
rules (UNM_BUILD_TAG block in the runtime stage), compose service on the next free host port
— checked against origin/main, then `generate-registry-compose.cjs` + `check-compose-sync.cjs`.

### 4.2 WinRM client — SDK subpath `@unm/plugin-sdk/winrm` (the crux)
**Placement (2026-12-18, user + owner convention): the WinRM client ships in the plugin SDK
as a new subpath — not a new package.** The SDK split ruling (2026-12-11 spec, implemented)
chose option (b): one package + subpath exports + heavy protocol deps as optional peerDeps;
option (a) multi-package was rejected (versioning/build-order cost + the constraint that
plugin development stays trivially easy). The WinRM client follows the `/ssh` subpath
precedent exactly:
- client + connection pool + WSMan types behind `@unm/plugin-sdk/winrm`; root barrel stays a
  facade — no static pull of the winrm module;
- node10 module resolution: subpath resolves via `typesVersions` + physical root shims
  (`winrm.js`/`winrm.d.ts`) — do NOT bump plugin tsconfigs to node16;
- **NTLM: vendor the small pure-JS MD4 + NTLMv2 helper INSIDE the subpath** (~50 LOC, no
  external dep → avoids the verified optional-peerDep resolution pitfall where peers are
  unresolvable from inside a file:-linked SDK under the symlink layout); Basic-over-TLS needs
  no dep at all;
- Kerberos (phase 3) is the first genuine candidate for an optional peerDep (native addon) —
  deferred until needed, gated by the throwaway fixture recipe from the SDK-split spec.

Reuse story: generic-windows is consumer #1; future plugins (Hyper-V, WSUS, any Windows
vendor API) get the client for free, same as the SSH plugins share `/ssh`.

**Implementation: hand-rolled minimal WSMan client** (~600–800 LOC) covering exactly what we
need — Shell create/command/receive/delete with one-shot scripts, Basic + NTLM auth over TLS,
UTF-16LE output decoding, chunked-response handling, ≤9 s per-request timeouts, connection
pool keyed by endpoint+credentials (mirrors `sshPool`; per-endpoint client reuse so caching
works).
Fallback if the spike hits protocol edge cases: adopt `@netcuras/nodejs-winrm` (TS, MIT,
active lineage) behind our own interface.
PSRP (interactive sessions) is explicitly out of scope for phase 1 — one-shot command
execution covers every phase-1/2 feature.

**Spike results (2026-12-19, VM 10.36.3.2, Windows 11 Pro build 26300, user `Agent`):**
the hand-rolled Python reference client (stdlib `http.client` + vendored ntlm-auth +
pure-Python MD4) now executes commands end-to-end. Proven wire facts the TS client MUST
replicate:
1. **Message encryption is mandatory.** After the NTLM dance the service rejects plain
   SOAP (401 + bare Negotiate re-challenge) and only accepts
   `multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"`
   bodies (MS-WSMV 2.2.9.1.1): each message = NTLM session-key RC4 seal + HMAC-MD5 sign
   (ntlm-auth `SessionSecurity.wrap`/`unwrap`), sequence-numbered per connection. The TS
   client needs an NTLM session-security implementation (MD4 + RC4 + HMAC-MD5 — all small,
   all vendorable; MD4 already proven 7/7 RFC 1320 vectors).
2. **The NTLM dance runs on EMPTY bodies.** Any request body on the auth legs makes this
   server answer with an empty HTTP 500. Flow: unauth empty probe → 401 + scheme; empty
   type-1 → 401 + challenge; empty type-3 → 200.
3. **Scheme:** the server only offers `Negotiate`, but accepts raw (unwrapped) NTLM tokens
   under it at both legs — no SPNEGO ASN.1 wrapper needed. Keep the scheme-adaptive logic.
4. **Action URIs are split across two namespaces:** Create/Delete live under
   `http://schemas.xmlsoap.org/ws/2004/09/transfer/*`; Command/Receive/Signal under
   `.../windows/shell/*`. Mixing them → fault "action URI not compatible with the resource".
5. **Command body** is `rsp:CommandLine` directly (no `rsp:Command` wrapper, no stream
   lists); **Receive** uses `rsp:DesiredStream CommandId="…"` with text `stdout stderr`;
   completion = `CommandState/@State` ending `CommandState/Done` + `rsp:ExitCode`;
   stdout/stderr payloads are base64 (cp437 unless chcp 65001).
6. Shell delete must happen after the command finishes (terminate-signal first, then
   Delete) — deleting a busy shell 500s.
7. Server offers SEAL+SIGN (challenge flags 0xe28a8235); session security exists iff those
   flags are set — code the fallback to plain SOAP for servers that don't require it.
8. Measured on this box (warm): shell-create ~160 ms, command ~35 ms, receive ~190 ms,
   full one-shot `powershell -NoProfile` round-trip 2.5–3.6 s (cold first call 7.7 s).
   Both CP=437 and CP=65001 work; unicode (äöüß€🙂) round-trips on 65001.
   WinRM config: MaxShellsPerUser=2147483647 (config-level; SKU limit still applies),
   IdleTimeout 2 h, no compatibility listeners.

### 4.3 Polling model
- **One batched collector script per poll**: a single PowerShell script returns ALL fast
  metrics as JSON in ONE WinRM round-trip (Get-Counter + CIM classes in one session),
  honoring the ≤9 s-per-poll budget. Counter deltas (bandwidth.rx/tx, traffic table) go
  through the SDK `CounterTracker` (first-sample-null, reset-skip, stale-evict).
- **Inventory cadence** (slower, `INVENTORY_INTERVAL_MS`): interfaces, ARP, routes, disks,
  services, OS info, GPU table — plus the Windows Update search (WUA COM searches take
  seconds; never on the fast cadence).
- **Runtime detection, cached**: probe once per device (TtlCache) for PowerShell version,
  available cmdlets (NetSecurity/NetTCPIP modules, pktmon presence), OS SKU (Server vs
  client, build number) — degrade gracefully per section, like generic-ssh does for missing
  POSIX tools.
- Emission contract: `system.swVersion` every poll; `metrics['updates']` present-but-empty =
  authoritative wipe, OMIT the key on transport failure; `/monitoring` always 200 with health
  verdict.

### 4.4 Windows-side requirements (bootstrap, documented)
One-time, user-side (UNM cannot enable it agent-less on an unmanaged box):
```powershell
Enable-PSRemoting -Force          # Server; on client SKUs also set the private-profile firewall rule
# optional, if Basic-over-TLS chosen instead of NTLM:
winrm set winrm/config/service Auth '@{Basic="true"}'
# TLS listener with a cert (self-signed OK → pin via UNM's pinning flow)
```
UNM's device onboarding doc (docs/README.md) carries this, mirroring generic-ssh's SSH
prerequisites section.

**Windows 11 client-SKU specifics the spike must verify:**
- WinRM is present but disabled; `Enable-PSRemoting` + the "Windows Remote Management
  (HTTP-In)" firewall rule — check the profile: client SKUs may enable only the domain
  profile by default; the test box is likely private/workgroup.
- Client SKUs carry a lower concurrent WinRM shell limit than Server SKUs — spike pins the
  actual limit; the pool must serialize or reuse shells per device accordingly.
- No GPO on workgroup boxes: everything must work with manual `winrm set` config only.
- Available on Win 11: NetSecurity/NetTCPIP cmdlets, pktmon, WUA COM, and winget (App
  Installer) — app-update parity via winget is more realistic here than on Server SKUs.

### 4.5 Credentials & security model
- Credential slot: `usernamePassword` (with optional `domain` — `.` = local account,
  `DOMAIN\user` or bare user for domain-joined), port override (default 5986/HTTPS).
- Auth matrix: **phase 1 = NTLM with a local admin account (decision 2026-12-18)**;
  Basic-over-TLS only as fallback if the spike stumbles on NTLM; **Kerberos/domain auth =
  non-goal for now** (revisit later — would need keytab credential type + SPN notes);
  CredSSP not needed.
- TLS: self-signed certs expected on VMs → certificate pinning per device (mirrors SSH
  host-key pinning: `computeFingerprint`-style pin + UNM "pin this cert" flow);
  `allowInsecureTls` exists only as an explicit, warned opt-in.
- Least privilege: monitoring/inventory work as a standard user; write actions (firewall,
  services, updates, reboot) require the account to be admin — documented per action.

## 5. Feature parity matrix

| generic-ssh surface | Windows equivalent (agent-less) | Phase | Notes |
|---|---|---|---|
| cpu/memory/swap gauges | `Get-Counter` + `Win32_OperatingSystem`/`Win32_PageFileUsage` | 1 | same metric keys (`cpu.percent`, `memory.*`, `swap.*`) |
| bandwidth.rx/tx, traffic table | `Win32_PerfFormattedData_Tcpip_NetworkInterface` (or Get-Counter) | 1 | CounterTracker for deltas; same keys/descriptors |
| system.swVersion/hostname/osRelease/uptime | `Win32_OperatingSystem` (caption/build), `Win32_ComputerSystem`, uptime | 1 | |
| disks + filesystems | `Win32_LogicalDisk`, `Win32_DiskDrive`, `Get-Volume` | 1 | |
| inventory: interfaces/ARP/routes/services | `Get-NetAdapter`/`Get-NetIPAddress`, `Get-NetNeighbor`, `Get-NetRoute`, `Get-Service` | 1/2 | Win8+/2012+ built-ins |
| **Updates: detect** | WUA COM (`Microsoft.Update.Session` searcher) — built-in, no module needed | 1 | rows kind `os-package`, name = KB id (fallback: title), `available`, `rebootRequired` |
| **Updates: apply** | `windows.update.install` action (WUA COM download+install, targeted by KB/IDs) | 1 | long-running → plan settle-wait + refresh tail; dispatch-level failures transient-by-default (device rebooting) |
| **VM restart** | `system.reboot` (`Restart-Computer -Force`), `system.reboot.cancel` | 1 | risk `dangerous` → never a quick action; generic-ssh has no reboot action — Windows gets one natively |
| pending-reboot state | CSVM `RebootPending` + `WindowsUpdate\RebootRequired` + PendingFileRenameOperations | 1 | metric + shown on device page |
| system.info.read / services.read | `Get-ComputerInfo` slice / `Get-Service` | 2 | |
| services.start/stop/restart | `Start/Stop/Restart-Service` | 2 | |
| timezone.set / clock.sync | `Set-TimeZone` / `w32tm /resync` | 2 | |
| routes.read / add / delete | `Get-NetRoute` / `New-NetRoute` / `Remove-NetRoute` | 2 | persistence caveat (live vs persistent routes) mirrors generic-ssh's netplan note |
| firewall.rule.add/update/delete | `New/Set/Remove-NetFirewallRule` + filters | 2 | **canonical write-path contract**: SDK intent schemas, identity = rule Name (vendorRuleId), staged=false (Windows FW is immediate), verify-by-re-read |
| firewall.log.enable/disable | `Set-NetFirewallProfile` (block/allowed logging) | 2 | write-risk, plan-only |
| firewall events (netfilter tail) | event-log polling: `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall` (5152/5156/5157) + Security log | 2 | push pipeline per state-and-event-contracts reference |
| security checks | Security log 4625 (failed logins), `Get-LocalUser`/`Get-LocalGroupMember` (hygiene), `Get-MpComputerStatus` (Defender), `Get-NetFirewallProfile`, `Get-SmbShare`, RDP state | 2 | `security.rebaseline`/FIM parity: deferred (no built-in FIM) |
| packages.* (hold/unhold/dist-upgrade) | winget (not preinstalled on Server SKUs) / Windows Update pause | 3 | opt-in detection; Windows Update remains the OS-patch path |
| snapshot.* (config backup) | export firewall policy (`netsh advfirewall export`) + key registry hives → central file repo | 3 | config-backup-pattern (module/registry/template/plan wiring) |
| diagnostics (ping/port-check/traceroute/DNS/route/capture) | `Test-Connection`, `Test-NetConnection`, `Resolve-DnsName`, `Get-NetRoute`, **pktmon** (built-in 2019+/Win10 1809+) | 3 | typed SDK diagnostic shapes; capture filters + hard caps like tcpdump path |
| sshConsole (xterm WS proxy) | interactive PSRP session | 4 (deferred) | needs new capability string + SDK/webapp work; one-shot scripts cover most needs until then |
| filesystem (SFTP storage page) | SMB2/3 shares (port 445) | 4 (deferred) | separate protocol; possible vendored SMB client |
| containers/images/compose | — | non-goal | Windows containers niche |
| wireguard.* | — | non-goal | |
| GPU table | `Win32_VideoController` (+ perf counters where available) | 2 | nice-to-have |

## 6. Contracts & conventions this plugin must honor

- **Updates rows**: kind `os-package` (Updates page + CVE advisory enrichment treat these as
  OS packages). `name` = KB id when present (stable identity), else title; `currentVersion`
  null (Windows has no meaningful per-update version chain), `latestVersion` = KB/revision;
  `applyActionId: 'windows.update.install'` + `applyInput {kb|updateIds}`.
  Built-in nightly auto-apply template matches only `app`/`docker-image` → ship a
  **plugin-scoped automation template** (wled `AUTOMATION_TEMPLATES` precedent) matching
  `os-package` rows, reboot-aware (install auto-apply optional; reboot scheduled or
  notify-only per template config).
- **Firewall writes**: canonical intent schemas from `packages/plugin-sdk/src/intents.ts`;
  `firewall.domain:write` permission + plans-route gate; execution 2FA-gated as always.
- **Capabilities** (SDK-authoritative vocabulary): phase 1 = `monitoring, inventory,
  configuration, planning, updates`; phase 2 adds `securityChecks`; phase 3 adds
  `diagnostics`. Console/filesystem later need SDK + webapp capability additions.
- **Action failures**: transport errors → `{success:false, retryable:true}` via
  `isTransientTransportError`; validation/state errors → hard failures.
- **Metric shapes**: MAP/ARRAY forms per MetricView contract; descriptors registered on both
  the /discover builder and the per-poll filter.

## 7. Testing strategy

- `test/mock-winrm.js`: plain-node HTTP server speaking enough WSMan SOAP (parse envelope,
  extract command, match against command regexes → scripted JSON outputs). Pitfalls per the
  skill: explicit `listen(port)`, pathname routing before query matching.
- Jest per source file (TS7 inline-config pattern), **wire-format pinning**: assert the exact
  outgoing PowerShell script text (or its key fragments) and parse against REAL captured
  outputs from the spike VM — a green suite over self-written fixtures proves nothing about
  the wire format (documented lesson).
- plugin-test-kit contract suite (`test/config.mjs` → monitoring/updates/inventory/actions);
  smoke-test.ts end-to-end against the mock.
- Deploy check on devvm per the plugin-deploy reference; contract kit run.

## 8. Phasing & sizing (rough)

| Phase | Scope | Size |
|---|---|---|
| 0 — Spike | WinRM client PoC against a real VM: auth (NTLM/Basic+TLS), one-shot script, UTF-16/chunked output, Get-Counter/CIM round-trip, WUA COM search + install dry-run, pending-reboot keys; capture real outputs as test fixtures | 1–2 days |
| 1 — MVP | client+pool, monitoring, inventory, updates (detect/apply/reboot), system.reboot, system.info, deviceSupport/docs, compose wiring, mock+tests, kit | ~1 week focused |
| 2a — Software BOM + CVE prep | installed-software inventory (registry Uninstall keys + OS identity) → `installedPackages` → `device_packages` fleet BOM; Windows CVE provider design (NVD; OSV has no Windows ecosystem) | ~1–2 days |
| 2 — Management | firewall rules (canonical write path) + logging + events, services, routes, timezone/clock, security checks, GPU, automation template | ~1 week |
| 3 — Parity extras | diagnostics (incl. pktmon), config backup/restore (file repo), winget opt-in, Kerberos | ~1 week |
| 4 — Deferred | interactive console (PSRP), SMB filesystem, Windows containers | open |

**Status (2026-12-19): phases 0 and 1 COMPLETE and LIVE-VERIFIED.** Spike exit 0
(T1–T5, fixtures in scratch `winrm_fixtures/`). SDK `@unm/plugin-sdk/winrm` port:
build green, 45/45 unit tests, live handshake against 10.36.3.2 (NTLM + sealed
multipart + shell lifecycle). Plugin MVP: build green, 41/41 unit tests, live
collector run green (monitor 14.8 s, inventory 22.3 s split into net+sys scripts,
WUA search 39.8 s → 0 pending). New operational finding: **WinRM command-length
limit ≈2600 chars** (2682 OK / 3132 rejected) — collectors must stay under it;
guarded by a unit test. Remaining for phase 1 closure: docker image build +
`docker compose config` on devvm, compose-sync scripts, commits (pending owner).

**Status (2026-12-19): phase 2a COMPLETE and LIVE-VERIFIED.** New
`INVENTORY_SOFTWARE_SCRIPT` (1192 chars, registry `Uninstall` keys HKLM 64/32-bit
+ HKCU, Windows Update entries filtered, never `Win32_Product`) +
`parseSoftwareInventory` + `toInstalledPackagesRows` → `installedPackages`
metric (OS row `windows_11_pro` first, then apps; `ecosystem: 'windows'`;
`extra` carries publisher/installDate/source or build/displayVersion/ubr/arch).
Emitted on its own slow window (`collectSoftware`, `softwareIntervalHours`
default 24) via the existing API ingest path → `device_packages` BOM; **zero
API/webapp changes**. Build green, 49/49 tests; live run against 10.36.3.2
rc=0 in 8.0 s: OS row `windows_11_pro` (10.0.26300, release **26H2**, UBR
10251) + 4 apps (Edge, OneDrive, Virtio-win-guest-tools, AppCompat DB) →
5 rows, all `ecosystem: 'windows'`. Noise note: the AppCompat "Fix Database"
entry slips through the WU filter (no publisher/version) — candidate for a
name-pattern filter later. 26H2 has no NVD CPE vocabulary entry yet — phase
2b needs a build→CPE fallback for builds newer than the CPE list.

**CVE extension design (for 2b/2c).** The CVE worker (`api/src/cve/`) is
provider-agnostic by design (`CveProvider` = new file + settings entry); OSV.dev
covers Debian/Alpine/npm/etc. but **has no Windows ecosystem**. Verified live:
NVD API 2.0 (`services.nvd.nist.gov/rest/json/cves/2.0`) is reachable keyless
and returns Microsoft CVEs for `cpe:2.3:o:microsoft:windows_11:23h2` — the
`windows` ecosystem tag routes to a new NVD-based provider (phase 2b); MSRC
endpoint probes 404'd (KB↔CVE mapping needs a proper lookup for the Updates
page "fixes N CVEs" path, phase 2c). Third-party app matching needs an
app-name→CPE alias table (NVD CPE vendor ≠ install name, e.g. 7-Zip →
`igor_pavlov`). `match.ts` generic segmented comparator likely covers build
numbers unchanged — verify with tests in 2b.

## 9. Risks

1. **WinRM enablement is a bootstrap chicken-and-egg** — needs local/remote access once.
   Mitigation: documented one-liner; (optional) a "prepare Windows host" helper script UNM
   publishes.
2. **NTLM in Node** (OpenSSL 3 lacks MD4) — RESOLVED IN PRINCIPLE by the spike: the crypto
   needed is MD4 (NTLMv1 hash; 7/7 RFC 1320 vectors pass with the pure-Python shim) +
   HMAC-MD5 (NTLMv2 + signing) + RC4 (message sealing) — all small, all vendorable with no
   native dep. The Python reference client proves the full flow; port is mechanical.
   Basic-over-TLS stays the simpler fallback if a target config allows.
3. **PowerShell output encoding** (UTF-16LE, chunked SOAP, locale-dependent Get-Counter
   object names on non-English Windows) — counters by LCID-safe path or
   `Win32_PerfFormattedData_*` CIM classes instead of localized counter names; spike verifies.
4. **WUA COM quirks**: searches are slow; installs can nest reboots; WSUS-managed machines
   report WSUS content (fine — that's the policy) — settle-wait + retryable classification.
5. **winget absent on Server SKUs** — app-update parity stays opt-in.
6. **Client-library immaturity** — hand-rolled client is the mitigation; PSRP deferred until
   needed. SPIKE UPDATE (2026-12-19): the hand-rolled client is now PROVEN end-to-end in
   Python (auth + encrypted messaging + full shell lifecycle on the target VM) — the
   remaining risk is only the TS port of proven logic, not protocol discovery.

## 10. Open decisions (user)

1. ~~Transport~~ — **decided 2026-12-18: WinRM (approach A).**
2. ~~Spike target~~ — **Windows 11 test machine, being set up by user.** Client-SKU notes in
   §4.4; spike also pins the concurrent-shell limit.
3. ~~Auth model~~ — **decided 2026-12-18: local admin + NTLM.** Domain/Kerberos auth is a
   **non-goal for now** (revisit later). Basic-over-TLS only as spike fallback.
4. **Auto-update policy**: should the shipped automation template auto-apply Windows Updates
   (with scheduled reboot) or notify-only by default?