# Plugin catalog — supported vendors & devices

UNM ships **35 plugins** as independent microservices (one directory each under `plugins/`, plus `_template/` as the scaffold for new ones). Every plugin speaks one common contract and self-registers with the API on boot, so adding a device family never means touching the core — see [PLUGIN-DEVELOPMENT.md](PLUGIN-DEVELOPMENT.md) for how to build your own.

A device can carry **multiple plugins at once** (e.g. generic SNMP + a vendor plugin), each with its own credentials; exactly one is *primary*. Every plugin also supports multi-instance deployments (`PLUGIN_INSTANCE_ID`) for remote sites.

> **App-level observability is catalog-driven, not plugin-driven** — health, logs and metrics for dockerized apps (nginx, PostgreSQL, Grafana, RabbitMQ, Elasticsearch, …) ship as declarative metric/health declarations in the app-profile catalog; see [APPS-METRICS.md](APPS-METRICS.md) for the support matrix, required app config, and graduation rules.

## Vendor adapters

| Plugin | Directory | Vendor(s) | Supported devices / models | Capabilities |
|--------|-----------|-----------|----------------------------|--------------|
| OPNsense Plugin | `plugins/opnsense/` | OPNsense | Any x86_64 box running OPNsense — DEC2687, DEC2752, DEC2770, DEC3852, DEC3862, DEC3920, DEC3940, DEC3960, DEC4240, DEC4280, DEC677, DEC697, DEC740, DEC750, DEC850 + Custom/DIY | monitoring, inventory, configuration (WireGuard/IPsec/OpenVPN/routes plan intents), planning, deviceState, ssh, updates (read-only — OS updates go through the web UI), quickActions, securityChecks, diagnostics (device-originated: ping, port-check, traceroute, dns-check, route-lookup, capture) |
| LANCOM LX-Series Plugin | `plugins/lancom-lx/` | LANCOM | Wi-Fi 6/7 access points: LC-LX-6200(E), LC-LX-6212, LC-LX-6400, LC-LX-6402, LC-LX-6500(E), LC-LX-7200(E), LC-LX-7300, LC-LX-7400, LC-LX-7500 | monitoring (LCOS-LX-MIB: radios, SSIDs, stations, RF environment), inventory, configuration, planning, deviceState, sshConsole, updates, quickActions, securityChecks |
| LANCOM LCOS Plugin | `plugins/lancom-lcos/` | LANCOM | Routers: LC-730VA, LC-883-VoIP, LC-884-VoIP, LC-1640E, LC-1650E, LC-1780EF, LC-1781VA, LC-1790EF, LC-1793VA, LC-1800EF, LC-1803VA(W), LC-1803VAW-5G, LC-1900EF, LC-1906VA, LC-1926VAG, LC-1930EF, LC-1936VAG, LC-2100EF, LC-IAP-821/822, LC-OAP-5G, LC-ISG-1000/4000/5000/8000, vRouter + Other/custom | monitoring (system/LAN/WAN throughput, VPN, temperature), inventory, configuration over SNMP SET (`lcsSetup`) with web-UI config backup via a second credential slot, planning, sshConsole, updates, quickActions, securityChecks |
| LANCOM SX-Series Plugin | `plugins/lancom-sx/` | LANCOM | Managed switches — unified 4.x MIB **and** legacy GS-2310 3.x tree (auto-detected): GS-2310, GS-2412(P), GS-2426(P), GS-3126X(P), GS-3128X(P), IGS-3128XP/F, GS-3152P/X/XP/XSP, GS-3252P, GS-3510X/XP, IGS-3510XUP, XS-3510YUP, XS-3526YUP, GS-3528X/XP/XSP/XUP, XS-3550YUP, GS-3628X/XP/XUP, GS-3652X/XP/XUP + Other/custom | monitoring (system/PSU/fans/temp, ports + throughput, PoE, LAG/LACP), inventory, configuration over SNMP SET, planning, deviceState, updates, quickActions |
| MikroTik RouterOS Plugin | `plugins/mikrotik-routeros/` | MikroTik | Any RouterOS 7.x router via the REST API (`/rest/`) + SSH/SFTP for backup/restore — CCR/hEX/CRS with RouterOS, RB-series and QEMU images | monitoring (system, interfaces, firewall rules), inventory, configuration (interfaces/VLANs/routes/gateways/DHCP/DNS, firewall rules, WireGuard/IPsec VPN, system identity/clock/NTP/users/services/scheduler/logging, config backup+restore, firmware update), planning, deviceState, sshConsole, updates, quickActions |
| MikroTik SwOS Plugin | `plugins/mikrotik-swos/` | MikroTik | CRS305-1G-4S+, CRS309-1G-8S+(2H+P), CRS310-8G+2S+, CRS326-24S+2Q, CRS328-24P-2S+Q (SwOS) and CSS326-24G-2S+, CSS610-8G/8P-2S+ (SwOS Lite), via the `.b-file` HTTP API (Digest auth) | monitoring (system, ports, PoE, SFP, VLANs), inventory, configuration (port config, PoE, LAG, per-port VLANs, VLAN table, SNMP, system identity), planning, deviceState, updates, quickActions |
| FBox Plugin | `plugins/fbox/` | AVM | FRITZ!Box 4060, 7530 AX, 7590, 7690 + Custom/Other — over the box's own web-UI session API | monitoring (system/WAN/LAN/WiFi), inventory (LAN devices, WLAN clients, SSIDs propagation), quickActions |
| OpenWRT Plugin | `plugins/openwrt/` | OpenWrt | Any device running OpenWrt (ubus/uci) — two-tier cadence: live metrics every poll, ARP/NDP/DHCP/networks/routes/tunnels/Wi-Fi/firewall at the 15-min interval | monitoring, inventory, configuration (firewall, DNS, DHCP, VPN), planning, deviceState, ssh, probe, sshConsole, quickActions, securityChecks |
| TrueNAS Plugin | `plugins/ix-truenas/` | iXsystems | TrueNAS SCALE — JSON-RPC + SSH data path: system/pools/shares monitoring, VMs, containers/apps (app-store templates drive the Containers page's Create-app dialog) | monitoring, configuration (VMs, containers, storage, shares), planning, deviceState, ssh, probe, filesystem (SFTP file manager), sshConsole, updates, quickActions |
| Mailcow Plugin | `plugins/mailcow/` | mailcow | mailcow dockerized — domains, mailboxes and aliases over the REST API | monitoring (system version + service health), inventory, configuration (domain/mailbox/alias CRUD), planning, securityChecks (fail2ban rate limiting, per-domain DKIM) |
| Zabbix Plugin | `plugins/zabbix/` | Zabbix | Any Zabbix server as an external inventory source | monitoring, inventorySync |
| netcup SCP Plugin | `plugins/netcup-scp/` | netcup | netcup VPS fleet via the SCP REST API (one Bearer token per account) | monitoring (server + task tables), inventory (networks from VM interface IP aliases, firewall rules from interface policies), configuration (~20 plan-gated actions: power, hostname/nickname, snapshots, rescue system, ISO attach/detach, OS image setup, firewall policy CRUD + apply, rDNS, task cancellation — with pre-change rollback snapshot), planning |
| netcup DNS Plugin | `plugins/netcup-dns/` | netcup | netcup DNS zones over the legacy CCP web-service API (API key + customer number; only zones within the configured `domains` option are ingested or written) | monitoring (zone + record ingestion → DNS page Zones tab: records table, DNSSEC badge, internal-hostname correlation), configuration (plan-gated `dnszone.record.add/update/delete` record writes — identity echo, idempotent skips, verified against the returned records array; delete = dangerous + dedicated permission) |
| WLED Plugin | `plugins/wled/` | WLED | Any WLED light controller (ESP8266/ESP32) over its plain-HTTP JSON API — monitoring is credential-free; optional PIN slot for rename/firmware upload on protected units | monitoring, configuration (firmware update/revert, rename, on/brightness), planning, updates (GitHub release feed via web-fetch broker → one-click apply), quickActions |
| Shelly Plugin | `plugins/shelly/` | Shelly | Smart plugs, relays, switches & sensors across all generations — Gen1 (ESP8266, legacy REST over fw 3.x–4.x) and Gen2+ (Plus/Pro/Wave/Gen3/Gen4, JSON-RPC 2.0 over fw 1.x/2.x+), auto-detected at runtime | monitoring (firmware, uptime, RAM/flash, relays, power meters, WLAN), updates (firmware update rows, stable/beta stage), quickActions (`shelly.firmware.update`, `shelly.reboot`), planning (fan-out firmware updates with settle wait + inventory refresh) |
| Home Assistant Plugin | `plugins/homeassistant/` | Home Assistant | Any Home Assistant instance over its REST API — entities are user-created (lights, switches, sensors, `update.*` entities), no hardware model list | monitoring (entity states, firmware versions), updates (HA `update.*` entities → UNM update rows, one-click install), configuration (entity bind/list, on/off/toggle, generic service, update install/skip), planning (fan-out update installs with settle-wait + inventory refresh), quickActions (open HA web UI, on/off/toggle) |
| Nginx Proxy Manager Plugin | `plugins/nginxproxymanager/` | Nginx Proxy Manager | Any NPM instance over its REST API (`POST /api/tokens` JWT auth against the device's bound login) — proxy-host management | monitoring (API auth health + proxy-host count), configuration (proxy-host list/enable/disable/create/update/delete), planning (`npm:write`-gated plan workflow; 2FA-protected accounts are refused — use a dedicated non-2FA API account) |
| Gigaset DECT Plugin | `plugins/gigaset-dect/` | Gigaset | DECT base stations — Nx70 systems (N610/N530/N670/N770/N870) over SNMPv3 authPriv (ein2MIB `bsStatistics`); SIP account registration is a phase-2 roadmap item | monitoring (per-base-station statistics, call/sync/LAN-drop counters, health verdicts) |
| LiteLLM Plugin | `plugins/litellm/` | LiteLLM | Any LiteLLM proxy (management API — never the upstream backends) | monitoring (proxy health, deployments, virtual keys, model groups), planning (deployment block/unblock, connection test) |

## Generic & platform adapters

Vendor-neutral plugins that work with any device exposing the respective protocol — useful on their own or stacked alongside a vendor plugin.

| Plugin | Directory | Works with | What it does | Capabilities |
|--------|-----------|------------|--------------|--------------|
| Generic SNMP Plugin | `plugins/generic-snmp/` | Any device exposing SNMPv1/v2c/v3 | System group + interface throughput monitoring, inventory via the net-snmp UDP stack; IEEE 802.11 MIB Wi-Fi collection (gated by the `collectWifi` option) | monitoring, inventory |
| ICMP Plugin | `plugins/icmp/` | Any IP-reachable host — no credentials needed | Reachability / latency / jitter / loss + IP/MAC inventory propagation | monitoring, inventory |
| Generic HTTP(S) Plugin | `plugins/generic-http/` | Any HTTP/HTTPS endpoint | Live response-time/status metrics every poll; TLS certificate probe at the 15-min interval (feeds the Certificates page) | monitoring, inventory |
| Generic (S)NTP Plugin | `plugins/generic-ntp/` | Any NTP server | Reachability + served-time metrics feeding the cross-device Time page (`system.ntpServed`) | monitoring, inventory |
| Generic SSH Plugin (Linux) | `plugins/generic-ssh/` | Any Linux host over SSH | System metrics, Docker/compose containers (Containers page), filesystem browsing, firewall events/sessions, package updates, interactive console | monitoring, inventory, configuration, planning, ssh, filesystem, probe, sshConsole, updates, securityChecks |
| Generic IPMI Plugin | `plugins/generic-ipmi/` | Any bare-metal server BMC over RMCP+ (UDP 623) — protocol stack implemented in-process, no ipmitool subprocess | Chassis power state → health, SDR sensor walk with live readings + threshold states, FRU identity, SEL tail, LAN channel inventory; plan-gated control actions (power on/soft-off/hard-off/reset, boot options, SEL clear, NMI pulse, BMC LAN writes); IPMI SOL serial console | monitoring, inventory, configuration, planning, sshConsole |
| Generic Windows Plugin | `plugins/generic-windows/` | Any Windows host with WinRM enabled (NTLM, local admin) — agent-less, no SSH needed | Windows Update detection + install with reboot handling, CPU/memory/swap/uptime/traffic monitoring, CIM inventory (interfaces/ARP/NDP/routes/services/volumes/disks), installed-software BOM (registry Uninstall keys), pending-reboot state, native reboot | monitoring, inventory, configuration, planning, updates |
| NUT UPS Plugin | `plugins/nut/` | Any Network UPS Tools server (upsd wire protocol, RFC 9271) — no SNMP, no SSH; anonymous read-only by default | Per poll: `ups.status` verdict + battery charge/runtime/voltage, input/output voltage/frequency, load, temperature and identity (mfr/model/date/type/serial); one device per UPS via the `upsName` option | monitoring |
| Docker Plugin | `plugins/docker/` | Any Docker host via the Engine API (+ optional SSH slot for compose deploys) | Containers/images/apps inventory, per-container start/stop/restart/delete, change-image action (recreate on a new image tag/ref), deploy-compose action (Create-app dialog), live per-container stats probe | monitoring, configuration, planning, deviceState, probe |
| Flow Collector (sFlow/NetFlow) | `plugins/flow-collector/` | — (push-based ingest service; no devices of its own) | Receives sFlow/NetFlow samples and feeds the Flows page (top talkers, pairs, internet egress) | ingest only |
| Syslog Collector (RFC5424/BSD) | `plugins/syslog-collector/` | — (push-based ingest service; no devices of its own) | Receives device syslog on UDP/TCP :514, parses RFC5424 + BSD formats with vendor src/dst extractors, and feeds the security-events pipeline (Security page search + automation log triggers) | ingest only |

## Infrastructure plugins

Not device-facing — they serve the UNM core itself and are swappable via `AUTH_PLUGIN_ID` / `SECRETS_PLUGIN_ID`.

| Plugin | Directory | Role | Capabilities |
|--------|-----------|------|--------------|
| Basic Auth (Local Users + TOTP) | `plugins/basic-auth/` | Identity provider — local users + TOTP verification on behalf of the API | identityProvider |
| Secrets Provider (Device Credentials) | `plugins/secrets-provider/` | Crypto holder — encryption at rest (owns `MASTER_KEY`) + key/cert generation (WireGuard key pairs, tunnel PSKs, OpenVPN CA/cert/key) | secretsProvider |
| File Repo (Storage Backend) | `plugins/file-repo/` | Stateless bytes half of the central file repository — content-addressed (SHA-256) store on a local volume; the API owns all metadata and brokers every read/write. Multi-instance via `PLUGIN_INSTANCE_ID` for per-segment repos | fileRepo |
| Web Fetch (Internet Egress) | `plugins/web-fetch/` | Pull-based egress service for the API (e.g. GeoIP lookups, threat-intel feed fetches); no devices of its own | webFetch |
| FreeRADIUS (Radius Companion) | `plugins/freeradius/` | Companion to the `unm-radius` sidecar — advertises the RADIUS capability so the Certificates page shows its WiFi (EAP-TLS) client-certificate section and CA enrollment knows a server exists; deliberately no control surface (config hot-applies via render → shared volume → SIGHUP) | radius |
| Basic Notifications | `plugins/basic-notifications/` | Stateless notification transport — delivers already-rendered UNM notifications over the three most common easy-to-implement channels: email (SMTP), generic webhooks and Telegram bot messages. The API owns rules/channels/templates; this plugin only delivers one title+body per channel type | notificationSender |

## How plugins work

Each plugin is responsible for one or more `vendor/deviceType` combinations and advertises capabilities:

- `monitoring` (health/metrics/events)
- `inventory` (facts/interfaces/modules — propagated into the cross-device pages)
- `configuration` (read/apply/reconcile actions)
- `planning` (multi-step, multi-device plan intents with a step catalog)
- `secretsProvider` / `identityProvider` (the two broker plugins; swappable via `SECRETS_PLUGIN_ID` / `AUTH_PLUGIN_ID`)

Plugins are discovered automatically: every plugin SELF-REGISTERS with the API on boot (`POST /v1/plugin/register`, SDK `startRegistration`) using its `UNM_API_URL` + `PLUGIN_API_KEY`, and mDNS/DNS-SD is a second path where multicast reaches. UNM keeps no catalog of known plugins — deploying a third-party plugin needs zero changes to the main app (see [PLUGIN-DEVELOPMENT.md](PLUGIN-DEVELOPMENT.md) §1). The full developer guide, including the settings loop, credential slots, device-model catalogs, and the logging pipeline, lives in that document.

### Device addressing (multi-IP)

Each device has exactly one **primary address** (`managementAddress`) plus any number of **secondary IPs**. All addresses must be a bare IPv4 literal, an IPv6 literal, or a DNS name — no scheme (`https://…`), because choosing the transport is each plugin's own decision.

- The primary is set at creation and edited via `PATCH /devices/{id}`; secondaries are managed with `GET/POST /devices/{id}/ips` and `DELETE /devices/{id}/ips/{ipId}` (mirrors the plugin-assignment pattern).
- Every `/monitoring` and `/config` call to a plugin carries **all** addresses as `ipAddresses: [{ address, isPrimary }]`, so plugins can reach secondary interfaces when they need to.
- Transport handling (TLS vs plaintext, self-signed certificates) lives in the **plugin**, not on the device — e.g. the OPNsense plugin's `transport` option (`auto` = HTTPS with self-signed accepted, `https`, or `http`).

### Plugin log pipeline

Every plugin ships structured logs to `POST /plugin/logs` (shared `x-plugin-api-key`, self-reported `pluginId`). Entries land in `plugin_logs` with level, message, optional JSON context and device association; a retention worker deletes rows older than `LOG_RETENTION_DAYS` (default 7) hourly. The webapp shows them on the global **Logs** page and per device in Device Detail — both gated by `logs:read`.

Emission is **on by default** via the standard settings loop: each plugin declares a boolean `logToApi` option, so it can be switched off globally (Plugins → Configure) or overridden per device without redeploying anything. The SDK's `createPluginLogger()` batches entries (2 s flush), queues up to 500 with drop-oldest backpressure, and degrades silently when the API is unreachable — logging never blocks a poll cycle.

### Multi-instance plugins (remote sites)

Every plugin supports running **multiple instances of the same type** — e.g. one ICMP or SNMP plugin at each remote site, all reporting into a single UNM instance. Each instance registers as its own plugin row and can be assigned to devices independently.

Two optional environment variables control this:

| Variable | Effect |
|----------|--------|
| `PLUGIN_INSTANCE_ID` (e.g. `site-a`) | Makes the advertised identity unique (`<plugin-uuid>:site-a`). Without it, two instances of the same plugin type would collide into one registration. |
| `PLUGIN_DISPLAY_NAME` (optional) | Overrides the displayed name. If unset, the instance id is appended automatically: `ICMP Plugin (site-a)`. |

With neither set, behavior is exactly as before — single-instance deployments are unaffected. A commented example lives in `docker-compose.yml`. Notes: each instance needs a unique `ADVERTISED_ENDPOINT` (and self-registers independently on boot); settings are per-instance; changing an id/name just restarts it and the old registration goes offline like any stopped plugin.

## Adding a new plugin

Start from [`plugins/_template/`](../plugins/_template/) and follow [PLUGIN-DEVELOPMENT.md](PLUGIN-DEVELOPMENT.md) — contract, SDK usage, settings loop, credential slots, device-model catalogs, logging pipeline and deployment. A third-party plugin needs **zero changes** to the main app: it self-registers on boot with its `UNM_API_URL` + `PLUGIN_API_KEY`.
