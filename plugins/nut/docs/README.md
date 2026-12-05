# NUT UPS Plugin

Monitor UPS health and NUT service state over the **Network UPS Tools** wire
protocol (RFC 9271) — raw TCP to a NUT `upsd` server. No SNMP, no SSH: the
plugin speaks the same protocol as `upsc`/NUT's own clients, so it works with
any NUT 2.x server (TrueNAS NUT app, Linux `nut-server`, synology-nut, …).

**Monitoring-only in v1** — no UPS actions (self-test, bypass, shutdown) yet.

## What it monitors

Every poll (telemetry cycle) the plugin:

1. connects to `upsd` (TCP),
2. runs the `PROTVER`/`NETVER` protocol handshake (falls back to `NETVER` for
   pre-2.8 servers),
3. optionally authenticates with `upsd.users` credentials (see below),
4. fetches **all** variables of one UPS in a single `LIST VAR <upsName>`
   round-trip,
5. maps `ups.status` flags to a health verdict and publishes the metrics.

A poll that cannot reach `upsd` (refused, timeout, auth failure, unknown UPS)
is reported as `critical` with a short reason — the device status badge tooltip
shows it. `POST /monitoring` always answers HTTP 200; the `health` field
carries the verdict.

## Device setup

| Field | Value |
|---|---|
| Management address | Hostname/IP of the NUT server (the machine running `upsd`) |
| `upsName` option | The UPS name as configured in `ups.conf` (required) |
| `upsdPort` option | TCP port of `upsd` — default **3493** (IANA). Ignored when the management address carries an explicit port (`host:3493`, `[v6]:3493`) |
| `timeoutMs` option | Per-poll deadline, default 8000 ms (capped at 9000 ms to stay inside the API's ~10 s budget) |

**One device = one UPS.** NUT has no reliable list-all-UPSes command, so a
server with several UPSes gets one device record per UPS: same host and port,
different `upsName`.

### TrueNAS SCALE NUT app

The TrueNAS NUT app runs `nut-server` and exposes `upsd` on a configurable TCP
port — set `upsdPort` to that port (3493 unless you changed it in the app).
The UPS name is the `ups.conf` stanza name shown in the app's configuration
(commonly the USB device name or `nut`). Verify from any NUT client on the
network with `upsc -s <upsName>@<host> ups.status`.

## Authentication

NUT's default installation allows **anonymous read-only** access to `upsd` —
leave the credential slot unbound and polling just works.

If your `upsd` is configured with `upsd.users` and requires authentication,
bind an **username/password** secret to the plugin's `upsd` credential slot on
the device; the plugin sends `USERNAME`/`PASSWORD` before `LIST VAR` and a
rejected login is reported as `critical` ("upsd authentication failed").

> **Security note:** the NUT wire protocol is cleartext TCP — there is no
> STARTTLS support in v1, and the `PASSWORD` travels unencrypted on the LAN.
> Keep `upsd` on a trusted segment, or restrict it with firewall rules.

## Health verdicts

| Health | Cause |
|---|---|
| `ok` | `ups.status` reports on-line power (`OL`) with no degrading flags |
| `warning` | `OB` (on battery), `LB` (low battery), `BYPASS`, `COMORB`, or `ups.status` not reported |
| `critical` | `FAIL` / `ALARM` / `FSD` / `SHUTDOWN` flags; `upsd` unreachable (connection refused or timeout); authentication failed; UPS name not configured on the server; protocol error |

## Metrics

| Metric | Unit | Notes |
|---|---|---|
| `battery.charge` | % | 0–100 |
| `battery.runtime` | s | estimated runtime on battery |
| `battery.voltage` | V | |
| `input.voltage` | V | utility input |
| `input.frequency` | Hz | |
| `output.voltage` | V | |
| `output.frequency` | Hz | |
| `load.load` | % | current load |
| `ups.temperature` | °C | |
| `ups.status` | — | raw flag string (`OL`, `OB DISCHARGING`, …) |
| `ups.mfr`, `ups.model`, `ups.date`, `ups.type`, `ups.serial` | — | text identity info, passed through when the driver reports it |

Numeric variables are published only when the driver reports a finite value
(missing or `N/A` variables are omitted, never `NaN`).

## Limitations (v1)

- **No actions** — no `INSTCMD` support (self-test, bypass transfer, shutdown).
- **No UPS auto-discovery** — `upsName` must be configured per device (NUT
  servers do not reliably list all configured UPSes).
- **One UPS per device record.**
- **No STARTTLS** — cleartext protocol on the LAN (see security note above).
- SNMP-based UPS monitoring is intentionally **not** part of this plugin; it
  belongs to the Generic SNMP plugin.

## Protocol reference

- RFC 9271 — *Network UPS Tools (NUT) Client Server Protocol*
- NUT developer guide: `net-protocol.txt` (command set, quoting, error lines)