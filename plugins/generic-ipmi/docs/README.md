# Generic IPMI Plugin

Bare-metal server management over **IPMI 2.0 (RMCP+)** — UDP port 623. One UNM
device = one BMC, identified by a username/password pair. The plugin speaks the
protocol itself: the RMCP+ session handshake (RAKP1–4 challenge/response),
AES-CBC-128 payload encryption and HMAC-SHA1-96 integrity are implemented in
TypeScript inside this container. **No `ipmitool` subprocess** — the BMC
password lives only in Node crypto memory, never in argv, env or on disk.

## What you get

| Area | Detail |
| --- | --- |
| Health | BMC reachability + RAKP auth; powered-off server → warning; sensor threshold violations → warning/critical |
| Chassis | Power state, power-control-lost flag, restore policy (`ipmi.chassis`) |
| Sensors | Full SDR walk: every full-sensor record with live reading (m/b/k1/k2 conversion), unit and ok/warning/critical state vs. thresholds (`ipmi.sensors`) |
| FRU | Chassis/board/product identity fields — manufacturer, product name, serials (`ipmi.fru`) |
| SEL | Last 50 System Event Log entries with decoded timestamps + severity (`ipmi.sel`) |
| Inventory | BMC LAN channel IP/mask/MAC → UNM's network inventory (`networks[]` row) |
| Control (plan-gated) | Power on / ACPI soft-off / hard-off / reset, boot options, SEL clear, NMI pulse, BMC LAN IP/mask/gateway writes — all verified by re-reading state afterwards; dangerous ones require the plan confirm dialog |
| Fan/thermal tuning | Read + set per-sensor thresholds (Get/Set Sensor Thresholds). There is **no standard "set fan to X RPM" command** in IPMI — on most BMCs the fan curve reacts to these thresholds, so raising a FAN sensor's upper limits (or a temperature sensor's) loosens/raises cooling. Values are entered in engineering units and converted with the SDR record's m/b/k1/k2 |
| Aspeed OEM fans | Per-channel mode + duty read/set on AST2600 / AST2500 BMCs — the interface used by most **ASRock Rack** mainboards (e.g. B650D4U-2L2T/BCM). Actions `fan.aspeed.get` / `fan.aspeed.set` / `fan.aspeed.auto-restore`; optional per-poll fan table via the `aspeedFan` plugin option (`ipmi.fan`) |
| Console | **SOL serial console** — the device's "Shell" button opens an interactive terminal on the server's serial port (IPMI Serial-over-LAN) |

## Permission declarations (fine-grained RBAC)

Every action declares its required permission **in the catalog**, in the `ipmi:`
namespace (`createRegistry(..., { permissionPrefix: 'ipmi' })` — the SDK validator
enforces the shape at module import, fail-fast). Declarations are derived by
`declareIpmiPermissions()` in `src/actions.ts` (documented helper applied to the
actions array before `createRegistry`); `src/permissions.test.ts` pins the final registry
values as shape tests, so derivation and contract cannot drift.

| Class | Permission | Count |
|---|---|---|
| Dangerous actions | `ipmi:<actionId>` (exactly, unique) | 4 |
| Audit-promoted writes (D1) | `ipmi:<actionId>` | 1 |
| Every other write | `ipmi:write` | 8 |
| Reads | — (none) | 2 |

**Per-action ids (5).** Dangerous (4): `power.soft-off`, `power.hard-off`,
`power.reset`, `sel.clear`. (`power.reset` additionally matches
`DESTRUCTIVE_ID_PATTERN` via "reset" — both floors agree, no conflict.)

**Audit-promoted write (1)** — promoted from `ipmi:write` per the D1 rule of
thumb (irreversible data loss / irrecoverable replacement / forced workload
termination / security-boundary change ⇒ per-action; reversible, additive,
availability-only ⇒ `:write`), one-line rationale each:

- `power.on` — power-control class (box 3): this plugin's chassis power actions
  change the power state of a bare-metal host; bringing up a host that was
  deliberately left off (maintenance, decommission) must not ride the shared
  `ipmi:write` grant. Same class as ix-truenas's per-action `system.reboot` /
  `system.shutdown` precedents — the whole power-control family (on / soft-off /
  hard-off / reset) carries its own permission here.

**Borderline keeps at `ipmi:write`** (audited, deliberately NOT promoted):

- `boot.device.set` — reversible BMC boot-options config (service partition +
  flags); takes effect on the next boot, terminates no running workload.
- `led.pulse-diag` — diagnostic NMI for hung-host debugging; not chassis power
  control. (riskLevel `'write'` noted as debatable — an NMI can panic a running
  host — but riskLevels are not changed by the RBAC migration.)
- `lan.ip.set` / `lan.mask.set` / `lan.gateway.set` — reversible BMC LAN config;
  a wrong value can cost BMC reachability (the action descriptions warn), but no
  data loss and no workload termination; same class as ix-truenas's
  `network.create` keep (reversible config).
- `sensor.threshold.set` — reversible fan/thermal tuning; previous values are
  readable via `sensor.threshold.get` before adjusting.
- `fan.aspeed.set` — reversible OEM fan-duty tuning with a dedicated
  `fan.aspeed.auto-restore`; manual mode does not persist across a BMC reboot.
- `fan.aspeed.auto-restore` — protective: returns the fans to BMC auto control.

## BMC setup

1. **Enable the LAN channel.** In your BMC firmware (AMI MegaRAC, IPMItool,
   iDRAC/iLO/SeaBIOS-adjacent UIs differ): enable IPMI over LAN on a dedicated
   management interface/VLAN and set a static IPv4 address (or DHCP).
2. **Create a user.** Add an IPMI user with:
   - a password (max 16 chars — the RMCP+ Kuid is derived from it),
   - privilege level **Administrator** (the plugin requests admin and falls back
     to operator automatically if the BMC refuses),
   - enabled on the LAN channel.
3. **Cipher suite.** The plugin defaults to **cipher suite 3** (RAKP-HMAC-SHA1
   auth + HMAC-SHA1-96 integrity + AES-CBC-128 payload encryption) — this is what
   `ipmitool -I lanplus` uses by default and what every modern BMC accepts. If a
   legacy BMC rejects the session, set the plugin option **cipherSuiteId = 0**
   on that device (no auth/integrity/encryption — only do this on an isolated
   management network).
4. **SOL console.** Enable "Serial over LAN" / "SOL" in the BMC firmware and
   point it at the serial port you want to see (usually COM1, 115200 8N1). The
   plugin activates SOL on channel 1 when you open the Shell.

## Adding a device in UNM

1. Devices → New Device → vendor **generic**, model free text (e.g. `Dell R740`),
   management address = the BMC's IP (port defaults to 623).
2. Bind a **"Username & Password"** secret with the IPMI user credentials.
3. Assign this plugin. Health turns green once the RAKP handshake succeeds; the
   device detail page shows chassis state, sensors, FRU and SEL tables plus the
   Shell button for SOL.

## Security model

- The password is zero-padded to 20 bytes (the IPMI *Kuid*) in memory and used
  as the HMAC key of the RAKP challenge/response — it is never sent on the wire,
  never logged, and never passed to a subprocess.
- Session keys K1/K2 are derived per session; payload encryption uses AES-CBC-128
  with a random IV per packet (cipher suite 3).
- All write operations flow through UNM's plan workflow: catalog entry → confirm
  dialog for `dangerous` actions → audit trail → re-read verification.

## Fan speed — what IPMI can and cannot do

- **Reading fan speeds**: covered by the normal sensor walk — fan sensors (SDR type
  0x04) appear in `ipmi.sensors` with live RPM readings, unit and threshold state.
- **Setting a fan to a fixed speed**: not part of the IPMI standard. Some vendors
  expose OEM commands for it; this plugin ships one well-documented set: Aspeed.
- **Aspeed OEM fan control** (`fan.aspeed.get` / `fan.aspeed.set` /
  `fan.aspeed.auto-restore`) — the interface used by most ASRock Rack mainboards
  (AST2600 on current boards, AST2500 on older ones; community-documented for
  B650D4U-2L2T/BCM fw 5.02 and ROMED8-2T variants). All commands live on OEM
  netfn `0x3a`:

  | BMC | Read mode | Set mode | Read duty | Set duty |
  | --- | --- | --- | --- | --- |
  | AST2600 | `raw 0x3a 0xd0 0x12` → 16 ch (0=disabled, 1=auto, 2=manual) | `raw 0x3a 0xd0 0x11 <16 ch>` | `raw 0x3a 0xd0 0x0f` → 16 % bytes | `raw 0x3a 0xd0 0x0e <16 ch>` — **only effective in manual mode** |
  | AST2500 | `raw 0x3a 0xd7` (0=auto, 1=manual) | `raw 0x3a 0xd8 <16 ch>` | `raw 0x3a 0xda` | `raw 0x3a 0x01 <8 ch>` — applies directly |

  Gotchas the plugin handles for you:
  - The BMC always expects **all 16 channel values** even though boards have ~7
    physical headers (FAN1 = channel 0, typically CPU; FAN2–FAN7 chassis).
  - AST2600 duty writes are silently ignored in auto mode — `fan.aspeed.set`
    switches every channel to manual first, then writes the duty.
  - Duty below ~20% is rejected by most BMCs ("Invalid data field") — the action
    clamps input to 20–100%.
  - **Manual mode + duty do NOT persist across a BMC reboot or AC power cycle** —
    the BMC returns to auto fan control on its own. Use `fan.aspeed.auto-restore`
    to switch back immediately; the action result carries this warning.
  - The BMC may override manual settings when critical temperatures are hit.
  - Variant is **auto-detected** (probe AST2600 read-mode, fall back to AST2500)
    unless you pass `variant: "ast2600" | "ast2500"` in the action input.
  - Monitoring: enable the plugin option **aspeedFan = true** on these boards and
    each poll adds an `ipmi.fan` table (channel / mode / dutyPercent). Leave it
    off elsewhere — non-Aspeed BMCs do not answer netfn `0x3a`.

- **The spec-defined lever — sensor thresholds** (`sensor.threshold.get` /
  `sensor.threshold.set`): most BMCs run closed-loop thermal control where fan
  speed is a function of temperature (and sometimes fan) thresholds. Raising the
  upper limits of a FAN sensor, or the upper critical limit of a CPU/memory
  temperature sensor, makes the BMC spin fans less aggressively; lowering them
  tightens cooling. Use `sensor.threshold.get` first to see what the BMC has
  configured, then adjust one threshold at a time and watch the fan RPM readings.
- Thresholds are written in engineering units (e.g. `upperNonCrit: 650` for a
  fan sensor with m=10 → raw byte 65) and verified by re-read.

## Limitations

- IPv4 LAN channel only (the IPMI v2 spec's IPv6 LAN config is not read/written).
- Sensor conversion covers the standard m/b/k1/k2 linearization; OEM sensors are
  listed with raw values.
- SOL has no window-size negotiation — terminal geometry changes are ignored by
  the BMC (most serial consoles cope fine).
