# Security model

How UNM protects itself and the devices it manages: RBAC, 2FA, secrets handling, transport choices and — most importantly — how to keep the appliance off the public internet. The full permission catalog lives in [PERMISSIONS.md](PERMISSIONS.md).

## Model overview

- **RBAC** — flat permission catalog (`api/src/auth/permissions.ts` is the single source of truth; `GET /v1/permissions` serves it to the UIs). Users carry their effective permissions in JWT claims; roles are DB-backed bundles unioned into explicit grants at login time. New permissions added to the catalog are **backfilled onto existing admin users and the built-in admin role** on API start, so upgrades never lock admins out.
- **2FA (TOTP)** — required for privileged operations (`configs:apply`); enrollment is per-user via My Account or by an admin with `users:manage-credentials`. The first sign-in of a fresh deployment runs a mandatory setup wizard that forces a password change + second-factor enrollment before anything else works. *Gate AMRs* are configurable per user (Credential Policies page): which completed methods satisfy the gate (`totp`, `webauthn` — and, **per-user only**, `token`). Granting `token` lets that user's long-lived API-token sessions pass the gate — the intended path for service accounts/agents; it can never be set in the global policy. Plan *creation* is not gated (staging only); plan *execution* always is.
- **Passkey-first login (opt-in)** — with the `passkeyLoginEnabled` setting (default **off**), the login page offers "Sign in with passkey" as the primary method: usernameless WebAuthn — the browser offers the user's stored passkeys for the RP and the server resolves the account from the credential id. The passkey counts as the `webauthn` method, so the existing credential policy still decides whether a second factor (TOTP step) is required; password login remains as a fallback. The mechanism builds on the same `/auth/flow` capability abstraction that future OAuth2/OIDC identity-provider plugins will slot into.
- **Secrets** — values are encrypted by the secrets-provider plugin; the API stores only ciphertext and never sees plaintext. The webapp shows metadata only.
- **SNMP transport** — SNMP queries run in-process over native UDP (`@unm/snmp-client` on the `net-snmp` npm package); credentials (community strings, USM passphrases) are never passed as command-line arguments or written to logs. DES privacy is rejected at credential-validation time (Node ≥17 OpenSSL dropped it) — use AES.
- **API tokens** — long-lived bearer tokens (`unm_…`) for agents/scripts, self-service on the Tokens page or `POST /v1/tokens`, with per-token permission narrowing. A token session passes the privileged-action gate only when its user's policy grants `token` in `gateAmrs` (per-user opt-in).

The full catalog — all ~74 permissions, the API route → permission map, inline gates (secrets personal area, self-vs-other credential ops) and webapp page guards — is documented in [PERMISSIONS.md](PERMISSIONS.md).

## Routing security alerts — notification kinds

Security-alert notifications carry a `kind` stamped by the detector that fired; notification rules can filter on it with a `kinds` array (any-match — a rule with `kinds` only receives notifications of those families; rules without `kinds` are unaffected). The closed catalog, in catalog order:

| Kind(s) | Family / owner |
| --- | --- |
| `new-destination`, `port-scan`, `egress-baseline`, `beacon` | flow-security worker (new internet destinations, port scans, unusual egress, beaconing) |
| `ioc-hit`, `dns-ioc-hit` | threat-intel worker (IP and domain indicator hits) |
| `dga`, `dns-tunnel` | DNS security (DGA-like domains, DNS tunneling) |
| `log-rule` | log rules (Sigma-based detection over ingested logs) |
| `cve` | vulnerability management |
| `seccheck` | device security-check warning/critical transitions |
| `radius-auth-fail` | RADIUS — per-user auth-failure alerts and per-client reject-burst (brute-force) alerts |

Example routing: one rule with `kinds: ['ioc-hit','dns-ioc-hit','dga','dns-tunnel']` delivers threat-intel and DNS-security alerts to team A's channel; a second rule with `kinds: ['log-rule']` delivers log-rule hits to team B's. Personal channels and audience fan-out still deliver per-person on top of any rule. Notification templates can reference `{{notification.kind}}`. Design and rationale: [notification-kinds spec](superpowers/specs/2026-12-26-notification-kinds-design.md).

All security notification families identify hosts by name wherever possible: at emit time each finding's IPs are resolved against **documented hosts** (curated names win), then the **live host inventory**, then **reverse DNS** (respects the rDNS setting; cache-first, bounded, best-effort — enrichment never blocks or breaks a notification). Resolved names appear in the notification message text and in the finding `detail`/`context` (`srcHostname`/`dstHostname`); unresolved IPs render bare. Design: [security-notification-hostnames spec](superpowers/specs/2026-12-28-security-notification-hostnames-design.md).

## Network exposure — keep it off the public internet

> **UNM is a management appliance. The web UI must never, ever be made available on the public internet.**
>
> It authenticates as *admin* to every device it manages and can rewrite their configuration (firewalls included). Exposing it directly means handing an attacker your entire network's keys.
>
> **Only expose it via:**
>
> - a **VPN** (WireGuard/IPsec/OpenVPN — UNM itself can plan those for you), or
> - a **reverse proxy with additional authentication** in front (TLS termination + auth, e.g. an SSO/OAuth proxy or mutual TLS), ideally combined with source-IP allow-listing. See [REVERSE-PROXY.md](REVERSE-PROXY.md) for examples and the required `UNM_TRUST_PROXY` / client-IP env vars.
>
> Security has layers: even if every best practice above is applied, each layer only matters while the others hold. A single vulnerability — in UNM, its dependencies, or a misconfigured proxy — becomes fatal when the admin plane sits directly on the internet. Treat "reachable from anywhere" as an incident, not a convenience.

## Syslog source monitoring — volume stats + silence detection

Device log lines pushed via the syslog collector (UDP/TCP 514) land in the same `security_events` store as security events and are retained for `securityEventRetentionDays` (default 7). On top of that, UNM tracks **who is sending logs at all** — a silent device can mean a broken forwarder, a network partition, or an attacker disabling logging.

- **Per-source volume stats** — `GET /logs/syslog-sources` aggregates the store by attribution tuple (device, sender IP, hostname) over a parametric window (default last 24 h, capped at 31 days). The webapp exposes it as the **"Syslog sources"** view on the Logs page: Device / Sender IP / Hostname / Messages / Last seen.
- **Silence detection** — a leader-only worker (`syslogSilence`, 5-minute beat) compares each expected sender against its baseline and raises a deduplicated notification when a sender exceeds the silence threshold; the notification auto-resolves as soon as the sender resumes. All heuristics are configurable in Settings → Security (env overrides in parentheses):

| Setting | Default | Meaning |
| --- | --- | --- |
| `syslogSilenceDetectionEnabled` (`SYSLOG_SILENCE_DETECTION_ENABLED`) | `true` | Master switch for the worker. |
| `syslogSilenceBaselineHours` (`SYSLOG_SILENCE_BASELINE_HOURS`) | `24` | Window used to decide which senders are "expected" (1–168 h, clamped to retention). |
| `syslogSilenceMinVolume` (`SYSLOG_SILENCE_MIN_VOLUME`) | `10` | Minimum messages inside the baseline window for a sender to count as expected. |
| `syslogSilenceThresholdMinutes` (`SYSLOG_SILENCE_THRESHOLD_MINUTES`) | `60` | How long an expected sender may stay quiet before a notification is raised. |
| `syslogSilenceSeverity` (`SYSLOG_SILENCE_SEVERITY`) | `warning` | Severity of silence notifications (`info`/`warning`/`critical`). |

Notifications carry a stable dedupe key per source, so an ongoing silence increments the existing notification instead of spamming; recovery (any new log line) resolves it automatically.
