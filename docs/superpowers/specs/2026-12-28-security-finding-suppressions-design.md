# Security-finding suppressions — quiet the known-good, keep the meaningful visible (design)

Date: 2026-12-28 · Status: draft for approval · Scope: api + webapp + openapi (no plugin/SDK changes)

## Intent and why

The security insights pipeline (flow heuristics, threat-intel IOC hits, DNS heuristics,
Sigma log rules) has no concept of "known fine". A prod probe on 2026-12-28 (200 open
findings) shows the noise is exactly the intentionally-noisy fleet: **98 beacon** findings
(snowflake05/07 at 10.116.2.3/10.118.2.3, zabbix agents at 10.117.2.x, Tor egress behind
GWST02/03), **65 new-destination** findings dominated by the Tor relay space (10.100.2.x,
10.110.1.x, 10.114.2.x, 10.115.2.x — relay churn means constant first-contact with new
directory/mirror IPs), **30 port-scan** findings from internal monitoring/proxy hosts, and
one Sigma `sudo-command-executed` rule carrying **4.4M occurrences** (zabbix running pfctl).
The meaningful detections are buried under traffic the operator declared legitimate out
of band. Goal: a first-class suppression mechanism — declare known-good identities, their
findings stop shouting (UI list, notifications, automation triggers) but stay stored,
counted and auditable.

## Goals

- Declarative suppression rules (match dimensions × finding kinds) enforced at the single
  findings write chokepoint, so **all four detectors are covered by one gate**.
- Suppressed findings are **stored and flagged**, not dropped: hidden by default in the
  Security tab, never notify, never fire automation triggers, counted per rule.
- "Suppress…" bridge: one click from any finding row opens a rule form pre-filled from
  that finding's identity.
- Threat-intel kinds (`ioc-hit`, `dns-ioc-hit`) are exempt from suppression unless a rule
  explicitly opts in — a typo'd CIDR must never hide a real IOC match.
- Auditability: a "show suppressed" view and per-rule suppression counts, so a rule can
  never silently blind the operator.
- MCP exposure for free: tools are generated from the OpenAPI spec (`mcp/src/specTools.ts`),
  so the new routes become AI-callable without extra work.

## Non-goals / anti-goals

- **No auto-learning** ("relay profiles", automatic seen-set absorption) — rules are
  declared manually in v1; approach D from the discussion, rejected as too specialized.
- **No notification-filter negation or new kind stamping** — the `kinds` filter dimension
  already exists (`notificationDispatch.ts`), but it is include-only and does not touch
  UI/automation noise; that gap stays a separate feature.
- No per-rule expiry/TTL in v1 (enable/disable toggle + note field; revisit on demand).
- No Sigma-rule tuning UX — the 4.4M-occurrence sudo/zabbix case is better fixed by
  editing the rule itself; suppression is the general net, rule tuning the scalpel.
- **v1 scope: only the Flows Security tab, notifications and the automation trigger
  respect suppression.** The Log Rules page's per-rule hit stats (`loadRuleHits`) and
  Threat Intel's recent hits stay unfiltered — those surfaces report detection
  *activity* (rule firings, IOC-hit telemetry), not triage alerting, and suppression
  quiets alerting without erasing detection history. v1.1 follow-up candidate.
- **Anti-goal: silently dropping findings** (no row written at all) — loses the audit
  trail and the counts that prove a rule is working.
- **Anti-goal: matching on internal identity contracts** (dedupeKey prefixes etc.).

## Constraints

- **Single write chokepoint**: all four writers (`workers/flowSecurity.ts` detectors,
  `threatIntel.ts`, `dnsSecurity.ts`, `logRules.ts`) import `upsertFinding` from
  `workers/flowSecurity.ts`, and every caller gates its notification on the returned
  `isNew` boolean. Suppression therefore lives inside `upsertFinding` and must return
  `false` for matched findings — notifications then skip everywhere without touching
  any caller.
- **Additive DDL only**, house bootstrap pattern (`api/src/db.ts`): `CREATE TABLE IF NOT
  EXISTS` for the new table, `ALTER TABLE … ADD COLUMN IF NOT EXISTS` for the findings
  stamp (precedent: the `dedupeKey` column). No migration machinery.
- Control-plane data → **core pool**, never tier-2 (rules and stamps are low-volume).
- No IP/CIDR library in any `package.json` → a pure `ipInCidr` helper (IPv4 + IPv6) with
  unit tests, house style for pure functions.
- **deviceId twist**: on the noisy prod rows, `deviceId` resolves to the collector host
  (KIRGUSBANDE/OPNSENSE01), not the snowflake instance or Tor relay — the real identity
  sits in `srcIp` or a hostname in `context`. So `srcIp`/`srcCidr`/`hostname` are the
  workhorse dimensions; `deviceId`/`deviceTag` serve genuinely managed devices (e.g. the
  MAIL04 port-scan rows).
- **NAT caveat**: post-NAT egress findings carry the gateway's public source IP (e.g.
  94.16.116.156 behind GWST02) — a rule on that srcIp is gateway-scoped and would hide
  beacons from everything behind the same NAT. Internal ULA sources (Tor relays,
  snowflake proxies pre-NAT) match cleanly. The matcher stays exact; granularity is the
  rule author's choice, the UI shows the resolved identity so the choice is visible.
- Suppressed rows age out with the existing retention sweep (`flowSecurityFindings
  RetentionDays`, default 30) — per-rule counts therefore mean "within the retention
  window". Label them that way in the UI.
- New core permission id (`flows:write`, see §3): the built-in admin role is granted
  every permission automatically (`permissions.ts` "admin role is granted every
  permission"); already-signed sessions pick the new id up at token refresh — the known
  residual gap, documented not engineered around.
- CI parity: every new route must land in `openapi/unified-network-manager.openapi.yaml`
  (`validate-openapi.cjs`, run by plugin-tests.yml + docker-publish.yml, plus
  `api/src/openapi.specCompile.test.ts`).
- Test budgets: api jest `--maxWorkers=2`, webapp vitest `--maxWorkers=1` (8 GiB cgroup).
  Git hygiene: no `git add -A`; commits only on explicit authorization.

## Approaches considered

- **A — suppression rules at the write chokepoint** ← chosen (user picked A + the
  "suppress from row" bridge). Declarative rules enforced inside `upsertFinding`: one
  gate covers all four detectors, notifications skip automatically via the `isNew`
  contract, rows stay stored+flagged for audit. Trade-off: declarations are manual —
  the operator states "known fine" up front instead of discovering it.
- **B — triage / mark-as-benign workflow.** Human-in-the-loop per finding, optionally
  generalized. Reactive: the 98 beacon rows get clicked first, noise floods before it is
  tamed, and there is no pre-declaration. Kept as a possible future feeder into A (a
  benign mark offers to create the matching rule) — not built now.
- **C — notification-filter extension only** (negation + security-family dimensions).
  The `kinds` dimension already exists, but notification rules are include-only and this
  leaves the Security tab and automation triggers noisy — it does not solve the stated
  problem. Rejected as the primary mechanism.
- **D — per-device "relay profile" auto-learning** destinations into the seen-set. Only
  helps new-destination, adds real machinery (learning windows, per-source baselines),
  and is strictly less general than A. Rejected.

## Design

### 1. Data model (`api/src/db.ts` bootstrap)

New table `security_suppressions` (raw DDL + raw SQL, mirroring the
`flow_security_findings` family precedent — no drizzle entry needed):

- `id` TEXT PK (uuid), `name` TEXT NOT NULL (display label, unique per rule not enforced)
- `enabled` BOOLEAN NOT NULL DEFAULT true
- Match dimensions, all nullable TEXT: `device_id`, `device_tag`, `src_ip`, `src_cidr`,
  `dst_ip`, `dst_cidr`, `hostname`
- `kinds` TEXT NOT NULL DEFAULT '[]' — JSON array of finding kinds; empty = all kinds
  (same storage shape as `devices.tags`)
- `include_ioc_hits` BOOLEAN NOT NULL DEFAULT false — opt-in cover for `ioc-hit` /
  `dns-ioc-hit`
- `note` TEXT NOT NULL DEFAULT ''
- `createdAt`/`updatedAt` TEXT ISO (camelCase quoted, matching the findings table)

Findings table: `ALTER TABLE flow_security_findings ADD COLUMN IF NOT EXISTS
"suppressedBy" TEXT` — the id of the rule that suppressed the row at write time. NULL =
not suppressed. No index in v1 (volume is tiny; the count query filters by
`"suppressedBy" = ANY($ids)`); add one only if the findings table ever needs it.

**Matching semantics** (pure function, see §2):

- AND across all non-NULL dimensions; a rule with zero identity dimensions is rejected at
  validation (kinds alone may not form a rule — too broad to be safe by accident).
- `kinds` empty = every kind; otherwise exact membership against `FLOW_SECURITY_KINDS`.
- `src_ip`/`src_cidr` require the finding's `srcIp` to be non-NULL; `dst_ip`/`dst_cidr`
  require `dstIp` non-NULL — so a dst-scoped rule never matches port-scan rows (they have
  no single destination). Documented, not special-cased.
- `hostname`: case-insensitive, trimmed equality against `context.hostname ??
  context.srcHostname ?? context.client` (the syslog hostname for log-rule findings,
  the PTR/source hostname for flow findings, the client identity for dnsSecurity
  dga/dns-tunnel findings when the client is known by name).
- `device_tag`: the finding's device (by `deviceId`) carries the tag in `devices.tags`
  (free-form, exact match). Resolved by a direct `devices` lookup only when at least one
  enabled rule uses the dimension (findings are low-volume; no cache in v1).
- CIDR containment via the new pure helper (below).

### 2. Enforcement (`api/src/workers/flowSecurity.ts` + `api/src/utils/ipCidr.ts`)

- Module-level rule cache: enabled rules loaded lazily, refreshed on a 60 s TTL, plus an
  exported `reloadSuppressions()` that mutation routes call for immediate, deterministic
  effect (house precedent: `resetFlowSecurityBaseline`'s eager reload).
- `findSuppression(f: FindingInput, rules, tagLookup)` → matched rule or null. Pure
  except the tag lookup; IOC kinds (`ioc-hit`, `dns-ioc-hit`) only match rules with
  `includeIocHits = true`.
- `upsertFinding` changes at its four SQL sites (dedupeKey INSERT/UPDATE, IP INSERT/
  UPDATE): compute the match once up front; stamp `"suppressedBy" = match?.id ?? NULL`
  on every write; final return becomes `match ? false : isNew`. Visibility therefore
  always reflects the current enabled-rule state — a row un-suppresses on its next
  occurrence when its rule is deleted or disabled, and re-suppresses when a rule is added.
- **Bulk reconciliation on rule change** (`reconcileSuppressions()` in
  `api/src/securitySuppressions.ts`): after every mutation, re-evaluate all OPEN
  findings in JS against the current rule set with the same `findSuppression` and
  batch-UPDATE the stamp diff. This makes the §5 bridge promise true — a rule saved
  from a finding row hides that row at once, including dormant rows that will never be
  re-observed — and subsumes DELETE's bulk-clear. JS-side evaluation (not SQL inet
  operators) keeps the matcher the single source of truth; open findings are low-volume
  (hundreds in prod), so a full sweep per mutation is cheap.
- New pure helper `api/src/utils/ipCidr.ts`: `ipInCidr(ip: string, cidr: string): boolean`
  for IPv4 and IPv6 (`::` expansion, IPv4-mapped v6, boundary addresses), unit-tested.
  PG-side inet operators were considered and rejected — the gate evaluates in memory and
  a per-finding SQL round-trip adds a failure mode for no gain at this volume.
- **Detector 1's seen-set is unaffected**: suppressed destinations still learn into
  `flow_security_seen_dst`, so other sources never re-fire on them. Suppression gates the
  finding row and its notification, never the baseline.

### 3. API (`api/src/routes/flows.ts` + `openapi/…yaml` + `api/src/auth/permissions.ts`)

Routes sit next to the findings routes, under the flows domain (they govern the findings
pipeline that lives there):

- `GET /v1/flows/security/suppressions` — `flows:read`. List with per-rule
  `suppressedCount` + `lastSuppressedAt` (one `GROUP BY "suppressedBy"` over the
  findings table, bounded by retention) and the rule rows.
- `POST /v1/flows/security/suppressions` — **`flows:write`** (new permission id,
  described as "Create, edit and delete security-finding suppression rules"). Validate:
  name required; kinds ⊆ `FLOW_SECURITY_KINDS`; CIDRs parse (v4+v6); at least one
  identity dimension. Insert → `reloadSuppressions()` + `reconcileSuppressions()` → 201.
- `PUT /v1/flows/security/suppressions/:id` — `flows:write`. Full-object update (same
  whole-object validation as POST — the UI sends the whole rule; dimensions, kinds,
  `includeIocHits`, `enabled`, `name`, `note`) → reload + reconcile.
- `DELETE /v1/flows/security/suppressions/:id` — `flows:write`. Delete the rule →
  reload + reconcile (reconciliation clears the stamp on every row that no longer matches
  an enabled rule — subsumes the dedicated bulk-clear UPDATE).
- `GET /v1/flows/security` gains a `suppressed` query param — `exclude` (default) |
  `include` | `only` — and rows gain `suppressedBy`.
- Mutations return the updated rule; validation failures 400 with the offending value
  named (house shape).

Permission rationale: a dedicated `flows:write` rather than riding `system:write` (the
baseline-reset precedent) — suppressions are security policy that should be grantable
without global-settings write, and `security:read` already belongs to a different surface
(the Security page's login/file-integrity findings), so reusing the `security:` family
would confuse two features. Cost if wrong: splitting/renaming later is cheap while
adoption is small.

### 4. Automations (`api/src/workers/automations.ts`)

The `securityFinding` trigger scan gains `AND "suppressedBy" IS NULL` — suppressed
findings never fire automations in v1 (no opt-in param).

### 5. Webapp (`webapp/src/pages/Flows.tsx`, `api/client.ts`, new dialog)

- Security tab toolbar: a **Suppressions** button (opens the manager, badge = rule count)
  and a **show suppressed** toggle that refetches with `suppressed=include`. Default view
  excludes suppressed rows; suppressed rows render muted with a "suppressed" pill naming
  the rule (tooltip: note + last suppressed).
- **Actions column** on finding rows (precedent: `Automations.tsx`, `Containers.tsx`,
  `Dhcp.tsx`): a "Suppress…" button gated by `can('flows:write')`
  (`webapp/src/auth/permissions`) opening the rule dialog pre-filled from the row —
  name default `<hostname ?? srcIp ?? deviceName> <kind label>`, `kinds=[finding.kind]`,
  srcIp, dstIp, deviceId, hostname from context. Saving invalidates the findings +
  suppressions queries; the row disappears from the default view at once.
- New `SecuritySuppressionsDialog.tsx` on the `DialogShell` primitive: rule list
  (human-readable match summary line, kinds, enabled switch, IOC-exemption badge when
  `includeIocHits=false` and IOC kinds are relevant, suppressed count labelled
  "within retention", updatedAt) + create/edit form (dimension inputs with CIDR hints,
  kinds multi-select from `FLOW_SECURITY_FINDING_KINDS`, note) + delete confirm.
- `api/client.ts`: `SecuritySuppression` type, four CRUD methods, `flowsSecurity` param
  extension, `FlowSecurityFinding.suppressedBy`.

### 6. OpenAPI + MCP

Four new paths + `SecuritySuppression` schema beside the existing `FlowSecurityFinding`
schema (~line 14892, copy its local style); the `suppressed` param and `suppressedBy`
field added to the findings paths. `validate-openapi.cjs` parity + the spec-compile test
gate the build. Because MCP tools are generated from the spec, all four endpoints become
AI-callable (hermes-agent can manage suppressions) with zero extra work.

### 7. Tests

- **Pure matcher + CIDR** (`ipCidr.test.ts`, suppression matcher tests): AND semantics,
  absent-dimension rules, kinds empty-vs-list, IOC exemption both ways, hostname
  case/trim, IPv4/IPv6 containment edges (`::`, mapped v6, first/last address).
- **`upsertFinding` gate** (extend `flowSecurity.test.ts`'s mock style — db/uuid/
  settings/notifications mocked, SQL-content assertions): suppressed INSERT stamps
  `suppressedBy` and returns `false`; UPDATE stamps and clears per current rule state;
  non-matched behavior byte-identical to today.
- **Route validation** (house pattern: import the router module directly): dimension
  requirements, kind catalog, CIDR parse, name.
- **Automation scan**: SQL-content assertion that the trigger query excludes
  `suppressedBy IS NOT NULL` rows.
- Webapp: only if cheap (DialogShell summary-line test); builder's call.

## Rollout

Additive DDL makes the feature inert until the first rule — no backfill, no seed, no
config. Operational note for after deploy: create rules from the loudest prod rows via
the bridge (snowflake05/07 beaconing, zabbix 10.117.2.x, the Tor new-destination space),
and fix the sudo/zabbix Sigma rule separately — suppression can cover it
(`hostname` + `kinds=["log-rule"]`) but rule tuning is the precise fix for that one.

## Left to the builder

- Cache/refresh wiring details for the rule list (TTL vs per-beat) and where the tag
  lookup lives.
- Dialog component structure following existing dialog precedents; the exact actions-
  column precedent to copy.
- Whether the suppressions list needs pagination (it will not, at realistic rule counts).
- Optional e2e extension along the `scripts/e2e-notification-dispatch.ts` precedent.
- Exact UI copy for counts/pills; the label must say "within retention".