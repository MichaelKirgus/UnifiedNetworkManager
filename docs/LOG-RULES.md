# Log rules — Sigma-based detection over ingested device logs (plan)

Detect security-relevant patterns in the log lines UNM already ingests
(`security_events`: syslog forwarding + rotation-aware file tailing, and
`app_log_micro`: application logs from instrumented/collected apps, tier-2),
using the **Sigma** rule format as the user-facing standard, and feed hits into the
existing findings pipeline (`flow_security_findings` → notifications →
`securityFinding` automation trigger) with zero engine changes.

Status: **planned**. Phases below are ordered; each is independently shippable.

## 1. Why Sigma

- De-facto neutral standard for log detection (SigmaHQ/sigma, LGPL-3.0 — fine to
  ship as data / fetchable feeds, same pattern as IOC sources).
- Rules carry **MITRE ATT&CK tags** → findings become actionable
  ("T1110 Brute Force") instead of "regex matched".
- Users who know Wazuh/fail2ban/Elastic recognize the format; community rules
  are importable (with validation, see §4).

We implement the **single-line rule subset** (+ a small UNM extension for
thresholds, §5) — NOT full Sigma aggregation (`count() by …`), which is a
separate engine and out of scope. Unsupported constructs are rejected at import
time with actionable errors, never silently ignored.

## 2. Architecture

```
security_events (syslog + file-tail lines)          log_rules table
app_log_micro (application logs, tier-2)            (builtin seeded at boot
        │  per-source watermark scans (tsMs > wm,    + user rules via API)
        ▼   capped per beat)
┌─────────────────────────────┐   compiled rule cache (precompiled predicates,
│ workers/logRules.ts (60 s)  │◄── logsource-scoped index: appname/facility → rules
│  per row: evaluate matching │
│  rules; threshold counters  │
└────────────┬────────────────┘
             ▼ hit
   upsertFinding(kind='log-rule', dedupeKey=`log-rule:${ruleId}:${deviceId}`)
             │
             ├── flow_security_findings (occurrences++, auto-resolve 24 h — existing sweep)
             ├── emitNotification (new findings only, severity = rule level or override)
             └── securityFinding automation trigger (existing watermark pattern)
```

Everything downstream of `upsertFinding` already exists and is kind-agnostic. Notifications emitted on log-rule hits carry `kind: 'log-rule'` and can be routed via the notification-rules `kinds` filter (see [SECURITY.md](SECURITY.md)).

## 3. Schema changes (`api/src/db.ts`, idempotent boot DDL + drizzle defs in schema.ts)

1. **`flow_security_findings`** — log-rule hits are not always IP-centric
   (service crashes, config changes):
   - `ALTER TABLE flow_security_findings ALTER COLUMN "srcIp" DROP NOT NULL`
     (and `"dstIp"` stays nullable). Existing rows unaffected.
   - New column `"dedupeKey" TEXT` + partial unique index
     `UNIQUE ("dedupeKey") WHERE status = 'open' AND "dedupeKey" IS NOT NULL`.
   - `upsertFinding` gains an optional `dedupeKey`: when present it is the
     upsert key (IP columns become plain attributes); absent → existing
     `(kind, srcIp, dstIp)` behavior unchanged for all current kinds.
2. **New table `log_rules`**:

   | column | type | notes |
   |---|---|---|
   | id | TEXT PK | uuid |
   | name | TEXT UNIQUE | display name (defaults to Sigma `title`) |
   | source | TEXT | `'builtin' \| 'user'` |
   | sigmaYaml | TEXT NOT NULL | raw YAML — single source of truth, re-parsed on load |
   | enabled | BOOLEAN default true | user toggle; builtins seed enabled |
   | severityOverride | TEXT nullable | `info\|warning\|critical`; null = rule's own level mapping |
   | lastError | TEXT nullable | parse/eval error surfaced in UI |

   No file-repo involvement (YAML is small, lives in the table).
3. **Built-in seeding** at boot (`workers/logRules.ts` or a `seedBuiltinLogRules()`
   called from index.ts after db init): for each built-in rule — insert if name
   absent; if present and `source='builtin'`, refresh `sigmaYaml` to the image's
   version but **preserve** user's `enabled`/`severityOverride`. User rules are
   never touched. (Same "owned by the API" pattern as `BUILTIN_TEMPLATES` in
   automations/templates.ts.)

## 4. Sigma subset — supported / rejected

Parsed with the existing `yaml` dependency (`^2.9.1`) in a pure module
(`api/src/logRules/sigma.ts`, fully unit-tested, no DB access).

**Supported fields:** `title`, `id`, `status`, `description`, `references[]`,
`level` (low/medium/high/critical), `tags[]` (esp. `att&ck.*`),
`logsource {product|category|service}` (→ scope filter, §5), `detection{}`,
`condition`.

**Detection matchers:** exact (`=`, plain value), `contains` (substring,
case-insensitive — friendlier for logs; documented deviation from Sigma's
default), `startswith`, `endswith`, `re` (JS regex, unanchored search). Values:
string/number/boolean; a list of values = OR.

**Condition grammar:** boolean expressions over selection names with
`and` / `or` / `not` and parentheses — small recursive-descent parser producing
a predicate tree evaluated per row.

**Field mapping** (rule field → scanned row column; `security_events` first):
`message`, `appname`, `facility`, `hostname`, `srcIp`, `dstIp`, `level`.
Anything else (`winlog.*`, `process.name`, Elastic fields, …) → **import error**:
"field 'X' is not available in UNM log lines".

App-log rows (`app_log_micro`) map the application **name** → `appname` (a
logsource-scoped rule can target an application; a name collision with a syslog
service of the same string is accepted cross-source behavior — same rule, same
scope), the device name → `hostname`, and supply the normalized `level` column
(the Sigma `level` field matches it case-insensitively; `security_events` rows
leave it unset — null/absent fields never match, same contract as every other
field).

**Rejected at import (explicit errors naming the offending construct):**
aggregations (`count/sum/min/max`), `re_all`/`all` matchers, cross-logsource
correlation, `contains` on non-string fields, unknown condition operators.

**Level → severity:** low→info, medium→warning, high/critical→critical;
per-rule overridable in the UI (`severityOverride`).

## 5. UNM extension: thresholds (unlocks brute-force detection)

Single-line rules can't express "N failures within W minutes" — yet that is the
#1 use case. Optional namespaced extension (keeps the rule valid Sigma for the
rest):

```yaml
detection:
  sel_failed: { message: 'Failed password' }
condition: sel_failed
unm.threshold:            # UNM-only; ignored by other Sigma consumers
  count: 5                # fire after N hits …
  withinMinutes: 5        # … inside a rolling window …
  groupBy: srcIp          # … per this key (srcIp | hostname | device)
```

Worker keeps an in-memory ring buffer `Map<ruleId+':'+groupKey, ts[]>`
(pruned to the window each beat). Below threshold → no finding (optionally a
debug log); at/above → one finding per group with `occurrences` tracking.
Without `unm.threshold`, every matching line fires (dedupe collapses repeats of
the same condition via the existing upsert).

## 6. Worker — `api/src/workers/logRules.ts`

- Leader key **9024** (next free per threat-intel memory), beat 60 s,
  overlap guard (`busy`) like flowSecurity.
- **Watermark**: module-level `wmMs = Date.now()` at boot for `security_events`
  and an independent `appWmMs = Date.now()` for `app_log_micro` (same contract,
  separate axis positions); each beat scans
  `security_events WHERE "tsMs" > wm AND "tsMs" < now - 5s` (future-guard) and
  `app_log_micro` under the same guard — capped at e.g. 20k rows/beat/source
  (`logRulesScanLimitPerBeat` setting, per source); watermarks
  advance to max scanned tsMs. Same documented limitation as threatIntel:
  rows older than boot are never replayed; exposed in stats for E2E.
- **Rule cache**: compiled rules loaded once + reloaded when the `log_rules`
  table changes (version counter / mtime check per beat is cheap at this size).
  Index by logsource scope: row's `appname`/`facility` → candidate rule list,
  so an `sshd`-scoped rule never evaluates DNS lines.
- **Hit handling**: `upsertFinding({ kind:'log-rule', dedupeKey:
  'log-rule:${ruleId}:${deviceId ?? "global"}' + (threshold ? ':'+groupValue : ''),
  srcIp/dstIp from the row when present, severity, detail = rule title + line
  excerpt, context: { ruleId, ruleName, tags[], hostname, appname,
  messageExcerpt } })`; notification only on `isNew`, dedupeKey mirrors the
  finding key. App-log detections merge `applicationId`, `applicationName`,
  `pluginId` and `level` into the same context and carry the application's
  source device (the row's `deviceId`) for notifications/dedupe.
- Stats for GET endpoint: `{ lastRunAt, lastError, watermarkMs,
  appLogWatermarkMs, rulesEnabled, hitsLast24h }`.

## 7. API routes (all in OpenAPI — **validator 404s undocumented paths**)

| route | perm | purpose |
|---|---|---|
| `GET /v1/log-rules` | security:read | `{ enabled, worker{…}, rules[] }` — each rule + lastHitAt/occurrences joined from open findings |
| `POST /v1/log-rules` | system:write | create user rule `{ name?, yaml }`; 400 with structured parse errors |
| `PATCH /v1/log-rules/:id` | system:write | enable/disable, severityOverride; YAML replace for **user** rules only (builtins: disable/override only) |
| `DELETE /v1/log-rules/:id` | system:write | user rules only |
| `POST /v1/log-rules/import` | system:write | multi-doc YAML (`---` separated); per-rule result `{ name, status: created\|duplicate\|error, error? }` — the community-import path |

OpenAPI schemas: `LogRule`, `LogRulesResponse`, import result. Webapp client
types + methods mirror (client.ts).

## 8. Webapp

- **Security page**: new "Log rules" section next to Threat Intel
  (`webapp/src/pages/Security.tsx`): table with title, source badge
  (Built-in/User), severity badge (+ override indicator), enabled toggle, last
  hit, occurrences; row actions: edit dialog (YAML textarea + live validation
  errors from the API on save), enable/disable. Import button → paste/multi-doc
  dialog showing per-rule results.
- **Kind rendering**: add `'log-rule'` to every place kinds are mapped —
  `client.ts` types, `Flows.tsx` security section label map, `Security.tsx`
  recentHits, `RuleBuilderDialog.tsx` kinds multi-select (automation trigger).
  Finding detail for log-rule rows shows rule title + ATT&CK tags + matched line.

## 9. Settings (`systemSettings.ts`, category Security)

- `logRulesEnabled` (bool, default true; env `UNM_LOG_RULES_ENABLED`) — master switch.
- `logRulesScanLimitPerBeat` (int, default 20000).
Findings retention reuses the existing `flowSecurityFindingsRetentionDays`.

## 10. Built-in rule pack (Phase 1, ~25 rules)

UNM-authored Sigma YAML as inline TS data in `api/src/logRules/builtin.ts`
(one module, no asset pipeline — same pattern as BUILTIN_TEMPLATES). Tuned to
the sources we actually ingest (`auth.log`, `daemon.log`, syslog facilities,
app logs via file-tail):

- **SSH** (T1110/T1078): failed password (threshold 5/5m by srcIp → brute
  force), invalid user attempts (thresholded), direct root login success,
  "Connection closed by authenticating user" bursts.
- **sudo / privilege**: sudo command execution (info audit), "user NOT in
  sudoers", repeated sudo password failures (thresholded).
- **Auth general** (T1110): PAM `authentication failure` bursts, account not
  found.
- **System health → security-relevant**: OOM killer kills, segfault/core dump,
  kernel audit denials (`audit: DENIED`).
- **Web/app logs** (file-tail sources): SQL-injection pattern (`re`), path
  traversal (`../` sequences), XSS patterns, repeated 401/403 from one srcIp
  (thresholded).
- Each rule gets `att&ck.*` tags where a technique applies; the rest stay
  untagged (honesty — no invented mappings).

## 11. Phases & acceptance criteria

**Phase 1 — core engine + built-in pack** (the whole feature, usable):
DDL changes (§3), sigma parser + jest tests (§4: matchers × values, condition
grammar incl. nesting/negation, every rejection case named), threshold logic
tests, worker with watermark, seeding of the §10 pack, routes + OpenAPI,
webapp section + kind labels, settings.
*Acceptance:* `scripts/e2e-log-rules.ts` green — seeds synthetic
`security_events` rows (direct PG insert, tsMs past the exposed watermark),
asserts: single-line rule fires exactly one finding; thresholded rule fires at
N-th hit and not before; disabled rule never fires; severity override wins;
import of a bad rule returns structured 400 naming the unsupported field;
cleanup by dedupeKey prefix.

**Phase 2 — community import & ATT&CK UX:** URL-based rule feeds (mirror
threat-intel sources: fetch via webFetchBroker, snapshot semantics), MITRE
ATT&CK technique grouping/filter on findings + per-technique enable/disable,
per-rule hit history view, `plugin_logs` as a second source (message+context).

## 12. Known gotchas (from repo memory — do not relearn)

- **express-openapi-validator 404s undocumented paths** → every new route into
  the spec first; validate with `node validate-openapi.cjs`; rebuild api image
  after spec edits (spec is baked in). No `default:` on optional query params.
- **Watermark semantics**: rows stamped before API boot are never scanned —
  E2E must read `watermarkMs` from the stats endpoint and seed after it; a
  clock-skewed device can push tsMs into the future (hence the `-5s` guard).
- **inet rendering**: Postgres renders inet with `/32`; use inet-equality in
  SQL, never text-key on `"col"::text`.
- **camelCase columns** are quoted identifiers — pg rows keep case (`r.tsMs`).
- `upsertFinding` must stay backward-compatible: existing kinds keep the IP-key
  path; only `log-rule` uses dedupeKey.
- **`app_log_micro` lives on the tier-2 telemetry instance**
  (`DATABASE_URL_TELEMETRY`; unset = single-instance rollback) — the logRules
  app-log scan reads that pool, and E2E/seed injection for app-log detection
  must target the telemetry DB, not the core one.

## 13. Feeds — URL/GitHub sources of rules (Phase 2, shipped)

The first Phase 2 item from §11: community rule packs as named feeds. Design
decisions (confirmed with the operator): feed sources = **YAML URL + GitHub
repo path**; sync = **manual + per-feed `intervalMinutes`** (0 = manual only);
prune = **disable, keep** (never delete); local edits — **the feed's YAML wins**
on each sync while the user's `enabled`/`severityOverride` choices are preserved.

### 13.1 Architecture (`api/src/logRules/feeds.ts`, worker key 9029)

- **Table** `log_rule_feeds`: name (unique), kind (`yaml-url` |
  `github-repo`), url, pathPrefix (github-repo subfolder), enabled,
  intervalMinutes, lastSyncAt/lastSuccessAt/lastError, ruleCount, repoFileId.
- **Fetching goes through the web-fetch plugin** (`webFetchBroker.ts`) — the API
  never opens outbound egress itself; no provider online → sync fails with a
  clear error recorded on the feed row. `GITHUB_TOKEN` (env) is passed as an
  auth header for GitHub fetches only.
- **Leader worker** (`workers/logRuleFeeds.ts`, LEADER_KEYS.logRuleFeeds=9029):
  60 s beat, JS due-check per feed (`now - lastSyncAt >= intervalMinutes`),
  `isFeedSyncing()` guard so manual + scheduled syncs never overlap.
- **Upsert by name** (name = Sigma `title`): new → INSERT with
  `source='feed'` + `feedId`; owned-by-this-feed → refresh `"sigmaYaml"` when it
  changed, preserving enabled/severityOverride; name already owned by a builtin/
  user rule/**another feed** → reported in `conflicts[]`, NOT taken over.
- **Prune**: rules of THIS feed missing from the sync are disabled (never
  deleted). Deleting a feed converts its rules to `source='user'` +
  `feedId=NULL` — nothing is lost.
- **Raw snapshot → central file repo** per successful sync (category
  `log-rule-feeds`, flat tags `['log-rules', <feed-slug>]`): the exact content
  behind each sync stays auditable/downloadable in the Files page; one current
  snapshot per feed, superseded files pruned after the new one lands; repo
  failure never breaks the cycle (try/catch, threat-intel pattern).

### 13.2 Routes (`api/src/routes/logRuleFeeds.ts`, all in OpenAPI)

| route | perm | purpose |
|---|---|---|
| `GET /v1/log-rule-feeds` | security:read | `{ feeds[] }` with sync state + repoFileId |
| `POST /v1/log-rule-feeds` | system:write | create; 409 dup name; github-repo accepts owner/repo or any GitHub URL (tree/blob URLs derive pathPrefix) |
| `PATCH /v1/log-rule-feeds/:id` | system:write | partial update, cross-field validation on the merged row |
| `DELETE /v1/log-rule-feeds/:id` | system:write | `{ deleted, convertedRules }` — rules become user-owned first |
| `POST /v1/log-rule-feeds/:id/sync` | system:write | run a cycle now; 409 while one is in flight; 502 on fetch failure (recorded) |

OpenAPI schemas: `LogRuleFeed`, `LogRuleFeedsResponse`, `FeedSyncResult`;
`LogRule.source` gained `'feed'` + new nullable `feedId`. Webapp client types +
methods mirror (client.ts).

### 13.3 Webapp

Security page Log-rules section gets a **Rules / Feeds** sub-view toggle: the
Feeds view lists feeds (kind pill, source URL, interval, rule count, last sync
with error state) with per-row sync-now / edit / enable-disable / delete and an
inline last-sync result panel (created/updated/unchanged/disabled/skipped/
conflicts). The Rules table shows a `feed` badge on feed-owned rules. Create/edit
dialog: name, kind select, URL (or owner/repo), optional path prefix, interval
(0 = manual only).

### 13.4 E2E (`scripts/e2e-log-rule-feeds.ts`)

Live run against dev: a host HTTP fixture serves deterministic multi-doc Sigma
YAML (reachable from the api container via `host.docker.internal` — see
extra_hosts in docker-compose.dev.yml; **bind the fixture to all interfaces, not
127.0.0.1**). Asserts: create → sync #1 created=3 + snapshot stored with tags;
tag filter/PATCH/distinct endpoints; sync #2 updated/unchanged/disabled/conflict
semantics (user-owned colliding title NOT taken over); delete feed converts all
rules to user-owned; cleanup. `tsx scripts/e2e-log-rule-feeds.ts` from repo root.

### 13.5 Gotchas learned in Phase 2

- **TrueNAS compose read-back lags ~4 min after `containers.update`** — verify a
  prod cutover via `/v1/info` buildTag FIRST, never re-dispatch on stale YAML.
- `validateFeedInput`: an OMITTED `pathPrefix` on create is null, not an error
  (only a wrong type errors) — E2E caught the original bug.
- GET /log-rules must SELECT + expose `"feedId"` and allow `'feed'` in the
  source whitelist (Phase 1 code coerced everything to builtin|user).
- Flat file-repo **tags** (`repo_files.tags TEXT[]`, GIN index) are pure metadata
  — never part of storagePath/blob keys, so they stay portable across
  filesystem/S3/cloud backends; see the Files page tag filter + `x-file-tags`.
