# Backup & replication

The **Backups** page (gated on the `instance:backup` permission) manages UNM's own database — not device configs.

## Backups

- **Backups** are section-based gzip-compressed JSON archives (`.unmbak.gz`). Sections: `identity` (users/roles/policies), `settings`, `devices` (+plugins/secrets), `documented` (planned networks/hosts), `plans`, and `liveInventory` (regenerable telemetry — only in the *All* preset). Presets bundle sections; any combination works. Deliberately excluded from every backup: API tokens, passkeys, live telemetry/logs/events and the plugin registry cache.
- **Destinations** are per-backup: the local volume (`unm-backups` → `/data/backups`, override with `UNM_BACKUP_VOLUME`) or a registered file-repo instance (bytes content-addressed there; the backup is bound to exactly one instance — no fallback to a sibling).

## Automated (scheduled) backups

Scheduled backups are **Actions & Schedules rules** with an internal backup action. There is no separate scheduled-backup setting any more — the old built-in worker and its five settings were removed, and stale setting rows are cleaned up automatically at startup.

**The schedule has to be created manually** (a future UNM release will offer to create it during the setup wizard):

1. Go to **Automations** (Actions & Schedules) and create a rule — or install the built-in **“Daily backup of the UNM database”** template (`builtin-unm-db-backup-daily`: daily at 02:30, `config` preset, local volume) and adjust it to taste.
2. The rule's trigger is the cadence (e.g. a daily schedule); its action is the internal `backup`.
3. Saving a rule with a backup action requires `automations:write` **and** `instance:backup`.

The action offers full parity with the manual backup form:

- **Sections** — the preset (`config`/`planned`/`all`) loads its bundle into the section checkboxes; ticking/unticking switches the rule to an explicit section set. The `secrets` section is not part of any preset.
- **Custom archive name** — an optional name template with the engine tokens `{{run.at}}`, `{{trigger.type}}`, `{{automation.name}}`, `{{device.name}}`; empty uses `automation-backup-<preset>-<date>`.
- **Secrets passphrase** — when the `secrets` section is included, the rule requires a passphrase. It is provisioned as a UNM secret (type `automation_backup_passphrase`) and the rule stores only its id — the passphrase is write-only: never part of the rule JSON, never returned by the API. You need it to restore the secrets section.
- **Destination** — local volume or a registered file-repo instance (a repo destination requires a provider; the run fails loudly if the instance is offline).

Cadence note: the retired worker re-checked every minute whether a backup was *due* and self-healed after downtime. Automation rules use the platform's primitives instead — the rule's schedule trigger plus its cooldown. See `PLANS-AUTOMATIONS.md` for the action contract.

## Restore

Restore is a safe merge: rows are upserted by primary key, and rows absent from the archive are never deleted. The webapp walks upload/stored → manifest preview → per-section report.

## Replication (cross-instance sync)

Replication syncs portable config (everything except `liveInventory`) one-way to/from a peer instance using a peer API token that carries `instance:backup` there. Targets support manual *Sync now* and an optional interval (leader-gated scheduler). A default exclusion list strips stack-dependent settings (`instanceName`, update feed, provider bindings, …) before sending/applying — editable per target.

**Cross-instance secret portability:** device secrets are encrypted with a key derived from `MASTER_KEY` + `CRYPTO_SALT`. For replicated/restored secrets to decrypt on the peer, both instances MUST run with identical values for both variables (set them in each stack's `.env`).

## Dev → prod recipe

1. Create an API token on **prod** with only `instance:backup` (Tokens page).
2. On **dev**, Backups → Replication → *Add target* (push, that URL + token, optional interval).
3. *Sync now*, then watch the scheduler. Verify `instanceName`/update-feed settings were NOT overwritten on prod.
