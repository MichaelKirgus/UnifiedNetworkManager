# Compose sync: single source of truth + CI gate

Date: 2026-12-13 · Status: approved (chat) · Size: small

## Intent & why

`docker-compose.yml` (end-user/prod) is generated from `docker-compose.dev.yml`
by `scripts/generate-registry-compose.cjs`, but the generator is only run
manually and has been forgotten twice: shelly-plugin (fixed in `359dbef`) and
nut-plugin (#204) + homeassistant-plugin (#206) are missing from the committed
prod file. Worse, the prod file also accumulated hand-edits that exist only
there (postgres stop tuning: 900s grace / SIGINT / 256MB shm — measured on the
TrueNAS host), so a blind regeneration would silently drop them.

## Goals

- The dev compose is the only file humans edit for service config; the prod
  compose is always reproducible from it.
- A stale or hand-edited `docker-compose.yml` cannot merge: CI fails.
- Every `plugins/<name>/` (except `_template`) is wired as `<name>-plugin` in
  both compose files; the reverse holds too.

## Non-goals

- Generating the dev compose itself from `plugins/` (bigger refactor; the
  per-plugin comments/tuning would need a manifest).
- Validating plugin image contents or compose semantics beyond YAML/wiring.

## Approaches considered

1. **CI drift gate + single-source cleanup (chosen)** — port prod-only settings
   into the dev compose, regenerate, and add a CI job that (a) regenerates in
   memory and diffs, (b) asserts plugin coverage in both files. Mechanical;
   catches every variant of this drift at PR time.
2. Pre-commit hook only — same check, but not enforced for every contributor.
3. Generate plugin services from `plugins/` — overkill now (see non-goals).
4. Docs/checklist only — failed twice already; humans forget.

## Decisions

- Prod-only postgres tuning (with its measurement comments) ports verbatim
  into `docker-compose.dev.yml`; it applies to dev too (harmless: the grace
  period is a ceiling, and SIGINT shutdown is fast when idle).
- Hand-written comments in the prod file are dropped on regeneration — they
  live in the dev compose (the prod file's header already says "do not edit by
  hand"). Comments that existed ONLY in the prod file are ported to dev first
  (the `UNM_CHOWN_PATHS` rationale).
- `api`'s `extra_hosts: host.docker.internal:host-gateway` (added to dev in
  `a3125ec`, never regenerated into prod) flows to prod with the sync —
  additive, low risk.
- The gate runs as its own `compose-sync` CI job (parallel, self-explanatory
  failures), not inside the api job.

## What's left / follow-ups

- Deployment side: if the NAS runs nut/HA from a hand-edited compose, switch
  it to the repo file after this sync — otherwise the drift re-creates on the
  host.
- Optional local convenience: a `make check-compose` target or pre-commit hook
  wrapping `node scripts/check-compose-sync.cjs`.