# WireGuard tunnel diagnostics — implementation plan

Design: `docs/superpowers/specs/2026-12-13-wireguard-diagnostics-design.md`
Branch: `feat/wireguard-diagnostics` (off main @ `03cb35d`)

## Task 1 — pure mapper + action + tests

**Files**
- NEW `plugins/opnsense/src/actions/wireguardDiagnostics.ts` — types +
  `buildWgDiagnostics(inputs)` (pure, no HTTP) + `extractShowRows(data)` helper
  (searchRecordsetBase envelope → rows[] | null).
- NEW `plugins/opnsense/src/actions/wireguardDiagnostics.test.ts` — mapper unit
  tests (fixtures from the design doc's firmware contract) + action tests with a
  stubbed client.
- EDIT `plugins/opnsense/src/actions/wireguard.ts` — append the
  `wireguard.tunnel.diagnose` descriptor to `wireguardActions` (four parallel
  reads via existing client functions; fatal on `service/show` failure with
  truncated-body diagnostic; degrade-with-findings on the other three).

**Verdicts**: healthy / stale / no-handshake / not-running / disabled /
unconfigured (design doc table). 300 s stale threshold mirrors firmware.

**Tests (minimum)**
1. happy path: 2 healthy + 1 stale + 1 no-handshake + 1 not-running + 1 disabled
   → exact verdicts, summary counts, findings lines.
2. multi-server peer (2 runtime rows, best wins) → verdict healthy, both rows listed.
3. drift: runtime row with unknown pubkey → `unconfigured` entry + finding.
4. degraded: peers read failed → runtime-only mode + finding; status failed →
   `service.status === null` + finding; servers failed → uuid-only notes.
5. fatal: `service/show` transport failure → `{success: false, error}` with body
   diagnostic; rows extraction failure (bad envelope) → fatal.
6. tolerant keys: underscore variants, string transfers, missing keys → null + note.
7. empty rows + running service → all enabled peers not-running + service-level
   finding.
8. handshake age boundary: 300 → healthy, 301 → stale.

**Commit**: `feat(opnsense): add wireguard.tunnel.diagnose — configured/runtime join with per-peer verdicts`

## Task 2 — docs + gates

**Files**
- EDIT `plugins/opnsense/docs/README.md` — action table entry + a short
  "WireGuard tunnel diagnostics" paragraph (what it joins, verdict vocabulary,
  degradation semantics, relation to `tunnel.verify` and the diagnostics types).
- Gate runs: plugin `npm run build`; plugin `npx jest` (full); contract suite
  `node packages/plugin-test-kit/bin/run-all.mjs --only opnsense` (expect
  23✓/0✗/3skip — unchanged).

**Commit**: `docs(opnsense): document wireguard.tunnel.diagnose`

## Out of scope (recorded)

- `docs/PLUGINS.md` capability line — covered by the separate follow-up PR #238
  (diagnostics capability line); the WG action needs no PLUGINS.md change (the
  configuration parenthetical already covers the WG surface).
- Live appliance verification — checklist in the design doc; needs credentials.
- Threshold input, `peer` filter input, WireGuard key handling — future.