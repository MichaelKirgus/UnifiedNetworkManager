# Delete revoked EAP-TLS client certificates — design

Date: 2026-12-16
Status: approved by request ("Please plan it and implement") — decisions below are the builder's calls, flagged for veto.

## Intent and why

Today a WiFi (EAP-TLS) client cert can only be **revoked**, never deleted. `wifi_client_certs.name` is
UNIQUE, so the natural lifecycle — revoke the old cert for a client, enroll a new one **with the same
name** — dead-ends: the revoked row keeps holding the name forever. The revoked row also keeps the
encrypted private key and P12 password at rest indefinitely.

We want: delete a client cert **only after it is revoked**, gated by a **dedicated permission**, so the
name is freed for re-enrollment and the key material is destroyed.

## Goals

- `DELETE`-equivalent for revoked EAP-TLS client certs through the existing 2FA-gated plan workflow.
- Hard precondition: the cert's status is `revoked` (never deletable while `issued`).
- A new permission, separate from `ca:manage`, gates the action (creation, execute, retry, bulk-execute).
- Deleting frees the cert's `name` for a new enrollment with the same name.
- The deleted cert can **never** authenticate again: its serial stays on the FreeRADIUS per-auth
  enforcement list (`revoked_serials`) and in step-ca's own revocation registry.

## Non-goals

- No bulk-delete action (the ask is singular; the pattern is extensible later if wanted).
- No deletion of expired-but-not-revoked certs (revoked-only, per the requirement).
- No CA-side ("step-ca") cert removal — the CA's revocation registry is permanent by design; UNM
  deletion is about UNM's records + destroying the key material.
- No change to the name-uniqueness rule itself (deletion is the escape hatch, not a relaxation).

## Constraints

- All cert mutations go through the plan workflow (`POST /plans/system` → 2FA-gated execute); there is
  deliberately no direct REST route for cert enroll/revoke, and none for delete either.
- `revoked_serials` is insert-only everywhere (reconciler + no DELETE anywhere); deletion must not
  change that.
- The webapp hand-mirrors API types; the OpenAPI spec is edited with a Python insertion script (the
  patch tool's YAML validation rejects the pre-existing file content).

## Approaches considered

1. **Delete action + dedicated permission (chosen).** Mirrors the existing revoke architecture exactly
   (plan action → domain permission → mutations.ts executor). Frees the name, destroys key material,
   keeps the security invariants.
2. *Relax name uniqueness (partial unique index on non-revoked rows).* Would also fix the re-enrollment
   blocker, but leaves revoked rows (and their encrypted keys) at rest forever, and silently changes a
   documented invariant ("re-enrolling the same name is a new cert, not an overwrite"). Rejected: the
   ask is deletion, and key destruction is a real benefit.
3. *Direct `DELETE /ca/wifi-certs/:serial` route.* Rejected: breaks the established convention that
   every cert mutation is 2FA-gated, auditable and retryable through plans.

## The design

### Permission

`ca:certs:delete` — "Delete revoked EAP-TLS client certificates and their stored private keys
(irreversible; the serial stays revoked for RADIUS authentication)." Added to
`PERMISSION_DESCRIPTIONS` in `api/src/auth/permissions.ts` (admin role picks it up automatically via
`ADMIN_PERMISSIONS`; other roles need explicit assignment — that is the gate).

### Plan action

`ca.client-cert.delete`, step input `{ serial }` — registered in `api/src/plans/systemActions.ts`
(`LOCAL_ACTION_IDS`, `requiredDomainPermission` → `ca:certs:delete`, label "Delete EAP-TLS client
certificate", executor case → `deleteWifiCert`). The existing plumbing re-checks the domain permission
at creation (`POST /plans/system`), execute, retry and bulk-execute — no new gates to write.

### Executor — `deleteWifiCert(serial)` in `api/src/ca/mutations.ts`

1. Validate hex serial (same regex as revoke); look up case-insensitively (`lower(serial) = $1`).
2. Unknown serial → throw `No WiFi client certificate with serial <s>`.
3. `status !== 'revoked'` → throw `Certificate <serial> is not revoked — revoke it before deleting`.
4. One transaction (dedicated pool client, BEGIN/COMMIT/ROLLBACK):
   - `DELETE FROM wifi_client_certs WHERE id = <row>` — frees the name, destroys `keyEncrypted` +
     `p12PasswordEncrypted` + `certPem`.
   - `DELETE FROM ca_certificates WHERE lower(serial) = $1` — the unified-registry mirror rows.
   - `DELETE FROM radius_user_profiles WHERE lower(serial) = $1` — the reply profile is keyed by the
     dead serial and can never match again; report `profileDeleted: boolean`.
   - `UPDATE wifi_cert_invites SET status='revoked', revokedAt=now, revokedReason='certificate deleted'
     WHERE lower(serial) = $1 AND status='pending'` — pending invites would dead-end at redemption;
     redeemed/revoked invites are history and stay. Report `invitesRevoked: number`.
5. **Never touch `revoked_serials`.** The serial stays on the per-auth enforcement list so FreeRADIUS
   keeps rejecting the old cert forever. (The insert-only reconciler has nothing left to re-mirror
   once the registry rows are gone — the existing row simply persists, which is exactly right.)
6. Return `{ serial, name, profileDeleted, invitesRevoked }` → lands in `plan_steps.result` (the audit
   trail, same as revoke/enroll).

### Webapp — Radius page, EAP-TLS client certs table (`webapp/src/pages/Radius.tsx`)

- The Actions column currently renders `null` for revoked rows; it now renders a **Delete** button
  (Trash2 icon) for revoked rows, gated by `can('ca:certs:delete')`. Issued rows keep download+revoke
  (`ca:manage`) unchanged.
- `doDelete(serial, label)` mirrors `doRevoke`: `createAndExecuteSystemPlan('ca.client-cert.delete',
  { serial }, mode)`, reauth-dialog handling for stale 2FA, plan-mode "saved as plan" notice, then
  invalidate the cert list query.
- Confirm dialog text states the consequences: record + private key destroyed permanently; the name
  becomes available for a new enrollment; the serial stays revoked for RADIUS; the reply profile (if
  any) and pending enrollment invites are removed.

### Spec / MCP

- `openapi/unified-network-manager.openapi.yaml`: extend the `intentActionId` description (~line 2765)
  with `ca.client-cert.delete` + `{ serial }` input shape; add a NOTE comment next to the existing
  revoke NOTE (~line 11741). Permissions are a live catalog (`GET /permissions`), so no enum changes.
- MCP needs no code change: `post_plans_system` is generated from the spec and the new action id is
  discoverable through the updated description.

## Tests

- `api/src/ca/mutations.delete.test.ts` (new, pool-mocked SQL-assertion pattern of
  `revokeReconcile.test.ts`): refuses non-revoked; deletes revoked row + registry mirror + profile +
  pending invites; **negative assertion: no statement mentions `revoked_serials`**; unknown serial
  throws; case-insensitive serial match; transaction rollback on mid-way failure.
- `api/src/plans/systemActions.test.ts` (new): `ca.client-cert.delete` is a local-mutation action,
  maps to `ca:certs:delete`, has a label, and `runLocalMutationStep` routes it to `deleteWifiCert`
  (mutations module mocked) with input validation (`serial` required).
- Webapp: new `RadiusWifiCertsPanel.test.tsx` (export `WifiCertsPanel` for tests, same pattern as
  `CaSection`): Delete button appears only on revoked rows and only with `ca:certs:delete`; confirm →
  `createAndExecuteSystemPlan('ca.client-cert.delete', { serial })`; issued rows show no Delete.

## What's left to the builder

Exact SQL binding shapes, transaction client plumbing, the webapp test fixture wiring, and the spec
insertion script mechanics (anchors + `node validate-openapi.cjs` verification).