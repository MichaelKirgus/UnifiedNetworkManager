import { Router, Response, Request } from 'express';
import * as crypto from 'crypto';
import { eq, desc } from 'drizzle-orm';
import { db } from '../db';
import { wifiCertInvites, wifiClientCerts, notificationChannels } from '../db/schema';
import { requireAuth, requirePermission, require2FA } from '../auth/middleware';
import { createInviteTokenBundle, decryptInviteToken } from '../ca/inviteTokens';
import { recordCaAudit } from '../ca/audit';
import { deliverCustomMessage } from '../notificationDispatch';
import { getEffectiveSettingValue } from '../systemSettings';
import { ENROLLMENT_ROUTE_PREFIX } from './publicEnrollment';

/**
 * EAP-TLS enrollment invites (F3, admin side) — single-use links that let an
 * end user download their PRE-ENROLLED WiFi certificate from the public
 * portal (the portal routes land in routes/publicEnrollment.ts).
 *
 *   POST   /ca/wifi-cert-invites           -> mint an invite (token returned ONCE)
 *   GET    /ca/wifi-cert-invites           -> list with computed status
 *   GET    /ca/wifi-cert-invites/:id/link  -> re-show a pending link (fresh 2FA)
 *   POST   /ca/wifi-cert-invites/:id/resend-> re-email the link via the channel
 *   POST   /ca/wifi-cert-invites/:id/revoke-> block redemption (cert untouched)
 *
 * Invite creation is NOT a cert mutation — it mirrors client-cert-templates
 * (pure metadata, direct ca:manage route, no plan workflow) so the raw token
 * never lands in plan_steps.result. It IS delivery-enabling, so every
 * mutation writes a ca_security_audit row. The certificate itself must exist
 * beforehand (normal ca.client-cert.enroll plan, 2FA-gated); this router only
 * binds a link to an existing serial.
 */

const router = Router();

const SERIAL_RE = /^[0-9a-fA-F]{1,64}$/;
const DEFAULT_TTL_HOURS = 72;
const MIN_TTL_HOURS = 1;
const MAX_TTL_HOURS = 720;
const MAX_NAME_LEN = 120;

/**
 * Strips trailing '/' characters. Deliberately NOT a regex: `/\/+$/` against
 * attacker-influenced input (the Origin header) backtracks quadratically —
 * CodeQL js/polynomial-redos. This loop is linear.
 */
function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') end--;
  return value.slice(0, end);
}

/**
 * Linear-time email shape check for contactEmail. Replaces the old
 * `/^[^\s@]+@[^\s@]+\.[^\s@]+$/` regex, whose quantified character classes
 * backtrack polynomially on hostile input (CodeQL js/polynomial-redos).
 * Rules: no whitespace/control chars anywhere, exactly one '@', non-empty
 * local part, domain of at least 2 chars containing a '.' that is neither
 * the first nor the last character.
 */
function isValidContactEmail(value: string): boolean {
  if (/\s/.test(value)) return false; // whitespace anywhere — single char class, linear, no quantifiers
  const at = value.indexOf('@');
  if (at <= 0 || at !== value.lastIndexOf('@')) return false; // exactly one '@', non-empty local part
  const domain = value.slice(at + 1);
  if (domain.length < 2 || domain[0] === '.' || domain[domain.length - 1] === '.') return false;
  return domain.includes('.');
}

type WifiCertInviteRow = typeof wifiCertInvites.$inferSelect;

/** pending + past expiresAt reads as 'expired' everywhere (stored status untouched). */
function effectiveStatus(row: WifiCertInviteRow): string {
  if (row.status === 'pending' && Date.parse(row.expiresAt) < Date.now()) return 'expired';
  return row.status;
}

/** Admin-facing invite shape — explicitly omits tokenHash/tokenEncrypted. */
function toInviteView(row: WifiCertInviteRow) {
  return {
    id: row.id,
    name: row.name,
    serial: row.serial,
    status: effectiveStatus(row),
    createdAt: row.createdAt,
    expiresAt: row.expiresAt,
    redeemedAt: row.redeemedAt,
    redeemedIp: row.redeemedIp,
    redeemedUserAgent: row.redeemedUserAgent,
    revokedAt: row.revokedAt,
    revokedReason: row.revokedReason,
    contactEmail: row.contactEmail,
    contactPhone: row.contactPhone,
    otpEnabled: row.otpEnabled,
    otpTarget: row.otpTarget,
    otpSends: row.otpSends,
    otpAttempts: row.otpAttempts,
    channelId: row.channelId,
    createdBy: row.createdBy,
  };
}

/** Portal-link base: the caEnrollmentPublicBaseUrl setting wins, else Origin, else relative. */
async function inviteBaseUrl(req: Request): Promise<string> {
  try {
    const configured = await getEffectiveSettingValue('caEnrollmentPublicBaseUrl');
    if (typeof configured === 'string' && configured.trim()) {
      return stripTrailingSlashes(configured.trim());
    }
  } catch {
    /* settings unreadable — fall back to Origin */
  }
  const origin = req.get('origin');
  return origin ? stripTrailingSlashes(origin) : '';
}

function actorOf(req: Request): string {
  return req.user?.sub ?? 'unknown';
}

// POST /ca/wifi-cert-invites - mint a single-use enrollment link.
// Body: { serial, name?, contactEmail?, contactPhone?, otpEnabled?, otpTarget?,
//         channelId?, ttlHours? } -> 201 { invite, token, url } (token ONCE).
router.post(
  '/ca/wifi-cert-invites',
  requireAuth,
  requirePermission('ca:manage'),
  async (req, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const serial = String(body.serial ?? '').trim();
    if (!SERIAL_RE.test(serial)) {
      res.status(400).json({ error: 'serial must be a hex string' });
      return;
    }

    // The cert must exist — invites only bind a link to a pre-enrolled serial.
    const certs = await db.query.wifiClientCerts.findMany({ where: eq(wifiClientCerts.serial, serial) });
    if (certs.length === 0) {
      res.status(404).json({ error: `No WiFi client certificate with serial ${serial} — enroll it first` });
      return;
    }
    const cert = certs[0];

    // Link TTL in hours — default 72, allowed 1..720.
    let ttlHours = DEFAULT_TTL_HOURS;
    if (body.ttlHours !== undefined && body.ttlHours !== null) {
      const n = Number(body.ttlHours);
      if (!Number.isInteger(n) || n < MIN_TTL_HOURS || n > MAX_TTL_HOURS) {
        res.status(400).json({ error: `ttlHours must be an integer between ${MIN_TTL_HOURS} and ${MAX_TTL_HOURS}` });
        return;
      }
      ttlHours = n;
    }

    // Optional human label; defaults to the cert CN.
    let name = String(body.name ?? '').trim();
    if (name.length > MAX_NAME_LEN) {
      res.status(400).json({ error: `name must be at most ${MAX_NAME_LEN} characters` });
      return;
    }
    if (!name) name = cert.cn || `invite-${serial.slice(0, 8)}`;

    const contactEmail =
      body.contactEmail === undefined || body.contactEmail === null ? null : String(body.contactEmail).trim();
    if (contactEmail && !isValidContactEmail(contactEmail)) {
      res.status(400).json({ error: 'contactEmail must be a valid email address' });
      return;
    }
    const contactPhone =
      body.contactPhone === undefined || body.contactPhone === null ? null : String(body.contactPhone).trim();

    // OTP second factor — needs somewhere to send the code (no SMS channel exists).
    const otpEnabled = body.otpEnabled === true;
    let otpTarget = body.otpTarget === undefined || body.otpTarget === null ? null : String(body.otpTarget).trim();
    if (otpEnabled) {
      if (!otpTarget) otpTarget = contactEmail;
      if (!otpTarget) {
        res.status(400).json({ error: 'otpEnabled requires otpTarget or contactEmail (no SMS channel exists)' });
        return;
      }
    }

    // Optional notification channel for the invite/OTP mail.
    let channelId: string | null = null;
    if (body.channelId !== undefined && body.channelId !== null && String(body.channelId).trim()) {
      channelId = String(body.channelId).trim();
      const channel = await db.query.notificationChannels.findFirst({
        where: eq(notificationChannels.id, channelId),
      });
      if (!channel) {
        res.status(400).json({ error: `Unknown notification channel ${channelId}` });
        return;
      }
    }

    const bundle = createInviteTokenBundle();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlHours * 3_600_000);
    const row: WifiCertInviteRow = {
      id: crypto.randomUUID(),
      name,
      serial,
      tokenHash: bundle.tokenHash,
      tokenEncrypted: bundle.tokenEncrypted,
      status: 'pending',
      createdAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
      redeemedAt: null,
      redeemedIp: null,
      redeemedUserAgent: null,
      revokedAt: null,
      revokedReason: null,
      contactEmail,
      contactPhone,
      otpEnabled,
      otpTarget,
      otpCodeHash: null,
      otpExpiresAt: null,
      otpLastSentAt: null,
      otpSends: 0,
      otpAttempts: 0,
      channelId,
      createdBy: actorOf(req),
    };
    await db.insert(wifiCertInvites).values(row);

    await recordCaAudit({
      actor: actorOf(req),
      action: 'invite-created',
      targetType: 'invite',
      targetId: row.id,
      detail: { serial, name, ttlHours, otpEnabled, channelId },
      ip: req.ip || null,
      userAgent: req.get('user-agent') ?? null,
    });

    const base = await inviteBaseUrl(req);
    res.status(201).json({ invite: toInviteView(row), token: bundle.token, url: `${base}/v1${ENROLLMENT_ROUTE_PREFIX}/${bundle.token}` });
  }
);

// GET /ca/wifi-cert-invites - all invites, newest first, with computed status
// (pending + past expiresAt reads as 'expired'; token fields never leave).
router.get(
  '/ca/wifi-cert-invites',
  requireAuth,
  requirePermission('ca:read'),
  async (_req, res: Response) => {
    try {
      const rows = await db.query.wifiCertInvites.findMany({ orderBy: desc(wifiCertInvites.createdAt) });
      res.status(200).json({ invites: rows.map(toInviteView) });
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: e.message ?? 'Failed to list enrollment invites' });
    }
  }
);

// GET /ca/wifi-cert-invites/:id/link - re-show a PENDING invite's URL.
// Fresh 2FA (same middleware as the token endpoints): re-showing a link is
// handing out a credential, so it gets the same gate as key downloads.
router.get(
  '/ca/wifi-cert-invites/:id/link',
  requireAuth,
  requirePermission('ca:manage'),
  require2FA,
  async (req, res: Response) => {
    const id = String(req.params.id ?? '').trim();
    try {
      const rows = await db.query.wifiCertInvites.findMany({ where: eq(wifiCertInvites.id, id) });
      if (rows.length === 0) {
        res.status(404).json({ error: `No enrollment invite with id ${id}` });
        return;
      }
      const row = rows[0];
      const status = effectiveStatus(row);
      if (status !== 'pending') {
        res.status(409).json({ error: `Invite is ${status} — only pending invites can be re-shown` });
        return;
      }

      let token: string;
      try {
        token = decryptInviteToken(row.tokenEncrypted);
      } catch {
        res.status(500).json({ error: 'Failed to decrypt the stored invite token' });
        return;
      }

      await recordCaAudit({
        actor: actorOf(req),
        action: 'invite-link-viewed',
        targetType: 'invite',
        targetId: row.id,
        detail: { serial: row.serial },
        ip: req.ip || null,
        userAgent: req.get('user-agent') ?? null,
      });

      const base = await inviteBaseUrl(req);
      res.status(200).json({ invite: toInviteView(row), token, url: `${base}/v1${ENROLLMENT_ROUTE_PREFIX}/${token}` });
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: e.message ?? 'Failed to load the invite link' });
    }
  }
);

// POST /ca/wifi-cert-invites/:id/resend - re-email the link via the invite's
// notification channel (409 when no channel is configured — copy the link).
router.post(
  '/ca/wifi-cert-invites/:id/resend',
  requireAuth,
  requirePermission('ca:manage'),
  async (req, res: Response) => {
    const id = String(req.params.id ?? '').trim();
    try {
      const rows = await db.query.wifiCertInvites.findMany({ where: eq(wifiCertInvites.id, id) });
      if (rows.length === 0) {
        res.status(404).json({ error: `No enrollment invite with id ${id}` });
        return;
      }
      const row = rows[0];
      const status = effectiveStatus(row);
      if (status !== 'pending') {
        res.status(409).json({ error: `Invite is ${status} — only pending invites can be resent` });
        return;
      }
      if (!row.channelId) {
        res.status(409).json({ error: 'No notification channel configured for this invite — copy the link instead' });
        return;
      }

      let token: string;
      try {
        token = decryptInviteToken(row.tokenEncrypted);
      } catch {
        res.status(500).json({ error: 'Failed to decrypt the stored invite token' });
        return;
      }

      const base = await inviteBaseUrl(req);
      const url = `${base}/v1${ENROLLMENT_ROUTE_PREFIX}/${token}`;
      const result = await deliverCustomMessage(row.channelId, {
        title: '[UNM] Your WiFi certificate is ready',
        body:
          `Hello,\n\nYour EAP-TLS certificate enrollment link is ready:\n\n${url}\n\n` +
          `It expires at ${row.expiresAt} and can be used ONCE.\n` +
          `If you did not expect this, ignore the message.\n\n— UnifiedNetworkManager`,
      });
      if (result.error) {
        res.status(502).json({ error: `Failed to send the invite email: ${result.error}` });
        return;
      }

      await recordCaAudit({
        actor: actorOf(req),
        action: 'invite-resent',
        targetType: 'invite',
        targetId: row.id,
        detail: { channelId: row.channelId },
        ip: req.ip || null,
        userAgent: req.get('user-agent') ?? null,
      });

      res.status(200).json({ ok: true });
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: e.message ?? 'Failed to resend the invite' });
    }
  }
);

// POST /ca/wifi-cert-invites/:id/revoke - block redemption. Does NOT revoke
// the certificate itself (that stays a separate, plan-gated action).
router.post(
  '/ca/wifi-cert-invites/:id/revoke',
  requireAuth,
  requirePermission('ca:manage'),
  async (req, res: Response) => {
    const id = String(req.params.id ?? '').trim();
    const body = (req.body ?? {}) as Record<string, unknown>;
    const reason =
      body.reason === undefined || body.reason === null ? null : String(body.reason).trim() || null;
    try {
      const rows = await db.query.wifiCertInvites.findMany({ where: eq(wifiCertInvites.id, id) });
      if (rows.length === 0) {
        res.status(404).json({ error: `No enrollment invite with id ${id}` });
        return;
      }
      const row = rows[0];
      if (row.status === 'revoked') {
        res.status(409).json({ error: 'Invite is already revoked' });
        return;
      }
      if (row.status === 'redeemed') {
        res.status(409).json({ error: 'Invite was already redeemed — nothing to revoke' });
        return;
      }

      await db
        .update(wifiCertInvites)
        .set({ status: 'revoked', revokedAt: new Date().toISOString(), revokedReason: reason })
        .where(eq(wifiCertInvites.id, id));

      await recordCaAudit({
        actor: actorOf(req),
        action: 'invite-revoked',
        targetType: 'invite',
        targetId: id,
        detail: { serial: row.serial, reason },
        ip: req.ip || null,
        userAgent: req.get('user-agent') ?? null,
      });

      res.status(200).json({ ok: true });
    } catch (err) {
      const e = err as { message?: string };
      res.status(500).json({ error: e.message ?? 'Failed to revoke the invite' });
    }
  }
);

export default router;