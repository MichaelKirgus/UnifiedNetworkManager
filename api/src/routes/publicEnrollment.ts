import { Router, Response, Request } from 'express';
import rateLimit from 'express-rate-limit';
import { eq, and } from 'drizzle-orm';
import { db } from '../db';
import { wifiCertInvites, wifiClientCerts } from '../db/schema';
import { hashInviteToken } from '../ca/inviteTokens';
import { recordCaAudit } from '../ca/audit';
import { buildWifiP12 } from '../ca/p12Vault';
import { deliverCustomMessage } from '../notificationDispatch';
import { clientIpKeyGenerator } from '../utils/clientIp';
import {
  OTP_TTL_MS,
  OTP_MAX_SENDS,
  OTP_MAX_ATTEMPTS,
  generateOtpCode,
  hashOtpCode,
  verifyOtpCode,
  checkOtpSendAllowed,
  isOtpAttemptLocked,
} from '../ca/enrollmentOtp';

/**
 * Public EAP-TLS enrollment portal (F3, end-user side) — NO session auth.
 *
 *   GET  /public/enrollment/:token        -> self-contained HTML page
 *   POST /public/enrollment/:token/otp/send -> email a 6-digit code
 *   POST /public/enrollment/:token/redeem   -> verify (+OTP) -> { p12Base64, password, fileName }
 *
 * Mounted BEFORE the OpenApi validator in index.ts (the validator 404s
 * undocumented paths) and behind a dedicated per-IP limiter on top of the
 * general one. Token = 22-char base64url, looked up by sha256 only — the raw
 * token never touches the DB or logs. Unknown/revoked/redeemed tokens all get
 * the SAME generic page (no enumeration); expired gets an explicit message.
 *
 * Full public URL = instance root + /v1 + ENROLLMENT_ROUTE_PREFIX (the api
 * router is mounted at API_PREFIX '/v1' — see index.ts).
 */

const router = Router();

export const ENROLLMENT_ROUTE_PREFIX = '/public/enrollment';

/** Tokens are 22-char base64url (generateInviteToken in ca/inviteTokens.ts). */
const TOKEN_RE = /^[A-Za-z0-9_-]{22}$/;

/** Tight per-IP limiter for the anonymous portal (design: ~30/min). */
const portalLimiter = rateLimit({
  windowMs: 60_000,
  limit: 30,
  keyGenerator: clientIpKeyGenerator(),
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests from this address — wait a minute and try again.' },
});

/** HTML-escape every user-influenced value before it enters the page. */
function esc(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** j***@example.com — audit rows must not carry full addresses. */
function maskEmail(email: string): string {
  const at = email.indexOf('@');
  if (at <= 0) return '***';
  return `${email[0]}***${email.slice(at)}`;
}

function portalHeaders(res: Response): void {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

const PLATFORM_STEPS: Array<{ label: string; steps: string[] }> = [
  {
    label: 'Windows',
    steps: [
      'Double-click the .p12 file and follow the Personal Certificates import wizard.',
      'Enter the password shown on this page when prompted (twice).',
      'Keep "Export this private key" selected; finish the wizard. The cert appears in certmgr.msc → Personal.',
    ],
  },
  {
    label: 'Android',
    steps: [
      'Copy the .p12 file to the phone (e.g. via USB or a shared link).',
      'Settings → Security → Encryption & credentials → Install certificates → VPN and apps.',
      'Pick the .p12 file and enter the password shown on this page.',
    ],
  },
  {
    label: 'iOS',
    steps: [
      'Open the .p12 file on the iPhone/iPad (e.g. from Files or Mail).',
      'Settings → General → VPN & Device Management → import the profile, then enter the password shown on this page.',
      'Trust the UNM CA root under Settings → General → About → Certificate Trust Settings if prompted.',
    ],
  },
  {
    label: 'macOS',
    steps: [
      'Double-click the .p12 file; Keychain Access opens the import wizard.',
      'Enter the password shown on this page when prompted.',
      'The certificate appears under "My Certificates" in Keychain Access.',
    ],
  },
];

function pageShell(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 24px 16px; background: #f4f5f7; color: #16181d; }
  @media (prefers-color-scheme: dark) { body { background: #16181d; color: #e6e8ee; } .card { background: #1f232b !important; } details { border-color: #3a4150 !important; } input { background: #16181d; color: #e6e8ee; border-color: #3a4150 !important; } }
  .card { max-width: 640px; margin: 0 auto; background: #fff; border-radius: 12px; padding: 24px; box-shadow: 0 1px 4px rgba(0,0,0,.12); }
  h1 { font-size: 1.35rem; margin: 0 0 8px; }
  .meta { color: #5a6270; font-size: .9rem; margin-bottom: 16px; }
  details { border: 1px solid #dfe3e8; border-radius: 8px; padding: 10px 14px; margin: 8px 0; }
  summary { cursor: pointer; font-weight: 600; }
  ol { margin: 8px 0 4px; padding-left: 20px; }
  button { background: #2563eb; color: #fff; border: 0; border-radius: 8px; padding: 10px 18px; font-size: 1rem; cursor: pointer; }
  button:disabled { opacity: .5; cursor: default; }
  button.secondary { background: #64748b; }
  input { padding: 9px 12px; border-radius: 8px; border: 1px solid #dfe3e8; font-size: 1rem; }
  #status { margin-top: 12px; font-size: .95rem; min-height: 1.2em; }
  #status.err { color: #dc2626; }
  #pw-block { margin-top: 14px; padding: 12px; border-radius: 8px; background: rgba(37,99,235,.08); display: none; }
  #pw { font-family: ui-monospace, monospace; font-size: 1.05rem; user-select: all; }
  .otp-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin: 12px 0; }
</style>
</head>
<body>
<div class="card">
${body}
</div>
</body>
</html>`;
}

function invalidPage(): string {
  return pageShell(
    'Link no longer valid',
    `  <h1>This link is no longer valid</h1>
  <p class="meta">The enrollment link you opened was already used, revoked, or never existed.</p>
  <p>Please contact your network administrator for a new one.</p>`
);
}

function expiredPage(expiresAt: string): string {
  return pageShell(
    'Link expired',
    `  <h1>This link has expired</h1>
  <p class="meta">It expired at <strong>${esc(expiresAt)}</strong>.</p>
  <p>Please contact your network administrator for a new one.</p>`
  );
}

function pendingPage(row: typeof wifiCertInvites.$inferSelect): string {
  const otpBlock = row.otpEnabled
    ? `  <div class="otp-row">
    <button type="button" class="secondary" id="send-otp">Email me a code</button>
    <input id="otp-code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="6-digit code">
  </div>`
    : '';
  const platformSections = PLATFORM_STEPS.map(
    (p) => `  <details>
    <summary>${esc(p.label)}</summary>
    <ol>${p.steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>
  </details>`
  ).join('\n');

  const body = `  <h1>Your WiFi certificate is ready</h1>
  <p class="meta">For: <strong>${esc(row.name)}</strong> &middot; Link expires: <strong>${esc(row.expiresAt)}</strong> &middot; Works <strong>once</strong></p>
${otpBlock}
  <p><button type="button" id="download-btn">Download certificate (.p12)</button></p>
  <div id="pw-block">Import password: <span id="pw"></span><br><small>Keep this page (or the password) until your device finishes the import.</small></div>
  <div id="status"></div>
  <h2 style="font-size:1.05rem;margin-top:22px;">Install instructions</h2>
${platformSections}
<script>
(function () {
  var statusEl = document.getElementById('status');
  function setStatus(msg, isErr) {
    statusEl.textContent = msg || '';
    statusEl.className = isErr ? 'err' : '';
  }
  function post(path, body) {
    return fetch(window.location.pathname + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {})
    }).then(function (r) {
      return r.json().then(function (j) { return { ok: r.ok, status: r.status, json: j }; });
    });
  }
  var sendBtn = document.getElementById('send-otp');
  if (sendBtn) {
    sendBtn.addEventListener('click', function () {
      sendBtn.disabled = true;
      setStatus('Sending code…');
      post('/otp/send').then(function (r) {
        if (!r.ok) throw new Error(r.json.error || 'Failed to send the code');
        setStatus('Code sent — check your email.');
      }).catch(function (e) {
        setStatus(e.message, true);
      }).finally(function () { sendBtn.disabled = false; });
    });
  }
  document.getElementById('download-btn').addEventListener('click', function () {
    var btn = this;
    btn.disabled = true;
    setStatus('Preparing your certificate…');
    var codeInput = document.getElementById('otp-code');
    var payload = codeInput && codeInput.value ? { code: codeInput.value } : {};
    post('/redeem', payload).then(function (r) {
      if (!r.ok) throw new Error(r.json.error || 'Redemption failed');
      var j = r.json;
      var bin = atob(j.p12Base64);
      var bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      var a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([bytes], { type: 'application/x-pkcs12' }));
      a.download = j.fileName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(a.href);
      document.getElementById('pw').textContent = j.password;
      document.getElementById('pw-block').style.display = 'block';
      setStatus('Downloaded — use the password above when your device asks for it.');
    }).catch(function (e) {
      setStatus(e.message, true);
    }).finally(function () { btn.disabled = false; });
  });
})();
</script>`;
  return pageShell('Your WiFi certificate', body);
}

type InviteRow = typeof wifiCertInvites.$inferSelect;

/** Load the invite by its raw token (sha256 lookup — the raw token is never stored). */
async function findInviteByToken(token: string): Promise<InviteRow | null> {
  const rows = await db.query.wifiCertInvites.findMany({ where: eq(wifiCertInvites.tokenHash, hashInviteToken(token)) });
  return rows.length > 0 ? rows[0] : null;
}

// GET /public/enrollment/:token - the end-user page. 200 pending, 410 expired
// (explicit), 404 for unknown/revoked/redeemed (one generic page, no enumeration).
router.get(`${ENROLLMENT_ROUTE_PREFIX}/:token`, async (req: Request, res: Response) => {
  portalHeaders(res);
  const token = String(req.params.token ?? '');
  if (!TOKEN_RE.test(token)) {
    res.status(404).type('html').send(invalidPage());
    return;
  }
  try {
    const invite = await findInviteByToken(token);
    if (!invite) {
      await recordCaAudit({
        actor: 'portal',
        action: 'redeem-failed',
        targetType: 'invite',
        targetId: 'unknown-token',
        detail: { reason: 'unknown-token' },
        ip: req.ip || null,
        userAgent: req.get('user-agent') ?? null,
      });
      res.status(404).type('html').send(invalidPage());
      return;
    }
    if (invite.status === 'revoked' || invite.status === 'redeemed') {
      res.status(404).type('html').send(invalidPage());
      return;
    }
    if (Date.parse(invite.expiresAt) < Date.now()) {
      res.status(410).type('html').send(expiredPage(invite.expiresAt));
      return;
    }
    res.status(200).type('html').send(pendingPage(invite));
  } catch (err) {
    const e = err as { message?: string };
    console.warn('[portal] page failed:', e.message);
    res.status(500).type('html').send(pageShell('Error', '<h1>Something went wrong</h1><p>Please try again later.</p>'));
  }
});

// POST /public/enrollment/:token/otp/send - email a fresh 6-digit code.
// Caps live in ca/enrollmentOtp.ts: 3 sends (→ invite revoked on breach),
// 60s cooldown between sends, 10-minute code TTL.
router.post(`${ENROLLMENT_ROUTE_PREFIX}/:token/otp/send`, portalLimiter, async (req: Request, res: Response) => {
  portalHeaders(res);
  const token = String(req.params.token ?? '');
  if (!TOKEN_RE.test(token)) {
    res.status(404).json({ error: 'This link is no longer valid.' });
    return;
  }
  try {
    const invite = await findInviteByToken(token);
    if (!invite) {
      res.status(404).json({ error: 'This link is no longer valid.' });
      return;
    }
    if (!invite.otpEnabled) {
      res.status(400).json({ error: 'This invite does not use a one-time code.' });
      return;
    }

    const now = Date.now();
    const gate = checkOtpSendAllowed(invite, now);
    if (!gate.ok) {
      if (gate.reason === 'max-sends') {
        // Breach of the send cap kills the invite (design: otp-abuse).
        await db
          .update(wifiCertInvites)
          .set({ status: 'revoked', revokedAt: new Date(now).toISOString(), revokedReason: 'otp-abuse' })
          .where(eq(wifiCertInvites.id, invite.id));
        await recordCaAudit({
          actor: 'portal',
          action: 'otp-abuse-lock',
          targetType: 'invite',
          targetId: invite.id,
          detail: { reason: 'max-sends', otpSends: invite.otpSends },
          ip: req.ip || null,
          userAgent: req.get('user-agent') ?? null,
        });
        res.status(403).json({ error: 'This link has been disabled — contact your administrator.' });
        return;
      }
      if (gate.reason === 'cooldown') {
        res.status(429).json({ error: 'Please wait a minute before requesting another code.' });
        return;
      }
      if (gate.reason === 'expired') {
        res.status(410).json({ error: 'This link has expired — contact your administrator.' });
        return;
      }
      res.status(404).json({ error: 'This link is no longer valid.' });
      return;
    }

    const target = invite.otpTarget || invite.contactEmail;
    if (!target) {
      res.status(409).json({ error: 'No delivery address is configured for this invite — contact your administrator.' });
      return;
    }
    if (!invite.channelId) {
      res.status(409).json({ error: 'No notification channel is configured — contact your administrator.' });
      return;
    }

    const code = generateOtpCode();
    const delivered = await deliverCustomMessage(invite.channelId, {
      title: '[UNM] Your WiFi enrollment code',
      body:
        `Your one-time code for the WiFi certificate enrollment is:\n\n${code}\n\n` +
        `It expires in 10 minutes. If you did not request this, ignore the message.`,
    });
    if (delivered.error) {
      res.status(502).json({ error: `Failed to send the code: ${delivered.error}` });
      return;
    }

    await db
      .update(wifiCertInvites)
      .set({
        otpCodeHash: hashOtpCode(code),
        otpExpiresAt: new Date(now + OTP_TTL_MS).toISOString(),
        otpLastSentAt: new Date(now).toISOString(),
        otpSends: invite.otpSends + 1,
      })
      .where(eq(wifiCertInvites.id, invite.id));

    await recordCaAudit({
      actor: 'portal',
      action: 'otp-sent',
      targetType: 'invite',
      targetId: invite.id,
      detail: { target: maskEmail(target), send: invite.otpSends + 1 },
      ip: req.ip || null,
      userAgent: req.get('user-agent') ?? null,
    });

    res.status(200).json({ ok: true });
  } catch (err) {
    const e = err as { message?: string };
    console.warn('[portal] otp send failed:', e.message);
    res.status(500).json({ error: 'Failed to send the code — please try again.' });
  }
});

// POST /public/enrollment/:token/redeem - single-use download. Body { code? }.
// Order: validate → cert check → OTP verify → build P12 → ATOMIC claim → serve.
// The claim (UPDATE ... WHERE status='pending' RETURNING id) makes double
// redemptions impossible even under concurrent requests.
router.post(`${ENROLLMENT_ROUTE_PREFIX}/:token/redeem`, portalLimiter, async (req: Request, res: Response) => {
  portalHeaders(res);
  const token = String(req.params.token ?? '');
  const auditBase = {
    actor: 'portal',
    targetType: 'invite' as const,
    ip: req.ip || null,
    userAgent: req.get('user-agent') ?? null,
  };
  if (!TOKEN_RE.test(token)) {
    res.status(404).json({ error: 'This link is no longer valid.' });
    return;
  }
  try {
    const invite = await findInviteByToken(token);
    if (!invite) {
      await recordCaAudit({
        ...auditBase,
        action: 'redeem-failed',
        targetId: 'unknown-token',
        detail: { reason: 'unknown-token' },
      });
      res.status(404).json({ error: 'This link is no longer valid.' });
      return;
    }
    const inviteId = invite.id;
    if (invite.status === 'revoked') {
      res.status(404).json({ error: 'This link is no longer valid.' });
      return;
    }
    if (invite.status === 'redeemed') {
      res.status(409).json({ error: 'This link has already been used.' });
      return;
    }
    if (Date.parse(invite.expiresAt) < Date.now()) {
      res.status(410).json({ error: 'This link has expired — contact your administrator for a new one.' });
      return;
    }

    // The certificate must still be valid (a revoked cert is never handed out).
    const certs = await db.query.wifiClientCerts.findMany({ where: eq(wifiClientCerts.serial, invite.serial) });
    if (certs.length === 0 || certs[0].status === 'revoked') {
      await recordCaAudit({
        ...auditBase,
        action: 'redeem-failed',
        targetId: inviteId,
        detail: { reason: certs.length === 0 ? 'cert-missing' : 'cert-revoked', serial: invite.serial },
      });
      res.status(409).json({ error: 'The certificate for this link was revoked — contact your administrator.' });
      return;
    }
    const cert = certs[0];

    // OTP second factor, when enabled.
    if (invite.otpEnabled) {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const code = body.code === undefined || body.code === null ? '' : String(body.code).trim();
      if (!code) {
        res.status(400).json({ error: 'Enter the code from your email.' });
        return;
      }
      if (!invite.otpCodeHash || !invite.otpExpiresAt || Date.parse(invite.otpExpiresAt) < Date.now()) {
        res.status(400).json({ error: 'Your code has expired — request a new one.' });
        return;
      }
      if (!verifyOtpCode(code, invite.otpCodeHash)) {
        const attempts = invite.otpAttempts + 1;
        await db.update(wifiCertInvites).set({ otpAttempts: attempts }).where(eq(wifiCertInvites.id, inviteId));
        if (isOtpAttemptLocked(attempts)) {
          await db
            .update(wifiCertInvites)
            .set({ status: 'revoked', revokedAt: new Date().toISOString(), revokedReason: 'otp-abuse' })
            .where(eq(wifiCertInvites.id, inviteId));
          await recordCaAudit({
            ...auditBase,
            action: 'otp-abuse-lock',
            targetId: inviteId,
            detail: { reason: 'max-attempts', otpAttempts: attempts },
          });
          res.status(403).json({ error: 'This link has been disabled — contact your administrator.' });
          return;
        }
        await recordCaAudit({
          ...auditBase,
          action: 'otp-verify-failed',
          targetId: inviteId,
          detail: { otpAttempts: attempts },
        });
        res.status(403).json({ error: 'Incorrect code — try again.' });
        return;
      }
    }

    // Build the P12 BEFORE claiming, so a build failure doesn't burn the invite.
    let bundle;
    try {
      bundle = await buildWifiP12({
        id: cert.id,
        name: cert.name,
        certPem: cert.certPem,
        keyEncrypted: cert.keyEncrypted,
        p12PasswordEncrypted: cert.p12PasswordEncrypted,
      });
    } catch (err) {
      const e = err as { message?: string };
      console.warn('[portal] P12 build failed:', e.message);
      res.status(500).json({ error: 'Failed to build the certificate bundle — contact your administrator.' });
      return;
    }

    // Atomic single-use claim.
    const claimed = await db
      .update(wifiCertInvites)
      .set({
        status: 'redeemed',
        redeemedAt: new Date().toISOString(),
        redeemedIp: req.ip || null,
        redeemedUserAgent: req.get('user-agent') ?? null,
      })
      .where(and(eq(wifiCertInvites.id, inviteId), eq(wifiCertInvites.status, 'pending')))
      .returning({ id: wifiCertInvites.id });
    if (claimed.length === 0) {
      res.status(409).json({ error: 'This link has already been used.' });
      return;
    }

    await recordCaAudit({
      ...auditBase,
      action: 'redeem-success',
      targetId: inviteId,
      detail: { serial: invite.serial, cn: cert.cn },
    });

    res.status(200).json({ p12Base64: bundle.p12Base64, password: bundle.password, fileName: `${cert.cn}-eaptls.p12` });
  } catch (err) {
    const e = err as { message?: string };
    console.warn('[portal] redeem failed:', e.message);
    res.status(500).json({ error: 'Redemption failed — please try again later.' });
  }
});

export default router;