// Shared server helpers: storage, sessions, encryption, email, draw.
import crypto from 'node:crypto';

import { store } from './_store.js';
export { store };

/* ---------- errors and request helpers ---------- */
export class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
// handle({ GET: fn, POST: fn }) -> Vercel handler with JSON errors.
export function handle(routes) {
  return async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const fn = routes[req.method];
      if (!fn) throw new HttpError(405, 'Method not allowed.');
      await fn(req, res);
    } catch (e) {
      const known = e instanceof HttpError || e.status === 503;
      if (!known) console.error(e);
      res.status(known ? e.status : 500).json({ error: known ? e.message : 'Something went wrong. Try again.' });
    }
  };
}
export const body = (req) => (req.body && typeof req.body === 'object' ? req.body : {});

/* ---------- secrets ---------- */
function secret(name) {
  const v = process.env[name];
  if (!v || v.length < 32) throw new HttpError(503, 'Server secrets are not set up yet.');
  return v;
}
const mac = (data) => crypto.createHmac('sha256', secret('SESSION_SECRET')).update(data).digest('base64url');
export const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

/* ---------- emails as keys (never stored raw in key names) ---------- */
export const normEmail = (e) => String(e || '').trim().toLowerCase();
export const validEmail = (e) => e.length <= 254 && /^[^\s@<>,;"]{1,64}@[^\s@<>,;"]+\.[^\s@<>,;"]{2,}$/.test(e);
export const ek = (email) => mac('email:' + email).slice(0, 32);

/* ---------- sessions: signed, HttpOnly cookie ---------- */
const WEEK = 7 * 86400;
export function setSession(res, email) {
  const p = Buffer.from(JSON.stringify({ e: email, x: Date.now() + WEEK * 1000 })).toString('base64url');
  res.setHeader('Set-Cookie', `ss_session=${p}.${mac('sess:' + p)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${WEEK}`);
}
export function clearSession(res) {
  res.setHeader('Set-Cookie', 'ss_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0');
}
export function sessionEmail(req) {
  const m = (req.headers.cookie || '').match(/(?:^|;\s*)ss_session=([^;]+)/);
  if (!m) return null;
  const [p, s] = m[1].split('.');
  if (!p || !s || !same(s, mac('sess:' + p))) return null;
  try { const d = JSON.parse(Buffer.from(p, 'base64url').toString()); return d.x > Date.now() ? d.e : null; } catch { return null; }
}
export function requireUser(req) {
  const e = sessionEmail(req);
  if (!e) throw new HttpError(401, 'Please sign in.');
  return e;
}

/* ---------- "gift ready" links: only an HMAC of the secret is stored ---------- */
export const newGiftToken = () => crypto.randomBytes(18).toString('base64url');
export const giftTokenHash = (t) => mac('gift:' + t);
export const validGiftToken = (t) => /^[A-Za-z0-9_-]{24}$/.test(String(t || ''));

/* ---------- one-time codes ---------- */
export const otpHash = (email, code) => mac('otp:' + email + ':' + code);

/* ---------- encryption of matches at rest (AES-256-GCM) ---------- */
function encKey() {
  const k = Buffer.from(secret('ENC_KEY'), 'base64');
  if (k.length !== 32) throw new HttpError(503, 'Server secrets are not set up yet.');
  return k;
}
export function seal(text) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', encKey(), iv);
  const ct = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
}
export function unseal(b64) {
  const b = Buffer.from(b64, 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', encKey(), b.subarray(0, 12));
  d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
}

/* ---------- rate limits ---------- */
export const limit = (key, max, windowSec) => store.hit(key, max, windowSec);
export const ipOf = (req) => String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown';

/* ---------- email (Resend) ---------- */
export const mail = {
  // Swapped for a capture function in local tests.
  send: async (messages) => {
    const key = process.env.RESEND_API_KEY;
    if (!key) throw new HttpError(503, 'Email is not set up yet.');
    const from = process.env.MAIL_FROM || 'Secret Santa <santa@pulki.in>';
    const r = await fetch('https://api.resend.com/emails/batch', {
      method: 'POST',
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(messages.map(({ fromName, replyTo, ...m }) => {
        const addr = (from.match(/<([^>]+)>/) || [, from])[1];
        const name = String(fromName || '').replace(/["<>\\\r\n,;]/g, '').trim().slice(0, 40);
        return { from: name ? `${name} via Secret Santa <${addr}>` : from, ...(replyTo ? { reply_to: replyTo } : {}), ...m, to: [m.to] };
      })),
    });
    if (!r.ok) throw new Error('Email failed: ' + r.status + ' ' + (await r.text()).slice(0, 300));
  },
};
export const siteUrl = () => process.env.SITE_URL || 'https://santa.pulki.in';
const escHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
// Festive, email-safe layout: tables and inline styles only, one hosted banner picture.
const FONT = "'Trebuchet MS', 'Segoe UI', Arial, Helvetica, sans-serif";
export const pill = (t) => `<span style="display:inline-block;background:#fff1cf;border:1px solid #f2b84b;color:#7a4b00;border-radius:999px;padding:6px 14px;margin:0 6px 8px 0;font-weight:bold;font-size:15px">${t}</span>`;
export function emailHtml(title, lines, button, footer) {
  const stripe = Array.from({ length: 30 }, (_, i) => `<td height="8" style="height:8px;line-height:8px;font-size:0;background:${i % 2 ? '#ffffff' : '#c8233c'}">&nbsp;</td>`).join('');
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#a51d33">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#a51d33" style="background:#a51d33">
<tr><td align="center" style="padding:26px 10px 30px">
<p style="margin:0 0 14px;font-family:${FONT};font-size:18px;letter-spacing:10px;color:#ffd6dc">&#10052; &#10053; &#10052; &#10053; &#10052;</p>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:600px;background:#fffaf2;border-radius:22px;overflow:hidden;border:3px solid #f2b84b">
<tr><td style="padding:0;line-height:0"><img src="${escHtml(siteUrl())}/email/banner.png" width="600" alt="Santa's sleigh and reindeer flying past the moon" style="display:block;width:100%;max-width:600px;height:auto;border:0"></td></tr>
<tr><td style="padding:0"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>${stripe}</tr></table></td></tr>
<tr><td style="padding:28px 30px 10px;font-family:${FONT};color:#2b2320;font-size:16px;line-height:1.6">
<h1 style="margin:0 0 14px;font-size:28px;line-height:1.25;color:#c8233c">${escHtml(title)}</h1>
${lines.map((l) => `<p style="margin:0 0 14px">${l}</p>`).join('\n')}
${button ? `<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:8px 0 10px"><tr><td align="center" bgcolor="#c8233c" style="background:#c8233c;border-radius:999px;border:3px solid #f2b84b">
<a href="${escHtml(button.href)}" style="display:inline-block;padding:14px 30px;font-family:${FONT};font-size:19px;font-weight:bold;color:#ffffff;text-decoration:none">${escHtml(button.text)}</a></td></tr></table>
<p style="margin:0 0 18px;font-size:12px;color:#8a7f78">Or open: <a href="${escHtml(button.href)}" style="color:#8a7f78">${escHtml(button.href)}</a></p>` : ''}
</td></tr>
<tr><td bgcolor="#0f3b2e" style="background:#0f3b2e;padding:18px 30px;font-family:${FONT};color:#e9f2ec;font-size:13px;line-height:1.6">
<p style="margin:0 0 6px;font-size:22px;letter-spacing:4px">&#129420;&#129420;&#129420;&#128759;&#127877;</p>
${footer ? `<p style="margin:0 0 4px">${footer}</p>` : ''}
<p style="margin:0;color:#9fc2b2">Sent from the North Pole by <a href="${escHtml(siteUrl())}" style="color:#f2b84b">Secret Santa</a></p>
</td></tr>
</table>
</td></tr></table>
</body></html>`;
}
export { escHtml };

/* ---------- the draw ---------- */
function shuffle(a) { for (let i = a.length - 1; i > 0; i--) { const j = crypto.randomInt(i + 1); [a[i], a[j]] = [a[j], a[i]]; } return a; }
// blocked: [[a,b],...] blocked both ways. Returns {giver: receiver} or an error string.
export function drawNames(names, blocked, noSwap) {
  const n = names.length;
  if (n < 3) return 'Add at least 3 people.';
  const bad = new Set();
  blocked.forEach(([a, b]) => { bad.add(a + '\u0000' + b); bad.add(b + '\u0000' + a); });
  const ok = (g, r, res) => g !== r && !bad.has(g + '\u0000' + r) && !(noSwap && res[r] === g);
  for (let t = 0; t < 30000; t++) {
    const p = shuffle([...names]); const res = {}; let good = true;
    for (let i = 0; i < n && good; i++) { if (!ok(names[i], p[i], res)) good = false; else res[names[i]] = p[i]; }
    if (good) return res;
  }
  const res = {}, used = new Set(); let steps = 0, capped = false;
  function bt(i) {
    if (i === n) return true; if (++steps > 2e6) { capped = true; return false; }
    const g = names[i];
    for (const r of shuffle([...names])) {
      if (!used.has(r) && ok(g, r, res)) { res[g] = r; used.add(r); if (bt(i + 1)) return true; used.delete(r); delete res[g]; }
    }
    return false;
  }
  if (bt(0)) return res;
  return capped ? 'Couldn’t find a draw with these rules. Try removing a blocked pair.'
    : 'These rules make a draw impossible. Remove a blocked pair' + (noSwap ? ' or untick “No two people draw each other”' : '') + '.';
}

export const TTL = 120 * 86400; // exchange data is deleted 120 days after the draw
