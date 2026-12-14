// Shared server helpers: storage, sessions, encryption, email, draw.
import crypto from 'node:crypto';

/* ---------- storage (Upstash Redis REST) ---------- */
const R_URL = () => process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const R_TOK = () => process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

async function upstash(path, body) {
  if (!R_URL() || !R_TOK()) throw new HttpError(503, 'Storage is not set up yet.');
  const r = await fetch(R_URL() + path, {
    method: 'POST',
    headers: { Authorization: `Bearer ${R_TOK()}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const j = await r.json();
  if (!r.ok || j.error) throw new Error('Storage error: ' + (j.error || r.status));
  return j;
}
// db.call / db.many can be swapped for an in-memory store in local tests.
export const db = {
  call: async (cmd) => (await upstash('', cmd)).result,
  many: async (cmds) => (await upstash('/pipeline', cmds)).map((x) => { if (x.error) throw new Error(x.error); return x.result; }),
};
export const redis = (...cmd) => db.call(cmd.map(String));
export const pipeline = (cmds) => db.many(cmds.map((c) => c.map(String)));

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
      const known = e instanceof HttpError;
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
export async function limit(key, max, windowSec) {
  const n = await redis('INCR', 'rl:' + key);
  if (n === 1) await redis('EXPIRE', 'rl:' + key, windowSec);
  return n <= max;
}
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
      body: JSON.stringify(messages.map((m) => ({ from, ...m, to: [m.to] }))),
    });
    if (!r.ok) throw new Error('Email failed: ' + r.status + ' ' + (await r.text()).slice(0, 300));
  },
};
export const siteUrl = () => process.env.SITE_URL || 'https://santa.pulki.in';
const escHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export function emailHtml(title, lines, button) {
  return `<div style="font-family:Arial,sans-serif;background:#0b2a21;padding:28px 12px">
<div style="max-width:480px;margin:auto;background:#fffaf2;border-radius:18px;padding:28px;color:#1f1a1a">
<p style="margin:0 0 6px;color:#c8233c;font-weight:bold">Secret Santa</p>
<h1 style="margin:0 0 14px;font-size:24px">${escHtml(title)}</h1>
${lines.map((l) => `<p style="margin:0 0 12px;font-size:16px;line-height:1.5">${l}</p>`).join('')}
${button ? `<p style="margin:20px 0 6px"><a href="${escHtml(button.href)}" style="background:#c8233c;color:#fff;text-decoration:none;padding:12px 22px;border-radius:999px;font-weight:bold;display:inline-block">${escHtml(button.text)}</a></p>` : ''}
</div></div>`;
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
