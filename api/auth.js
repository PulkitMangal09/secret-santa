// Email one-time-code sign-in.
//   GET                          -> { email } of the signed-in person, or { email: null }
//   POST { action:'send', email }        -> emails a 6-digit code (valid 10 minutes)
//   POST { action:'verify', email, code } -> sets the session cookie
//   POST { action:'logout' }
import crypto from 'node:crypto';
import { handle, body, HttpError, redis, normEmail, validEmail, ek, otpHash, same, setSession, clearSession,
  sessionEmail, limit, ipOf, mail, emailHtml } from './_lib.js';

const MAX_TRIES = 5;

export default handle({
  GET: async (req, res) => res.json({ email: sessionEmail(req) }),
  POST: async (req, res) => {
    const b = body(req);
    if (b.action === 'logout') { clearSession(res); return res.json({ ok: true }); }

    const email = normEmail(b.email);
    if (!validEmail(email)) throw new HttpError(400, 'Enter a valid email address.');
    const key = 'otp:' + ek(email);

    if (b.action === 'send') {
      if (!(await limit('ip:' + ek(ipOf(req)), 30, 3600)) || !(await limit('send:' + ek(email), 5, 3600)))
        throw new HttpError(429, 'Too many codes asked for. Try again in an hour.');
      const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
      await redis('SET', key, JSON.stringify({ h: otpHash(email, code), t: 0 }), 'EX', 600);
      await mail.send([{
        to: email,
        subject: `${code} is your Secret Santa code`,
        text: `Your Secret Santa sign-in code is ${code}. It works for 10 minutes. If you didn't ask for it, ignore this email.`,
        html: emailHtml('Your sign-in code', [
          `<span style="font-size:34px;font-weight:bold;letter-spacing:6px">${code}</span>`,
          'Enter it on the Secret Santa page. It works for 10 minutes.',
          '<span style="color:#6b6360;font-size:14px">If you didn’t ask for this, you can ignore this email.</span>',
        ]),
      }]);
      return res.json({ ok: true });
    }

    if (b.action === 'verify') {
      const code = String(b.code || '').replace(/\D/g, '');
      const raw = await redis('GET', key);
      if (!raw) throw new HttpError(400, 'That code has expired. Ask for a new one.');
      const o = JSON.parse(raw);
      if (o.t >= MAX_TRIES) { await redis('DEL', key); throw new HttpError(429, 'Too many wrong tries. Ask for a new code.'); }
      if (code.length !== 6 || !same(otpHash(email, code), o.h)) {
        o.t += 1;
        await redis('SET', key, JSON.stringify(o), 'KEEPTTL');
        throw new HttpError(400, o.t >= MAX_TRIES ? 'Too many wrong tries. Ask for a new code.' : 'That code isn’t right. Check the email and try again.');
      }
      await redis('DEL', key);
      setSession(res, email);
      return res.json({ email });
    }
    throw new HttpError(400, 'Unknown action.');
  },
});
