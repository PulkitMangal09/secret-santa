// Email one-time-code sign-in.
//   GET                                   -> { email } of the signed-in person, or { email: null }
//   POST { action:'send', email }         -> emails a 6-digit code (valid 10 minutes)
//   POST { action:'verify', email, code } -> sets the session cookie
//   POST { action:'logout' }
import crypto from 'node:crypto';
import { handle, body, HttpError, store, normEmail, validEmail, ek, otpHash, setSession, clearSession,
  sessionEmail, limit, ipOf, mail, emailHtml } from './_lib.js';

const MAX_TRIES = 5;

export default handle({
  GET: async (req, res) => res.json({ email: sessionEmail(req) }),
  POST: async (req, res) => {
    const b = body(req);
    if (b.action === 'logout') { clearSession(res); return res.json({ ok: true }); }

    const email = normEmail(b.email);
    if (!validEmail(email)) throw new HttpError(400, 'Enter a valid email address.');

    if (b.action === 'send') {
      if (!(await limit('ip:' + ek(ipOf(req)), 30, 3600)) || !(await limit('send:' + ek(email), 5, 3600)))
        throw new HttpError(429, 'Too many codes asked for. Try again in an hour.');
      const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
      await store.saveOtp(ek(email), otpHash(email, code), 600);
      await mail.send([{
        to: email,
        subject: `${code} is your Secret Santa code`,
        text: `Your Secret Santa sign-in code is ${code}. It works for 10 minutes. If you didn't ask for it, ignore this email.`,
        html: emailHtml('Your sign-in code \u{1F511}', [
          'Here\u2019s your code from the North Pole:',
          `<span style="display:inline-block;background:#fff1cf;border:2px dashed #f2b84b;border-radius:14px;padding:12px 22px;font-size:36px;font-weight:bold;letter-spacing:8px;color:#c8233c">${code}</span>`,
          'Enter it on the Secret Santa page. It works for 10 minutes.',
          '<span style="color:#6b6360;font-size:14px">If you didn’t ask for this, you can ignore this email.</span>',
        ]),
      }]);
      return res.json({ ok: true });
    }

    if (b.action === 'verify') {
      const code = String(b.code || '').replace(/\D/g, '');
      const result = await store.checkOtp(ek(email), otpHash(email, code.length === 6 ? code : 'invalid'), MAX_TRIES);
      if (result === 'expired') throw new HttpError(400, 'That code has expired. Ask for a new one.');
      if (result === 'locked' || result === 'wrong_last') throw new HttpError(429, 'Too many wrong tries. Ask for a new code.');
      if (result !== 'ok') throw new HttpError(400, 'That code isn’t right. Check the email and try again.');
      setSession(res, email);
      return res.json({ email });
    }
    throw new HttpError(400, 'Unknown action.');
  },
});
