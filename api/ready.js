// A signed-in Santa tells their giftee the gift is ready. The giftee is emailed once, from
// "Secret Santa", with no reply-to, so the Santa stays secret.
//   POST { id } -> { ok, readyAt }   (409 if it was already sent)
import { handle, body, HttpError, store, requireUser, ek, limit } from './_lib.js';
import { loadEvent } from './_events.js';
import { sendReady } from './_gift.js';

export default handle({
  POST: async (req, res) => {
    const me = requireUser(req);
    const e = await loadEvent(body(req).id);
    if (!e.people.some((p) => p.email === me)) throw new HttpError(403, `${me} isn\u2019t on the list for this exchange.`);
    if (!(await limit('ready:' + ek(me), 10, 3600))) throw new HttpError(429, 'Too many tries. Try again in an hour.');
    if (!(await sendReady(e, me))) throw new HttpError(409, 'You\u2019ve already let them know.');
    const st = await store.matchStatus(e.id, ek(me));
    res.json({ ok: true, readyAt: st?.ready_at || new Date().toISOString(), ready: st?.ready, total: st?.total });
  },
});
