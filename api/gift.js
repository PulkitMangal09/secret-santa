// The giftee's side of the "gift ready" chain, reached through the private link in their email.
// Nothing here ever returns who the Santa is.
//   GET  ?t=token                         -> { name, event, date, passed, thanked }
//   POST { t, action: 'thanks', note }    -> emails the Santa a thank-you (once)
//   POST { t, action: 'pass' }            -> tells the giftee's own giftee their gift is ready (once)
import { handle, body, HttpError, store, ek, unseal, limit, ipOf, giftTokenHash, validGiftToken } from './_lib.js';
import { loadEvent } from './_events.js';
import { sendReady, sendThanks, personNamed } from './_gift.js';

const clean = (s, max) => String(s ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().replace(/\s+/g, ' ').slice(0, max);

async function open(t) {
  if (!validGiftToken(t)) throw new HttpError(404, 'This link doesn\u2019t look right. Open it from your email again.');
  const hash = giftTokenHash(t);
  const g = await store.giftByToken(hash);
  if (!g) throw new HttpError(404, 'This link has expired, or the exchange was deleted.');
  const ev = await loadEvent(g.event_id);
  const { g: santaName, r: name } = JSON.parse(unseal(g.sealed));
  const me = personNamed(ev, name);
  if (!me) throw new HttpError(404, 'This link has expired, or the exchange was deleted.');
  return { ev, hash, santaName, me, thanked: !!g.thanked_at };
}

export default handle({
  GET: async (req, res) => {
    if (!(await limit('gift:' + ipOf(req), 120, 3600))) throw new HttpError(429, 'Too many tries. Try again in an hour.');
    const { ev, me, thanked } = await open(req.query?.t);
    const st = await store.matchStatus(ev.id, ek(me.email));
    res.json({ name: me.name, event: ev.name, date: ev.date || '', passed: !!st?.ready_at, thanked });
  },

  POST: async (req, res) => {
    const b = body(req);
    if (!(await limit('gift:' + ipOf(req), 120, 3600))) throw new HttpError(429, 'Too many tries. Try again in an hour.');
    const { ev, hash, santaName, me } = await open(b.t);
    if (!(await limit('gift-act:' + hash.slice(0, 24), 10, 3600))) throw new HttpError(429, 'Too many tries. Try again in an hour.');
    if (b.action === 'thanks') {
      if (!(await sendThanks(ev, hash, santaName, me.name, clean(b.note, 200)))) throw new HttpError(409, 'You\u2019ve already said thanks.');
      return res.json({ ok: true });
    }
    if (b.action === 'pass') {
      if (!(await sendReady(ev, me.email))) throw new HttpError(409, 'You\u2019ve already passed it on.');
      return res.json({ ok: true });
    }
    throw new HttpError(400, 'Unknown action.');
  },
});
