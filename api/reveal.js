// The only place a match ever leaves the server: to the signed-in person, and only their own.
//   GET ?id=  -> { event:{name,budget,date,note}, giver, receiver, ready:{at,count,total}|null }
import { handle, HttpError, store, requireUser, ek, unseal } from './_lib.js';
import { loadEvent } from './_events.js';

export default handle({
  GET: async (req, res) => {
    const me = requireUser(req);
    const e = await loadEvent(req.query?.id);
    if (!e.people.some((p) => p.email === me))
      throw new HttpError(403, `${me} isn’t on the list for this exchange. Sign in with the email address your organiser used.`);
    const sealed = await store.reveal(e.id, ek(me));
    if (!sealed) throw new HttpError(404, 'Your match couldn\u2019t be found. Ask your organiser to check the exchange.');
    const { g, r } = JSON.parse(unseal(sealed));
    // "gift ready" status; left out (not an error) if the database hasn't been updated for it yet
    let ready = null;
    try { const st = await store.matchStatus(e.id, ek(me)); if (st) ready = { at: st.ready_at, count: st.ready, total: st.total }; }
    catch (err) { console.error(err); }
    res.json({ event: { name: e.name, budget: e.budget, date: e.date, note: e.note }, giver: g, receiver: r, ready });
  },
});
