// The only place a match ever leaves the server: to the signed-in person, and only their own.
//   GET ?id=  -> { event:{name,budget,date,note}, giver, receiver }
import { handle, HttpError, redis, pipeline, requireUser, ek, unseal, TTL } from './_lib.js';
import { loadEvent } from './_events.js';

export default handle({
  GET: async (req, res) => {
    const me = requireUser(req);
    const e = await loadEvent(req.query?.id);
    if (!e.people.some((p) => p.email === me))
      throw new HttpError(403, `${me} isn’t on the list for this exchange. Sign in with the email address your organiser used.`);
    const sealed = await redis('HGET', 'm:' + e.id, ek(me));
    if (!sealed) throw new HttpError(404, 'Your match couldn’t be found. Ask your organiser to check the exchange.');
    const { g, r } = JSON.parse(unseal(sealed));
    await pipeline([['HSETNX', 'seen:' + e.id, ek(me), Date.now()], ['EXPIRE', 'seen:' + e.id, TTL]]);
    res.json({ event: { name: e.name, budget: e.budget, date: e.date, note: e.note }, giver: g, receiver: r });
  },
});
