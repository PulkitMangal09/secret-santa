// Organiser re-sends one person's invite email.
//   POST { id, email }
import { handle, body, HttpError, requireUser, normEmail, ek, limit, mail } from './_lib.js';
import { loadEvent, inviteMessage } from './_events.js';

export default handle({
  POST: async (req, res) => {
    const me = requireUser(req);
    const b = body(req);
    const e = await loadEvent(b.id);
    if (e.org !== me) throw new HttpError(403, 'Only the organiser can re-send invites.');
    const person = e.people.find((p) => p.email === normEmail(b.email));
    if (!person) throw new HttpError(404, 'That person isn’t in this exchange.');
    if (!(await limit('invite:' + e.id + ':' + ek(person.email), 3, 3600)))
      throw new HttpError(429, 'That invite was re-sent a few times already. Try again in an hour.');
    await mail.send([inviteMessage(e, person, e.id, me)]);
    res.json({ ok: true });
  },
});
