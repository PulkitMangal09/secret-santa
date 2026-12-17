// Organiser sends a reminder to every Santa who hasn't marked their gift ready yet. The email
// comes from "Secret Santa" with no sender name and no reply-to, so it reads as a note from the
// site, not from the organiser.
//   POST { id } -> { ok, sent, skipped }
import { handle, body, HttpError, store, requireUser, ek, limit, mail } from './_lib.js';
import { loadEvent } from './_events.js';
import { reminderMessage } from './_gift.js';

export default handle({
  POST: async (req, res) => {
    const me = requireUser(req);
    const e = await loadEvent(body(req).id);
    if (e.org !== me) throw new HttpError(403, 'Only the organiser can send reminders.');
    const ready = new Set(await store.readyKeys(e.id));
    const due = e.people.filter((p) => !ready.has(ek(p.email)));
    if (!due.length) return res.json({ ok: true, sent: 0, skipped: e.people.length });
    if (!(await limit('remind:' + e.id, 2, 86400)))
      throw new HttpError(429, 'Reminders already went out for this exchange today. Try again tomorrow.');
    try { await mail.send(due.map((p) => reminderMessage(e, p))); }
    catch (err) { console.error(err); throw new HttpError(502, 'We couldn\u2019t send the reminders just now. Try again in a minute.'); }
    res.json({ ok: true, sent: due.length, skipped: e.people.length - due.length });
  },
});
