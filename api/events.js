// Gift exchanges. The draw happens here, on the server, and matches are stored encrypted.
// No response from this file ever contains who got whom.
//   GET              -> { organized: [...with per-person "opened" status], joined: [...] }
//   POST {name,budget,date,note,people:[{name,email}],pairs:[[a,b]],noSwap} -> draws, emails invites
//   DELETE ?id=      -> organizer deletes the exchange and every match in it
import crypto from 'node:crypto';
import { handle, body, HttpError, pipeline, requireUser, normEmail, validEmail, ek, seal, drawNames,
  limit, mail, TTL } from './_lib.js';
import { inviteMessage, loadEvent } from './_events.js';

const clean = (s, max) => String(s ?? '').trim().replace(/\s+/g, ' ').slice(0, max);

function validate(b) {
  const ev = { name: clean(b.name, 60) || 'Secret Santa', budget: clean(b.budget, 24), date: clean(b.date, 10), note: clean(b.note, 140) };
  if (ev.date && !/^\d{4}-\d{2}-\d{2}$/.test(ev.date)) throw new HttpError(400, 'The exchange date doesn’t look right.');
  const people = Array.isArray(b.people) ? b.people.map((p) => ({ name: clean(p?.name, 40), email: normEmail(p?.email) })) : [];
  if (people.length < 3) throw new HttpError(400, 'Add at least 3 people.');
  if (people.length > 60) throw new HttpError(400, 'A draw can have up to 60 people.');
  const names = new Set(), emails = new Set();
  for (const p of people) {
    if (!p.name) throw new HttpError(400, 'Every person needs a name.');
    if (!validEmail(p.email)) throw new HttpError(400, `${p.name}’s email address doesn’t look right.`);
    if (names.has(p.name.toLowerCase())) throw new HttpError(400, `${p.name} is on the list twice. Add a surname or initial.`);
    if (emails.has(p.email)) throw new HttpError(400, `${p.email} is used for two people. Each person needs their own email.`);
    names.add(p.name.toLowerCase()); emails.add(p.email);
  }
  const known = new Set(people.map((p) => p.name));
  const pairs = (Array.isArray(b.pairs) ? b.pairs : []).filter((x) => Array.isArray(x) && known.has(x[0]) && known.has(x[1]) && x[0] !== x[1]);
  return { ev, people, pairs, noSwap: !!b.noSwap };
}



const hgetallObj = (arr) => { const o = {}; for (let i = 0; i < (arr || []).length; i += 2) o[arr[i]] = arr[i + 1]; return o; };

export default handle({
  GET: async (req, res) => {
    const me = requireUser(req);
    const [orgIds, memIds] = await pipeline([['SMEMBERS', 'org:' + ek(me)], ['SMEMBERS', 'mem:' + ek(me)]]);
    const ids = [...new Set([...(orgIds || []), ...(memIds || [])])];
    const raws = ids.length ? await pipeline(ids.map((id) => ['GET', 'ev:' + id])) : [];
    const evs = Object.fromEntries(ids.map((id, i) => [id, raws[i] && JSON.parse(raws[i])]).filter(([, e]) => e));
    const mine = (orgIds || []).filter((id) => evs[id] && evs[id].org === me);
    const seen = mine.length ? await pipeline(mine.map((id) => ['HGETALL', 'seen:' + id])) : [];
    const organized = mine.map((id, i) => {
      const e = evs[id], s = hgetallObj(seen[i]);
      return { id, name: e.name, budget: e.budget, date: e.date, note: e.note, created: e.created,
        people: e.people.map((p) => ({ name: p.name, email: p.email, opened: !!s[ek(p.email)] })) };
    }).sort((a, b) => b.created - a.created);
    const joined = (memIds || []).filter((id) => evs[id] && evs[id].people.some((p) => p.email === me))
      .map((id) => ({ id, name: evs[id].name, date: evs[id].date, created: evs[id].created })).sort((a, b) => b.created - a.created);
    res.json({ organized, joined });
  },

  POST: async (req, res) => {
    const me = requireUser(req);
    if (!(await limit('create:' + ek(me), 10, 86400))) throw new HttpError(429, 'You’ve made a lot of draws today. Try again tomorrow.');
    const { ev, people, pairs, noSwap } = validate(body(req));
    const result = drawNames(people.map((p) => p.name), pairs, noSwap);
    if (typeof result === 'string') throw new HttpError(400, result);

    const id = crypto.randomBytes(9).toString('base64url');
    const event = { id, ...ev, org: me, created: Date.now(), people };
    const cmds = [['SET', 'ev:' + id, JSON.stringify(event), 'EX', TTL]];
    for (const p of people) cmds.push(['HSET', 'm:' + id, ek(p.email), seal(JSON.stringify({ g: p.name, r: result[p.name] }))]);
    cmds.push(['EXPIRE', 'm:' + id, TTL], ['SADD', 'org:' + ek(me), id], ['EXPIRE', 'org:' + ek(me), TTL]);
    for (const p of people) cmds.push(['SADD', 'mem:' + ek(p.email), id], ['EXPIRE', 'mem:' + ek(p.email), TTL]);
    await pipeline(cmds);

    let emailed = true;
    try { await mail.send(people.map((p) => inviteMessage(ev, p, id, me))); }
    catch (e) { console.error(e); emailed = false; }
    res.status(201).json({ id, emailed });
  },

  DELETE: async (req, res) => {
    const me = requireUser(req);
    const e = await loadEvent(req.query?.id);
    if (e.org !== me) throw new HttpError(403, 'Only the organiser can delete this exchange.');
    const cmds = [['DEL', 'ev:' + e.id], ['DEL', 'm:' + e.id], ['DEL', 'seen:' + e.id], ['SREM', 'org:' + ek(me), e.id]];
    for (const p of e.people) cmds.push(['SREM', 'mem:' + ek(p.email), e.id]);
    await pipeline(cmds);
    res.json({ ok: true });
  },
});
