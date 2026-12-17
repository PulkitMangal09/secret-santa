// End-to-end API tests against the local dev server (in-memory storage, captured email).
//   node dev/test-api.js
import { server, outbox, mem } from './server.js';

const PORT = 8799;
process.env.SITE_URL = `http://localhost:${PORT}`;
await new Promise((r) => server.listen(PORT, '127.0.0.1', r));
const base = `http://localhost:${PORT}`;

let passed = 0, failed = 0;
const check = (name, ok, extra = '') => { ok ? passed++ : failed++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : '  ' + extra}`); };

function client() {
  let cookie = '';
  const call = async (method, p, data) => {
    const r = await fetch(base + p, { method, headers: { 'Content-Type': 'application/json', Cookie: cookie }, body: data ? JSON.stringify(data) : undefined });
    const sc = r.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
    return { status: r.status, body: await r.json().catch(() => null) };
  };
  return { call, setCookie: (c) => { cookie = c; }, get cookie() { return cookie; } };
}
const lastCode = (email) => { const m = [...outbox].reverse().find((x) => x.to === email && /code/.test(x.subject)); return m && m.subject.slice(0, 6); };
async function signIn(email) {
  const c = client();
  await c.call('POST', '/api/auth', { action: 'send', email });
  const r = await c.call('POST', '/api/auth', { action: 'verify', email, code: lastCode(email) });
  if (r.status !== 200) throw new Error('sign-in failed for ' + email + ' ' + JSON.stringify(r.body));
  return c;
}

/* sign-in */
const org = client();
check('signed out at start', (await org.call('GET', '/api/auth')).body.email === null);
check('bad email rejected', (await org.call('POST', '/api/auth', { action: 'send', email: 'nope' })).status === 400);
check('code sent', (await org.call('POST', '/api/auth', { action: 'send', email: 'Organiser@Test.dev ' })).status === 200 && /^\d{6}$/.test(lastCode('organiser@test.dev')));
const code = lastCode('organiser@test.dev');
const wrong = code === '000000' ? '111111' : '000000';
check('wrong code rejected', (await org.call('POST', '/api/auth', { action: 'verify', email: 'organiser@test.dev', code: wrong })).status === 400);
const v = await org.call('POST', '/api/auth', { action: 'verify', email: 'organiser@test.dev', code });
check('right code signs in', v.status === 200 && v.body.email === 'organiser@test.dev' && org.cookie.startsWith('ss_session='));
check('code works only once', (await org.call('POST', '/api/auth', { action: 'verify', email: 'organiser@test.dev', code })).status === 400);
check('session recognised', (await org.call('GET', '/api/auth')).body.email === 'organiser@test.dev');

/* brute force lock */
const bf = client();
await bf.call('POST', '/api/auth', { action: 'send', email: 'victim@test.dev' });
const realCode = lastCode('victim@test.dev');
let lastStatus;
for (let i = 0; i < 5; i++) lastStatus = (await bf.call('POST', '/api/auth', { action: 'verify', email: 'victim@test.dev', code: realCode === '123456' ? '654321' : '123456' })).status;
const after = await bf.call('POST', '/api/auth', { action: 'verify', email: 'victim@test.dev', code: realCode });
check('5 wrong tries lock the code, even the right one fails after', after.status !== 200, `status ${after.status}`);

/* send-code rate limit */
const rl = client(); let codes429 = false;
for (let i = 0; i < 7; i++) if ((await rl.call('POST', '/api/auth', { action: 'send', email: 'spam@test.dev' })).status === 429) codes429 = true;
check('max 5 codes per email per hour', codes429);

/* forged / tampered session */
const forged = client();
forged.setCookie('ss_session=' + Buffer.from(JSON.stringify({ e: 'organiser@test.dev', x: Date.now() + 1e9 })).toString('base64url') + '.fakesig');
check('forged cookie rejected', (await forged.call('GET', '/api/events')).status === 401);
check('signed-out create rejected', (await client().call('POST', '/api/events', {})).status === 401);

/* create exchange */
const people = [
  { name: 'Organiser', email: 'organiser@test.dev' }, { name: 'Asha', email: 'asha@test.dev' },
  { name: 'Ben', email: 'ben@test.dev' }, { name: 'Chen', email: 'chen@test.dev' }, { name: 'Dev', email: 'dev@test.dev' },
];
check('duplicate email rejected', (await org.call('POST', '/api/events', { name: 'X', people: [...people, { name: 'Eve', email: 'asha@test.dev' }] })).status === 400);
check('too few people rejected', (await org.call('POST', '/api/events', { name: 'X', people: people.slice(0, 2) })).status === 400);
const impossible = await org.call('POST', '/api/events', { name: 'X', people: people.slice(0, 3), pairs: [['Organiser', 'Asha']], noSwap: true });
check('impossible rules rejected with message', impossible.status === 400 && /impossible/.test(impossible.body.error));
check('text budget rejected', (await org.call('POST', '/api/events', { name: 'X', budget: 'ee', people })).status === 400);
check('budget with symbols rejected', (await org.call('POST', '/api/events', { name: 'X', budget: '₹1,000', people })).status === 400);
const before = outbox.length;
const made = await org.call('POST', '/api/events', { name: 'Office <b>party</b>', budget: '100000', currency: '₹', date: '2026-12-24', note: 'Wrap it!', people, pairs: [['Asha', 'Ben']], noSwap: true });
const id = made.body?.id;
check('exchange created and drawn', made.status === 201 && /^[A-Za-z0-9_-]{12}$/.test(id) && made.body.emailed === true, JSON.stringify(made.body));
const invites = outbox.slice(before);
check('one invite email per person, with the exchange link', invites.length === 5 && invites.every((m) => m.html.includes(`#e-${id}`)));
check('invite emails contain no match', invites.every((m) => !/buying a gift for|receiver/i.test(m.text)));
check('budget formatted the Indian way', (await org.call('GET', '/api/events')).body.organized[0].budget === '₹1,00,000');
check('organiser name in email is escaped', invites.every((m) => !m.html.includes('<b>party</b>') || m.html.includes('&lt;b&gt;party')));

/* organiser view never contains matches */
const ov = await org.call('GET', '/api/events');
const evView = ov.body.organized.find((e) => e.id === id);
check('organiser sees people and status', evView && evView.people.length === 5 && evView.people.every((p) => p.opened === false));
const keys = JSON.stringify(ov.body).match(/"(\w+)":/g).map((k) => k.slice(1, -2));
check('organiser response has no match fields', !keys.some((k) => /receiver|match|giftee|^r$|^m$/i.test(k)), keys.join(','));
check('storage holds matches only encrypted', [...mem.matches].filter(([k]) => k.startsWith(id + '|')).every(([, m]) => !/Asha|Ben|Chen|Dev|Organiser/.test(m.s)));

/* everyone reveals their own match */
const got = {};
for (const p of people) {
  const c = p.email === 'organiser@test.dev' ? org : await signIn(p.email);
  const r = await c.call('GET', '/api/reveal?id=' + id);
  if (r.status === 200) got[r.body.giver] = r.body.receiver;
  check(`${p.name} sees only their own match`, r.status === 200 && r.body.giver === p.name && Object.keys(r.body).join() === 'event,giver,receiver,ready');
}
const recv = Object.values(got);
check('draw is valid: everyone gives once, receives once, nobody self', new Set(recv).size === 5 && Object.entries(got).every(([g, r]) => g !== r));
check('blocked pair respected', got.Asha !== 'Ben' && got.Ben !== 'Asha');
check('no two people draw each other', Object.entries(got).every(([g, r]) => got[r] !== g));
const ov2 = await org.call('GET', '/api/events');
check('organiser sees everyone has opened', ov2.body.organized.find((e) => e.id === id).people.every((p) => p.opened));

/* outsiders and permissions */
const outsider = await signIn('stranger@test.dev');
const os = await outsider.call('GET', '/api/reveal?id=' + id);
check('person not on the list cannot reveal', os.status === 403);
check('outsider cannot see the exchange', (await outsider.call('GET', '/api/events')).body.organized.length === 0);
const asha = await signIn('asha@test.dev');
check('participant sees it under joined, not organized', (await asha.call('GET', '/api/events')).body.joined.some((e) => e.id === id) && (await asha.call('GET', '/api/events')).body.organized.length === 0);
check('participant cannot delete', (await asha.call('DELETE', '/api/events?id=' + id)).status === 403);
check('participant cannot resend invites', (await asha.call('POST', '/api/invite', { id, email: 'ben@test.dev' })).status === 403);
check('organiser can resend an invite', (await org.call('POST', '/api/invite', { id, email: 'ben@test.dev' })).status === 200);
check('unknown exchange id gives 404', (await asha.call('GET', '/api/reveal?id=AAAAAAAAAAAA')).status === 404);
check('malformed id gives 404', (await asha.call('GET', '/api/reveal?id=../../x')).status === 404);

/* organiser who is not a participant */
const solo = await org.call('POST', '/api/events', { name: 'Kids', people: people.slice(1) });
check('organiser not on list cannot reveal anyone', (await org.call('GET', '/api/reveal?id=' + solo.body.id)).status === 403);

/* "gift ready" chain */
{
  const nameToEmail = (n) => people.find((p) => p.name === n).email;
  const ashaR = await asha.call('GET', '/api/reveal?id=' + id);
  check('reveal starts with nobody ready', ashaR.body.ready && ashaR.body.ready.at === null && ashaR.body.ready.count === 0 && ashaR.body.ready.total === 5, JSON.stringify(ashaR.body.ready));
  const giftee = ashaR.body.receiver, gifteeEmail = nameToEmail(giftee);
  check('signed-out ready rejected', (await client().call('POST', '/api/ready', { id })).status === 401);
  check('outsider cannot mark ready', (await outsider.call('POST', '/api/ready', { id })).status === 403);
  const n0 = outbox.length;
  const rd = await asha.call('POST', '/api/ready', { id });
  const note = outbox.slice(n0).find((m) => m.to === gifteeEmail);
  check('ready emails the giftee once', rd.status === 200 && outbox.length === n0 + 1 && !!note, JSON.stringify(rd.body));
  check('gift-ready email never names the Santa and has no reply-to or sender name',
    note && !/Asha|asha@/.test(note.html + note.text + note.subject) && !note.replyTo && !note.fromName);
  const token = note && (note.html.match(/gift\.html#([A-Za-z0-9_-]{24})/) || [])[1];
  check('gift-ready email links to the story page with a token', !!token);
  check('second ready is refused, no second email', (await asha.call('POST', '/api/ready', { id })).status === 409 && outbox.length === n0 + 1);
  const after = await asha.call('GET', '/api/reveal?id=' + id);
  check('reveal shows ready time and group count', !!after.body.ready.at && after.body.ready.count === 1);

  const anon = client();
  const g = await anon.call('GET', '/api/gift?t=' + token);
  check('gift link shows the giftee name and date, not the Santa', g.status === 200 && g.body.name === giftee && g.body.date === '2026-12-24' && !JSON.stringify(g.body).includes('Asha'), JSON.stringify(g.body));
  check('gift link starts not passed and not thanked', g.body.passed === false && g.body.thanked === false);
  check('bad gift token gives 404', (await anon.call('GET', '/api/gift?t=' + 'A'.repeat(24))).status === 404);
  check('malformed gift token gives 404', (await anon.call('GET', '/api/gift?t=../x')).status === 404);

  const n1 = outbox.length;
  const ty = await anon.call('POST', '/api/gift', { t: token, action: 'thanks', note: '<b>Can\u2019t wait!</b>\n\n' + 'x'.repeat(400) });
  const tyMail = outbox.slice(n1).find((m) => m.to === 'asha@test.dev');
  check('thank-you goes to the Santa', ty.status === 200 && !!tyMail && tyMail.subject.includes(giftee), JSON.stringify(ty.body));
  check('thank-you note is escaped and capped', tyMail && tyMail.html.includes('&lt;b&gt;') && !tyMail.html.includes('<b>Can') && !tyMail.text.includes('x'.repeat(201)));
  check('second thank-you is refused', (await anon.call('POST', '/api/gift', { t: token, action: 'thanks' })).status === 409);

  const gifteeC = await signIn(gifteeEmail);
  const next = (await gifteeC.call('GET', '/api/reveal?id=' + id)).body.receiver;
  const n2 = outbox.length;
  const ps = await anon.call('POST', '/api/gift', { t: token, action: 'pass' });
  const passMail = outbox.slice(n2).find((m) => m.to === nameToEmail(next));
  check('pass it on emails the giftee\u2019s own giftee', ps.status === 200 && !!passMail && !passMail.html.includes(giftee + '<') , JSON.stringify(ps.body));
  check('gift link now shows passed and thanked', (await anon.call('GET', '/api/gift?t=' + token)).body.passed === true);
  check('passing twice is refused', (await anon.call('POST', '/api/gift', { t: token, action: 'pass' })).status === 409);
  check('giftee\u2019s own site button now says already sent', (await gifteeC.call('POST', '/api/ready', { id })).status === 409);
  check('unknown gift action rejected', (await anon.call('POST', '/api/gift', { t: token, action: 'nope' })).status === 400);
}

/* reminders from the site */
{
  const asha = await signIn('asha@test.dev');
  check('non-organiser cannot send reminders', (await asha.call('POST', '/api/remind', { id })).status === 403);
  const n0 = outbox.length;
  const rm = await org.call('POST', '/api/remind', { id });
  const sent = outbox.slice(n0), readyNow = [...mem.matches].filter(([k, m]) => k.startsWith(id + '|') && m.ready).length;
  check('reminder goes only to Santas not yet ready', rm.status === 200 && rm.body.sent === 5 - readyNow && sent.length === 5 - readyNow && !sent.some((m) => m.to === 'asha@test.dev'), JSON.stringify(rm.body));
  check('reminder comes from the site: no organiser name, no reply-to',
    sent.every((m) => !m.fromName && !m.replyTo && !m.html.includes('Organiser<') && m.html.includes(`#e-${id}`) && /ready, tell/.test(m.text)));
  await org.call('POST', '/api/remind', { id });
  check('reminders are rate limited per exchange', (await org.call('POST', '/api/remind', { id })).status === 429);
}

/* delete */
check('organiser deletes exchange', (await org.call('DELETE', '/api/events?id=' + id)).status === 200);
check('deleted exchange cannot be revealed', (await asha.call('GET', '/api/reveal?id=' + id)).status === 404);
check('deleted exchange data removed', !mem.events.has(id) && ![...mem.matches.keys()].some((k) => k.startsWith(id + '|')));

/* logout */
await asha.call('POST', '/api/auth', { action: 'logout' });
check('logout clears the session', (await asha.call('GET', '/api/auth')).body.email === null);

console.log(`\n${passed} passed, ${failed} failed`);
server.close();
process.exit(failed ? 1 : 0);
