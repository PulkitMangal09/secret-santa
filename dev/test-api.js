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
  check(`${p.name} sees only their own match`, r.status === 200 && r.body.giver === p.name && Object.keys(r.body).join() === 'event,giver,receiver');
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
