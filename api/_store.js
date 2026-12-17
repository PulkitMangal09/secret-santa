// Storage: Supabase (Postgres) through its REST API, using the server-only secret key.
// Every operation lives on `store`, so local tests can swap in an in-memory version.

const URL_ = () => (process.env.SUPABASE_URL || process.env.NEXT_PUBLIC_SUPABASE_URL || '').replace(/\/$/, '');
const KEY = () => process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || '';

class StoreDown extends Error { constructor() { super('Storage is not set up yet.'); this.status = 503; } }

async function rest(method, path, body, prefer) {
  if (!URL_() || !KEY()) throw new StoreDown();
  const headers = { apikey: KEY(), 'Content-Type': 'application/json' };
  if (KEY().startsWith('eyJ')) headers.Authorization = `Bearer ${KEY()}`; // legacy JWT service_role key
  if (prefer) headers.Prefer = prefer;
  const r = await fetch(`${URL_()}/rest/v1/${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  if (!r.ok) throw new Error(`Storage error ${r.status}: ${text.slice(0, 300)}`);
  return text ? JSON.parse(text) : null;
}
const rpc = (fn, args) => rest('POST', 'rpc/' + fn, args);

export const store = {
  // true while under the limit
  hit: (key, max, windowSec) => rpc('rl_hit', { p_key: key, p_max: max, p_window: windowSec }),

  saveOtp: (emailKey, hash, ttlSec) => rest('POST', 'otp_codes',
    { email_key: emailKey, hash, tries: 0, expires_at: new Date(Date.now() + ttlSec * 1000).toISOString() },
    'resolution=merge-duplicates,return=minimal'),

  // 'ok' | 'expired' | 'locked' | 'wrong' | 'wrong_last'
  checkOtp: (emailKey, hash, maxTries) => rpc('otp_check', { p_key: emailKey, p_hash: hash, p_max: maxTries }),

  // matches: [{ k: email_key, s: sealed }]
  createEvent: (event, orgKey, matches, ttlSec) => rpc('create_event', {
    p_id: event.id, p_org_key: orgKey, p_data: event,
    p_expires: new Date(Date.now() + ttlSec * 1000).toISOString(), p_matches: matches,
  }),

  getEvent: async (id) => {
    const rows = await rest('GET', `events?id=eq.${encodeURIComponent(id)}&expires_at=gt.${encodeURIComponent(new Date().toISOString())}&select=data`);
    return rows && rows[0] ? rows[0].data : null;
  },

  // { organized: [{id, data, created, seen:[email_key]}], joined: [{id, data, created}] }
  listFor: (emailKey) => rpc('list_for', { p_key: emailKey }),

  // sealed match for this person (and marks it opened), or null
  reveal: async (eventId, emailKey) => {
    const r = await rpc('reveal_match', { p_event: eventId, p_key: emailKey });
    return r || null;
  },

  // the sealed match without marking it opened (used when sending "gift ready" notes)
  getMatch: async (eventId, emailKey) => {
    const rows = await rest('GET', `matches?event_id=eq.${encodeURIComponent(eventId)}&email_key=eq.${encodeURIComponent(emailKey)}&select=sealed`);
    return rows && rows[0] ? rows[0].sealed : null;
  },
  // "gift ready" chain: true only the first time; tokenHash is the HMAC of the link secret
  markReady: (eventId, emailKey, tokenHash) => rpc('mark_ready', { p_event: eventId, p_key: emailKey, p_token: tokenHash }),
  unmarkReady: (eventId, emailKey) => rpc('unmark_ready', { p_event: eventId, p_key: emailKey }),
  // email keys of everyone in this exchange who has marked their gift ready
  readyKeys: async (eventId) => {
    const rows = await rest('GET', `matches?event_id=eq.${encodeURIComponent(eventId)}&ready_at=not.is.null&select=email_key`);
    return (rows || []).map((r) => r.email_key);
  },
  // { ready_at, ready, total }
  matchStatus: (eventId, emailKey) => rpc('match_status', { p_event: eventId, p_key: emailKey }),
  // { event_id, sealed, thanked_at } or null
  giftByToken: (tokenHash) => rpc('gift_by_token', { p_token: tokenHash }),
  setThanked: (tokenHash, on) => rpc('set_thanked', { p_token: tokenHash, p_on: on }),

  deleteEvent: (id) => rest('DELETE', `events?id=eq.${encodeURIComponent(id)}`, undefined, 'return=minimal'),
};
