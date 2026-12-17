// Local stand-in for Vercel: serves index.html and runs the api/ handlers with
// in-memory storage and captured emails (nothing is sent). For local testing only.
//   node dev/server.js            -> http://localhost:8787
//   GET /__dev/mail?to=<email>    -> the last email captured for that address
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PORT = Number(process.env.PORT || 8787);
process.env.SESSION_SECRET ||= crypto.randomBytes(32).toString('hex');
process.env.ENC_KEY ||= crypto.randomBytes(32).toString('base64');
process.env.SITE_URL ||= `http://localhost:${PORT}`;

const lib = await import(path.join(root, 'api/_lib.js'));

/* in-memory stand-in for the Supabase store (same behaviour as supabase/schema.sql) */
export const mem = { otp: new Map(), rl: new Map(), events: new Map(), matches: new Map(), members: new Set() };
const now = () => Date.now();
Object.assign(lib.store, {
  hit: async (key, max, win) => {
    let r = mem.rl.get(key);
    if (!r || r.reset < now()) r = { count: 0, reset: now() + win * 1000 };
    r.count++; mem.rl.set(key, r); return r.count <= max;
  },
  saveOtp: async (k, hash, ttl) => { mem.otp.set(k, { hash, tries: 0, exp: now() + ttl * 1000 }); },
  checkOtp: async (k, hash, max) => {
    const r = mem.otp.get(k);
    if (!r || r.exp < now()) { mem.otp.delete(k); return 'expired'; }
    if (r.tries >= max) { mem.otp.delete(k); return 'locked'; }
    if (r.hash === hash) { mem.otp.delete(k); return 'ok'; }
    r.tries++; return r.tries >= max ? 'wrong_last' : 'wrong';
  },
  createEvent: async (event, orgKey, matches, ttl) => {
    mem.events.set(event.id, { data: JSON.parse(JSON.stringify(event)), org: orgKey, created: new Date().toISOString(), exp: now() + ttl * 1000 });
    for (const m of matches) { mem.matches.set(event.id + '|' + m.k, { s: m.s, seen: null }); mem.members.add(m.k + '|' + event.id); }
  },
  getEvent: async (id) => { const e = mem.events.get(id); return e && e.exp > now() ? e.data : null; },
  listFor: async (k) => {
    const seenOf = (id) => [...mem.matches].filter(([key, m]) => key.startsWith(id + '|') && m.seen).map(([key]) => key.split('|')[1]);
    return {
      organized: [...mem.events].filter(([, e]) => e.org === k).map(([id, e]) => ({ id, data: e.data, created: e.created, seen: seenOf(id) })),
      joined: [...mem.members].filter((x) => x.startsWith(k + '|')).map((x) => x.split('|')[1])
        .filter((id) => mem.events.has(id)).map((id) => ({ id, data: mem.events.get(id).data, created: mem.events.get(id).created })),
    };
  },
  reveal: async (id, k) => { const m = mem.matches.get(id + '|' + k); if (!m) return null; m.seen ??= now(); return m.s; },
  getMatch: async (id, k) => mem.matches.get(id + '|' + k)?.s ?? null,
  markReady: async (id, k, token) => { const m = mem.matches.get(id + '|' + k); if (!m || m.ready) return false; m.ready = new Date().toISOString(); m.token = token; return true; },
  unmarkReady: async (id, k) => { const m = mem.matches.get(id + '|' + k); if (m) { m.ready = null; m.token = null; } },
  readyKeys: async (id) => [...mem.matches].filter(([key, m]) => key.startsWith(id + '|') && m.ready).map(([key]) => key.split('|')[1]),
  matchStatus: async (id, k) => {
    const all = [...mem.matches].filter(([key]) => key.startsWith(id + '|')).map(([, m]) => m);
    return { ready_at: mem.matches.get(id + '|' + k)?.ready ?? null, ready: all.filter((m) => m.ready).length, total: all.length };
  },
  giftByToken: async (token) => {
    for (const [key, m] of mem.matches) {
      const id = key.split('|')[0], e = mem.events.get(id);
      if (m.token === token && e && e.exp > now()) return { event_id: id, sealed: m.s, thanked_at: m.thanked ?? null };
    }
    return null;
  },
  setThanked: async (token, on) => {
    for (const m of mem.matches.values()) if (m.token === token) {
      if (!!m.thanked === on) return false; m.thanked = on ? new Date().toISOString() : null; return true;
    }
    return false;
  },
  deleteEvent: async (id) => {
    mem.events.delete(id);
    for (const key of [...mem.matches.keys()]) if (key.startsWith(id + '|')) mem.matches.delete(key);
    for (const key of [...mem.members]) if (key.endsWith('|' + id)) mem.members.delete(key);
  },
});

export const outbox = [];
lib.mail.send = async (msgs) => { for (const m of msgs) { outbox.push(m); console.log(`[email captured] to ${m.to}: ${m.subject}`); } };

/* Vercel-style req/res */
async function runApi(name, req, res, url) {
  const file = path.join(root, 'api', name + '.js');
  if (!/^[a-z]+$/.test(name) || !fs.existsSync(file)) { res.statusCode = 404; return res.end('{}'); }
  let raw = ''; for await (const c of req) raw += c;
  try { req.body = raw ? JSON.parse(raw) : {}; } catch { req.body = {}; }
  req.query = Object.fromEntries(url.searchParams);
  res.status = (n) => { res.statusCode = n; return res; };
  res.json = (o) => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); return res; };
  const mod = await import(file);
  await mod.default(req, res);
}

export const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  if (url.pathname.startsWith('/api/')) return runApi(url.pathname.slice(5), req, res, url);
  if (url.pathname === '/__dev/mail') {
    const m = [...outbox].reverse().find((x) => x.to === url.searchParams.get('to'));
    res.setHeader('Content-Type', 'application/json'); return res.end(JSON.stringify(m || null));
  }
  if (url.pathname === '/' || url.pathname === '/index.html' || url.pathname === '/gift.html') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.end(fs.readFileSync(path.join(root, url.pathname === '/gift.html' ? 'gift.html' : 'index.html')));
  }
  res.statusCode = 404; res.end('Not found');
});

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  server.listen(PORT, '127.0.0.1', () => console.log(`dev server on http://localhost:${PORT}`));
}
