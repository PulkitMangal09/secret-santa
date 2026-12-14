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

/* in-memory Redis with the commands the api uses */
export const store = new Map();
const live = (k) => { const e = store.get(k); if (e && e.exp && e.exp < Date.now()) { store.delete(k); return undefined; } return e; };
const coll = (k, Make) => { let e = live(k); if (!e) { e = { v: new Make(), exp: null }; store.set(k, e); } return e; };
function exec([cmd, ...a]) {
  switch (cmd.toUpperCase()) {
    case 'GET': return live(a[0])?.v ?? null;
    case 'SET': {
      const [k, v, ...o] = a; const old = live(k); let exp = null;
      for (let i = 0; i < o.length; i++) {
        const f = o[i].toUpperCase();
        if (f === 'EX') exp = Date.now() + Number(o[++i]) * 1000;
        if (f === 'KEEPTTL') exp = old?.exp ?? null;
      }
      store.set(k, { v, exp }); return 'OK';
    }
    case 'DEL': return a.filter((k) => store.delete(k)).length;
    case 'INCR': { const e = live(a[0]); const v = (e ? Number(e.v) : 0) + 1; store.set(a[0], { v: String(v), exp: e?.exp ?? null }); return v; }
    case 'EXPIRE': { const e = live(a[0]); if (!e) return 0; e.exp = Date.now() + Number(a[1]) * 1000; return 1; }
    case 'SADD': { const e = coll(a[0], Set); let n = 0; for (const m of a.slice(1)) if (!e.v.has(m)) { e.v.add(m); n++; } return n; }
    case 'SREM': { const e = live(a[0]); return e ? a.slice(1).filter((m) => e.v.delete(m)).length : 0; }
    case 'SMEMBERS': return [...(live(a[0])?.v ?? [])];
    case 'HSET': { coll(a[0], Map).v.set(a[1], a[2]); return 1; }
    case 'HSETNX': { const e = coll(a[0], Map); if (e.v.has(a[1])) return 0; e.v.set(a[1], a[2]); return 1; }
    case 'HGET': return live(a[0])?.v.get(a[1]) ?? null;
    case 'HGETALL': return [...(live(a[0])?.v ?? [])].flat();
    default: throw new Error('dev store: unsupported ' + cmd);
  }
}
lib.db.call = async (c) => exec(c);
lib.db.many = async (cs) => cs.map(exec);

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
  if (url.pathname === '/' || url.pathname === '/index.html') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8'); return res.end(fs.readFileSync(path.join(root, 'index.html')));
  }
  res.statusCode = 404; res.end('Not found');
});

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  server.listen(PORT, '127.0.0.1', () => console.log(`dev server on http://localhost:${PORT}`));
}
