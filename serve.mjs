// Serves the game at http://localhost:8080, with optional accounts.
// Only this computer can open it, unless started with: node serve.mjs --lan   (then phones on the same Wi-Fi can too)
// Start: node serve.mjs   Stop: Ctrl+C   Accounts and progress live in the database data/players.db.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { randomBytes, createHash, scrypt, timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { join } from 'node:path';
import { networkInterfaces } from 'node:os';
import { qrSvg, qrTerminal } from './qr.mjs';
import { openDatabase } from './database.mjs';

const root = fileURLToPath(new URL('.', import.meta.url));
const port = Number(process.env.PORT) || 8080, dataDir = process.env.DATA_DIR || join(root, 'data');
const lan = process.argv.includes('--lan');
const ownIPs = () => Object.values(networkInterfaces()).flat().filter(a => a.family === 'IPv4' && !a.internal).map(a => a.address);
const LEVELS = 250, SESSION_DAYS = 30, MAX_TRIES = 10, TRY_WINDOW = 15 * 60e3;
const derive = promisify(scrypt), sha = s => createHash('sha256').update(s).digest('hex');

let db;
try { db = openDatabase(dataDir, LEVELS); } catch (e) { console.error(`Could not open the player database in ${dataDir}, so the server did not start: ${e.message}`); process.exit(1); }

/* ── accounts ── */
const hash = async (password, salt) => (await derive(password, salt, 64)).toString('hex');
const tries = new Map();                            // failed log-ins per name
const blocked = name => { const t = tries.get(name); return !!t && t.until > Date.now() && t.count >= MAX_TRIES; };
function failed(name) {
  if (tries.size > 5000) tries.clear();
  const t = tries.get(name);
  if (t && t.until > Date.now()) t.count++; else tries.set(name, { count: 1, until: Date.now() + TRY_WINDOW });
}
const SHOWN = 20;                                   // places on the leaderboard
const cookieOf = req => /(?:^|;\s*)sid=([\w-]+)/.exec(req.headers.cookie || '')?.[1];
const whoIs = req => { const c = cookieOf(req); return c ? db.whoHas(sha(c)) : undefined; };
function newSession(res) {                          // the browser gets the token, the database only its hash
  const token = randomBytes(32).toString('base64url');
  return { hash: sha(token), expires: Date.now() + SESSION_DAYS * 864e5,
    send: () => res.setHeader('Set-Cookie', `sid=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_DAYS * 86400}`) };
}
const account = u => ({ user: u.name, progress: db.progress(u.id) });
class Refuse extends Error { constructor(status, message) { super(message); this.status = status; } }

const api = {
  'GET /api/me': req => { const u = whoIs(req); return u ? account(u) : { user: null }; },
  'GET /api/leaderboard'(req) {
    const q = new URL(req.url, 'http://x').searchParams.get('level'), level = q === null ? 0 : Number(q);
    if (q !== null && !(Number.isInteger(level) && level >= 1 && level <= LEVELS)) throw new Refuse(400, 'There is no such level.');
    return db.board(level, whoIs(req)?.id, SHOWN);
  },
  async 'POST /api/signup'(req, res, { name, password, progress }) {
    if (typeof name !== 'string' || !/^[A-Za-z0-9_-]{3,20}$/.test(name)) throw new Refuse(400, 'Use 3 to 20 letters, numbers, - or _ for the username.');
    if (typeof password !== 'string' || password.length < 8) throw new Refuse(400, 'Use a password of at least 8 characters.');
    const salt = randomBytes(16).toString('hex'), secret = await hash(password, salt), session = newSession(res);
    const id = db.signUp(name, salt, secret, progress, session.hash, session.expires);
    if (!id) throw new Refuse(409, 'That username is taken.');
    session.send();
    return account({ id, name });
  },
  async 'POST /api/login'(req, res, { name, password, progress }) {
    if (typeof name !== 'string' || typeof password !== 'string' || name.length > 20) throw new Refuse(401, 'Wrong username or password.');
    const key = name.toLowerCase(), u = db.find(name);
    if (blocked(key)) throw new Refuse(429, 'Too many wrong passwords. Try again in 15 minutes.');
    failed(key);                                    // counted first, so parallel guesses are limited too
    const guess = await hash(password, u?.salt || 'nobody');
    if (!u || !timingSafeEqual(Buffer.from(guess), Buffer.from(u.secret))) throw new Refuse(401, 'Wrong username or password.');
    tries.delete(key);
    const session = newSession(res);
    db.logIn(u.id, progress, session.hash, session.expires); session.send();
    return account(u);
  },
  async 'POST /api/logout'(req, res) {
    const c = cookieOf(req);
    if (c) db.logOut(sha(c));
    res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
    return { user: null };
  },
  'POST /api/daily'(req, res, { day, seconds }) {    // with a time it is saved first, for today or yesterday only
    const u = whoIs(req), now = Math.floor(Date.now() / 864e5);
    if (!Number.isInteger(day) || day < 20000 || day > now + 1) throw new Refuse(400, 'There is no such day.');
    if (seconds !== undefined && seconds !== null) {
      if (!u) throw new Refuse(401, 'You are logged out.');
      if (day < now - 1 || !Number.isFinite(seconds) || seconds < 3 || seconds > 36000) throw new Refuse(400, 'This time cannot be saved.');
      db.saveDay(u.id, day, seconds);
    }
    return db.dayBoard(day, u?.id, SHOWN);
  },
  async 'PUT /api/progress'(req, res, { progress }) {
    const u = whoIs(req);
    if (!u) throw new Refuse(401, 'You are logged out.');
    db.saveProgress(u.id, progress);
    return account(u);
  }
};

async function body(req) {
  if (!/^application\/json\b/.test(req.headers['content-type'] || '')) throw new Refuse(415, 'Send JSON.');
  let text = '';
  for await (const part of req) { text += part; if (text.length > 20000) throw new Refuse(413, 'Too much data.'); }
  let v; try { v = JSON.parse(text); } catch { throw new Refuse(400, 'Send valid JSON.'); }
  if (!v || typeof v !== 'object') throw new Refuse(400, 'Send valid JSON.');
  return v;
}

const qrPage = () => `<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Play on your phone</title>
<style>body{margin:0;min-height:100vh;display:grid;place-content:center;justify-items:center;gap:14px;padding:16px;background:#000;color:#f4efe6;font:17px/1.5 "Segoe UI",system-ui,sans-serif;text-align:center}h1{margin:0;font-size:32px;line-height:1.1}p{margin:0;max-width:30em;color:#c9c2b5}svg{width:min(80vw,340px);border-radius:12px;display:block;margin:auto}b{color:#ffc34a;font-size:20px}</style>
<h1>Play on your phone</h1>${lan ? ownIPs().map(ip => `<div>${qrSvg(`http://${ip}:${port}`)}<b>http://${ip}:${port}</b></div>`).join('') + '<p>Join the same Wi-Fi as this computer, then point your phone camera at the code.</p>' : '<p>Phones cannot connect yet. Stop the server and start it with: node serve.mjs --lan</p>'}</html>`;

const hosts = new Set([`localhost:${port}`, `127.0.0.1:${port}`, `[::1]:${port}`]);
createServer(async (req, res) => {
  const send = (status, type, text) => res.writeHead(status, { 'Content-Type': type + '; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY' }).end(text);
  if (!hosts.has(req.headers.host) && !(lan && ownIPs().some(ip => req.headers.host === `${ip}:${port}`))) return send(403, 'text/plain', 'Open the game at http://localhost:' + port);   // blocks other sites posing as localhost
  const path = req.url.split('?')[0];
  try {
    if (path.startsWith('/api/')) {
      const run = Object.hasOwn(api, `${req.method} ${path}`) && api[`${req.method} ${path}`];
      if (!run) throw new Refuse(404, 'Not found');
      return send(200, 'application/json', JSON.stringify(await run(req, res, req.method === 'GET' ? null : await body(req))));
    }
    if (path === '/qr') return send(200, 'text/html', qrPage());
    if (path !== '/' && path !== '/index.html') return send(404, 'text/plain', 'Not found');
    const html = await readFile(join(root, 'index.html'), 'utf8');               // read every time, so a refresh shows the latest edit
    send(200, 'text/html', html.replace('<head>', '<head>\n<meta name="accounts" content="on">'));   // tells the page that accounts work here
  } catch (e) {
    if (!(e instanceof Refuse)) console.error(e);
    send(e.status || 500, 'application/json', JSON.stringify({ error: e instanceof Refuse ? e.message : 'The server had a problem. Try again.' }));
  }
}).on('error', e => {
  console.error(e.code === 'EADDRINUSE' ? `Port ${port} is already in use. Set PORT to another number and try again.` : e.message);
  process.exit(1);
}).listen(port, lan ? '0.0.0.0' : 'localhost', () => {
  console.log(`Escape the Darkness: http://localhost:${port}`);
  if (lan) for (const ip of ownIPs()) console.log(`\nOn your Wi-Fi: http://${ip}:${port}\n${qrTerminal(`http://${ip}:${port}`)}`);
  if (lan) console.log(`\nBigger code to scan: http://localhost:${port}/qr`);
});
