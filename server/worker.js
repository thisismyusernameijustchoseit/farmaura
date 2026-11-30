// Aura Farm server: Cloudflare Worker (accounts) + Durable Object (live yard) + D1 (database)
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type, authorization', 'access-control-allow-methods': 'GET, POST, OPTIONS' };
const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json', ...CORS } });
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = h => new Uint8Array(h.match(/../g).map(x => parseInt(x, 16)));
const num = (v, lo, hi) => Math.max(lo, Math.min(hi, Number(v) || 0));
const today = (off = 0) => new Date(Date.now() + 8 * 3600e3 - off * 864e5).toISOString().slice(0, 10); // China time

async function hashPw(pw, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: unhex(salt), iterations: 10000, hash: 'SHA-256' }, key, 256));
}
async function sign(env, data) {
  const key = await crypto.subtle.importKey('raw', enc.encode(env.TOKEN_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', key, enc.encode(data)));
}
function same(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
async function makeToken(env, uid) { const body = `${uid}.${Date.now() + 30 * 864e5}`; return `${body}.${await sign(env, body)}`; }
async function userFromToken(env, token) {
  const [uid, exp, sig] = String(token || '').split('.');
  if (!sig || Number(exp) < Date.now() || !same(sig, await sign(env, `${uid}.${exp}`))) return null;
  const u = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(Number(uid)).first();
  return u && !u.banned ? u : null;
}
const bearer = req => (req.headers.get('authorization') || '').replace(/^Bearer /, '');
const isAdminName = (env, name) => !!env.ADMIN_USERNAME && name.toLowerCase() === env.ADMIN_USERNAME.toLowerCase();
function dailyInfo(u) {
  const claimed = u.daily_last === today();
  return { claimed, day: claimed ? u.daily_streak : (u.daily_last === today(1) ? u.daily_streak % 7 + 1 : 1) };
}

async function register(req, env) {
  const { username = '', password = '' } = await req.json().catch(() => ({}));
  if (!/^[A-Za-z0-9_]{3,16}$/.test(username)) return json({ error: 'Username must be 3-16 letters, numbers or _' }, 400);
  if (password.length < 6 || password.length > 64) return json({ error: 'Password must be 6-64 characters' }, 400);
  const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
  const role = isAdminName(env, username) ? 'admin' : 'player';
  try {
    const r = await env.DB.prepare('INSERT INTO users (username, username_lower, pass_hash, salt, role, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(username, username.toLowerCase(), await hashPw(password, salt), salt, role, Date.now()).run();
    return json({ token: await makeToken(env, r.meta.last_row_id) });
  } catch { return json({ error: 'That username is taken' }, 409); }
}
async function login(req, env) {
  const { username = '', password = '' } = await req.json().catch(() => ({}));
  const u = await env.DB.prepare('SELECT * FROM users WHERE username_lower = ?').bind(String(username).toLowerCase()).first();
  if (!u || !same(u.pass_hash, await hashPw(String(password), u.salt))) return json({ error: 'Wrong username or password' }, 401);
  if (u.banned) return json({ error: 'This account has been banned' }, 403);
  if (isAdminName(env, u.username) && u.role !== 'admin') await env.DB.prepare("UPDATE users SET role = 'admin' WHERE id = ?").bind(u.id).run();
  return json({ token: await makeToken(env, u.id) });
}
async function withUser(req, env, fn) {
  const u = await userFromToken(env, bearer(req));
  return u ? fn(u) : json({ error: 'Please log in again' }, 401);
}

export default {
  async fetch(req, env) {
    const { pathname } = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    try {
      if (pathname === '/ws') return env.YARD.get(env.YARD.idFromName('main')).fetch(req);
      if (pathname === '/api/register' && req.method === 'POST') return await register(req, env);
      if (pathname === '/api/login' && req.method === 'POST') return await login(req, env);
      if (pathname === '/api/me') return await withUser(req, env, u => json({ name: u.username, role: u.role, best: u.best, daily: dailyInfo(u) }));
      // scores are saved through the live yard connection, which checks the recess timer
      if (pathname === '/api/daily' && req.method === 'POST') return await withUser(req, env, async u => {
        const d = dailyInfo(u);
        if (d.claimed) return json({ error: 'Already claimed today' }, 409);
        await env.DB.prepare('UPDATE users SET daily_streak = ?, daily_last = ? WHERE id = ?').bind(d.day, today(), u.id).run();
        return json({ claimed: true, day: d.day });
      });
      if (pathname === '/api/leaderboard') {
        const { results } = await env.DB.prepare('SELECT username, best FROM users WHERE banned = 0 AND best > 0 ORDER BY best DESC LIMIT 10').all();
        return json({ top: results });
      }
      return json({ error: 'Not found' }, 404);
    } catch (e) { return json({ error: 'Server error' }, 500); }
  },
};

// One shared yard. Every connected player lives here while they're online.
export class Yard {
  constructor(state, env) { this.env = env; this.players = new Map(); this.scales = {}; this.carry = null; this.announcement = ''; this.runs = new Map(); this.god = null; }
  godInfo() { const g = this.god && this.byUid(this.god); return g ? { id: g.p.uid, name: g.p.name } : null; }
  endGod() {
    if (!this.god) return;
    const id = this.god, g = this.byUid(id), s = this.scales['*'] || { w: 1, h: 1 };
    this.god = null;
    if (this.scales[id]) { delete this.scales[id]; this.all({ t: 'scale', id, ...s }); }
    if (g) { g.p.fx = { laser: false, fly: false }; this.from(g.p, { t: 'fx', id, ...g.p.fx }); }
    this.all({ t: 'god', id: null });
  }
  pub(p) { return { id: p.uid, name: p.name, x: p.x, y: p.y, z: p.z, ry: p.ry, aura: p.aura, lvl: p.lvl, fx: p.fx }; }
  send(ws, m) { try { ws.send(JSON.stringify(m)); } catch {} }
  // send to everyone except one socket; ghost-mode admins are only visible to other admins
  from(p, m, except) { for (const [ws, q] of this.players) if (ws !== except && (!p.ghost || q.role === 'admin')) this.send(ws, m); }
  all(m) { for (const ws of this.players.keys()) this.send(ws, m); }
  find(name) { name = String(name || '').toLowerCase(); for (const [ws, p] of this.players) if (p.name.toLowerCase() === name) return { ws, p }; return null; }
  byUid(uid) { for (const [ws, p] of this.players) if (p.uid === uid) return { ws, p }; return null; }
  // forward a message only to the players listed in `to` (the ones without a direct link)
  relay(ws, p, m, out) {
    if (!Array.isArray(m.to)) return this.from(p, out, ws);
    for (const id of m.to.slice(0, 500)) { const t = this.byUid(id); if (t && t.ws !== ws && (!p.ghost || t.p.role === 'admin')) this.send(t.ws, out); }
  }

  async fetch(req) {
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('Expected websocket', { status: 426 });
    const u = await userFromToken(this.env, new URL(req.url).searchParams.get('token'));
    if (!u) return new Response('Unauthorized', { status: 401 });
    const old = this.byUid(u.id);
    if (old) { this.drop(old.p); this.players.delete(old.ws); try { old.ws.close(4000, 'Logged in elsewhere'); } catch {} this.from(old.p, { t: 'leave', id: u.id }); }
    const [client, ws] = Object.values(new WebSocketPair());
    ws.accept();
    const p = { uid: u.id, name: u.username, role: u.role, x: 0, y: 0, z: 8, ry: Math.PI, aura: 0, lvl: 1, anim: 0, ghost: false };
    const others = [...this.players.values()].filter(q => !q.ghost || p.role === 'admin').map(q => this.pub(q));
    this.players.set(ws, p);
    this.send(ws, { t: 'welcome', id: p.uid, role: p.role, players: others, scales: this.scales, announcement: this.announcement, god: this.godInfo() });
    this.from(p, { t: 'join', p: this.pub(p) }, ws);
    ws.addEventListener('message', e => this.onMessage(ws, e.data).catch(() => {}));
    const bye = () => { if (this.players.get(ws) !== p) return; if (this.god === p.uid) this.endGod(); this.drop(p); this.players.delete(ws); this.from(p, { t: 'leave', id: p.uid }); };
    ws.addEventListener('close', bye);
    ws.addEventListener('error', bye);
    return new Response(null, { status: 101, webSocket: client });
  }

  // let go of whoever is being carried, if this player is involved
  drop(p) {
    if (!this.carry || (this.carry.by !== p.uid && this.carry.target !== p.uid)) return;
    const t = this.byUid(this.carry.target); this.carry = null;
    if (!t) return;
    t.p.y = 0;
    this.from(t.p, { t: 'pos', id: t.p.uid, x: t.p.x, y: 0, z: t.p.z, ry: t.p.ry, forced: true });
    this.send(t.ws, { t: 'carried', on: false });
  }

  async onMessage(ws, raw) {
    const p = this.players.get(ws); if (!p) return;
    let m; try { m = JSON.parse(raw); } catch { return; }
    if (m.t === 'pos') {
      if (this.carry && this.carry.target === p.uid) return;
      const free = p.role === 'admin' || this.god === p.uid;
      Object.assign(p, { x: num(m.x, -50, 50), y: free ? num(m.y, 0, 30) : 0, z: num(m.z, -50, 50), ry: num(m.ry, -10, 10), anim: m.anim ? 1 : 0 });
      const la = free && Array.isArray(m.la) ? [num(m.la[0], -4, 4), num(m.la[1], -7, 7)] : undefined;
      this.relay(ws, p, m, { t: 'pos', id: p.uid, x: p.x, y: p.y, z: p.z, ry: p.ry, anim: p.anim, la });
      if (this.carry && this.carry.by === p.uid) {
        const t = this.byUid(this.carry.target);
        if (t) { Object.assign(t.p, { x: p.x, y: 3.6, z: p.z, ry: p.ry }); this.from(t.p, { t: 'pos', id: t.p.uid, x: p.x, y: 3.6, z: p.z, ry: p.ry, forced: true }); }
      }
    } else if (m.t === 'stats') {
      p.aura = num(m.aura, -100000, 100000); p.lvl = num(m.lvl, 1, 10);
      this.relay(ws, p, m, { t: 'stats', id: p.uid, aura: p.aura, lvl: p.lvl });
    } else if (m.t === 'rtc') {
      // pass connection setup messages between two players so they can talk directly
      const t = this.byUid(m.to);
      if (t && (!p.ghost || t.p.role === 'admin')) this.send(t.ws, { t: 'rtc', from: p.uid, data: m.data });
    } else if (m.t === 'runStart') {
      // the server's clock decides when recess ends, so pausing or editing the page doesn't buy extra time
      const now = Date.now(), end = now + num(m.dur, 180, 200) * 1000;
      this.runs.set(p.uid, { end, done: false });
      this.send(ws, { t: 'run', now, end });
    } else if (m.t === 'score') {
      const run = this.runs.get(p.uid), now = Date.now();
      if (!run || run.done) return this.send(ws, { t: 'scoreBad', reason: 'No recess on record for this score, so it wasn\'t saved.' });
      if (now < run.end - 3000) return this.send(ws, { t: 'scoreBad', reason: 'Recess wasn\'t over yet, so the score wasn\'t saved.' });
      if (now > run.end + 600000) return this.send(ws, { t: 'scoreBad', reason: 'That recess ended too long ago to save.' });
      run.done = true;
      const aura = Math.round(num(m.aura, 0, 50000));
      const u = await this.env.DB.prepare('SELECT best FROM users WHERE id = ?').bind(p.uid).first();
      const best = Math.max(u ? u.best : 0, aura);
      await this.env.DB.prepare('UPDATE users SET best = ? WHERE id = ?').bind(best, p.uid).run();
      this.send(ws, { t: 'scoreOk', best });
    } else if (m.t === 'admin' && (p.role === 'admin' || (this.god === p.uid && ['fx', 'zap', 'pickup', 'drop'].includes(m.op)))) {
      await this.admin(ws, p, m);
    }
  }

  async admin(ws, me, m) {
    const say = text => this.send(ws, { t: 'adminMsg', text });
    const DB = this.env.DB, name = String(m.name || '').toLowerCase(), target = this.find(name);
    if (m.op === 'announce') {
      this.announcement = String(m.text || '').slice(0, 200);
      this.all({ t: 'announce', text: this.announcement });
      return say(this.announcement ? 'Announcement posted' : 'Announcement cleared');
    }
    if (m.op === 'ban') {
      const r = await DB.prepare("UPDATE users SET banned = 1 WHERE username_lower = ? AND role != 'admin'").bind(name).run();
      if (target && target.p.role !== 'admin') {
        if (this.god === target.p.uid) this.endGod();
        this.send(target.ws, { t: 'banned' }); this.drop(target.p); this.players.delete(target.ws);
        this.from(target.p, { t: 'leave', id: target.p.uid });
        try { target.ws.close(4001, 'Banned'); } catch {}
      }
      return say(r.meta.changes ? `Banned ${m.name}` : `No player called ${m.name} (admins can't be banned)`);
    }
    if (m.op === 'unban') {
      const r = await DB.prepare('UPDATE users SET banned = 0 WHERE username_lower = ?').bind(name).run();
      return say(r.meta.changes ? `Unbanned ${m.name}` : `No player called ${m.name}`);
    }
    if (m.op === 'reset') {
      if (m.name === '*') { await DB.prepare('UPDATE users SET best = 0').run(); this.all({ t: 'reset' }); return say('All scores reset'); }
      const r = await DB.prepare('UPDATE users SET best = 0 WHERE username_lower = ?').bind(name).run();
      if (target) this.send(target.ws, { t: 'reset' });
      return say(r.meta.changes ? `Reset ${m.name}'s score` : `No player called ${m.name}`);
    }
    if (m.op === 'give') {
      const gift = { t: 'gift', aura: Math.round(num(m.aura, -100000, 100000)), looks: Math.round(num(m.looks, 0, 1000)) };
      if (m.name === '*') { this.all(gift); return say('Gift sent to everyone online'); }
      if (!target) return say(`${m.name} isn't online`);
      this.send(target.ws, gift); return say(`Gift sent to ${target.p.name}`);
    }
    if (m.op === 'scale') {
      const s = { w: num(m.w, 0.2, 5), h: num(m.h, 0.2, 5) };
      if (m.name === '*') { this.scales = { '*': s }; this.all({ t: 'scale', id: '*', ...s }); return say(`Everyone is now ${s.w} × ${s.h}`); }
      if (!target) return say(`${m.name} isn't online`);
      this.scales[target.p.uid] = s; this.all({ t: 'scale', id: target.p.uid, ...s });
      return say(`${target.p.name} is now ${s.w} × ${s.h}`);
    }
    if (m.op === 'pickup') {
      if (!target || target.p.uid === me.uid) return say('Pick someone else who is online');
      this.drop(me); this.carry = { by: me.uid, target: target.p.uid };
      this.send(target.ws, { t: 'carried', on: true });
      return say(`Picked up ${target.p.name}`);
    }
    if (m.op === 'drop') { this.drop(me); return say('Put them down'); }
    if (m.op === 'god') {
      if (!target) return say(`${m.name} isn't online`);
      this.endGod();
      this.god = target.p.uid; target.p.fx = { laser: true, fly: false };
      this.scales[target.p.uid] = { w: 4, h: 4 };
      this.all({ t: 'scale', id: target.p.uid, w: 4, h: 4 });
      this.from(target.p, { t: 'fx', id: target.p.uid, ...target.p.fx });
      this.all({ t: 'god', id: target.p.uid, name: target.p.name });
      return say(`${target.p.name} is now a god`);
    }
    if (m.op === 'ungod') { this.endGod(); return say('God mode ended'); }
    if (m.op === 'fx') {
      me.fx = { laser: !!m.laser, fly: !!m.fly };
      this.from(me, { t: 'fx', id: me.uid, ...me.fx }, ws);
      return;
    }
    if (m.op === 'zap') {
      if (target && target.p.uid !== me.uid) this.send(target.ws, { t: 'zapped', x: num(m.x, -50, 50), z: num(m.z, -50, 50) });
      return;
    }
    if (m.op === 'ghost') {
      me.ghost = !!m.on;
      for (const [w, q] of this.players) if (w !== ws && q.role !== 'admin') this.send(w, me.ghost ? { t: 'leave', id: me.uid } : { t: 'join', p: this.pub(me) });
      return say(me.ghost ? 'Ghost mode on: only admins can see you' : 'Ghost mode off');
    }
  }
}
