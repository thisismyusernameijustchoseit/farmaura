// Aura Farm server: Cloudflare Worker (accounts) + Durable Object (live yard) + D1 (database)
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type, authorization, x-gate, x-device', 'access-control-allow-methods': 'GET, POST, OPTIONS' };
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
// tokens are tied to the password, so changing it logs that account out everywhere
const pwTag = u => String(u.pass_hash || '').slice(0, 16);
async function makeToken(env, u) { const body = `${u.id}.${Date.now() + 30 * 864e5}`; return `${body}.${await sign(env, `${body}.${pwTag(u)}`)}`; }
async function userFromToken(env, token) {
  const [uid, exp, sig] = String(token || '').split('.');
  if (!sig || Number(exp) < Date.now()) return null;
  const u = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(Number(uid)).first();
  if (!u || !same(sig, await sign(env, `${uid}.${exp}.${pwTag(u)}`))) return null;
  return !activeBan(u) && u.approved !== 0 ? u : null;
}
// a ban with ban_until set is a timeout: it stops counting once that time has passed
const activeBan = u => !!u.banned && !(u.ban_until > 0 && u.ban_until <= Date.now());
function timeLeft(ms) {
  const m = Math.max(1, Math.ceil(ms / 60000));
  return m < 60 ? `${m} min` : m < 2880 ? `${Math.round(m / 60)} h` : `${Math.round(m / 1440)} days`;
}
function banText(u) {
  const timed = u.ban_until > 0;
  return (timed ? `You're timed out for another ${timeLeft(u.ban_until - Date.now())}` : 'This account has been banned')
    + (u.ban_reason ? `. Reason: ${u.ban_reason}` : '');
}
// mins = 0 means a permanent ban
async function setBan(env, id, on, reason = '', mins = 0) {
  const until = on && mins > 0 ? Date.now() + mins * 60000 : 0;
  const run = () => env.DB.prepare('UPDATE users SET banned = ?, ban_reason = ?, ban_until = ? WHERE id = ?')
    .bind(on ? 1 : 0, on ? String(reason).slice(0, 200) : '', until, id).run();
  try { await run(); } catch { await ensureColumns(env); await run(); }
  return { reason: on ? String(reason).slice(0, 200) : '', until };
}
const bearer = req => (req.headers.get('authorization') || '').replace(/^Bearer /, '');
const isAdminName = (env, name) => !!env.ADMIN_USERNAME && name.toLowerCase() === env.ADMIN_USERNAME.toLowerCase();
// every admin power is its own permission; the owner (ADMIN_USERNAME) always has all of them
const PERMS = ['announce', 'ban', 'reset', 'give', 'scale', 'pickup', 'powers', 'god', 'ghost', 'approve', 'delete', 'passwords', 'admins', 'codes'];
const permsOf = (env, u) => isAdminName(env, u.username) ? [...PERMS] : String(u.perms || '').split(',').filter(p => PERMS.includes(p));
async function getSetting(env, key) {
  try { const r = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind(key).first(); return r ? r.value : null; } catch { return null; }
}
// creates the settings table on first use, in case the database update didn't add it
async function setSetting(env, key, value) {
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)').run();
  return env.DB.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').bind(key, value).run();
}
function dailyInfo(u) {
  const claimed = u.daily_last === today();
  return { claimed, day: claimed ? u.daily_streak : (u.daily_last === today(1) ? u.daily_streak % 7 + 1 : 1) };
}

// access codes: the terminal at the start of both pages only opens with a code made in the dashboard.
// each code belongs to one account. codes are stored hashed, so admins only see a code once, when it's made
const GATE_TABLES = [
  'CREATE TABLE IF NOT EXISTS access_codes (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, code_hash TEXT NOT NULL UNIQUE, label TEXT NOT NULL DEFAULT \'\', created_at INTEGER NOT NULL, created_by TEXT NOT NULL DEFAULT \'\', last_used INTEGER NOT NULL DEFAULT 0, uses INTEGER NOT NULL DEFAULT 0, last_device TEXT NOT NULL DEFAULT \'\')',
  'CREATE TABLE IF NOT EXISTS access_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, username TEXT NOT NULL DEFAULT \'\', event TEXT NOT NULL, detail TEXT NOT NULL DEFAULT \'\', ip TEXT NOT NULL DEFAULT \'\', device TEXT NOT NULL DEFAULT \'\')',
];
// for databases made before devices were recorded
const GATE_ALTERS = ["ALTER TABLE access_log ADD COLUMN device TEXT NOT NULL DEFAULT ''", "ALTER TABLE access_codes ADD COLUMN last_device TEXT NOT NULL DEFAULT ''"];
const codeHash = (env, code) => sign(env, 'code:' + String(code).trim().toLowerCase());
async function gateTables(env) {
  for (const q of GATE_TABLES) await env.DB.prepare(q).run();
  for (const q of GATE_ALTERS) await env.DB.prepare(q).run().catch(() => {});
}
// the page works out the device (make, model, system, browser) and sends it as x-device.
// if it's missing, fall back to the raw browser string
function deviceOf(req) {
  if (!req) return '';
  const d = (req.headers.get('x-device') || '').replace(/[^\x20-\x7e]/g, '').trim();
  return (d || 'unknown device · ' + (req.headers.get('user-agent') || '')).slice(0, 160);
}
async function logEvent(env, req, username, event, detail = '') {
  const ip = (req && req.headers.get('cf-connecting-ip')) || '';
  const run = () => env.DB.prepare('INSERT INTO access_log (at, username, event, detail, ip, device) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(Date.now(), String(username || '').slice(0, 32), event, String(detail).slice(0, 200), ip, deviceOf(req)).run();
  try { await run(); } catch { try { await gateTables(env); await run(); } catch {} }
}
async function codeCount(env) {
  try { return (await env.DB.prepare('SELECT COUNT(*) AS n FROM access_codes').first()).n; }
  catch { await gateTables(env).catch(() => {}); return 0; }
}
// gate passes look like name.codeId.expiry.browserTag.signature and last 12 hours. codeId 0 is the owner's setup pass,
// which only works until the first code exists. browserTag ties the pass to the browser that typed the code,
// so a copied pass is useless anywhere else
const browserTag = async (env, req) => (await sign(env, 'ua:' + (req.headers.get('user-agent') || ''))).replace(/[^A-Za-z0-9]/g, '').slice(0, 12);
async function makeGate(env, req, name, cid) { const body = `${String(name).toLowerCase()}.${cid}.${Date.now() + 12 * 3600e3}.${await browserTag(env, req)}`; return `${body}.${await sign(env, 'gate.' + body)}`; }
// returns why the pass doesn't work for this account, or '' when it's fine
async function gateError(env, req, gate, username) {
  const [name, cid, exp, tag, sig] = String(gate || '').split('.');
  if (!sig || Number(exp) < Date.now() || !same(sig, await sign(env, `gate.${name}.${cid}.${exp}.${tag}`))) return 'Access code needed';
  if (!same(tag, await browserTag(env, req))) return 'Access code needed';
  if (username && name !== String(username).toLowerCase()) return 'That access code belongs to a different account';
  if (Number(cid) === 0) return isAdminName(env, name) && !await codeCount(env) ? '' : 'Access code needed';
  try { if (!await env.DB.prepare('SELECT id FROM access_codes WHERE id = ?').bind(Number(cid)).first()) return 'That access code was turned off'; }
  catch { return 'Access code needed'; }
  return '';
}
const gateFail = msg => json({ error: msg, gate: true }, 403);
async function gate(req, env) {
  const { code = '', page = '' } = await req.json().catch(() => ({}));
  const pg = page === 'admin' ? 'dashboard' : 'game', c = String(code).trim();
  // before any codes exist, the owner's username opens the terminal so they can make the first code
  if (!await codeCount(env)) {
    if (c && isAdminName(env, c)) { await logEvent(env, req, c, 'gate_setup', pg); return json({ gate: await makeGate(env, req, c, 0), username: env.ADMIN_USERNAME, setup: true }); }
  } else {
    const row = c && await env.DB.prepare('SELECT * FROM access_codes WHERE code_hash = ?').bind(await codeHash(env, c)).first();
    if (row) {
      const used = () => env.DB.prepare('UPDATE access_codes SET uses = uses + 1, last_used = ?, last_device = ? WHERE id = ?').bind(Date.now(), deviceOf(req), row.id).run();
      try { await used(); } catch { await gateTables(env); await used(); }
      await logEvent(env, req, row.username, 'gate_ok', pg + (row.label ? ` · code "${row.label}"` : ''));
      return json({ gate: await makeGate(env, req, row.username, row.id), username: row.username });
    }
  }
  await logEvent(env, req, '', 'gate_fail', `${pg} · ${c.length} characters typed`);
  return json({ error: 'command not found' }, 404);
}
// what the access log says about an admin action (never includes passwords)
function adminDetail(route, b) {
  const yes = b.approve ? 'approved' : 'rejected';
  return [b.username || '',
    route === 'ban' ? (b.banned ? `banned${Number(b.mins) > 0 ? ` for ${b.mins} min` : ''}${b.reason ? `: ${b.reason}` : ''}` : 'unbanned') : '',
    route === 'perms' ? `perms: ${(Array.isArray(b.perms) ? b.perms : []).join(', ') || 'none'}` : '',
    route === 'approve' ? yes : '', route === 'pwrequest' ? `password request ${yes}` : '',
    route === 'settings' ? `sign-up approval ${b.requireApproval ? 'on' : 'off'}` : ''].filter(Boolean).join(' · ');
}

async function register(req, env) {
  const { username = '', password = '', gate = '' } = await req.json().catch(() => ({}));
  const ge = await gateError(env, req, gate, username);
  if (ge) return gateFail(ge);
  if (!/^[A-Za-z0-9_]{3,16}$/.test(username)) return json({ error: 'Username must be 3-16 letters, numbers or _' }, 400);
  if (password.length < 6 || password.length > 64) return json({ error: 'Password must be 6-64 characters' }, 400);
  const salt = hex(crypto.getRandomValues(new Uint8Array(16))), pass_hash = await hashPw(password, salt);
  const role = isAdminName(env, username) ? 'admin' : 'player';
  const needsApproval = role !== 'admin' && await getSetting(env, 'require_approval') === '1';
  const sql = needsApproval
    ? 'INSERT INTO users (username, username_lower, pass_hash, salt, role, created_at, approved) VALUES (?, ?, ?, ?, ?, ?, 0)'
    : 'INSERT INTO users (username, username_lower, pass_hash, salt, role, created_at) VALUES (?, ?, ?, ?, ?, ?)';
  const insert = () => env.DB.prepare(sql).bind(username, username.toLowerCase(), pass_hash, salt, role, Date.now()).run();
  let r;
  try { r = await insert(); }
  catch (e) {
    const msg = String(e && e.message || e);
    if (/UNIQUE/i.test(msg)) return json({ error: 'That username is taken' }, 409);
    // the database is missing the newer columns: add them and try once more
    if (/column/i.test(msg)) {
      await ensureColumns(env);
      try { r = await insert(); } catch (e2) {
        return json({ error: /UNIQUE/i.test(String(e2 && e2.message)) ? 'That username is taken' : 'Sign-up failed: ' + String(e2 && e2.message || e2) }, 500);
      }
    } else return json({ error: 'Sign-up failed: ' + msg }, 500);
  }
  await logEvent(env, req, username, 'register', needsApproval ? 'waiting for approval' : '');
  if (needsApproval) return json({ pending: true, message: 'Account created! An admin needs to approve it before you can play.' });
  return json({ token: await makeToken(env, { id: r.meta.last_row_id, pass_hash }) });
}
// adds the columns from the database update if they're missing (errors mean they already exist)
async function ensureColumns(env) {
  for (const q of ["ALTER TABLE users ADD COLUMN perms TEXT NOT NULL DEFAULT ''", 'ALTER TABLE users ADD COLUMN approved INTEGER NOT NULL DEFAULT 1',
    'CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)',
    "ALTER TABLE users ADD COLUMN ban_reason TEXT NOT NULL DEFAULT ''", 'ALTER TABLE users ADD COLUMN ban_until INTEGER NOT NULL DEFAULT 0', PW_TABLE, PW_ALTER, ...GATE_TABLES, ...GATE_ALTERS]) {
    try { await env.DB.prepare(q).run(); } catch {}
  }
}
const PW_TABLE = 'CREATE TABLE IF NOT EXISTS pw_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, username TEXT NOT NULL, pass_hash TEXT NOT NULL, salt TEXT NOT NULL, note TEXT NOT NULL DEFAULT \'\', created_at INTEGER NOT NULL, password TEXT NOT NULL DEFAULT \'\')';
// for tables made before passwords were shown to admins
const PW_ALTER = "ALTER TABLE pw_requests ADD COLUMN password TEXT NOT NULL DEFAULT ''";
// a player who forgot their password asks for a new one; an admin has to approve it.
// the new password is shown to admins in the dashboard, and deleted once the request is handled
async function pwRequest(req, env) {
  const { username = '', password = '', note = '', gate = '' } = await req.json().catch(() => ({}));
  const ge = await gateError(env, req, gate, username);
  if (ge) return gateFail(ge);
  if (String(password).length < 6 || String(password).length > 64) return json({ error: 'New password must be 6-64 characters' }, 400);
  const u = await env.DB.prepare('SELECT id, username FROM users WHERE username_lower = ?').bind(String(username).toLowerCase()).first();
  if (!u) return json({ error: 'No account with that username' }, 404);
  const salt = hex(crypto.getRandomValues(new Uint8Array(16))), hash = await hashPw(String(password), salt);
  const save = async () => {
    await env.DB.prepare('DELETE FROM pw_requests WHERE user_id = ?').bind(u.id).run(); // only the latest request counts
    await env.DB.prepare('INSERT INTO pw_requests (user_id, username, pass_hash, salt, note, created_at, password) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .bind(u.id, u.username, hash, salt, String(note).slice(0, 200), Date.now(), String(password)).run();
  };
  try { await save(); } catch { await env.DB.prepare(PW_TABLE).run(); await env.DB.prepare(PW_ALTER).run().catch(() => {}); await save(); }
  await logEvent(env, req, u.username, 'pw_request');
  return json({ ok: true, message: 'Request sent! Once an admin approves it, log in with your new password.' });
}
async function login(req, env) {
  const { username = '', password = '', gate = '', page = '' } = await req.json().catch(() => ({}));
  const ge = await gateError(env, req, gate, username), pg = page === 'admin' ? 'dashboard' : 'game';
  if (ge) { await logEvent(env, req, username, 'login_blocked', `${pg} · ${ge}`); return gateFail(ge); }
  const u = await env.DB.prepare('SELECT * FROM users WHERE username_lower = ?').bind(String(username).toLowerCase()).first();
  if (!u || !same(u.pass_hash, await hashPw(String(password), u.salt))) { await logEvent(env, req, username, 'login_fail', `${pg} · wrong password`); return json({ error: 'Wrong username or password' }, 401); }
  if (activeBan(u)) { await logEvent(env, req, u.username, 'login_fail', `${pg} · banned`); return json({ error: banText(u) }, 403); }
  if (u.banned) await setBan(env, u.id, false); // timeout is over
  if (u.approved === 0) return json({ error: 'Your account is waiting for an admin to approve it' }, 403);
  if (isAdminName(env, u.username) && u.role !== 'admin') await env.DB.prepare("UPDATE users SET role = 'admin' WHERE id = ?").bind(u.id).run();
  await logEvent(env, req, u.username, 'login', pg);
  return json({ token: await makeToken(env, u) });
}
async function withUser(req, env, fn) {
  const u = await userFromToken(env, bearer(req));
  if (!u) return json({ error: 'Please log in again' }, 401);
  const ge = await gateError(env, req, req.headers.get('x-gate'), u.username);
  return ge ? gateFail(ge) : fn(u);
}

// admin dashboard (admin.html) API
async function adminApi(req, env, u, route) {
  const mine = permsOf(env, u), owner = isAdminName(env, u.username);
  if (!mine.length) return json({ error: 'This account isn\'t an admin' }, 403);
  const can = p => mine.includes(p);
  const body = req.method === 'POST' ? await req.json().catch(() => ({})) : {};
  const name = String(body.username || '').toLowerCase();
  // tell the live yard so online players feel the change straight away
  const yard = (op, extra = {}) => env.YARD.get(env.YARD.idFromName('main')).fetch('https://yard/internal', { method: 'POST', body: JSON.stringify({ op, name, ...extra }) }).catch(() => {});
  if (route === 'overview') {
    const { results } = await env.DB.prepare('SELECT * FROM users ORDER BY created_at DESC LIMIT 1000').all();
    let pwRequests = [];
    if (can('passwords')) {
      const q = () => env.DB.prepare('SELECT id, username, note, created_at, password FROM pw_requests ORDER BY created_at DESC LIMIT 200').all();
      try { pwRequests = (await q()).results; } catch { await ensureColumns(env); try { pwRequests = (await q()).results; } catch {} }
    }
    return json({
      me: { name: u.username, owner, perms: mine }, perms: PERMS, pwRequests,
      requireApproval: await getSetting(env, 'require_approval') === '1',
      users: results.map(r => ({ username: r.username, owner: isAdminName(env, r.username), perms: permsOf(env, r), banned: activeBan(r), banReason: r.ban_reason || '', banUntil: activeBan(r) ? r.ban_until || 0 : 0, pending: r.approved === 0, best: r.best, created: r.created_at })),
    });
  }
  if (route === 'settings') {
    if (!can('approve')) return json({ error: 'You need the "Approve sign-ups" permission' }, 403);
    await ensureColumns(env);
    await setSetting(env, 'require_approval', body.requireApproval ? '1' : '0');
    return json({ ok: true });
  }
  if (route === 'pwrequest') {
    if (!can('passwords')) return json({ error: 'You need the "Change passwords" permission' }, 403);
    const pr = await env.DB.prepare('SELECT * FROM pw_requests WHERE id = ?').bind(Number(body.id) || 0).first();
    if (!pr) return json({ error: 'That request is gone (already handled?)' }, 404);
    await env.DB.prepare('DELETE FROM pw_requests WHERE id = ?').bind(pr.id).run();
    if (!body.approve) return json({ ok: true });
    const tu = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(pr.user_id).first();
    if (!tu) return json({ error: 'That account no longer exists' }, 404);
    if ((isAdminName(env, tu.username) || permsOf(env, tu).length) && !owner) return json({ error: 'Only the owner can approve an admin\'s password change' }, 403);
    await env.DB.prepare('UPDATE users SET pass_hash = ?, salt = ? WHERE id = ?').bind(pr.pass_hash, pr.salt, tu.id).run();
    await env.YARD.get(env.YARD.idFromName('main')).fetch('https://yard/internal', { method: 'POST', body: JSON.stringify({ op: 'kick', name: tu.username.toLowerCase(), msg: 'Your password change was approved. Log in with your new password.' }) }).catch(() => {});
    return json({ ok: true });
  }
  if (route === 'codes') {
    if (!can('codes')) return json({ error: 'You need the "Access codes" permission' }, 403);
    await gateTables(env);
    const codes = (await env.DB.prepare('SELECT id, username, label, created_at, created_by, last_used, uses, last_device FROM access_codes ORDER BY created_at DESC LIMIT 500').all()).results;
    const log = (await env.DB.prepare('SELECT * FROM access_log ORDER BY id DESC LIMIT 300').all()).results;
    const names = new Set((await env.DB.prepare('SELECT username_lower FROM users').all()).results.map(r => r.username_lower));
    return json({ codes: codes.map(c => ({ ...c, account: names.has(c.username.toLowerCase()) })), log });
  }
  if (route === 'codecreate') {
    if (!can('codes')) return json({ error: 'You need the "Access codes" permission' }, 403);
    const who = String(body.username || '').trim();
    if (!/^[A-Za-z0-9_]{3,16}$/.test(who)) return json({ error: 'Type the username the code is for (3-16 letters, numbers or _)' }, 400);
    const first = !await codeCount(env);
    // the very first code has to be your own, or you'd lock yourself out of this dashboard
    if (first && who.toLowerCase() !== u.username.toLowerCase()) return json({ error: 'Make your own code first, so you don\'t lock yourself out' }, 400);
    const words = ['maple', 'otter', 'comet', 'pixel', 'cobalt', 'ember', 'lunar', 'mango', 'nova', 'orbit', 'pebble', 'quartz', 'river', 'solar', 'tiger', 'velvet', 'willow', 'zephyr', 'falcon', 'glacier', 'harbor', 'ivory', 'jasper', 'koala'];
    const rnd = n => crypto.getRandomValues(new Uint32Array(1))[0] % n;
    const code = String(body.code || '').trim() || `${words[rnd(words.length)]}-${words[rnd(words.length)]}-${1000 + rnd(9000)}`;
    if (code.length < 4 || code.length > 64 || /\s/.test(code)) return json({ error: 'Codes need 4-64 characters and no spaces' }, 400);
    await gateTables(env);
    let r;
    try {
      r = await env.DB.prepare('INSERT INTO access_codes (username, code_hash, label, created_at, created_by) VALUES (?, ?, ?, ?, ?)')
        .bind(who, await codeHash(env, code), String(body.label || '').slice(0, 40), Date.now(), u.username).run();
    } catch { return json({ error: 'That code is already in use, pick another' }, 409); }
    await logEvent(env, req, u.username, 'code_created', `for ${who}${body.label ? ` · "${String(body.label).slice(0, 40)}"` : ''}`);
    // your setup pass stops working once a code exists, so hand back a pass for your new code
    return json({ ok: true, code, gate: first ? await makeGate(env, req, who, r.meta.last_row_id) : undefined });
  }
  if (route === 'coderevoke') {
    if (!can('codes')) return json({ error: 'You need the "Access codes" permission' }, 403);
    const c = await env.DB.prepare('SELECT * FROM access_codes WHERE id = ?').bind(Number(body.id) || 0).first();
    if (!c) return json({ error: 'That code is already gone' }, 404);
    if (c.username.toLowerCase() === u.username.toLowerCase()
      && (await env.DB.prepare('SELECT COUNT(*) AS n FROM access_codes WHERE username = ? COLLATE NOCASE').bind(c.username).first()).n < 2)
      return json({ error: 'That\'s your only code. Make yourself another one first' }, 400);
    if (isAdminName(env, c.username) && !owner) return json({ error: 'Only the owner can turn off the owner\'s codes' }, 403);
    await env.DB.prepare('DELETE FROM access_codes WHERE id = ?').bind(c.id).run();
    await logEvent(env, req, u.username, 'code_revoked', `for ${c.username}${c.label ? ` · "${c.label}"` : ''}`);
    await env.YARD.get(env.YARD.idFromName('main')).fetch('https://yard/internal', { method: 'POST', body: JSON.stringify({ op: 'kick', name: c.username.toLowerCase(), msg: 'Your access code was turned off.', gate: true }) }).catch(() => {});
    return json({ ok: true });
  }
  const t = name && await env.DB.prepare('SELECT * FROM users WHERE username_lower = ?').bind(name).first();
  if (!t) return json({ error: 'No account with that username' }, 404);
  const tOwner = isAdminName(env, t.username), tAdmin = permsOf(env, t).length > 0;
  if (route === 'approve') {
    if (!can('approve')) return json({ error: 'You need the "Approve sign-ups" permission' }, 403);
    if (body.approve) await env.DB.prepare('UPDATE users SET approved = 1 WHERE id = ?').bind(t.id).run();
    else await env.DB.prepare('DELETE FROM users WHERE id = ? AND approved = 0').bind(t.id).run();
    return json({ ok: true });
  }
  if (route === 'perms') {
    if (!can('admins')) return json({ error: 'You need the "Manage admins" permission' }, 403);
    if (tOwner) return json({ error: 'The owner\'s permissions can\'t be changed' }, 400);
    const want = [...new Set(Array.isArray(body.perms) ? body.perms : [])].filter(p => PERMS.includes(p));
    if (!owner && want.some(p => !mine.includes(p))) return json({ error: 'You can only hand out permissions you have yourself' }, 403);
    await env.DB.prepare('UPDATE users SET role = ?, perms = ? WHERE id = ?').bind(want.length ? 'admin' : 'player', want.join(','), t.id).run();
    await yard('refresh');
    return json({ ok: true });
  }
  if (route === 'ban') {
    if (!can('ban')) return json({ error: 'You need the "Ban players" permission' }, 403);
    if (tOwner || (tAdmin && !owner)) return json({ error: 'Only the owner can ban an admin' }, 403);
    const b = await setBan(env, t.id, !!body.banned, body.reason, num(body.mins, 0, 527040));
    if (body.banned) await yard('kick', b);
    return json({ ok: true });
  }
  if (route === 'password') {
    if (!can('passwords')) return json({ error: 'You need the "Change passwords" permission' }, 403);
    if ((tOwner && t.id !== u.id) || (tAdmin && !owner && t.id !== u.id)) return json({ error: 'Only the owner can change an admin\'s password' }, 403);
    const pw = String(body.password || '');
    if (pw.length < 6 || pw.length > 64) return json({ error: 'Password must be 6-64 characters' }, 400);
    const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
    await env.DB.prepare('UPDATE users SET pass_hash = ?, salt = ? WHERE id = ?').bind(await hashPw(pw, salt), salt, t.id).run();
    if (t.id !== u.id) await yard('kick', { msg: 'An admin changed your password. Log in again with the new one.' });
    return json({ ok: true });
  }
  if (route === 'delete') {
    if (!can('delete')) return json({ error: 'You need the "Delete accounts" permission' }, 403);
    if (t.id === u.id) return json({ error: 'You can\'t delete your own account from here' }, 400);
    if (tOwner || (tAdmin && !owner)) return json({ error: 'Only the owner can delete an admin' }, 403);
    await yard('delete');
    await env.DB.prepare('DELETE FROM users WHERE id = ?').bind(t.id).run();
    return json({ ok: true });
  }
  if (route === 'reset') {
    if (!can('reset')) return json({ error: 'You need the "Reset scores" permission' }, 403);
    await env.DB.prepare('UPDATE users SET best = 0 WHERE id = ?').bind(t.id).run();
    await yard('reset');
    return json({ ok: true });
  }
  return json({ error: 'Not found' }, 404);
}

export default {
  async fetch(req, env) {
    const { pathname } = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    try {
      if (pathname === '/ws') return env.YARD.get(env.YARD.idFromName('main')).fetch(req);
      if (pathname === '/api/gate' && req.method === 'POST') return await gate(req, env);
      if (pathname === '/api/register' && req.method === 'POST') return await register(req, env);
      if (pathname === '/api/login' && req.method === 'POST') return await login(req, env);
      if (pathname === '/api/pwrequest' && req.method === 'POST') return await pwRequest(req, env);
      if (pathname === '/api/me') return await withUser(req, env, u => json({ name: u.username, role: permsOf(env, u).length ? 'admin' : 'player', perms: permsOf(env, u), best: u.best, daily: dailyInfo(u) }));
      // every admin change goes in the access log
      if (pathname.startsWith('/api/admin/')) return await withUser(req, env, async u => {
        const route = pathname.slice(11), copy = req.method === 'POST' ? req.clone() : null;
        const r = await adminApi(req, env, u, route);
        if (copy && r.ok && !['codes', 'codecreate', 'coderevoke'].includes(route)) await logEvent(env, req, u.username, 'admin_' + route, adminDetail(route, await copy.json().catch(() => ({}))));
        return r;
      });
      // scores are saved through the live yard connection, which checks the recess timer
      if (pathname === '/api/daily' && req.method === 'POST') return await withUser(req, env, async u => {
        const d = dailyInfo(u);
        if (d.claimed) return json({ error: 'Already claimed today' }, 409);
        await env.DB.prepare('UPDATE users SET daily_streak = ?, daily_last = ? WHERE id = ?').bind(d.day, today(), u.id).run();
        return json({ claimed: true, day: d.day });
      });
      if (pathname === '/api/leaderboard') {
        const { results } = await env.DB.prepare('SELECT * FROM users WHERE best > 0 ORDER BY best DESC LIMIT 40').all();
        return json({ top: results.filter(r => !activeBan(r)).slice(0, 10).map(r => ({ username: r.username, best: r.best })) });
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
  pub(p) { return { id: p.uid, name: p.name, x: p.x, y: p.y, z: p.z, ry: p.ry, aura: p.aura, lvl: p.lvl, skin: p.skin, fx: p.fx }; }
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
    if (new URL(req.url).pathname === '/internal') return this.internal(await req.json().catch(() => ({})));
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('Expected websocket', { status: 426 });
    const u = await userFromToken(this.env, new URL(req.url).searchParams.get('token'));
    if (!u) return new Response('Unauthorized', { status: 401 });
    if (await gateError(this.env, req, new URL(req.url).searchParams.get('gate'), u.username)) return new Response('Access code needed', { status: 403 });
    const old = this.byUid(u.id);
    if (old) { this.drop(old.p); this.players.delete(old.ws); try { old.ws.close(4000, 'Logged in elsewhere'); } catch {} this.from(old.p, { t: 'leave', id: u.id }); }
    const [client, ws] = Object.values(new WebSocketPair());
    ws.accept();
    const perms = permsOf(this.env, u);
    const p = { uid: u.id, name: u.username, role: perms.length ? 'admin' : 'player', perms, x: 0, y: 0, z: 8, ry: Math.PI, aura: 0, lvl: 1, anim: 0, ghost: false };
    const others = [...this.players.values()].filter(q => !q.ghost || p.role === 'admin').map(q => this.pub(q));
    this.players.set(ws, p);
    this.send(ws, { t: 'welcome', id: p.uid, role: p.role, perms: p.perms, players: others, scales: this.scales, announcement: this.announcement, god: this.godInfo() });
    this.from(p, { t: 'join', p: this.pub(p) }, ws);
    ws.addEventListener('message', e => this.onMessage(ws, e.data).catch(() => {}));
    const bye = () => { if (this.players.get(ws) !== p) return; if (this.god === p.uid) this.endGod(); this.drop(p); this.players.delete(ws); this.from(p, { t: 'leave', id: p.uid }); };
    ws.addEventListener('close', bye);
    ws.addEventListener('error', bye);
    return new Response(null, { status: 101, webSocket: client });
  }

  // which permission each in-game admin action needs; a god gets powers + grabbing for free
  allowed(p, op) {
    const need = { announce: 'announce', ban: 'ban', unban: 'ban', reset: 'reset', give: 'give', scale: 'scale', pickup: 'pickup', drop: 'pickup',
      fx: 'powers', zap: 'powers', god: 'god', ungod: 'god', ghost: 'ghost' }[op];
    if (!need) return false;
    if (this.god === p.uid && ['fx', 'zap', 'pickup', 'drop'].includes(op)) return true;
    return p.perms.includes(need);
  }
  // messages from the main worker when the admin dashboard changes an account
  kick(t, info) {
    if (this.god === t.p.uid) this.endGod();
    this.send(t.ws, { t: 'banned', ...info }); this.drop(t.p); this.players.delete(t.ws);
    this.from(t.p, { t: 'leave', id: t.p.uid });
    try { t.ws.close(4001, 'Banned'); } catch {}
  }
  async internal({ op, name, reason, until, msg, gate }) {
    const t = this.find(name);
    if (t && (op === 'kick' || op === 'delete')) this.kick(t, { deleted: op === 'delete', reason, until, msg, gate });
    if (t && op === 'reset') this.send(t.ws, { t: 'reset' });
    if (t && op === 'refresh') {
      const u = await this.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(t.p.uid).first();
      if (u) {
        t.p.perms = permsOf(this.env, u); t.p.role = t.p.perms.length ? 'admin' : 'player';
        if (!t.p.perms.includes('ghost') && t.p.ghost) { t.p.ghost = false; this.from(t.p, { t: 'join', p: this.pub(t.p) }, t.ws); }
        this.send(t.ws, { t: 'role', role: t.p.role, perms: t.p.perms });
      }
    }
    return new Response('ok');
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
      const free = p.perms.includes('powers') || this.god === p.uid;
      // x covers the yard (around 0), the school inside (around 300) and the dorm (around -300); y can dip into the pool
      Object.assign(p, { x: num(m.x, -320, 390), y: free ? num(m.y, -2, 30) : num(m.y, -2, 4.5), z: num(m.z, -50, 50), ry: num(m.ry, -10, 10), anim: m.anim ? 1 : 0 });
      const la = free && Array.isArray(m.la) ? [num(m.la[0], -4, 4), num(m.la[1], -7, 7)] : undefined;
      this.relay(ws, p, m, { t: 'pos', id: p.uid, x: p.x, y: p.y, z: p.z, ry: p.ry, anim: p.anim, la });
      if (this.carry && this.carry.by === p.uid) {
        const t = this.byUid(this.carry.target);
        if (t) { Object.assign(t.p, { x: p.x, y: 3.6, z: p.z, ry: p.ry }); this.from(t.p, { t: 'pos', id: t.p.uid, x: p.x, y: 3.6, z: p.z, ry: p.ry, forced: true }); }
      }
    } else if (m.t === 'stats') {
      p.aura = num(m.aura, -100000, 100000); p.lvl = num(m.lvl, 1, 10); p.skin = String(m.skin || '').replace(/[^a-z]/g, '').slice(0, 12);
      this.relay(ws, p, m, { t: 'stats', id: p.uid, aura: p.aura, lvl: p.lvl, skin: p.skin });
    } else if (m.t === 'rtc') {
      // pass connection setup messages between two players so they can talk directly
      const t = this.byUid(m.to);
      if (t && (!p.ghost || t.p.role === 'admin')) this.send(t.ws, { t: 'rtc', from: p.uid, data: m.data });
    } else if (m.t === 'runStart') {
      // the server's clock decides when the school day ends, so pausing or editing the page doesn't buy extra time
      const now = Date.now(), end = now + num(m.dur, 180, 400) * 1000;
      this.runs.set(p.uid, { end, done: false });
      this.send(ws, { t: 'run', now, end });
    } else if (m.t === 'score') {
      const run = this.runs.get(p.uid), now = Date.now();
      if (!run || run.done) return this.send(ws, { t: 'scoreBad', reason: 'No school day on record for this score, so it wasn\'t saved.' });
      if (now < run.end - 3000) return this.send(ws, { t: 'scoreBad', reason: 'The school day wasn\'t over yet, so the score wasn\'t saved.' });
      if (now > run.end + 600000) return this.send(ws, { t: 'scoreBad', reason: 'That school day ended too long ago to save.' });
      run.done = true;
      const aura = Math.round(num(m.aura, 0, 50000));
      const u = await this.env.DB.prepare('SELECT best FROM users WHERE id = ?').bind(p.uid).first();
      const best = Math.max(u ? u.best : 0, aura);
      await this.env.DB.prepare('UPDATE users SET best = ? WHERE id = ?').bind(best, p.uid).run();
      this.send(ws, { t: 'scoreOk', best });
    } else if (m.t === 'admin' && this.allowed(p, m.op)) {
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
      const u = await DB.prepare('SELECT * FROM users WHERE username_lower = ?').bind(name).first();
      if (!u || u.role === 'admin' || isAdminName(this.env, u.username)) return say(`No player called ${m.name} (admins can't be banned)`);
      const mins = num(m.mins, 0, 527040), b = await setBan(this.env, u.id, true, m.reason, mins);
      if (target) this.kick(target, b);
      return say(`${mins ? `Timed out ${u.username} for ${timeLeft(mins * 60000)}` : `Banned ${u.username}`}${b.reason ? ` (${b.reason})` : ''}`);
    }
    if (m.op === 'unban') {
      const u = await DB.prepare('SELECT id, username FROM users WHERE username_lower = ?').bind(name).first();
      if (!u) return say(`No player called ${m.name}`);
      await setBan(this.env, u.id, false);
      return say(`Unbanned ${u.username}`);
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
