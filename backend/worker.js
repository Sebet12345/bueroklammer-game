// Bestehende API: alle fünf Endpunkte verwenden POST mit JSON.
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async text => hex(await crypto.subtle.digest('SHA-256', enc.encode(text)));
async function pbk(password, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 100000}, key, 256));
}
const COL = {clips: 'clips', funds: 'funds', rate: 'rate', invest: 'invest', projects: 'projects', play: 'play'};
const NAME = /^[A-Za-z0-9_-]{3,16}$/;
const own = (object, key) => Object.prototype.hasOwnProperty.call(object, key);
async function userByToken(env, token) {
  if (typeof token !== 'string' || !/^[a-f0-9]{48}$/.test(token)) return null;
  return env.DB.prepare('SELECT * FROM users WHERE tok=?').bind(await sha(token)).first();
}

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin');
    const allowed = String(env.ALLOWED_ORIGINS || '').split(',').map(x => x.trim()).filter(Boolean);
    const headers = {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'vary': 'Origin'};
    if (origin && allowed.includes(origin)) {
      headers['access-control-allow-origin'] = origin;
      headers['access-control-allow-headers'] = 'content-type';
      headers['access-control-allow-methods'] = 'POST,OPTIONS';
      headers['access-control-max-age'] = '600';
    }
    const json = (data, status = 200) => new Response(JSON.stringify(data), {status, headers});
    const error = (message, status = 400) => json({error: message}, status);
    if (origin && !allowed.includes(origin)) return error('Diese Website ist nicht für den Online-Server freigegeben.', 403);
    if (req.method === 'OPTIONS') return new Response(null, {status: 204, headers});
    if (req.method !== 'POST') return new Response(JSON.stringify({error: 'Nur POST'}), {status: 405, headers: {...headers, Allow: 'POST, OPTIONS'}});
    const path = new URL(req.url).pathname;
    if (!['/api/register', '/api/login', '/api/score', '/api/board', '/api/admin/remove'].includes(path)) return error('Nicht gefunden', 404);
    let body;
    try { body = await req.json(); } catch { return error('Ungültige Anfrage'); }
    if (!body || typeof body !== 'object' || Array.isArray(body)) return error('Ungültige Anfrage');
    if (!env.DB) return error('Datenbank ist noch nicht eingerichtet.', 503);
    const now = Date.now();
    try {
      if (path === '/api/register') {
        const name = typeof body.name === 'string' ? body.name : '';
        const password = typeof body.password === 'string' ? body.password : '';
        if (!NAME.test(name)) return error('Name: 3-16 Zeichen, nur Buchstaben, Zahlen, _ und -');
        if (password.length < 6 || password.length > 64) return error('Passwort: 6-64 Zeichen');
        const ip = req.headers.get('cf-connecting-ip') || 'x';
        const count = await env.DB.prepare('SELECT COUNT(*) n FROM reg_log WHERE ip=? AND t>?').bind(ip, now - 3600000).first();
        if (count?.n >= 60) return error('Zu viele Konten von diesem Netzwerk, versuche es später.', 429);
        if (await env.DB.prepare('SELECT 1 FROM users WHERE name=? COLLATE NOCASE').bind(name).first()) return error('Name ist schon vergeben');
        const salt = rnd(16), token = rnd(24);
        const hash = await pbk(password, salt), tokenHash = await sha(token);
        try {
          await env.DB.batch([
            env.DB.prepare('INSERT INTO users(name,salt,pw,tok,created) VALUES(?,?,?,?,?)').bind(name, salt, hash, tokenHash, now),
            env.DB.prepare('INSERT INTO reg_log(ip,t) VALUES(?,?)').bind(ip, now),
          ]);
        } catch (cause) {
          if (await env.DB.prepare('SELECT 1 FROM users WHERE name=? COLLATE NOCASE').bind(name).first()) return error('Name ist schon vergeben');
          throw cause;
        }
        return json({token, name});
      }
      if (path === '/api/login') {
        const name = typeof body.name === 'string' ? body.name : '';
        const password = typeof body.password === 'string' ? body.password : '';
        if (!NAME.test(name) || password.length < 6 || password.length > 64) return error('Name oder Passwort falsch', 401);
        const user = await env.DB.prepare('SELECT * FROM users WHERE name=? COLLATE NOCASE').bind(name).first();
        if (!user || await pbk(password, user.salt) !== user.pw) return error('Name oder Passwort falsch', 401);
        const token = rnd(24);
        await env.DB.prepare('UPDATE users SET tok=? WHERE id=?').bind(await sha(token), user.id).run();
        return json({token, name: user.name});
      }
      if (path === '/api/score') {
        const user = await userByToken(env, body.token);
        if (!user) return error('Sitzung abgelaufen, bitte neu anmelden', 401);
        if (now - user.updated < 5000) return error('Zu schnell, warte kurz', 429);
        const values = {};
        if (!body.s || typeof body.s !== 'object' || Array.isArray(body.s)) return error('Ungültige Werte');
        for (const key of Object.keys(COL)) {
          const value = body.s[key];
          if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1e30) return error('Ungültige Werte');
          values[key] = value;
        }
        const elapsed = user.updated ? Math.min((now - user.updated) / 1000, 3600) : 0;
        if (user.updated && values.clips > user.clips + elapsed * 2e6 + 1e5) return error('Werte unplausibel', 422);
        // Atomare Bestwerte und Sperrzeit: parallele Aufrufe dürfen Werte nicht zurücksetzen.
        const result = await env.DB.prepare('UPDATE users SET clips=MAX(clips,?),funds=MAX(funds,?),rate=MAX(rate,?),invest=MAX(invest,?),projects=MAX(projects,?),play=MAX(play,?),updated=? WHERE id=? AND updated=?')
          .bind(...Object.keys(COL).map(key => values[key]), now, user.id, user.updated).run();
        if (!result.meta.changes) return error('Zu schnell, warte kurz', 429);
        return json({ok: 1});
      }
      if (path === '/api/board') {
        if (typeof body.b !== 'string' || !own(COL, body.b)) return error('Unbekannte Rangliste');
        const column = COL[body.b];
        const {results: rows} = await env.DB.prepare(`SELECT name,${column} v FROM users WHERE ${column}>0 ORDER BY ${column} DESC, name COLLATE NOCASE ASC LIMIT 20`).all();
        const user = await userByToken(env, body.token);
        let me = null;
        if (user && user[column] > 0) me = (await env.DB.prepare(`SELECT COUNT(*)+1 n FROM users WHERE ${column}>?`).bind(user[column]).first())?.n ?? null;
        return json({rows, me});
      }
      if (!env.ADMIN_KEY || typeof body.key !== 'string' || body.key !== env.ADMIN_KEY) return error('Nicht erlaubt', 403);
      await env.DB.prepare('DELETE FROM users WHERE name=? COLLATE NOCASE').bind(typeof body.name === 'string' ? body.name : '').run();
      return json({ok: 1});
    } catch (cause) {
      // Keine Anfrageinhalte, Passwörter, Tokens oder Secrets protokollieren.
      console.error('Bueroklammer API: Datenbank- oder Laufzeitfehler');
      return error('Serverfehler. Bitte Datenbank-Binding und Schema im Cloudflare-Dashboard prüfen.', 500);
    }
  },
};
