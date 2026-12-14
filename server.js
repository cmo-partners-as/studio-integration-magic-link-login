// Magic-link + code login. Node 22, no framework, no dependencies.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { createAuth, LINK_MINUTES, SESSION_DAYS } from './lib/auth.js';
import { sendMail } from './lib/mail.js';

const PORT = Number(process.env.PORT) || 8000;
const PUBLIC_URL = (process.env.PUBLIC_URL || `http://localhost:${PORT}`).replace(/\/+$/, '');
const APP_NAME = process.env.APP_NAME || 'My app';
const SECURE = PUBLIC_URL.startsWith('https://');
const allowed = (process.env.ALLOWED_EMAILS || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);

const auth = createAuth({
  secret: process.env.SESSION_SECRET || '',
  baseUrl: PUBLIC_URL,
  sendMail,
  appName: APP_NAME,
  isAllowed: (email) => allowed.length === 0 || allowed.includes(email),
});

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const cookies = (req) => Object.fromEntries((req.headers.cookie || '').split(';').map((c) => c.trim().split('=')).filter((p) => p[0]).map(([k, ...v]) => [k, decodeURIComponent(v.join('='))]));
const setCookie = (name, value, maxAgeSeconds) =>
  `${name}=${encodeURIComponent(value)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAgeSeconds}${SECURE ? '; Secure' : ''}`;
// Last hop: the address the platform proxy saw. The first value can be typed in by the caller.
const ip = (req) => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',').pop().trim().replace(/^([^:]+):\d+$/, '$1');

function send(res, status, body, type = 'application/json', extra = {}) {
  res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store', ...extra });
  res.end(type === 'application/json' ? JSON.stringify(body) : body);
}
async function readJson(req) {
  const chunks = []; let size = 0;
  for await (const c of req) { size += c.length; if (size > 20_000) throw new Error('body too large'); chunks.push(c); }
  return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
}
/** Browsers send Origin on cross-site POSTs. Refuse a POST that comes from another site. */
const sameOrigin = (req) => !req.headers.origin || req.headers.origin === new URL(PUBLIC_URL).origin;
const page = (title, inner) => `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${esc(title)}</title>
<body style="font:16px/1.5 system-ui,sans-serif;max-width:26rem;margin:4rem auto;padding:0 1rem">${inner}</body></html>`;

const server = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const jar = cookies(req);
  try {
    if (req.method === 'GET' && url.pathname === '/health') return send(res, 200, { ok: true });

    if (req.method === 'GET' && url.pathname === '/') {
      const html = (await readFile(new URL('./public/index.html', import.meta.url), 'utf8')).replaceAll('{{APP_NAME}}', esc(APP_NAME));
      return send(res, 200, html, 'text/html; charset=utf-8');
    }

    if (req.method === 'POST' && url.pathname === '/api/login') {
      if (!sameOrigin(req)) return send(res, 403, { error: 'forbidden' });
      const { email } = await readJson(req);
      const r = await auth.requestLogin(email, { ip: ip(req), attemptCookie: jar.login_attempt });
      return send(res, 200, { ok: true, wait: r.wait }, 'application/json', { 'Set-Cookie': setCookie('login_attempt', r.attempt, LINK_MINUTES * 60) });
    }

    if (req.method === 'POST' && url.pathname === '/api/login/code') {
      if (!sameOrigin(req)) return send(res, 403, { error: 'forbidden' });
      const { code } = await readJson(req);
      const r = auth.verifyCode(code, jar.login_attempt, ip(req));
      if (r.error) return send(res, r.error === 'rate_limited' ? 429 : 401, { error: r.error });
      return send(res, 200, { ok: true, next: '/me' }, 'application/json', { 'Set-Cookie': setCookie('session', r.session, SESSION_DAYS * 86400) });
    }

    const link = url.pathname.match(/^\/auth\/([A-Za-z0-9_-]{20,100})$/);
    if (link && req.method === 'GET') {
      const who = auth.peekLink(link[1]);
      if (!who) return send(res, 400, page('Link expired', '<h1>This link has expired or was already used</h1><p><a href="/">Ask for a new one</a></p>'), 'text/html; charset=utf-8');
      return send(res, 200, page('Continue', `<h1>Continue as ${esc(who.email)}</h1><form method="post"><button style="font:inherit;padding:.6rem 1rem">Continue</button></form>`), 'text/html; charset=utf-8');
    }
    if (link && req.method === 'POST') {
      const r = auth.consumeLink(link[1]);
      if (!r) return send(res, 400, page('Link expired', '<h1>This link has expired or was already used</h1><p><a href="/">Ask for a new one</a></p>'), 'text/html; charset=utf-8');
      return send(res, 302, '', 'text/plain', { Location: '/me', 'Set-Cookie': setCookie('session', r.session, SESSION_DAYS * 86400) });
    }

    if (req.method === 'GET' && url.pathname === '/api/me') {
      const u = auth.currentUser(jar.session);
      return u ? send(res, 200, u) : send(res, 401, { error: 'not signed in' });
    }
    if (req.method === 'GET' && url.pathname === '/me') {
      const u = auth.currentUser(jar.session);
      if (!u) return send(res, 302, '', 'text/plain', { Location: '/' });
      return send(res, 200, page('You', `<h1>Signed in</h1><p>${esc(u.email)}</p><form method="post" action="/logout"><button style="font:inherit;padding:.6rem 1rem">Sign out</button></form>`), 'text/html; charset=utf-8');
    }
    if (req.method === 'POST' && url.pathname === '/logout') {
      if (!sameOrigin(req)) return send(res, 403, { error: 'forbidden' });
      auth.endSession(jar.session);
      return send(res, 302, '', 'text/plain', { Location: '/', 'Set-Cookie': setCookie('session', '', 0) });
    }
    send(res, 404, { error: 'not found' });
  } catch (e) {
    console.error(e.message);
    send(res, 500, { error: 'server error' });
  }
});
// On a public address the link and code must go by email. Printing them to the log would let anyone who reads the log sign in.
if (SECURE && !(process.env.CMO_MAIL_URL && process.env.CMO_MAIL_API_KEY && process.env.MAIL_FROM)) {
  console.error('PUBLIC_URL is https but CMO_MAIL_URL, CMO_MAIL_API_KEY or MAIL_FROM is not set. Refusing to start.');
  process.exit(1);
}
server.listen(PORT, () => console.log(`Listening on :${PORT}`));
