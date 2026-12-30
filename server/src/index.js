// EXAT OS Worker: serves the app and its API from one origin.
import { HttpError, json } from './util.js';
import * as auth from './auth.js';
import * as admin from './admin.js';
import * as state from './state.js';
import { isDevOutbox } from './notify.js';

const CSP = [
  "default-src 'self'",
  // The app is a single HTML file with inline handlers; everything else is locked to this origin.
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' data: https://fonts.gstatic.com",
  "img-src 'self' data: blob:",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "form-action 'self'",
  "base-uri 'none'",
  "object-src 'none'",
].join('; ');

function secure(res, req) {
  const h = new Headers(res.headers);
  h.set('content-security-policy', CSP);
  h.set('x-content-type-options', 'nosniff');
  h.set('x-frame-options', 'DENY');
  h.set('referrer-policy', 'no-referrer');
  h.set('permissions-policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  h.set('cross-origin-opener-policy', 'same-origin');
  h.set('cross-origin-resource-policy', 'same-origin');
  if (new URL(req.url).protocol === 'https:') h.set('strict-transport-security', 'max-age=63072000; includeSubDomains; preload');
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}

// Mutating API calls must come from our own pages: custom header + same Origin (blocks CSRF).
function checkCsrf(req) {
  if (req.method === 'GET' || req.method === 'HEAD') return;
  if (req.headers.get('x-exat') !== '1') throw new HttpError(403, 'csrf', 'Forbidden');
  const origin = req.headers.get('origin');
  if (origin && origin !== new URL(req.url).origin) throw new HttpError(403, 'csrf', 'Forbidden');
}

const routes = [
  ['POST', /^\/api\/auth\/login$/, auth.login],
  ['POST', /^\/api\/auth\/verify$/, auth.verifyLogin],
  ['POST', /^\/api\/auth\/resend$/, auth.resendLogin],
  ['POST', /^\/api\/auth\/logout$/, auth.logout],
  ['POST', /^\/api\/auth\/forgot$/, auth.forgot],
  ['POST', /^\/api\/auth\/check-token$/, auth.checkToken],
  ['POST', /^\/api\/auth\/reset$/, auth.resetPassword],
  ['POST', /^\/api\/auth\/accept-invite$/, auth.acceptInvite],
  ['GET', /^\/api\/setup$/, auth.setupStatus],
  ['POST', /^\/api\/setup$/, auth.setup],
  ['POST', /^\/api\/setup\/code$/, auth.setupCode],
  ['GET', /^\/api\/me$/, auth.me],
  ['POST', /^\/api\/me\/password$/, auth.changePassword],
  ['POST', /^\/api\/me\/mfa$/, auth.startMfaSetup],
  ['POST', /^\/api\/me\/mfa\/confirm$/, auth.confirmMfaSetup],
  ['GET', /^\/api\/me\/sessions$/, auth.mySessions],
  ['POST', /^\/api\/me\/sessions\/revoke$/, auth.revokeMySession],
  ['GET', /^\/api\/admin\/users$/, admin.listUsers],
  ['POST', /^\/api\/admin\/users$/, admin.createUser],
  ['PATCH', /^\/api\/admin\/users\/([\w-]{1,64})$/, admin.updateUser],
  ['DELETE', /^\/api\/admin\/users\/([\w-]{1,64})$/, admin.deleteUser],
  ['POST', /^\/api\/admin\/users\/([\w-]{1,64})\/(invite|reset|revoke)$/, admin.userAction],
  ['GET', /^\/api\/admin\/audit$/, admin.auditLog],
  ['GET', /^\/api\/admin\/settings$/, admin.getSecuritySettings],
  ['PUT', /^\/api\/admin\/settings$/, admin.putSecuritySettings],
  ['GET', /^\/api\/state$/, state.getState],
  ['POST', /^\/api\/state\/ops$/, state.applyOps],
  ['POST', /^\/api\/blobs$/, state.putBlob],
  ['GET', /^\/api\/blobs\/([0-9a-f]{64})$/, state.getBlob],
];

async function api(req, env, path) {
  checkCsrf(req);
  if (path === '/api/dev/outbox' && isDevOutbox(env) && ['localhost', '127.0.0.1'].includes(new URL(req.url).hostname)) {
    const row = await env.DB.prepare("SELECT value FROM meta WHERE key='dev_outbox'").first();
    return json({ messages: row ? JSON.parse(row.value) : [] });
  }
  for (const [method, re, fn] of routes) {
    const m = path.match(re);
    if (m) {
      if (req.method !== method) continue;
      return fn(req, env, ...m.slice(1));
    }
  }
  throw new HttpError(404, 'not_found', 'Not found');
}

async function asset(req, env, path) {
  const url = new URL(req.url);
  url.pathname = path;
  url.search = '';
  return env.ASSETS.fetch(new Request(url, { headers: req.headers }));
}

async function handle(req, env) {
  const url = new URL(req.url);
  const path = url.pathname;
  if (path.startsWith('/api/')) {
    try {
      return await api(req, env, path);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.code, message: e.message, ...(e.extra || {}) }, e.status);
      console.error(e);
      return json({ error: 'server_error', message: 'Unexpected error' }, 500);
    }
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') return new Response('Method not allowed', { status: 405 });
  if (path === '/' || path === '/index.html') {
    // The app shell is only served to signed-in users.
    const s = await auth.getSession(req, env);
    if (!s) return Response.redirect(`${url.origin}/login`, 302);
    const res = await asset(req, env, '/index.html');
    const h = new Headers(res.headers);
    h.set('cache-control', 'no-store');
    return new Response(res.body, { status: res.status, headers: h });
  }
  if (path === '/login' || path === '/login.html') return asset(req, env, '/login.html');
  if (path.startsWith('/assets/') || path === '/favicon.png' || path === '/robots.txt') {
    const res = await asset(req, env, path);
    if (res.status === 200 || res.status === 304) return res;
  }
  return new Response('Not found', { status: 404, headers: { 'content-type': 'text/plain' } });
}

export default {
  async fetch(req, env) {
    return secure(await handle(req, env), req);
  },
  // Daily cleanup of expired rows.
  async scheduled(event, env) {
    const t = Date.now();
    await env.DB.batch([
      env.DB.prepare('DELETE FROM sessions WHERE expires_at<?').bind(t),
      env.DB.prepare('DELETE FROM challenges WHERE expires_at<?').bind(t - 86400000),
      env.DB.prepare('DELETE FROM trusted_devices WHERE expires_at<?').bind(t),
      env.DB.prepare('DELETE FROM rate_limits WHERE window_start<?').bind(t - 86400000),
      env.DB.prepare('DELETE FROM audit WHERE at<?').bind(t - 365 * 86400000),
    ]);
  },
};
