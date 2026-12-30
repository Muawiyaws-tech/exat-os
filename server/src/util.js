// Shared helpers: responses, crypto, cookies, rate limiting, audit.
const enc = new TextEncoder();

export const now = () => Date.now();

export class HttpError extends Error {
  constructor(status, code, message, extra) {
    super(message || code);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

export function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
  });
}

export function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function b64url(buf) {
  let s = btoa(String.fromCharCode(...new Uint8Array(buf)));
  return s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

export const randomToken = (n = 32) => b64url(randomBytes(n));

export function randomCode(digits = 6) {
  // Uniform 6-digit code using rejection sampling.
  const max = 10 ** digits;
  const limit = Math.floor(0xffffffff / max) * max;
  let x;
  do {
    x = crypto.getRandomValues(new Uint32Array(1))[0];
  } while (x >= limit);
  return String(x % max).padStart(digits, '0');
}

export async function sha256(data) {
  return hex(await crypto.subtle.digest('SHA-256', typeof data === 'string' ? enc.encode(data) : data));
}

export async function hmac(keyStr, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(keyStr), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
}

export function safeEqual(a, b) {
  a = String(a ?? '');
  b = String(b ?? '');
  const ea = enc.encode(a), eb = enc.encode(b);
  if (ea.length !== eb.length) {
    // still do the comparison work to avoid trivial timing leaks
    crypto.subtle.timingSafeEqual?.(ea, ea);
    return false;
  }
  if (crypto.subtle.timingSafeEqual) return crypto.subtle.timingSafeEqual(ea, eb);
  let r = 0;
  for (let i = 0; i < ea.length; i++) r |= ea[i] ^ eb[i];
  return r === 0;
}

// Passwords are stretched in the browser (PBKDF2-SHA256, 600k iterations, salt bound to the email)
// so the Worker stays inside its CPU budget. The server then stores HMAC(pepper, salt || key):
// a leaked database alone cannot be attacked without the pepper, and every guess still costs 600k rounds.
export async function hashKey(env, key, salt) {
  return hmac(requireSecret(env, 'PEPPER'), `pw:v1:${salt}:${key}`);
}

export function validKey(key) {
  return typeof key === 'string' && /^[0-9a-f]{64}$/.test(key);
}

export function requireSecret(env, name) {
  const v = env[name];
  if (!v || String(v).length < 16) throw new HttpError(500, 'server_misconfigured', `Missing secret ${name}`);
  return String(v);
}

// AES-GCM for authenticator secrets at rest.
async function encKey(env) {
  const secret = requireSecret(env, 'ENC_KEY');
  let raw;
  try { raw = /^[A-Za-z0-9+/_=-]+$/.test(secret) ? fromB64(secret) : null; } catch { raw = null; }
  // Any long passphrase works: non-base64 values (or short ones) are hashed into a 256-bit key.
  const keyBytes = raw && raw.length >= 32
    ? raw.slice(0, 32)
    : new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret)));
  return crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function encrypt(env, text) {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await encKey(env), enc.encode(text));
  return `${b64url(iv)}.${b64url(ct)}`;
}

export async function decrypt(env, blob) {
  const [iv, ct] = String(blob).split('.');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(iv) }, await encKey(env), fromB64(ct));
  return new TextDecoder().decode(pt);
}

export function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.get('cookie') || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

export function isSecure(req) {
  return new URL(req.url).protocol === 'https:';
}

// __Host- prefix: Secure, Path=/, no Domain. Falls back to a plain name on http://localhost for development.
export function cookieName(req, base) {
  return isSecure(req) ? `__Host-${base}` : base;
}

export function setCookie(req, base, value, maxAgeSec) {
  const parts = [`${cookieName(req, base)}=${encodeURIComponent(value)}`, 'Path=/', 'HttpOnly', 'SameSite=Strict'];
  if (isSecure(req)) parts.push('Secure');
  if (maxAgeSec !== undefined) parts.push(`Max-Age=${Math.max(0, Math.floor(maxAgeSec))}`);
  return parts.join('; ');
}

export function clearCookie(req, base) {
  return setCookie(req, base, '', 0);
}

export function clientIp(req) {
  return req.headers.get('cf-connecting-ip') || req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || '0.0.0.0';
}

export function userAgent(req) {
  return (req.headers.get('user-agent') || '').slice(0, 200);
}

export async function readJson(req, maxBytes = 2 * 1024 * 1024) {
  const len = Number(req.headers.get('content-length') || 0);
  if (len > maxBytes) throw new HttpError(413, 'too_large', 'Request too large');
  const text = await req.text();
  if (text.length > maxBytes) throw new HttpError(413, 'too_large', 'Request too large');
  try {
    const v = JSON.parse(text || '{}');
    if (!v || typeof v !== 'object') throw 0;
    return v;
  } catch {
    throw new HttpError(400, 'bad_json', 'Invalid JSON');
  }
}

// Fixed-window counter stored in D1. Returns true when the action is allowed.
export async function rateLimit(env, key, limit, windowMs) {
  const t = now();
  const row = await env.DB.prepare('SELECT count, window_start FROM rate_limits WHERE key=?').bind(key).first();
  if (!row || t - row.window_start >= windowMs) {
    await env.DB.prepare('INSERT INTO rate_limits(key,count,window_start) VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET count=1, window_start=excluded.window_start').bind(key, t).run();
    return true;
  }
  if (row.count >= limit) return false;
  await env.DB.prepare('UPDATE rate_limits SET count=count+1 WHERE key=?').bind(key).run();
  return true;
}

export async function limitOrThrow(env, key, limit, windowMs) {
  if (!(await rateLimit(env, key, limit, windowMs))) {
    throw new HttpError(429, 'rate_limited', 'Too many attempts, try again later');
  }
}

export async function audit(env, req, userId, action, detail) {
  try {
    await env.DB.prepare('INSERT INTO audit(at,user_id,action,detail,ip) VALUES(?,?,?,?,?)')
      .bind(now(), userId || null, action, detail ? JSON.stringify(detail).slice(0, 2000) : null, req ? clientIp(req) : null)
      .run();
  } catch (e) {
    console.error('audit failed', e);
  }
}

export function normEmail(e) {
  return String(e || '').trim().toLowerCase();
}

export function validEmail(e) {
  return /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/.test(e) && e.length <= 254;
}

export function maskEmail(e) {
  const [u, d] = String(e).split('@');
  return `${u.slice(0, 2)}${'•'.repeat(Math.max(1, u.length - 2))}@${d}`;
}

export function maskPhone(p) {
  const s = String(p || '');
  return s.length > 4 ? `${'•'.repeat(s.length - 4)}${s.slice(-4)}` : s;
}

export async function getSettings(env) {
  const row = await env.DB.prepare("SELECT value FROM meta WHERE key='settings'").first();
  const base = { requireMfa: true, sessionHours: 12, rememberDays: 14, trustDays: 30 };
  try {
    return { ...base, ...JSON.parse(row?.value || '{}') };
  } catch {
    return base;
  }
}
