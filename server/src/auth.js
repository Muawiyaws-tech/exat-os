// Accounts, sessions, MFA (email / authenticator / SMS / WhatsApp), password reset, invites, first-run setup.
import {
  HttpError, json, now, randomToken, randomCode, sha256, hmac, safeEqual, hashKey, validKey, requireSecret,
  encrypt, decrypt, parseCookies, cookieName, setCookie, clearCookie, clientIp, userAgent, readJson,
  limitOrThrow, rateLimit, audit, normEmail, validEmail, maskEmail, maskPhone, getSettings,
} from './util.js';
import { sendEmail, sendSms, sendWhatsApp, templates, channels } from './notify.js';
import { newTotpSecret, verifyTotp, otpauthUri } from './totp.js';

const SID = 'exat_sid';
const TD = 'exat_td';
const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const OTP_TTL = 10 * MIN;
const RESET_TTL = 30 * MIN;
const INVITE_TTL = 72 * HOUR;
const MAX_FAILS = 5;
const LOCK_MS = 15 * MIN;

export const publicUser = (u) => ({
  id: u.id, email: u.email, name: u.name, phone: u.phone || '', role: u.role, memberId: u.member_id ?? null,
  status: u.status, mfaMethod: u.mfa_method, lastLoginAt: u.last_login_at || null, createdAt: u.created_at,
});

const codeHash = (env, id, code) => hmac(requireSecret(env, 'PEPPER'), `otp:${id}:${code}`);

// ---------- sessions ----------
export async function getSession(req, env) {
  const token = parseCookies(req)[cookieName(req, SID)];
  if (!token || token.length > 100) return null;
  const idHash = await sha256(token);
  const row = await env.DB.prepare(
    `SELECT u.*, s.id_hash AS s_id, s.expires_at AS s_expires, s.last_seen AS s_seen, s.idle_ms AS s_idle, s.created_at AS s_created FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id_hash=?`,
  ).bind(idHash).first();
  if (!row) return null;
  const t = now();
  if (row.s_expires < t || t - row.s_seen > row.s_idle || row.status !== 'active') {
    await env.DB.prepare('DELETE FROM sessions WHERE id_hash=?').bind(idHash).run();
    return null;
  }
  // A password change after the session started ends that session.
  if (row.pw_changed_at && row.pw_changed_at > row.s_created) {
    await env.DB.prepare('DELETE FROM sessions WHERE id_hash=?').bind(idHash).run();
    return null;
  }
  if (t - row.s_seen > 5 * MIN) {
    await env.DB.prepare('UPDATE sessions SET last_seen=? WHERE id_hash=?').bind(t, idHash).run();
  }
  return { sessionId: idHash, user: row };
}

export async function requireUser(req, env) {
  const s = await getSession(req, env);
  if (!s) throw new HttpError(401, 'unauthenticated', 'Sign in required');
  return s;
}

export async function requireAdmin(req, env) {
  const s = await requireUser(req, env);
  if (!['owner', 'admin'].includes(s.user.role)) throw new HttpError(403, 'forbidden', 'Admins only');
  return s;
}

async function createSession(req, env, user, remember) {
  const settings = await getSettings(env);
  const token = randomToken(32);
  const t = now();
  const life = remember ? settings.rememberDays * DAY : settings.sessionHours * HOUR;
  const idle = remember ? settings.rememberDays * DAY : Math.min(settings.sessionHours, 12) * HOUR;
  await env.DB.batch([
    env.DB.prepare('INSERT INTO sessions(id_hash,user_id,created_at,last_seen,expires_at,idle_ms,ip,ua) VALUES(?,?,?,?,?,?,?,?)')
      .bind(await sha256(token), user.id, t, t, t + life, idle, clientIp(req), userAgent(req)),
    env.DB.prepare('UPDATE users SET last_login_at=?, failed_count=0, locked_until=0 WHERE id=?').bind(t, user.id),
    env.DB.prepare('DELETE FROM sessions WHERE expires_at<?').bind(t),
    env.DB.prepare('DELETE FROM challenges WHERE expires_at<?').bind(t - DAY),
  ]);
  return setCookie(req, SID, token, remember ? life / 1000 : undefined);
}

async function trustedDevice(req, env, userId) {
  const tok = parseCookies(req)[cookieName(req, TD)];
  if (!tok || tok.length > 100) return false;
  const row = await env.DB.prepare('SELECT user_id, expires_at FROM trusted_devices WHERE token_hash=?').bind(await sha256(tok)).first();
  return !!row && row.user_id === userId && row.expires_at > now();
}

async function trustCookie(req, env, userId) {
  const settings = await getSettings(env);
  const tok = randomToken(32);
  const exp = now() + settings.trustDays * DAY;
  await env.DB.prepare('INSERT INTO trusted_devices(token_hash,user_id,expires_at,ua) VALUES(?,?,?,?)').bind(await sha256(tok), userId, exp, userAgent(req)).run();
  return setCookie(req, TD, tok, settings.trustDays * DAY / 1000);
}

// ---------- challenges ----------
async function newChallenge(env, userId, kind, ttl, { code = null, meta = null } = {}) {
  const token = randomToken(32);
  const id = await sha256(token);
  await env.DB.prepare('INSERT INTO challenges(id_hash,user_id,kind,code_hash,expires_at,meta) VALUES(?,?,?,?,?,?)')
    .bind(id, userId, kind, code ? await codeHash(env, id, code) : null, now() + ttl, meta ? JSON.stringify(meta) : null)
    .run();
  return { token, id };
}

async function loadChallenge(env, token, kind) {
  if (typeof token !== 'string' || token.length < 20 || token.length > 100) throw new HttpError(400, 'invalid_challenge', 'Invalid or expired');
  const id = await sha256(token);
  const c = await env.DB.prepare('SELECT * FROM challenges WHERE id_hash=? AND kind=?').bind(id, kind).first();
  if (!c || c.used || c.expires_at < now()) throw new HttpError(400, 'invalid_challenge', 'Invalid or expired');
  c.meta = c.meta ? JSON.parse(c.meta) : {};
  return c;
}

async function deliverOtp(env, user, method, code) {
  if (method === 'sms') return sendSms(env, user.phone, `EXAT OS: رمز التحقق ${code} (صالح 10 دقائق). لا تشاركه.`);
  if (method === 'whatsapp') return sendWhatsApp(env, user.phone, code);
  return sendEmail(env, user.email, templates.otp(code, 10));
}

function destination(user, method) {
  if (method === 'totp') return 'تطبيق المصادقة';
  if (method === 'sms' || method === 'whatsapp') return maskPhone(user.phone);
  return maskEmail(user.email);
}

async function startLoginMfa(env, user, method) {
  const ch = channels(env);
  if ((method === 'sms' && !ch.sms) || (method === 'whatsapp' && !ch.whatsapp) || ((method === 'sms' || method === 'whatsapp') && !user.phone)) method = 'email';
  if (method === 'totp' && !user.totp_secret) method = 'email';
  if (method === 'totp') {
    const c = await newChallenge(env, user.id, 'login', OTP_TTL, { meta: { method } });
    return { token: c.token, method, to: destination(user, method) };
  }
  const code = randomCode(6);
  const c = await newChallenge(env, user.id, 'login', OTP_TTL, { code, meta: { method, lastSent: now() } });
  await deliverOtp(env, user, method, code);
  return { token: c.token, method, to: destination(user, method) };
}

// ---------- handlers ----------
export async function login(req, env) {
  const ip = clientIp(req);
  await limitOrThrow(env, `login:ip:${ip}`, 30, 15 * MIN);
  const body = await readJson(req, 4096);
  const email = normEmail(body.email);
  const key = String(body.key || '');
  if (!validEmail(email) || !validKey(key)) throw new HttpError(400, 'invalid_credentials', 'Invalid email or password');
  await limitOrThrow(env, `login:acct:${email}`, 20, 15 * MIN);
  const user = await env.DB.prepare('SELECT * FROM users WHERE email=?').bind(email).first();
  if (!user || user.status !== 'active' || !user.pw_hash) {
    await hashKey(env, key, 'dummy-salt-to-equalize-timing');
    await audit(env, req, user?.id, 'login_failed', { email, reason: user ? user.status : 'unknown' });
    throw new HttpError(401, 'invalid_credentials', 'Invalid email or password');
  }
  if (user.locked_until > now()) {
    throw new HttpError(429, 'locked', 'Account temporarily locked', { retryAfter: Math.ceil((user.locked_until - now()) / 1000) });
  }
  const ok = safeEqual(await hashKey(env, key, user.pw_salt), user.pw_hash);
  if (!ok) {
    const fails = user.failed_count + 1;
    if (fails >= MAX_FAILS) {
      await env.DB.prepare('UPDATE users SET failed_count=0, locked_until=? WHERE id=?').bind(now() + LOCK_MS, user.id).run();
      await audit(env, req, user.id, 'account_locked', { fails });
      try {
        await sendEmail(env, user.email, templates.alert('قفل مؤقت للحساب', `تم قفل حسابك في EXAT OS لمدة 15 دقيقة بعد ${fails} محاولات دخول فاشلة من العنوان ${ip}. إذا لم تكن أنت، غيّر كلمة المرور فوراً وأبلغ الإدارة.`));
      } catch {}
    } else {
      await env.DB.prepare('UPDATE users SET failed_count=? WHERE id=?').bind(fails, user.id).run();
      await audit(env, req, user.id, 'login_failed', { reason: 'password' });
    }
    throw new HttpError(401, 'invalid_credentials', 'Invalid email or password');
  }
  const remember = !!body.remember;
  const settings = await getSettings(env);
  if (!settings.requireMfa || (await trustedDevice(req, env, user.id))) {
    const cookie = await createSession(req, env, user, remember);
    await audit(env, req, user.id, 'login', { mfa: settings.requireMfa ? 'trusted_device' : 'off' });
    return json({ ok: true, user: publicUser(user) }, 200, { 'set-cookie': cookie });
  }
  await env.DB.prepare('UPDATE users SET failed_count=0 WHERE id=?').bind(user.id).run();
  const mfa = await startLoginMfa(env, user, user.mfa_method);
  await env.DB.prepare('UPDATE challenges SET meta=json_set(meta,\'$.remember\',json(?)) WHERE id_hash=?').bind(JSON.stringify(remember), await sha256(mfa.token)).run();
  return json({ ok: true, mfa: { challenge: mfa.token, method: mfa.method, to: mfa.to, alternatives: altMethods(env, user, mfa.method) } });
}

function altMethods(env, user, current) {
  const ch = channels(env);
  const list = [];
  if (current !== 'email' && ch.email) list.push('email');
  if (current !== 'totp' && user.totp_secret) list.push('totp');
  if (current !== 'sms' && ch.sms && user.phone) list.push('sms');
  if (current !== 'whatsapp' && ch.whatsapp && user.phone) list.push('whatsapp');
  return list;
}

export async function verifyLogin(req, env) {
  await limitOrThrow(env, `verify:ip:${clientIp(req)}`, 40, 15 * MIN);
  const body = await readJson(req, 4096);
  const c = await loadChallenge(env, body.challenge, 'login');
  const user = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(c.user_id).first();
  if (!user || user.status !== 'active') throw new HttpError(400, 'invalid_challenge', 'Invalid or expired');
  if (c.attempts >= 5) {
    await env.DB.prepare('UPDATE challenges SET used=1 WHERE id_hash=?').bind(c.id_hash).run();
    throw new HttpError(429, 'too_many_attempts', 'Too many attempts, sign in again');
  }
  await env.DB.prepare('UPDATE challenges SET attempts=attempts+1 WHERE id_hash=?').bind(c.id_hash).run();
  const code = String(body.code || '').replace(/\s/g, '');
  let ok = false;
  if (c.meta.method === 'totp') {
    const secret = await decrypt(env, user.totp_secret);
    const counter = await verifyTotp(secret, code);
    if (counter > user.totp_last) {
      ok = true;
      await env.DB.prepare('UPDATE users SET totp_last=? WHERE id=?').bind(counter, user.id).run();
    }
  } else if (/^\d{6}$/.test(code)) {
    ok = safeEqual(await codeHash(env, c.id_hash, code), c.code_hash);
  }
  if (!ok) {
    await audit(env, req, user.id, 'mfa_failed', { method: c.meta.method });
    throw new HttpError(401, 'invalid_code', 'Invalid code', { attemptsLeft: Math.max(0, 4 - c.attempts) });
  }
  await env.DB.prepare('UPDATE challenges SET used=1 WHERE id_hash=?').bind(c.id_hash).run();
  const headers = new Headers({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  headers.append('set-cookie', await createSession(req, env, user, !!c.meta.remember));
  if (body.trustDevice) headers.append('set-cookie', await trustCookie(req, env, user.id));
  await audit(env, req, user.id, 'login', { mfa: c.meta.method, trusted: !!body.trustDevice });
  return new Response(JSON.stringify({ ok: true, user: publicUser(user) }), { headers });
}

export async function resendLogin(req, env) {
  const body = await readJson(req, 4096);
  const c = await loadChallenge(env, body.challenge, 'login');
  const user = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(c.user_id).first();
  if (!user || user.status !== 'active') throw new HttpError(400, 'invalid_challenge', 'Invalid or expired');
  if (c.sends >= 4) throw new HttpError(429, 'rate_limited', 'Too many codes requested');
  if (c.meta.lastSent && now() - c.meta.lastSent < 30000) throw new HttpError(429, 'wait', 'Wait before requesting a new code', { retryAfter: 30 });
  const allowed = [c.meta.method, ...altMethods(env, user, c.meta.method)];
  const method = allowed.includes(body.method) ? body.method : c.meta.method;
  const meta = { ...c.meta, method, lastSent: now() };
  let codeH = null;
  if (method !== 'totp') {
    const code = randomCode(6);
    codeH = await codeHash(env, c.id_hash, code);
    await deliverOtp(env, user, method, code);
  }
  await env.DB.prepare('UPDATE challenges SET code_hash=?, meta=?, sends=sends+1, attempts=0, expires_at=? WHERE id_hash=?')
    .bind(codeH, JSON.stringify(meta), now() + OTP_TTL, c.id_hash).run();
  return json({ ok: true, method, to: destination(user, method), alternatives: altMethods(env, user, method) });
}

export async function logout(req, env) {
  const s = await getSession(req, env);
  if (s) {
    await env.DB.prepare('DELETE FROM sessions WHERE id_hash=?').bind(s.sessionId).run();
    await audit(env, req, s.user.id, 'logout');
  }
  return json({ ok: true }, 200, { 'set-cookie': clearCookie(req, SID) });
}

export async function forgot(req, env) {
  const ip = clientIp(req);
  await limitOrThrow(env, `forgot:ip:${ip}`, 8, HOUR);
  const body = await readJson(req, 4096);
  const email = normEmail(body.email);
  // Same answer whether or not the account exists.
  const reply = json({ ok: true });
  if (!validEmail(email)) return reply;
  if (!(await rateLimit(env, `forgot:acct:${email}`, 3, HOUR))) return reply;
  const user = await env.DB.prepare('SELECT * FROM users WHERE email=?').bind(email).first();
  if (!user || user.status !== 'active') {
    await audit(env, req, null, 'reset_requested_unknown', { email });
    return reply;
  }
  await env.DB.prepare("UPDATE challenges SET used=1 WHERE user_id=? AND kind='reset'").bind(user.id).run();
  const c = await newChallenge(env, user.id, 'reset', RESET_TTL);
  const link = `${env.APP_ORIGIN || new URL(req.url).origin}/login#reset=${c.token}`;
  try {
    await sendEmail(env, user.email, templates.reset(link, 30));
  } catch (e) {
    console.error('reset mail failed', e);
  }
  await audit(env, req, user.id, 'reset_requested');
  return reply;
}

export async function checkToken(req, env) {
  const body = await readJson(req, 4096);
  const kind = body.kind === 'invite' ? 'invite' : 'reset';
  const c = await loadChallenge(env, body.token, kind);
  const user = await env.DB.prepare('SELECT email,name FROM users WHERE id=?').bind(c.user_id).first();
  return json({ ok: true, email: user?.email, name: user?.name });
}

export async function resetPassword(req, env) {
  await limitOrThrow(env, `reset:ip:${clientIp(req)}`, 20, HOUR);
  const body = await readJson(req, 4096);
  if (!validKey(body.key)) throw new HttpError(400, 'invalid_password', 'Invalid password');
  const c = await loadChallenge(env, body.token, 'reset');
  const user = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(c.user_id).first();
  if (!user || user.status !== 'active') throw new HttpError(400, 'invalid_challenge', 'Invalid or expired');
  await setPassword(env, user, body.key);
  await env.DB.batch([
    env.DB.prepare('UPDATE challenges SET used=1 WHERE id_hash=?').bind(c.id_hash),
    env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(user.id),
    env.DB.prepare('DELETE FROM trusted_devices WHERE user_id=?').bind(user.id),
  ]);
  await audit(env, req, user.id, 'password_reset');
  try {
    await sendEmail(env, user.email, templates.alert('تم تغيير كلمة المرور', 'تم تعيين كلمة مرور جديدة لحسابك في EXAT OS وإغلاق كل الجلسات. إذا لم تقم بذلك تواصل مع الإدارة فوراً.'));
  } catch {}
  return json({ ok: true, email: user.email });
}

async function setPassword(env, user, key) {
  const salt = randomToken(16);
  const h = await hashKey(env, key, salt);
  await env.DB.prepare('UPDATE users SET pw_hash=?, pw_salt=?, pw_changed_at=?, failed_count=0, locked_until=0 WHERE id=?')
    .bind(h, salt, now(), user.id).run();
}

export async function acceptInvite(req, env) {
  await limitOrThrow(env, `invite:ip:${clientIp(req)}`, 20, HOUR);
  const body = await readJson(req, 4096);
  if (!validKey(body.key)) throw new HttpError(400, 'invalid_password', 'Invalid password');
  const c = await loadChallenge(env, body.token, 'invite');
  const user = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(c.user_id).first();
  if (!user || user.status !== 'invited') throw new HttpError(400, 'invalid_challenge', 'Invalid or expired');
  await setPassword(env, user, body.key);
  await env.DB.batch([
    env.DB.prepare("UPDATE users SET status='active' WHERE id=?").bind(user.id),
    env.DB.prepare("UPDATE challenges SET used=1 WHERE user_id=? AND kind='invite'").bind(user.id),
  ]);
  await audit(env, req, user.id, 'invite_accepted');
  return json({ ok: true, email: user.email });
}

export async function issueInvite(env, req, user, inviterName) {
  await env.DB.prepare("UPDATE challenges SET used=1 WHERE user_id=? AND kind='invite'").bind(user.id).run();
  const c = await newChallenge(env, user.id, 'invite', INVITE_TTL);
  const link = `${env.APP_ORIGIN || new URL(req.url).origin}/login#invite=${c.token}`;
  let emailed = false;
  try {
    await sendEmail(env, user.email, templates.invite(link, user.name, inviterName));
    emailed = true;
  } catch (e) {
    console.error('invite mail failed', e);
  }
  return { link, emailed };
}

export async function issueReset(env, req, user) {
  await env.DB.prepare("UPDATE challenges SET used=1 WHERE user_id=? AND kind='reset'").bind(user.id).run();
  const c = await newChallenge(env, user.id, 'reset', RESET_TTL);
  const link = `${env.APP_ORIGIN || new URL(req.url).origin}/login#reset=${c.token}`;
  let emailed = false;
  try {
    await sendEmail(env, user.email, templates.reset(link, 30));
    emailed = true;
  } catch {}
  return { link, emailed };
}

// First owner account. Only works while there are no users. Proof is either the SETUP_TOKEN secret,
// or (when OWNER_EMAIL is set) a one-time code emailed to that address, so nobody has to type a secret anywhere.
const SETUP_CODE_TTL = 15 * MIN;
const ownerEmail = (env) => normEmail(env.OWNER_EMAIL || '');

export async function setupStatus(req, env) {
  const n = await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();
  return json({ needed: !n?.n, emailCode: !!ownerEmail(env) && channels(env).email });
}

export async function setupCode(req, env) {
  await limitOrThrow(env, `setup_code:ip:${clientIp(req)}`, 5, HOUR);
  const body = await readJson(req, 1024);
  const n = await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();
  if (n?.n) throw new HttpError(403, 'setup_done', 'Setup already completed');
  const email = normEmail(body.email);
  const owner = ownerEmail(env);
  // Same answer whether or not the address matches, so the owner address can't be guessed from here.
  if (owner && validEmail(email) && safeEqual(email, owner)) {
    const code = randomCode(6);
    await env.DB.prepare("INSERT INTO meta(key,value) VALUES('setup_code',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
      .bind(JSON.stringify({ hash: await sha256(code), exp: now() + SETUP_CODE_TTL, fails: 0 }))
      .run();
    await sendEmail(env, owner, templates.otp(code, 15));
    await audit(env, req, null, 'setup_code_sent');
  }
  return json({ ok: true });
}

async function setupProofOk(env, email, proof) {
  if (env.SETUP_TOKEN && safeEqual(String(proof || ''), env.SETUP_TOKEN)) return true;
  const owner = ownerEmail(env);
  if (!owner || !safeEqual(email, owner)) return false;
  const row = await env.DB.prepare("SELECT value FROM meta WHERE key='setup_code'").first();
  if (!row) return false;
  const c = JSON.parse(row.value);
  if (c.exp < now() || c.fails >= MAX_FAILS) return false;
  if (safeEqual(await sha256(String(proof || '').trim()), c.hash)) {
    await env.DB.prepare("DELETE FROM meta WHERE key='setup_code'").run();
    return true;
  }
  c.fails += 1;
  await env.DB.prepare("UPDATE meta SET value=? WHERE key='setup_code'").bind(JSON.stringify(c)).run();
  return false;
}

export async function setup(req, env) {
  await limitOrThrow(env, `setup:ip:${clientIp(req)}`, 10, HOUR);
  const body = await readJson(req, 4096);
  const n = await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();
  if (n?.n) throw new HttpError(403, 'setup_done', 'Setup already completed');
  const email = normEmail(body.email);
  if (!env.SETUP_TOKEN && !ownerEmail(env)) requireSecret(env, 'SETUP_TOKEN');
  if (!(await setupProofOk(env, email, body.setupToken))) {
    await audit(env, req, null, 'setup_failed');
    throw new HttpError(403, 'bad_setup_token', 'Invalid setup token');
  }
  const name = String(body.name || '').trim().slice(0, 80);
  if (!validEmail(email) || !name || !validKey(body.key)) throw new HttpError(400, 'invalid_input', 'Invalid input');
  const id = crypto.randomUUID();
  await env.DB.prepare("INSERT INTO users(id,email,name,role,status,created_at,mfa_method) VALUES(?,?,?,?, 'active', ?, 'email')").bind(id, email, name, 'owner', now()).run();
  await setPassword(env, { id }, body.key);
  await audit(env, req, id, 'setup_owner', { email });
  return json({ ok: true });
}

// ---------- current user ----------
export async function me(req, env) {
  const { user } = await requireUser(req, env);
  const settings = await getSettings(env);
  return json({ user: publicUser(user), totp: !!user.totp_secret, channels: channels(env), settings: { requireMfa: settings.requireMfa } });
}

async function reauth(env, req, user, key) {
  await limitOrThrow(env, `reauth:${user.id}`, 10, 15 * MIN);
  if (!validKey(key) || !safeEqual(await hashKey(env, key, user.pw_salt), user.pw_hash)) {
    await audit(env, req, user.id, 'reauth_failed');
    throw new HttpError(401, 'wrong_password', 'Current password is incorrect');
  }
}

export async function changePassword(req, env) {
  const s = await requireUser(req, env);
  const body = await readJson(req, 4096);
  await reauth(env, req, s.user, body.currentKey);
  if (!validKey(body.newKey)) throw new HttpError(400, 'invalid_password', 'Invalid password');
  await setPassword(env, s.user, body.newKey);
  // Keep this session, end every other one.
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessions WHERE user_id=? AND id_hash<>?').bind(s.user.id, s.sessionId),
    env.DB.prepare('UPDATE sessions SET created_at=? WHERE id_hash=?').bind(now() + 1, s.sessionId),
  ]);
  await audit(env, req, s.user.id, 'password_changed');
  try {
    await sendEmail(env, s.user.email, templates.alert('تم تغيير كلمة المرور', 'تم تغيير كلمة مرور حسابك في EXAT OS وإغلاق الجلسات الأخرى. إذا لم تقم بذلك تواصل مع الإدارة فوراً.'));
  } catch {}
  return json({ ok: true });
}

export async function startMfaSetup(req, env) {
  const s = await requireUser(req, env);
  const body = await readJson(req, 4096);
  await reauth(env, req, s.user, body.currentKey);
  const method = body.method;
  if (method === 'email') {
    await env.DB.prepare("UPDATE users SET mfa_method='email' WHERE id=?").bind(s.user.id).run();
    await audit(env, req, s.user.id, 'mfa_changed', { method });
    return json({ ok: true, done: true });
  }
  await env.DB.prepare("UPDATE challenges SET used=1 WHERE user_id=? AND kind='mfa_setup'").bind(s.user.id).run();
  if (method === 'totp') {
    const secret = newTotpSecret();
    const c = await newChallenge(env, s.user.id, 'mfa_setup', 15 * MIN, { meta: { method, secret: await encrypt(env, secret) } });
    return json({ ok: true, challenge: c.token, secret, uri: otpauthUri(secret, s.user.email) });
  }
  if (method === 'sms' || method === 'whatsapp') {
    const ch = channels(env);
    if (!ch[method]) throw new HttpError(503, `${method}_not_configured`, 'Provider not configured');
    const phone = String(body.phone || '').replace(/[^\d+]/g, '');
    if (!/^\+\d{8,15}$/.test(phone)) throw new HttpError(400, 'invalid_phone', 'Phone must be in international format');
    await limitOrThrow(env, `mfa_setup_send:${s.user.id}`, 5, HOUR);
    const code = randomCode(6);
    const c = await newChallenge(env, s.user.id, 'mfa_setup', OTP_TTL, { code, meta: { method, phone } });
    await deliverOtp(env, { ...s.user, phone }, method, code);
    return json({ ok: true, challenge: c.token, to: maskPhone(phone) });
  }
  throw new HttpError(400, 'invalid_method', 'Unknown method');
}

export async function confirmMfaSetup(req, env) {
  const s = await requireUser(req, env);
  const body = await readJson(req, 4096);
  const c = await loadChallenge(env, body.challenge, 'mfa_setup');
  if (c.user_id !== s.user.id) throw new HttpError(400, 'invalid_challenge', 'Invalid or expired');
  if (c.attempts >= 5) throw new HttpError(429, 'too_many_attempts', 'Too many attempts');
  await env.DB.prepare('UPDATE challenges SET attempts=attempts+1 WHERE id_hash=?').bind(c.id_hash).run();
  const code = String(body.code || '').replace(/\s/g, '');
  if (c.meta.method === 'totp') {
    const secret = await decrypt(env, c.meta.secret);
    const counter = await verifyTotp(secret, code);
    if (counter < 0) throw new HttpError(401, 'invalid_code', 'Invalid code');
    await env.DB.prepare("UPDATE users SET mfa_method='totp', totp_secret=?, totp_last=? WHERE id=?").bind(c.meta.secret, counter, s.user.id).run();
  } else {
    if (!/^\d{6}$/.test(code) || !safeEqual(await codeHash(env, c.id_hash, code), c.code_hash)) throw new HttpError(401, 'invalid_code', 'Invalid code');
    await env.DB.prepare('UPDATE users SET mfa_method=?, phone=? WHERE id=?').bind(c.meta.method, c.meta.phone, s.user.id).run();
  }
  await env.DB.prepare('UPDATE challenges SET used=1 WHERE id_hash=?').bind(c.id_hash).run();
  await audit(env, req, s.user.id, 'mfa_changed', { method: c.meta.method });
  return json({ ok: true });
}

export async function mySessions(req, env) {
  const s = await requireUser(req, env);
  const rows = await env.DB.prepare('SELECT id_hash, created_at, last_seen, ip, ua FROM sessions WHERE user_id=? AND expires_at>? ORDER BY last_seen DESC').bind(s.user.id, now()).all();
  return json({
    sessions: rows.results.map((r) => ({ id: r.id_hash.slice(0, 16), current: r.id_hash === s.sessionId, createdAt: r.created_at, lastSeen: r.last_seen, ip: r.ip, ua: r.ua })),
  });
}

export async function revokeMySession(req, env) {
  const s = await requireUser(req, env);
  const body = await readJson(req, 4096);
  if (body.all) {
    await env.DB.prepare('DELETE FROM sessions WHERE user_id=? AND id_hash<>?').bind(s.user.id, s.sessionId).run();
    await env.DB.prepare('DELETE FROM trusted_devices WHERE user_id=?').bind(s.user.id).run();
    await audit(env, req, s.user.id, 'sessions_revoked_all');
    return json({ ok: true });
  }
  const prefix = String(body.id || '');
  if (!/^[0-9a-f]{16}$/.test(prefix)) throw new HttpError(400, 'invalid_input', 'Invalid session');
  await env.DB.prepare("DELETE FROM sessions WHERE user_id=? AND substr(id_hash,1,16)=?").bind(s.user.id, prefix).run();
  await audit(env, req, s.user.id, 'session_revoked');
  return json({ ok: true });
}
