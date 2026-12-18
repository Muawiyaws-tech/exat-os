// Admin: user accounts, security log, security settings.
import { HttpError, json, now, readJson, audit, normEmail, validEmail, getSettings } from './util.js';
import { requireAdmin, publicUser, issueInvite, issueReset } from './auth.js';

async function loadUser(env, id) {
  const u = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(String(id)).first();
  if (!u) throw new HttpError(404, 'not_found', 'User not found');
  return u;
}

async function ownerCount(env) {
  return (await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role='owner' AND status='active'").first()).n;
}

function canManage(actor, target) {
  // Only an owner may change owners or admins.
  if (actor.role === 'owner') return true;
  return target.role === 'member';
}

export async function listUsers(req, env) {
  await requireAdmin(req, env);
  const rows = await env.DB.prepare(
    `SELECT u.*, (SELECT COUNT(*) FROM sessions s WHERE s.user_id=u.id AND s.expires_at>?) AS sessions FROM users u ORDER BY u.created_at`,
  ).bind(now()).all();
  return json({ users: rows.results.map((u) => ({ ...publicUser(u), sessions: u.sessions, locked: u.locked_until > now(), totp: !!u.totp_secret })) });
}

export async function createUser(req, env) {
  const s = await requireAdmin(req, env);
  const body = await readJson(req, 8192);
  const email = normEmail(body.email);
  const name = String(body.name || '').trim().slice(0, 80);
  const role = ['owner', 'admin', 'member'].includes(body.role) ? body.role : 'member';
  if (!validEmail(email) || !name) throw new HttpError(400, 'invalid_input', 'Name and a valid email are required');
  if (role !== 'member' && s.user.role !== 'owner') throw new HttpError(403, 'forbidden', 'Only an owner can create admins');
  const memberId = body.memberId === null || body.memberId === '' || body.memberId === undefined ? null : Number(body.memberId);
  if (memberId !== null && !Number.isFinite(memberId)) throw new HttpError(400, 'invalid_input', 'Invalid member');
  if (memberId !== null) {
    const taken = await env.DB.prepare('SELECT id FROM users WHERE member_id=?').bind(memberId).first();
    if (taken) throw new HttpError(409, 'member_taken', 'This team member already has an account');
  }
  const exists = await env.DB.prepare('SELECT id FROM users WHERE email=?').bind(email).first();
  if (exists) throw new HttpError(409, 'email_taken', 'Email already in use');
  const phone = String(body.phone || '').replace(/[^\d+]/g, '').slice(0, 20) || null;
  const id = crypto.randomUUID();
  await env.DB.prepare("INSERT INTO users(id,email,name,phone,role,member_id,status,created_at,mfa_method) VALUES(?,?,?,?,?,?,'invited',?,'email')")
    .bind(id, email, name, phone, role, memberId, now()).run();
  const user = await loadUser(env, id);
  const inv = await issueInvite(env, req, user, s.user.name);
  await audit(env, req, s.user.id, 'user_invited', { target: id, email, role, memberId });
  return json({ ok: true, user: publicUser(user), inviteLink: inv.link, emailed: inv.emailed }, 201);
}

export async function updateUser(req, env, id) {
  const s = await requireAdmin(req, env);
  const target = await loadUser(env, id);
  if (!canManage(s.user, target)) throw new HttpError(403, 'forbidden', 'Only an owner can change this account');
  const body = await readJson(req, 8192);
  const changes = {};
  if (body.name !== undefined) {
    const n = String(body.name).trim().slice(0, 80);
    if (!n) throw new HttpError(400, 'invalid_input', 'Name required');
    changes.name = n;
  }
  if (body.phone !== undefined) changes.phone = String(body.phone || '').replace(/[^\d+]/g, '').slice(0, 20) || null;
  if (body.role !== undefined) {
    if (!['owner', 'admin', 'member'].includes(body.role)) throw new HttpError(400, 'invalid_input', 'Invalid role');
    if (body.role !== 'member' && s.user.role !== 'owner') throw new HttpError(403, 'forbidden', 'Only an owner can grant admin');
    if (target.role === 'owner' && body.role !== 'owner' && (await ownerCount(env)) <= 1) throw new HttpError(409, 'last_owner', 'Keep at least one owner');
    changes.role = body.role;
  }
  if (body.memberId !== undefined) {
    const m = body.memberId === null || body.memberId === '' ? null : Number(body.memberId);
    if (m !== null) {
      const taken = await env.DB.prepare('SELECT id FROM users WHERE member_id=? AND id<>?').bind(m, target.id).first();
      if (taken) throw new HttpError(409, 'member_taken', 'This team member already has an account');
    }
    changes.member_id = m;
  }
  if (body.status !== undefined) {
    if (!['active', 'disabled'].includes(body.status)) throw new HttpError(400, 'invalid_input', 'Invalid status');
    if (target.id === s.user.id && body.status === 'disabled') throw new HttpError(409, 'self', 'You cannot disable your own account');
    if (target.status === 'invited' && body.status === 'active') throw new HttpError(409, 'invited', 'The user must accept the invite first');
    if (target.role === 'owner' && body.status === 'disabled' && (await ownerCount(env)) <= 1) throw new HttpError(409, 'last_owner', 'Keep at least one owner');
    changes.status = body.status;
  }
  if (body.resetMfa) {
    changes.mfa_method = 'email';
    changes.totp_secret = null;
  }
  if (body.unlock) {
    changes.locked_until = 0;
    changes.failed_count = 0;
  }
  const keys = Object.keys(changes);
  if (keys.length) {
    await env.DB.prepare(`UPDATE users SET ${keys.map((k) => `${k}=?`).join(', ')} WHERE id=?`).bind(...keys.map((k) => changes[k]), target.id).run();
  }
  if (changes.status === 'disabled' || changes.role !== undefined) {
    await env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(target.id).run();
  }
  await audit(env, req, s.user.id, 'user_updated', { target: target.id, changes: { ...changes, totp_secret: undefined } });
  return json({ ok: true, user: publicUser(await loadUser(env, target.id)) });
}

export async function userAction(req, env, id, action) {
  const s = await requireAdmin(req, env);
  const target = await loadUser(env, id);
  if (!canManage(s.user, target)) throw new HttpError(403, 'forbidden', 'Only an owner can change this account');
  if (action === 'invite') {
    if (target.status !== 'invited') throw new HttpError(409, 'not_invited', 'Account already active');
    const r = await issueInvite(env, req, target, s.user.name);
    await audit(env, req, s.user.id, 'invite_resent', { target: target.id });
    return json({ ok: true, link: r.link, emailed: r.emailed });
  }
  if (action === 'reset') {
    if (target.status !== 'active') throw new HttpError(409, 'not_active', 'Account is not active');
    const r = await issueReset(env, req, target);
    await audit(env, req, s.user.id, 'reset_link_issued', { target: target.id });
    return json({ ok: true, link: r.link, emailed: r.emailed });
  }
  if (action === 'revoke') {
    await env.DB.batch([
      env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(target.id),
      env.DB.prepare('DELETE FROM trusted_devices WHERE user_id=?').bind(target.id),
    ]);
    await audit(env, req, s.user.id, 'sessions_revoked', { target: target.id });
    return json({ ok: true });
  }
  throw new HttpError(404, 'not_found', 'Unknown action');
}

export async function deleteUser(req, env, id) {
  const s = await requireAdmin(req, env);
  const target = await loadUser(env, id);
  if (!canManage(s.user, target)) throw new HttpError(403, 'forbidden', 'Only an owner can delete this account');
  if (target.id === s.user.id) throw new HttpError(409, 'self', 'You cannot delete your own account');
  if (target.role === 'owner' && (await ownerCount(env)) <= 1) throw new HttpError(409, 'last_owner', 'Keep at least one owner');
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(target.id),
    env.DB.prepare('DELETE FROM trusted_devices WHERE user_id=?').bind(target.id),
    env.DB.prepare('DELETE FROM challenges WHERE user_id=?').bind(target.id),
    env.DB.prepare('DELETE FROM users WHERE id=?').bind(target.id),
  ]);
  await audit(env, req, s.user.id, 'user_deleted', { target: target.id, email: target.email });
  return json({ ok: true });
}

export async function auditLog(req, env) {
  await requireAdmin(req, env);
  const url = new URL(req.url);
  const before = Number(url.searchParams.get('before')) || Number.MAX_SAFE_INTEGER;
  const rows = await env.DB.prepare(
    'SELECT a.id, a.at, a.action, a.detail, a.ip, u.name, u.email FROM audit a LEFT JOIN users u ON u.id=a.user_id WHERE a.id<? ORDER BY a.id DESC LIMIT 100',
  ).bind(before).all();
  return json({ entries: rows.results.map((r) => ({ ...r, detail: r.detail ? JSON.parse(r.detail) : null })) });
}

export async function getSecuritySettings(req, env) {
  await requireAdmin(req, env);
  return json({ settings: await getSettings(env) });
}

export async function putSecuritySettings(req, env) {
  const s = await requireAdmin(req, env);
  if (s.user.role !== 'owner') throw new HttpError(403, 'forbidden', 'Only an owner can change security settings');
  const body = await readJson(req, 4096);
  const cur = await getSettings(env);
  const clamp = (v, lo, hi, d) => (Number.isFinite(Number(v)) ? Math.min(hi, Math.max(lo, Math.round(Number(v)))) : d);
  const next = {
    requireMfa: body.requireMfa === undefined ? cur.requireMfa : !!body.requireMfa,
    sessionHours: clamp(body.sessionHours, 1, 24, cur.sessionHours),
    rememberDays: clamp(body.rememberDays, 1, 30, cur.rememberDays),
    trustDays: clamp(body.trustDays, 0, 60, cur.trustDays),
  };
  await env.DB.prepare("UPDATE meta SET value=? WHERE key='settings'").bind(JSON.stringify(next)).run();
  await audit(env, req, s.user.id, 'security_settings', next);
  return json({ ok: true, settings: next });
}
