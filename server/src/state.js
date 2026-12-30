// Shared company data. Each record (task, client, employee, payment...) is a row, so many people
// can work at once and each change is checked against the writer's permissions.
import { HttpError, json, now, readJson, audit, sha256, limitOrThrow } from './util.js';
import { requireUser } from './auth.js';
import { accessFor, visibleData, checkWrite, canPage } from './perm.js';

export const COLLS = ['tasks', 'clients', 'team', 'history', 'expenses', 'workUnits', 'payments', 'adjustments', 'assets'];
export const SINGLES = ['offices', 'specialties', 'accessProfiles', 'rolesSeeded'];
const MAX_RECORD = 256 * 1024;
const MAX_OPS = 300;
const BLOB_RE = /^exatblob:[0-9a-f]{64}$/;

async function currentVer(env) {
  return Number((await env.DB.prepare("SELECT value FROM meta WHERE key='ver'").first())?.value || 0);
}

async function loadAll(env) {
  const rows = await env.DB.prepare('SELECT coll, id, data FROM records WHERE deleted=0').all();
  const d = Object.fromEntries(COLLS.map((c) => [c, []]));
  for (const r of rows.results) {
    if (r.coll === 'single') d[r.id] = JSON.parse(r.data);
    else if (d[r.coll]) d[r.coll].push(JSON.parse(r.data));
  }
  return d;
}

async function loadCtx(env, user) {
  if (user.role === 'owner' || user.role === 'admin') return accessFor(user, [], {});
  const rows = await env.DB.prepare("SELECT coll, id, data FROM records WHERE deleted=0 AND (coll='team' OR (coll='single' AND id='accessProfiles'))").all();
  const team = [];
  let ap = {};
  for (const r of rows.results) {
    if (r.coll === 'team') team.push(JSON.parse(r.data));
    else ap = JSON.parse(r.data) || {};
  }
  return accessFor(user, team, ap);
}

function ctxInfo(ctx) {
  return { admin: ctx.admin, memberId: ctx.member ? ctx.member.id : null, memberName: ctx.member?.name || null, profile: ctx.profile };
}

// GET /api/state?since=N
// Admins get a delta when `since` is given; everyone else gets their full visible snapshot when anything changed.
export async function getState(req, env) {
  const { user } = await requireUser(req, env);
  const ver = await currentVer(env);
  const sp = new URL(req.url).searchParams.get('since');
  // No `since` means a full load. Number(null) is 0, which equals the version of an empty database.
  const since = sp === null || sp === '' ? NaN : Number(sp);
  if (Number.isFinite(since) && since === ver) return json({ ver, unchanged: true });
  const ctx = await loadCtx(env, user);
  if (ctx.admin && Number.isFinite(since) && since > 0 && since < ver) {
    const rows = await env.DB.prepare('SELECT coll, id, data, deleted FROM records WHERE ver>?').bind(since).all();
    const changes = rows.results.map((r) => ({ c: r.coll === 'single' ? `single:${r.id}` : r.coll, id: r.id, v: r.deleted ? null : JSON.parse(r.data) }));
    return json({ ver, delta: true, changes, access: ctxInfo(ctx) });
  }
  const all = await loadAll(env);
  const data = visibleData(ctx, all);
  return json({ ver, full: true, data, access: ctxInfo(ctx) });
}

function validId(id) {
  return typeof id === 'string' && id.length > 0 && id.length <= 120;
}

// POST /api/state/ops  { ops: [{ c: 'tasks', id: '17', v: {...} | null }] }
export async function applyOps(req, env) {
  const { user } = await requireUser(req, env);
  await limitOrThrow(env, `ops:${user.id}`, 600, 60 * 1000);
  const body = await readJson(req, 4 * 1024 * 1024);
  const ops = Array.isArray(body.ops) ? body.ops : null;
  if (!ops || !ops.length || ops.length > MAX_OPS) throw new HttpError(400, 'invalid_ops', 'Invalid operations');
  const ctx = await loadCtx(env, user);
  // Load the previous version of every touched record in one query.
  const keyOf = (c, id) => `${c}\u0000${id}`;
  const norm = [];
  for (const op of ops) {
    let coll = op?.c, id = op?.id;
    if (typeof coll === 'string' && coll.startsWith('single:')) {
      id = coll.slice(7);
      if (!SINGLES.includes(id)) throw new HttpError(400, 'invalid_ops', 'Unknown collection');
      coll = 'single';
    } else if (!COLLS.includes(coll) || !validId(String(id ?? ''))) {
      throw new HttpError(400, 'invalid_ops', 'Unknown collection');
    }
    id = String(id);
    const v = op.v === undefined ? null : op.v;
    if (v !== null) {
      if (typeof v !== 'object' && coll !== 'single') throw new HttpError(400, 'invalid_ops', 'Invalid record');
      if (coll !== 'single' && !Array.isArray(v) && v.id !== undefined && String(v.id) !== id) throw new HttpError(400, 'invalid_ops', 'Record id mismatch');
    }
    const text = v === null ? null : JSON.stringify(v);
    if (text && text.length > MAX_RECORD) throw new HttpError(413, 'record_too_large', 'Record too large; attach files separately');
    norm.push({ coll, id, v, text });
  }
  const prevMap = new Map();
  for (let i = 0; i < norm.length; i += 50) {
    const part = norm.slice(i, i + 50);
    const where = part.map(() => '(coll=? AND id=?)').join(' OR ');
    const rows = await env.DB.prepare(`SELECT coll, id, data, deleted FROM records WHERE ${where}`).bind(...part.flatMap((o) => [o.coll, o.id])).all();
    for (const r of rows.results) prevMap.set(keyOf(r.coll, r.id), r.deleted ? null : JSON.parse(r.data));
  }
  const rejected = [];
  const accepted = [];
  for (const o of norm) {
    const prev = prevMap.get(keyOf(o.coll, o.id)) ?? null;
    const label = o.coll === 'single' ? `single:${o.id}` : o.coll;
    const reason = checkWrite(ctx, label, prev, o.v);
    if (reason) rejected.push({ c: label, id: o.id, reason });
    else if (JSON.stringify(prev) !== o.text) accepted.push(o);
  }
  if (rejected.length) await audit(env, req, user.id, 'write_denied', { rejected: rejected.slice(0, 20) });
  if (!accepted.length) return json({ ok: rejected.length === 0, ver: await currentVer(env), rejected });
  const verRow = await env.DB.prepare("UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='ver' RETURNING value").first();
  const ver = Number(verRow.value);
  const stmts = accepted.map((o) =>
    env.DB.prepare('INSERT INTO records(coll,id,data,ver,deleted,updated_by) VALUES(?,?,?,?,?,?) ON CONFLICT(coll,id) DO UPDATE SET data=excluded.data, ver=excluded.ver, deleted=excluded.deleted, updated_by=excluded.updated_by')
      .bind(o.coll, o.id, o.text, ver, o.v === null ? 1 : 0, user.id),
  );
  await env.DB.batch(stmts);
  const sensitive = accepted.filter((o) => ['payments', 'expenses', 'adjustments', 'workUnits', 'team', 'clients'].includes(o.coll) || o.coll === 'single');
  if (sensitive.length || accepted.some((o) => o.v === null)) {
    await audit(env, req, user.id, 'data_changed', { items: accepted.slice(0, 30).map((o) => `${o.coll}:${o.id}${o.v === null ? ':deleted' : ''}`), total: accepted.length });
  }
  return json({ ok: rejected.length === 0, ver, rejected });
}

// Attachments and logos are stored apart from records, addressed by their SHA-256.
export async function putBlob(req, env) {
  const { user } = await requireUser(req, env);
  await limitOrThrow(env, `blob:${user.id}`, 300, 60 * 60 * 1000);
  const body = await readJson(req, 3 * 1024 * 1024);
  const data = body.data;
  if (typeof data !== 'string' || !data.length || data.length > 2_000_000) throw new HttpError(413, 'blob_too_large', 'File too large');
  const id = await sha256(data);
  await env.DB.prepare('INSERT OR IGNORE INTO blobs(id,data,size,created_by,created_at) VALUES(?,?,?,?,?)').bind(id, data, data.length, user.id, now()).run();
  return json({ ok: true, id: `exatblob:${id}` });
}

export async function getBlob(req, env, id) {
  await requireUser(req, env);
  if (!/^[0-9a-f]{64}$/.test(id)) throw new HttpError(404, 'not_found', 'Not found');
  const row = await env.DB.prepare('SELECT data FROM blobs WHERE id=?').bind(id).first();
  if (!row) throw new HttpError(404, 'not_found', 'Not found');
  return new Response(JSON.stringify({ data: row.data }), {
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'private, max-age=31536000, immutable' },
  });
}

export { BLOB_RE };
