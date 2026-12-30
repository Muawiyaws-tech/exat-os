// End-to-end API tests against `wrangler dev` (local D1, DEV_OUTBOX=1).
// Run: npm run dev:reset & npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { pbkdf2Sync, createHmac } from 'node:crypto';

const BASE = process.env.BASE || 'http://localhost:8787';
const SETUP = 'dev-setup-token-123456';

// Same derivation as public/assets/auth.js
const kdf = (email, password) => pbkdf2Sync(password, `exat-os:v1:${email.trim().toLowerCase()}`, 600000, 32, 'sha256').toString('hex');

class Client {
  constructor() { this.jar = new Map(); }
  async req(method, path, body, headers = {}) {
    const h = { 'x-exat': '1', ...headers };
    if (body !== undefined) h['content-type'] = 'application/json';
    if (this.jar.size) h.cookie = [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ');
    const r = await fetch(BASE + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual' });
    for (const c of r.headers.getSetCookie()) {
      const [kv, ...attrs] = c.split(';');
      const [k, v] = kv.split('=');
      if (attrs.some((a) => /max-age=0/i.test(a.trim()))) this.jar.delete(k.trim());
      else this.jar.set(k.trim(), v);
    }
    const text = await r.text();
    let data; try { data = JSON.parse(text); } catch { data = text; }
    return { status: r.status, data, headers: r.headers };
  }
}

async function outbox() {
  const r = await fetch(BASE + '/api/dev/outbox');
  return (await r.json()).messages;
}
async function lastCode(to) {
  const m = (await outbox()).filter((x) => x.to === to).at(-1);
  return (m.text.match(/\b\d{6}\b/) || [m.text])[0];
}
async function lastLink(to, kind) {
  const m = (await outbox()).filter((x) => x.to === to).at(-1);
  return m.text.match(new RegExp(`#${kind}=([\\w-]+)`))[1];
}

async function signIn(c, email, password, trust = false) {
  const r = await c.req('POST', '/api/auth/login', { email, key: kdf(email, password) });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  if (r.data.mfa) {
    if (r.data.mfa.method !== 'email') {
      const rs = await c.req('POST', '/api/auth/resend', { challenge: r.data.mfa.challenge, method: 'email' });
      assert.equal(rs.status, 200, JSON.stringify(rs.data));
    }
    const v = await c.req('POST', '/api/auth/verify', { challenge: r.data.mfa.challenge, code: await lastCode(email), trustDevice: trust });
    assert.equal(v.status, 200, JSON.stringify(v.data));
  }
}

const OWNER = 'owner@exat.test', OWNER_PW = 'Owner-Strong-Pass-2026!';
const owner = new Client();

test('setup is protected and one-time', async () => {
  const c = new Client();
  assert.deepEqual((await c.req('GET', '/api/setup')).data, { needed: true, emailCode: true });
  const bad = await c.req('POST', '/api/setup', { setupToken: 'wrong', email: OWNER, name: 'Owner', key: kdf(OWNER, OWNER_PW) });
  assert.equal(bad.status, 403);
  // emailed code: only the configured owner address gets one, and the reply never says which
  const before = (await outbox()).length;
  assert.equal((await c.req('POST', '/api/setup/code', { email: 'stranger@exat.test' })).status, 200);
  assert.equal((await outbox()).length, before);
  assert.equal((await c.req('POST', '/api/setup/code', { email: OWNER })).status, 200);
  const code = await lastCode(OWNER);
  const wrongUser = await c.req('POST', '/api/setup', { setupToken: code, email: 'stranger@exat.test', name: 'X', key: kdf('stranger@exat.test', OWNER_PW) });
  assert.equal(wrongUser.status, 403);
  const ok = await c.req('POST', '/api/setup', { setupToken: code, email: OWNER, name: 'المدير', key: kdf(OWNER, OWNER_PW) });
  assert.equal(ok.status, 200);
  // fresh database (version 0): a plain state load must still return full data, not "unchanged"
  await signIn(c, OWNER, OWNER_PW);
  const st = await c.req('GET', '/api/state');
  assert.equal(st.status, 200);
  assert.equal(st.data.full, true, JSON.stringify(st.data));
  assert.ok(st.data.access);
  const again = await c.req('POST', '/api/setup', { setupToken: SETUP, email: 'x@exat.test', name: 'X', key: kdf('x@exat.test', 'whatever-pass-1') });
  assert.equal(again.status, 403);
});

test('csrf: missing header or foreign origin is rejected', async () => {
  const r1 = await fetch(BASE + '/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  assert.equal(r1.status, 403);
  const r2 = await fetch(BASE + '/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json', 'x-exat': '1', origin: 'https://evil.example' }, body: '{}' });
  assert.equal(r2.status, 403);
});

test('app shell requires a session; security headers set', async () => {
  const r = await fetch(BASE + '/', { redirect: 'manual' });
  assert.equal(r.status, 302);
  assert.match(r.headers.get('location'), /\/login$/);
  assert.match(r.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
  const s = await fetch(BASE + '/api/state');
  assert.equal(s.status, 401);
});

test('login: wrong password generic error, then email OTP, session cookie flags', async () => {
  const bad = await owner.req('POST', '/api/auth/login', { email: OWNER, key: kdf(OWNER, 'nope-nope-nope') });
  assert.equal(bad.status, 401);
  assert.equal(bad.data.error, 'invalid_credentials');
  const unknown = await owner.req('POST', '/api/auth/login', { email: 'ghost@exat.test', key: kdf('ghost@exat.test', 'nope-nope-nope') });
  assert.equal(unknown.status, 401);
  assert.equal(unknown.data.error, 'invalid_credentials');
  const r = await owner.req('POST', '/api/auth/login', { email: OWNER, key: kdf(OWNER, OWNER_PW) });
  assert.equal(r.status, 200);
  assert.equal(r.data.mfa.method, 'email');
  assert.ok(!owner.jar.has('exat_sid'), 'no session before OTP');
  const wrong = await owner.req('POST', '/api/auth/verify', { challenge: r.data.mfa.challenge, code: '000000' });
  assert.equal(wrong.status, 401);
  const code = await lastCode(OWNER);
  const raw = await fetch(BASE + '/api/auth/verify', { method: 'POST', headers: { 'x-exat': '1', 'content-type': 'application/json' }, body: JSON.stringify({ challenge: r.data.mfa.challenge, code }) });
  assert.equal(raw.status, 200);
  const sc = raw.headers.getSetCookie().join('\n');
  assert.match(sc, /HttpOnly/);
  assert.match(sc, /SameSite=Strict/);
  // the challenge is single-use
  const reuse = await owner.req('POST', '/api/auth/verify', { challenge: r.data.mfa.challenge, code });
  assert.equal(reuse.status, 400);
  await signIn(owner, OWNER, OWNER_PW, true);
  const me = await owner.req('GET', '/api/me');
  assert.equal(me.data.user.role, 'owner');
});

test('trusted device skips OTP', async () => {
  const r = await owner.req('POST', '/api/auth/login', { email: OWNER, key: kdf(OWNER, OWNER_PW) });
  assert.equal(r.status, 200);
  assert.equal(r.data.mfa, undefined);
});

const seed = {
  team: [
    { id: 1, name: 'مدير الإنتاج', role: 'مدير الإنتاج', office: 'المكتب الرئيسي – إدلب', rate: 900, wageUnit: 'شهري' },
    { id: 2, name: 'سارة', role: 'مصممة', office: 'المكتب الرئيسي – إدلب', rate: 400, wageUnit: 'شهري' },
    { id: 3, name: 'أحمد', role: 'مونتير', office: 'فرع تجريبي', rate: 300, wageUnit: 'شهري' },
  ],
  clients: [{ id: 1, name: 'عميل أ', rate: 1500 }, { id: 2, name: 'عميل ب', rate: 800 }],
  tasks: [
    { id: 11, title: 'تصميم', client: 'عميل أ', member: 'سارة', status: 'writing', office: 'المكتب الرئيسي – إدلب' },
    { id: 12, title: 'مونتاج', client: 'عميل ب', member: 'أحمد', status: 'editing', office: 'فرع تجريبي' },
  ],
  payments: [{ id: 99, kind: 'client', personId: 1, amount: 500, date: '2026-12-01' }],
};

test('admin writes data; ops validated', async () => {
  const ops = [];
  for (const [c, list] of Object.entries(seed)) for (const v of list) ops.push({ c, id: String(v.id), v });
  ops.push({ c: 'single:offices', v: ['المكتب الرئيسي – إدلب', 'فرع تجريبي'] });
  const r = await owner.req('POST', '/api/state/ops', { ops });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.rejected.length, 0);
  const bad = await owner.req('POST', '/api/state/ops', { ops: [{ c: 'users', id: '1', v: {} }] });
  assert.equal(bad.status, 400);
  const mismatch = await owner.req('POST', '/api/state/ops', { ops: [{ c: 'tasks', id: '5', v: { id: 6 } }] });
  assert.equal(mismatch.status, 400);
  const s = await owner.req('GET', '/api/state');
  assert.equal(s.data.data.tasks.length, 2);
  assert.equal(s.data.data.payments.length, 1);
  const same = await owner.req('GET', `/api/state?since=${s.data.ver}`);
  assert.equal(same.data.unchanged, true);
});

const STAFF = 'sara@exat.test', STAFF_PW = 'Sara-Strong-Pass-2026!';
const staff = new Client();
let staffId;

test('invite flow: admin invites, invite link sets password, member signs in', async () => {
  const r = await owner.req('POST', '/api/admin/users', { email: STAFF, name: 'سارة', role: 'member', memberId: 2 });
  assert.equal(r.status, 201, JSON.stringify(r.data));
  staffId = r.data.user.id;
  const token = await lastLink(STAFF, 'invite');
  const chk = await staff.req('POST', '/api/auth/check-token', { kind: 'invite', token });
  assert.equal(chk.data.email, STAFF);
  const acc = await staff.req('POST', '/api/auth/accept-invite', { token, key: kdf(STAFF, STAFF_PW) });
  assert.equal(acc.status, 200);
  const reuse = await staff.req('POST', '/api/auth/accept-invite', { token, key: kdf(STAFF, 'another-pass-123') });
  assert.equal(reuse.status, 400);
  await signIn(staff, STAFF, STAFF_PW);
  const dup = await owner.req('POST', '/api/admin/users', { email: 'x2@exat.test', name: 'x', memberId: 2 });
  assert.equal(dup.status, 409);
});

test('staff sees only own tasks, no finance, no pay data', async () => {
  const s = await staff.req('GET', '/api/state');
  assert.equal(s.status, 200);
  const d = s.data.data;
  assert.deepEqual(d.tasks.map((t) => t.id), [11]);
  assert.equal(d.payments.length, 0);
  assert.ok(d.team.every((m) => m.rate === null));
  assert.ok(d.clients.every((c) => c.rate == null));
  assert.equal(d.team.length, 1);
  assert.equal(s.data.access.admin, false);
  assert.equal(s.data.access.memberId, 2);
});

test('staff writes are checked field by field', async () => {
  const t = seed.tasks[0];
  // advance own task one stage: allowed
  let r = await staff.req('POST', '/api/state/ops', { ops: [{ c: 'tasks', id: '11', v: { ...t, status: 'shooting' } }] });
  assert.equal(r.data.rejected.length, 0, JSON.stringify(r.data));
  // skip stages: denied
  r = await staff.req('POST', '/api/state/ops', { ops: [{ c: 'tasks', id: '11', v: { ...t, status: 'done' } }] });
  assert.equal(r.data.rejected[0].reason, 'task_status');
  // rename/reassign: denied
  r = await staff.req('POST', '/api/state/ops', { ops: [{ c: 'tasks', id: '11', v: { ...t, status: 'shooting', member: 'أحمد' } }] });
  assert.equal(r.data.rejected.length, 1);
  // other people's task, payments, team pay, delete, create: denied
  r = await staff.req('POST', '/api/state/ops', { ops: [
    { c: 'tasks', id: '12', v: { ...seed.tasks[1], status: 'review' } },
    { c: 'payments', id: '100', v: { id: 100, amount: 1 } },
    { c: 'team', id: '2', v: { ...seed.team[1], rate: 99999 } },
    { c: 'tasks', id: '11', v: null },
    { c: 'tasks', id: '13', v: { id: 13, title: 'x', member: 'سارة' } },
    { c: 'single:accessProfiles', v: { 2: { role: 'admin', scope: 'all', pages: ['finance'], actions: ['financeManage'] } } },
  ] });
  assert.equal(r.data.rejected.length, 6);
  // own comment: allowed; forged author: denied
  const cur = { ...t, status: 'shooting' };
  r = await staff.req('POST', '/api/state/ops', { ops: [{ c: 'tasks', id: '11', v: { ...cur, comments: [{ authorId: 2, author: 'سارة', text: 'جاهز', at: 'x' }] } }] });
  assert.equal(r.data.rejected.length, 0);
  r = await staff.req('POST', '/api/state/ops', { ops: [{ c: 'tasks', id: '11', v: { ...cur, comments: [{ authorId: 2, author: 'سارة', text: 'جاهز', at: 'x' }, { authorId: 1, text: 'fake' }] } }] });
  assert.equal(r.data.rejected.length, 1);
  const s = await owner.req('GET', '/api/state');
  const stored = s.data.data.tasks.find((x) => x.id === 11);
  assert.equal(stored.status, 'shooting');
  assert.equal(stored.member, 'سارة');
  assert.equal(s.data.data.team.find((m) => m.id === 2).rate, 400);
});

test('staff cannot use admin APIs', async () => {
  assert.equal((await staff.req('GET', '/api/admin/users')).status, 403);
  assert.equal((await staff.req('POST', '/api/admin/users', { email: 'z@exat.test', name: 'z', role: 'owner' })).status, 403);
  assert.equal((await staff.req('GET', '/api/admin/audit')).status, 403);
});

test('custom access profile widens scope (server-enforced)', async () => {
  const r = await owner.req('POST', '/api/state/ops', { ops: [{ c: 'single:accessProfiles', v: { 2: { role: 'production', scope: 'all', office: 'المكتب الرئيسي – إدلب', pages: ['tasks', 'mine'], actions: ['taskManage', 'taskProgress'] } } }] });
  assert.equal(r.data.rejected.length, 0);
  const s = await staff.req('GET', '/api/state');
  assert.equal(s.data.data.tasks.length, 2);
  assert.equal(s.data.data.payments.length, 0);
  const w = await staff.req('POST', '/api/state/ops', { ops: [{ c: 'tasks', id: '14', v: { id: 14, title: 'جديد', member: 'أحمد' } }] });
  assert.equal(w.data.rejected.length, 0);
  await owner.req('POST', '/api/state/ops', { ops: [{ c: 'single:accessProfiles', v: {} }, { c: 'tasks', id: '14', v: null }] });
});

test('blobs: upload, fetch (auth only)', async () => {
  const data = 'A'.repeat(5000);
  const r = await staff.req('POST', '/api/blobs', { data });
  assert.equal(r.status, 200);
  const id = r.data.id.split(':')[1];
  const g = await staff.req('GET', `/api/blobs/${id}`);
  assert.equal(g.data.data, data);
  assert.equal((await new Client().req('GET', `/api/blobs/${id}`)).status, 401);
});

test('authenticator (TOTP) setup and login', async () => {
  const st = await staff.req('POST', '/api/me/mfa', { method: 'totp', currentKey: kdf(STAFF, STAFF_PW) });
  assert.equal(st.status, 200);
  const totp = (secret, t = Date.now()) => {
    const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = '';
    for (const ch of secret) bits += A.indexOf(ch).toString(2).padStart(5, '0');
    const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
    const h = createHmac('sha1', key).update(buf).digest();
    const o = h[19] & 15;
    return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
  };
  const wrongPw = await staff.req('POST', '/api/me/mfa', { method: 'totp', currentKey: kdf(STAFF, 'wrong-password-x') });
  assert.equal(wrongPw.status, 401);
  const st2 = await staff.req('POST', '/api/me/mfa', { method: 'totp', currentKey: kdf(STAFF, STAFF_PW) });
  const ok = await staff.req('POST', '/api/me/mfa/confirm', { challenge: st2.data.challenge, code: totp(st2.data.secret) });
  assert.equal(ok.status, 200, JSON.stringify(ok.data));
  const c = new Client();
  const r = await c.req('POST', '/api/auth/login', { email: STAFF, key: kdf(STAFF, STAFF_PW) });
  assert.equal(r.data.mfa.method, 'totp');
  assert.ok(r.data.mfa.alternatives.includes('email'));
  // same code was consumed at setup: replay must fail within the window
  const replay = await c.req('POST', '/api/auth/verify', { challenge: r.data.mfa.challenge, code: totp(st2.data.secret) });
  assert.equal(replay.status, 401);
  const next = await c.req('POST', '/api/auth/verify', { challenge: r.data.mfa.challenge, code: totp(st2.data.secret, Date.now() + 30000) });
  assert.equal(next.status, 200, JSON.stringify(next.data));
});

test('forgot password: no account enumeration, reset ends sessions', async () => {
  const c = new Client();
  const a = await c.req('POST', '/api/auth/forgot', { email: 'ghost@exat.test' });
  const b = await c.req('POST', '/api/auth/forgot', { email: STAFF });
  assert.equal(a.status, 200);
  assert.deepEqual(a.data, b.data);
  const token = await lastLink(STAFF, 'reset');
  const NEW = 'Sara-New-Pass-2026!!';
  const r = await c.req('POST', '/api/auth/reset', { token, key: kdf(STAFF, NEW) });
  assert.equal(r.status, 200);
  assert.equal((await staff.req('GET', '/api/me')).status, 401, 'old session ended');
  const old = await c.req('POST', '/api/auth/login', { email: STAFF, key: kdf(STAFF, STAFF_PW) });
  assert.equal(old.status, 401);
  assert.equal((await c.req('POST', '/api/auth/reset', { token, key: kdf(STAFF, 'x-another-pass-1') })).status, 400);
});

test('lockout after 5 wrong passwords', async () => {
  const c = new Client();
  for (let i = 0; i < 5; i++) await c.req('POST', '/api/auth/login', { email: STAFF, key: kdf(STAFF, `wrong-${i}-password`) });
  const r = await c.req('POST', '/api/auth/login', { email: STAFF, key: kdf(STAFF, 'Sara-New-Pass-2026!!') });
  assert.equal(r.status, 429);
  assert.equal(r.data.error, 'locked');
  const u = await owner.req('PATCH', `/api/admin/users/${staffId}`, { unlock: true });
  assert.equal(u.status, 200);
});

test('admin: disable ends sessions; owner protections; audit log', async () => {
  const c = new Client();
  await signIn(c, STAFF, 'Sara-New-Pass-2026!!');
  assert.equal((await c.req('GET', '/api/me')).status, 200);
  assert.equal((await owner.req('PATCH', `/api/admin/users/${staffId}`, { status: 'disabled' })).status, 200);
  assert.equal((await c.req('GET', '/api/me')).status, 401);
  const me = (await owner.req('GET', '/api/me')).data.user;
  assert.equal((await owner.req('PATCH', `/api/admin/users/${me.id}`, { status: 'disabled' })).status, 409);
  assert.equal((await owner.req('PATCH', `/api/admin/users/${me.id}`, { role: 'member' })).status, 409);
  const log = await owner.req('GET', '/api/admin/audit');
  const actions = new Set(log.data.entries.map((e) => e.action));
  for (const a of ['login', 'login_failed', 'account_locked', 'password_reset', 'write_denied', 'user_invited']) assert.ok(actions.has(a), a);
});

test('logout ends the session', async () => {
  const r = await owner.req('POST', '/api/auth/logout');
  assert.equal(r.status, 200);
  assert.equal((await owner.req('GET', '/api/me')).status, 401);
});
