// EXAT OS client sync: loads the signed-in user's data from the server, starts the app,
// and sends each change as small record-level operations. The server re-checks every write.
(() => {
  'use strict';
  const COLLS = ['tasks', 'clients', 'team', 'history', 'expenses', 'workUnits', 'payments', 'adjustments', 'assets'];
  const SINGLES = ['offices', 'specialties', 'accessProfiles'];
  const BLOB_MIN = 2048;
  const MARK = 'exatblob:';

  // Accessors for the app's top-level `let` bindings (shared global lexical scope).
  const G = {
    get tasks() { return tasks; }, set tasks(v) { tasks = v; },
    get clients() { return clients; }, set clients(v) { clients = v; },
    get team() { return team; }, set team(v) { team = v; members = team.map((m) => m.name); },
    get history() { return history; }, set history(v) { history = v; },
    get expenses() { return expenses; }, set expenses(v) { expenses = v; },
    get workUnits() { return workUnits; }, set workUnits(v) { workUnits = v; },
    get payments() { return payments; }, set payments(v) { payments = v; },
    get adjustments() { return adjustments; }, set adjustments(v) { adjustments = v; },
    get assets() { return assets; }, set assets(v) { assets = v; },
    get offices() { return offices; }, set offices(v) { offices = v; },
    get specialties() { return specialties; }, set specialties(v) { specialties = v; },
    get accessProfiles() { return accessProfiles; }, set accessProfiles(v) { accessProfiles = v; },
  };

  const state = {
    me: null, access: null, ver: 0,
    baseline: new Map(), // key -> serialized record (with blob markers)
    blobByData: new Map(), dataByBlob: new Map(),
    dirty: false, sending: false, timer: 0, failures: 0, status: 'idle', pendingRender: false, booted: false,
  };

  async function api(path, opts = {}) {
    const r = await fetch(path, {
      method: opts.method || 'GET',
      headers: { 'x-exat': '1', ...(opts.body !== undefined ? { 'content-type': 'application/json' } : {}) },
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      credentials: 'same-origin',
    });
    if (r.status === 401) {
      location.replace('/login');
      throw new Error('unauthenticated');
    }
    let data = {};
    try { data = await r.json(); } catch {}
    if (!r.ok) throw Object.assign(new Error(data.error || 'error'), { status: r.status, data });
    return data;
  }

  // ---------- keys & serialization ----------
  function fnv(s) {
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193); }
    return (h >>> 0).toString(36);
  }
  function recordId(coll, r) {
    if (coll === 'history') {
      const at = r.at instanceof Date ? r.at.toISOString() : String(r.at ?? '');
      return `${r.taskId}|${r.stage}|${r.memberId}|${at}`.slice(0, 120);
    }
    if (r && r.id !== undefined && r.id !== null && r.id !== '') return String(r.id);
    return `h:${fnv(JSON.stringify(r))}`;
  }
  // Replace long embedded files with blob markers. Unknown blobs are collected for upload.
  function serialize(v, uploads) {
    return JSON.stringify(v, (k, x) => {
      if (typeof x === 'string' && x.length >= BLOB_MIN && (k === 'data' || k === 'url' || x.length > 16384)) {
        const known = state.blobByData.get(x);
        if (known) return known;
        if (uploads) uploads.add(x);
        return x;
      }
      return x;
    });
  }

  function snapshot(uploads) {
    const out = new Map();
    for (const c of COLLS) {
      for (const r of G[c] || []) out.set(`${c}\u0000${recordId(c, r)}`, serialize(r, uploads));
    }
    for (const s of SINGLES) out.set(`single:${s}\u0000${s}`, serialize(G[s] ?? null, uploads));
    return out;
  }

  // ---------- blobs ----------
  function collectMarkers(v, set) {
    if (typeof v === 'string') { if (v.startsWith(MARK) && v.length === MARK.length + 64) set.add(v); return; }
    if (Array.isArray(v)) { for (const x of v) collectMarkers(x, set); return; }
    if (v && typeof v === 'object') for (const k in v) collectMarkers(v[k], set);
  }
  function inflate(v) {
    if (typeof v === 'string') return v.startsWith(MARK) && state.dataByBlob.has(v) ? state.dataByBlob.get(v) : v;
    if (Array.isArray(v)) return v.map(inflate);
    if (v && typeof v === 'object') { const o = {}; for (const k in v) o[k] = inflate(v[k]); return o; }
    return v;
  }
  async function fetchBlobs(markers) {
    const list = [...markers].filter((m) => !state.dataByBlob.has(m));
    let i = 0;
    const worker = async () => {
      while (i < list.length) {
        const m = list[i++];
        try {
          const r = await api(`/api/blobs/${m.slice(MARK.length)}`);
          state.dataByBlob.set(m, r.data);
          state.blobByData.set(r.data, m);
        } catch (e) { console.warn('blob missing', m); }
      }
    };
    await Promise.all(Array.from({ length: Math.min(6, list.length) }, worker));
  }
  async function uploadBlobs(set) {
    for (const data of set) {
      if (state.blobByData.has(data)) continue;
      const r = await api('/api/blobs', { method: 'POST', body: { data } });
      state.blobByData.set(data, r.id);
      state.dataByBlob.set(r.id, data);
    }
  }

  // ---------- push ----------
  function queue() {
    state.dirty = true;
    setStatus('pending');
    clearTimeout(state.timer);
    state.timer = setTimeout(flush, 350);
  }

  async function flush() {
    if (!state.booted) return;
    if (state.sending) { state.dirty = true; return; }
    state.dirty = false;
    state.sending = true;
    try {
      const uploads = new Set();
      snapshot(uploads);
      if (uploads.size) { setStatus('saving'); await uploadBlobs(uploads); }
      const now = snapshot();
      const ops = [];
      for (const [k, v] of now) {
        if (state.baseline.get(k) !== v) {
          const [c, id] = k.split('\u0000');
          ops.push({ k, c, id, v: JSON.parse(v), text: v });
        }
      }
      for (const k of state.baseline.keys()) {
        if (!now.has(k)) { const [c, id] = k.split('\u0000'); ops.push({ k, c, id, v: null, text: undefined }); }
      }
      if (!ops.length) { setStatus('saved'); return; }
      setStatus('saving');
      let rejected = [];
      for (const chunk of chunks(ops)) {
        const r = await api('/api/state/ops', { method: 'POST', body: { ops: chunk.map(({ c, id, v }) => ({ c, id, v })) } });
        const bad = new Set(r.rejected.map((x) => `${x.c}\u0000${x.id}`));
        for (const o of chunk) {
          if (bad.has(o.k)) continue;
          if (o.text === undefined) state.baseline.delete(o.k); else state.baseline.set(o.k, o.text);
        }
        rejected = rejected.concat(r.rejected);
        state.ver = Math.max(state.ver, r.ver);
      }
      state.failures = 0;
      if (rejected.length) {
        console.warn('rejected', rejected);
        window.flash?.('بعض التعديلات غير مسموحة لحسابك وتم التراجع عنها');
        state.resync = true;
      }
      setStatus('saved');
    } catch (e) {
      if (e.message === 'unauthenticated') return;
      state.failures++;
      state.dirty = true;
      setStatus('offline');
      if (e.status === 413) window.flash?.('الملف أو السجل كبير جداً للحفظ');
      clearTimeout(state.timer);
      state.timer = setTimeout(flush, Math.min(30000, 1500 * 2 ** state.failures));
    } finally {
      state.sending = false;
      if (state.resync) { state.resync = false; pull(true).catch(() => {}); }
      if (state.dirty && state.failures === 0) { clearTimeout(state.timer); state.timer = setTimeout(flush, 200); }
    }
  }

  function chunks(ops) {
    const out = [];
    let cur = [], size = 0;
    for (const o of ops) {
      const s = (o.text?.length || 0) + 100;
      if (cur.length && (cur.length >= 200 || size + s > 1_500_000)) { out.push(cur); cur = []; size = 0; }
      cur.push(o); size += s;
    }
    if (cur.length) out.push(cur);
    return out;
  }

  // ---------- pull ----------
  function applyFull(data) {
    for (const c of COLLS) G[c] = inflate(data[c] || []);
    for (const s of SINGLES) if (data[s] !== undefined && data[s] !== null) G[s] = inflate(data[s]);
  }
  function applyDelta(changes) {
    for (const ch of changes) {
      if (ch.c.startsWith('single:')) {
        const s = ch.c.slice(7);
        if (SINGLES.includes(s) && ch.v !== null) G[s] = inflate(ch.v);
        continue;
      }
      if (!COLLS.includes(ch.c)) continue;
      const list = [...(G[ch.c] || [])];
      const i = list.findIndex((r) => recordId(ch.c, r) === ch.id);
      if (ch.v === null) { if (i >= 0) list.splice(i, 1); }
      else if (i >= 0) list[i] = inflate(ch.v);
      else list.push(inflate(ch.v));
      G[ch.c] = list;
    }
  }

  async function pull(force = false) {
    if (state.sending || state.dirty) return;
    const r = await api(force ? '/api/state' : `/api/state?since=${state.ver}`);
    if (r.unchanged) return;
    const markers = new Set();
    collectMarkers(r.full ? r.data : r.changes, markers);
    await fetchBlobs(markers);
    if (state.sending || state.dirty) return; // a local edit started meanwhile; next poll will catch up
    if (r.full) applyFull(r.data); else applyDelta(r.changes);
    state.ver = r.ver;
    if (r.access) state.access = r.access;
    state.baseline = snapshot();
    if (document.getElementById('backdrop')?.classList.contains('open')) state.pendingRender = true;
    else window.render?.();
  }

  // ---------- status ----------
  const labels = { idle: '', pending: 'تعديلات غير محفوظة', saving: 'جارٍ الحفظ…', saved: 'محفوظ', offline: 'غير متصل — سيُعاد الحفظ تلقائياً' };
  function setStatus(s) {
    state.status = s;
    const el = document.getElementById('syncstate');
    if (el) { el.dataset.s = s; el.title = labels[s]; el.querySelector('span').textContent = labels[s]; }
  }
  window.addEventListener('beforeunload', (e) => {
    if (state.dirty || state.sending) { e.preventDefault(); e.returnValue = ''; }
  });

  // ---------- boot ----------
  async function boot() {
    const splash = document.getElementById('boot');
    try {
      const me = await api('/api/me');
      state.me = me;
      const r = await api('/api/state');
      state.ver = r.ver;
      state.access = r.access;
      const markers = new Set();
      collectMarkers(r.data, markers);
      await fetchBlobs(markers);
      if (!r.access.admin && r.access.memberId === null) {
        splash.querySelector('p').textContent = 'حسابك غير مرتبط بملف موظف بعد. تواصل مع الإدارة لربطه.';
        splash.classList.add('stop');
        splash.querySelector('.boot-actions').hidden = false;
        return;
      }
      const db = inflate(r.data);
      db.rolesSeeded = true;
      let pref = null;
      try { pref = JSON.parse(localStorage.getItem('exat-os-pref') || 'null'); } catch {}
      db.currentMemberId = r.access.admin ? (pref?.currentMemberId ?? db.team?.[0]?.id ?? null) : r.access.memberId;
      window.__EXAT_DB__ = db;
      const src = document.getElementById('exat-app');
      const s = document.createElement('script');
      s.textContent = src.textContent;
      document.body.appendChild(s);
      if (!r.access.admin) switchPreview(r.access.memberId);
      state.baseline = snapshot();
      state.booted = true;
      window.ExatUI?.init(state);
      splash.classList.add('done');
      setTimeout(() => splash.remove(), 500);
      setStatus('saved');
      setInterval(() => { if (!document.hidden) pull().catch(() => setStatus('offline')); }, 15000);
      document.addEventListener('visibilitychange', () => { if (!document.hidden) pull().catch(() => {}); });
    } catch (e) {
      if (e.message === 'unauthenticated') return;
      console.error(e);
      splash.querySelector('p').textContent = 'تعذر تحميل البيانات. تحقق من الاتصال ثم أعد المحاولة.';
      splash.classList.add('stop');
      splash.querySelector('.boot-actions').hidden = false;
    }
  }

  async function logout() {
    try { await flush(); } catch {}
    await fetch('/api/auth/logout', { method: 'POST', headers: { 'x-exat': '1' }, credentials: 'same-origin' });
    location.replace('/login');
  }

  window.ExatSync = {
    queue, flush, pull, logout, api, state, setStatus, recordId,
    isAdmin: () => !!state.access?.admin,
    afterDrawerClose() { if (state.pendingRender) { state.pendingRender = false; window.render?.(); } },
    savePrefs() { try { localStorage.setItem('exat-os-pref', JSON.stringify({ currentMemberId })); } catch {} },
  };
  document.addEventListener('DOMContentLoaded', boot);
})();
