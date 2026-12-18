// EXAT OS account & admin UI layered on top of the app: account menu, my security,
// user accounts, security log, security settings, backup/import through the server.
(() => {
  'use strict';
  const S = () => window.ExatSync;
  const api = (...a) => S().api(...a);
  const h = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  const roleLabel = { owner: 'مالك النظام', admin: 'مدير عام', member: 'موظف' };
  const statusLabel = { active: 'فعّال', invited: 'بانتظار التفعيل', disabled: 'موقوف' };
  const mfaLabel = { email: 'رمز بالبريد', totp: 'تطبيق المصادقة', sms: 'رسالة SMS', whatsapp: 'واتساب' };
  const auditLabel = {
    login: 'تسجيل دخول', login_failed: 'محاولة دخول فاشلة', logout: 'تسجيل خروج', account_locked: 'قفل مؤقت للحساب',
    mfa_failed: 'رمز تحقق خاطئ', mfa_changed: 'تغيير طريقة التحقق', password_changed: 'تغيير كلمة المرور',
    password_reset: 'إعادة تعيين كلمة المرور', reset_requested: 'طلب استعادة كلمة المرور', reset_requested_unknown: 'طلب استعادة لبريد غير مسجل',
    reset_link_issued: 'إصدار رابط استعادة', invite_accepted: 'تفعيل حساب من دعوة', user_invited: 'دعوة مستخدم', invite_resent: 'إعادة إرسال دعوة',
    user_updated: 'تعديل حساب مستخدم', user_deleted: 'حذف حساب مستخدم', sessions_revoked: 'إنهاء جلسات مستخدم', sessions_revoked_all: 'إنهاء كل الجلسات الأخرى',
    session_revoked: 'إنهاء جلسة', security_settings: 'تعديل إعدادات الأمان', setup_owner: 'تهيئة النظام', setup_failed: 'محاولة تهيئة فاشلة',
    write_denied: 'محاولة تعديل مرفوضة', data_changed: 'تعديل بيانات حساسة', reauth_failed: 'كلمة مرور حالية خاطئة',
  };
  const dangerActions = new Set(['login_failed', 'account_locked', 'mfa_failed', 'write_denied', 'setup_failed', 'reauth_failed', 'reset_requested_unknown']);
  const fmtTime = (t) => (t ? new Intl.DateTimeFormat('ar-SY-u-nu-latn', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(t)) : '—');
  const device = (ua) => {
    ua = ua || '';
    const os = /iPhone|iPad/.test(ua) ? 'iPhone / iPad' : /Android/.test(ua) ? 'Android' : /Mac OS/.test(ua) ? 'Mac' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : 'جهاز';
    const br = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : /Firefox\//.test(ua) ? 'Firefox' : '';
    return `${br} · ${os}`.replace(/^ · /, '');
  };
  const errMsg = (e) => ({
    wrong_password: 'كلمة المرور الحالية غير صحيحة.', invalid_code: 'الرمز غير صحيح.', email_taken: 'البريد مستخدم لحساب آخر.',
    member_taken: 'هذا الموظف مرتبط بحساب آخر.', last_owner: 'يجب أن يبقى مالك واحد على الأقل للنظام.', self: 'لا يمكنك تطبيق هذا على حسابك.',
    forbidden: 'هذا الإجراء متاح للمالك فقط.', invalid_phone: 'اكتب الرقم بالصيغة الدولية مثل +963962093286', rate_limited: 'محاولات كثيرة، انتظر قليلاً.',
    sms_not_configured: 'خدمة SMS غير مفعّلة بعد.', whatsapp_not_configured: 'خدمة واتساب غير مفعّلة بعد.', invalid_input: 'تحقق من البيانات.',
    invited: 'المستخدم لم يفعّل حسابه بعد.', email_not_configured: 'خدمة البريد غير مفعّلة بعد.',
  })[e?.data?.error] || 'تعذر تنفيذ العملية. حاول مرة ثانية.';

  let me = null, channels = {}, settings = {};

  // ---------- password helpers (same rules as the sign-in page) ----------
  const COMMON = ['password', '123456', 'qwerty', 'exat', 'exatmedia', 'admin', 'welcome', 'iloveyou', '111111', 'abc123', 'letmein', '000000', 'syria', 'idlib'];
  function strong(pw, email) {
    const len = pw.length >= 10, mix = /[a-z]/.test(pw) && /[A-Z]/.test(pw), num = /\d/.test(pw) && /[^A-Za-z0-9]/.test(pw);
    const common = !COMMON.some((c) => pw.toLowerCase().includes(c)) && !pw.toLowerCase().includes(String(email).split('@')[0].toLowerCase()) && !/(.)\1{3,}/.test(pw);
    return len && common && ((mix && num) || pw.length >= 16);
  }
  async function kdf(email, pw) {
    const enc = new TextEncoder();
    const base = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(`exat-os:v1:${email.trim().toLowerCase()}`), iterations: 600000 }, base, 256);
    return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  function drawerHead(kicker, title) {
    return `<div class="panelhead"><div><div class="eyebrow">${kicker}</div><h2>${title}</h2></div><button class="icon" onclick="closeDrawer()" aria-label="إغلاق">${I('close')}</button></div>`;
  }
  async function withBusy(btn, fn) {
    btn.disabled = true;
    const t = btn.innerHTML;
    btn.innerHTML = 'جارٍ التنفيذ…';
    try { await fn(); } finally { btn.disabled = false; btn.innerHTML = t; }
  }
  function copyBox(label, value) {
    return `<div class="x-copy"><div class="sub">${label}</div><div class="x-copyrow"><input readonly dir="ltr" value="${h(value)}" onclick="this.select()"><button type="button" onclick="navigator.clipboard.writeText(this.previousElementSibling.value).then(()=>flash('تم النسخ'))">نسخ</button></div></div>`;
  }

  // ---------- my account ----------
  async function openAccount() {
    openDrawer(drawerHead('MY ACCOUNT', 'حسابي والأمان') + '<div class="x-loading">جارٍ التحميل…</div>');
    let sessions = [];
    try {
      const r = await api('/api/me');
      me = r.user; channels = r.channels;
      sessions = (await api('/api/me/sessions')).sessions;
    } catch { return; }
    const drawer = document.getElementById('drawer');
    drawer.innerHTML = drawerHead('MY ACCOUNT', 'حسابي والأمان') + `
      <div class="x-me"><div class="x-avatar">${h(initials(me.name))}</div><div><b>${h(me.name)}</b><div class="sub ltr">${h(me.email)}</div><span class="pill">${roleLabel[me.role]}</span></div></div>
      <section class="x-sec"><h3>التحقق بخطوتين</h3><div class="sub">الطريقة الحالية: <b>${mfaLabel[me.mfaMethod]}</b></div>
        <div class="x-methods">
          ${['email', 'totp', 'sms', 'whatsapp'].map((m) => `<button type="button" class="${me.mfaMethod === m ? 'selected' : ''}" ${(m === 'sms' || m === 'whatsapp') && !channels[m] ? 'disabled title="غير مفعّلة بعد"' : ''} onclick="ExatUI.mfa('${m}')">${mfaLabel[m]}${(m === 'sms' || m === 'whatsapp') && !channels[m] ? ' <small>غير مفعّلة</small>' : ''}</button>`).join('')}
        </div><div id="x-mfa"></div></section>
      <section class="x-sec"><h3>تغيير كلمة المرور</h3>
        <form onsubmit="ExatUI.changePw(event)">
          <div class="field"><label>كلمة المرور الحالية</label><input type="password" name="cur" autocomplete="current-password" dir="ltr" required></div>
          <div class="field"><label>كلمة المرور الجديدة</label><input type="password" name="pw" autocomplete="new-password" dir="ltr" required></div>
          <div class="field"><label>تأكيد كلمة المرور</label><input type="password" name="pw2" autocomplete="new-password" dir="ltr" required></div>
          <div class="sub">10 أحرف على الأقل مع حروف كبيرة وصغيرة ورقم ورمز، أو عبارة من 16 حرفاً. تُغلق جلساتك على الأجهزة الأخرى بعد التغيير.</div>
          <div class="x-err" hidden></div>
          <div class="drawerfoot"><button class="primary">تغيير كلمة المرور</button></div>
        </form></section>
      <section class="x-sec"><h3>الأجهزة المسجّل دخولها</h3>
        ${sessions.map((s) => `<div class="rowitem"><div class="grow"><b>${h(device(s.ua))}</b> ${s.current ? '<span class="pill good">هذا الجهاز</span>' : ''}<div class="sub">آخر نشاط ${fmtTime(s.lastSeen)} · <span class="ltr">${h(s.ip || '')}</span></div></div>${s.current ? '' : `<button class="small" onclick="ExatUI.revoke('${s.id}')">إنهاء</button>`}</div>`).join('')}
        ${sessions.length > 1 ? '<button onclick="ExatUI.revoke(null)">تسجيل الخروج من كل الأجهزة الأخرى</button>' : ''}
      </section>
      <div class="drawerfoot"><button class="x-logout" onclick="ExatSync.logout()">${I('arrow')} تسجيل الخروج</button></div>`;
  }
  const initials = (n) => String(n || '?').trim().split(/\s+/).slice(0, 2).map((w) => w[0]).join('');

  async function changePw(e) {
    e.preventDefault();
    const f = e.target, err = f.querySelector('.x-err');
    const show = (t) => { err.textContent = t; err.hidden = !t; };
    if (!strong(f.pw.value, me.email)) return show('كلمة المرور الجديدة ضعيفة.');
    if (f.pw.value !== f.pw2.value) return show('التأكيد غير مطابق.');
    await withBusy(f.querySelector('button.primary'), async () => {
      try {
        await api('/api/me/password', { method: 'POST', body: { currentKey: await kdf(me.email, f.cur.value), newKey: await kdf(me.email, f.pw.value) } });
        f.reset(); show(''); flash('تم تغيير كلمة المرور');
      } catch (x) { show(errMsg(x)); }
    });
  }

  function mfa(method) {
    const box = document.getElementById('x-mfa');
    const needPhone = method === 'sms' || method === 'whatsapp';
    box.innerHTML = `<form class="x-inline" onsubmit="ExatUI.mfaStart(event,'${method}')">
      <div class="sub">${method === 'email' ? 'سيصلك رمز على بريدك عند كل دخول من جهاز جديد.' : method === 'totp' ? 'استخدم Google Authenticator أو Microsoft Authenticator أو أي تطبيق مشابه. الأكثر أماناً ومجاني.' : 'يصلك الرمز على رقمك. هذه الخدمة مدفوعة لكل رسالة.'}</div>
      ${needPhone ? `<div class="field"><label>رقم الجوال (صيغة دولية)</label><input name="phone" dir="ltr" placeholder="+963…" value="${h(me.phone || '')}" required></div>` : ''}
      <div class="field"><label>كلمة المرور الحالية للتأكيد</label><input type="password" name="cur" dir="ltr" autocomplete="current-password" required></div>
      <div class="x-err" hidden></div><button class="primary">متابعة</button></form>`;
  }
  async function mfaStart(e, method) {
    e.preventDefault();
    const f = e.target, err = f.querySelector('.x-err');
    await withBusy(f.querySelector('button'), async () => {
      try {
        const r = await api('/api/me/mfa', { method: 'POST', body: { method, currentKey: await kdf(me.email, f.cur.value), phone: f.phone?.value } });
        if (r.done) { flash('تم اعتماد التحقق بالبريد'); return openAccount(); }
        const box = document.getElementById('x-mfa');
        let qr = '';
        if (r.uri && window.qrcode) {
          const q = qrcode(0, 'M'); q.addData(r.uri); q.make();
          qr = `<div class="x-qr">${q.createSvgTag({ cellSize: 5, margin: 3, scalable: true })}</div>${copyBox('أو أدخل هذا المفتاح يدوياً', r.secret.replace(/(.{4})/g, '$1 ').trim())}`;
        }
        box.innerHTML = `<form class="x-inline" onsubmit="ExatUI.mfaConfirm(event,'${r.challenge}')">
          ${qr ? `<div class="sub">امسح الرمز بتطبيق المصادقة، ثم اكتب الرمز الظاهر فيه.</div>${qr}` : `<div class="sub">أرسلنا رمزاً إلى ${h(r.to)}.</div>`}
          <div class="field"><label>رمز التحقق</label><input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" dir="ltr" required></div>
          <div class="x-err" hidden></div><button class="primary">تأكيد وتفعيل</button></form>`;
      } catch (x) { err.textContent = errMsg(x); err.hidden = false; }
    });
  }
  async function mfaConfirm(e, challenge) {
    e.preventDefault();
    const f = e.target, err = f.querySelector('.x-err');
    await withBusy(f.querySelector('button'), async () => {
      try {
        await api('/api/me/mfa/confirm', { method: 'POST', body: { challenge, code: f.code.value.trim() } });
        flash('تم تفعيل طريقة التحقق الجديدة');
        openAccount();
      } catch (x) { err.textContent = errMsg(x); err.hidden = false; }
    });
  }
  async function revoke(id) {
    if (id === null && !confirm('تسجيل الخروج من كل الأجهزة الأخرى؟')) return;
    await api('/api/me/sessions/revoke', { method: 'POST', body: id === null ? { all: true } : { id } });
    flash('تم إنهاء الجلسة');
    openAccount();
  }

  // ---------- admin: accounts ----------
  let users = null, auditRows = null;
  async function loadAdmin() {
    try {
      const [u, a, st] = await Promise.all([api('/api/admin/users'), api('/api/admin/audit'), api('/api/admin/settings')]);
      users = u.users; auditRows = a.entries; settings = st.settings;
    } catch { users = []; auditRows = []; }
    if (page === 'access') renderContent();
  }
  const memberName = (id) => (id === null || id === undefined ? '' : team.find((m) => Number(m.id) === Number(id))?.name || 'موظف محذوف');

  function accountsPanel() {
    if (!users) { loadAdmin(); return panel('حسابات الدخول', 'جارٍ التحميل…', ''); }
    const rows = users.map((u) => `<div class="rowitem x-user">
      <div class="x-avatar small">${h(initials(u.name))}</div>
      <div class="grow"><b>${h(u.name)}</b> <span class="pill ${u.status === 'active' ? 'good' : u.status === 'disabled' ? 'bad' : ''}">${statusLabel[u.status]}</span> ${u.locked ? '<span class="pill bad">مقفل مؤقتاً</span>' : ''}
        <div class="sub"><span class="ltr">${h(u.email)}</span> · ${roleLabel[u.role]}${u.role === 'member' ? ` · ${u.memberId !== null ? 'مرتبط بـ ' + h(memberName(u.memberId)) : '<b style="color:var(--amber)">غير مرتبط بموظف</b>'}` : ''} · ${mfaLabel[u.mfaMethod]} · آخر دخول ${fmtTime(u.lastLoginAt)}${u.sessions ? ` · ${u.sessions} جلسة` : ''}</div></div>
      <button class="small" onclick="ExatUI.editUser('${u.id}')">إدارة</button></div>`).join('');
    return panel('حسابات الدخول', `${users.length} حساب · كل موظف يدخل بحسابه وتُطبق صلاحياته من الخادم`, rows || '<div class="empty">لا توجد حسابات</div>', `<button class="primary" onclick="ExatUI.invite()">${I('plus')} دعوة مستخدم</button>`);
  }

  function memberOptions(current) {
    const taken = new Set(users.filter((u) => u.memberId !== null).map((u) => Number(u.memberId)));
    return `<option value="">بدون ربط</option>` + team.filter((m) => !taken.has(Number(m.id)) || Number(m.id) === Number(current))
      .map((m) => `<option value="${m.id}" ${Number(m.id) === Number(current) ? 'selected' : ''}>${h(m.name)} — ${h(m.role || '')}</option>`).join('');
  }
  function roleOptions(current) {
    const allowed = me.role === 'owner' ? ['member', 'admin', 'owner'] : ['member'];
    return allowed.map((r) => `<option value="${r}" ${r === current ? 'selected' : ''}>${roleLabel[r]}</option>`).join('');
  }

  function invite() {
    openDrawer(drawerHead('INVITE USER', 'دعوة مستخدم جديد') + `<form onsubmit="ExatUI.inviteSave(event)">
      <div class="field"><label>الاسم *</label><input name="name" required></div>
      <div class="field"><label>البريد الإلكتروني *</label><input name="email" type="email" dir="ltr" required></div>
      <div class="field"><label>نوع الحساب</label><select name="role">${roleOptions('member')}</select><div class="sub">الموظف تُطبق عليه صلاحيات ملفه في «المستخدمون والصلاحيات». المدير العام يرى كل شيء.</div></div>
      <div class="field"><label>ربط بملف موظف</label><select name="memberId">${memberOptions(null)}</select><div class="sub">الربط يحدد المهام والصلاحيات التي يراها الموظف.</div></div>
      <div class="field"><label>رقم الجوال (اختياري)</label><input name="phone" dir="ltr" placeholder="+963…"></div>
      <div class="x-err" hidden></div>
      <div class="drawerfoot"><button class="primary">إرسال الدعوة</button><button type="button" onclick="closeDrawer()">إلغاء</button></div></form>`);
  }
  async function inviteSave(e) {
    e.preventDefault();
    const f = e.target, err = f.querySelector('.x-err');
    await withBusy(f.querySelector('button.primary'), async () => {
      try {
        const r = await api('/api/admin/users', { method: 'POST', body: { name: f.name.value, email: f.email.value, role: f.role.value, memberId: f.memberId.value || null, phone: f.phone.value } });
        users = null; loadAdmin();
        openDrawer(drawerHead('INVITE SENT', 'تم إنشاء الدعوة') + `<div class="footer-note">${r.emailed ? `أرسلنا رابط التفعيل إلى <b class="ltr">${h(r.user.email)}</b>.` : 'لم نتمكن من إرسال البريد الآن. انسخ الرابط وأرسله للموظف بنفسك.'} الرابط صالح 72 ساعة ولمرة واحدة.</div>${copyBox('رابط التفعيل', r.inviteLink)}<div class="drawerfoot"><button class="primary" onclick="closeDrawer()">تم</button></div>`);
      } catch (x) { err.textContent = errMsg(x); err.hidden = false; }
    });
  }

  function editUser(id) {
    const u = users.find((x) => x.id === id);
    if (!u) return;
    const isMe = u.id === me.id;
    openDrawer(drawerHead('USER ACCOUNT', h(u.name)) + `
      <div class="x-me"><div class="x-avatar">${h(initials(u.name))}</div><div><b>${h(u.name)}</b><div class="sub ltr">${h(u.email)}</div><span class="pill">${statusLabel[u.status]}</span> <span class="pill">${mfaLabel[u.mfaMethod]}</span></div></div>
      <form onsubmit="ExatUI.userSave(event,'${u.id}')">
        <div class="field"><label>الاسم</label><input name="name" value="${h(u.name)}" required></div>
        <div class="field"><label>نوع الحساب</label><select name="role" ${isMe ? 'disabled' : ''}>${roleOptions(u.role)}</select></div>
        <div class="field"><label>ربط بملف موظف</label><select name="memberId">${memberOptions(u.memberId)}</select></div>
        <div class="field"><label>رقم الجوال</label><input name="phone" dir="ltr" value="${h(u.phone)}"></div>
        <div class="x-err" hidden></div>
        <div class="drawerfoot"><button class="primary">حفظ</button></div>
      </form>
      <section class="x-sec"><h3>إجراءات</h3>
        ${u.status === 'invited' ? `<div class="rowitem"><div class="grow">إعادة إرسال رابط التفعيل</div><button class="small" onclick="ExatUI.userAct('${u.id}','invite')">إرسال</button></div>` : ''}
        ${u.status === 'active' ? `<div class="rowitem"><div class="grow">إرسال رابط إعادة تعيين كلمة المرور</div><button class="small" onclick="ExatUI.userAct('${u.id}','reset')">إرسال</button></div>` : ''}
        <div class="rowitem"><div class="grow">إنهاء كل جلساته وإلغاء الأجهزة الموثوقة</div><button class="small" onclick="ExatUI.userAct('${u.id}','revoke')">إنهاء</button></div>
        ${u.mfaMethod !== 'email' ? `<div class="rowitem"><div class="grow">إعادة التحقق إلى البريد (عند فقدان الجوال)</div><button class="small" onclick="ExatUI.userPatch('${u.id}',{resetMfa:true})">إعادة</button></div>` : ''}
        ${u.locked ? `<div class="rowitem"><div class="grow">فك القفل المؤقت</div><button class="small" onclick="ExatUI.userPatch('${u.id}',{unlock:true})">فك القفل</button></div>` : ''}
        ${!isMe && u.status !== 'invited' ? `<div class="rowitem"><div class="grow">${u.status === 'disabled' ? 'إعادة تفعيل الحساب' : 'إيقاف الحساب (يمنع الدخول فوراً)'}</div><button class="small" onclick="ExatUI.userPatch('${u.id}',{status:'${u.status === 'disabled' ? 'active' : 'disabled'}'})">${u.status === 'disabled' ? 'تفعيل' : 'إيقاف'}</button></div>` : ''}
        ${!isMe ? `<div class="rowitem"><div class="grow" style="color:var(--accent)">حذف الحساب نهائياً</div><button class="small" onclick="ExatUI.userDelete('${u.id}')">حذف</button></div>` : ''}
        <div id="x-link"></div>
      </section>`);
  }
  async function userSave(e, id) {
    e.preventDefault();
    const f = e.target, err = f.querySelector('.x-err');
    const body = { name: f.name.value, memberId: f.memberId.value || null, phone: f.phone.value };
    if (!f.role.disabled) body.role = f.role.value;
    await withBusy(f.querySelector('button.primary'), async () => {
      try { await api(`/api/admin/users/${id}`, { method: 'PATCH', body }); flash('تم حفظ الحساب'); users = null; await loadAdmin(); editUser(id); }
      catch (x) { err.textContent = errMsg(x); err.hidden = false; }
    });
  }
  async function userPatch(id, body) {
    if (body.status === 'disabled' && !confirm('إيقاف هذا الحساب؟ سيتم تسجيل خروجه فوراً.')) return;
    try { await api(`/api/admin/users/${id}`, { method: 'PATCH', body }); flash('تم التنفيذ'); users = null; await loadAdmin(); editUser(id); }
    catch (x) { alert(errMsg(x)); }
  }
  async function userAct(id, action) {
    try {
      const r = await api(`/api/admin/users/${id}/${action}`, { method: 'POST', body: {} });
      if (r.link) {
        document.getElementById('x-link').innerHTML = `<div class="footer-note">${r.emailed ? 'تم الإرسال بالبريد.' : 'تعذر الإرسال بالبريد، انسخ الرابط وأرسله بنفسك.'}</div>${copyBox('الرابط', r.link)}`;
      } else flash('تم التنفيذ');
      users = null; loadAdmin();
    } catch (x) { alert(errMsg(x)); }
  }
  async function userDelete(id) {
    const u = users.find((x) => x.id === id);
    if (!u || !confirm(`حذف حساب ${u.name} نهائياً؟ ملف الموظف وبياناته لا تُحذف.`)) return;
    try { await api(`/api/admin/users/${id}`, { method: 'DELETE' }); closeDrawer(); flash('تم حذف الحساب'); users = null; loadAdmin(); }
    catch (x) { alert(errMsg(x)); }
  }

  function auditPanel() {
    if (!auditRows) return '';
    const rows = auditRows.slice(0, 60).map((a) => `<tr class="${dangerActions.has(a.action) ? 'x-danger' : ''}"><td>${fmtTime(a.at)}</td><td><b>${h(auditLabel[a.action] || a.action)}</b></td><td>${h(a.name || a.detail?.email || '—')}</td><td class="ltr">${h(a.ip || '')}</td></tr>`).join('');
    return panel('سجل الأمان', 'آخر الأحداث: الدخول، المحاولات الفاشلة، تغييرات الحسابات والبيانات الحساسة', `<div class="tablewrap"><table><thead><tr><th>الوقت</th><th>الحدث</th><th>المستخدم</th><th>العنوان</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="empty">لا أحداث</td></tr>'}</tbody></table></div>`);
  }

  function securityPanel() {
    if (!users) return '';
    const own = me.role === 'owner';
    return panel('إعدادات الأمان', own ? 'تطبق على كل الحسابات' : 'يعدلها مالك النظام فقط', `<form onsubmit="ExatUI.saveSecurity(event)" class="x-grid">
      <label class="rowitem"><input type="checkbox" name="requireMfa" ${settings.requireMfa ? 'checked' : ''} ${own ? '' : 'disabled'}> <span class="grow">التحقق بخطوتين إجباري لكل الحسابات</span></label>
      <div class="field"><label>مدة الجلسة (ساعات)</label><input type="number" name="sessionHours" min="1" max="24" value="${settings.sessionHours}" ${own ? '' : 'disabled'}></div>
      <div class="field"><label>«تذكرني» (أيام)</label><input type="number" name="rememberDays" min="1" max="30" value="${settings.rememberDays}" ${own ? '' : 'disabled'}></div>
      <div class="field"><label>الجهاز الموثوق (أيام)</label><input type="number" name="trustDays" min="0" max="60" value="${settings.trustDays}" ${own ? '' : 'disabled'}></div>
      ${own ? '<div class="drawerfoot" style="grid-column:1/-1"><button class="primary">حفظ إعدادات الأمان</button></div>' : ''}</form>`);
  }
  async function saveSecurity(e) {
    e.preventDefault();
    const f = e.target;
    try {
      const r = await api('/api/admin/settings', { method: 'PUT', body: { requireMfa: f.requireMfa.checked, sessionHours: +f.sessionHours.value, rememberDays: +f.rememberDays.value, trustDays: +f.trustDays.value } });
      settings = r.settings; flash('تم حفظ إعدادات الأمان');
    } catch (x) { alert(errMsg(x)); }
  }

  // ---------- backup ----------
  function exportData() {
    const data = JSON.stringify({ tasks, clients, team, history, expenses, workUnits, payments, offices, accessProfiles, adjustments, specialties, assets, exportedAt: new Date().toISOString() });
    const a = document.createElement('a'), url = URL.createObjectURL(new Blob([data], { type: 'application/json' }));
    a.href = url; a.download = `exat-os-backup-${today}.json`; document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    flash('تم تصدير النسخة الاحتياطية');
  }
  function importData(input) {
    const f = input.files[0];
    input.value = '';
    if (!f) return;
    const r = new FileReader();
    r.onload = async () => {
      let d;
      try { d = JSON.parse(r.result); if (!d || !Array.isArray(d.tasks) || !Array.isArray(d.clients) || !Array.isArray(d.team)) throw 0; }
      catch { return alert('ملف النسخة الاحتياطية غير صالح.'); }
      if (!confirm('استبدال كل بيانات النظام على الخادم بهذه النسخة؟ يشمل ذلك كل الموظفين والأجهزة.')) return;
      tasks = d.tasks; clients = d.clients; team = d.team; members = team.map((m) => m.name);
      history = d.history || []; expenses = d.expenses || []; workUnits = d.workUnits || []; payments = d.payments || [];
      adjustments = d.adjustments || []; assets = d.assets || []; accessProfiles = d.accessProfiles || {};
      if (Array.isArray(d.offices) && d.offices.length) offices = d.offices;
      if (Array.isArray(d.specialties)) specialties = d.specialties;
      openDrawer(drawerHead('IMPORT', 'نقل البيانات إلى الخادم') + '<div class="x-loading">جارٍ رفع البيانات والمرفقات… لا تغلق الصفحة.</div>');
      await S().flush();
      closeDrawer();
      render();
      flash(S().state.status === 'saved' ? 'تم نقل كل البيانات إلى الخادم' : 'تم الاستيراد، وسيكتمل الحفظ تلقائياً عند عودة الاتصال');
    };
    r.readAsText(f);
  }


  // ---------- dashboard insights ----------
  function weekStartOf(d) { const x = new Date(d); x.setHours(12, 0, 0, 0); x.setDate(x.getDate() - ((x.getDay() + 1) % 7)); return x; }
  function insights() {
    const act = tasks.filter(active);
    const total = act.length || 1;
    const pipe = stages.filter(([k]) => k !== 'done').map(([k, n, c]) => ({ k, n, c, v: act.filter((t) => t.status === k).length }));
    const pipeline = `<div class="x-pipe">${pipe.map((s) => s.v ? `<i style="width:${(s.v / total) * 100}%;background:${s.c}" title="${h(s.n)}: ${s.v}"></i>` : '').join('')}</div>
      <div class="x-legend">${pipe.map((s) => `<button class="flat" onclick="go('tasks')"><span class="dot" style="color:${s.c}"></span>${h(s.n)} <b class="ltr">${s.v}</b></button>`).join('')}</div>`;
    const ws = weekStartOf(new Date());
    const weeks = Array.from({ length: 8 }, (_, i) => { const a = new Date(ws); a.setDate(a.getDate() - (7 - i) * 7); const b = new Date(a); b.setDate(b.getDate() + 7); return { a, b, v: 0 }; });
    for (const e of history) { const t = new Date(e.at); const w = weeks.find((w) => t >= w.a && t < w.b); if (w) w.v++; }
    const max = Math.max(1, ...weeks.map((w) => w.v));
    const thisWeek = weeks[7].v, lastWeek = weeks[6].v;
    const delta = thisWeek - lastWeek;
    const trend = `<div class="x-kpi"><strong class="ltr">${thisWeek}</strong><span class="${delta >= 0 ? 'up' : 'down'}">${delta === 0 ? 'مثل الأسبوع الماضي' : (delta > 0 ? '▲ ' : '▼ ') + Math.abs(delta) + ' عن الأسبوع الماضي'}</span></div>
      <div class="x-bars">${weeks.map((w, i) => `<div title="${w.v}"><i style="height:${Math.max(3, (w.v / max) * 100)}%" class="${i === 7 ? 'now' : ''}"></i></div>`).join('')}</div><div class="sub">مراحل منجزة أسبوعياً · آخر 8 أسابيع</div>`;
    let third;
    if (canPage('finance')) {
      const m = today.slice(0, 7);
      const inn = round(payments.filter((p) => p.kind === 'client' && inMonth(p.date, m)).reduce((a, p) => a + Number(p.amount || 0), 0));
      const out = round(payments.filter((p) => p.kind !== 'client' && inMonth(p.date, m)).reduce((a, p) => a + Number(p.amount || 0), 0) + expenses.filter((e) => expActive(e, m)).reduce((a, e) => a + Number(e.amount || 0), 0));
      const net = round(inn - out);
      third = panel('مالية الشهر', 'المقبوض والمصروف الفعلي هذا الشهر', `<div class="x-fin"><div><span class="sub">المقبوض</span><strong class="ltr" style="color:var(--green)">${money(inn)}</strong></div><div><span class="sub">المصروف</span><strong class="ltr">${money(out)}</strong></div><div><span class="sub">الصافي</span><strong class="ltr" style="color:${net < 0 ? 'var(--accent)' : 'var(--text)'}">${money(net)}</strong></div></div>`, link('المالية', "go('finance')"));
    } else {
      const load = team.map((m) => ({ m, v: act.filter((t) => t.member === m.name).length })).filter((x) => x.v).sort((a, b) => b.v - a.v).slice(0, 4);
      const lm = Math.max(1, ...load.map((x) => x.v));
      third = panel('حِمل الفريق', 'المهام المفتوحة لكل شخص', load.map((x) => `<div class="progressrow"><div class="flex"><b>${h(x.m.name)}</b><span class="ltr sub">${x.v}</span></div><div class="bar"><i style="width:${(x.v / lm) * 100}%"></i></div></div>`).join('') || '<div class="empty">لا مهام مفتوحة</div>');
    }
    return `<div class="x-insights">${panel('خط الإنتاج', `${act.length} مادة مفتوحة حسب المرحلة`, pipeline)}${panel('وتيرة الإنجاز', 'هذا الأسبوع', trend)}${third}</div>`;
  }

  // ---------- wiring ----------
  function init(st) {
    me = st.me.user; channels = st.me.channels;
    const admin = S().isAdmin();
    document.body.classList.toggle('x-admin', admin);
    const baseRender = render;
    render = function () {
      baseRender();
      const top = document.querySelector('#top .top-left');
      if (top && !top.querySelector('#syncstate')) {
        top.insertAdjacentHTML('afterbegin', `<span id="syncstate" data-s="${S().state.status}" title=""><i></i><span></span></span>`);
        top.insertAdjacentHTML('beforeend', `<button class="x-acct" onclick="ExatUI.account()" title="حسابي"><span class="x-avatar small">${h(initials(me.name))}</span><span class="x-acctname">${h(me.name)}</span></button>`);
        S().setStatus(S().state.status);
        const pb = top.querySelector('button[onclick="previewPicker()"]');
        if (pb) { if (admin) pb.title = 'معاينة النظام كأحد الموظفين'; else pb.remove(); }
      }
    };
    const baseClose = closeDrawer;
    closeDrawer = function () { baseClose(); S().afterDrawerClose(); };
    const baseSwitch = switchPreview;
    switchPreview = function (id) {
      if (!admin && Number(id) !== Number(S().state.access.memberId)) return;
      baseSwitch(id);
      if (admin) S().savePrefs();
    };
    const baseAccess = accessPage;
    accessPage = function () {
      const oldHead = head('ACCESS CONTROL', 'المستخدمون والصلاحيات', 'تخصيص الوصول لكل موظف على حدة · نموذج تجريبي');
      let html = baseAccess();
      const rest = (html.startsWith(oldHead) ? html.slice(oldHead.length) : html).replace(/<div class="footer-note">هذه صلاحيات واجهة محلية فقط[^<]*<\/div>/, '');
      return head('ACCESS CONTROL', 'المستخدمون والصلاحيات', 'حسابات الدخول، صلاحيات كل موظف، وسجل الأمان') + accountsPanel() + rest + securityPanel() + auditPanel();
    };
    settingsPage = function () {
      return head('PREFERENCES', 'الإعدادات', 'المظهر والحساب والنسخ الاحتياطي') + panel('الحساب', 'كلمة المرور، التحقق بخطوتين، والأجهزة', `<div class="rowitem"><div class="grow"><b>${h(me.name)}</b><div class="sub ltr">${h(me.email)}</div></div><button onclick="ExatUI.account()">إدارة حسابي</button><button onclick="ExatSync.logout()">تسجيل الخروج</button></div>`)
        + panel('مظهر الواجهة', 'داكن أو فاتح', `<div class="rowitem"><div class="grow"><b>المظهر</b></div><button onclick="toggleTheme()">${theme === 'dark' ? 'الوضع الفاتح' : 'الوضع الداكن'}</button></div>`)
        + (admin ? panel('البيانات والنسخ الاحتياطي', 'البيانات محفوظة على الخادم ومتزامنة بين كل الأجهزة', `<div class="rowitem"><div class="grow"><b>تصدير نسخة احتياطية</b><div class="sub">ملف JSON بكل بيانات النظام</div></div><button onclick="ExatUI.exportData()">تصدير</button></div><div class="rowitem"><div class="grow"><b>استيراد بيانات</b><div class="sub">لنقل البيانات من النسخة القديمة: صدّرها من إعداداتها ثم استوردها هنا</div></div><button onclick="this.nextElementSibling.click()">استيراد</button><input type="file" accept="application/json,.json" hidden onchange="ExatUI.importData(this)"></div>`) : '');
    };
    const baseDash = dashboard;
    dashboard = function () {
      const html = baseDash().replace(' · عينة', '');
      const i = html.indexOf('<div class="dashboard-grid">');
      return i < 0 ? html : html.slice(0, i) + insights() + html.slice(i);
    };
    exportBackup = exportData;
    importBackup = importData;
    render();
  }

  window.ExatUI = { init, initials: () => initials(me?.name), who: () => me?.name || '', roleText: () => (me?.role === 'member' ? (roleNames[profile().role] || 'موظف') : roleLabel[me?.role] || ''), account: openAccount, changePw, mfa, mfaStart, mfaConfirm, revoke, invite, inviteSave, editUser, userSave, userPatch, userAct, userDelete, saveSecurity, exportData, importData };
})();
