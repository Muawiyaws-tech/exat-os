// EXAT OS sign-in page: login, 2FA, forgot / reset password, invite, first-run setup.
(() => {
  'use strict';
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];

  // Password stretching happens here (PBKDF2-SHA256, 600k rounds, salt bound to the email), so the
  // plain password never leaves the browser. Must match server/test and app/sync.js.
  async function deriveKey(email, password) {
    const enc = new TextEncoder();
    const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(`exat-os:v1:${email.trim().toLowerCase()}`), iterations: 600000 },
      base, 256);
    return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  window.ExatKdf = deriveKey;

  async function api(path, body) {
    const r = await fetch(path, {
      method: body === undefined ? 'GET' : 'POST',
      headers: { 'content-type': 'application/json', 'x-exat': '1' },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'same-origin',
    });
    let data = {};
    try { data = await r.json(); } catch {}
    if (!r.ok) throw Object.assign(new Error(data.error || 'error'), { status: r.status, data });
    return data;
  }

  const errors = {
    invalid_credentials: 'البريد الإلكتروني أو كلمة المرور غير صحيحة.',
    locked: 'تم قفل الحساب مؤقتاً بسبب محاولات كثيرة. حاول بعد {m} دقيقة، أو استخدم «نسيت كلمة المرور».',
    rate_limited: 'محاولات كثيرة. انتظر قليلاً ثم حاول مرة ثانية.',
    invalid_code: 'الرمز غير صحيح.',
    too_many_attempts: 'محاولات كثيرة على هذا الرمز. سجل الدخول من جديد.',
    invalid_challenge: 'انتهت صلاحية الجلسة. سجل الدخول من جديد.',
    wait: 'انتظر 30 ثانية قبل طلب رمز جديد.',
    email_not_configured: 'خدمة البريد غير مفعّلة بعد. تواصل مع الإدارة.',
    email_failed: 'تعذر إرسال الرسالة. حاول بعد قليل.',
    bad_setup_token: 'رمز التهيئة غير صحيح.',
    setup_done: 'تمت تهيئة النظام مسبقاً.',
    invalid_input: 'تحقق من البيانات المدخلة.',
    network: 'تعذر الاتصال بالخادم. تحقق من الإنترنت.',
  };
  function errText(e) {
    if (!e.status) return errors.network;
    const code = e.data?.error;
    let t = errors[code] || 'حدث خطأ غير متوقع. حاول مرة ثانية.';
    if (code === 'locked') t = t.replace('{m}', Math.max(1, Math.ceil((e.data.retryAfter || 900) / 60)));
    if (code === 'invalid_code' && e.data.attemptsLeft !== undefined) t += ` المحاولات المتبقية: ${e.data.attemptsLeft}.`;
    return t;
  }

  function show(id) {
    $$('.view').forEach((v) => (v.hidden = v.id !== `v-${id}`));
    const v = $(`#v-${id}`);
    $$('.msg', v).forEach((m) => m.classList.remove('show'));
    const first = $('input:not([hidden]):not([type=checkbox])', v);
    if (first && matchMedia('(pointer:fine)').matches) setTimeout(() => first.focus(), 60);
  }
  function msg(form, text, info = false) {
    const m = $('.msg', form);
    m.textContent = text;
    m.classList.toggle('info', info);
    m.classList.toggle('show', !!text);
  }
  async function busy(form, fn) {
    const b = $('button.primary', form);
    b.classList.add('busy');
    b.disabled = true;
    try { await fn(); } finally { b.classList.remove('busy'); b.disabled = false; }
  }

  $$('[data-go]').forEach((el) => el.addEventListener('click', (e) => {
    e.preventDefault();
    history.replaceState(null, '', '/login');
    show(el.dataset.go);
  }));
  $$('[data-eye]').forEach((b) => b.addEventListener('click', () => {
    const i = b.parentElement.querySelector('input');
    const on = i.type === 'password';
    i.type = on ? 'text' : 'password';
    b.classList.toggle('on', on);
    b.setAttribute('aria-label', on ? 'إخفاء كلمة المرور' : 'إظهار كلمة المرور');
  }));

  // ---------- login ----------
  let challenge = null;
  let loginEmail = '';
  const loginForm = $('#v-login');
  loginForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const f = loginForm.elements;
    const email = f.email.value.trim().toLowerCase();
    const password = f.password.value;
    if (!email || !password) return msg(loginForm, 'أدخل البريد الإلكتروني وكلمة المرور.');
    msg(loginForm, '');
    busy(loginForm, async () => {
      try {
        const key = await deriveKey(email, password);
        const r = await api('/api/auth/login', { email, key, remember: f.remember.checked });
        loginEmail = email;
        if (r.mfa) startOtp(r.mfa);
        else enter();
      } catch (err) {
        msg(loginForm, errText(err));
      }
    });
  });

  function enter() {
    const next = new URLSearchParams(location.search).get('next');
    location.replace(next && /^\/[^/\\]/.test(next) ? next : '/');
  }

  // ---------- OTP ----------
  const otpForm = $('#v-otp');
  const boxes = $$('.otp input', otpForm);
  const methodName = { email: 'البريد', sms: 'رسالة SMS', whatsapp: 'واتساب', totp: 'تطبيق المصادقة' };
  let resendTimer = 0;

  function startOtp(m) {
    challenge = m.challenge;
    show('otp');
    setMethod(m);
    boxes.forEach((b) => (b.value = '', b.classList.remove('filled')));
    setTimeout(() => boxes[0].focus(), 80);
  }
  function setMethod(m) {
    const lead = $('#otp-lead');
    lead.textContent = m.method === 'totp'
      ? 'افتح تطبيق المصادقة (Google Authenticator أو غيره) وأدخل الرمز الظاهر.'
      : `أرسلنا رمزاً من 6 أرقام عبر ${methodName[m.method]} إلى ${m.to}. صالح لمدة 10 دقائق.`;
    $('#resend').hidden = m.method === 'totp';
    const alt = $('#alt-methods');
    alt.innerHTML = '';
    for (const a of m.alternatives || []) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'link';
      b.textContent = a === 'totp' ? 'استخدم تطبيق المصادقة' : `أرسل عبر ${methodName[a]}`;
      b.onclick = () => resend(a);
      alt.appendChild(b);
    }
    if (m.method !== 'totp') cooldown(30);
  }
  function cooldown(sec) {
    const b = $('#resend');
    clearInterval(resendTimer);
    let s = sec;
    b.disabled = true;
    b.textContent = `إعادة الإرسال بعد ${s} ث`;
    resendTimer = setInterval(() => {
      s -= 1;
      if (s <= 0) { clearInterval(resendTimer); b.disabled = false; b.textContent = 'إعادة إرسال الرمز'; }
      else b.textContent = `إعادة الإرسال بعد ${s} ث`;
    }, 1000);
  }
  async function resend(method) {
    try {
      const r = await api('/api/auth/resend', { challenge, method });
      setMethod(r);
      msg(otpForm, r.method === 'totp' ? '' : 'تم إرسال رمز جديد.', true);
      boxes.forEach((b) => (b.value = '', b.classList.remove('filled')));
      boxes[0].focus();
    } catch (err) {
      msg(otpForm, errText(err));
      if (['invalid_challenge'].includes(err.data?.error)) setTimeout(() => show('login'), 1800);
    }
  }
  $('#resend').addEventListener('click', () => resend());

  boxes.forEach((b, i) => {
    b.addEventListener('input', () => {
      const d = b.value.replace(/\D/g, '');
      if (d.length > 1) return fill(d, i);
      b.value = d;
      b.classList.toggle('filled', !!d);
      if (d && i < boxes.length - 1) boxes[i + 1].focus();
      if (code().length === 6) otpForm.requestSubmit();
    });
    b.addEventListener('keydown', (e) => {
      if (e.key === 'Backspace' && !b.value && i > 0) { boxes[i - 1].focus(); boxes[i - 1].value = ''; boxes[i - 1].classList.remove('filled'); }
      if (e.key === 'ArrowLeft' && i < 5) boxes[i + 1].focus();
      if (e.key === 'ArrowRight' && i > 0) boxes[i - 1].focus();
    });
    b.addEventListener('paste', (e) => {
      e.preventDefault();
      fill((e.clipboardData.getData('text') || '').replace(/\D/g, ''), i);
    });
  });
  function fill(digits, from) {
    digits.slice(0, 6 - from).split('').forEach((d, k) => { boxes[from + k].value = d; boxes[from + k].classList.add('filled'); });
    const next = Math.min(5, from + digits.length);
    boxes[next].focus();
    if (code().length === 6) otpForm.requestSubmit();
  }
  const code = () => boxes.map((b) => b.value).join('');

  otpForm.addEventListener('submit', (e) => {
    e.preventDefault();
    if (code().length !== 6) return msg(otpForm, 'أدخل الرمز كاملاً (6 أرقام).');
    busy(otpForm, async () => {
      try {
        await api('/api/auth/verify', { challenge, code: code(), trustDevice: otpForm.elements.trust.checked });
        enter();
      } catch (err) {
        msg(otpForm, errText(err));
        $('.otp').classList.remove('shake');
        void $('.otp').offsetWidth;
        $('.otp').classList.add('shake');
        boxes.forEach((b) => (b.value = '', b.classList.remove('filled')));
        boxes[0].focus();
        if (['too_many_attempts', 'invalid_challenge'].includes(err.data?.error)) setTimeout(() => show('login'), 1800);
      }
    });
  });

  // ---------- forgot ----------
  const forgotForm = $('#v-forgot');
  forgotForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const email = forgotForm.elements.email.value.trim();
    if (!/^\S+@\S+\.\S+$/.test(email)) return msg(forgotForm, 'أدخل بريداً إلكترونياً صحيحاً.');
    busy(forgotForm, async () => {
      try {
        await api('/api/auth/forgot', { email });
        show('sent');
      } catch (err) {
        msg(forgotForm, errText(err));
      }
    });
  });

  // ---------- new password (reset / invite / setup) ----------
  const npForm = $('#v-newpw');
  const COMMON = ['password', '123456', 'qwerty', 'exat', 'exatmedia', 'admin', 'welcome', 'iloveyou', '111111', 'abc123', 'letmein', 'password1', '000000', 'syria', 'idlib'];
  let npMode = null, npToken = null, npEmail = '';

  function score(pw, email) {
    const r = {
      len: pw.length >= 10,
      mix: /[a-z]/.test(pw) && /[A-Z]/.test(pw),
      num: /\d/.test(pw) && /[^A-Za-z0-9]/.test(pw),
      common: pw.length > 0 && !COMMON.some((c) => pw.toLowerCase().includes(c)) && !(email && pw.toLowerCase().includes(email.split('@')[0].toLowerCase())) && !/(.)\1{3,}/.test(pw),
    };
    let s = Object.values(r).filter(Boolean).length;
    if (pw.length >= 16 && r.common) s = Math.max(s, 4);
    return { r, s: pw ? Math.max(1, s) : 0, ok: r.len && r.common && (s >= 3 || pw.length >= 16) };
  }
  npForm.elements.password.addEventListener('input', () => {
    const email = npMode === 'setup' ? npForm.elements.email.value : npEmail;
    const { r, s } = score(npForm.elements.password.value, email);
    $('.meter', npForm).dataset.s = s;
    $$('.rules li', npForm).forEach((li) => li.classList.toggle('ok', r[li.dataset.rule]));
  });

  function openNewPw(mode, info = {}) {
    npMode = mode;
    npEmail = info.email || '';
    $('#np-setup').hidden = mode !== 'setup';
    npForm.elements.hiddenEmail.value = npEmail;
    const t = {
      reset: ['استعادة الحساب', 'تعيين كلمة مرور جديدة', `للحساب ${npEmail}. عند الحفظ تُغلق كل الجلسات المفتوحة على الأجهزة الأخرى.`, 'حفظ كلمة المرور'],
      invite: ['تفعيل الحساب', `أهلاً ${info.name || ''}`, `أنشئ كلمة مرور لحسابك ${npEmail} في نظام إكسات.`, 'تفعيل الحساب'],
      setup: ['التهيئة الأولى', 'إنشاء حساب المدير', 'هذه الخطوة تظهر مرة واحدة فقط لإنشاء أول حساب مالك للنظام.', 'إنشاء الحساب'],
    }[mode];
    $('#np-step').innerHTML = `<span class="ltr">—</span> ${t[0]}`;
    $('#np-title').textContent = t[1];
    $('#np-lead').textContent = t[2];
    $('#np-btn').textContent = t[3];
    $('.back', npForm).hidden = mode === 'setup';
    show('newpw');
  }

  $('#setup-send').addEventListener('click', () => {
    const email = npForm.elements.email.value.trim().toLowerCase();
    if (!/^\S+@\S+\.\S+$/.test(email)) return msg(npForm, 'اكتب بريد المدير أولاً.');
    busy(npForm, async () => {
      try {
        await api('/api/setup/code', { email });
        msg(npForm, 'إذا كان هذا بريد المدير المعتمد، رح يوصلك رمز خلال دقيقة. صالح 15 دقيقة.', true);
        npForm.elements.setupToken.focus();
      } catch (err) { msg(npForm, errText(err)); }
    });
  });

  npForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const f = npForm.elements;
    const email = (npMode === 'setup' ? f.email.value : npEmail).trim().toLowerCase();
    const pw = f.password.value;
    if (npMode === 'setup' && (!f.setupToken.value.trim() || !f.name.value.trim() || !/^\S+@\S+\.\S+$/.test(email))) return msg(npForm, 'أكمل رمز التهيئة والاسم والبريد.');
    if (!score(pw, email).ok) return msg(npForm, 'كلمة المرور ضعيفة: 10 أحرف على الأقل مع حروف كبيرة وصغيرة ورقم ورمز، أو عبارة طويلة من 16 حرفاً.');
    if (pw !== f.confirm.value) return msg(npForm, 'تأكيد كلمة المرور غير مطابق.');
    busy(npForm, async () => {
      try {
        const key = await deriveKey(email, pw);
        if (npMode === 'reset') await api('/api/auth/reset', { token: npToken, key });
        else if (npMode === 'invite') await api('/api/auth/accept-invite', { token: npToken, key });
        else await api('/api/setup', { setupToken: f.setupToken.value.trim(), name: f.name.value.trim(), email, key });
        history.replaceState(null, '', '/login');
        $('#done-title').textContent = npMode === 'invite' ? 'تم تفعيل حسابك' : npMode === 'setup' ? 'تم إنشاء حساب المدير' : 'تم تغيير كلمة المرور';
        $('#done-lead').textContent = 'سجل دخولك الآن. رح يوصلك رمز تحقق على بريدك.';
        loginForm.elements.email.value = email;
        show('done');
      } catch (err) {
        if (err.data?.error === 'invalid_challenge') show('invalid');
        else msg(npForm, errText(err));
      }
    });
  });

  // ---------- routing ----------
  async function route() {
    const h = new URLSearchParams(location.hash.slice(1));
    const reset = h.get('reset'), invite = h.get('invite');
    if (reset || invite) {
      npToken = reset || invite;
      try {
        const info = await api('/api/auth/check-token', { kind: reset ? 'reset' : 'invite', token: npToken });
        openNewPw(reset ? 'reset' : 'invite', info);
      } catch {
        show('invalid');
      }
      return;
    }
    if (location.hash === '#forgot') return show('forgot');
    try {
      const s = await api('/api/setup');
      if (s.needed) {
        if (s.emailCode) {
          $('#setup-send').hidden = false;
          $('#setup-token-label').textContent = 'رمز التهيئة (يوصلك على بريد المدير)';
        }
        return openNewPw('setup');
      }
    } catch {}
    show('login');
  }
  route();
})();
