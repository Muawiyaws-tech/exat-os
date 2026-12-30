// Outbound messages: email (Cloudflare Email Service binding, or Resend as fallback), SMS (Twilio, paid), WhatsApp (Meta Cloud API, paid).
// Providers activate only when their secrets are set. Nothing is sent from the browser.
import { HttpError } from './util.js';

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export function channels(env) {
  return {
    email: !!env.EMAIL || !!env.RESEND_API_KEY || isDevOutbox(env),
    sms: !!(env.TWILIO_SID && env.TWILIO_TOKEN && env.TWILIO_FROM) || isDevOutbox(env),
    whatsapp: !!(env.WA_TOKEN && env.WA_PHONE_ID) || isDevOutbox(env),
  };
}

export function isDevOutbox(env) {
  return env.DEV_OUTBOX === '1';
}

async function devOutbox(env, msg) {
  const row = await env.DB.prepare("SELECT value FROM meta WHERE key='dev_outbox'").first();
  const list = row ? JSON.parse(row.value) : [];
  list.push({ ...msg, at: Date.now() });
  await env.DB.prepare("INSERT INTO meta(key,value) VALUES('dev_outbox',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
    .bind(JSON.stringify(list.slice(-50)))
    .run();
}

function shell(title, bodyHtml) {
  return `<!doctype html><html lang="ar" dir="rtl"><body style="margin:0;background:#050608;padding:32px 12px;font-family:Tahoma,Arial,sans-serif;color:#f3f3f3">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0"><tr><td align="center">
<table role="presentation" width="100%" style="max-width:520px;background:#0d0f13;border:1px solid #1f232b;border-radius:14px" cellspacing="0" cellpadding="0">
<tr><td style="padding:28px 28px 8px;text-align:right"><div style="font-family:Arial,sans-serif;font-weight:900;letter-spacing:4px;font-size:20px;color:#fff">EXAT<span style="color:#ED1C24">.</span></div>
<div style="height:3px;width:42px;background:#ED1C24;margin-top:12px;border-radius:2px"></div></td></tr>
<tr><td style="padding:12px 28px 4px;text-align:right"><h1 style="font-size:19px;margin:0 0 10px;color:#fff">${esc(title)}</h1>${bodyHtml}</td></tr>
<tr><td style="padding:18px 28px 26px;text-align:right;color:#7d828c;font-size:12px;line-height:1.7">رسالة آلية من نظام EXAT OS الداخلي لشركة إكسات ميديا. إذا لم تطلب هذا الإجراء تجاهل الرسالة، ولن يتغير شيء في حسابك.</td></tr>
</table></td></tr></table></body></html>`;
}

const codeBlock = (code) => `<div style="font-family:Consolas,monospace;font-size:32px;letter-spacing:10px;font-weight:700;background:#050608;border:1px solid #2a2f38;border-radius:10px;padding:16px;text-align:center;color:#fff;direction:ltr">${esc(code)}</div>`;
const button = (href, label) => `<p style="margin:22px 0"><a href="${esc(href)}" style="background:#ED1C24;color:#fff;text-decoration:none;padding:13px 22px;border-radius:9px;font-weight:700;display:inline-block">${esc(label)}</a></p><p style="font-size:12px;color:#7d828c;word-break:break-all;direction:ltr;text-align:left">${esc(href)}</p>`;

export const templates = {
  otp: (code, mins) => ({
    subject: `رمز الدخول إلى EXAT OS: ${code}`,
    text: `رمز التحقق الخاص بك: ${code}\nصالح لمدة ${mins} دقائق. لا تشاركه مع أحد.`,
    html: shell('رمز التحقق', `<p style="color:#c9ccd2;line-height:1.8;font-size:14px">استخدم هذا الرمز لإكمال تسجيل الدخول. صالح لمدة ${mins} دقائق، ولا يطلبه منك أي شخص من الفريق.</p>${codeBlock(code)}`),
  }),
  reset: (link, mins) => ({
    subject: 'إعادة تعيين كلمة المرور — EXAT OS',
    text: `لإعادة تعيين كلمة المرور افتح الرابط التالي خلال ${mins} دقيقة:\n${link}`,
    html: shell('إعادة تعيين كلمة المرور', `<p style="color:#c9ccd2;line-height:1.8;font-size:14px">وصلنا طلب لإعادة تعيين كلمة المرور. الرابط صالح لمدة ${mins} دقيقة ولمرة واحدة فقط، وعند استخدامه تُغلق كل الجلسات المفتوحة.</p>${button(link, 'تعيين كلمة مرور جديدة')}`),
  }),
  invite: (link, name, inviter) => ({
    subject: 'دعوة للانضمام إلى EXAT OS',
    text: `مرحباً ${name}، دعاك ${inviter} للانضمام إلى نظام إكسات. أنشئ كلمة المرور من الرابط:\n${link}`,
    html: shell(`أهلاً ${name}`, `<p style="color:#c9ccd2;line-height:1.8;font-size:14px">دعاك ${esc(inviter)} للانضمام إلى نظام EXAT OS الداخلي. أنشئ كلمة المرور من الزر التالي. الدعوة صالحة لمدة 72 ساعة.</p>${button(link, 'تفعيل الحساب')}`),
  }),
  alert: (title, text) => ({
    subject: `تنبيه أمني — ${title}`,
    text,
    html: shell(title, `<p style="color:#c9ccd2;line-height:1.8;font-size:14px">${esc(text)}</p>`),
  }),
};

export async function sendEmail(env, to, tpl) {
  if (isDevOutbox(env)) return devOutbox(env, { channel: 'email', to, subject: tpl.subject, text: tpl.text });
  if (env.EMAIL && !env.RESEND_API_KEY) {
    // Cloudflare Email Service: no API key, sends from the onboarded exatmedia.com domain.
    const m = /^(.*)<([^>]+)>\s*$/.exec(env.MAIL_FROM || '');
    const from = m ? { email: m[2].trim(), name: m[1].trim() } : env.MAIL_FROM;
    try {
      await env.EMAIL.send({ from, to, subject: tpl.subject, html: tpl.html, text: tpl.text });
      return;
    } catch (e) {
      console.error('cf email failed', e?.code || '', e?.message || e);
      throw new HttpError(502, 'email_failed', 'Email could not be sent');
    }
  }
  if (!env.RESEND_API_KEY) throw new HttpError(503, 'email_not_configured', 'Email provider is not configured');
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({ from: env.MAIL_FROM, to: [to], subject: tpl.subject, html: tpl.html, text: tpl.text }),
  });
  if (!r.ok) {
    console.error('resend failed', r.status, await r.text().catch(() => ''));
    throw new HttpError(502, 'email_failed', 'Email could not be sent');
  }
}

export async function sendSms(env, to, text) {
  if (isDevOutbox(env)) return devOutbox(env, { channel: 'sms', to, text });
  if (!(env.TWILIO_SID && env.TWILIO_TOKEN && env.TWILIO_FROM)) throw new HttpError(503, 'sms_not_configured', 'SMS provider is not configured');
  const body = new URLSearchParams({ To: to, From: env.TWILIO_FROM, Body: text });
  const r = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${env.TWILIO_SID}/Messages.json`, {
    method: 'POST',
    headers: { authorization: `Basic ${btoa(`${env.TWILIO_SID}:${env.TWILIO_TOKEN}`)}`, 'content-type': 'application/x-www-form-urlencoded' },
    body,
  });
  if (!r.ok) throw new HttpError(502, 'sms_failed', 'SMS could not be sent');
}

// WhatsApp Cloud API requires a pre-approved "authentication" template with one body parameter (the code).
export async function sendWhatsApp(env, to, code) {
  if (isDevOutbox(env)) return devOutbox(env, { channel: 'whatsapp', to, text: code });
  if (!(env.WA_TOKEN && env.WA_PHONE_ID)) throw new HttpError(503, 'whatsapp_not_configured', 'WhatsApp provider is not configured');
  const r = await fetch(`https://graph.facebook.com/v21.0/${env.WA_PHONE_ID}/messages`, {
    method: 'POST',
    headers: { authorization: `Bearer ${env.WA_TOKEN}`, 'content-type': 'application/json' },
    body: JSON.stringify({
      messaging_product: 'whatsapp',
      to: to.replace(/[^\d]/g, ''),
      type: 'template',
      template: {
        name: env.WA_TEMPLATE || 'exat_otp',
        language: { code: 'ar' },
        components: [
          { type: 'body', parameters: [{ type: 'text', text: code }] },
          { type: 'button', sub_type: 'url', index: '0', parameters: [{ type: 'text', text: code }] },
        ],
      },
    }),
  });
  if (!r.ok) throw new HttpError(502, 'whatsapp_failed', 'WhatsApp message could not be sent');
}
