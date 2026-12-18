# نشر EXAT OS على Cloudflare

النشر يتم تلقائياً عبر GitHub Actions (`.github/workflows/deploy-exat-os.yml`) عند كل دفع على `main` أو فرع التطوير، بعد تفعيله.

## مرة واحدة فقط
1. **Cloudflare API token**: dash.cloudflare.com ← My Profile ← API Tokens ← Create Token ← قالب "Edit Cloudflare Workers"، وأضف صلاحية `D1: Edit`.
2. في GitHub: Settings ← Secrets and variables ← Actions:
   - Secret `CLOUDFLARE_API_TOKEN` = التوكن من الخطوة 1
   - Secret `CLOUDFLARE_ACCOUNT_ID` = رقم الحساب (يظهر في لوحة Cloudflare على يمين صفحة Workers)
   - Secret `EXAT_SETUP_TOKEN` = كلمة سرية طويلة تختارها، تُستخدم مرة واحدة لإنشاء حساب المالك
   - Secret `RESEND_API_KEY` = من resend.com بعد توثيق دومين exatmedia.com (لإرسال رموز OTP)
   - Variable `EXAT_DEPLOY_ENABLED` = `true`
3. مفاتيح التشفير `PEPPER` و`ENC_KEY` تُنشأ تلقائياً داخل Cloudflare في أول نشر ولا تظهر في أي مكان.

## الدومين os.exatmedia.com
أضف exatmedia.com إلى Cloudflare (أو انقل الـ nameservers إليه)، ثم Workers ← exat-os ← Settings ← Domains & Routes ← Add Custom Domain ← `os.exatmedia.com`.

## أول تشغيل
افتح https://os.exatmedia.com/login (تظهر شاشة التهيئة تلقائياً ما دام لا يوجد أي حساب)، أدخل `EXAT_SETUP_TOKEN` وأنشئ حساب المالك. بعدها من الإعدادات استورد النسخة الاحتياطية المصدّرة من النسخة القديمة.

## اختياري
SMS عبر Twilio (`TWILIO_SID`, `TWILIO_TOKEN`, `TWILIO_FROM`) وواتساب عبر Meta (`WA_TOKEN`, `WA_PHONE_ID`, `WA_TEMPLATE`) — مدفوعة، وتعمل فقط عند إضافة مفاتيحها.
