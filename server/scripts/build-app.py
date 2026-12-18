#!/usr/bin/env python3
"""Build server/public/index.html from the single-file app at the repo root.

The root index.html stays the standalone version (GitHub Pages preview). This script turns it into the
server-connected app: data comes from /api/state instead of localStorage, every save goes to the server,
and the account/admin UI is added. Run after changing the root index.html:  python3 scripts/build-app.py
"""
import pathlib, re, sys

root = pathlib.Path(__file__).resolve().parents[2]
src = (root / 'index.html').read_text(encoding='utf-8')
out = src


def sub(pattern, repl, text, count=1, regex=False):
    new, n = (re.subn(pattern, repl, text, count=count) if regex else (text.replace(pattern, repl, count), text.count(pattern)))
    if not n:
        sys.exit(f'build-app: pattern not found: {pattern[:80]}')
    return new


# 1. Title and fonts
out = sub(r'<title>[^<]*</title>', '<title>EXAT OS</title><meta name="robots" content="noindex,nofollow"><link rel="stylesheet" href="/assets/fonts/fonts.css"><link rel="stylesheet" href="/assets/app-ext.css">', out, regex=True)

# 2. Data comes from the server (window.__EXAT_DB__, filled by sync.js before the app runs)
out = sub(r'try\{db=JSON\.parse\(localStorage\.getItem\(storageKey\)(?:\|\|localStorage\.getItem\("exat-design-v[\d.]+"\))*\)\}catch\(e\)\{\}',
          'db=window.__EXAT_DB__||{}', out, regex=True)

# 3. Saving sends changes to the server
out = sub('localStorage.setItem(storageKey,JSON.stringify({tasks,clients,team,history,expenses,workUnits,payments,offices,currentMemberId,accessProfiles,adjustments,specialties,assets,rolesSeeded:true}));storageOK=true',
          'ExatSync.queue();ExatSync.savePrefs();storageOK=true', out)

# 4. Wording: these are now real accounts, not a demo
for a, b in [
    ('هذه الصفحة غير متاحة لهذا الحساب التجريبي', 'هذه الصفحة غير متاحة لحسابك'),
    ('هذا الإجراء غير مسموح لهذا الحساب التجريبي', 'هذا الإجراء غير مسموح لحسابك'),
    ('تبديل حساب العرض التجريبي', 'معاينة النظام كأحد الموظفين'),
    ("'DEMO ACCESS','تجربة حساب مستخدم'", "'PREVIEW AS','معاينة كموظف'"),
    ('تبديل تجريبي للعرض فقط، ليس تسجيل دخول أو حماية للبيانات.', 'معاينة للمدير فقط: تعرض النظام كما يراه الموظف دون تسجيل دخوله.'),
]:
    out = out.replace(a, b)

# 5. Sidebar footer shows the signed-in user (not a demo badge)
out = sub('<div class="pill warn" style="margin:12px 5px">نموذج تصميم · بيانات تجريبية</div><div class="profile"><div class="avatar" style="background:#b72d40">إ</div><div class="grow"><b>${esc(identityName())}</b><div class="sub">${esc(roleNames[profile().role])} · معاينة</div></div></div>',
          '<div class="profile" role="button" tabindex="0" onclick="ExatUI.account()" title="حسابي"><div class="avatar" style="background:#ED1C24">${esc(ExatUI.initials())}</div><div class="grow"><b>${esc(ExatUI.who())}</b><div class="sub">${esc(previewId!==null&&ExatSync.isAdmin()?\'معاينة: \'+identityName():ExatUI.roleText())}</div></div></div>', out)

# 6. Editorial theme loads after the app's own styles
out = sub('</head>', '<link rel="stylesheet" href="/assets/theme.css"></head>', out)

# 7. The app script becomes inert until sync.js has loaded the data, then sync.js runs it.
idx = out.rfind('<script>')
if idx < 0:
    sys.exit('build-app: app script not found')
boot = ('<div id="boot"><div class="b-in"><img src="/assets/logo.png" alt="EXAT"><div class="bar"></div>'
        '<p>جارٍ تحميل بيانات النظام…</p><div class="boot-actions" hidden><button onclick="location.reload()">إعادة المحاولة</button>'
        '<button onclick="ExatSync.logout()">تسجيل الخروج</button></div></div></div>'
        '<script src="/assets/vendor/qrcode.js" defer></script><script src="/assets/sync.js"></script><script src="/assets/app-ext.js"></script>')
out = out[:idx] + boot + '<script type="text/x-exat-app" id="exat-app">' + out[idx + len('<script>'):]

dest = root / 'server' / 'public' / 'index.html'
dest.write_text(out, encoding='utf-8')
print(f'built {dest.relative_to(root)} ({len(out):,} bytes)')
