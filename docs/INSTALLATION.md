# التثبيت والتشغيل

## المتطلبات

- Windows 10 x64 (الإصدار 1809 أو أحدث) أو Windows 11 x64.
- المُثبّت يتضمن .NET 10 (Self-contained) — لا حاجة لتثبيت منفصل. عند النشر بدون Runtime يلزم «.NET 10 Desktop Runtime (x64)».
- مساحة ~250 MB للبرنامج + ~400 MB لقواعد ClamAV الرسمية.
- اتصال إنترنت عند أول تشغيل لتنزيل قواعد ClamAV.

## بناء المُثبّت (على جهاز Windows)

```powershell
# 1) Inno Setup 6:  https://jrsoftware.org/isinfo.php
# 2) من مجلد المشروع:
./scripts/package.ps1 `
  -ClamAvZipUrl 'https://www.clamav.net/downloads/production/clamav-<ver>.win.x64.zip' `
  -YaraZipUrl  'https://github.com/VirusTotal/yara-x/releases/download/v<ver>/yara-x-v<ver>-x86_64-pc-windows-msvc.zip' `
  -YaraSha256  '<SHA-256 من صفحة الإصدار>'
# الناتج: installer/Output/SilentGuard-Setup-0.9.0-x64.exe
```

السكربت يرفض ملفات ClamAV غير الموقّعة رقمياً (Authenticode) وملف YARA-X الذي لا تطابق بصمته القيمة المعطاة.

## التثبيت

1. شغّل `SilentGuard-Setup-0.9.0-x64.exe` (يتطلب صلاحيات المسؤول للتثبيت في Program Files).
2. اختر «تشغيل مع بدء Windows» إن رغبت (يمكن تغييره لاحقاً من الإعدادات).
3. عند أول تشغيل: **التحديثات ← التحقق من التحديثات الآن**. حتى يكتمل التنزيل ستعرض لوحة التحكم «محرك ClamAV غير جاهز» — وهذا مقصود: لن يُعتبر أي ملف «نظيفاً» دون تواقيع.

## مواقع الملفات

| المحتوى | الموقع |
|---|---|
| البرنامج، المحركات، القواعد المضمّنة | `C:\Program Files\SILENT GUARD\` |
| قاعدة البيانات، الإعدادات | `%LocalAppData%\SilentGuard\silentguard.db` |
| خزنة الحجر الصحي (مشفّرة) | `%LocalAppData%\SilentGuard\Quarantine\` |
| تواقيع ClamAV | `%LocalAppData%\SilentGuard\ClamAV\db\` |
| قواعد YARA المحدّثة | `%LocalAppData%\SilentGuard\Rules\active\` |
| السجلات (14 يوماً) | `%LocalAppData%\SilentGuard\Logs\` |

## التشغيل

- إغلاق النافذة يُبقي الحماية تعمل في منطقة الإشعارات؛ «خروج» من قائمة الأيقونة يوقف البرنامج.
- `SilentGuard.exe --minimized` يبدأ مخفياً (يُستخدم عند البدء مع Windows).
- لتفعيل مراقبة ETW: شغّل البرنامج «كمسؤول». بدونها تعمل بقية الميزات.

## إلغاء التثبيت

من «التطبيقات المثبتة». تبقى بيانات المستخدم في `%LocalAppData%\SilentGuard` عمداً (حتى لا تضيع العناصر المعزولة)؛ احذف المجلد يدوياً إن أردت.
