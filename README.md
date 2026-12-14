<div align="center">

<img src="src/SILENT_GUARD.Desktop/Assets/silentguard.png" width="120" alt="SILENT GUARD logo">

# SILENT GUARD Antivirus

**برنامج مكافحة فيروسات خفيف واحترافي لنظام Windows بواجهة عربية كاملة**<br>
**A lightweight, professional antivirus for Windows with a full Arabic (RTL) interface**

![Windows 10 | 11](https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-0B1F3A)
![.NET 10](https://img.shields.io/badge/.NET-10-1E9E6A)
![Engines](https://img.shields.io/badge/engines-ClamAV%20%2B%20YARA--X-0B1F3A)
![Tests](https://img.shields.io/badge/tests-144%20passing%20on%20Windows-1E9E6A)
![License](https://img.shields.io/badge/license-All%20rights%20reserved-E5484D)

© 2026 **Eng. Abdullah (meem-code)** · [facebook.com/meem.code](https://www.facebook.com/meem.code/)

<img src="docs/ci/windows-main-window.png" width="820" alt="SILENT GUARD running on Windows">

[العربية](#العربية) · [English](#english)

</div>

---

<div dir="rtl">

## العربية

**SILENT GUARD** برنامج مكافحة فيروسات لنظامي Windows 10 وWindows 11 (64-bit)، مبني بـ C# و.NET 10 وWPF، ويعتمد على محركات فحص حقيقية ومعروفة بدلاً من واجهة شكلية.

### المزايا

- **فحص متعدد المحركات:** ClamAV لكشف التواقيع، وYARA-X لتحليل الأنماط، وبصمة SHA-256 لكل ملف.
- **أنواع الفحص:** سريع، شامل، مجلد محدد، ملف محدد، قرص USB، والملفات المضغوطة ضمن حدود آمنة. مع إيقاف مؤقت واستئناف، وعرض التقدم واسم الملف الجاري والوقت المستغرق.
- **حماية فورية:** مراقبة الملفات الجديدة والمعدّلة وفحصها تلقائياً، مع منع تكرار الفحص.
- **مراقبة السلوك:** كشف مؤشرات برامج الفدية والعمليات المشبوهة وتغييرات عناصر بدء التشغيل، بدرجات خطورة ودون اعتبار أي مؤشر منفرد دليلاً قاطعاً.
- **حجر صحي آمن:** الملفات المعزولة مشفّرة (AES-256-GCM) ولا يمكن تشغيلها، ويُتحقق من بصمتها قبل العزل وبعده وعند الاستعادة.
- **تحديثات موثوقة:** تواقيع ClamAV عبر أداته الرسمية، وقواعد YARA تُقبل فقط إذا كانت موقّعة رقمياً.
- **تقارير** بصيغة CSV وPDF بالعربية، وقاعدة بيانات SQLite لسجل الفحص والتهديدات.
- **خفيف:** استهلاك المعالج أثناء الخمول نحو 0.5٪ (مقاس على Windows).

### نتائج الفحص

| الحالة | المعنى |
|---|---|
| نظيف | اكتمل الفحص في كل المحركات دون اكتشاف |
| تهديد | اكتشاف مؤكد من محرك موثوق |
| مشبوه | نمط أو سلوك يحتاج مراجعة، ولا يُحذف تلقائياً أبداً |
| غير محسوم | تعذّر تأكيد سلامة الملف |
| خطأ | فشلت عملية الفحص |

### التثبيت

1. نزّل المُثبّت `SilentGuard-Setup-0.9.0-x64.exe` من صفحة [الإصدارات (Releases)](../../releases).
2. شغّله. المُثبّت غير موقّع رقمياً بعد، لذلك قد يظهر تحذير من Windows: اضغط «More info» ثم «Run anyway».
3. بعد التثبيت افتح قسم **التحديثات** واضغط «التحقق من التحديثات الآن» لتنزيل قواعد الفحص.

### ملاحظات صريحة

- هذا **إصدار معاينة (0.9.0)**.
- الحماية الفورية تعمل على مستوى المستخدم: تفحص الملف بعد كتابته، ولا تمنع تشغيله قبل الفحص.
- البرنامج **لا يعطّل Microsoft Defender** ويعمل بجانبه.
- **لا تُرفع ملفاتك إلى الإنترنت** أبداً.

### للمطوّرين

```powershell
./scripts/build.ps1     # البناء
./scripts/test.ps1      # الاختبارات
./scripts/package.ps1   # بناء المُثبّت
```

التوثيق التفصيلي (بالعربية) في مجلد [`docs/`](docs): البنية، الأمان، التثبيت، التطوير، الاختبارات، وتقرير الحالة.

### الحقوق

**© 2026 م. عبدالله (Eng. Abdullah — meem-code). جميع الحقوق محفوظة.**
الكود منشور للاطلاع فقط. يُمنع نسخه أو تعديله أو إعادة نشره أو بيعه دون إذن كتابي. راجع ملف [`LICENSE`](LICENSE).
للتواصل وطلب الإذن: [facebook.com/meem.code](https://www.facebook.com/meem.code/)

</div>

---

## English

**SILENT GUARD** is an antivirus for Windows 10 and Windows 11 (64-bit), built with C#, .NET 10 and WPF. It relies on real, well-known scanning engines rather than a cosmetic interface.

### Features

- **Multi-engine scanning:** ClamAV for signature detection, YARA-X for pattern rules, and a SHA-256 fingerprint for every file.
- **Scan types:** quick, full, folder, file, USB drive, and archives within safe limits. Includes pause and resume, progress, the current file name and elapsed time.
- **Real-time protection:** new and modified files are scanned automatically, with duplicate scans suppressed.
- **Behaviour monitoring:** ransomware indicators, suspicious processes and startup-entry changes, scored by severity. No single indicator is treated as proof.
- **Safe quarantine:** isolated files are encrypted (AES-256-GCM) and cannot run. Their SHA-256 is verified before isolation, after it, and on restore.
- **Trusted updates:** ClamAV signatures through its official updater; YARA rule packages are accepted only when digitally signed.
- **Reports** in CSV and Arabic PDF, with a SQLite history of scans and threats.
- **Lightweight:** about 0.5% CPU while idle (measured on Windows).

### Scan results

| Verdict | Meaning |
|---|---|
| Clean | Every engine finished with no detection |
| Threat | Confirmed detection by a trusted engine |
| Suspicious | A pattern or behaviour that needs review; never deleted automatically |
| Unknown | The file could not be confirmed safe |
| Error | The scan itself failed |

### Installation

1. Download `SilentGuard-Setup-0.9.0-x64.exe` from the [Releases](../../releases) page.
2. Run it. The installer is not code-signed yet, so Windows SmartScreen may warn you: click "More info", then "Run anyway".
3. After installing, open **Updates** and click "Check for updates now" to download the scanning signatures.

### Honest notes

- This is a **preview release (0.9.0)**.
- Real-time protection runs in user mode: it scans a file after it is written and does not block it from running before the scan.
- It **does not disable Microsoft Defender** and runs alongside it.
- **Your files are never uploaded** anywhere.

### For developers

```powershell
./scripts/build.ps1     # build
./scripts/test.ps1      # tests
./scripts/package.ps1   # build the installer
```

Detailed documentation (in Arabic) is in [`docs/`](docs): architecture, security, installation, development, testing and status report.

### Copyright

**© 2026 Eng. Abdullah (meem-code). All rights reserved.**
The source code is published for viewing only. Copying, modifying, redistributing or selling it without written permission is prohibited. See [`LICENSE`](LICENSE).
Contact and permission requests: [facebook.com/meem.code](https://www.facebook.com/meem.code/)

Third-party engines keep their own licenses: ClamAV (GPL-2.0) and YARA-X (BSD-3-Clause) run as separate, unmodified programs.
