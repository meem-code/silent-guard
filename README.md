# SILENT GUARD Antivirus

**© 2026 Eng. Abdullah (meem-code) — جميع الحقوق محفوظة · [facebook.com/meem.code](https://www.facebook.com/meem.code/)**

<p align="center"><img src="src/SILENT_GUARD.Desktop/Assets/silentguard.png" width="120" alt="SILENT GUARD"></p>

برنامج مكافحة فيروسات لنظام **Windows 10 / Windows 11 (x64)** مبني بـ **C# و.NET 10 وWPF**، بواجهة عربية كاملة (RTL)، ويعتمد على محركات فحص حقيقية:

| المكوّن | التقنية | طريقة التكامل |
|---|---|---|
| محرك التواقيع الأساسي | **ClamAV** | `clamscan` (CLI) لكل دفعة ملفات، أو `clamd` مقيم على 127.0.0.1 (اختياري) |
| تحليل الأنماط | **YARA-X** | أداة `yr` الرسمية: تجميع القواعد مرة واحدة ثم `scan --compiled-rules --scan-list --output-format=ndjson` |
| البصمات | **SHA-256** | لكل ملف؛ ذاكرة مؤقتة مُتحقَّق منها (الحجم + وقت التعديل + البصمة + إصدار المحركات) |
| السلوك | **ETW + FileSystemWatcher** | تحليل نقاط (درجات خطورة) — لا يُعدّ أي مؤشر منفرد دليلاً |
| قاعدة البيانات | **SQLite** | الجلسات، النتائج، التهديدات، الحجر، الإعدادات، سجل العمليات، التحديثات |
| الحجر الصحي | **AES-256-GCM** | تشفير متدفق بمقاطع موثّقة، مفتاح محمي بـ DPAPI، مجلد بصلاحيات مقيّدة |

> **حالة الإصدار 0.9.0 (معاينة):** المكتبات والاختبارات مبنية ومختبرة فعلياً (146 اختباراً ناجحاً مقابل محركات ClamAV وYARA-X حقيقية). تطبيق WPF وملف المُثبّت **مبنيان لكن لم يُشغَّلا على Windows بعد** — راجع [`docs/STATUS.md`](docs/STATUS.md) للتفاصيل الدقيقة لما نُفّذ وما لم يُختبر.

## الحالات المعتمدة للنتائج

| الحالة | المعنى |
|---|---|
| `Clean` نظيف | اكتمل الفحص في **كل** المحركات المفعّلة دون اكتشاف، والمحرك الأساسي (ClamAV) شارك فعلاً |
| `Threat` تهديد | اكتشاف مؤكد من محرك تواقيع موثوق |
| `Suspicious` مشبوه | نمط أو سلوك يحتاج مراجعة — **لا يُحذف ولا يُعزل تلقائياً أبداً** |
| `Unknown` غير محسوم | تعذّر التأكد (تجاوز حدود الأرشيف، تشفير، حجم كبير، محرك غير متاح) |
| `Error` خطأ | فشل الفحص (صلاحيات، توقف المحرك، انتهاء المهلة) |

لا تتحول `Unknown` أو `Error` إلى `Clean` في أي مسار من مسارات الكود (مُختبر في `VerdictAggregatorTests`).

## البدء السريع (للمطوّر)

المتطلبات: Windows 10/11 x64، [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)، Visual Studio 2022 17.14+ أو 2026 (اختياري)، PowerShell 7.

```powershell
git clone <repo> SILENT_GUARD; cd SILENT_GUARD
./scripts/build.ps1                    # restore + build (warnings as errors)
./scripts/test.ps1                     # unit + integration + security tests
dotnet run --project src/SILENT_GUARD.Desktop
```

لتشغيل الفحص فعلياً يحتاج البرنامج إلى ClamAV (وYARA-X اختيارياً):

1. **الطريقة الموصى بها:** `./scripts/package.ps1` يُنزّل الإصدارات الرسمية، يتحقق من توقيع Authenticode لملفات ClamAV ومن SHA-256 لـ YARA-X، ويضعها في `engines/`.
2. **أو** ثبّت ClamAV من [clamav.net](https://www.clamav.net/downloads) في `C:\Program Files\ClamAV` — يكتشفه البرنامج تلقائياً.
3. افتح البرنامج ← **التحديثات** ← «التحقق من التحديثات الآن» لتنزيل التواقيع عبر `freshclam`.

فتح الحل في Visual Studio: `SILENT_GUARD.sln`.

## بنية المشروع

```
SILENT_GUARD/
├── SILENT_GUARD.sln, Directory.Build.props, Directory.Packages.props (إصدارات مثبّتة مركزياً)
├── src/
│   ├── SILENT_GUARD.Core            النماذج، الواجهات، تجميع النتائج، التحقق من المسارات، الجدولة
│   ├── SILENT_GUARD.Infrastructure  SHA-256، تشغيل العمليات الآمن، تعداد الملفات، الاستثناءات، الحِمل، التقارير CSV/PDF، السجلات
│   ├── SILENT_GUARD.Database        SQLite: المخطط والمستودعات
│   ├── SILENT_GUARD.Scanner         محرك ClamAV (clamscan/clamd) ومنسّق الفحص (دفعات، إيقاف/استئناف، ذاكرة مؤقتة)
│   ├── SILENT_GUARD.Yara            محرك YARA-X
│   ├── SILENT_GUARD.Quarantine      الحجر الصحي المشفّر
│   ├── SILENT_GUARD.Monitoring      الحماية الفورية، تحليل السلوك، ETW، مراقبة عناصر بدء التشغيل
│   ├── SILENT_GUARD.Updates         freshclam + حزم قواعد YARA الموقّعة مع الاسترداد
│   └── SILENT_GUARD.Desktop         تطبيق WPF (MVVM)، أيقونة شريط المهام، الإشعارات
├── tests/  UnitTests · IntegrationTests · SecurityTests
├── rules/  قواعد YARA المضمّنة (مكتوبة لهذا المشروع — جميع الحقوق محفوظة)
├── engines/ مكان ملفات ClamAV وYARA-X (يملؤه package.ps1)
├── installer/ سكربت Inno Setup، الأيقونة، معلومات الإصدار
├── scripts/ build · test · publish · package · sign-rules
└── docs/ ARCHITECTURE · SECURITY · INSTALLATION · DEVELOPMENT · TESTING · STATUS
```

## ملاحظات مهمة وصريحة

- **الحماية الفورية في هذا الإصدار تعمل على مستوى المستخدم** (FileSystemWatcher + طابور + Debounce). تفحص الملف **بعد** كتابته، و**لا تمنع تشغيله قبل الفحص**، وليست حماية على مستوى النواة. المنع المسبق يتطلب Minifilter Driver موقّعاً — مرحلة مستقبلية مستقلة.
- البرنامج **لا يعطّل Microsoft Defender** ولا يتجاوز أي حماية في Windows، ويعمل بجانبه.
- **لا تُرفع ملفات المستخدم إلى الإنترنت.** مشاركة البصمات السحابية معطّلة افتراضياً (ولا توجد خدمة سحابية مدمجة حالياً).
- مع قواعد ClamAV الرسمية الكاملة، تحميل `clamscan` للقواعد يستغرق ثوانٍ في كل دفعة؛ «المحرك المقيم» (clamd) أسرع بكثير لكنه يستهلك نحو 1 GB من الذاكرة. لذلك هو معطّل افتراضياً حفاظاً على الخفة.

## الحقوق والترخيص

**© 2026 م. عبدالله — Eng. Abdullah (meem-code). جميع الحقوق محفوظة.**
صفحتنا: <https://www.facebook.com/meem.code/>

هذا برنامج مملوك: يُمنع نسخ الكود أو تعديله أو نشره أو توزيعه أو بيعه دون إذن كتابي — انظر [`LICENSE`](LICENSE).
المكونات الخارجية (ClamAV بترخيص GPL-2.0، YARA-X بترخيص BSD-3، QuestPDF بترخيص Community) تبقى خاضعة لتراخيصها، وتُستدعى المحركات كبرامج منفصلة دون تعديل.
