# دليل التطوير

## الأدوات

- .NET SDK 10.0.x (تم البناء بـ 10.0.405)، PowerShell 7.
- Visual Studio 2022 17.14+ / 2026 أو Rider أو VS Code + C# Dev Kit.
- للاختبارات التكاملية: ClamAV (clamscan, clamd, freshclam) و YARA-X (`yr`).
  - Windows: ثبّت ClamAV في `C:\Program Files\ClamAV`، وضع `yr.exe` في `engines\yara-x\` أو اضبط `SG_YR`.
  - Linux (CI): `apt install clamav clamav-daemon` و `cargo install yara-x-cli --locked`.
- المكتبات والاختبارات تُبنى وتعمل على Linux أيضاً؛ تطبيق WPF يُبنى على Linux (`EnableWindowsTargeting`) لكنه **يعمل على Windows فقط**.

## الأوامر

```powershell
./scripts/build.ps1                         # Release, warnings-as-errors
./scripts/test.ps1 [-SkipBenchmarks]        # كل الاختبارات + TRX في TestResults/
./scripts/publish.ps1 [-SelfContained]      # artifacts/publish/win-x64
./scripts/package.ps1 ...                   # محركات مُتحقق منها + المُثبّت
./scripts/sign-rules.ps1 -NewKey -KeyPath k.key
./scripts/sign-rules.ps1 -RulesDir rules -Version 2026.12.14 -KeyPath k.key -OutDir dist
```

## قواعد الكود

- `Nullable` مفعّل، المحللات `latest-recommended`، `build.ps1` يبني بـ `-warnaserror`.
- إصدارات الحزم مثبّتة مركزياً في `Directory.Packages.props`.
- أي حد مع محرك خارجي يجب أن يحوّل الاستثناءات إلى `Error`/`Unknown` — **لا `Clean` افتراضي أبداً**.
- لا `TODO` بدل وظيفة مطلوبة؛ ما لم يُنفَّذ يُوثَّق في `docs/STATUS.md`.
- كل نص يراه المستخدم في XAML عبر `DynamicResource` من `Resources/Strings.ar.xaml` (والمقابل في `Strings.en.xaml`).

## إضافة محرك جديد

1. نفّذ `IScanEngine` (أعد نتيجة لكل مسار؛ `IsRequiredForClean` حسب دوره؛ `Fingerprint` يتغير مع القواعد).
2. سجّله في `AppHost.CreateAsync` ضمن قائمة محركات `ScanOrchestrator`.
3. أضف اختبارات تكاملية بمحرك حقيقي + اختبار مُحرّك وهمي للانهيار/المهلة.

## إضافة قواعد YARA

- ضع الملف في `rules/` بترقيم بادئ (`40_...yar`).
- `meta: verdict = "threat"` فقط للكشف المؤكد (نادر)؛ الافتراضي `suspicious`.
- `meta: severity = low|medium|high|critical`، و`description` بالعربية أو الإنجليزية.
- تحقق: `yr compile rules --output=NUL` ثم `./scripts/test.ps1`.

## مرحلة مستقبلية: Minifilter Driver

مشروع مستقل (C/C++، WDK) يُصمَّم ويُختبر في بيئة اختبار (Test Signing على أجهزة افتراضية فقط)، ثم يُوقَّع عبر برنامج Microsoft (Attestation/WHQL). لن يُضاف إلى هذا الحل قبل اكتمال ذلك. التطبيق الحالي مُصمّم ليستقبل أحداثه عبر نفس `RealTimeMonitor`/`ScanFilesAsync`.
