# الاختبارات

## آخر تشغيل موثّق

- التاريخ: 2026-12-14، البيئة: Ubuntu 24.04 x64 (2 vCPU)، .NET SDK 10.0.405، ClamAV 1.5.5 (clamscan + clamd + freshclam)، YARA-X CLI 1.25.0.
- الأمر: `pwsh ./scripts/test.ps1`

| المشروع | ناجح | فاشل | متخطّى |
|---|---|---|---|
| SILENT_GUARD.UnitTests | 86 | 0 | 0 |
| SILENT_GUARD.IntegrationTests | 33 | 0 | 1 * |
| SILENT_GUARD.SecurityTests | 27 | 0 | 0 |
| **المجموع** | **146** | **0** | **1** |

\* `Unreadable_file_is_error_and_scan_continues` يُتخطى عند التشغيل كـ root (المستخدم root يقرأ أي ملف). يعمل على Windows/مستخدم عادي.

**ملاحظة عن التواقيع:** بيئة البناء لا تصل إلى `database.clamav.net`، لذلك تستخدم الاختبارات قاعدة تواقيع ClamAV صغيرة (`.hdb`) تُولَّد وقت الاختبار وتكشف **ملف EICAR الرسمي فقط**. مسار الكود (clamscan، المعاملات، تحليل المخرجات، حدود الأرشيف) هو نفسه مع القواعد الرسمية. لم تُستخدم أي برمجية خبيثة حقيقية.

## مطابقة متطلبات الاختبار (القسم 9)

| # | المتطلب | الاختبارات |
|---|---|---|
| 1 | الملفات النظيفة | `Detects_official_eicar_test_file_and_passes_clean_file`، `Folder_scan_records_session_results_and_threats`، `Bundled_rules_compile_and_detect` |
| 2 | ملف EICAR الرسمي | نفس ما سبق + `Eicar_inside_zip_archive_is_detected` + `Resident_clamd_mode_detects_eicar` + قاعدة YARA `SG_Test_EICAR` |
| 3 | الملفات غير المدعومة | ملف فارغ وبيانات عشوائية (`Folder_scan_…`)، أسماء عربية/رموز (`Paths_with_spaces_colons_and_arabic_names_are_scanned`)، حالة غير معروفة ← `Unknown` (`Unrecognised_status_is_unknown_never_clean`) |
| 4 | الملفات الكبيرة | `Oversized_files_are_unknown_and_excluded_hashes_skipped`، `Archive_exceeding_safe_limits_is_unknown_not_clean` |
| 5 | الملفات غير القابلة للوصول | `Missing_file_is_error_not_clean`، `File_deleted_between_discovery_and_scan_is_error`، `Unreadable_file_is_error_and_scan_continues` (غير root) |
| 6 | توقف محرك الفحص | `Engine_crash_marks_unreported_files_as_error`، `Missing_engine_binary_yields_unknown_for_every_file`، `Missing_required_engine_never_reports_clean` |
| 7 | انتهاء مهلة الفحص | `Engine_timeout_marks_files_as_error` (يقتل شجرة العملية خلال < 15 ثانية) |
| 8 | انقطاع الإنترنت أثناء التحديث | `Internet_loss_during_update_keeps_existing_rules` (قبل وأثناء التنزيل)، `Freshclam_unreachable_mirror_is_reported_offline_and_database_untouched`، `Network_failure_is_offline_and_keeps_previous_rules` |
| 9 | سلامة الحجر الصحي | `Roundtrip_preserves_content_and_hash`، `Tampered_or_truncated_vault_is_rejected`، `Corrupted_vault_file_blocks_restore`، `Vault_content_is_encrypted_and_has_no_executable_extension` |
| 10 | استعادة الملفات | `Quarantine_restore_delete_lifecycle_with_integrity_checks` (تعارض، مسار بديل، تحقق البصمة، التدقيق) |
| 11 | اكتشاف التغييرات في المجلدات | `Watcher_detects_new_files_and_ignores_temp_extensions`، `New_infected_file_in_watched_folder_is_detected`، `Behaviour_analyzer_fed_by_watcher_flags_simulated_ransomware_pattern` |
| 12 | منع تكرار الفحص | `Repeated_changes_are_debounced_into_one_scan`، `Unchanged_file_is_not_rescanned`، `Unchanged_files_are_served_from_verified_cache_and_changed_files_rescanned` |
| 13 | استهلاك الذاكرة والمعالج | `BenchmarkTests` (النتائج أدناه وفي `TestResults/benchmark-*.json`) |
| 14 | التشغيل على Windows 10 و11 | **لم يُنفَّذ في هذه البيئة** — قائمة الفحص اليدوي أدناه |

## نتائج القياس (Benchmark)

من `docs/benchmarks/benchmark-*.json` (داخل عملية xUnit على Linux، 2 vCPU):

| القياس | النتيجة | الهدف |
|---|---|---|
| CPU للمراقبة الفورية + تحليل السلوك أثناء الخمول | **0.26%** من إجمالي عملية الاختبار؛ تكلفة المراقب نفسه ≈ 0 | < 1% |
| ذاكرة مُدارة بعد الخمول | 2.2 MB | — |
| فحص 400 ملف (ClamAV + YARA-X، تشغيل أول) | 0.22 ث (~1,842 ملف/ث) | — |
| إعادة الفحص (ذاكرة مؤقتة مُتحقَّقة) | 0.07 ث (~5,698 ملف/ث)، 400/400 من الذاكرة المؤقتة | أسرع من الأول ✔ |
| نمو الذاكرة المُدارة أثناء الفحص | 0.16 MB | < 100 MB ✔ |

**تنبيه صريح:** هذه أرقام قاعدة تواقيع تجريبية صغيرة. مع قواعد ClamAV الرسمية (~8 ملايين توقيع) يحتاج `clamscan` عدة ثوانٍ لتحميل القواعد في **كل دفعة**، ويستهلك clamd المقيم ~1 GB. هدف 50–100 MB للخمول يخص عملية SilentGuard.exe نفسها ويجب قياسه على Windows (أدناه).

## قائمة الاختبار اليدوي على Windows 10 و Windows 11 (المتطلب 14)

نفّذها على جهازين افتراضيين نظيفين (Win10 22H2 x64، Win11 24H2 x64) مع بقاء Microsoft Defender مفعّلاً:

1. تثبيت `SilentGuard-Setup-0.9.0-x64.exe` ← يظهر البرنامج، النافذة RTL، الأيقونة في منطقة الإشعارات.
2. التحديثات ← تحديث الآن ← تنجح `freshclam` وتظهر نسخة قواعد ClamAV في لوحة التحكم.
3. فحص سريع ← يكتمل، يظهر التقدم واسم الملف والوقت.
4. نزّل ملف EICAR من eicar.org إلى مجلد التنزيلات (قد يحجبه Defender أولاً — هذا متوقع؛ استخدم مجلداً مستثنى من Defender مؤقتاً على جهاز الاختبار) ← تكتشفه الحماية الفورية خلال ثوانٍ ويُعزل.
5. الحجر الصحي ← تحقق السلامة ← استعادة إلى مسار آخر ← حذف نهائي (تظهر نوافذ التأكيد).
6. التقارير ← تصدير CSV (يفتح في Excel بالعربية) و PDF.
7. الإعدادات ← تغيير مستوى الموارد، الاستثناءات، الجدولة، البدء مع Windows ← إعادة تشغيل Windows ← يبدأ مخفياً.
8. تشغيل البرنامج كمسؤول ← الحماية الفورية: حالة ETW «تعمل».
9. Task Manager بعد 10 دقائق خمول (بدون clamd): سجّل Working Set و CPU لـ SilentGuard.exe (الهدف 50–100 MB، < 1%).
10. إلغاء التثبيت ← تبقى `%LocalAppData%\SilentGuard`.

سجّل النتائج في جدول بهذا الملف قبل أي إصدار.
