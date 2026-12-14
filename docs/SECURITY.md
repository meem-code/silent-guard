# الأمان — SILENT GUARD

يلخص هذا الملف كيف يُطبَّق كل متطلب أمني إلزامي، وأين يُختبر.

| المتطلب | التطبيق | الاختبار |
|---|---|---|
| لا حذف لمجرد الاشتباه | `Suspicious` لا يُعزل ولا يُحذف تلقائياً؛ العزل التلقائي (اختياري) للتهديدات المؤكدة فقط؛ الحذف النهائي يتطلب `userConfirmed: true` + نافذة تأكيد | `Detected_and_suspicious_files_remain_in_place_after_scan`، `Quarantine_restore_delete_lifecycle…` |
| لا تنفيذ لأي ملف مفحوص | الملفات تُقرأ فقط (`FileAccess.Read`)؛ المحركات تقرأها كبيانات | `Executable_script_is_scanned_without_running` |
| لا أوامر Shell من مدخلات المستخدم | `UseShellExecute=false` + `ArgumentList`؛ مسار المحرك مطلق ومن مواقع معروفة فقط | `Shell_metacharacters_in_file_names_are_passed_literally` |
| المسارات كوسائط منفصلة | كل مسار عنصر مستقل في `ArgumentList`؛ مسارات مطلقة فقط (لا تُفسَّر كخيارات) | `File_named_like_an_option_is_scanned_not_interpreted` |
| منع Path Traversal | `PathValidator.NormalizeUserPath/SafeCombine/IsWithin`؛ أسماء ملفات الخزنة من DB تمر عبر `SafeCombine` | `SafeCombine_blocks_traversal`، `Zip_slip_entries_are_rejected_even_when_signed`، `Tampered_database_vault_name_cannot_escape_vault` |
| حماية مجلد الحجر | Windows: ACL بلا وراثة (المستخدم الحالي + SYSTEM + Administrators)؛ Unix: 0700؛ المحتوى مشفّر AES-256-GCM؛ المفتاح محمي بـ DPAPI (CurrentUser) | `Vault_directory_is_private_on_unix`، `Vault_content_is_encrypted…` |
| SHA-256 قبل/بعد النسخ | بصمة أثناء التشفير + فك تشفير كامل للتحقق قبل حذف الأصل + تحقق عند الاستعادة | `Corrupted_vault_file_blocks_restore`، `Quarantine_refuses_when_file_changed_since_scan` |
| تسجيل العزل/الاستعادة/الحذف | `audit_log` لكل عملية ناجحة أو فاشلة | `Failed_operations_are_audited` |
| لا رفع لملفات المستخدم | مكتبات الفحص والحجر لا تعتمد على `System.Net.Http` إطلاقاً | `Scanner_assemblies_contain_no_upload_code_paths` |
| المشاركة السحابية اختيارية | `CloudHashLookupConsent = false` افتراضياً؛ لا توجد خدمة سحابية مدمجة | `Cloud_hash_sharing_is_off_by_default` |
| لا بيانات شخصية دون حاجة | لا قياس عن بُعد (telemetry)؛ السجلات محلية فقط وتُحذف بعد 14 يوماً | — |
| لا قواعد غير موثوقة | قواعد YARA مضمّنة مكتوبة للمشروع؛ التحديثات تتطلب توقيعاً بمفتاح مثبّت؛ تواقيع ClamAV عبر freshclam الرسمي | `Package_signed_with_another_key_is_rejected`، `Modified_manifest_breaks_signature`، `Swapped_package_fails_hash_check` |
| لا تنزيل ملفات تنفيذية | الحزم تقبل `.yar/.yara/.txt/.md` فقط؛ HTTPS فقط | `Executable_files_in_packages_are_rejected`، `Plain_http_source_is_rejected` |
| لا تعطيل لـ Defender | لا يوجد أي كود يلمس إعدادات Defender أو خدماته | مراجعة الكود |
| لا Kernel Driver غير موقّع | لا يوجد Driver في هذا الإصدار | — |

## نموذج التهديد (مختصر)

- **ملفات خبيثة يصنعها المهاجم بأسماء مُفخخة:** محمية بـ ArgumentList + مسارات مطلقة + تحليل مخرجات بالمطابقة مع المسارات المُرسلة.
- **ملف أرشيف مُصمم لاستنزاف الموارد (zip bomb):** حدود ClamAV + `--alert-exceeds-max` ← `Unknown`.
- **خادم تحديث مخترق / رجل في الوسط:** توقيع ECDSA بمفتاح مثبّت + HTTPS + بصمات + تجميع قبل التفعيل + استرداد.
- **العبث بقاعدة البيانات المحلية:** أسماء ملفات الخزنة تمر عبر `SafeCombine`؛ الاستعادة تتحقق من البصمة.
- **العبث بملف في الخزنة:** GCM يكشفه؛ الاستعادة تُرفض.
- **حدود معروفة:** برنامج يعمل بصلاحيات المستخدم لا يستطيع حماية نفسه من برمجية خبيثة تعمل بصلاحيات المسؤول؛ الحماية الفورية بعد الكتابة لا تمنع التنفيذ المسبق (يحتاج Minifilter).

## الإبلاغ عن ثغرة

يرجى الإبلاغ بشكل خاص إلى مسؤول المشروع قبل النشر العام، مع خطوات إعادة الإنتاج. لا ترسل عينات برمجيات خبيثة حقيقية عبر قنوات غير مشفّرة.

## توقيع الكود (قبل التوزيع)

وقّع `SilentGuard.exe` والمثبّت بشهادة Authenticode (يُفضّل EV) — انظر سطر `SignTool` في `installer/SilentGuard.iss`. برنامج حماية غير موقّع سيُحظر غالباً بواسطة SmartScreen.
