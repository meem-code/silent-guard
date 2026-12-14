// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Globalization;
using System.Text;
using QuestPDF.Fluent;
using QuestPDF.Helpers;
using QuestPDF.Infrastructure;
using SilentGuard.Core.Models;

namespace SilentGuard.Infrastructure.Reporting;

public sealed record ScanReport(
    ScanSummary Summary,
    IReadOnlyList<FileScanResult> Results,
    IReadOnlyList<QuarantineItem> Quarantined,
    DateTimeOffset GeneratedAt);

public static class VerdictText
{
    public static string Arabic(ScanVerdict v) => v switch
    {
        ScanVerdict.Clean => "نظيف",
        ScanVerdict.Threat => "تهديد",
        ScanVerdict.Suspicious => "مشبوه",
        ScanVerdict.Unknown => "غير محسوم",
        ScanVerdict.Error => "خطأ",
        _ => v.ToString(),
    };

    public static string Arabic(ScanKind k) => k switch
    {
        ScanKind.Quick => "فحص سريع",
        ScanKind.Full => "فحص شامل",
        ScanKind.Folder => "فحص مجلد",
        ScanKind.File => "فحص ملف",
        ScanKind.Removable => "فحص قرص USB",
        ScanKind.RealTime => "الحماية الفورية",
        ScanKind.Scheduled => "فحص مجدول",
        _ => k.ToString(),
    };

    public static string Arabic(ScanState s) => s switch
    {
        ScanState.Completed => "مكتمل",
        ScanState.Cancelled => "مُلغى",
        ScanState.Failed => "فشل",
        ScanState.Running => "قيد التنفيذ",
        ScanState.Paused => "متوقف مؤقتاً",
        _ => s.ToString(),
    };

    public static string Arabic(Severity s) => s switch
    {
        Severity.Critical => "حرجة",
        Severity.High => "عالية",
        Severity.Medium => "متوسطة",
        Severity.Low => "منخفضة",
        _ => "معلومة",
    };
}

/// <summary>CSV export: UTF-8 with BOM (so Excel shows Arabic correctly), RFC 4180 quoting, formula-injection safe.</summary>
public static class CsvReportWriter
{
    public static async Task WriteAsync(ScanReport report, string path, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(report);
        var sb = new StringBuilder();
        var s = report.Summary;
        sb.AppendLine("SILENT GUARD - تقرير الفحص");
        Row(sb, "رقم الجلسة", s.SessionId.ToString(CultureInfo.InvariantCulture));
        Row(sb, "نوع الفحص", VerdictText.Arabic(s.Kind));
        Row(sb, "الحالة", VerdictText.Arabic(s.State));
        Row(sb, "البداية", s.StartedAt.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
        Row(sb, "المدة", s.Duration.ToString(@"hh\:mm\:ss", CultureInfo.InvariantCulture));
        Row(sb, "الملفات المفحوصة", s.FilesScanned.ToString(CultureInfo.InvariantCulture));
        Row(sb, "نظيف", s.CleanCount.ToString(CultureInfo.InvariantCulture));
        Row(sb, "تهديدات", s.ThreatCount.ToString(CultureInfo.InvariantCulture));
        Row(sb, "مشبوه", s.SuspiciousCount.ToString(CultureInfo.InvariantCulture));
        Row(sb, "غير محسوم", s.UnknownCount.ToString(CultureInfo.InvariantCulture));
        Row(sb, "أخطاء", s.ErrorCount.ToString(CultureInfo.InvariantCulture));
        sb.AppendLine();
        Row(sb, "المسار", "الحالة", "اسم التهديد", "المحرك", "الخطورة", "SHA-256", "الحجم (بايت)", "تفاصيل", "معزول");
        var quarantined = new HashSet<string>(report.Quarantined.Select(q => q.OriginalPath), StringComparer.OrdinalIgnoreCase);
        foreach (var r in report.Results)
        {
            Row(sb, r.Path, VerdictText.Arabic(r.Verdict), r.ThreatName ?? string.Empty, r.DetectedBy ?? string.Empty,
                VerdictText.Arabic(r.Severity), r.Sha256 ?? string.Empty, r.SizeBytes.ToString(CultureInfo.InvariantCulture),
                r.Details ?? string.Empty, quarantined.Contains(r.Path) ? "نعم" : "لا");
        }

        await File.WriteAllTextAsync(path, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true), ct).ConfigureAwait(false);
    }

    private static void Row(StringBuilder sb, params string[] cells) =>
        sb.AppendLine(string.Join(',', cells.Select(Escape)));

    internal static string Escape(string value)
    {
        // Neutralise spreadsheet formula injection (file names can start with = + - @).
        if (value.Length > 0 && "=+-@\t\r".Contains(value[0], StringComparison.Ordinal))
        {
            value = "'" + value;
        }

        return value.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : value;
    }
}

/// <summary>PDF export with right-to-left Arabic layout (QuestPDF, Community license).</summary>
public static class PdfReportWriter
{
    private static readonly (string File, string Family)[] KnownFonts =
    [
        ("segoeui.ttf", "Segoe UI"), ("segoeuib.ttf", "Segoe UI"), ("tahoma.ttf", "Tahoma"), ("tahomabd.ttf", "Tahoma"),
        ("arial.ttf", "Arial"), ("arialbd.ttf", "Arial"),
        ("NotoNaskhArabic-Regular.ttf", "Noto Naskh Arabic"), ("NotoNaskhArabic-Bold.ttf", "Noto Naskh Arabic"),
        ("NotoSansArabic-Regular.ttf", "Noto Sans Arabic"), ("NotoSansArabic-Bold.ttf", "Noto Sans Arabic"),
        ("DejaVuSans.ttf", "DejaVu Sans"), ("DejaVuSans-Bold.ttf", "DejaVu Sans"),
    ];

    private static readonly string[] FamilyPreference = ["Segoe UI", "Tahoma", "Arial", "Noto Naskh Arabic", "Noto Sans Arabic", "DejaVu Sans"];
    private static readonly HashSet<string> RegisteredFamilies = new(StringComparer.Ordinal);
    private static string[] FontFallbacks = [];

    static PdfReportWriter()
    {
        QuestPDF.Settings.License = LicenseType.Community;
        RegisterSystemFonts();
        // Only families that were actually found are listed (QuestPDF rejects unknown families).
        FontFallbacks = FamilyPreference.Where(RegisteredFamilies.Contains).ToArray();
    }

    private static void RegisterSystemFonts()
    {
        var roots = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Fonts),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "Windows", "Fonts"),
            Path.Combine(AppContext.BaseDirectory, "fonts"),
            "/usr/share/fonts", "/usr/local/share/fonts", "/Library/Fonts", "/System/Library/Fonts",
        };
        var wanted = KnownFonts.ToDictionary(k => k.File, k => k.Family, StringComparer.OrdinalIgnoreCase);
        foreach (var root in roots.Where(r => !string.IsNullOrEmpty(r) && Directory.Exists(r)))
        {
            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(root, "*.ttf", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = 4 })
                    .Where(f => wanted.ContainsKey(Path.GetFileName(f))).ToList();
            }
            catch (IOException)
            {
                continue;
            }

            foreach (var f in files)
            {
                try
                {
                    using var stream = File.OpenRead(f);
                    QuestPDF.Drawing.FontManager.RegisterFontFromStream(stream);
                    RegisteredFamilies.Add(wanted[Path.GetFileName(f)]);
                }
                catch (Exception)
                {
                    // A broken font file must not break reporting.
                }
            }
        }
    }

    public static void Write(ScanReport report, string path)
    {
        ArgumentNullException.ThrowIfNull(report);
        var s = report.Summary;
        var navy = "#0B1F3A";
        var green = "#1E9E6A";

        Document.Create(doc => doc.Page(page =>
        {
            page.Size(PageSizes.A4);
            page.Margin(28);
            page.ContentFromRightToLeft();
            page.DefaultTextStyle(t => (FontFallbacks.Length > 0 ? t.FontFamily(FontFallbacks) : t).FontSize(9));

            page.Header().Background(navy).Padding(12).Row(row =>
            {
                row.RelativeItem().Column(c =>
                {
                    c.Item().Text("SILENT GUARD").FontColor(Colors.White).FontSize(18).Bold();
                    c.Item().Text("تقرير الفحص").FontColor(green).FontSize(12);
                });
                row.ConstantItem(170).AlignMiddle().AlignLeft().Text(report.GeneratedAt.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture))
                    .FontColor(Colors.White);
            });

            page.Content().PaddingVertical(10).Column(col =>
            {
                col.Spacing(8);
                col.Item().Table(t =>
                {
                    t.ColumnsDefinition(c => { c.RelativeColumn(); c.RelativeColumn(); c.RelativeColumn(); c.RelativeColumn(); });
                    void Cell(string label, string value)
                    {
                        t.Cell().Border(0.5f).BorderColor(Colors.Grey.Lighten2).Background(Colors.Grey.Lighten4).Padding(4).Text(label).Bold();
                        t.Cell().Border(0.5f).BorderColor(Colors.Grey.Lighten2).Padding(4).Text(value);
                    }

                    Cell("نوع الفحص", VerdictText.Arabic(s.Kind));
                    Cell("الحالة", VerdictText.Arabic(s.State));
                    Cell("البداية", s.StartedAt.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
                    Cell("المدة", s.Duration.ToString(@"hh\:mm\:ss", CultureInfo.InvariantCulture));
                    Cell("الملفات المفحوصة", s.FilesScanned.ToString("N0", CultureInfo.InvariantCulture));
                    Cell("نظيف", s.CleanCount.ToString("N0", CultureInfo.InvariantCulture));
                    Cell("تهديدات", s.ThreatCount.ToString("N0", CultureInfo.InvariantCulture));
                    Cell("مشبوه", s.SuspiciousCount.ToString("N0", CultureInfo.InvariantCulture));
                    Cell("غير محسوم", s.UnknownCount.ToString("N0", CultureInfo.InvariantCulture));
                    Cell("أخطاء", s.ErrorCount.ToString("N0", CultureInfo.InvariantCulture));
                    Cell("الملفات المعزولة", report.Quarantined.Count.ToString(CultureInfo.InvariantCulture));
                    Cell("من الذاكرة المؤقتة", s.CachedCount.ToString("N0", CultureInfo.InvariantCulture));
                });

                if (!string.IsNullOrEmpty(s.Message))
                {
                    col.Item().Text(s.Message).FontColor(Colors.Orange.Darken2);
                }

                Section(col, "الملفات المصابة والمشبوهة", report.Results.Where(r => r.Verdict is ScanVerdict.Threat or ScanVerdict.Suspicious).ToList(), navy);
                Section(col, "الملفات غير المحسومة والأخطاء", report.Results.Where(r => r.Verdict is ScanVerdict.Unknown or ScanVerdict.Error).ToList(), navy);

                if (report.Quarantined.Count > 0)
                {
                    col.Item().PaddingTop(6).Text("الملفات المعزولة").FontSize(12).Bold().FontColor(navy);
                    col.Item().Table(t =>
                    {
                        t.ColumnsDefinition(c => { c.RelativeColumn(4); c.RelativeColumn(2); c.RelativeColumn(2); });
                        Header(t, "المسار الأصلي", "التهديد", "تاريخ العزل");
                        foreach (var q in report.Quarantined)
                        {
                            Body(t, q.OriginalPath, q.ThreatName ?? "-", q.QuarantinedAt.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture));
                        }
                    });
                }

                var clean = report.Results.Where(r => r.Verdict == ScanVerdict.Clean).Take(500).ToList();
                if (clean.Count > 0)
                {
                    col.Item().PaddingTop(6).Text($"الملفات النظيفة (أول {clean.Count})").FontSize(12).Bold().FontColor(navy);
                    col.Item().Table(t =>
                    {
                        t.ColumnsDefinition(c => c.RelativeColumn());
                        foreach (var r in clean)
                        {
                            t.Cell().BorderBottom(0.3f).BorderColor(Colors.Grey.Lighten2).Padding(2).Text(r.Path).FontSize(7).DirectionFromLeftToRight();
                        }
                    });
                }
            });

            page.Footer().Column(f =>
            {
                f.Item().AlignCenter().Text(x =>
                {
                    x.Span("صفحة ");
                    x.CurrentPageNumber();
                    x.Span(" من ");
                    x.TotalPages();
                });
                f.Item().AlignCenter().Text("SILENT GUARD © 2026 Eng. Abdullah — facebook.com/meem.code")
                    .FontSize(7).FontColor(Colors.Grey.Darken1).DirectionFromLeftToRight();
            });
        })).GeneratePdf(path);
    }

    private static void Section(ColumnDescriptor col, string title, IReadOnlyList<FileScanResult> rows, string color)
    {
        col.Item().PaddingTop(6).Text($"{title} ({rows.Count})").FontSize(12).Bold().FontColor(color);
        if (rows.Count == 0)
        {
            col.Item().Text("لا يوجد").FontColor(Colors.Grey.Darken1);
            return;
        }

        col.Item().Table(t =>
        {
            t.ColumnsDefinition(c => { c.RelativeColumn(4); c.RelativeColumn(1.2f); c.RelativeColumn(2.5f); c.RelativeColumn(1.2f); });
            Header(t, "المسار", "الحالة", "التهديد / التفاصيل", "المحرك");
            foreach (var r in rows)
            {
                Body(t, r.Path, VerdictText.Arabic(r.Verdict), r.ThreatName ?? r.Details ?? "-", r.DetectedBy ?? "-");
            }
        });
    }

    private static void Header(TableDescriptor t, params string[] cells)
    {
        foreach (var c in cells)
        {
            t.Cell().Background("#0B1F3A").Padding(4).Text(c).FontColor(Colors.White).Bold();
        }
    }

    private static void Body(TableDescriptor t, string path, params string[] cells)
    {
        t.Cell().BorderBottom(0.3f).BorderColor(Colors.Grey.Lighten2).Padding(3).Text(path).FontSize(7.5f).DirectionFromLeftToRight();
        foreach (var c in cells)
        {
            t.Cell().BorderBottom(0.3f).BorderColor(Colors.Grey.Lighten2).Padding(3).Text(c);
        }
    }
}
