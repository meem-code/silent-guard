// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;
using SilentGuard.Monitoring.Models;

namespace SilentGuard.Monitoring.Services;

/// <summary>
/// Scores behavioural indicators over a sliding window and raises <see cref="BehaviorAlert"/>s.
/// No single indicator is treated as proof: file-activity alerts need several indicators and a minimum score,
/// and every alert is "Suspicious" for human review – nothing is deleted or killed automatically.
/// </summary>
public sealed class BehaviorAnalyzer
{
    private static readonly HashSet<string> RansomExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".locked", ".encrypted", ".enc", ".crypt", ".crypted", ".cry", ".crypto", ".wncry", ".wnry", ".locky",
        ".cerber", ".zepto", ".odin", ".thor", ".aesir", ".ryk", ".ryuk", ".conti", ".lockbit", ".abcd", ".djvu",
        ".kraken", ".darkness", ".nochance", ".pays", ".ransom",
    };

    private static readonly string[] RansomNoteNames =
    [
        "readme_decrypt", "how_to_decrypt", "how_to_recover", "decrypt_instructions", "restore_files", "recovery_instructions",
        "!readme", "_readme", "read_me_to_decrypt", "help_decrypt", "your_files", "files_encrypted", "decrypt-your-files",
    ];

    /// <summary>File types whose content is normally low-entropy; random-looking content there suggests encryption.</summary>
    private static readonly HashSet<string> LowEntropyTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        ".txt", ".csv", ".log", ".md", ".xml", ".json", ".html", ".htm", ".sql", ".ini", ".cfg", ".rtf", ".svg",
        ".bmp", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".py", ".cs", ".cpp", ".h", ".java", ".tex", ".doc", ".xls",
    };

    private static readonly HashSet<string> OfficeParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe",
    };

    private static readonly HashSet<string> ShellChildren = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
        "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    };

    private readonly BehaviorOptions _options;
    private readonly IClock _clock;
    private readonly Func<string, double?> _entropySampler;
    private readonly Dictionary<string, ActorWindow> _actors = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (DateTimeOffset At, Severity Severity)> _lastAlert = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    public BehaviorAnalyzer(BehaviorOptions? options = null, IClock? clock = null, Func<string, double?>? entropySampler = null)
    {
        _options = options ?? new BehaviorOptions();
        _clock = clock ?? SystemClock.Instance;
        _entropySampler = entropySampler ?? EntropySampler.SampleFile;
    }

    public event EventHandler<BehaviorAlert>? AlertRaised;

    public BehaviorAlert? Observe(FileActivity activity)
    {
        ArgumentNullException.ThrowIfNull(activity);
        if (IsNoisy(activity.Path))
        {
            return null;
        }

        lock (_gate)
        {
            var key = activity.ProcessId is { } pid ? "pid:" + pid : "*";
            if (!_actors.TryGetValue(key, out var w))
            {
                w = new ActorWindow(activity.ProcessId, activity.ProcessName);
                _actors[key] = w;
            }

            var now = _clock.UtcNow;
            w.Events.Enqueue(activity);
            while (w.Events.Count > 0 && now - w.Events.Peek().Time > _options.Window)
            {
                w.Events.Dequeue();
            }

            // Entropy sampling is expensive: only when there is already a burst, and at most 8 samples per window.
            if (activity.Kind is FileActivityKind.Changed or FileActivityKind.Created or FileActivityKind.Renamed &&
                w.Events.Count >= 10 &&
                LowEntropyTypes.Contains(OriginalExtension(activity)) &&
                w.EntropySamples.Count(s => now - s.Time <= _options.Window) < 8)
            {
                var entropy = _entropySampler(activity.Path);
                if (entropy is not null)
                {
                    w.EntropySamples.Add((now, entropy.Value >= _options.HighEntropyBitsPerByte));
                }
            }

            w.EntropySamples.RemoveAll(s => now - s.Time > _options.Window);
            var alert = Evaluate(w, now);
            if (alert is not null && ShouldRaise(key, alert, now))
            {
                AlertRaised?.Invoke(this, alert);
                return alert;
            }

            return null;
        }
    }

    private BehaviorAlert? Evaluate(ActorWindow w, DateTimeOffset now)
    {
        var events = w.Events.ToArray();
        var indicators = new List<string>();
        var score = 0;

        var modifications = events.Where(e => e.Kind is FileActivityKind.Changed or FileActivityKind.Created or FileActivityKind.Renamed).ToArray();
        var dirs = modifications.Select(e => Path.GetDirectoryName(e.Path) ?? string.Empty).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        if (modifications.Length >= _options.MassModifyThreshold && dirs >= _options.MassModifyMinDirectories)
        {
            score += 25;
            indicators.Add($"تعديل جماعي لـ {modifications.Length} ملفاً في {dirs} مجلدات خلال {_options.Window.TotalSeconds:0} ثانية");
        }

        var renames = events.Where(e => e.Kind == FileActivityKind.Renamed && e.OldPath is not null).ToArray();
        var extensionChanges = renames
            .Where(e => !string.Equals(Path.GetExtension(e.OldPath), Path.GetExtension(e.Path), StringComparison.OrdinalIgnoreCase))
            .GroupBy(e => Path.GetExtension(e.Path), StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count())
            .FirstOrDefault();
        if (extensionChanges is not null && extensionChanges.Count() >= _options.MassRenameThreshold)
        {
            score += 30;
            indicators.Add($"إعادة تسمية {extensionChanges.Count()} ملفاً إلى الامتداد \"{extensionChanges.Key}\"");
        }

        var ransomExt = events.Count(e => e.Kind is FileActivityKind.Renamed or FileActivityKind.Created && RansomExtensions.Contains(Path.GetExtension(e.Path)));
        if (ransomExt >= _options.SuspiciousExtensionThreshold)
        {
            score += 25;
            indicators.Add($"{ransomExt} ملفات بامتدادات معروفة لبرامج الفدية");
        }

        var noteDirs = events
            .Where(e => e.Kind == FileActivityKind.Created && IsRansomNoteName(e.Path))
            .Select(e => Path.GetDirectoryName(e.Path))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Count();
        if (noteDirs >= _options.RansomNoteDirectoriesThreshold)
        {
            score += 30;
            indicators.Add($"إنشاء ملفات تشبه رسائل الفدية في {noteDirs} مجلدات");
        }

        var highEntropy = w.EntropySamples.Count(s => s.High);
        if (highEntropy >= _options.HighEntropyFilesThreshold)
        {
            score += 30;
            indicators.Add($"{highEntropy} ملفات نصية أصبح محتواها عشوائياً (مؤشر تشفير)");
        }

        var deletes = events.Count(e => e.Kind == FileActivityKind.Deleted);
        if (deletes >= _options.MassDeleteThreshold)
        {
            score += 10;
            indicators.Add($"حذف {deletes} ملفاً خلال فترة قصيرة");
        }

        if (w.ProcessName is not null && _options.TrustedProcessNames.Contains(Path.GetFileNameWithoutExtension(w.ProcessName)))
        {
            score /= 2;
        }

        if (indicators.Count < _options.MinIndicatorsForFileAlert || score < _options.AlertScore)
        {
            return null;
        }

        return new BehaviorAlert
        {
            Title = "نشاط يشبه سلوك برامج الفدية",
            Description = "تم رصد عدة مؤشرات مجتمعة. راجع العملية والملفات المتأثرة؛ لم يُتخذ أي إجراء تلقائي.",
            Severity = ScoreToSeverity(score),
            Score = score,
            Indicators = indicators,
            ProcessId = w.ProcessId,
            ProcessName = w.ProcessName,
            SamplePaths = events.Select(e => e.Path).Distinct(StringComparer.OrdinalIgnoreCase).TakeLast(10).ToArray(),
            RaisedAt = now,
        };
    }

    /// <summary>Evaluates a process launch (from ETW). Returns an alert only when the combined score reaches the threshold.</summary>
    public BehaviorAlert? ObserveProcessStart(ProcessStartEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        var indicators = new List<string>();
        var score = 0;
        // ETW reports Windows paths; split on both separators so analysis is platform-independent.
        var image = e.ImagePath[(e.ImagePath.LastIndexOfAny(['\\', '/']) + 1)..];
        var cmd = e.CommandLine ?? string.Empty;
        var lowerPath = e.ImagePath.Replace('/', '\\').ToLowerInvariant();

        if (e.ParentImageName is not null && OfficeParents.Contains(e.ParentImageName) && ShellChildren.Contains(image))
        {
            score += 45;
            indicators.Add($"تطبيق Office ({e.ParentImageName}) شغّل {image}");
        }

        if (System.Text.RegularExpressions.Regex.IsMatch(image, @"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp4)\.(exe|scr|com|bat|cmd)$", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
        {
            score += 35;
            indicators.Add($"ملف تنفيذي بامتداد مزدوج: {image}");
        }

        if (lowerPath.Contains(@"\appdata\local\temp\", StringComparison.Ordinal) || lowerPath.Contains(@"\downloads\", StringComparison.Ordinal))
        {
            if (indicators.Count > 0)
            {
                score += 10;
                indicators.Add("التشغيل من مجلد مؤقت أو التنزيلات");
            }
        }

        if (System.Text.RegularExpressions.Regex.IsMatch(cmd, @"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin(\.exe)?\s+delete|bcdedit(\.exe)?.*recoveryenabled\s+no", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
        {
            score += 55;
            indicators.Add("محاولة حذف النسخ الاحتياطية/نقاط الاستعادة (سلوك تمهيدي لبرامج الفدية)");
        }

        if (image.StartsWith("powershell", StringComparison.OrdinalIgnoreCase) || image.StartsWith("pwsh", StringComparison.OrdinalIgnoreCase))
        {
            var enc = System.Text.RegularExpressions.Regex.IsMatch(cmd, @"\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            var hidden = System.Text.RegularExpressions.Regex.IsMatch(cmd, @"-w(indowstyle)?\s+hidden", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (enc && hidden)
            {
                score += 30;
                indicators.Add("PowerShell بأمر مُرمّز ونافذة مخفية");
            }
        }

        if (score < _options.AlertScore)
        {
            return null;
        }

        var alert = new BehaviorAlert
        {
            Title = "تشغيل عملية مشبوهة",
            Description = "سلوك عملية غير اعتيادي يحتاج مراجعة. لم يتم إيقاف العملية تلقائياً.",
            Severity = ScoreToSeverity(score),
            Score = score,
            Indicators = indicators,
            ProcessId = e.ProcessId,
            ProcessName = image,
            SamplePaths = [e.ImagePath],
            RaisedAt = e.Time,
        };
        lock (_gate)
        {
            if (!ShouldRaise("proc:" + e.ProcessId, alert, _clock.UtcNow))
            {
                return null;
            }
        }

        AlertRaised?.Invoke(this, alert);
        return alert;
    }

    /// <summary>New or changed auto-start entries are reported for review (Low/Medium, informational).</summary>
    public BehaviorAlert? ObserveStartupChange(StartupChange change)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (!change.Added)
        {
            return null;
        }

        var value = change.Value ?? string.Empty;
        var risky = value.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
                    value.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ||
                    value.Contains("powershell", StringComparison.OrdinalIgnoreCase) ||
                    value.Contains("mshta", StringComparison.OrdinalIgnoreCase) ||
                    value.Contains("wscript", StringComparison.OrdinalIgnoreCase);
        var alert = new BehaviorAlert
        {
            Title = "تمت إضافة عنصر إلى بدء التشغيل",
            Description = $"{change.Location}: {change.EntryName}",
            Severity = risky ? Severity.Medium : Severity.Low,
            Score = risky ? 35 : 15,
            Indicators = risky ? ["عنصر بدء تشغيل يشير إلى موقع أو أداة شائعة الاستخدام في الهجمات"] : ["عنصر بدء تشغيل جديد"],
            SamplePaths = [value],
            RaisedAt = change.Time,
        };
        AlertRaised?.Invoke(this, alert);
        return alert;
    }

    private bool ShouldRaise(string key, BehaviorAlert alert, DateTimeOffset now)
    {
        if (_lastAlert.TryGetValue(key, out var last) && now - last.At < _options.Cooldown && alert.Severity <= last.Severity)
        {
            return false;
        }

        _lastAlert[key] = (now, alert.Severity);
        return true;
    }

    private bool IsNoisy(string path)
    {
        foreach (var fragment in _options.NoisyPathFragments)
        {
            if (path.Contains(fragment, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string OriginalExtension(FileActivity a) =>
        a.Kind == FileActivityKind.Renamed && a.OldPath is not null ? Path.GetExtension(a.OldPath) : Path.GetExtension(a.Path);

    internal static bool IsRansomNoteName(string path)
    {
        var name = Path.GetFileNameWithoutExtension(path).ToLowerInvariant();
        return RansomNoteNames.Any(n => name.Contains(n, StringComparison.Ordinal));
    }

    internal static Severity ScoreToSeverity(int score) => score switch
    {
        >= 90 => Severity.Critical,
        >= 65 => Severity.High,
        >= 40 => Severity.Medium,
        _ => Severity.Low,
    };

    private sealed class ActorWindow(int? pid, string? name)
    {
        public int? ProcessId { get; } = pid;
        public string? ProcessName { get; } = name;
        public Queue<FileActivity> Events { get; } = new();
        public List<(DateTimeOffset Time, bool High)> EntropySamples { get; } = [];
    }
}

public static class EntropySampler
{
    /// <summary>Shannon entropy (bits/byte) of the first 64 KB of a file, or null if unreadable/too small.</summary>
    public static double? SampleFile(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[64 * 1024];
            var n = fs.Read(buffer, 0, buffer.Length);
            return n < 256 ? null : Shannon(buffer.AsSpan(0, n));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public static double Shannon(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return 0;
        }

        Span<int> counts = stackalloc int[256];
        foreach (var b in data)
        {
            counts[b]++;
        }

        double entropy = 0;
        foreach (var c in counts)
        {
            if (c == 0)
            {
                continue;
            }

            var p = (double)c / data.Length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }
}
