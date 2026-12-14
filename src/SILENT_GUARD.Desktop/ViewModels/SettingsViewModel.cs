// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SilentGuard.Core.Models;
using SilentGuard.Desktop.Services;

namespace SilentGuard.Desktop.ViewModels;

public sealed record ChoiceOption<T>(T Value, string Text);

public sealed partial class SettingsViewModel : ObservableObject, IRefreshable
{
    private readonly AppHost _host;

    public SettingsViewModel(AppHost host)
    {
        _host = host;
        Load(host.Settings);
    }

    public IReadOnlyList<ChoiceOption<ResourceLevel>> ResourceLevels { get; } =
    [
        new(ResourceLevel.Low, "منخفض (الأخف)"),
        new(ResourceLevel.Balanced, "متوازن"),
        new(ResourceLevel.High, "مرتفع (الأسرع)"),
    ];

    public IReadOnlyList<ChoiceOption<string>> Languages { get; } = [new("ar", "العربية"), new("en", "English (preview)")];

    public IReadOnlyList<ChoiceOption<ScanKind>> ScheduleKinds { get; } = [new(ScanKind.Quick, "فحص سريع"), new(ScanKind.Full, "فحص شامل")];

    public IReadOnlyList<ChoiceOption<int>> ScheduleDays { get; } =
    [
        new(-1, "كل يوم"), new(6, "السبت"), new(0, "الأحد"), new(1, "الاثنين"), new(2, "الثلاثاء"),
        new(3, "الأربعاء"), new(4, "الخميس"), new(5, "الجمعة"),
    ];

    [ObservableProperty] private AppSettings _model = new();
    [ObservableProperty] private string _excludedFolders = string.Empty;
    [ObservableProperty] private string _excludedExtensions = string.Empty;
    [ObservableProperty] private string _excludedHashes = string.Empty;
    [ObservableProperty] private string _monitoredFolders = string.Empty;
    [ObservableProperty] private string _scheduleTime = "12:00";
    [ObservableProperty] private int _scheduleDay = -1;
    [ObservableProperty] private string _statusText = string.Empty;

    public Task RefreshAsync()
    {
        Load(_host.Settings);
        return Task.CompletedTask;
    }

    private void Load(AppSettings s)
    {
        Model = s.Clone();
        ExcludedFolders = string.Join(Environment.NewLine, s.ExcludedPaths);
        ExcludedExtensions = string.Join(", ", s.ExcludedExtensions);
        ExcludedHashes = string.Join(Environment.NewLine, s.ExcludedSha256);
        MonitoredFolders = string.Join(Environment.NewLine, s.MonitoredFolders);
        ScheduleTime = s.ScheduledScanTime.ToString(@"hh\:mm", CultureInfo.InvariantCulture);
        ScheduleDay = s.ScheduledScanDay is { } d ? (int)d : -1;
        StatusText = string.Empty;
    }

    [RelayCommand]
    private void AddExcludedFolder()
    {
        var f = Dialogs.PickFolder();
        if (f is not null)
        {
            ExcludedFolders = (ExcludedFolders.Trim() + Environment.NewLine + f).Trim();
        }
    }

    [RelayCommand]
    private void AddMonitoredFolder()
    {
        var f = Dialogs.PickFolder();
        if (f is not null)
        {
            MonitoredFolders = (MonitoredFolders.Trim() + Environment.NewLine + f).Trim();
        }
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        var s = Model.Clone();
        var errors = new List<string>();

        s.ExcludedPaths = Lines(ExcludedFolders).Where(p => ValidFolder(p, errors)).ToList();
        s.MonitoredFolders = Lines(MonitoredFolders).Where(p => ValidFolder(p, errors)).ToList();
        s.ExcludedExtensions = ExcludedExtensions.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(e => e.StartsWith('.') ? e : "." + e).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        s.ExcludedSha256 = Lines(ExcludedHashes).Select(h => h.ToLowerInvariant()).ToList();
        foreach (var h in s.ExcludedSha256.Where(h => h.Length != 64 || !h.All(Uri.IsHexDigit)))
        {
            errors.Add("بصمة غير صالحة: " + h);
        }

        if (TimeSpan.TryParseExact(ScheduleTime.Trim(), @"hh\:mm", CultureInfo.InvariantCulture, out var t))
        {
            s.ScheduledScanTime = t;
        }
        else
        {
            errors.Add("صيغة الوقت يجب أن تكون HH:mm");
        }

        s.ScheduledScanDay = ScheduleDay < 0 ? null : (DayOfWeek)ScheduleDay;
        if (!string.IsNullOrWhiteSpace(s.YaraRulesUpdateUrl) &&
            (!Uri.TryCreate(s.YaraRulesUpdateUrl, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps))
        {
            errors.Add("رابط قواعد YARA يجب أن يبدأ بـ https://");
        }

        s.BackoffCpuPercent = Math.Clamp(s.BackoffCpuPercent, 20, 100);
        s.MaxFileSizeMb = Math.Clamp(s.MaxFileSizeMb, 1, 4096);
        s.EngineTimeoutSeconds = Math.Clamp(s.EngineTimeoutSeconds, 10, 3600);
        s.UpdateIntervalHours = Math.Clamp(s.UpdateIntervalHours, 1, 168);

        if (errors.Count > 0)
        {
            Dialogs.Error(string.Join("\n", errors.Distinct()));
            return;
        }

        var languageChanged = s.Language != _host.Settings.Language;
        var clamdChanged = s.UseClamdDaemon != _host.Settings.UseClamdDaemon;
        await _host.ApplySettingsAsync(s).ConfigureAwait(true);
        if (languageChanged)
        {
            LocalizationService.Instance.Apply(s.Language);
        }

        Load(s);
        StatusText = "تم حفظ الإعدادات وتطبيقها." + (clamdChanged ? " (تغيير المحرك المقيم يتطلب إعادة التشغيل)" : string.Empty);
    }

    private static IEnumerable<string> Lines(string text) =>
        text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase);

    private static bool ValidFolder(string path, List<string> errors)
    {
        try
        {
            SilentGuard.Core.Utilities.PathValidator.NormalizeUserPath(path);
            return true;
        }
        catch (ArgumentException ex)
        {
            errors.Add($"{path}: {ex.Message}");
            return false;
        }
    }
}
