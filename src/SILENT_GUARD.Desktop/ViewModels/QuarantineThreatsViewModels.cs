// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SilentGuard.Core.Models;
using SilentGuard.Desktop.Services;
using SilentGuard.Quarantine;

namespace SilentGuard.Desktop.ViewModels;

public sealed partial class QuarantineViewModel : ObservableObject, IRefreshable
{
    private readonly AppHost _host;

    public QuarantineViewModel(AppHost host) => _host = host;

    public ObservableCollection<QuarantineItem> Items { get; } = [];

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RestoreCommand), nameof(DeleteCommand), nameof(VerifyCommand))]
    private QuarantineItem? _selected;

    [ObservableProperty] private string _statusText = string.Empty;

    public async Task RefreshAsync()
    {
        var items = await _host.Quarantine.ListAsync().ConfigureAwait(true);
        Items.Clear();
        foreach (var i in items)
        {
            Items.Add(i);
        }

        StatusText = $"{Items.Count} عنصر في الحجر";
    }

    /// <summary>Quarantines a file and marks matching threat records as quarantined.</summary>
    public async Task QuarantineFileAsync(string path, string? threatName, string? sha256)
    {
        var item = await _host.Quarantine.QuarantineAsync(path, threatName, sha256).ConfigureAwait(true);
        var threats = await _host.Threats.GetRecentAsync(1000).ConfigureAwait(true);
        foreach (var t in threats.Where(t => t.Status == ThreatStatus.Detected && string.Equals(t.FilePath, path, StringComparison.OrdinalIgnoreCase)))
        {
            await _host.Threats.UpdateStatusAsync(t.Id, ThreatStatus.Quarantined, item.Id).ConfigureAwait(true);
        }

        await RefreshAsync().ConfigureAwait(true);
    }

    private bool HasSelection() => Selected is not null;

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private async Task RestoreAsync()
    {
        var item = Selected!;
        if (!Dialogs.Confirm($"استعادة الملف إلى موقعه الأصلي؟\n{item.OriginalPath}\n\nتحذير: هذا الملف اكتُشف كـ \"{item.ThreatName}\". لا تستعده إلا إذا كنت متأكداً أنه آمن."))
        {
            return;
        }

        try
        {
            string target;
            try
            {
                target = await _host.Quarantine.RestoreAsync(item.Id).ConfigureAwait(true);
            }
            catch (RestoreConflictException conflict)
            {
                if (!Dialogs.Confirm($"يوجد ملف بالاسم نفسه:\n{conflict.ExistingPath}\nهل تريد استبداله؟"))
                {
                    var alt = Dialogs.SaveFile(Path.GetFileName(item.OriginalPath), "All files|*.*");
                    if (alt is null)
                    {
                        return;
                    }

                    target = await _host.Quarantine.RestoreAsync(item.Id, overwriteExisting: true, alternatePath: alt).ConfigureAwait(true);
                }
                else
                {
                    target = await _host.Quarantine.RestoreAsync(item.Id, overwriteExisting: true).ConfigureAwait(true);
                }
            }

            await MarkThreatsAsync(item.Id, ThreatStatus.Restored).ConfigureAwait(true);
            if (Dialogs.Confirm("تمت الاستعادة بعد التحقق من سلامة الملف (SHA-256).\nهل تريد إضافة بصمة هذا الملف إلى الاستثناءات حتى لا يُكتشف مجدداً؟"))
            {
                var s = _host.Settings.Clone();
                if (!s.ExcludedSha256.Contains(item.Sha256, StringComparer.OrdinalIgnoreCase))
                {
                    s.ExcludedSha256.Add(item.Sha256);
                }

                await _host.ApplySettingsAsync(s).ConfigureAwait(true);
            }

            StatusText = "تمت الاستعادة إلى: " + target;
        }
        catch (Exception ex)
        {
            Dialogs.Error(ex.Message);
        }

        await RefreshAsync().ConfigureAwait(true);
    }

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private async Task DeleteAsync()
    {
        var item = Selected!;
        if (!Dialogs.Confirm($"حذف الملف المعزول نهائياً؟ لا يمكن التراجع عن هذا الإجراء.\n{item.OriginalPath}"))
        {
            return;
        }

        try
        {
            await _host.Quarantine.DeletePermanentlyAsync(item.Id, userConfirmed: true).ConfigureAwait(true);
            await MarkThreatsAsync(item.Id, ThreatStatus.Deleted).ConfigureAwait(true);
            StatusText = "تم الحذف النهائي.";
        }
        catch (Exception ex)
        {
            Dialogs.Error(ex.Message);
        }

        await RefreshAsync().ConfigureAwait(true);
    }

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private async Task VerifyAsync()
    {
        var ok = await _host.Quarantine.VerifyIntegrityAsync(Selected!.Id).ConfigureAwait(true);
        StatusText = ok ? "الملف المعزول سليم (البصمة مطابقة)." : "تحذير: فشل التحقق من سلامة الملف المعزول!";
    }

    private async Task MarkThreatsAsync(long quarantineId, ThreatStatus status)
    {
        var threats = await _host.Threats.GetRecentAsync(5000).ConfigureAwait(true);
        foreach (var t in threats.Where(t => t.QuarantineId == quarantineId))
        {
            await _host.Threats.UpdateStatusAsync(t.Id, status).ConfigureAwait(true);
        }
    }
}

public sealed partial class ThreatsViewModel : ObservableObject, IRefreshable
{
    private readonly AppHost _host;
    private readonly QuarantineViewModel _quarantine;

    public ThreatsViewModel(AppHost host, QuarantineViewModel quarantine)
    {
        _host = host;
        _quarantine = quarantine;
    }

    public ObservableCollection<ThreatRecord> Items { get; } = [];

    [ObservableProperty] private string _statusText = string.Empty;

    [RelayCommand]
    public async Task RefreshAsync()
    {
        var list = await _host.Threats.GetRecentAsync(1000).ConfigureAwait(true);
        Items.Clear();
        foreach (var t in list)
        {
            Items.Add(t);
        }

        StatusText = $"{Items.Count(t => t.Status == ThreatStatus.Detected)} بانتظار إجراء من أصل {Items.Count}";
    }

    [RelayCommand]
    private async Task QuarantineSelectedAsync(System.Collections.IList? selected)
    {
        var items = selected?.OfType<ThreatRecord>().Where(t => t.Status == ThreatStatus.Detected).ToList() ?? [];
        if (items.Count == 0 || !Dialogs.Confirm($"عزل {items.Count} ملف في الحجر الصحي؟"))
        {
            return;
        }

        foreach (var t in items)
        {
            try
            {
                await _quarantine.QuarantineFileAsync(t.FilePath, t.ThreatName, t.Sha256).ConfigureAwait(true);
            }
            catch (Exception ex)
            {
                Dialogs.Error($"{t.FilePath}\n{ex.Message}");
            }
        }

        await RefreshAsync().ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task IgnoreSelectedAsync(System.Collections.IList? selected)
    {
        var items = selected?.OfType<ThreatRecord>().Where(t => t.Status == ThreatStatus.Detected).ToList() ?? [];
        if (items.Count == 0 || !Dialogs.Confirm($"تجاهل {items.Count} اكتشاف؟ ستبقى الملفات في مكانها."))
        {
            return;
        }

        foreach (var t in items)
        {
            await _host.Threats.UpdateStatusAsync(t.Id, ThreatStatus.Ignored).ConfigureAwait(true);
            await _host.Audit.WriteAsync("ignore", t.FilePath, t.ThreatName, true).ConfigureAwait(true);
        }

        await RefreshAsync().ConfigureAwait(true);
    }
}
