// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SilentGuard.Core.Models;
using SilentGuard.Core.Utilities;
using SilentGuard.Desktop.Services;
using SilentGuard.Infrastructure.Reporting;
using SilentGuard.Infrastructure.Services;
using SilentGuard.Scanner.Services;

namespace SilentGuard.Desktop.ViewModels;

public sealed partial class ScanViewModel : ObservableObject
{
    private readonly AppHost _host;
    private readonly QuarantineViewModel _quarantine;
    private readonly ThreatsViewModel _threats;
    private CancellationTokenSource? _cts;
    private ScanControl? _control;

    public ScanViewModel(AppHost host, QuarantineViewModel quarantine, ThreatsViewModel threats)
    {
        _host = host;
        _quarantine = quarantine;
        _threats = threats;
    }

    public ObservableCollection<FileScanResult> Findings { get; } = [];

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(QuickScanCommand), nameof(FullScanCommand), nameof(FolderScanCommand), nameof(FileScanCommand), nameof(UsbScanCommand), nameof(StopCommand), nameof(PauseResumeCommand))]
    private bool _isScanning;

    [ObservableProperty] private bool _isPaused;
    [ObservableProperty] private double _progress;
    [ObservableProperty] private bool _isIndeterminate;
    [ObservableProperty] private string _currentFile = string.Empty;
    [ObservableProperty] private string _elapsedText = "00:00:00";
    [ObservableProperty] private string _processedText = "0";
    [ObservableProperty] private string _statusText = "اختر نوع الفحص للبدء.";
    [ObservableProperty] private string _pauseResumeText = "إيقاف مؤقت";
    [ObservableProperty] private FileScanResult? _selectedFinding;

    private bool CanStart() => !IsScanning;

    [RelayCommand(CanExecute = nameof(CanStart))]
    private Task QuickScanAsync() => StartPredefinedAsync(ScanKind.Quick);

    [RelayCommand(CanExecute = nameof(CanStart))]
    private Task FullScanAsync() => StartPredefinedAsync(ScanKind.Full);

    [RelayCommand(CanExecute = nameof(CanStart))]
    private async Task FolderScanAsync()
    {
        var folder = Dialogs.PickFolder();
        if (folder is not null)
        {
            await RunAsync(ScanKind.Folder, [PathValidator.NormalizeUserPath(folder)], int.MaxValue).ConfigureAwait(true);
        }
    }

    [RelayCommand(CanExecute = nameof(CanStart))]
    private async Task FileScanAsync()
    {
        var files = Dialogs.PickFiles();
        if (files is { Length: > 0 })
        {
            await RunAsync(ScanKind.File, files.Select(PathValidator.NormalizeUserPath).ToList(), 0).ConfigureAwait(true);
        }
    }

    [RelayCommand(CanExecute = nameof(CanStart))]
    private async Task UsbScanAsync()
    {
        var drives = ScanTargets.RemovableDrives();
        if (drives.Count == 0)
        {
            Dialogs.Info("لم يتم العثور على أقراص قابلة للإزالة (USB) متصلة.");
            return;
        }

        await RunAsync(ScanKind.Removable, drives.Select(d => d.RootDirectory.FullName).ToList(), int.MaxValue).ConfigureAwait(true);
    }

    public Task ScanFolderAsync(string folder) =>
        RunAsync(ScanKind.Folder, [PathValidator.NormalizeUserPath(folder)], int.MaxValue);

    public Task StartPredefinedAsync(ScanKind kind, bool scheduled = false) => kind switch
    {
        ScanKind.Full => RunAsync(scheduled ? ScanKind.Scheduled : ScanKind.Full, ScanTargets.FullScan(), int.MaxValue),
        _ => RunAsync(scheduled ? ScanKind.Scheduled : ScanKind.Quick, ScanTargets.QuickScan(), ScanTargets.QuickScanMaxDepth),
    };

    private async Task RunAsync(ScanKind kind, IReadOnlyList<string> targets, int maxDepth)
    {
        if (IsScanning)
        {
            return;
        }

        IsScanning = true;
        IsPaused = false;
        PauseResumeText = L.Get("Scan.Pause");
        Findings.Clear();
        Progress = 0;
        IsIndeterminate = true;
        StatusText = $"{VerdictText.Arabic(kind)} قيد التنفيذ…";
        _cts = new CancellationTokenSource();
        _control = new ScanControl();

        void OnFinding(object? s, FileScanResult r) => Ui.Post(() => Findings.Add(r));
        _host.Orchestrator.FindingDetected += OnFinding;
        var progress = new Progress<ScanProgress>(p =>
        {
            ProcessedText = p.DiscoveryComplete
                ? $"{p.FilesProcessed:N0} / {p.FilesDiscovered:N0}"
                : $"{p.FilesProcessed:N0} (جارٍ حصر الملفات: {p.FilesDiscovered:N0})";
            IsIndeterminate = p.Percent is null;
            Progress = p.Percent ?? 0;
            CurrentFile = p.CurrentFile ?? string.Empty;
            ElapsedText = p.Elapsed.ToString(@"hh\:mm\:ss", CultureInfo.InvariantCulture);
        });

        try
        {
            var request = new ScanRequest(kind, targets, _host.Settings) { MaxDepth = maxDepth };
            var summary = await Task.Run(() => _host.Orchestrator.RunAsync(request, progress, _control, _cts.Token)).ConfigureAwait(true);
            IsIndeterminate = false;
            Progress = summary.State == ScanState.Completed ? 100 : Progress;
            StatusText = $"{VerdictText.Arabic(summary.State)}: {summary.FilesScanned:N0} ملف — نظيف {summary.CleanCount:N0}، تهديدات {summary.ThreatCount}، مشبوه {summary.SuspiciousCount}، غير محسوم {summary.UnknownCount}، أخطاء {summary.ErrorCount}"
                         + (summary.CachedCount > 0 ? $" (تخطّي {summary.CachedCount:N0} ملف لم يتغير)" : string.Empty)
                         + (summary.Message is null ? string.Empty : "\n" + summary.Message);
            CurrentFile = string.Empty;

            if (_host.Settings.NotificationsEnabled && (summary.ThreatCount + summary.SuspiciousCount > 0 || _host.Settings.NotifyOnCleanScan))
            {
                _host.Tray.Notify("انتهى الفحص", $"تهديدات: {summary.ThreatCount}، مشبوه: {summary.SuspiciousCount}",
                    summary.ThreatCount > 0 ? Severity.High : Severity.Info);
            }

            await _threats.RefreshAsync().ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            StatusText = "فشل الفحص: " + ex.Message;
        }
        finally
        {
            _host.Orchestrator.FindingDetected -= OnFinding;
            _cts.Dispose();
            _cts = null;
            _control = null;
            IsScanning = false;
            IsPaused = false;
        }
    }

    [RelayCommand(CanExecute = nameof(IsScanning))]
    private void PauseResume()
    {
        if (_control is null)
        {
            return;
        }

        if (_control.IsPaused)
        {
            _control.Resume();
            IsPaused = false;
            PauseResumeText = L.Get("Scan.Pause");
            StatusText = "تم استئناف الفحص…";
        }
        else
        {
            _control.Pause();
            IsPaused = true;
            PauseResumeText = L.Get("Scan.Resume");
            StatusText = "الفحص متوقف مؤقتاً (تكتمل الدفعة الحالية أولاً).";
        }
    }

    [RelayCommand(CanExecute = nameof(IsScanning))]
    private void Stop()
    {
        _control?.Resume();
        _cts?.Cancel();
        StatusText = "جارٍ إيقاف الفحص…";
    }

    [RelayCommand]
    private async Task QuarantineSelectedAsync(System.Collections.IList? selected)
    {
        var items = selected?.OfType<FileScanResult>().Where(r => r.Verdict is ScanVerdict.Threat or ScanVerdict.Suspicious).ToList() ?? [];
        if (items.Count == 0)
        {
            Dialogs.Info("اختر ملفات مصنفة كتهديد أو مشبوهة لعزلها.");
            return;
        }

        if (!Dialogs.Confirm($"سيتم نقل {items.Count} ملف إلى الحجر الصحي المشفّر. متابعة؟"))
        {
            return;
        }

        var ok = 0;
        var errors = new List<string>();
        foreach (var r in items)
        {
            try
            {
                await _quarantine.QuarantineFileAsync(r.Path, r.ThreatName, r.Sha256).ConfigureAwait(true);
                Findings.Remove(r);
                ok++;
            }
            catch (Exception ex)
            {
                errors.Add($"{Path.GetFileName(r.Path)}: {ex.Message}");
            }
        }

        await _threats.RefreshAsync().ConfigureAwait(true);
        if (errors.Count > 0)
        {
            Dialogs.Error($"تم عزل {ok} ملف. تعذّر عزل:\n" + string.Join("\n", errors));
        }
    }
}
