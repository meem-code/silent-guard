// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Globalization;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SilentGuard.Core.Models;
using SilentGuard.Desktop.Services;
using SilentGuard.Infrastructure.Reporting;
using SilentGuard.Monitoring.Services;
using SilentGuard.Updates.Models;

namespace SilentGuard.Desktop.ViewModels;

public sealed partial class ProtectionViewModel : ObservableObject, IRefreshable
{
    private readonly AppHost _host;
    private readonly DispatcherTimer _timer;
    private bool _suppressToggle;

    public ProtectionViewModel(AppHost host)
    {
        _host = host;
        host.Protection.EventOccurred += (_, e) => Ui.Post(() => AddCapped(Events, e, 300));
        host.Protection.AlertRaised += (_, a) => Ui.Post(() => AddCapped(Alerts, a, 200));
        host.Protection.StateChanged += (_, _) => Ui.Post(() => _ = RefreshAsync());
        _timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromSeconds(2) };
        _timer.Tick += (_, _) => UpdateStats();
    }

    public void SetActive(bool active)
    {
        if (active)
        {
            _timer.Start();
            UpdateStats();
        }
        else
        {
            _timer.Stop();
        }
    }

    public ObservableCollection<ProtectionEvent> Events { get; } = [];
    public ObservableCollection<BehaviorAlert> Alerts { get; } = [];
    public ObservableCollection<string> Folders { get; } = [];

    [ObservableProperty] private bool _isEnabled;
    [ObservableProperty] private string _queueText = "0";
    [ObservableProperty] private string _scannedText = "0";
    [ObservableProperty] private string _eventsText = "0";
    [ObservableProperty] private string _coalescedText = "0";
    [ObservableProperty] private string _errorsText = "0";
    [ObservableProperty] private string _etwText = string.Empty;

    partial void OnIsEnabledChanged(bool value)
    {
        if (_suppressToggle || value == _host.Settings.RealTimeProtectionEnabled)
        {
            return;
        }

        var s = _host.Settings.Clone();
        s.RealTimeProtectionEnabled = value;
        _ = _host.ApplySettingsAsync(s);
    }

    public Task RefreshAsync()
    {
        _suppressToggle = true;
        IsEnabled = _host.Protection.RealTimeRunning;
        _suppressToggle = false;
        Folders.Clear();
        foreach (var f in _host.Protection.MonitoredFolders)
        {
            Folders.Add(f);
        }

        EtwText = _host.Protection.EtwState switch
        {
            EtwState.Running => "تعمل",
            EtwState.NotStarted => _host.Settings.BehaviorMonitoringEnabled && _host.Settings.EtwEnabled ? "لم تبدأ" : "غير مفعّلة",
            _ => _host.Protection.EtwMessage ?? _host.Protection.EtwState.ToString(),
        };
        UpdateStats();
        return Task.CompletedTask;
    }

    private void UpdateStats()
    {
        var s = _host.Protection.Stats;
        if (s is null)
        {
            return;
        }

        QueueText = s.QueueLength.ToString(CultureInfo.InvariantCulture);
        ScannedText = s.FilesScanned.ToString("N0", CultureInfo.InvariantCulture);
        EventsText = s.EventsReceived.ToString("N0", CultureInfo.InvariantCulture);
        CoalescedText = s.EventsCoalesced.ToString("N0", CultureInfo.InvariantCulture);
        ErrorsText = (s.AccessErrors + s.Overflows).ToString("N0", CultureInfo.InvariantCulture);
    }

    private static void AddCapped<T>(ObservableCollection<T> list, T item, int cap)
    {
        list.Insert(0, item);
        while (list.Count > cap)
        {
            list.RemoveAt(list.Count - 1);
        }
    }
}

public sealed partial class UpdatesViewModel : ObservableObject, IRefreshable
{
    private readonly AppHost _host;

    public UpdatesViewModel(AppHost host) => _host = host;

    public ObservableCollection<UpdateRecord> History { get; } = [];

    [ObservableProperty] private string _clamAvText = "…";
    [ObservableProperty] private string _yaraText = "…";
    [ObservableProperty] private string _resultText = string.Empty;
    [ObservableProperty] private bool _isBusy;

    public async Task RefreshAsync()
    {
        var clam = await _host.ClamAv.GetStatusAsync().ConfigureAwait(true);
        ClamAvText = clam.Available
            ? $"المحرك {clam.EngineVersion} — قواعد {clam.SignatureVersion ?? "?"} — {clam.SignatureDate?.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "?"}"
            : clam.Message ?? "غير متاح";
        var lastYara = await _host.UpdateHistory.GetLastSuccessAsync("YARA-X").ConfigureAwait(true);
        YaraText = $"الإصدار المثبت: {_host.YaraUpdater.InstalledVersion ?? "القواعد المضمّنة"}"
                   + (lastYara is null ? string.Empty : " — آخر تحديث " + lastYara.Timestamp.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture));
        History.Clear();
        foreach (var h in await _host.UpdateHistory.GetRecentAsync(100).ConfigureAwait(true))
        {
            History.Add(h);
        }
    }

    [RelayCommand]
    private async Task UpdateNowAsync()
    {
        if (IsBusy)
        {
            return;
        }

        IsBusy = true;
        ResultText = "جارٍ التحقق من التحديثات…";
        try
        {
            var results = await Task.Run(() => _host.Updates.UpdateAllAsync()).ConfigureAwait(true);
            ResultText = string.Join("\n", results.Select(r => $"{r.Component}: {r.Message}"));
            if (results.Any(r => r.Component == "ClamAV" && r.Outcome == UpdateOutcome.Updated))
            {
                await _host.FileCache.ClearAsync().ConfigureAwait(true); // new signatures → rescan everything once
            }
        }
        catch (Exception ex)
        {
            ResultText = "فشل التحديث: " + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }

        await RefreshAsync().ConfigureAwait(true);
    }
}

public sealed partial class ReportsViewModel : ObservableObject, IRefreshable
{
    private readonly AppHost _host;

    public ReportsViewModel(AppHost host) => _host = host;

    public ObservableCollection<ScanSummary> Sessions { get; } = [];
    public ObservableCollection<AuditEntry> Audit { get; } = [];

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ExportCsvCommand), nameof(ExportPdfCommand))]
    private ScanSummary? _selected;

    [ObservableProperty] private string _statusText = string.Empty;

    public async Task RefreshAsync()
    {
        Sessions.Clear();
        foreach (var s in await _host.History.GetRecentSessionsAsync(200).ConfigureAwait(true))
        {
            Sessions.Add(s);
        }

        Audit.Clear();
        foreach (var a in await _host.Audit.GetRecentAsync(300).ConfigureAwait(true))
        {
            Audit.Add(a);
        }
    }

    private bool HasSelection() => Selected is not null;

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private async Task ExportCsvAsync()
    {
        var path = Dialogs.SaveFile($"SilentGuard-Scan-{Selected!.SessionId}.csv", "CSV|*.csv");
        if (path is null)
        {
            return;
        }

        await CsvReportWriter.WriteAsync(await BuildAsync(Selected).ConfigureAwait(true), path).ConfigureAwait(true);
        StatusText = "تم التصدير: " + path;
    }

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private async Task ExportPdfAsync()
    {
        var path = Dialogs.SaveFile($"SilentGuard-Scan-{Selected!.SessionId}.pdf", "PDF|*.pdf");
        if (path is null)
        {
            return;
        }

        var report = await BuildAsync(Selected).ConfigureAwait(true);
        await Task.Run(() => PdfReportWriter.Write(report, path)).ConfigureAwait(true);
        StatusText = "تم التصدير: " + path;
    }

    private async Task<ScanReport> BuildAsync(ScanSummary s)
    {
        var results = await _host.History.GetResultsAsync(s.SessionId).ConfigureAwait(true);
        var paths = new HashSet<string>(results.Select(r => r.Path), StringComparer.OrdinalIgnoreCase);
        var quarantined = (await _host.Quarantine.ListAsync().ConfigureAwait(true)).Where(q => paths.Contains(q.OriginalPath)).ToList();
        return new ScanReport(s, results, quarantined, DateTimeOffset.Now);
    }
}
