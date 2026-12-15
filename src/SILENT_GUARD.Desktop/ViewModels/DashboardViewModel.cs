// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Globalization;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SilentGuard.Core.Models;
using SilentGuard.Desktop.Services;
using SilentGuard.Infrastructure.Reporting;
using SilentGuard.Infrastructure.Services;
using SilentGuard.Monitoring.Services;

namespace SilentGuard.Desktop.ViewModels;

public sealed partial class DashboardViewModel : ObservableObject, IRefreshable
{
    private const int Points = 60;
    private readonly AppHost _host;
    private readonly MainViewModel _main;
    private readonly ProcessResourceMonitor _resources = new();
    private readonly Queue<double> _cpu = new();
    private readonly Queue<double> _ram = new();
    private readonly DispatcherTimer _fastTimer;
    private readonly DispatcherTimer _slowTimer;

    public DashboardViewModel(AppHost host, MainViewModel main)
    {
        _host = host;
        _main = main;
        _fastTimer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromSeconds(2) };
        _fastTimer.Tick += (_, _) => SampleResources();
        _slowTimer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromSeconds(60) };
        _slowTimer.Tick += async (_, _) => await RefreshAsync().ConfigureAwait(true);
        host.Protection.StateChanged += (_, _) => Ui.Post(() => _ = RefreshAsync());
        host.Updates.UpdatesCompleted += (_, _) => Ui.Post(() => _ = RefreshAsync());
    }

    [ObservableProperty] private bool _isProtected;
    [ObservableProperty] private string _protectionSummary = string.Empty;
    [ObservableProperty] private string _clamAvStatus = "…";
    [ObservableProperty] private bool _clamAvOk;
    [ObservableProperty] private string _yaraStatus = "…";
    [ObservableProperty] private bool _yaraOk;
    [ObservableProperty] private string _lastUpdateText = "…";
    [ObservableProperty] private string _lastScanText = "…";
    [ObservableProperty] private long _activeThreats;
    [ObservableProperty] private string _realTimeText = "…";
    [ObservableProperty] private bool _realTimeOk;
    [ObservableProperty] private string _behaviorText = "…";
    [ObservableProperty] private IReadOnlyList<double> _cpuSeries = [];
    [ObservableProperty] private IReadOnlyList<double> _ramSeries = [];
    [ObservableProperty] private string _cpuText = "-";
    [ObservableProperty] private string _ramText = "-";

    /// <summary>UI timers run only while the dashboard is on screen; nothing ticks while the app sits in the tray.</summary>
    public void SetActive(bool active)
    {
        if (active)
        {
            if (!_fastTimer.IsEnabled)
            {
                _fastTimer.Start();
                _slowTimer.Start();
                SampleResources();
            }
        }
        else
        {
            _fastTimer.Stop();
            _slowTimer.Stop();
        }
    }

    public async Task RefreshAsync()
    {
        try
        {
            var clam = await _host.ClamAv.GetStatusAsync().ConfigureAwait(true);
            ClamAvOk = clam.Available;
            ClamAvStatus = clam.Available
                ? $"ClamAV {clam.EngineVersion} — {clam.Message}" + (clam.SignatureVersion is null ? string.Empty : $" — قواعد {clam.SignatureVersion}")
                : "ClamAV: " + clam.Message;

            var yara = await _host.Yara.GetStatusAsync().ConfigureAwait(true);
            YaraOk = yara.Available;
            YaraStatus = yara.Available ? $"{yara.EngineVersion} — {yara.Message}" : "YARA-X: " + yara.Message;

            var lastClam = await _host.UpdateHistory.GetLastSuccessAsync("ClamAV").ConfigureAwait(true);
            LastUpdateText = lastClam is not null
                ? lastClam.Timestamp.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + (lastClam.Version is null ? string.Empty : " (" + lastClam.Version + ")")
                : clam.SignatureDate is { } sd ? sd.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : "لم يتم التحديث بعد";

            var sessions = await _host.History.GetRecentSessionsAsync(1).ConfigureAwait(true);
            LastScanText = sessions.Count == 0
                ? "لم يتم إجراء فحص بعد"
                : $"{VerdictText.Arabic(sessions[0].Kind)} — {sessions[0].StartedAt.ToLocalTime():yyyy-MM-dd HH:mm} — {VerdictText.Arabic(sessions[0].State)} ({sessions[0].FilesScanned:N0} ملف، {sessions[0].ThreatCount} تهديد)";

            ActiveThreats = await _host.Threats.CountActiveAsync().ConfigureAwait(true);
            RealTimeOk = _host.Protection.RealTimeRunning;
            RealTimeText = RealTimeOk
                ? $"تعمل — {_host.Protection.MonitoredFolders.Count} مجلدات (مستوى المستخدم، بعد الكتابة)"
                : "متوقفة";
            BehaviorText = !_host.Protection.BehaviorRunning
                ? "متوقفة"
                : _host.Protection.EtwState == EtwState.Running
                    ? "تعمل (ETW + مراقبة الملفات)"
                    : "تعمل (مراقبة الملفات وبدء التشغيل) — " + (_host.Protection.EtwMessage ?? "ETW غير مفعّل");

            IsProtected = ClamAvOk && RealTimeOk && ActiveThreats == 0;
            ProtectionSummary = IsProtected
                ? "الحماية فعّالة ومحركات الفحص جاهزة."
                : string.Join(" ", new[]
                {
                    ClamAvOk ? null : "محرك ClamAV غير جاهز.",
                    RealTimeOk ? null : "الحماية الفورية متوقفة.",
                    ActiveThreats == 0 ? null : $"{ActiveThreats} تهديد بانتظار إجراء.",
                }.Where(s => s is not null));
        }
        catch (Exception ex)
        {
            ProtectionSummary = "تعذّر تحديث الحالة: " + ex.Message;
        }
    }

    private void SampleResources()
    {
        var (cpu, ws, _) = _resources.Sample();
        Push(_cpu, cpu);
        Push(_ram, ws);
        CpuSeries = _cpu.ToArray();
        RamSeries = _ram.ToArray();
        CpuText = cpu.ToString("0.0", CultureInfo.InvariantCulture) + " %";
        RamText = ws.ToString("0", CultureInfo.InvariantCulture) + " MB";
    }

    private static void Push(Queue<double> q, double v)
    {
        q.Enqueue(v);
        while (q.Count > Points)
        {
            q.Dequeue();
        }
    }

    [RelayCommand]
    private async Task QuickScanAsync()
    {
        _main.Navigate(_main.Scan);
        await _main.Scan.StartPredefinedAsync(ScanKind.Quick).ConfigureAwait(true);
    }

    [RelayCommand]
    private async Task UpdateAsync()
    {
        _main.Navigate(_main.Updates);
        await _main.Updates.UpdateNowCommand.ExecuteAsync(null).ConfigureAwait(true);
    }

    [RelayCommand]
    private void OpenThreats() => _main.Navigate(_main.Threats);
}
