// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using Microsoft.Extensions.Logging;
using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;
using SilentGuard.Infrastructure;
using SilentGuard.Monitoring.Models;
using SilentGuard.Monitoring.Services;
using SilentGuard.Quarantine;
using SilentGuard.Scanner.Services;

namespace SilentGuard.Desktop.Services;

public sealed record ProtectionEvent(DateTimeOffset Time, string Path, ScanVerdict Verdict, string Message);

/// <summary>
/// Owns real-time protection (FileSystemWatcher queue), behaviour analysis (FSW/ETW/startup entries)
/// and the reaction policy: confirmed Threats may be auto-quarantined; Suspicious results are only reported.
/// </summary>
public sealed class ProtectionCoordinator : IAsyncDisposable
{
    private readonly ScanOrchestrator _orchestrator;
    private readonly IQuarantineService _quarantine;
    private readonly IThreatRepository _threats;
    private readonly INotificationSink _notify;
    private readonly AppPaths _paths;
    private readonly ILoggerFactory _loggers;
    private readonly ILogger _log;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private RealTimeMonitor? _monitor;
    private BehaviorAnalyzer? _analyzer;
    private EtwBehaviorMonitor? _etw;
    private StartupEntriesMonitor? _startup;
    private AppSettings _settings = new();
    private Timer? _statsTimer;

    public ProtectionCoordinator(ScanOrchestrator orchestrator, IQuarantineService quarantine, IThreatRepository threats,
        INotificationSink notify, AppPaths paths, ILoggerFactory loggers)
    {
        _orchestrator = orchestrator;
        _quarantine = quarantine;
        _threats = threats;
        _notify = notify;
        _paths = paths;
        _loggers = loggers;
        _log = loggers.CreateLogger<ProtectionCoordinator>();
    }

    public event EventHandler<ProtectionEvent>? EventOccurred;
    public event EventHandler<BehaviorAlert>? AlertRaised;
    public event EventHandler? StateChanged;

    public bool RealTimeRunning => _monitor?.IsRunning == true;
    public bool BehaviorRunning => _analyzer is not null;
    public RealTimeStats? Stats => _monitor?.Stats;
    public IReadOnlyList<string> MonitoredFolders => _monitor?.Folders ?? [];
    public EtwState EtwState => _etw?.State ?? EtwState.NotStarted;
    public string? EtwMessage => _etw?.StateMessage;

    public static IReadOnlyList<string> DefaultFolders()
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return new[]
        {
            Path.Combine(profile, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            Path.GetTempPath(),
        }.Where(d => !string.IsNullOrEmpty(d) && Directory.Exists(d)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public async Task ApplyAsync(AppSettings settings)
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            _settings = settings.Clone();
            await StopAllAsync().ConfigureAwait(false);

            if (settings.BehaviorMonitoringEnabled)
            {
                _analyzer = new BehaviorAnalyzer();
                _analyzer.AlertRaised += OnAlert;
                if (settings.EtwEnabled)
                {
                    _etw = new EtwBehaviorMonitor(_analyzer, _loggers.CreateLogger<EtwBehaviorMonitor>(), settings.EtwFileActivityEnabled);
                    _etw.Start();
                }

                _startup = new StartupEntriesMonitor(c => _analyzer?.ObserveStartupChange(c));
                _startup.Start();
            }

            if (settings.RealTimeProtectionEnabled)
            {
                var folders = settings.MonitoredFolders.Count > 0 ? settings.MonitoredFolders : DefaultFolders();
                var options = new RealTimeOptions();
                options.IgnoredFolders.Add(_paths.DataDirectory);
                options.IgnoredFolders.Add(_paths.InstallDirectory);
                _monitor = new RealTimeMonitor(folders, ScanBatchAsync, options, _loggers.CreateLogger<RealTimeMonitor>());
                _monitor.MonitorError += (_, msg) => Raise(new ProtectionEvent(DateTimeOffset.Now, string.Empty, ScanVerdict.Error, msg));
                if (_analyzer is not null && _etw?.State != EtwState.Running)
                {
                    // Without ETW, FileSystemWatcher events feed behaviour analysis (no process attribution).
                    var analyzer = _analyzer;
                    _monitor.Activity += (_, a) => analyzer.Observe(a);
                }

                _monitor.Start();
            }

            // One cheap line per minute: makes idle-cost questions answerable from the log alone.
            _statsTimer = new Timer(_ => LogStats(), null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
        }
        finally
        {
            _gate.Release();
            StateChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    private async Task ScanBatchAsync(IReadOnlyList<string> files, CancellationToken ct)
    {
        _log.LogInformation("Real-time scan batch: {Count} file(s), first: {First}", files.Count, files.Count > 0 ? files[0] : "-");
        var results = await _orchestrator.ScanFilesAsync(files, _settings, ScanKind.RealTime, ct).ConfigureAwait(false);
        foreach (var r in results)
        {
            if (r.Verdict == ScanVerdict.Clean)
            {
                continue;
            }

            var message = r.ThreatName ?? r.Details ?? string.Empty;
            if (r.Verdict == ScanVerdict.Threat && _settings.AutoQuarantineThreats)
            {
                try
                {
                    var item = await _quarantine.QuarantineAsync(r.Path, r.ThreatName, r.Sha256, ct).ConfigureAwait(false);
                    var recent = await _threats.GetRecentAsync(20, ct).ConfigureAwait(false);
                    var record = recent.FirstOrDefault(t => t.FilePath == r.Path && t.Status == ThreatStatus.Detected);
                    if (record is not null)
                    {
                        await _threats.UpdateStatusAsync(record.Id, ThreatStatus.Quarantined, item.Id, ct).ConfigureAwait(false);
                    }

                    message = $"{r.ThreatName} — تم العزل تلقائياً";
                }
                catch (Exception ex) when (ex is QuarantineException or IOException or UnauthorizedAccessException)
                {
                    message = $"{r.ThreatName} — تعذّر العزل: {ex.Message}";
                    _log.LogWarning(ex, "Auto-quarantine failed for {Path}", r.Path);
                }
            }

            Raise(new ProtectionEvent(DateTimeOffset.Now, r.Path, r.Verdict, message));
            if (_settings.NotificationsEnabled && r.Verdict is ScanVerdict.Threat or ScanVerdict.Suspicious)
            {
                _notify.Notify(r.Verdict == ScanVerdict.Threat ? "تم اكتشاف تهديد" : "ملف مشبوه يحتاج مراجعة",
                    $"{Path.GetFileName(r.Path)}\n{message}", r.Severity);
            }
        }
    }

    private void OnAlert(object? sender, BehaviorAlert alert)
    {
        _log.LogWarning("Behaviour alert {Title} score={Score}: {Indicators}", alert.Title, alert.Score, string.Join(" | ", alert.Indicators));
        AlertRaised?.Invoke(this, alert);
        if (_settings.NotificationsEnabled && alert.Severity >= Severity.Medium)
        {
            _notify.Notify(alert.Title, string.Join("\n", alert.Indicators.Take(3)), alert.Severity);
        }
    }

    private void Raise(ProtectionEvent e) => EventOccurred?.Invoke(this, e);

    private void LogStats()
    {
        var rt = _monitor?.Stats;
        _log.LogInformation(
            "Stats: rt events={Events} coalesced={Coalesced} scanned={Scanned} queue={Queue} | etw={EtwState} events={EtwEvents} files={EtwFiles}",
            rt?.EventsReceived ?? 0, rt?.EventsCoalesced ?? 0, rt?.FilesScanned ?? 0, rt?.QueueLength ?? 0,
            _etw?.State.ToString() ?? "off", _etw?.EventsProcessed ?? 0, _etw?.IncludesFileActivity ?? false);
    }

    private async Task StopAllAsync()
    {
        if (_statsTimer is not null)
        {
            await _statsTimer.DisposeAsync().ConfigureAwait(false);
            _statsTimer = null;
        }

        if (_monitor is not null)
        {
            await _monitor.DisposeAsync().ConfigureAwait(false);
            _monitor = null;
        }

        _etw?.Dispose();
        _etw = null;
        if (_startup is not null)
        {
            await _startup.DisposeAsync().ConfigureAwait(false);
            _startup = null;
        }

        if (_analyzer is not null)
        {
            _analyzer.AlertRaised -= OnAlert;
            _analyzer = null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            await StopAllAsync().ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }
}
