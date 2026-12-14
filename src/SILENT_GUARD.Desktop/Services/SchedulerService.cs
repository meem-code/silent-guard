// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Globalization;
using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;

namespace SilentGuard.Desktop.Services;

/// <summary>
/// In-app scan scheduler: checks once a minute while SILENT GUARD is running (it starts with Windows when enabled).
/// The last run date is persisted so a missed run executes once when the app next starts.
/// </summary>
public sealed class SchedulerService : IDisposable
{
    private const string LastRunKey = "scheduler.last_run";
    private readonly ISettingsStore _store;
    private readonly Func<AppSettings> _settings;
    private readonly Func<ScanKind, Task> _runScan;
    private readonly CancellationTokenSource _cts = new();
    private Task? _loop;

    public SchedulerService(ISettingsStore store, Func<AppSettings> settings, Func<ScanKind, Task> runScan)
    {
        _store = store;
        _settings = settings;
        _runScan = runScan;
    }

    public void Start() => _loop ??= Task.Run(LoopAsync);

    private async Task LoopAsync()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        do
        {
            try
            {
                var s = _settings();
                var lastText = await _store.GetValueAsync(LastRunKey).ConfigureAwait(false);
                DateTimeOffset? last = DateTimeOffset.TryParse(lastText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var l) ? l : null;
                var next = SilentGuard.Core.Utilities.ScheduleCalculator.NextRun(s, DateTimeOffset.Now, last);
                if (next is { } n && n <= DateTimeOffset.Now)
                {
                    await _store.SetValueAsync(LastRunKey, DateTimeOffset.Now.ToString("O", CultureInfo.InvariantCulture)).ConfigureAwait(false);
                    await _runScan(s.ScheduledScanKind).ConfigureAwait(false);
                }
            }
            catch (Exception)
            {
                // scheduler must keep running
            }
        }
        while (await timer.WaitForNextTickAsync(_cts.Token).ConfigureAwait(false));
    }

    public void Dispose()
    {
        _cts.Cancel();
        _cts.Dispose();
    }
}
