// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using SilentGuard.Core.Interfaces;
using SilentGuard.Updates.Models;

namespace SilentGuard.Updates.Services;

/// <summary>Runs all component updates, records history, and optionally runs on a schedule.</summary>
public sealed class UpdateService : IAsyncDisposable
{
    private readonly ClamAvUpdater _clam;
    private readonly YaraRulesUpdater _yara;
    private readonly IUpdateHistoryRepository _history;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private CancellationTokenSource? _scheduleCts;
    private Task? _scheduleLoop;

    public UpdateService(ClamAvUpdater clam, YaraRulesUpdater yara, IUpdateHistoryRepository history)
    {
        _clam = clam;
        _yara = yara;
        _history = history;
    }

    public event EventHandler<IReadOnlyList<UpdateResult>>? UpdatesCompleted;

    public bool IsUpdating => _gate.CurrentCount == 0;

    public async Task<IReadOnlyList<UpdateResult>> UpdateAllAsync(CancellationToken ct = default)
    {
        if (!await _gate.WaitAsync(0, ct).ConfigureAwait(false))
        {
            return [new UpdateResult("*", UpdateOutcome.Failed, "يوجد تحديث قيد التنفيذ بالفعل.")];
        }

        try
        {
            var results = new List<UpdateResult>
            {
                await _clam.UpdateAsync(ct).ConfigureAwait(false),
                await _yara.UpdateAsync(ct).ConfigureAwait(false),
            };
            foreach (var r in results)
            {
                await _history.AddAsync(r.Component, r.Success, r.Version, r.Message, CancellationToken.None).ConfigureAwait(false);
            }

            UpdatesCompleted?.Invoke(this, results);
            return results;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void StartSchedule(TimeSpan interval, TimeSpan initialDelay)
    {
        StopSchedule();
        _scheduleCts = new CancellationTokenSource();
        var token = _scheduleCts.Token;
        _scheduleLoop = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(initialDelay, token).ConfigureAwait(false);
                using var timer = new PeriodicTimer(interval);
                do
                {
                    await UpdateAllAsync(token).ConfigureAwait(false);
                }
                while (await timer.WaitForNextTickAsync(token).ConfigureAwait(false));
            }
            catch (OperationCanceledException)
            {
            }
        }, token);
    }

    public void StopSchedule()
    {
        _scheduleCts?.Cancel();
        _scheduleCts?.Dispose();
        _scheduleCts = null;
    }

    public async ValueTask DisposeAsync()
    {
        StopSchedule();
        if (_scheduleLoop is not null)
        {
            try
            {
                await _scheduleLoop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        _gate.Dispose();
    }
}
